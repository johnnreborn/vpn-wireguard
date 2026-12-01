#!/usr/bin/env bash
# Brings up userspace WireGuard, wires transparent interception and the tunnel's
# access control into iptables, and starts the audit proxy. The proxy configures
# the WireGuard peers over UAPI, serves the tunnel DNS resolver and CA guide page,
# and writes the client configs.
set -euo pipefail

# Every file this container creates may hold secrets unless stated otherwise.
umask 077

WG_IF="${WG_IF:-wg0}"
WG_PORT="${WG_PORT:-51820}"
# The tunnel addressing is fixed (peer N is 10.13.13.(N+1) / fd00:13::(N+1)); the
# proxy assigns the same values, so these are not configurable.
WG_ADDR=10.13.13.1
WG_NET=10.13.13.0/24
WG_ADDR6=fd00:13::1
WG_NET6=fd00:13::/64
PROXY_PORT="${PROXY_PORT:-8888}"
QUIC_PORT="${QUIC_PORT:-8889}"
HOST_UID="${HOST_UID:--1}"
HOST_GID="${HOST_GID:--1}"

SETTINGS=/etc/vpnproxy/proxy.yaml
POLICY=/etc/vpnproxy/policy.yaml
CONF=/config
CADIR="$CONF/ca"

READY_FILE=/run/vpnproxy.ready
rm -f "$READY_FILE"

# --- Private state -------------------------------------------------------------
# /config holds the WireGuard keys, the root CA key, the SSH host key and the
# admin password: 0700 directories and 0600 files. It is handed to the user who ran
# run.sh so the tree stays manageable without sudo (that user controls Docker, so
# this grants nothing new).
mkdir -p "$CADIR" /clients /certs /logs
chmod -R go-rwx "$CONF"
if [ "$HOST_UID" -ge 0 ] 2>/dev/null; then
  chown -R "$HOST_UID:$HOST_GID" "$CONF" /clients /certs /logs \
    || echo "WARN: could not hand the output directories to uid $HOST_UID" >&2
fi
chmod 755 /certs

# QUIC/HTTP3 handling (PRD 7.1): passthrough | block_for_fallback | inspect.
# Precedence: the QUIC_MODE env wins; else the legacy BLOCK_QUIC env; else
# quic_mode in proxy.yaml (read via the binary, since the firewall rules below must
# match what the proxy enforces); else block_for_fallback. The old names block and
# mitm are still accepted. Exported (normalised) so the proxy and the firewall
# always agree.
if [ -z "${QUIC_MODE:-}" ]; then
  if [ -n "${BLOCK_QUIC:-}" ]; then
    [ "${BLOCK_QUIC}" = "0" ] && QUIC_MODE=passthrough || QUIC_MODE=block_for_fallback
  else
    QUIC_MODE="$(vpnproxy --print-quic-mode --settings "$SETTINGS" --config "$POLICY" --ca-dir "$CADIR" 2>/dev/null || echo block_for_fallback)"
  fi
fi
QUIC_MODE="$(printf '%s' "$QUIC_MODE" | tr 'A-Z' 'a-z')"
case "$QUIC_MODE" in
  block) QUIC_MODE=block_for_fallback ;;
  mitm) QUIC_MODE=inspect ;;
  passthrough|block_for_fallback|inspect) ;;
  *)
    echo "WARN: unknown QUIC_MODE '$QUIC_MODE'; using block_for_fallback" >&2
    QUIC_MODE=block_for_fallback
    ;;
esac
export QUIC_MODE

# --- IPv6 egress detection --------------------------------------------------
# The client always routes IPv6 into the tunnel (::/0). Leaving ::/0 out would let a
# client with native IPv6 (macOS, iOS, Linux wg-quick) send all its v6 traffic
# straight to the internet, around the audit and the policy. What changes with
# egress is what the server does with that v6:
#   - with v6 egress: intercept it exactly like IPv4 (REDIRECT to the proxy).
#   - without it: refuse every v6 flow at once (TCP reset / ICMPv6), so clients fall
#     back to IPv4 immediately. Never terminate it in the proxy: a v6 TLS/HTTP flow
#     that connects and only then fails upstream makes browsers hang with no IPv4
#     fallback. The tunnel address is a ULA, so most clients prefer IPv4 anyway.
# The base compose network is IPv4-only; docker-compose.ipv6.yml adds v6 egress.
HAS_V6=0
if ip6tables -L >/dev/null 2>&1 && [ -n "$(ip -6 route show default 2>/dev/null)" ]; then
  HAS_V6=1
fi
echo ">> IPv6 egress: $([ "$HAS_V6" = 1 ] && echo "available (tunnel IPv6 is intercepted)" || echo "absent (tunnel IPv6 is refused so clients fall back to IPv4)")"

# --- TUN device -------------------------------------------------------------
if [ ! -e /dev/net/tun ]; then
  mkdir -p /dev/net
  mknod /dev/net/tun c 10 200
fi

# --- Bring up the interface (userspace WireGuard) ---------------------------
# Leave WG_PROCESS_FOREGROUND unset. wireguard-go daemonizes by re-executing itself
# with the variable appended as "1", but Go's os.Getenv returns the first duplicate.
# An inherited "0" therefore makes every child daemonize again, forever, and nothing
# ever serves the control socket. The wait below (and the proxy's UAPI timeout) turn
# any failure of that socket into a visible error instead of a silent hang.
unset WG_PROCESS_FOREGROUND
wireguard-go "$WG_IF"
for _ in $(seq 1 75); do
  [ -S "/var/run/wireguard/$WG_IF.sock" ] && break
  sleep 0.2
done
if [ ! -S "/var/run/wireguard/$WG_IF.sock" ]; then
  echo "ERROR: wireguard-go did not create its control socket; WireGuard did not come up." >&2
  exit 1
fi
ip address add "$WG_ADDR/24" dev "$WG_IF" 2>/dev/null || true
# Best-effort: refusing tunnel IPv6 promptly (no egress) also needs a v6 address here.
ip -6 address add "$WG_ADDR6/64" dev "$WG_IF" 2>/dev/null || true
# The proxy applies the configured MTU (WG_MTU) right after startup. Proxy-terminated
# connections pick their MSS from this interface MTU.
ip link set dev "$WG_IF" mtu 1420 up

# --- Forwarding + NAT -------------------------------------------------------
sysctl -w net.ipv4.ip_forward=1 >/dev/null 2>&1 || true
DEFOUT=$(ip route show default | awk '/default/ {print $5; exit}')
DEFOUT="${DEFOUT:-eth0}"

add_rule() { iptables -C "$@" 2>/dev/null || iptables -A "$@"; }
add_nat()  { iptables -t nat -C "$@" 2>/dev/null || iptables -t nat -A "$@"; }

add_nat POSTROUTING -s "$WG_NET" -o "$DEFOUT" -j MASQUERADE

# FORWARD is first-match, so every REJECT must come before the ACCEPTs below.
#   VPN_GUARD: peer isolation and internal network protection. The proxy fills it
#              from the configuration; until then it rejects everything.
#   VPN_ACL:   the non-TCP part of the access policy, also filled by the proxy.
iptables -N VPN_GUARD 2>/dev/null || true
iptables -F VPN_GUARD
iptables -A VPN_GUARD -j REJECT
iptables -N VPN_ACL 2>/dev/null || true
add_rule FORWARD -i "$WG_IF" -j VPN_GUARD
add_rule FORWARD -i "$WG_IF" -j VPN_ACL

# QUIC/HTTP3 (UDP/443):
#   block_for_fallback -> REJECT so clients fall back to the inspectable TCP+TLS path
#   inspect            -> REDIRECT to the HTTP/3 MITM listener (conntrack un-NATs replies)
#   passthrough        -> leave untouched
QUIC_REDIRECT=0
case "$QUIC_MODE" in
  block_for_fallback) add_rule FORWARD -i "$WG_IF" -p udp --dport 443 -j REJECT ;;
  inspect) QUIC_REDIRECT=1 ;;
esac

add_rule FORWARD -i "$WG_IF" -j ACCEPT
add_rule FORWARD -o "$WG_IF" -j ACCEPT

# The VPN server itself. From the tunnel only these are reachable: what REDIRECT
# sends to the proxy, DNS and the CA guide / admin page on the gateway address, and
# ping. Everything else on this host is refused.
iptables -N VPN_INPUT 2>/dev/null || true
iptables -F VPN_INPUT
iptables -A VPN_INPUT -m conntrack --ctstate DNAT -j ACCEPT
iptables -A VPN_INPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
iptables -A VPN_INPUT -d "$WG_ADDR" -p udp --dport 53 -j ACCEPT
iptables -A VPN_INPUT -d "$WG_ADDR" -p tcp -m multiport --dports 53,80 -j ACCEPT
# A connection aimed straight at the proxy port is not marked DNAT (REDIRECT changes
# nothing). Let it reach the proxy, which resets it and records the attempt.
iptables -A VPN_INPUT -d "$WG_ADDR" -p tcp --dport "$PROXY_PORT" -j ACCEPT
iptables -A VPN_INPUT -d "$WG_ADDR" -p icmp -j ACCEPT
iptables -A VPN_INPUT -j REJECT
add_rule INPUT -i "$WG_IF" -j VPN_INPUT
# The gateway address is for the tunnel only (not for neighbours on the Docker network).
add_rule INPUT -d "$WG_ADDR" -i lo -j ACCEPT
add_rule INPUT -d "$WG_ADDR" -j DROP

# Transparent intercept: REDIRECT every TCP flow from the VPN to the proxy. The
# kernel records the original destination in SO_ORIGINAL_DST for us. DNS and the web
# page on the gateway address are served directly, so they are excluded first.
add_nat PREROUTING -i "$WG_IF" -d "$WG_ADDR" -p tcp -m multiport --dports 53,80 -j RETURN
if [ "$QUIC_REDIRECT" = 1 ]; then
  add_nat PREROUTING -i "$WG_IF" -p udp --dport 443 -j REDIRECT --to-ports "$QUIC_PORT"
fi
add_nat PREROUTING -i "$WG_IF" -p tcp -j REDIRECT --to-ports "$PROXY_PORT"

# --- IPv6 -------------------------------------------------------------------
# All v6 rules are guarded so a host/kernel without IPv6 or ip6tables never breaks
# bring-up. Without ip6tables at all, tunnel v6 is still never leaked: the client
# routes it into the tunnel and the kernel here drops it.
add_rule6() { ip6tables -C "$@" 2>/dev/null || ip6tables -A "$@" 2>/dev/null || true; }
add_nat6()  { ip6tables -t nat -C "$@" 2>/dev/null || ip6tables -t nat -A "$@" 2>/dev/null || true; }

if [ "$HAS_V6" = 1 ]; then
  # Same transparent intercept as IPv4. The proxy listens dual-stack, so REDIRECT'd
  # IPv6 TCP is recovered via the IPv6 SO_ORIGINAL_DST path.
  sysctl -w net.ipv6.conf.all.forwarding=1 >/dev/null 2>&1 || true

  add_nat6 POSTROUTING -s "$WG_NET6" -o "$DEFOUT" -j MASQUERADE
  ip6tables -N VPN_GUARD 2>/dev/null || true
  ip6tables -F VPN_GUARD 2>/dev/null || true
  ip6tables -A VPN_GUARD -j REJECT 2>/dev/null || true
  ip6tables -N VPN_ACL 2>/dev/null || true
  add_rule6 FORWARD -i "$WG_IF" -j VPN_GUARD
  add_rule6 FORWARD -i "$WG_IF" -j VPN_ACL
  case "$QUIC_MODE" in
    block_for_fallback) add_rule6 FORWARD -i "$WG_IF" -p udp --dport 443 -j REJECT ;;
    inspect) add_nat6 PREROUTING -i "$WG_IF" -p udp --dport 443 -j REDIRECT --to-ports "$QUIC_PORT" ;;
  esac
  add_rule6 FORWARD -i "$WG_IF" -j ACCEPT
  add_rule6 FORWARD -o "$WG_IF" -j ACCEPT
  ip6tables -N VPN_INPUT 2>/dev/null || true
  ip6tables -F VPN_INPUT 2>/dev/null || true
  ip6tables -A VPN_INPUT -m conntrack --ctstate DNAT -j ACCEPT 2>/dev/null || true
  ip6tables -A VPN_INPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT 2>/dev/null || true
  ip6tables -A VPN_INPUT -p icmpv6 -j ACCEPT 2>/dev/null || true
  ip6tables -A VPN_INPUT -j REJECT 2>/dev/null || true
  add_rule6 INPUT -i "$WG_IF" -j VPN_INPUT
  add_nat6 PREROUTING -i "$WG_IF" -p tcp -j REDIRECT --to-ports "$PROXY_PORT"
else
  # No v6 egress: refuse every v6 flow from the tunnel at once. Forwarded v6 would be
  # dropped silently here (no route, forwarding off), leaving clients to time out,
  # and REJECT only works on local or forwarded packets, so the flows are first
  # redirected to this host and then refused: TCP with a reset (an immediate
  # "connection refused" on every OS), everything else with ICMPv6 prohibited.
  add_nat6 PREROUTING -i "$WG_IF" -j REDIRECT
  add_rule6 INPUT -i "$WG_IF" -p tcp -j REJECT --reject-with tcp-reset
  add_rule6 INPUT -i "$WG_IF" -j REJECT --reject-with icmp6-adm-prohibited
fi

# --- Start the proxy --------------------------------------------------------
# Docker signals PID 1, which is this shell, so signals are passed on by hand.
# Without this, `docker compose kill -s HUP` never reaches the proxy's policy reload.
PROXY_PID=""
forward_signal() { [ -n "$PROXY_PID" ] && kill -s "$1" "$PROXY_PID" 2>/dev/null || true; }
trap 'forward_signal HUP' HUP
trap 'forward_signal TERM' TERM
trap 'forward_signal INT' INT

vpnproxy \
  --listen ":$PROXY_PORT" \
  --settings "$SETTINGS" \
  --config "$POLICY" \
  --ca-dir "$CADIR" \
  --vpn-iface "$WG_IF" \
  --state-dir "$CONF" \
  --clients-dir /clients \
  --certs-dir /certs \
  --log-dir /logs \
  --wg-port "$WG_PORT" \
  --ipv6-egress="$HAS_V6" &
PROXY_PID=$!

# Ready means every service answers: peers configured, firewall applied, DNS and
# the web page listening.
ready=0
for _ in $(seq 1 300); do
  if ! kill -0 "$PROXY_PID" 2>/dev/null; then
    break
  fi
  if vpnproxy ctl health >/dev/null 2>&1; then
    ready=1
    break
  fi
  sleep 0.2
done
if [ "$ready" != 1 ]; then
  status=1
  if ! kill -0 "$PROXY_PID" 2>/dev/null; then
    wait "$PROXY_PID" && status=1 || status=$?
  fi
  echo "ERROR: the proxy did not become ready (status $status); see the log above." >&2
  exit "$status"
fi

echo "======================================================================"
echo " VPN Audit Proxy is up (full-tunnel, transparent TCP interception)."
vpnproxy ctl info || true
echo "======================================================================"

# run.sh and the health check wait for this file. It lives on the container's
# filesystem, so a stale one from a previous container can't be mistaken for
# success; a restarted container removes it at the top of this script.
touch "$READY_FILE"

# Reap the proxy: if it exits, the container exits. `wait` also returns whenever a
# trapped signal arrives, so keep waiting until the process is really gone.
status=0
while kill -0 "$PROXY_PID" 2>/dev/null; do
  wait "$PROXY_PID" && status=0 || status=$?
done
exit "$status"
