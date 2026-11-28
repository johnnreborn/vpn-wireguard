#!/usr/bin/env bash
# VPN 감사 프록시를 한 번에 기동합니다(PRD §12.2).
#
#   ./run.sh                          # 기동(이미 떠 있으면 설정만 반영)
#   WG_ENDPOINT=vpn.example.com ./run.sh
#   PEERS=2 ./run.sh                  # 피어 추가(기존 피어의 세션은 유지)
#   ./run.sh revoke peer2             # 피어 폐기(즉시 핸드셰이크 거부, 진행 중 세션 종료)
#   ./run.sh reissue peer2            # 같은 피어에 새 키 발급
#
# 환경 변수: PEERS(기본 1, 필요한 최소 피어 수), WG_ENDPOINT(미지정 시 자동 탐지),
# WG_PORT(기본 51820), WG_MTU(기본 1420), HEALTH_TIMEOUT(기본 180초),
# FOLLOW_LOGS(1 이면 접속 안내를 출력한 뒤 감사 로그를 이어서 출력. 기본 0 은 안내 후 종료)
set -euo pipefail
cd "$(dirname "$0")"

SERVICE=vpn-proxy

# fail <원인> [조치]: 원인과 조치 방법을 출력하고 0 이 아닌 코드로 끝냅니다.
fail() {
  echo >&2
  echo "ERROR: $1" >&2
  if [ -n "${2:-}" ]; then echo "  조치: $2" >&2; fi
  exit 1
}
warn() { echo "WARNING: $*" >&2; }
# 예상하지 못한 실패에도 원인 위치와 조치 방법을 남깁니다.
on_error() {
  echo "ERROR: run.sh 가 $2 행에서 실패했습니다(종료 코드 $1: $3)." >&2
  echo "  조치: 위 출력의 오류를 확인하세요. 컨테이너 로그: docker compose logs --tail 80 $SERVICE" >&2
}
trap 'on_error $? $LINENO "$BASH_COMMAND"' ERR

# --- 설정 값 -------------------------------------------------------------------
if [ -z "${WG_ENDPOINT:-}" ] && [ -n "${SERVER_ENDPOINT:-}" ]; then
  warn "SERVER_ENDPOINT 는 WG_ENDPOINT 로 바뀌었습니다. 이번에는 그 값을 사용합니다."
  WG_ENDPOINT="$SERVER_ENDPOINT"
fi
if [ -z "${PEERS:-}" ] && [ -n "${WG_PEERS:-}" ]; then
  warn "WG_PEERS 는 PEERS 로 바뀌었습니다. 이번에는 그 값을 사용합니다."
  PEERS="$WG_PEERS"
fi
PEERS="${PEERS:-1}"
export WG_PORT="${WG_PORT:-51820}"
WG_MTU="${WG_MTU:-1420}"
HEALTH_TIMEOUT="${HEALTH_TIMEOUT:-180}"
FOLLOW_LOGS="${FOLLOW_LOGS:-0}"

# in_range <이름> <값> <최소> <최대>
in_range() {
  case "$2" in ''|*[!0-9]*) fail "$1='$2' 는 숫자가 아닙니다." "$1 에 $3~$4 사이의 정수를 지정하세요." ;; esac
  if [ "$2" -lt "$3" ] || [ "$2" -gt "$4" ]; then
    fail "$1=$2 가 범위를 벗어났습니다." "$1 에 $3~$4 사이의 정수를 지정하세요."
  fi
}
in_range PEERS "$PEERS" 1 253
in_range WG_PORT "$WG_PORT" 1 65535
in_range WG_MTU "$WG_MTU" 1280 8920
in_range HEALTH_TIMEOUT "$HEALTH_TIMEOUT" 10 3600
in_range FOLLOW_LOGS "$FOLLOW_LOGS" 0 1

# --- 사전 점검: Docker 와 Compose ----------------------------------------------
command -v docker >/dev/null 2>&1 ||
  fail "docker 명령이 없습니다." "Docker Engine 을 설치하세요: https://docs.docker.com/engine/install/"
if ! ENGINE_VERSION="$(docker version --format '{{.Server.Version}}' 2>&1)"; then
  fail "Docker 데몬에 연결할 수 없습니다: $ENGINE_VERSION" \
    "데몬을 시작하고(sudo systemctl start docker), 현재 사용자를 docker 그룹에 추가하세요(sudo usermod -aG docker \$USER 후 다시 로그인)."
fi
ENGINE_MAJOR="${ENGINE_VERSION%%.*}"
ENGINE_REST="${ENGINE_VERSION#*.}"
ENGINE_MINOR="${ENGINE_REST%%.*}"
case "$ENGINE_MAJOR$ENGINE_MINOR" in
  ''|*[!0-9]*) warn "Docker Engine 버전을 해석할 수 없습니다: $ENGINE_VERSION" ;;
  *)
    if [ "$ENGINE_MAJOR" -lt 20 ] || { [ "$ENGINE_MAJOR" -eq 20 ] && [ "$((10#$ENGINE_MINOR))" -lt 10 ]; }; then
      fail "Docker Engine $ENGINE_VERSION 은 지원하지 않습니다(20.10 이상 필요)." "Docker Engine 을 업그레이드하세요."
    fi
    ;;
esac

if docker compose version >/dev/null 2>&1; then
  DC=(docker compose)
elif command -v docker-compose >/dev/null 2>&1; then
  DC=(docker-compose)
else
  fail "Docker Compose v2 가 없습니다." "docker-compose-plugin 을 설치하세요: sudo apt-get install docker-compose-plugin"
fi
COMPOSE_VERSION="$("${DC[@]}" version --short 2>/dev/null || true)"
COMPOSE_MAJOR="${COMPOSE_VERSION#v}"
COMPOSE_MAJOR="${COMPOSE_MAJOR%%.*}"
case "$COMPOSE_MAJOR" in
  ''|*[!0-9]*) fail "Docker Compose 버전을 확인할 수 없습니다('$COMPOSE_VERSION')." "Docker Compose v2 를 설치하세요." ;;
esac
[ "$COMPOSE_MAJOR" -ge 2 ] ||
  fail "Docker Compose $COMPOSE_VERSION 은 지원하지 않습니다(v2 이상 필요)." "docker-compose-plugin(v2)을 설치하세요."

# 컨테이너가 만드는 파일의 소유자. rootless Docker 에서는 컨테이너의 root 가 곧 현재 사용자입니다.
if docker info --format '{{.SecurityOptions}}' 2>/dev/null | grep -q rootless; then
  export HOST_UID=0 HOST_GID=0
else
  HOST_UID="$(id -u)"
  HOST_GID="$(id -g)"
  export HOST_UID HOST_GID
fi

running_id() { "${DC[@]}" ps -q "$SERVICE" 2>/dev/null | head -n 1; }
is_healthy() {
  local id
  id="$(running_id)"
  [ -n "$id" ] && [ "$(docker inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{end}}' "$id" 2>/dev/null)" = healthy ]
}
in_proxy() { "${DC[@]}" exec -T "$SERVICE" "$@"; }

# --- 피어 폐기·재발급 -----------------------------------------------------------
case "${1:-}" in
  '') ;;
  revoke|reissue)
    [ -n "${2:-}" ] || fail "피어 이름이 없습니다." "예: ./run.sh $1 peer2"
    is_healthy || fail "VPN 서버가 실행 중이 아닙니다." "먼저 ./run.sh 로 기동하세요."
    in_proxy vpnproxy ctl "$1" "$2" || fail "$2 의 $1 에 실패했습니다." "피어 이름을 확인하세요: ./clients/ 와 docker compose logs"
    if [ "$1" = reissue ]; then
      echo
      in_proxy qrencode -t ansiutf8 -r "/clients/$2.conf" || warn "터미널 QR 을 만들 수 없습니다."
    fi
    exit 0
    ;;
  *) fail "알 수 없는 명령 '$1'" "사용법: ./run.sh [revoke <peer> | reissue <peer>]" ;;
esac

# udp_in_use <포트>: 포트를 실제로 열어 보고, 이미 사용 중이면 0 을 반환합니다. ss 는 이 커널에서 listen
# 중인 소켓만 보여 주므로, 커널 밖에서 잡거나 예약한 포트(WSL2 mirrored 네트워킹의 Windows 예약 구간 등)는
# 열어 봐야 압니다. 권한 부족(1024 미만)은 Docker 데몬에는 해당하지 않으므로 사용 중으로 보지 않습니다.
udp_in_use() {
  command -v python3 >/dev/null 2>&1 || return 1
  python3 - "$1" <<'PY'
import errno, socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
try:
    s.bind(("0.0.0.0", int(sys.argv[1])))
except OSError as e:
    sys.exit(0 if e.errno == errno.EADDRINUSE else 1)
sys.exit(1)
PY
}

# port_hint: UDP $WG_PORT 를 열 수 없을 때의 조치 방법을 출력합니다.
port_hint() {
  local p free='<다른 포트>'
  if [ -n "${CURRENT_PORT:-}" ] && [ "$CURRENT_PORT" != "$WG_PORT" ]; then
    # 실행 중인 서버가 있으면 그 포트를 안내합니다. 다른 포트를 권하면 클라이언트 설정이 모두 바뀝니다.
    echo "지금 실행 중인 서버는 UDP $CURRENT_PORT 을 씁니다. 그대로 쓰려면: WG_PORT=$CURRENT_PORT ./run.sh"
  else
    for p in 41820 31820 21820 13231; do
      if [ "$p" != "$WG_PORT" ] && ! udp_in_use "$p"; then
        free="$p"
        break
      fi
    done
    echo "다른 포트를 지정하세요: WG_PORT=$free ./run.sh (이후 실행에도 같은 WG_PORT 를 지정합니다. 클라이언트 설정에도 그 포트가 들어갑니다.)"
  fi
  if command -v wslinfo >/dev/null 2>&1 && [ "$(wslinfo --networking-mode 2>/dev/null || true)" = mirrored ]; then
    echo "  WSL2 mirrored 네트워킹에서는 Windows 의 포트 사용·예약이 WSL 에도 적용되며, Linux 의 ss 에는 보이지 않습니다."
    echo "  Windows 에서 확인: netsh int ipv4 show excludedportrange protocol=udp (예약 구간),"
    echo "  PowerShell 의 Get-NetUDPEndpoint -LocalPort $WG_PORT (점유 프로그램)."
  else
    echo "  점유한 프로세스는 sudo ss -lunp 로 확인합니다."
  fi
}

# --- 사전 점검: TUN 장치와 UDP 포트 ----------------------------------------------
if [ "$(uname -s)" = Linux ] && [ ! -e /dev/net/tun ]; then
  fail "/dev/net/tun 이 없습니다(userspace WireGuard 에 필요)." "sudo modprobe tun"
fi

OWN_ID="$(running_id || true)"
OWN_HAS_PORT=0
CURRENT_PORT=""
if [ -n "$OWN_ID" ]; then
  CURRENT_PORT="$(docker port "$OWN_ID" 2>/dev/null | sed -n 's|^\([0-9][0-9]*\)/udp .*|\1|p' | head -n 1 || true)"
  [ "$CURRENT_PORT" != "$WG_PORT" ] || OWN_HAS_PORT=1
fi
if [ "$OWN_HAS_PORT" = 0 ]; then
  OTHER="$(docker ps --filter "publish=$WG_PORT/udp" --format '{{.Names}}' | head -n 1)"
  [ -z "$OTHER" ] ||
    fail "UDP $WG_PORT 포트를 다른 컨테이너($OTHER)가 사용 중입니다." "그 컨테이너를 중지하거나 WG_PORT=<다른 포트> ./run.sh"
  if command -v ss >/dev/null 2>&1 && [ -n "$(ss -Hlun "sport = :$WG_PORT" 2>/dev/null)" ]; then
    fail "UDP $WG_PORT 포트가 이미 사용 중입니다." "$(port_hint)"
  fi
  if udp_in_use "$WG_PORT"; then
    fail "UDP $WG_PORT 포트를 열 수 없습니다(이 커널에는 점유한 프로세스가 보이지 않습니다)." "$(port_hint)"
  fi
  if ! command -v ss >/dev/null 2>&1 && ! command -v python3 >/dev/null 2>&1; then
    warn "ss 와 python3 가 없어 UDP 포트 충돌을 확인하지 못했습니다."
  fi
fi

# --- Endpoint -------------------------------------------------------------------
is_private_v4() {
  case "$1" in
    10.*|192.168.*) return 0 ;;
    172.1[6-9].*|172.2[0-9].*|172.3[01].*) return 0 ;;
    100.6[4-9].*|100.[7-9][0-9].*|100.1[01][0-9].*|100.12[0-7].*) return 0 ;;
  esac
  return 1
}
detect_ip() {
  local ip=""
  if command -v ip >/dev/null 2>&1; then
    ip="$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for (i = 1; i < NF; i++) if ($i == "src") { print $(i + 1); exit }}')"
  fi
  [ -n "$ip" ] || ip="$(hostname -I 2>/dev/null | awk '{print $1}')"
  echo "$ip"
}

if [ -n "${WG_ENDPOINT:-}" ]; then
  ENDPOINT_NOTE="WG_ENDPOINT"
else
  WG_ENDPOINT="$(detect_ip)"
  ENDPOINT_NOTE="자동 탐지"
  if [ -z "$WG_ENDPOINT" ]; then
    WG_ENDPOINT=127.0.0.1
    warn "호스트 IP 를 탐지하지 못해 127.0.0.1 을 사용합니다. 다른 기기에서 접속하려면 WG_ENDPOINT 를 지정하세요."
  elif is_private_v4 "$WG_ENDPOINT"; then
    warn "탐지한 IP($WG_ENDPOINT)가 사설 대역입니다. 이 호스트는 NAT 뒤에 있는 것으로 보입니다."
    warn "  외부에서 접속하려면 WG_ENDPOINT 에 공인 IP 나 DNS 이름을 지정하고, 공유기/방화벽에서 UDP $WG_PORT 를 이 호스트로 포워딩하세요."
    warn "  (같은 LAN 에서만 접속한다면 그대로 사용할 수 있습니다.)"
  fi
fi
# 포트가 붙은 값은 설정 파일에서 "호스트:포트:포트" 가 됩니다. (IPv6 주소는 콜론이 둘 이상입니다.)
case "$WG_ENDPOINT" in
  *:*:*) ;;
  *:*) fail "WG_ENDPOINT='$WG_ENDPOINT' 에는 포트를 쓰지 않습니다." "WG_ENDPOINT=<호스트> WG_PORT=<포트> ./run.sh" ;;
esac

# --- 기동 -----------------------------------------------------------------------
# 이 디렉터리들은 현재 사용자 소유로 먼저 만듭니다(Docker 가 만들면 root 소유가 됩니다).
mkdir -p wg-config clients certs logs
chmod 700 clients 2>/dev/null || warn "clients/ 의 권한을 바꿀 수 없습니다."

echo ">> Docker Engine $ENGINE_VERSION, Compose $COMPOSE_VERSION"
echo ">> WireGuard endpoint: $WG_ENDPOINT, UDP $WG_PORT ($ENDPOINT_NOTE), MTU $WG_MTU, PEERS $PEERS"
if ! "${DC[@]}" up -d --build; then
  # 컨테이너를 만든 뒤 시작에 실패했다면 Docker 가 사유를 기록해 둡니다.
  FAILED_ID="$("${DC[@]}" ps -a -q "$SERVICE" 2>/dev/null | head -n 1 || true)"
  WHY=""
  [ -z "$FAILED_ID" ] || WHY="$(docker inspect -f '{{.State.Error}}' "$FAILED_ID" 2>/dev/null || true)"
  case "$WHY" in
    *"address already in use"* | *"port is already allocated"*)
      fail "UDP $WG_PORT 포트를 열 수 없습니다: $WHY" "$(port_hint)"
      ;;
  esac
  fail "컨테이너 기동에 실패했습니다.${WHY:+ $WHY}" "위의 docker compose 출력을 확인하세요(이미지 빌드에는 네트워크가 필요합니다)."
fi

# 이전 실행의 파일은 아무것도 증명하지 못하므로 헬스체크(모든 서비스 응답)를 기다립니다.
echo ">> Waiting for the VPN server to become healthy (up to ${HEALTH_TIMEOUT}s)..."
deadline=$((SECONDS + HEALTH_TIMEOUT))
until is_healthy; do
  id="$(running_id || true)"
  restarts="$([ -n "$id" ] && docker inspect -f '{{.RestartCount}}' "$id" 2>/dev/null || echo 0)"
  if [ "$SECONDS" -ge "$deadline" ] || [ "${restarts:-0}" -ge 3 ]; then
    echo "--- last log lines ---" >&2
    "${DC[@]}" logs --tail 60 "$SERVICE" >&2 || true
    fail "VPN 서버가 정상 상태가 되지 않았습니다(재시작 ${restarts:-0} 회)." \
      "위 로그의 ERROR 를 확인하세요. 설정 오류라면 config/proxy.yaml, config/policy.yaml 을 고친 뒤 다시 실행하세요."
  fi
  sleep 2
done

# 설정 파일을 검증합니다. 잘못된 설정은 적용되지 않고 이전(last-known-good) 정책이 유지됩니다.
if ! CHECK="$(in_proxy vpnproxy --check 2>&1)"; then
  echo "$CHECK" >&2
  fail "설정 파일에 오류가 있어 적용되지 않았습니다(이전 정책이 적용 중)." "위의 파일:줄 위치를 고친 뒤 ./run.sh 를 다시 실행하세요."
fi
echo "$CHECK" | grep '^WARNING' || true
# 이미 떠 있던 컨테이너에는 설정 변경을 핫 리로드로 반영합니다(quic_mode 는 재기동이 필요합니다).
"${DC[@]}" kill -s HUP "$SERVICE" >/dev/null 2>&1 || warn "정책 리로드 신호를 보내지 못했습니다."

# VPN 호스트의 주소. 터널에서의 접근을 차단합니다(내부망 보호). compose 네트워크의 브리지 주소까지
# 들어가도록 기동한 뒤에 수집합니다.
HOST_ADDRS="$( { hostname -I 2>/dev/null || true; } | tr ' ' '\n' | grep -v -e '^$' -e '^fe80:' | paste -sd, - || true)"

# 접속 설정과 피어를 실행 중인 서버에 반영합니다. 컨테이너를 다시 만들지 않으므로 세션이 유지됩니다.
in_proxy vpnproxy ctl provision --peers "$PEERS" --endpoint "$WG_ENDPOINT" --mtu "$WG_MTU" --host-addrs "$HOST_ADDRS" ||
  fail "접속 설정을 적용하지 못했습니다." "WG_ENDPOINT/WG_MTU/PEERS 값을 확인하세요."

# --- UDP conntrack 정리 ------------------------------------------------------------
# 컨테이너가 내려가 있던 동안 생긴 conntrack 항목이 남으면 WireGuard 패킷이 새 컨테이너로 전달되지
# 않고, PersistentKeepalive 가 그 항목을 계속 갱신해 스스로 풀리지 않습니다.
manual="sudo conntrack -D -p udp --orig-port-dst $WG_PORT"
if ! command -v conntrack >/dev/null 2>&1; then
  warn "conntrack 도구가 없어 UDP $WG_PORT 의 conntrack 항목을 정리하지 못했습니다."
  warn "  재시작 후 클라이언트가 다시 연결되지 않으면: sudo apt-get install conntrack && $manual"
else
  if [ "$(id -u)" = 0 ]; then
    CT_OUT="$(conntrack -D -p udp --orig-port-dst "$WG_PORT" 2>&1 || true)"
  else
    CT_OUT="$(sudo -n conntrack -D -p udp --orig-port-dst "$WG_PORT" 2>&1 || true)"
  fi
  # 삭제할 항목이 없으면 종료 코드가 1 이므로 출력으로 성공을 판단합니다.
  case "$CT_OUT" in
    *"flow entries have been deleted"*) echo ">> UDP $WG_PORT 의 conntrack 항목을 정리했습니다." ;;
    *) warn "UDP $WG_PORT 의 conntrack 항목을 정리하지 못했습니다(root 권한 필요). 재연결이 안 되면: $manual" ;;
  esac
fi

# --- 접속 안내 -------------------------------------------------------------------
INFO="$(in_proxy vpnproxy ctl info)" || fail "접속 정보를 가져오지 못했습니다." "docker compose logs $SERVICE 를 확인하세요."
PEER_NAMES="$(in_proxy vpnproxy ctl peers)" || fail "피어 목록을 가져오지 못했습니다." "docker compose logs $SERVICE 를 확인하세요."

# QR 코드에는 개인키가 담기므로 터미널에만 출력합니다(컨테이너 로그에는 남기지 않습니다).
for peer in $PEER_NAMES; do
  echo
  echo "---- $peer: WireGuard 앱에서 QR 코드를 스캔하세요 (개인키가 들어 있으니 화면 공유에 주의) ----"
  in_proxy qrencode -t ansiutf8 -r "/clients/$peer.conf" || warn "$peer 의 터미널 QR 을 만들 수 없습니다."
done

cat <<EOF

===================================================================
 VPN Audit Proxy is running.

$INFO

 설정 파일 하나는 기기 하나에서만 쓰세요. 기기를 늘리려면: PEERS=N ./run.sh
 피어 폐기          : ./run.sh revoke <peer>
 감사 로그(JSON)    : ./logs/audit.log   또는  ${DC[*]} logs -f $SERVICE
                      (이 안내 뒤에 로그를 바로 이어 보려면: FOLLOW_LOGS=1 ./run.sh)
 종료               : ${DC[*]} down
===================================================================
EOF

if [ "$FOLLOW_LOGS" = 1 ]; then
  echo ">> 로그를 이어서 출력합니다. Ctrl-C 로 멈춰도 컨테이너는 계속 실행됩니다."
  exec "${DC[@]}" logs -f "$SERVICE"
fi
