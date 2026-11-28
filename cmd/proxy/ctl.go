package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"vpnproxy/internal/control"
)

const ctlUsage = `usage: vpnproxy ctl <command>

  health                       check that every service is up
  info                         show connection details
  peers                        list the names of active peers, one per line
  provision [flags]            apply connection settings without restarting
      --peers N --endpoint HOST --mtu N --host-addrs IP,IP
  revoke <peer>                revoke a peer now and close its sessions
  reissue <peer>               issue new keys for a peer
`

// serveControl 은 컨트롤 소켓에서 b 를 제공합니다.
func serveControl(ln net.Listener, b control.Backend) error {
	srv := &http.Server{Handler: control.Handler(b), ReadHeaderTimeout: 10 * time.Second}
	return srv.Serve(ln)
}

// runCtl 은 실행 중인 프록시에 명령을 보냅니다.
func runCtl(args []string, socket string, stdout io.Writer) error {
	if len(args) == 0 {
		return errors.New(ctlUsage)
	}
	c := control.Dial(socket)
	switch cmd, rest := args[0], args[1:]; cmd {
	case "health":
		return c.Health()
	case "info":
		info, err := c.Info()
		if err != nil {
			return err
		}
		printInfo(stdout, info)
		return nil
	case "peers":
		info, err := c.Info()
		if err != nil {
			return err
		}
		for _, p := range info.Peers {
			if !p.Revoked {
				fmt.Fprintln(stdout, p.Name)
			}
		}
		return nil
	case "provision":
		fl := flag.NewFlagSet("provision", flag.ContinueOnError)
		var req control.ProvisionRequest
		var hosts string
		fl.IntVar(&req.Peers, "peers", 1, "number of peers that must exist")
		fl.StringVar(&req.Endpoint, "endpoint", "", "host name or IP that clients dial")
		fl.IntVar(&req.MTU, "mtu", 0, "tunnel MTU (0 = default)")
		fl.StringVar(&hosts, "host-addrs", "", "comma separated addresses of the VPN host")
		if err := fl.Parse(rest); err != nil {
			return err
		}
		for _, h := range strings.Split(hosts, ",") {
			if h = strings.TrimSpace(h); h != "" {
				req.HostAddrs = append(req.HostAddrs, h)
			}
		}
		res, err := c.Provision(req)
		if err != nil {
			return err
		}
		for _, name := range res.Added {
			fmt.Fprintf(stdout, "added %s (existing sessions were not interrupted)\n", name)
		}
		for _, w := range res.Warnings {
			fmt.Fprintf(stdout, "WARNING: %s\n", w)
		}
		for _, n := range res.Notes {
			fmt.Fprintf(stdout, "NOTE: %s\n", n)
		}
		return nil
	case "revoke", "reissue":
		if len(rest) != 1 {
			return errors.New(ctlUsage)
		}
		if err := c.Peer(rest[0], cmd); err != nil {
			return err
		}
		if cmd == "revoke" {
			fmt.Fprintf(stdout, "%s revoked: new handshakes are refused and its sessions are closed\n", rest[0])
		} else {
			fmt.Fprintf(stdout, "%s reissued: import the new ./clients/%s.conf\n", rest[0], rest[0])
		}
		return nil
	default:
		return fmt.Errorf("unknown command %q\n%s", cmd, ctlUsage)
	}
}

func printInfo(w io.Writer, i control.Info) {
	fmt.Fprintf(w, " Endpoint           : %s   (tunnel MTU %d)\n", i.Endpoint, i.MTU)
	for _, p := range i.Peers {
		if p.Revoked {
			fmt.Fprintf(w, " %-19s: revoked\n", p.Name)
			continue
		}
		fmt.Fprintf(w, " %-19s: ./clients/%s.conf  (QR: ./clients/%s.png, tunnel %s)\n", p.Name, p.Name, p.Name, p.Address4)
	}
	fmt.Fprintf(w, " Root CA            : ./certs/proxy-root-ca.crt (PEM), ./certs/proxy-root-ca.cer (DER)\n")
	fmt.Fprintf(w, " Root CA SHA-256    : %s\n", i.CAFingerprint)
	fmt.Fprintf(w, " CA install guide   : %s   (connect the VPN first)\n", i.CAURL)
	fmt.Fprintf(w, " SSH host key       : %s (Ed25519)\n", i.SSHFingerprint)
	fmt.Fprintf(w, "                      MD5 %s\n", i.SSHMD5)
	admins := strings.Join(i.AdminPeers, ", ")
	if admins == "" {
		admins = "none (set admin.peers in config/proxy.yaml)"
	}
	fmt.Fprintf(w, " Admin page         : %s   (admin peers: %s)\n", i.AdminURL, admins)
	fmt.Fprintf(w, "                      user \"admin\", password in ./clients/admin-password.txt\n")
	allow := i.InternalAllow
	if len(allow) == 0 {
		allow = []string{"none"}
	}
	fmt.Fprintf(w, " Internal allow list: %s\n", allow[0])
	for _, a := range allow[1:] {
		fmt.Fprintf(w, "                      %s\n", a)
	}
	fmt.Fprintf(w, "                      Other private/LAN addresses are blocked. To reach one (for example a LAN\n")
	fmt.Fprintf(w, "                      MySQL or SSH server), add it to internal_network.allow in config/proxy.yaml\n")
	fmt.Fprintf(w, "                      and run ./run.sh again. The VPN host itself opens only by its single IP.\n")
}
