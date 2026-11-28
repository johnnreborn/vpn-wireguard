package policy

import (
	"net/netip"
	"testing"

	"vpnproxy/internal/config"
)

// FuzzMatchers 는 기본 정책(config/policy.yaml)으로 요청 경로·호스트·SQL·명령의 정규화, 매칭,
// 마스킹이 어떤 입력에도 panic 하지 않는지 확인합니다.
func FuzzMatchers(f *testing.F) {
	cfg, err := config.Load("../../config/proxy.yaml", "../../config/policy.yaml")
	if err != nil {
		f.Fatal(err)
	}
	p, err := Compile(cfg)
	if err != nil {
		f.Fatal(err)
	}
	f.Add("SELECT /*!50000 1 */ -- x\n'a\\'b' # c", "example.com.")
	f.Add("/a/%2e%2e/;x=1//b/../c?q=1", "*.example.com")
	f.Add("mysql -pSECRET --password=x API_TOKEN=abc", "[::1]:443")
	f.Fuzz(func(t *testing.T, s, host string) {
		NormalizeSQL(s)
		CanonicalPath(s)
		p.RedactSQL(s)
		p.RedactCommand(s)
		p.RedactEnv(s, s)
		p.EvalHTTP("POST", host, s)
		p.EvalHTTPModify("GET", host, s)
		p.EvalMySQL(netip.AddrPort{}, host, s)
		p.EvalSSHLine(netip.AddrPort{}, host, s)
		p.EvalSSHChannel(SSHRequest{User: host, Channel: ChanExec, Command: s})
		p.EvalConn(ConnInfo{L4: "tcp", Port: 443, SNI: host, TLS: true})
		statementKeywords(NormalizeSQL(s))
		p.HTTPRulesMayMatch(host)
	})
}
