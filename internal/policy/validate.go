package policy

// 이 파일은 규칙 목록 전체에 대한 검증입니다. 리로드 전에 적용해, 운영자의 실수(중복 규칙, 앞선
// 규칙에 가려 절대 도달하지 않는 규칙, DB 도구를 깨뜨리는 규칙)를 알려 줍니다.

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"
)

// checkDuplicateAndShadowed 는 앞선 enforce 규칙에 완전히 가려진 규칙을 거부합니다. 매처가 같은
// 두 규칙은 중복으로, 앞 규칙의 범위가 뒤 규칙을 포함하면 도달 불가로 보고합니다. monitor 규칙은
// 평가를 멈추지 않으므로 아무것도 가리지 않습니다.
//
// 가림 판정은 보수적입니다. 정규식끼리의 포함 관계는 판단할 수 없으므로, 앞 규칙의 정규식은 뒤
// 규칙의 정규식과 똑같을 때만 포함으로 봅니다. 따라서 거부한 규칙은 정말로 도달할 수 없습니다.
func (p *Policy) checkDuplicateAndShadowed() error {
	for j, b := range p.all {
		for _, a := range p.all[:j] {
			at := fmt.Sprintf("rules[%d]", b.index)
			same := covers(a, b) && covers(b, a)
			if same && a.monitor == b.monitor {
				return p.cfg.PolicyError(at, fmt.Errorf("rule %q duplicates the matcher of rule %q%s", b.id, a.id, atLine(a.line)))
			}
			if !a.monitor && covers(a, b) {
				return p.cfg.PolicyError(at, fmt.Errorf("rule %q is unreachable: every request it matches is already decided by rule %q%s",
					b.id, a.id, atLine(a.line)))
			}
		}
	}
	return nil
}

// protoCovers 는 a 프로토콜의 평가 시점이 b 프로토콜의 것을 모두 포함하는지 알려 줍니다.
func protoCovers(a, b string) bool {
	switch {
	case a == b:
		return true
	case a == protoAny:
		return b == protoTCP || b == protoUDP || b == protoTLS
	case a == protoHTTP:
		return b == protoWebSocket
	}
	// tcp 는 tls 를 포함하지 않습니다. tls 규칙은 QUIC(UDP) 에도 적용되기 때문입니다.
	return false
}

// setCovers 는 조건 목록 a 가 b 를 포함하는지 알려 줍니다(빈 목록은 조건 없음).
func setCovers[T any](a, b []T, itemCovers func(a, b T) bool) bool {
	if len(a) == 0 {
		return true
	}
	if len(b) == 0 {
		return false
	}
	for _, y := range b {
		if !slices.ContainsFunc(a, func(x T) bool { return itemCovers(x, y) }) {
			return false
		}
	}
	return true
}

func equal[T comparable](a, b T) bool { return a == b }

func prefixCovers(a, b netip.Prefix) bool {
	return a.Addr().Is4() == b.Addr().Is4() && a.Bits() <= b.Bits() && a.Contains(b.Addr())
}

func hostCovers(a, b string) bool {
	if a == b {
		return true
	}
	suffix, wild := strings.CutPrefix(a, "*")
	if !wild || !strings.HasPrefix(suffix, ".") {
		return false
	}
	b = strings.TrimPrefix(b, "*.")
	return b == suffix[1:] || strings.HasSuffix(b, suffix)
}

func serverCovers(a, b serverMatch) bool {
	return prefixCovers(a.prefix, b.prefix) && (a.port == 0 || a.port == b.port)
}

func regexCovers(a, b *regexp.Regexp) bool {
	return a == nil || (b != nil && a.String() == b.String())
}

// covers 는 규칙 b 에 일치하는 모든 대상이 규칙 a 에도 일치하는지 알려 줍니다.
func covers(a, b *rule) bool {
	// command_regex 규칙은 exec 채널뿐 아니라 대화형 셸에 입력한 줄에도 적용됩니다. 명령 조건이 없는
	// 채널 규칙은 입력 줄에는 적용되지 않으므로(EvalSSHLine) 그런 규칙을 가리지 못합니다.
	if b.commandRe != nil && a.commandRe == nil && !a.sessionScoped() {
		return false
	}
	pathCovered := regexCovers(a.pathRe, b.pathRe) &&
		(a.pathPrefix == "" || strings.HasPrefix(b.pathPrefix, a.pathPrefix))
	return protoCovers(a.proto, b.proto) &&
		setCovers(a.prefixes, b.prefixes, prefixCovers) &&
		setCovers(a.ports, b.ports, equal[uint16]) &&
		setCovers(a.snis, b.snis, hostCovers) &&
		setCovers(a.methods, b.methods, equal[string]) &&
		setCovers(a.hosts, b.hosts, hostCovers) &&
		pathCovered &&
		setCovers(a.servers, b.servers, serverCovers) &&
		setCovers(a.users, b.users, equal[string]) &&
		regexCovers(a.queryRe, b.queryRe) &&
		setCovers(a.commands, b.commands, equal[string]) &&
		setCovers(a.channels, b.channels, equal[string]) &&
		regexCovers(a.commandRe, b.commandRe) &&
		setCovers(a.fwdHosts, b.fwdHosts, hostCovers) &&
		setCovers(a.fwdPorts, b.fwdPorts, equal[uint16]) &&
		setCovers(a.subsystems, b.subsystems, equal[string])
}

// toolInitQueries 는 DataGrip(JDBC 드라이버)과 mysql CLI 가 접속하거나 스키마를 읽을 때 스스로
// 보내는 대표적인 쿼리입니다. 이것을 차단하는 규칙은 도구의 접속 자체를 깨뜨립니다.
var toolInitQueries = []string{
	"SELECT @@version",
	"SELECT @@version_comment LIMIT 1",
	"/* mysql-connector-j-8.4.0 */SELECT @@session.auto_increment_increment AS auto_increment_increment, " +
		"@@character_set_client AS character_set_client, @@character_set_connection AS character_set_connection, " +
		"@@character_set_results AS character_set_results, @@lower_case_table_names AS lower_case_table_names, " +
		"@@max_allowed_packet AS max_allowed_packet, @@sql_mode AS sql_mode, @@system_time_zone AS system_time_zone, " +
		"@@time_zone AS time_zone, @@transaction_isolation AS transaction_isolation, @@wait_timeout AS wait_timeout",
	"SET NAMES utf8mb4",
	"SET character_set_results = NULL",
	"SET autocommit=1",
	"SET sql_mode='STRICT_TRANS_TABLES'",
	"SET SESSION TRANSACTION READ WRITE",
	"SELECT @@session.transaction_read_only",
	"SELECT @@session.transaction_isolation",
	"SELECT DATABASE()",
	"SELECT current_user()",
	"SHOW DATABASES",
	"SHOW SCHEMAS",
	"SHOW VARIABLES LIKE 'lower_case_%'",
	"SHOW ENGINES",
	"SHOW CHARSET",
	"SHOW COLLATION",
	"SHOW WARNINGS",
	"SHOW GRANTS",
	"SHOW FULL TABLES FROM `demo`",
	"SELECT * FROM information_schema.TABLES WHERE table_schema = 'demo'",
	"SELECT * FROM information_schema.COLUMNS WHERE table_schema = 'demo' ORDER BY ordinal_position",
}

// Warnings 는 적용은 하지만 운영자가 확인해야 할 내용입니다.
func (p *Policy) Warnings() []string {
	var out []string
	if p.cfg.InterceptInProxy {
		out = append(out, p.cfg.ProxyError("intercept",
			errors.New("intercept has moved to the policy file (policy.yaml); it is still applied from here for now")).Error())
	}
	if m, legacy := legacyQUICModes[strings.ToLower(strings.TrimSpace(p.cfg.QUICMode))]; legacy {
		out = append(out, p.cfg.ProxyError("quic_mode",
			fmt.Errorf("%q is the old name of %q; it is still accepted", p.cfg.QUICMode, m)).Error())
	}
	for _, r := range p.mysql {
		if r.allow || (r.queryRe == nil && r.commands == nil) {
			continue
		}
		for _, q := range toolInitQueries {
			t := &sqlText{raw: q}
			if ok, _ := t.match(r); ok {
				if len(q) > 80 {
					q = q[:80] + "..."
				}
				kind := "will break"
				if r.monitor {
					kind = "would break (once enforced)"
				}
				w := fmt.Sprintf("mysql rule %q matches a query that DataGrip and other tools send on their own, and %s their connection: %q",
					r.id, kind, q)
				out = append(out, p.cfg.PolicyError(fmt.Sprintf("rules[%d]", r.index), fmt.Errorf("%s", w)).Error())
				break
			}
		}
	}
	for i, r := range p.all {
		if r.monitor && r.allow {
			out = append(out, p.cfg.PolicyError(fmt.Sprintf("rules[%d]", i),
				fmt.Errorf("rule %q: an allow rule in monitor mode has no effect", r.id)).Error())
		}
	}
	return out
}
