package policy

import (
	"net/netip"
	"net/url"
	"path"
	"strings"
)

// maxDecodeRounds 는 요청 경로의 퍼센트 디코딩 횟수를 제한합니다. 한 번보다 많이 돌면
// 두 번 디코딩하는 백엔드까지 포괄하고, 상한이 있으므로 조작된 경로가 이 루프를 오래
// 돌게 만들 수 없습니다.
const maxDecodeRounds = 3

// pathForms 는 규칙을 매칭할 때 대조해야 하는 요청 URI 의 서로 다른 표기들을 반환합니다:
// 원본 URI, 정규 형태, 그리고 경로 파라미터를 제거한 정규 형태입니다. 어느 형태든 하나만
// 매치되면 규칙이 매치되므로, 형태를 추가하면 우회를 더 많이 잡아낼 뿐 정당한 매치를
// 놓치는 일은 없습니다.
func pathForms(uri string) []string {
	out := []string{uri}
	add := func(s string) {
		for _, v := range out {
			if v == s {
				return
			}
		}
		out = append(out, s)
	}
	add(canonical(uri, false))
	add(canonical(uri, true))
	return out
}

// CanonicalPath 는 오리진 서버가 라우팅 전에 하는 방식으로 요청 URI 를 정규화합니다:
// 역슬래시는 슬래시가 되고, 퍼센트 이스케이프는 디코딩되며, "//" 는 하나로 합쳐지고,
// "." / ".." 는 해석됩니다. 규칙을 이 형태에 대해 매칭하면 /%61dmin, //admin,
// /x/../admin 같은 표기가 /admin 에 대한 규칙을 빠져나가지 못합니다. 쿼리 문자열은
// 그대로 보존합니다. 결과는 매칭에만 사용하며, 요청 자체는 변경 없이 전달됩니다.
func CanonicalPath(uri string) string { return canonical(uri, false) }

// canonical 은 CanonicalPath 를 구현합니다. stripParams 가 설정되면 각 세그먼트에서 경로
// 파라미터(";...")도 제거하는데, Tomcat 이나 Jetty 같은 서버가 라우팅 전에 하는 일입니다.
// 그래서 "/foo/..;/admin" 과 "/;x=1/admin" 은 둘 다 "/admin" 으로 해석되어 이에 대한
// 규칙을 피할 수 없습니다.
func canonical(uri string, stripParams bool) string {
	p, query, hasQuery := strings.Cut(uri, "?")
	if !strings.HasPrefix(p, "/") && !strings.HasPrefix(p, "\\") && !strings.Contains(p, "%") {
		return uri // "*" 이거나 authority-form 대상
	}
	p = strings.ReplaceAll(p, "\\", "/")
	for i := 0; i < maxDecodeRounds; i++ {
		d, err := url.PathUnescape(p)
		if err != nil || d == p {
			break
		}
		p = strings.ReplaceAll(d, "\\", "/")
	}
	if stripParams {
		p = stripPathParams(p)
	}
	trailing := strings.HasSuffix(p, "/")
	p = path.Clean("/" + p)
	if trailing && p != "/" {
		p += "/"
	}
	if hasQuery {
		return p + "?" + query
	}
	return p
}

// stripPathParams 는 "/" 로 구분된 각 세그먼트에서 ";..." 를 제거합니다.
func stripPathParams(p string) string {
	segs := strings.Split(p, "/")
	for i, seg := range segs {
		if j := strings.IndexByte(seg, ';'); j >= 0 {
			segs[i] = seg[:j]
		}
	}
	return strings.Join(segs, "/")
}

// normalizeHost 는 Host/SNI 값을 소문자로 바꾸고 포트, 대괄호, 끝의 점을 제거합니다.
// "example.com." 은 "example.com" 과 같은 사이트에 도달합니다.
func normalizeHost(h string) string {
	h = strings.ToLower(strings.TrimSpace(h))
	if strings.HasPrefix(h, "[") {
		if i := strings.IndexByte(h, ']'); i > 0 {
			return h[1:i]
		}
	} else if strings.Count(h, ":") == 1 {
		h = h[:strings.IndexByte(h, ':')]
	}
	return strings.TrimRight(h, ".")
}

// NormalizeSQL 은 매칭을 위해 MySQL 파서가 보는 방식대로 쿼리를 다시 씁니다: 주석은 공백
// 하나가 되고, 실행 가능한 주석(/*! ... */ 과 MariaDB 의 /*M! ... */)의 본문은 유지되며,
// 공백은 하나로 합쳐집니다. 문자열 리터럴과 따옴표로 감싼 식별자 안의 텍스트는 그대로
// 둡니다.
func NormalizeSQL(q string) string {
	var b strings.Builder
	b.Grow(len(q))
	space := func() {
		if s := b.String(); s != "" && s[len(s)-1] != ' ' {
			b.WriteByte(' ')
		}
	}
	inExecComment := false
	for i := 0; i < len(q); {
		c := q[i]
		switch {
		case c == '\'' || c == '"' || c == '`':
			end := quotedEnd(q, i)
			b.WriteString(q[i:end])
			i = end
		case c == '#' || (c == '-' && dashComment(q, i)):
			nl := strings.IndexByte(q[i:], '\n')
			if nl < 0 {
				i = len(q)
			} else {
				i += nl + 1
			}
			space()
		case c == '/' && i+1 < len(q) && q[i+1] == '*':
			if n := execCommentHeader(q[i:]); n > 0 {
				i += n
				inExecComment = true
				space()
				continue
			}
			end := strings.Index(q[i+2:], "*/")
			if end < 0 {
				i = len(q)
			} else {
				i += end + 4
			}
			space()
		case inExecComment && c == '*' && i+1 < len(q) && q[i+1] == '/':
			i += 2
			inExecComment = false
			space()
		case c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\f' || c == '\v':
			i++
			space()
		case c == 0:
			// NUL 은 리터럴 밖의 SQL 에는 나타날 수 없습니다. 이를 버리면 디코딩할 수 없는 바이너리
			// 헤더가 아직 붙어 있는 텍스트에서도 앵커(^)를 쓴 규칙이 계속 동작합니다.
			i++
		default:
			b.WriteByte(c)
			i++
		}
	}
	return strings.TrimSpace(b.String())
}

// quotedEnd 는 q[i] 에서 시작하는 따옴표 구간의 바로 다음 인덱스를 반환합니다.
func quotedEnd(q string, i int) int {
	quote := q[i]
	for j := i + 1; j < len(q); j++ {
		switch q[j] {
		case '\\':
			if quote != '`' {
				j++
			}
		case quote:
			if j+1 < len(q) && q[j+1] == quote {
				j++
				continue
			}
			return j + 1
		}
	}
	return len(q)
}

// dashComment 는 q[i:] 가 "-- " 주석으로 시작하는지 알려 줍니다. MySQL 은 대시 두 개
// 뒤에 공백이나 제어 문자가 있어야 합니다.
func dashComment(q string, i int) bool {
	if i+1 >= len(q) || q[i+1] != '-' {
		return false
	}
	return i+2 >= len(q) || q[i+2] <= ' '
}

// execCommentHeader 는 s 의 시작에 있는 "/*!NNNNN" 또는 "/*M!NNNNN" 여는 부분의 길이를
// 반환하며, s 가 일반 주석이면 0 을 반환합니다.
func execCommentHeader(s string) int {
	n := 0
	switch {
	case strings.HasPrefix(s, "/*!"):
		n = 3
	case strings.HasPrefix(s, "/*M!"):
		n = 4
	default:
		return 0
	}
	for n < len(s) && s[n] >= '0' && s[n] <= '9' {
		n++
	}
	return n
}

// DomainFronted 는 TLS SNI 와 HTTP Host(:authority)가 다른 이름을 가리키는지(도메인 프론팅) 알려
// 줍니다. 대소문자, 끝의 점, 포트는 무시합니다. SNI 가 없거나(IP 직접 접속) Host 가 IP 리터럴이면
// 비교할 이름이 없으므로 불일치로 보지 않습니다(PRD §6.3).
func DomainFronted(sni, host string) bool {
	s, h := normalizeHost(sni), normalizeHost(host)
	if s == "" || h == "" || isIPLiteral(s) || isIPLiteral(h) {
		return false
	}
	return s != h
}

func isIPLiteral(s string) bool {
	_, err := netip.ParseAddr(s)
	return err == nil
}
