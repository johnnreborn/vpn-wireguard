// Package policytest 는 테스트에서 정책 규칙을 간단히 만들기 위한 도우미입니다.
package policytest

import (
	"fmt"

	"vpnproxy/internal/config"
)

// Config 는 rules 를 담은 설정입니다. id 가 빈 규칙에는 순서대로 id 를 붙입니다.
func Config(rules ...config.Rule) *config.Config {
	for i := range rules {
		if rules[i].ID == "" {
			rules[i].ID = fmt.Sprintf("r%d", i)
		}
	}
	return &config.Config{Rules: rules}
}

// Deny 는 protocol 의 m 에 일치하면 차단하는 규칙입니다.
func Deny(protocol string, m config.Match) config.Rule {
	return config.Rule{Protocol: protocol, Match: m, Action: config.Action{Type: "deny"}}
}

// L 은 문자열 목록 조건입니다.
func L(s ...string) config.StringList { return s }
