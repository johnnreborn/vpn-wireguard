package policy

import "testing"

func TestCanonicalPath(t *testing.T) {
	for in, want := range map[string]string{
		"/admin":          "/admin",
		"/%61dmin":        "/admin",
		"/%2561dmin":      "/admin",
		"//admin":         "/admin",
		"/./admin":        "/admin",
		"/x/../admin":     "/admin",
		"/x/%2e%2e/admin": "/admin",
		"/%2fadmin":       "/admin",
		"\\admin":         "/admin",
		"/x\\..\\admin":   "/admin",
		"/a/":             "/a/",
		"/admin/?q=1":     "/admin/?q=1",
		"/%61?x=%61":      "/a?x=%61",
		"/100%":           "/100%",
		"*":               "*",
		"/":               "/",
	} {
		if got := CanonicalPath(in); got != want {
			t.Errorf("CanonicalPath(%q)=%q want %q", in, got, want)
		}
	}
}

func TestPathParamsStripped(t *testing.T) {
	// 이들 각각은 규칙을 매칭할 때 대조하는 형태들 중에 나타나야 합니다.
	cases := map[string]string{
		"/foo/..;/admin":  "/admin",
		"/;x=1/admin":     "/admin",
		"/admin;a=b":      "/admin",
		"/x/..;a=b/admin": "/admin",
	}
	for in, want := range cases {
		forms := pathForms(in)
		found := false
		for _, f := range forms {
			if f == want {
				found = true
			}
		}
		if !found {
			t.Errorf("pathForms(%q)=%v, missing %q", in, forms, want)
		}
	}
	// 차단되지 않은 접두사에 matrix 파라미터가 붙은 정당한 경로에 엉뚱한 "/admin" 형태가
	// 생겨서는 안 됩니다.
	for _, f := range pathForms("/items;admin=1/list") {
		if f == "/admin" {
			t.Errorf("/items;admin=1/list wrongly produced /admin")
		}
	}
}

func TestNormalizeHost(t *testing.T) {
	for in, want := range map[string]string{
		"Example.COM":      "example.com",
		"example.com.":     "example.com",
		"example.com:8443": "example.com",
		"example.com.:80":  "example.com",
		"[::1]:443":        "::1",
		"[::1]":            "::1",
		"2001:db8::1":      "2001:db8::1",
	} {
		if got := normalizeHost(in); got != want {
			t.Errorf("normalizeHost(%q)=%q want %q", in, got, want)
		}
	}
}

func TestNormalizeSQL(t *testing.T) {
	for in, want := range map[string]string{
		"DROP/**/TABLE t":                "DROP TABLE t",
		"DROP/* x */\n\tTABLE t":         "DROP TABLE t",
		"DROP -- c\nTABLE t":             "DROP TABLE t",
		"DROP # c\nTABLE t":              "DROP TABLE t",
		"/* app=DataGrip */ TRUNCATE t":  "TRUNCATE t",
		"/*!50000 DROP TABLE t */":       "DROP TABLE t",
		"/*M!100100 DROP TABLE t */":     "DROP TABLE t",
		"/*! DROP */ TABLE t":            "DROP TABLE t",
		"SELECT '/* keep */ -- keep'":    "SELECT '/* keep */ -- keep'",
		"SELECT `a/*b*/` FROM t":         "SELECT `a/*b*/` FROM t",
		`SELECT 'it''s', "q\"x" /* c */`: `SELECT 'it''s', "q\"x"`,
		"SELECT 5--1":                    "SELECT 5--1",
		"SELECT 1 /* unterminated":       "SELECT 1",
	} {
		if got := NormalizeSQL(in); got != want {
			t.Errorf("NormalizeSQL(%q)=%q want %q", in, got, want)
		}
	}
}
