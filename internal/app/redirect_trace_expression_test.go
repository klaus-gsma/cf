package app

import (
	"strings"
	"testing"
)

func TestTraceDashboardConditions(t *testing.T) {
	u, err := parseRedirectURL("https://example.com/Help/A%2Fb?x=1&ref=docs", true)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		expr string
		want bool
	}{
		{`(http.request.full_uri wildcard r"https://example.com/*")`, true},
		{`http.request.full_uri strict wildcard "https://example.com/help/*"`, false},
		{`raw.http.request.full_uri wildcard "http*://EXAMPLE.com/help/*"`, true},
		{`(http.host == "example.com" && ssl) && !ends_with(http.request.uri.path, "/")`, true},
		{`lower(http.host) in {"www.example.com" r#"example.com"#} and not ssl`, false},
		{`not (http.host ne "example.com" or http.request.uri.query contains "x=2")`, true},
		{`starts_with(lower(raw.http.request.uri.path), "/help/") and ends_with(http.request.uri, "ref=docs")`, true},
		{`http.request.uri.path eq "/Help/A%2Fb" and raw.http.request.uri.query == "x=1&ref=docs"`, true},
		{`http.request.uri.path contains "?x=1"`, false},
		{`not http.host in {"test.example.com" "www.example.com"}`, true},
		{`http.request.uri.query != "x=1&ref=docs" || !ssl`, false},
		{`true or true xor true and false`, true},
		{`false ^^ true && !false`, true},
		{`ip.src.country eq "GB" and http.host eq "other.example.com"`, false},
		{`(ip.src.country eq "GB" or http.host eq "example.com") and ssl`, true},
		{`true and (false or not ssl)`, false},
		{`http.request.uri.path matches r"/api/.*" and not ssl`, false},
	} {
		expr := parseTraceExpression(tc.expr)
		if expr.err != nil {
			t.Errorf("%s: %v", tc.expr, expr.err)
			continue
		}
		if got, err := expr.terms.matches(u); err != nil || got != tc.want {
			t.Errorf("%s: got %v, %v, want %v", tc.expr, got, err, tc.want)
		}
	}
}

func TestTraceDashboardValues(t *testing.T) {
	u, err := parseRedirectURL("https://example.com/Docs/Guide?lang=en", true)
	if err != nil {
		t.Fatal(err)
	}
	for expr, want := range map[string]string{
		`concat("https://", "www.", http.host, raw.http.request.uri)`:                                        "https://www.example.com/Docs/Guide?lang=en",
		`concat("/new", lower(http.request.uri.path), "?", http.request.uri.query)`:                          "/new/docs/guide?lang=en",
		`concat(r##"a"#b, or (x)"##, "\"\\", upper("Åbzß"))`:                                                 `a"#b, or (x)"\ÅBZß`,
		`wildcard_replace(http.request.uri.path, "/docs/*", "/${1}", "s")`:                                   "/Docs/Guide",
		`wildcard_replace(http.request.full_uri, r"http*://example.com/*", r"https://www.example.com/${2}")`: "https://www.example.com/Docs/Guide?lang=en",
	} {
		e := parseTraceExpression(expr)
		if e.err != nil {
			t.Errorf("%s: %v", expr, e.err)
			continue
		}
		if got, err := e.terms.value(u); err != nil || got != want {
			t.Errorf("%s: got %q, %v, want %q", expr, got, err, want)
		}
	}
}

func TestTraceUnresolvedExpression(t *testing.T) {
	u, err := parseRedirectURL("https://example.com/", true)
	if err != nil {
		t.Fatal(err)
	}
	for expr, reason := range map[string]string{
		`http.request.method eq "GET" or not ssl`:                  "http.request.method",
		`true xor ip.src.country eq "GB"`:                          "ip.src.country",
		`http.request.uri.path matches r#"^/users/(.*)"#`:          `"matches" operator`,
		`len(http.host) gt 2`:                                      "len()",
		`http.host in $custom_list`:                                "inline string sets",
		`(http.host eq "example.com"`:                              "Missing closing",
		`http.host eq r#"example.com"`:                             "raw string",
		`http.host eq "example.com`:                                "Unterminated",
		`http.host eq "example.com"}`:                              "Unexpected",
		`starts_with(http.host)`:                                   "arguments",
		`http.host wildcard "**"`:                                  "adjacent",
		strings.Repeat("(", 65) + "true" + strings.Repeat(")", 65): "nesting",
		strings.Repeat("a", 16385):                                 "size limit",
	} {
		e := parseTraceExpression(expr)
		err := e.err
		if err == nil {
			_, err = e.terms.matches(u)
		}
		if err == nil || !strings.Contains(err.Error(), reason) {
			t.Errorf("%.90s: got %v, want error mentioning %q", expr, err, reason)
		}
	}
}
