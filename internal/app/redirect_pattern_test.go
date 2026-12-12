package app

import (
	"bytes"
	"net/http"
	"strings"
	"testing"
)

func TestRedirectApexToWWW(t *testing.T) {
	const name = "301: example.com/* -> https://www.example.com/*"
	a, out, f := newRedirectFixture(t, zoneRateTestZoneID)
	f.lookupStatus = http.StatusNotFound
	var ref string
	for i, args := range [][]string{
		{"example.com", "@", "www", "--dry-run"},
		{"@", "www", "--zone=example.com"},
		{"example.com", "www.example.com", "301"},
		{"@", "www", "--zone", zoneRateTestZoneID},
		{"example.com", "@", "WWW."},
		{"example.com/*", "https://www.example.com/${1}"},
	} {
		out.Reset()
		cmd := append([]string{"redirect", "add", "--json"}, args...)
		if err := a.dispatch(cmd); err != nil {
			t.Fatalf("%v: %v", args, err)
		}
		var result map[string]any
		if err := decodeJSON(out.Bytes(), &result); err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			ref = stringValue(result["ref"])
		}
		if !strings.HasPrefix(ref, "cf_redirect_") || result["ref"] != ref || result["name"] != name ||
			result["enabled"] != true || result["preserve_query_string"] != true ||
			result["action"] != []string{"planned", "created", "unchanged"}[min(i, 2)] || len(f.zoneAPI.writes()) != min(i, 1) {
			t.Fatalf("%v: %s writes=%v", args, out, f.zoneAPI.writes())
		}
	}
	rule := cacheTestBodyMap(t, cacheRules(f.ruleset)[0])
	from, _, preserve := redirectAction(rule)
	target := cacheTestBodyMap(t, from["target_url"])
	if rule["description"] != name || rule["expression"] != `lower(http.host) eq "example.com"` ||
		len(target) != 1 || target["expression"] != `concat("https://www.example.com", http.request.uri.path)` ||
		!preserve || stringValue(from["status_code"]) != "301" {
		t.Fatalf("unexpected rule on the wire: %s", jsonString(rule))
	}
	hop := redirectRuleHop(parseRedirectMatch(stringValue(rule["expression"])), rule)
	for _, path := range []string{"/", "/foo?bar=two", "/A%2FB/path/?q=1&q=2&next=%2Ffoo"} {
		for _, scheme := range []string{"http", "https"} {
			in := scheme + "://example.com" + path
			want := "https://www.example.com" + path
			if !hop.match.matches(in) || hop.match.matches(want) || hop.next(in, 0) != want {
				t.Fatalf("wrong forwarding for %s: %s", in, hop.next(in, 0))
			}
		}
	}
	out.Reset()
	if err := a.dispatch([]string{"redirect", "list", "example.com"}); err != nil || !strings.Contains(out.String(), name) || !strings.Contains(out.String(), ref) {
		t.Fatalf("list: %v, %s", err, out)
	}
	if strings.Count(out.String(), "https://www.example.com/*") != 1 {
		t.Fatalf("generated name should show the route once: %s", out)
	}
}

func TestRedirectWildcardRules(t *testing.T) {
	for _, tc := range []struct {
		source, dest, in, out, exclude, expr string
		options                              []string
	}{
		{"example.com/old/*", "https://example.com/new/${1}", "https://example.com/OLD/a/b?x=1", "https://example.com/new/a/b?x=1", "https://example.com/older/a",
			`wildcard_replace(http.request.uri.path, "/old/*", "https://example.com/new/${1}")`, nil},
		{"https://example.com/*/posts/*", "blog.example.com/${2}/${1}", "https://example.com/en/posts/one/two?x=1", "https://blog.example.com/one/two/en?x=1", "http://example.com/en/posts/x",
			`wildcard_replace(http.request.uri.path, "/*/posts/*", "https://blog.example.com/${2}/${1}")`, nil},
		{"http://example.com/old/*", "example.net/new/*", "http://example.com/old/a%2Fb?bar=two", "https://example.net/new/a%2Fb", "https://example.com/old/a",
			`wildcard_replace(http.request.uri.path, "/old/*", "https://example.net/new/${1}")`, []string{"--no-preserve-query-string"}},
		{"*.example.com", "example.com", "https://blog.example.com/foo?bar=two", "https://example.com/foo?bar=two", "https://example.com/foo",
			`concat("https://example.com", http.request.uri.path)`, []string{"--wildcard"}},
		{"https://example.com/", "https://www.example.com/", "https://example.com/a?bar=two", "https://www.example.com/a?bar=two", "http://example.com/a",
			`concat("https://www.example.com", http.request.uri.path)`, []string{"--preserve-path"}},
		{"example.com/files/*", "example.net/docs?fixed=1", "http://example.com/files/test?x=2", "https://example.net/docs?fixed=1", "https://example.com/other", "", nil},
		{"example.com/files/*", "example.net/docs?fixed=1", "http://example.com/files/test?x=2", "https://example.net/docs?x=2", "https://www.example.com/files/test", "", []string{"--preserve-query-string"}},
	} {
		t.Run(tc.source, func(t *testing.T) {
			a, out, f := newRedirectFixture(t, zoneRateTestZoneID)
			args := append([]string{"redirect", "add", tc.source, tc.dest, "308", "--name=Move content", "--disabled"}, tc.options...)
			for range 2 {
				if err := a.dispatch(args); err != nil {
					t.Fatal(err)
				}
			}
			if len(f.zoneAPI.writes()) != 1 || !strings.Contains(out.String(), "unchanged") {
				t.Fatalf("not idempotent: %s", out)
			}
			rule := cacheTestBodyMap(t, cacheRules(f.ruleset)[1])
			from, _, _ := redirectAction(rule)
			target := cacheTestBodyMap(t, from["target_url"])
			if rule["description"] != "Move content" || rule["enabled"] != false || len(target) != 1 || stringValue(target["expression"]) != tc.expr {
				t.Fatalf("unexpected rule: %s", jsonString(rule))
			}
			hop := redirectRuleHop(parseRedirectMatch(stringValue(rule["expression"])), rule)
			if !hop.match.matches(tc.in) || hop.match.matches(tc.exclude) || hop.next(tc.in, 0) != tc.out {
				t.Errorf("%s -> %s, want %s, should exclude %s: %v", tc.in, hop.next(tc.in, 0), tc.out, tc.exclude, rule)
			}
		})
	}
}

func TestRedirectPatternErrorsAreLocal(t *testing.T) {
	for _, args := range [][]string{
		{"https://example.com/foo", "https://example.net/${1}", "301"},
		{"https://example.com/foo", "https://example.net/*", "301"},
		{"example.com", "www.example.com", "temporary"},
		{"@", "www"}, {"example.com", "@", "@"}, {"example.com", "@", "www", "--zone", "example.com"},
		{"example.com", "@", "www", "--name", " "}, {"example.com", "@", "www", "--name", "--disabled"},
		{"example.com", "@", "www", "--name=x", "--name=y"}, {"example.com", "@", "www", "--name", "x\nz"},
		{"example.com", "@", "www", "--preserve-query-string", "--no-preserve-query-string"},
		{"example.com", "other.net", "www"}, {"example.com", "@", "www", "305"},
		{"*.example.com", "www.example.com"}, {"example.com/old/*", "example.com/old/new/${1}"},
		{"example.com/old/*", "example.com/old/*"}, {"example.com/old/**", "example.net"},
		{"example.com/a/*", "example.com/${2}"}, {"example.com/a/*", "example.com/${0}"},
		{"example.com/*", "example.com/${1}/*"}, {"example.com/*", "example.net/${9}"},
		{"example.com/*", "example.net/?id=${1}"}, {"example.com/*", "https://${1}.example.net/"},
		{"example.com/*", "javascript:alert(1)"}, {"example.com/*", "https://user:pass@example.net/a"},
		{"example.com/*", "www.example.com", "--prefix"}, {"example.com/*?key=1", "example.net"},
		{"example.com/*", "www.example.com/path", "--preserve-path"}, {"example.com/../*", "example.net"},
		{"*.example.com:8443", "example.net"}, {"foo.*.example.com", "example.net"},
	} {
		a, _, f := newRedirectFixture(t, zoneRateTestZoneID)
		if err := a.dispatch(append([]string{"redirect", "add"}, args...)); err == nil || len(f.zoneAPI.requests) != 0 {
			t.Errorf("expected local rejection for %q, got %v and %d requests", args, err, len(f.zoneAPI.requests))
		}
	}
}

func TestRedirectSubdomainShorthand(t *testing.T) {
	a, out, f := newRedirectFixture(t, zoneRateTestZoneID)
	if err := a.dispatch([]string{"redirect", "add", "example.com", "*", "@"}); err != nil {
		t.Fatal(err)
	}
	if err := a.dispatch([]string{"redirect", "add", "*.example.com", "example.com"}); err != nil || !strings.Contains(out.String(), "unchanged") || len(f.zoneAPI.writes()) != 1 {
		t.Fatalf("expected the same subdomain rule: %v, %s", err, out)
	}
}

func TestRedirectRecognizesDashboardReverseRule(t *testing.T) {
	for _, expr := range []string{
		`concat("https://example.com",http.request.uri.path)`,
		`concat("https://", "example.com", http.request.uri.path)`,
	} {
		a, _, f := newRedirectFixture(t, zoneRateTestZoneID)
		rule := cacheTestBodyMap(t, cacheRules(f.ruleset)[0])
		rule["expression"] = `(http.host eq "www.example.com")`
		from, _, _ := redirectAction(rule)
		from["target_url"] = map[string]any{"expression": expr}
		err := a.dispatch([]string{"redirect", "add", "example.com", "@", "www"})
		if err == nil || !strings.Contains(err.Error(), "loop") || len(f.zoneAPI.writes()) != 0 {
			t.Fatalf("missed dashboard loop %q: err=%v, writes=%v", expr, err, f.zoneAPI.writes())
		}
	}
}

func TestRedirectNameConflictsAndHostLoops(t *testing.T) {
	a, out, f := newRedirectFixture(t, zoneRateTestZoneID)
	a.env.values["CF_ZONE_ID"] = zoneRateTestZoneID
	if err := a.dispatch([]string{"redirect", "add", "@", "www", "--name", "Main site"}); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"www", "@"}, {"www", "@", "--dry-run"},
		{"https://www.example.com/login", "https://example.com/login", "301"},
		{"@", "www", "--name=Other name"}, {"@", "www", "--disabled"}, {"@", "www", "--no-preserve-query-string"},
		{"old", "www", "--name", "Main site"},
	} {
		if err := a.dispatch(append([]string{"redirect", "add"}, args...)); err == nil || len(f.zoneAPI.writes()) != 1 {
			t.Errorf("unexpected add for %q: err=%v, writes=%v", args, err, f.zoneAPI.writes())
		}
	}
	out.Reset()
	if err := a.dispatch([]string{"redirect", "add", "@", "www", "--json"}); err != nil || !strings.Contains(out.String(), "Main site") || !strings.Contains(out.String(), "unchanged") {
		t.Errorf("repeat should preserve existing name: %v %s", err, out)
	}
	if err := a.dispatch([]string{"redirect", "add", "https://example.com/page", "https://other.net/done", "301", "--dry-run"}); err != nil || !strings.Contains(a.err.(*bytes.Buffer).String(), "first match") {
		t.Errorf("missing shadow warning: %v, %v", err, a.err)
	}
}
