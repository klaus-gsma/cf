package app

import (
	"bytes"
	"fmt"
	"strings"
	"testing"
)

func TestRedirectSelectedSubdomains(t *testing.T) {
	a, out, f := newRedirectFixture(t, zoneRateTestZoneID)
	args := []string{"redirect", "add", "example.com", "--template", "subdomains-to-apex", "--subdomains", "www, blog, *.old,preview-*", "--json"}
	const expression = `http.host wildcard "*.old.example.com" or lower(http.host) eq "blog.example.com" or http.host wildcard "preview-*.example.com" or lower(http.host) eq "www.example.com"`
	if err := a.dispatch(append(args, "--dry-run")); err != nil {
		t.Fatal(err)
	}
	var plan map[string]any
	if err := decodeJSON(out.Bytes(), &plan); err != nil || plan["match_expression"] != expression || len(f.zoneAPI.writes()) != 0 {
		t.Fatalf("unexpected preview: %v, %s", err, out)
	}
	if err := a.dispatch(args); err != nil {
		t.Fatal(err)
	}
	if len(f.zoneAPI.writes()) != 1 || len(cacheRules(f.ruleset)) != 2 {
		t.Fatalf("expected a single appended rule, got %v", f.zoneAPI.writes())
	}
	rule := cacheTestBodyMap(t, cacheRules(f.ruleset)[1])
	if rule["expression"] != expression || rule["description"] != plan["name"] || rule["ref"] != plan["ref"] {
		t.Fatalf("write differs from preview: %v", rule)
	}
	hop := redirectRuleHop(parseRedirectMatch(expression), rule)
	for _, host := range []string{"www.example.com", "BLOG.example.com", "preview-123.example.com", "news.old.example.com", "deep.news.old.example.com"} {
		for _, scheme := range []string{"http", "https"} {
			request := scheme + "://" + host + "/foo?bar=two"
			if !hop.match.matches(request) || hop.next(request, 0) != "https://example.com/foo?bar=two" {
				t.Errorf("missed redirect for %s: %s", request, hop.next(request, 0))
			}
		}
	}
	for _, host := range []string{"example.com", "old.example.com", "api.example.com", "www2.example.com", "a.blog.example.com", "blog.example.com.evil.test", "preview-abc.other.test"} {
		if hop.match.matches("https://" + host + "/") {
			t.Errorf("unexpected match for %s", host)
		}
	}
	out.Reset()
	if err := a.dispatch([]string{"redirect", "add", "--zone", zoneRateTestZoneID, "--subdomains=Blog.Example.com.,PREVIEW-*", "--template=subdomains-to-apex", "--subdomains", "*.old.example.com,www,www.example.com"}); err != nil || !strings.Contains(out.String(), "unchanged") || len(f.zoneAPI.writes()) != 1 {
		t.Fatalf("repeated, reordered flags must identify the original rule: %v, %s", err, out)
	}
	out.Reset()
	if err := a.dispatch([]string{"redirect", "get", "example.com", stringValue(rule["ref"])}); err != nil || !strings.Contains(out.String(), "blog.example.com/*") || !strings.Contains(out.String(), "*.old.example.com/*") {
		t.Fatalf("unable to display grouped source: %v, %s", err, out)
	}
}

func TestRedirectSubdomainSelectionHasStableIdentity(t *testing.T) {
	for _, tc := range []struct{ list, source string }{
		{"www,www.example.com", "www"},
		{"*.old", "*.old.example.com"},
		{"*", "*"},
	} {
		a, out, f := newRedirectFixture(t, zoneRateTestZoneID)
		a.env.values["CF_ZONE_ID"] = zoneRateTestZoneID
		if err := a.dispatch([]string{"redirect", "add", "*", "to", "@", "--subdomains", tc.list, "308", "--name", "Selected", "--disabled", "--no-preserve-query-string"}); err != nil {
			t.Fatal(err)
		}
		out.Reset()
		if err := a.dispatch([]string{"redirect", "add", tc.source, "@", "308", "--disabled", "--no-preserve-query-string"}); err != nil || !strings.Contains(out.String(), "unchanged") || !strings.Contains(out.String(), "Selected") || len(f.zoneAPI.writes()) != 1 {
			t.Errorf("%s did not resolve to the standard single-host rule: %v, %s", tc.list, err, out)
		}
	}
}

func TestRedirectRepeatableSubdomain(t *testing.T) {
	a, out, f := newRedirectFixture(t, zoneRateTestZoneID)
	base := []string{"redirect", "add", "example.com", "--template", "subdomains-to-apex", "--dry-run", "--json"}
	if err := a.dispatch(append(base, "--subdomains", "blog,www,*.old")); err != nil {
		t.Fatal(err)
	}
	want := out.String()
	for _, flags := range [][]string{
		{"--subdomain", "www", "--subdomain=*.old", "--subdomain", "blog"},
		{"--subdomain=Blog.Example.com.", "--subdomains", "www,*.old", "--subdomain", "WWW"},
	} {
		out.Reset()
		if err := a.dispatch(append(base, flags...)); err != nil || out.String() != want || len(f.zoneAPI.writes()) != 0 {
			t.Errorf("expected the same preview for %v: %v, got %s, want %s", flags, err, out, want)
		}
	}
}

func TestRedirectRejectsInvalidSubdomainSelection(t *testing.T) {
	for _, list := range []string{
		"", " ", "www,", ",blog", "mail, ,www", "www,,blog", "@", "EXAMPLE.COM.", "blog,example.com",
		"other.test", "*.other.test", "x.example.com.evil.test", "https://old.example.com", "www:80",
		"blog/path", "blog.?", "*..old", "**.old", "x**", "www..", "www,*.example.com", "*,www", "bad name",
		"foo\" or true", "*\\bad", strings.Repeat("a", 64),
	} {
		a, _, f := newRedirectFixture(t, zoneRateTestZoneID)
		if err := a.dispatch([]string{"redirect", "add", "example.com", "--template", "subdomains-to-apex", "--subdomains=" + list}); err == nil || len(f.zoneAPI.requests) != 0 {
			t.Errorf("expected local rejection for %q: %v, requests=%v", list, err, f.zoneAPI.requests)
		}
	}
	for _, args := range [][]string{
		{"example.com", "--template", "www-to-apex", "--subdomain", "blog"},
		{"example.com", "--template=subdomains-to-apex", "--subdomain", "www,blog"},
		{"example.com", "--template=subdomains-to-apex", "--subdomain", "www", "--subdomain", "--dry-run"},
		{"example.com", "--template=subdomains-to-apex", "--subdomains", "www", "--subdomain="},
		{"example.com", "--template=subdomains-to-apex", "--subdomain=*", "--subdomains", "blog,www"},
		{"example.com", "--template=subdomains-to-apex", "--subdomain", "www", "--subdomain=*.other.test"},
		{"example.com", "--template", "apex-to-www", "--subdomains", "blog"},
		{"example.com", "www", "@", "--subdomains=blog"},
		{"example.com", "--template=subdomains-to-apex", "--subdomains", "--dry-run"},
		{"example.com", "--template=subdomains-to-apex", "--subdomains=www", "--subdomains="},
		{"example.com", "--template", "apex-https"},
		{"example.com", "--template", "www-https"},
	} {
		a, _, f := newRedirectFixture(t, zoneRateTestZoneID)
		if err := a.dispatch(append([]string{"redirect", "add"}, args...)); err == nil || len(f.zoneAPI.requests) != 0 {
			t.Errorf("expected local rejection for %q: %v, requests=%v", args, err, f.zoneAPI.requests)
		}
	}
	var hosts []string
	for i := 0; i < 150; i++ {
		hosts = append(hosts, fmt.Sprintf("host-%d", i))
	}
	a, _, f := newRedirectFixture(t, zoneRateTestZoneID)
	err := a.dispatch([]string{"redirect", "add", "example.com", "--template=subdomains-to-apex", "--subdomains", strings.Join(hosts, ",")})
	if err == nil || !strings.Contains(err.Error(), "4096") || len(f.zoneAPI.requests) != 0 {
		t.Fatalf("expected expression size error: %v", err)
	}
}

func TestRedirectSubdomainOrderAndLoops(t *testing.T) {
	a, _, f := newRedirectFixture(t, zoneRateTestZoneID)
	if err := a.dispatch([]string{"redirect", "add", "example.com", "--template", "subdomains-to-apex", "--subdomains", "blog,*.old"}); err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{"blog", "news.old.example.com"} {
		err := a.dispatch([]string{"redirect", "add", "example.com", "@", target})
		if err == nil || !strings.Contains(err.Error(), "loop") || len(f.zoneAPI.writes()) != 1 {
			t.Errorf("missed reverse loop for %s: %v", target, err)
		}
	}
	for _, tc := range []struct {
		list     string
		shadowed bool
	}{{"news.old.example.com,blog", true}, {"blog,shop", false}} {
		stderr := a.err.(*bytes.Buffer)
		stderr.Reset()
		if err := a.dispatch([]string{"redirect", "add", "example.com", "--template", "subdomains-to-apex", "--subdomains", tc.list, "-n"}); err != nil || strings.Contains(stderr.String(), "first match") != tc.shadowed {
			t.Errorf("coverage for %s: %v, %s", tc.list, err, stderr)
		}
	}
	if err := a.dispatch([]string{"redirect", "add", "example.com", "@", "www"}); err != nil {
		t.Fatalf("nonmatching www rule: %v", err)
	}
	err := a.dispatch([]string{"redirect", "add", "example.com", "--template", "subdomains-to-apex", "--subdomains", "api,www"})
	if err == nil || !strings.Contains(err.Error(), "loop") || len(f.zoneAPI.writes()) != 2 {
		t.Fatalf("missed loop from second host: %v", err)
	}
}
