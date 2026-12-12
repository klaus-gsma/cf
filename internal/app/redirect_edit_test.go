package app

import (
	"maps"
	"strings"
	"testing"
)

func TestRedirectEditPreviewApplyRepeat(t *testing.T) {
	a, out, f := managedRedirectFixture(t)
	first := jsonString(cacheRules(f.ruleset)[0])
	original := cacheTestBodyMap(t, cacheRules(f.ruleset)[1])
	before := jsonString(original)
	const target = "https://shop.example.net/home?campaign=test"
	cmd := []string{"redirect", "update", "example.com", "apex", "--destination", target, "--status-code=302", "--no-preserve-query-string", "--json"}
	var preview any
	for _, action := range []string{"planned", "updated", "unchanged"} {
		args := cmd
		if action == "planned" {
			args = append(cmd, "--dry-run")
		}
		out.Reset()
		if err := a.dispatch(args); err != nil {
			t.Fatal(err)
		}
		var report map[string]any
		if err := decodeJSON(out.Bytes(), &report); err != nil || report["action"] != action || report["new_destination"] != target ||
			stringValue(report["new_status_code"]) != "302" || report["new_preserve_query_string"] != false {
			t.Fatalf("expected %s and new settings, got %s %v", action, out, err)
		}
		if action == "planned" {
			preview = cacheTestBodyMap(t, report["request"])["body"]
			if len(f.zoneAPI.writes()) != 0 || jsonString(cacheRules(f.ruleset)[1]) != before || report["preserve_query_string"] != true {
				t.Fatalf("preview lost original settings: %s", out)
			}
			continue
		}
		if len(f.zoneAPI.writes()) != 1 || action == "unchanged" && report["request"] != nil {
			t.Fatalf("unexpected writes after %s: %v", action, f.zoneAPI.writes())
		}
		if body, err := decodeAny(f.zoneAPI.writes()[0].Body); err != nil || !jsonEqual(body, preview) {
			t.Fatalf("preview differed from request: %v, %v", err, body)
		}
		saved := cacheTestBodyMap(t, cacheRules(f.ruleset)[1])
		if jsonString(cacheRules(f.ruleset)[0]) != first || saved["id"] != original["id"] || saved["expression"] != original["expression"] ||
			saved["ref"] != "apex" || saved["description"] != "Apex to www" || saved["enabled"] != false {
			t.Fatalf("changed unrelated settings: %v", saved)
		}
	}
}

func TestRedirectEditKeepsCustomExpressionAndDefaults(t *testing.T) {
	a, out, f := managedRedirectFixture(t)
	r := cacheTestBodyMap(t, cacheRules(f.ruleset)[1])
	from, _, _ := redirectAction(r)
	const target = "concat(\"https://www.example.com\", http.request.uri.path)"
	delete(from, "preserve_query_string")
	delete(from, "status_code")
	cmd := []string{"redirect", "update", "apex", "--zone", "example.com"}
	if err := a.dispatch(append(cmd, "--status-code", "301", "--no-preserve-query-string")); err != nil || len(f.zoneAPI.writes()) != 0 {
		t.Fatalf("unexpected update for default settings: %v", err)
	}
	out.Reset()
	if err := a.dispatch(append(cmd, "--preserve-query-string")); err != nil {
		t.Fatal(err)
	}
	saved := cacheTestBodyMap(t, cacheRules(f.ruleset)[1])
	from, _, preserve := redirectAction(saved)
	if !preserve || from["status_code"] != nil || cacheTestBodyMap(t, from["target_url"])["expression"] != target || saved["expression"] != r["expression"] || !strings.Contains(out.String(), "keep query") {
		t.Fatalf("query change failed: %v %s", saved, out)
	}
}

func TestRedirectEditUpdatesGeneratedNameAndAction(t *testing.T) {
	for _, tc := range []struct {
		args, flags       []string
		name, destination string
	}{
		{[]string{"example.com", "--template", "subdomains-to-apex", "--subdomain", "blog"},
			[]string{"--status-code", "307", "--add-subdomain", "docs", "--destination", "home"},
			"307: blog.example.com/*, docs.example.com/* -> https://home.example.com/*", "https://home.example.com/*"},
		{[]string{"example.com/old/*", "https://example.com/archive/${1}"},
			[]string{"--destination", "https://example.com/new/*", "--status-code=308"},
			"308: example.com/old/* -> https://example.com/new/${1}", "https://example.com/new/${1}"},
		{[]string{"https://example.com/a", "https://example.net/b", "308", "--preserve-query-string"},
			[]string{"--destination=https://example.net/d", "--status-code=301"},
			"301: https://example.com/a -> https://example.net/d", "https://example.net/d"},
	} {
		a, _, f := managedRedirectFixture(t)
		o, err := parseRedirectAdd(tc.args)
		if err != nil {
			t.Fatal(err)
		}
		if o.pattern {
			if err := o.buildPattern("example.com"); err != nil {
				t.Fatal(err)
			}
		}
		rule := cacheTestBodyMap(t, cacheRules(f.ruleset)[1])
		maps.Copy(rule, o.rule())
		cmd := append([]string{"redirect", "update", "example.com", o.ref()}, tc.flags...)
		if err := a.dispatch(cmd); err != nil {
			t.Fatal(err)
		}
		saved := cacheTestBodyMap(t, cacheRules(f.ruleset)[1])
		_, target := redirectSummaryURLs(saved)
		_, _, preserve := redirectAction(saved)
		if target != tc.destination || saved["description"] != tc.name || saved["ref"] != o.ref() || !preserve {
			t.Errorf("unexpected changes for %v: %v", tc.flags, saved)
		}
	}
}

func TestRedirectEditRejectsBadFlagsTargetsAndLoops(t *testing.T) {
	cmd := []string{"redirect", "update", "example.com", "apex"}
	for _, flags := range [][]string{
		{"--status-code", "300"}, {"--status-code=301", "--status-code=302"}, {"--status-code", "-n"},
		{"--destination", "--dry-run"}, {"--destination="}, {"--destination", "ftp://bad.example.com"},
		{"--destination", "www", "--destination", "@"}, {"--destination", "https://user:password@example.com/"},
		{"--preserve-query-string", "--no-preserve-query-string"}, {"--preserve-query-string=false"},
	} {
		a, _, f := managedRedirectFixture(t)
		if err := a.dispatch(append(cmd, flags...)); err == nil || len(f.zoneAPI.requests) != 0 {
			t.Errorf("expected local failure for %v: %v", flags, err)
		}
	}
	for _, target := range []string{"blog", "https://example.net/new/${2}"} {
		a, _, f := redirectUpdateFixture(t, redirectHostTerm("blog.example.com"))
		if err := a.dispatch(append(cmd, "--destination", target)); err == nil || len(f.zoneAPI.writes()) != 0 {
			t.Errorf("expected failure for %s: %v", target, err)
		}
	}
}
