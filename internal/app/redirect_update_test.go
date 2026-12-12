package app

import (
	"bytes"
	"fmt"
	"maps"
	"net/http"
	"strings"
	"testing"
)

func redirectUpdateFixture(t *testing.T, expression string) (*App, *bytes.Buffer, *redirectFixture) {
	t.Helper()
	a, out, f := managedRedirectFixture(t)
	rule := cacheTestBodyMap(t, cacheRules(f.ruleset)[1])
	rule["description"], rule["expression"], rule["enabled"] = "Aliases", expression, true
	from, _, _ := redirectAction(rule)
	from["target_url"] = map[string]any{"expression": `concat("https://example.com", http.request.uri.path)`}
	return a, out, f
}

func TestRedirectUpdateSubdomainsInPlace(t *testing.T) {
	a, out, f := managedRedirectFixture(t)
	a.env.values["CF_ZONE_ID"] = zoneRateTestZoneID
	rules := cacheRules(f.ruleset)
	first := jsonString(rules[0])
	rule := cacheTestBodyMap(t, rules[1])
	rule["description"] = "Retired sites"
	rule["expression"] = `http.host wildcard "*.old.example.com" or lower(http.host) eq "blog.example.com" or lower(http.host) eq "shop.example.com" or lower(http.host) eq "www.example.com"`
	from, _, _ := redirectAction(rule)
	from["target_url"] = map[string]any{"expression": `concat("https://example.com", http.request.uri.path)`}
	before := jsonString(rule)
	flags := []string{"--remove-subdomains", "blog,*.old", "--add-subdomain", "docs", "--remove-subdomain=WWW",
		"--add-subdomains=Docs.Example.com.,preview-*", "--add-subdomain", "docs", "--json"}
	run := func(action string, writes int, args ...string) map[string]any {
		t.Helper()
		out.Reset()
		cmd := append([]string{"redirect", "update"}, args...)
		if err := a.dispatch(append(cmd, flags...)); err != nil {
			t.Fatal(err)
		}
		var result map[string]any
		if err := decodeJSON(out.Bytes(), &result); err != nil || result["action"] != action || result["rule_id"] != cacheTestBetaID || len(f.zoneAPI.writes()) != writes {
			t.Fatalf("expected %s and %d writes: %v, output=%s writes=%v", action, writes, err, out, f.zoneAPI.writes())
		}
		return result
	}
	plan := run("planned", 0, "example.com", "Retired sites", "--dry-run")
	patch := cacheTestBodyMap(t, plan["request"])
	path := "/zones/" + zoneRateTestZoneID + "/rulesets/" + cacheTestRulesetID + "/rules/" + cacheTestBetaID
	if patch["method"] != http.MethodPatch || patch["path"] != path || jsonString(rules[1]) != before {
		t.Fatalf("unexpected preview: %v, rules=%v", plan, rules)
	}
	run("updated", 1, cacheTestBetaID, "--zone=example.com")
	write := f.zoneAPI.writes()[0]
	if body, err := decodeAny(write.Body); err != nil || write.Method != http.MethodPatch || write.URL != cloudflareAPIBase+path || !jsonEqual(body, patch["body"]) {
		t.Fatalf("write differs from preview: %v, %s vs %v", err, write.Body, patch)
	}
	const expression = `lower(http.host) eq "docs.example.com" or http.host wildcard "preview-*.example.com" or lower(http.host) eq "shop.example.com"`
	saved := cacheTestBodyMap(t, cacheRules(f.ruleset)[1])
	if len(cacheRules(f.ruleset)) != 2 || jsonString(cacheRules(f.ruleset)[0]) != first || saved["id"] != cacheTestBetaID ||
		saved["expression"] != expression || saved["description"] != "Retired sites" || saved["ref"] != "apex" || saved["enabled"] != false ||
		saved["action"] != "redirect" || jsonString(saved["action_parameters"]) != jsonString(rule["action_parameters"]) {
		t.Fatalf("expected only the selected expression to change: %v", f.ruleset)
	}
	if result := run("unchanged", 1, "apex"); result["request"] != nil {
		t.Fatalf("unexpected repeat request: %v", result)
	}
}

func TestRedirectUpdateSubdomainsGeneratedNameAndDefaults(t *testing.T) {
	a, out, f := managedRedirectFixture(t)
	o, err := parseRedirectAdd([]string{"example.com", "--template", "subdomains-to-apex", "--subdomain", "blog", "--no-preserve-query-string"})
	if err != nil {
		t.Fatal(err)
	}
	if err := o.buildPattern("example.com"); err != nil {
		t.Fatal(err)
	}
	rule := cacheTestBodyMap(t, cacheRules(f.ruleset)[1])
	maps.Copy(rule, o.rule())
	// Cloudflare can omit the enabled, HTTP 301 and drop-query defaults.
	delete(rule, "enabled")
	from, _, _ := redirectAction(rule)
	delete(from, "status_code")
	delete(from, "preserve_query_string")
	if err := a.dispatch([]string{"redirect", "update", "example.com", o.ref(), "--add-subdomain", "docs"}); err != nil {
		t.Fatal(err)
	}
	saved := cacheTestBodyMap(t, cacheRules(f.ruleset)[1])
	const name = "301: blog.example.com/*, docs.example.com/* -> https://example.com/*"
	if saved["description"] != name || saved["ref"] != o.ref() || saved["id"] != cacheTestBetaID || saved["enabled"] == false || !o.sameAction(saved) {
		t.Fatalf("unexpected name, identity or defaults after edit: %v", saved)
	}
	out.Reset()
	args := []string{"redirect", "add", "example.com", "--template", "subdomains-to-apex", "--subdomains", "docs,blog", "--no-preserve-query-string"}
	if err := a.dispatch(args); err != nil || !strings.Contains(out.String(), "unchanged") || !strings.Contains(out.String(), cacheTestBetaID) || len(f.zoneAPI.writes()) != 1 {
		t.Fatalf("add should reuse the updated redirect: %v, %s", err, out)
	}
}

func TestRedirectUpdateAllSubdomains(t *testing.T) {
	const all = `http.host wildcard "*.example.com"`
	const except = all + ` and not lower(http.host) in {"api.example.com" "shop.example.com"}`
	a, out, f := redirectUpdateFixture(t, all)
	update := func(want string, writes int, flags ...string) {
		t.Helper()
		out.Reset()
		cmd := append([]string{"redirect", "update", "example.com", "Aliases"}, flags...)
		if err := a.dispatch(cmd); err != nil {
			t.Fatal(err)
		}
		rule := cacheTestBodyMap(t, cacheRules(f.ruleset)[1])
		if rule["expression"] != want || len(f.zoneAPI.writes()) != writes || rule["ref"] != "apex" {
			t.Fatalf("after %v: %v, writes=%v", flags, rule, f.zoneAPI.writes())
		}
	}
	update(all, 0, "--add-subdomain", "www")
	update(all, 0, "--remove-subdomains", "shop,api", "-n")
	if !strings.Contains(out.String(), "New source: *.example.com/* except api.example.com, shop.example.com") {
		t.Fatalf("missing preview: %s", out)
	}
	update(except, 1, "--remove-subdomain", "Shop", "--remove-subdomain=api.example.com")
	update(except, 1, "--remove-subdomains", "api,shop")
	out.Reset()
	if err := a.dispatch([]string{"redirect", "get", "example.com", "Aliases"}); err != nil || !strings.Contains(out.String(), "except api.example.com, shop.example.com") {
		t.Fatalf("missing exceptions: %v, %s", err, out)
	}
	match := parseRedirectMatch(except)
	full := parseRedirectMatch(all)
	if match.expression() != except || match.covers(full) || !full.covers(match) ||
		match.matches("https://API.example.com/foo") || match.matches("http://shop.example.com/") ||
		match.matches("https://example.com/") || !match.matches("https://v2.api.example.com/path?q=1") {
		t.Fatalf("incorrect exclusion semantics: %s", match.expression())
	}
	update(all+` and not lower(http.host) in {"shop.example.com"}`, 2, "--add-subdomain=API")
	update(all, 3, "--add-subdomain", "shop")
	update(`lower(http.host) eq "www.example.com"`, 4, "--remove-subdomain", "*", "--add-subdomain", "www")
}

func TestRedirectUpdateMixedWildcards(t *testing.T) {
	const group = `http.host wildcard "*.old.example.com" or lower(http.host) eq "www.example.com"`
	a, _, f := redirectUpdateFixture(t, group)
	cmd := []string{"redirect", "update", "example.com", "Aliases"}
	if err := a.dispatch(append(cmd, "--remove-subdomain", "news.old.example.com")); err != nil {
		t.Fatal(err)
	}
	want := "(" + group + `) and not lower(http.host) in {"news.old.example.com"}`
	rule := cacheTestBodyMap(t, cacheRules(f.ruleset)[1])
	match := parseRedirectMatch(stringValue(rule["expression"]))
	if match.expression() != want || match.matches("https://news.old.example.com/") ||
		!match.matches("https://archive.old.example.com/") || !match.matches("http://www.example.com/") {
		t.Fatalf("incorrect grouping: %v", rule)
	}
	if err := a.dispatch(append(cmd, "--remove-subdomain", "*.old")); err != nil {
		t.Fatal(err)
	}
	if got := cacheTestBodyMap(t, cacheRules(f.ruleset)[1])["expression"]; got != `lower(http.host) eq "www.example.com"` {
		t.Fatalf("stale exception after removing wildcard: %v", got)
	}
}

func TestRedirectUpdateRejectsInvalidFlags(t *testing.T) {
	for _, flags := range [][]string{
		{}, {"--add-subdomain", "--dry-run"}, {"--remove-subdomains=www,"},
		{"--add-subdomain", "a,b"}, {"--remove-subdomain="}, {"--subdomain", "www"},
		{"--remove-subdomain", "@"}, {"--add-subdomain", "example.com"},
		{"--add-subdomain=*.other.test"}, {"--remove-subdomain", "**.old"},
		{"--add-subdomains", "blog,www", "--remove-subdomain=Blog.Example.com."},
	} {
		a, _, f := managedRedirectFixture(t)
		cmd := append([]string{"redirect", "update", "example.com", "apex"}, flags...)
		if err := a.dispatch(cmd); err == nil || len(f.zoneAPI.requests) != 0 {
			t.Errorf("expected local rejection for %v: %v, requests=%v", flags, err, f.zoneAPI.requests)
		}
	}
}

func TestRedirectUpdateRefusesUnsafeChanges(t *testing.T) {
	const blog = `lower(http.host) eq "blog.example.com"`
	const all = `http.host wildcard "*.example.com"`
	var tooMany []string
	for i := 0; i < 200; i++ {
		tooMany = append(tooMany, fmt.Sprintf("long-hostname-%d", i))
	}
	for _, tc := range []struct{ source, flag, value string }{
		{blog, "--remove-subdomain", "blog"},
		{all, "--remove-subdomain", "*"},
		{all, "--remove-subdomains", strings.Join(tooMany, ",")},
		{blog + " and ssl", "--add-subdomain", "shop"},
		{blog + ` and http.request.uri.path wildcard "/old/*"`, "--add-subdomain", "shop"},
		{blog + ` and http.request.method eq "GET"`, "--add-subdomain", "shop"},
		{all + ` and not lower(http.host) in {"admin.example.com"} and ssl`, "--add-subdomain", "shop"},
		{all + ` and not lower(http.host) in {"outside.test"}`, "--add-subdomain", "shop"},
		{blog + ` or lower(http.host) eq "example.com"`, "--add-subdomain", "shop"},
		{`http.host wildcard "*.other.test"`, "--add-subdomain", "shop"},
		{`http.request.full_uri eq "https://blog.example.com/"`, "--add-subdomain", "shop"},
	} {
		a, _, f := redirectUpdateFixture(t, tc.source)
		cmd := []string{"redirect", "update", "example.com", "Aliases", tc.flag, tc.value}
		if err := a.dispatch(cmd); err == nil || len(f.zoneAPI.writes()) != 0 {
			t.Errorf("expected refusal for %s %s: %v", tc.source, tc.flag, err)
		}
	}
	a, _, f := managedRedirectFixture(t)
	cacheTestBodyMap(t, cacheRules(f.ruleset)[1])["expression"] = blog
	if err := a.dispatch([]string{"redirect", "update", "example.com", "apex", "--add-subdomain", "shop"}); err == nil || len(f.zoneAPI.writes()) != 0 {
		t.Errorf("expected refusal for a different target: %v", err)
	}
}

func TestRedirectUpdateChecksOtherRules(t *testing.T) {
	a, _, f := redirectUpdateFixture(t, `http.host wildcard "*.example.com" and not lower(http.host) in {"www.example.com"}`)
	first := cacheTestBodyMap(t, cacheRules(f.ruleset)[0])
	first["expression"] = `lower(http.host) eq "example.com"`
	from, _, _ := redirectAction(first)
	from["target_url"] = map[string]any{"expression": `concat("https://www.example.com", http.request.uri.path)`}
	cmd := []string{"redirect", "update", "example.com", "Aliases", "--add-subdomain", "www"}
	for _, args := range [][]string{append(cmd, "-n"), cmd} {
		if err := a.dispatch(args); err == nil || !strings.Contains(err.Error(), "loop") || len(f.zoneAPI.writes()) != 0 {
			t.Fatalf("expected loop rejection for %v: %v", args, err)
		}
	}
	first["expression"] = `http.host wildcard "*.example.com"`
	if err := a.dispatch(cmd); err == nil || !strings.Contains(err.Error(), cacheTestAlphaID) || len(f.zoneAPI.writes()) != 0 {
		t.Fatalf("expected conflict with existing rule: %v", err)
	}
}

func TestRedirectUpdateDoesNotExposeLaterLoop(t *testing.T) {
	a, _, f := redirectUpdateFixture(t, `http.host wildcard "*.example.com"`)
	for i, pair := range [][2]string{{"blog", "docs"}, {"docs", "blog"}} {
		rule := map[string]any{
			"id": fmt.Sprintf("%032x", i+1), "action": "redirect",
			"expression": redirectHostTerm(pair[0] + ".example.com"),
			"action_parameters": map[string]any{"from_value": map[string]any{
				"target_url": map[string]any{"expression": `concat("https://` + pair[1] + `.example.com", http.request.uri.path)`},
			}},
		}
		f.ruleset["rules"] = append(cacheRules(f.ruleset), rule)
	}
	cmd := []string{"redirect", "update", "example.com", "Aliases", "--remove-subdomain", "blog", "-n"}
	if err := a.dispatch(cmd); err != nil {
		t.Fatalf("docs still redirects to the apex: %v", err)
	}
	if err := a.dispatch(append(cmd, "--remove-subdomain=docs")); err == nil || !strings.Contains(err.Error(), "loop") || len(f.zoneAPI.writes()) != 0 {
		t.Fatalf("expected rejection of exposed blog/docs loop: %v", err)
	}
}

func TestRedirectUpdateSkipsEquivalentSelection(t *testing.T) {
	a, out, f := redirectUpdateFixture(t, `lower(http.host) eq "www.example.com" or lower(http.host) eq "blog.example.com"`)
	err := a.dispatch([]string{"redirect", "update", "example.com", "Aliases", "--add-subdomain=blog", "--remove-subdomain=missing"})
	if err != nil || !strings.Contains(out.String(), "unchanged") || len(f.zoneAPI.writes()) != 0 {
		t.Fatalf("no-op should leave the existing order alone: %v, %s", err, out)
	}
}

func TestRedirectAddAfterSourceReleased(t *testing.T) {
	a, out, f := newRedirectFixture(t, zoneRateTestZoneID)
	old, err := parseRedirectAdd([]string{"example.com", "blog", "@"})
	if err != nil {
		t.Fatal(err)
	}
	if err := old.buildPattern("example.com"); err != nil {
		t.Fatal(err)
	}
	// The first redirect formerly matched blog and still owns its ref.
	rule := old.rule()
	rule["id"], rule["expression"], rule["description"] = cacheTestAlphaID, redirectHostTerm("docs.example.com"), "Docs"
	f.ruleset["rules"] = []any{rule}
	args := []string{"redirect", "add", "example.com", "blog", "@", "--json"}
	var ref string
	for _, action := range []string{"planned", "created", "unchanged"} {
		out.Reset()
		cmd := args
		if action == "planned" {
			cmd = append(cmd, "--dry-run")
		}
		if err := a.dispatch(cmd); err != nil {
			t.Fatal(err)
		}
		var report map[string]any
		if err := decodeJSON(out.Bytes(), &report); err != nil || report["action"] != action {
			t.Fatalf("expected %s: %v, %s", action, err, out)
		}
		if action == "planned" {
			ref = stringValue(report["ref"])
		}
		if ref == "" || ref == old.ref() || ref != report["ref"] {
			t.Fatalf("expected a new stable ref: %s", out)
		}
	}
	if len(f.zoneAPI.writes()) != 1 || rule["ref"] != old.ref() {
		t.Fatalf("unexpected write or original ref change: %v", f.zoneAPI.writes())
	}
}
