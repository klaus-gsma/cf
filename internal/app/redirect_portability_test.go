package app

import (
	"bytes"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func transferRule(t *testing.T, id string, args ...string) map[string]any {
	t.Helper()
	o, err := parseRedirectAdd(args)
	if err != nil {
		t.Fatal(err)
	}
	if o.pattern {
		if err := o.buildPattern("example.com"); err != nil {
			t.Fatal(err)
		}
	}
	body := o.rule()
	body["id"], body["version"] = id, "12"
	return body
}

func TestRedirectPortabilityExportRoundTrip(t *testing.T) {
	a, out, f := managedRedirectFixture(t)
	path := filepath.Join(t.TempDir(), "rules.json")
	args := []string{"export", "example.com", "--output", path, "--rule=apex", "--rule", cacheTestAlphaID}
	if err := a.runRedirectPortability(append(args, "-n")); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) || out.Len() == 0 {
		t.Fatalf("dry-run wrote a file or produced no preview: %v %s", err, out)
	}
	out.Reset()
	if err := a.runRedirectPortability(append(args, "--json")); err != nil || !strings.Contains(out.String(), `"count":2`) {
		t.Fatalf("export failed: %v %s", err, out)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("export permissions: %v %v", info, err)
	}
	archive, err := readRedirectArchive(path, dnsPanicReader{})
	if err != nil || len(archive.Rules) != 2 || archive.Zone != "example.com" {
		t.Fatalf("archive: %v %v", archive, err)
	}
	for i, raw := range cacheRules(f.ruleset) {
		if jsonString(archive.Rules[i]) != jsonString(redirectPatch(raw.(map[string]any))) {
			t.Fatalf("changed order, metadata or definition: %v", archive)
		}
	}
	out.Reset()
	if err := a.runRedirectPortability([]string{"import", "example.com", path}); err != nil || len(f.zoneAPI.writes()) != 0 || strings.Count(out.String(), "unchanged") != 2 {
		t.Fatalf("round-trip was not idempotent: %v %s", err, out)
	}
	dst, _, target := newRedirectFixture(t, zoneRateTestZoneID)
	target.lookupStatus = http.StatusNotFound
	if err := dst.runRedirectPortability([]string{"import", "example.com", path}); err != nil {
		t.Fatal(err)
	}
	if len(target.zoneAPI.writes()) != 2 || len(cacheRules(target.ruleset)) != 2 {
		t.Fatalf("expected initial creation followed by append: %v", target.zoneAPI.writes())
	}
	for i, raw := range cacheRules(target.ruleset) {
		if jsonString(archive.Rules[i]) != jsonString(redirectPatch(raw.(map[string]any))) {
			t.Fatalf("custom rule %d was modified: %v", i, raw)
		}
	}
}

func TestRedirectPortabilityCopySelectiveAndRepeat(t *testing.T) {
	a, out, target := newRedirectFixture(t, zoneRateTestOtherZoneID)
	target.zoneAPI.pages[0] = append(target.zoneAPI.pages[0], zoneRateTestZone(zoneRateTestOtherZoneID, "example.net", testAccountID))
	old := jsonString(cacheRules(target.ruleset)[0])
	pattern := transferRule(t, cacheTestAlphaID, "example.com", "--template", "subdomains-to-apex", "--subdomain", "*.old", "--subdomain", "web", "--disabled", "--name", "Aliases")
	pattern["expression"] = "(" + stringValue(pattern["expression"]) + ")" + redirectExclusion + `"skip.old.example.com"}`
	exact := transferRule(t, cacheTestBetaID, "https://example.com/path/example.com?via=example.com", "https://otherexample.com/new?next=example.com", "307")
	custom := transferRule(t, cacheTestNewID, "example.com", "www", "@")
	custom["expression"] = `ip.src.country eq "GB"`
	source := map[string]any{"phase": redirectPhase, "kind": "zone", "id": cacheTestRulesetID, "rules": []any{pattern, exact, custom}}
	handle := target.zoneAPI.hook
	target.zoneAPI.hook = func(r request) (response, error, bool) {
		if r.URL == cloudflareAPIBase+"/zones/"+zoneRateTestZoneID+"/rulesets/phases/"+redirectPhase+"/entrypoint" && r.Method == http.MethodGet {
			return zoneRateTestEnvelope(source), nil, true
		}
		return handle(r)
	}
	args := []string{"copy", "example.com", "example.net", "--json"}
	if err := a.runRedirectPortability(args); err == nil || !strings.Contains(err.Error(), "custom") || len(target.zoneAPI.writes()) != 0 {
		t.Fatalf("expected complete preflight: %v %v", err, target.zoneAPI.writes())
	}
	args = append(args, "--rule", cacheTestBetaID, "--rule=Aliases")
	for i, action := range []string{"planned", "created", "unchanged"} {
		out.Reset()
		cmd := args
		if i == 0 {
			cmd = append(cmd, "--dry-run")
		}
		if err := a.runRedirectPortability(cmd); err != nil {
			t.Fatal(err)
		}
		var result struct {
			Rules []redirectTransferStep `json:"rules"`
		}
		if err := decodeJSON(out.Bytes(), &result); err != nil || len(result.Rules) != 2 || result.Rules[0].Action != action || result.Rules[1].Action != action {
			t.Fatalf("unexpected %s: %v %s", action, err, out)
		}
		if i == 0 && len(target.zoneAPI.writes()) != 0 || i > 0 && len(target.zoneAPI.writes()) != 2 {
			t.Fatalf("unexpected writes %v", target.zoneAPI.writes())
		}
	}
	saved := cacheRules(target.ruleset)
	if len(saved) != 3 || old != jsonString(saved[0]) {
		t.Fatalf("existing rule changed: %v", saved)
	}
	first := saved[1].(map[string]any)
	sourceText, dest := redirectSummaryURLs(first)
	if first["description"] != "Aliases" || first["enabled"] != false || !strings.Contains(sourceText, "*.old.example.net") || !strings.Contains(sourceText, "except skip.old.example.net") || dest != "https://example.net/*" {
		t.Fatalf("rebased hosts: %v", first)
	}
	second := saved[2].(map[string]any)
	sourceText, dest = redirectSummaryURLs(second)
	if sourceText != "https://example.net/path/example.com?via=example.com" || dest != "https://otherexample.com/new?next=example.com" || second["description"] != "307: "+sourceText+" -> "+dest || second["ref"] == exact["ref"] {
		t.Fatalf("rewrote non-authority data or stale name: %v", second)
	}
}

func TestRedirectPortabilityRebaseCapturesPrefixesAndPorts(t *testing.T) {
	for _, tc := range []struct {
		args           []string
		source, target string
	}{
		{[]string{"example.com/old/*", "https://new.example.com/example.com/${1}?via=example.com"}, "example.net/old/*", "https://new.example.net/example.com/${1}?via=example.com"},
		{[]string{"https://example.com:8443/a", "http://example.com:8888/k", "301", "--prefix"}, "https://example.net:8443/a/", "http://example.net:8888/k"},
		{[]string{"https://example.com/a", "https://external.test/old", "308", "--ignore-query"}, "https://example.net/a?", "https://external.test/old"},
	} {
		body := redirectPatch(transferRule(t, cacheTestAlphaID, tc.args...))
		if err := (redirectZoneChange{"example.com", "example.net"}).rebase(body); err != nil {
			t.Fatal(err)
		}
		src, dst := redirectSummaryURLs(body)
		if !strings.Contains(src, tc.source) || dst != tc.target {
			t.Fatalf("%v: %s -> %s", tc.args, src, dst)
		}
	}
}

func TestRedirectPortabilityRejectsBadInputAndConflicts(t *testing.T) {
	a, _, target := newRedirectFixture(t, zoneRateTestZoneID)
	for _, args := range [][]string{
		{"export", ""}, {"export", "example.com", "--output", "--dry-run"}, {"export", "example.com", "--rule"}, {"copy", "example.com", "EXAMPLE.COM."},
		{"import", "example.com"}, {"copy", "example.com", "example.net", "--output=x"}, {"import", "example.com", "-", "--rule", "-n"},
	} {
		if err := a.runRedirectPortability(args); err == nil || len(target.zoneAPI.requests) != 0 {
			t.Fatalf("accepted %q: %v", args, err)
		}
	}
	first := redirectPatch(transferRule(t, cacheTestAlphaID, "https://example.com/a", "https://example.com/b", "301"))
	loop := redirectPatch(transferRule(t, cacheTestBetaID, "https://example.com/b", "https://example.com/a", "301"))
	conflict := redirectPatch(transferRule(t, cacheTestBetaID, "https://example.com/a", "https://example.com/c", "301"))
	for _, modify := range []func(map[string]any){
		func(m map[string]any) { m["position"] = map[string]any{"index": 1} },
		func(m map[string]any) { m["id"] = cacheTestAlphaID },
		func(m map[string]any) { m["action"] = "block" },
		func(m map[string]any) { m["enabled"] = "true" },
		func(m map[string]any) { m["expression"] = nil },
		func(m map[string]any) { from, _, _ := redirectAction(m); from["status_code"] = 200 },
		func(m map[string]any) {
			from, _, _ := redirectAction(m)
			from["target_url"] = map[string]any{"value": "ftp://example.com"}
		},
	} {
		var body map[string]any
		if err := decodeJSON(compactJSON(first), &body); err != nil {
			t.Fatal(err)
		}
		modify(body)
		a.in = bytes.NewReader(compactJSON(redirectArchive{redirectArchiveFormat, "example.com", []any{body}}))
		if err := a.runRedirectPortability([]string{"import", "example.com", "-"}); err == nil || len(target.zoneAPI.requests) != 0 {
			t.Fatalf("invalid input was not rejected locally %v: %v", body, err)
		}
	}
	for _, second := range []map[string]any{loop, conflict} {
		a.in = bytes.NewReader(compactJSON(redirectArchive{redirectArchiveFormat, "example.com", []any{first, second}}))
		if err := a.runRedirectPortability([]string{"import", "example.com", "-"}); err == nil || len(target.zoneAPI.writes()) != 0 {
			t.Fatalf("conflict or loop caused partial import: %v", err)
		}
	}
}

func TestRedirectPortabilityRespectsExistingPrecedence(t *testing.T) {
	a, out, target := newRedirectFixture(t, zoneRateTestZoneID)
	broad := transferRule(t, cacheTestAlphaID, "example.com", "@", "www")
	specific := redirectPatch(transferRule(t, cacheTestBetaID, "https://example.com/old", "https://example.net/new", "302"))
	target.ruleset["rules"] = []any{broad}
	a.in = bytes.NewReader(compactJSON(redirectArchive{redirectArchiveFormat, "example.com", []any{specific, redirectPatch(broad)}}))
	args := []string{"import", "example.com", "-"}
	if err := a.runRedirectPortability(args); err == nil || !strings.Contains(err.Error(), "redirect move") || len(target.zoneAPI.writes()) != 0 {
		t.Fatalf("expected conflicting order to stop import: %v %v", err, target.zoneAPI.writes())
	}
	a.in = bytes.NewReader(compactJSON(redirectArchive{redirectArchiveFormat, "example.com", []any{specific}}))
	if err := a.runRedirectPortability(append(args, "-n", "--json")); err != nil || !strings.Contains(out.String(), `"shadowed_by_position":1`) || len(target.zoneAPI.writes()) != 0 {
		t.Fatalf("expected shadow warning for newly appended rule: %v %v", err, out)
	}
}

func TestRedirectPortabilityPartialFailure(t *testing.T) {
	a, _, target := newRedirectFixture(t, zoneRateTestZoneID)
	first := redirectPatch(transferRule(t, cacheTestAlphaID, "https://example.com/a", "https://example.com/b", "301"))
	second := redirectPatch(transferRule(t, cacheTestBetaID, "https://example.com/b", "https://example.com/c", "301"))
	a.in = bytes.NewReader(compactJSON(redirectArchive{redirectArchiveFormat, "example.com", []any{first, second}}))
	handle := target.zoneAPI.hook
	target.zoneAPI.hook = func(r request) (response, error, bool) {
		if r.Method == http.MethodPost && len(target.zoneAPI.writes()) == 2 {
			return zoneRateTestEnvelope(target.ruleset), nil, true
		}
		return handle(r)
	}
	if err := a.runRedirectPortability([]string{"import", "example.com", "-"}); err == nil || !strings.Contains(err.Error(), "after 1 confirmed") || len(target.zoneAPI.writes()) != 2 {
		t.Fatalf("expected unconfirmed write with partial count: %v", err)
	}
}
