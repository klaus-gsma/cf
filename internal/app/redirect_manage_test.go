package app

import (
	"bytes"
	"net/http"
	"strings"
	"testing"
)

func managedRedirectFixture(t *testing.T) (*App, *bytes.Buffer, *redirectFixture) {
	t.Helper()
	a, out, f := newRedirectFixture(t, zoneRateTestZoneID)
	f.ruleset["rules"] = []any{
		map[string]any{
			"id": cacheTestAlphaID, "ref": "old_page", "action": "redirect",
			"expression": `http.request.full_uri eq "https://example.com/old"`,
			"action_parameters": map[string]any{"from_value": map[string]any{
				"target_url": map[string]any{"value": "/new"},
			}},
		},
		map[string]any{
			"id": cacheTestBetaID, "ref": "apex", "description": "Apex to www", "action": "redirect",
			"enabled": false, "version": "17", "last_updated": "2025-01-01T00:00:00Z",
			"expression": `(http.host eq "example.com") and (http.request.method eq "GET")`,
			"action_parameters": map[string]any{"from_value": map[string]any{
				"target_url":  map[string]any{"expression": `concat("https://www.example.com", http.request.uri.path)`},
				"status_code": 308, "preserve_query_string": true,
			}},
		},
	}
	base := cloudflareAPIBase + "/zones/" + zoneRateTestZoneID + "/rulesets/" + cacheTestRulesetID + "/rules/"
	read := f.zoneAPI.hook
	f.zoneAPI.hook = func(r request) (response, error, bool) {
		if r.Method == http.MethodGet {
			return read(r)
		}
		if r.URL != base+cacheTestBetaID {
			t.Fatalf("unexpected mutation target: %s %s", r.Method, r.URL)
		}
		rules := cacheRules(f.ruleset)
		switch r.Method {
		case http.MethodPatch:
			var body map[string]any
			if err := decodeJSON(r.Body, &body); err != nil {
				t.Fatal(err)
			}
			for _, k := range []string{"id", "version", "last_updated", "position"} {
				if _, sent := body[k]; sent {
					t.Fatalf("PATCH included %s: %s", k, r.Body)
				}
			}
			body["id"] = cacheTestBetaID
			rules[1] = body
		case http.MethodDelete:
			if len(r.Body) != 0 {
				t.Fatalf("unexpected delete body: %s", r.Body)
			}
			f.ruleset["rules"] = rules[:1]
		default:
			t.Fatalf("unexpected %s", r.Method)
		}
		return zoneRateTestEnvelope(f.ruleset), nil, true
	}
	return a, out, f
}

func TestRedirectManagementReads(t *testing.T) {
	a, out, f := managedRedirectFixture(t)
	a.env.values["CF_ZONE_ID"] = zoneRateTestOtherZoneID
	if err := a.dispatch([]string{"redirect", "list", "example.com"}); err != nil {
		t.Fatal(err)
	}
	for _, part := range []string{"1. (unnamed)", "enabled", "HTTP 301", "/new", cacheTestAlphaID, "old_page", "2. Apex to www", "disabled", "HTTP 308", "keep query", cacheTestBetaID, "www.example.com"} {
		if !strings.Contains(out.String(), part) {
			t.Errorf("list missing %q: %s", part, out)
		}
	}
	out.Reset()
	if err := a.dispatch([]string{"redirect", "ls", "--zone=" + zoneRateTestZoneID, "--json"}); err != nil {
		t.Fatal(err)
	}
	var listing []map[string]any
	if err := decodeJSON(out.Bytes(), &listing); err != nil || len(listing) != 2 || listing[0]["id"] != cacheTestAlphaID || listing[1]["id"] != cacheTestBetaID {
		t.Fatalf("ordered list: %v, %s", err, out)
	}
	a.env.values["CF_ZONE_ID"] = zoneRateTestZoneID
	for _, selector := range []string{"Apex to www", "apex", cacheTestBetaID} {
		out.Reset()
		if err := a.dispatch([]string{"redirect", "show", selector, "--json"}); err != nil {
			t.Fatal(err)
		}
		if rule, err := decodeAny(out.Bytes()); err != nil || !jsonEqual(rule, listing[1]) {
			t.Fatalf("get %s: %v, %s", selector, err, out)
		}
	}
	out.Reset()
	f.lookupStatus = http.StatusNotFound
	if err := a.dispatch([]string{"redirect", "list", "--json"}); err != nil || strings.TrimSpace(out.String()) != "[]" {
		t.Fatalf("missing ruleset: %v, %s", err, out)
	}
	if err := a.dispatch([]string{"redirect", "get", "apex"}); err == nil || len(f.zoneAPI.writes()) != 0 {
		t.Fatalf("missing rule: %v, %v", err, f.zoneAPI.writes())
	}
}

func TestRedirectSingleRuleMutations(t *testing.T) {
	a, out, f := managedRedirectFixture(t)
	first := jsonString(cacheRules(f.ruleset)[0])
	original := cacheTestBodyMap(t, cacheRules(f.ruleset)[1])
	for _, tc := range []struct {
		args    []string
		action  string
		writes  int
		name    string
		enabled bool
	}{
		{[]string{"disable", "example.com", "apex"}, "unchanged", 0, "Apex to www", false},
		{[]string{"enable", "example.com", "Apex to www", "-n"}, "planned", 0, "Apex to www", false},
		{[]string{"enable", "Apex to www", "--zone", "example.com"}, "enabled", 1, "Apex to www", true},
		{[]string{"enable", "example.com", cacheTestBetaID}, "unchanged", 1, "Apex to www", true},
		{[]string{"rename", "example.com", "apex", "Main site", "--dry-run"}, "planned", 1, "Apex to www", true},
		{[]string{"rename", "example.com", "apex", "Main site"}, "renamed", 2, "Main site", true},
		{[]string{"rename", "example.com", "Main site", "Main site"}, "unchanged", 2, "Main site", true},
		{[]string{"disable", "example.com", "Main site"}, "disabled", 3, "Main site", false},
		{[]string{"delete", "example.com", "apex", "--dry-run", "--yes"}, "planned", 3, "Main site", false},
	} {
		out.Reset()
		args := append([]string{"redirect"}, tc.args...)
		if err := a.dispatch(append(args, "--json")); err != nil {
			t.Fatalf("%v: %v", tc.args, err)
		}
		var result map[string]any
		if err := decodeJSON(out.Bytes(), &result); err != nil || result["action"] != tc.action || result["rule_id"] != cacheTestBetaID || len(f.zoneAPI.writes()) != tc.writes {
			t.Fatalf("%v: %v, output=%s writes=%v", tc.args, err, out, f.zoneAPI.writes())
		}
		if tc.action == "planned" {
			request := cacheTestBodyMap(t, result["request"])
			if method := request["method"]; method != "PATCH" && method != "DELETE" {
				t.Fatalf("preview lacks method: %s", out)
			}
		}
		rules := cacheRules(f.ruleset)
		rule := cacheTestBodyMap(t, rules[1])
		if jsonString(rules[0]) != first || rule["description"] != tc.name || rule["enabled"] != tc.enabled ||
			rule["ref"] != "apex" || rule["expression"] != original["expression"] || rule["action"] != "redirect" ||
			jsonString(rule["action_parameters"]) != jsonString(original["action_parameters"]) {
			t.Fatalf("unexpected changes after %v: %v", tc.args, rules)
		}
	}
	if err := a.dispatch([]string{"redirect", "delete", "example.com", "Main site"}); err == nil || len(f.zoneAPI.writes()) != 3 {
		t.Fatalf("unguarded delete: %v", err)
	}
	if err := a.dispatch([]string{"redirect", "rm", "example.com", "Main site", "--yes"}); err != nil || len(f.zoneAPI.writes()) != 4 || len(cacheRules(f.ruleset)) != 1 || jsonString(cacheRules(f.ruleset)[0]) != first {
		t.Fatalf("targeted delete: %v rules=%v", err, f.ruleset)
	}
}

func TestRedirectManagementRejectsUnsafeInput(t *testing.T) {
	for _, args := range [][]string{
		{"list"}, {"list", "example.com", "--zone", "example.com"}, {"list", "--zone", "-n"},
		{"get", "example.com", "apex", "--dry-run"}, {"delete", "example.com", "", "--yes"},
		{"disable", "apex", "--zone", "example.com", "--zone=example.com"}, {"disable", "example.com", "apex", "--yes"},
		{"rename", "example.com", "apex", "  "}, {"rename", "example.com", "apex", "new\nname"},
	} {
		a, _, f := managedRedirectFixture(t)
		if err := a.dispatch(append([]string{"redirect"}, args...)); err == nil || len(f.zoneAPI.requests) != 0 {
			t.Errorf("%v: %v requests=%v", args, err, f.zoneAPI.requests)
		}
	}
}

func TestRedirectManagementExactNamesAndAliases(t *testing.T) {
	a, out, f := managedRedirectFixture(t)
	a.env.values["CF_ZONE_ID"] = zoneRateTestZoneID
	for _, args := range [][]string{
		{"redirect", "rename", "apex", "old_page"},
		{"redirect", "enable", "apex to www"},
		{"redirect", "rm", "*", "--force"},
	} {
		if err := a.dispatch(args); err == nil || len(f.zoneAPI.writes()) != 0 {
			t.Fatalf("ambiguous or inexact match %v: %v, writes=%v", args, err, f.zoneAPI.writes())
		}
	}
	if err := a.dispatch([]string{"redirect", "rename", "--", "apex", "--home"}); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := a.dispatch([]string{"redirect", "get", "--", "--home"}); err != nil || !strings.Contains(out.String(), cacheTestBetaID) {
		t.Fatalf("get by flag-like name: %v, %s", err, out)
	}
	out.Reset()
	if err := a.dispatch([]string{"redirect", "del", "--dry-run", "--", "--home"}); err != nil || !strings.Contains(out.String(), "Would delete") || len(f.zoneAPI.writes()) != 1 {
		t.Fatalf("preview by flag-like name: %v, %s", err, out)
	}
}

func TestRedirectManagementEnablingLoop(t *testing.T) {
	a, _, f := managedRedirectFixture(t)
	rules := cacheRules(f.ruleset)
	for i, pair := range [][2]string{{"a", "b"}, {"b", "a"}} {
		rule := cacheTestBodyMap(t, rules[i])
		rule["expression"] = `http.request.full_uri eq "https://example.com/` + pair[0] + `"`
		from, _, _ := redirectAction(rule)
		from["target_url"] = map[string]any{"value": "https://example.com/" + pair[1]}
	}
	for _, args := range [][]string{
		{"redirect", "enable", "example.com", "apex", "--dry-run"},
		{"redirect", "enable", "example.com", "apex"},
	} {
		if err := a.dispatch(args); err == nil || !strings.Contains(err.Error(), "loop") || len(f.zoneAPI.writes()) != 0 {
			t.Fatalf("enabling a loop: %v, writes=%v", err, f.zoneAPI.writes())
		}
	}
}

func TestRedirectManagementStaticDefaults(t *testing.T) {
	a, out, f := managedRedirectFixture(t)
	rule := cacheTestBodyMap(t, cacheRules(f.ruleset)[1])
	rule["action_parameters"] = map[string]any{"from_value": map[string]any{
		"target_url": map[string]any{"value": "/landing"}, "preserve_query_string": false, "status_code": 301,
	}}
	handle := f.zoneAPI.hook
	f.zoneAPI.hook = func(r request) (response, error, bool) {
		if r.Method != http.MethodPatch {
			return handle(r)
		}
		handle(r)
		saved := cacheTestBodyMap(t, cacheRules(f.ruleset)[1])
		if saved["enabled"] != true {
			t.Fatalf("expected an enable request: %s", r.Body)
		}
		// The response can omit settings equal to Cloudflare's defaults.
		delete(saved, "enabled")
		from, _, _ := redirectAction(saved)
		delete(from, "status_code")
		delete(from, "preserve_query_string")
		return zoneRateTestEnvelope(f.ruleset), nil, true
	}
	for _, action := range []string{"enabled", "unchanged"} {
		out.Reset()
		if err := a.dispatch([]string{"redirect", "enable", "example.com", "apex"}); err != nil || !strings.Contains(out.String(), action) || len(f.zoneAPI.writes()) != 1 {
			t.Fatalf("expected %s: %v, output=%s writes=%v", action, err, out, f.zoneAPI.writes())
		}
	}
}

func TestRedirectManagementFailsClosed(t *testing.T) {
	for _, scenario := range []string{"missing", "duplicate name", "duplicate id", "selector collision", "wrong phase", "malformed target", "bad ID", "wrong account", "unconfirmed patch", "unconfirmed delete"} {
		t.Run(scenario, func(t *testing.T) {
			a, _, f := managedRedirectFixture(t)
			rules := cacheRules(f.ruleset)
			first := cacheTestBodyMap(t, rules[0])
			rule := cacheTestBodyMap(t, rules[1])
			args := []string{"redirect", "delete", zoneRateTestZoneID, "Apex to www", "--yes"}
			writes := 0
			switch scenario {
			case "missing":
				f.lookupStatus = http.StatusNotFound
			case "duplicate name":
				first["description"] = rule["description"]
			case "duplicate id":
				first["id"] = rule["id"]
			case "selector collision":
				first["ref"] = rule["description"]
			case "wrong phase":
				f.ruleset["phase"] = "http_request_redirect"
			case "malformed target":
				delete(rule, "action_parameters")
			case "bad ID":
				rule["id"] = "../other"
			case "wrong account":
				f.zoneAPI.zone["account"] = map[string]any{"id": zoneRateTestOtherAccount}
			case "unconfirmed patch", "unconfirmed delete":
				writes = 1
				if scenario == "unconfirmed patch" {
					args = []string{"redirect", "rename", "example.com", "apex", "Site"}
				}
				read := f.zoneAPI.hook
				f.zoneAPI.hook = func(r request) (response, error, bool) {
					if r.Method == http.MethodGet {
						return read(r)
					}
					return zoneRateTestEnvelope(f.ruleset), nil, true
				}
			}
			if err := a.dispatch(args); err == nil || len(f.zoneAPI.writes()) != writes {
				t.Fatalf("error=%v requests=%v", err, f.zoneAPI.requests)
			}
		})
	}
}
