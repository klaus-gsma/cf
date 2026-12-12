package app

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
)

const (
	wafTestManagedID = "efb7b8c949ac4650a09736fc376e9aee"
	wafTestOWASPID   = "4814384a9e5d4991b9815dcfc25d2f1f"
	wafTestZoneA     = "11111111111111111111111111111111"
	wafTestZoneB     = "22222222222222222222222222222222"
	wafTestZoneC     = "33333333333333333333333333333333"
	wafTestEntryID   = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	wafTestExecute   = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	wafTestRuleA     = "cccccccccccccccccccccccccccccccc"
	wafTestRuleB     = "dddddddddddddddddddddddddddddddd"
	wafTestPhase     = "http_request_firewall_managed"
)

// The mock returns complete rulesets after mutations, as the Rulesets API does.
// Keeping state also lets a second CLI invocation exercise idempotency.
type wafTestAPI struct {
	t        *testing.T
	pages    [][]any
	entries  map[string]map[string]any
	requests []request
	hook     func(request) (response, error, bool)
}

func wafTestZone(id, name string) map[string]any {
	return map[string]any{
		"id": id, "name": name, "status": "active",
		"account": map[string]any{"id": testAccountID, "name": "Test account"},
	}
}

func wafTestEnvelope(result any) response {
	return response{Status: http.StatusOK, Body: compactJSON(map[string]any{"success": true, "result": result})}
}

func wafTestFailure(status int) response {
	return response{Status: status, Body: []byte(`{"success":false,"errors":[{"code":1000,"message":"test failure"}]}`)}
}

func wafTestEntry(rules ...any) map[string]any {
	return map[string]any{
		"id": wafTestEntryID, "name": "Existing managed entrypoint", "kind": "zone",
		"phase": wafTestPhase, "version": "7", "last_updated": "2026-10-20T12:00:00Z",
		"rules": rules,
	}
}

func wafTestDeployment(enabled bool) map[string]any {
	return map[string]any{
		"id": wafTestExecute, "action": "execute", "expression": "true", "enabled": enabled,
		"action_parameters": map[string]any{"id": wafTestManagedID, "version": "latest"},
		"description":       "Existing deployment", "ref": "existing_deployment",
		"version": "3", "last_updated": "2026-10-20T12:00:00Z",
	}
}

func newWAFTestApp(t *testing.T, zones ...map[string]any) (*App, *bytes.Buffer, *bytes.Buffer, *wafTestAPI) {
	t.Helper()
	if len(zones) == 0 {
		zones = []map[string]any{wafTestZone(wafTestZoneA, "alpha.example")}
	}
	page := make([]any, len(zones))
	for i, zone := range zones {
		page[i] = zone
	}
	api := &wafTestAPI{t: t, pages: [][]any{page}, entries: map[string]map[string]any{}}
	a, output := newCompletionTestApp(map[string]string{
		"CF_ACCOUNT_ID": testAccountID, "CF_API_RETRIES": "20",
	}, transportFunc(func(_ context.Context, r request) (response, error) {
		return api.respond(r)
	}))
	a.in = strings.NewReader("")
	return a, output, a.err.(*bytes.Buffer), api
}

func (api *wafTestAPI) respond(r request) (response, error) {
	api.t.Helper()
	api.requests = append(api.requests, r)
	if api.hook != nil {
		if reply, err, handled := api.hook(r); handled {
			return reply, err
		}
	}
	u, err := url.Parse(r.URL)
	if err != nil {
		api.t.Fatal(err)
	}
	path := strings.TrimPrefix(u.Path, "/client/v4")
	if path == "/zones" && r.Method == http.MethodGet {
		if u.Query().Get("account.id") != testAccountID || u.Query().Get("per_page") != "50" || u.Query().Has("status") {
			api.t.Fatalf("zones must be scoped to the account and include all statuses: %s", r.URL)
		}
		page, _ := strconv.Atoi(u.Query().Get("page"))
		if page < 1 || page > len(api.pages) {
			api.t.Fatalf("unexpected page request: %s", r.URL)
		}
		return response{Status: 200, Body: compactJSON(map[string]any{
			"success": true, "result": api.pages[page-1],
			"result_info": map[string]any{"page": page, "total_pages": len(api.pages)},
		})}, nil
	}
	parts := strings.Split(strings.Trim(path, "/"), "/")
	if r.Method == http.MethodGet && len(parts) == 4 && parts[0] == "accounts" && parts[1] == testAccountID && parts[2] == "rulesets" {
		return wafTestEnvelope(map[string]any{
			"id": parts[3], "name": "Available managed rules", "kind": "managed", "phase": wafTestPhase, "version": "42",
			"rules": []any{
				map[string]any{"id": wafTestRuleA, "enabled": false, "action": "block"},
				map[string]any{"id": wafTestRuleB, "enabled": true, "action": "block"},
			},
		}), nil
	}
	if len(parts) < 3 || parts[0] != "zones" || parts[2] != "rulesets" {
		api.t.Fatalf("unexpected request: %s %s", r.Method, r.URL)
	}
	zone := parts[1]
	if r.Method == http.MethodGet && len(parts) == 3 {
		return wafTestEnvelope([]any{
			map[string]any{"id": wafTestManagedID, "name": "Cloudflare Managed Ruleset", "kind": "managed", "phase": wafTestPhase},
			map[string]any{"id": wafTestOWASPID, "name": "Cloudflare OWASP Core Ruleset", "kind": "managed", "phase": wafTestPhase},
		}), nil
	}
	if r.Method == http.MethodGet && len(parts) == 6 && parts[3] == "phases" && parts[4] == wafTestPhase && parts[5] == "entrypoint" {
		if entry := api.entries[zone]; entry != nil {
			return wafTestEnvelope(entry), nil
		}
		return wafTestFailure(http.StatusNotFound), nil
	}
	var body map[string]any
	if err := decodeJSON(r.Body, &body); err != nil {
		api.t.Fatalf("invalid mutation body %q: %v", r.Body, err)
	}
	if r.Method == http.MethodPost && len(parts) == 3 {
		body["id"], body["version"] = wafTestEntryID, "1"
		rules, ok := body["rules"].([]any)
		if !ok || len(rules) != 1 {
			api.t.Fatalf("new entrypoint must contain one execute rule: %s", r.Body)
		}
		rules[0].(map[string]any)["id"] = wafTestExecute
		api.entries[zone] = body
		return wafTestEnvelope(body), nil
	}
	entry := api.entries[zone]
	if entry == nil || len(parts) < 5 || parts[3] != wafTestEntryID || parts[4] != "rules" {
		api.t.Fatalf("unexpected mutation: %s %s %s", r.Method, r.URL, r.Body)
	}
	rules, _ := entry["rules"].([]any)
	if r.Method == http.MethodPost && len(parts) == 5 {
		body["id"] = wafTestExecute
		entry["rules"] = append(rules, body)
		entry["version"] = "8"
		return wafTestEnvelope(entry), nil
	}
	if r.Method == http.MethodPatch && len(parts) == 6 && parts[5] == wafTestExecute {
		for _, item := range rules {
			rule := item.(map[string]any)
			if rule["id"] == wafTestExecute {
				for key, value := range body {
					rule[key] = value
				}
				entry["version"] = "8"
				return wafTestEnvelope(entry), nil
			}
		}
	}
	api.t.Fatalf("unexpected mutation: %s %s %s", r.Method, r.URL, r.Body)
	return response{}, nil
}

func (api *wafTestAPI) writes() []request {
	var result []request
	for _, r := range api.requests {
		if r.Method != http.MethodGet {
			result = append(result, r)
		}
	}
	return result
}

func wafTestBody(t *testing.T, r request) map[string]any {
	t.Helper()
	var result map[string]any
	if err := decodeJSON(r.Body, &result); err != nil {
		t.Fatal(err)
	}
	return result
}

func wafTestJSONReport(t *testing.T, output *bytes.Buffer, statuses ...string) {
	t.Helper()
	if _, err := decodeAny(output.Bytes()); err != nil {
		t.Fatalf("stdout must contain exactly one JSON result: %s (%v)", output, err)
	}
	for _, status := range statuses {
		if !strings.Contains(output.String(), `"`+status+`"`) {
			t.Errorf("report missing status %q: %s", status, output)
		}
	}
}

func TestWAFManagedExclusionsPaginateAndDeduplicateZones(t *testing.T) {
	a, output, _, api := newWAFTestApp(t)
	alpha := wafTestZone(wafTestZoneA, "alpha.example")
	beta := wafTestZone(wafTestZoneB, "beta.example")
	gamma := wafTestZone(wafTestZoneC, "gamma.example")
	gamma["status"] = "pending"
	api.pages = [][]any{{alpha, beta}, {gamma, gamma}}
	if err := a.dispatch([]string{"waf", "managed", "add", "cloudflare", "--exclude", "ALPHA.EXAMPLE.", "--exclude", wafTestZoneB, "--exclude", "alpha.example", "--yes", "--json"}); err != nil {
		t.Fatal(err)
	}
	if writes := api.writes(); len(writes) != 1 || !strings.Contains(writes[0].URL, wafTestZoneC) {
		t.Fatalf("only the nonexcluded pending zone should be written once: %#v", writes)
	}
	for _, r := range api.requests {
		if strings.Contains(r.URL, "/zones/"+wafTestZoneA+"/") || strings.Contains(r.URL, "/zones/"+wafTestZoneB+"/") {
			t.Errorf("excluded zone received WAF request: %s", r.URL)
		}
	}
	wafTestJSONReport(t, output, "excluded", "applied")
}

func TestWAFManagedRejectsUnmatchedExclusionBeforeWAFRequests(t *testing.T) {
	a, _, _, api := newWAFTestApp(t)
	err := a.dispatch([]string{"waf", "managed", "add", "cloudflare", "--exclude", "typo.example", "--yes"})
	if err == nil {
		t.Fatal("unmatched exclusion must not silently expand the rollout")
	}
	for _, r := range api.requests {
		if strings.Contains(r.URL, "/rulesets") {
			t.Fatalf("WAF request despite invalid exclusion: %s", r.URL)
		}
	}
}

func TestWAFManagedAllExcludedMakesNoWAFRequests(t *testing.T) {
	a, output, _, api := newWAFTestApp(t)
	if err := a.dispatch([]string{"waf", "managed", "add", "cloudflare", "--exclude", wafTestZoneA, "--yes", "--json"}); err != nil {
		t.Fatal(err)
	}
	if len(api.requests) != 1 {
		t.Fatalf("excluded zone triggered extra requests: %#v", api.requests)
	}
	wafTestJSONReport(t, output, "excluded")
}

func TestWAFManagedPreservesExistingRuleAndOverrides(t *testing.T) {
	a, output, _, api := newWAFTestApp(t)
	deployment := wafTestDeployment(false)
	deployment["expression"] = `http.host eq "protected.alpha.example"`
	deployment["logging"] = map[string]any{"enabled": true}
	deployment["action_parameters"] = map[string]any{
		"id": wafTestManagedID, "version": "latest", "matched_data": map[string]any{"public_key": "keep-key"},
		"overrides": map[string]any{
			"enabled": false, "action": "log",
			"categories": []any{map[string]any{"category": "wordpress", "enabled": true, "action": "managed_challenge"}},
			"rules": []any{
				map[string]any{"id": wafTestRuleA, "enabled": false, "action": "log", "score_threshold": 25},
				map[string]any{"id": wafTestRuleB, "enabled": false, "action": "block"},
			},
		},
	}
	skip := map[string]any{"id": "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee", "action": "skip", "expression": `ip.src eq 192.0.2.1`, "action_parameters": map[string]any{"ruleset": "current"}}
	api.entries[wafTestZoneA] = wafTestEntry(skip, deployment)
	original := wafTestBody(t, request{Body: compactJSON(deployment)})
	args := []string{"waf", "managed", "add", "cloudflare", "--rule", wafTestRuleA, "--yes", "--json"}
	if err := a.dispatch(args); err != nil {
		t.Fatal(err)
	}
	writes := api.writes()
	if len(writes) != 1 || writes[0].Method != http.MethodPatch || !strings.HasSuffix(writes[0].URL, "/rules/"+wafTestExecute) {
		t.Fatalf("expected one rule patch: %#v", writes)
	}
	body := wafTestBody(t, writes[0])
	if body["enabled"] != true {
		t.Fatalf("deployment not enabled: %s", writes[0].Body)
	}
	wantParams := original["action_parameters"].(map[string]any)
	wantParams["overrides"].(map[string]any)["rules"].([]any)[0].(map[string]any)["enabled"] = true
	if !jsonEqual(body["action_parameters"], wantParams) {
		t.Fatalf("existing action parameters changed beyond requested rule: got %s want %s", compactJSON(body["action_parameters"]), compactJSON(wantParams))
	}
	for _, key := range []string{"expression", "action", "description", "logging", "ref"} {
		if value, present := body[key]; present && !jsonEqual(value, original[key]) {
			t.Errorf("patch changed %s: got %#v want %#v", key, value, original[key])
		}
	}
	if !jsonEqual(api.entries[wafTestZoneA]["rules"].([]any)[0], skip) {
		t.Fatal("unrelated skip rule changed")
	}
	wafTestJSONReport(t, output, "applied")
	api.requests = nil
	output.Reset()
	if err := a.dispatch(args); err != nil {
		t.Fatal(err)
	}
	if len(api.writes()) != 0 {
		t.Fatalf("already enabled override was patched again: %#v", api.writes())
	}
	wafTestJSONReport(t, output, "unchanged")
}

func TestWAFManagedCreatesDeploymentUsingDefaultsOrSelectedRules(t *testing.T) {
	for _, existingEntry := range []bool{false, true} {
		for _, selectRules := range []bool{false, true} {
			t.Run(fmt.Sprintf("entry=%t selected=%t", existingEntry, selectRules), func(t *testing.T) {
				a, _, _, api := newWAFTestApp(t)
				if existingEntry {
					api.entries[wafTestZoneA] = wafTestEntry()
					api.entries[wafTestZoneA]["rules"] = []any{}
				}
				args := []string{"waf", "managed", "add", "cloudflare", "--yes"}
				if selectRules {
					args = append(args, "--rule", wafTestRuleA, "--rule", wafTestRuleB, "--rule", wafTestRuleA)
				}
				if err := a.dispatch(args); err != nil {
					t.Fatal(err)
				}
				writes := api.writes()
				if len(writes) != 1 || writes[0].Method != http.MethodPost {
					t.Fatalf("expected one POST: %#v", writes)
				}
				body := wafTestBody(t, writes[0])
				if existingEntry {
					if !strings.HasSuffix(writes[0].URL, "/rulesets/"+wafTestEntryID+"/rules") {
						t.Fatalf("expected append rule: %s", writes[0].URL)
					}
				} else {
					if !strings.HasSuffix(writes[0].URL, "/zones/"+wafTestZoneA+"/rulesets") || body["kind"] != "zone" || body["phase"] != wafTestPhase || body["name"] == "" {
						t.Fatalf("wrong entrypoint creation: %s %s", writes[0].URL, writes[0].Body)
					}
					body = body["rules"].([]any)[0].(map[string]any)
				}
				if body["action"] != "execute" || body["expression"] != "true" || body["enabled"] != true {
					t.Fatalf("wrong execute deployment: %s", compactJSON(body))
				}
				params := body["action_parameters"].(map[string]any)
				if params["id"] != wafTestManagedID {
					t.Fatalf("wrong managed ruleset: %s", compactJSON(params))
				}
				overrides, _ := params["overrides"].(map[string]any)
				if selectRules {
					if overrides["enabled"] != false {
						t.Fatalf("individual rules should not also enable default rules: %s", compactJSON(params))
					}
					rules, _ := overrides["rules"].([]any)
					if len(rules) != 2 {
						t.Fatalf("expected deduplicated selected rules: %s", compactJSON(params))
					}
					selected := map[string]bool{}
					for _, item := range rules {
						rule := item.(map[string]any)
						selected[stringValue(rule["id"])] = rule["enabled"] == true
					}
					if !selected[wafTestRuleA] || !selected[wafTestRuleB] {
						t.Fatalf("selected rules not enabled: %s", compactJSON(params))
					}
				} else if _, exists := overrides["enabled"]; exists {
					t.Fatalf("default deployment must preserve Cloudflare managed rule defaults: %s", compactJSON(params))
				}
			})
		}
	}
}

func TestWAFManagedPreflightsAllZonesBeforeMutation(t *testing.T) {
	a, _, _, api := newWAFTestApp(t, wafTestZone(wafTestZoneA, "alpha.example"), wafTestZone(wafTestZoneB, "beta.example"))
	checked := map[string]bool{}
	api.hook = func(r request) (response, error, bool) {
		if r.Method == http.MethodGet && strings.HasSuffix(r.URL, "/entrypoint") {
			for _, zone := range []string{wafTestZoneA, wafTestZoneB} {
				if strings.Contains(r.URL, zone) {
					checked[zone] = true
				}
			}
		} else if r.Method != http.MethodGet && (!checked[wafTestZoneA] || !checked[wafTestZoneB]) {
			t.Fatal("mutation occurred before every zone completed preflight")
		}
		return response{}, nil, false
	}
	if err := a.dispatch([]string{"waf", "managed", "add", "cloudflare", "--yes"}); err != nil {
		t.Fatal(err)
	}
	if len(api.writes()) != 2 {
		t.Fatalf("writes = %d, want 2", len(api.writes()))
	}
}

func TestWAFManagedPreflightFailurePreventsEveryWrite(t *testing.T) {
	for _, test := range []struct {
		name  string
		path  string
		reply response
	}{
		{"unavailable ruleset", "/rulesets", wafTestFailure(403)},
		{"entrypoint forbidden", "/entrypoint", wafTestFailure(403)},
		{"entrypoint server failure", "/entrypoint", wafTestFailure(503)},
		{"ruleset unavailable in zone", "/rulesets", wafTestEnvelope([]any{})},
		{"invalid managed kind", "/rulesets", wafTestEnvelope([]any{map[string]any{"id": wafTestManagedID, "kind": "custom", "phase": wafTestPhase}})},
		{"wrong managed phase", "/rulesets", wafTestEnvelope([]any{map[string]any{"id": wafTestManagedID, "kind": "managed", "phase": "http_response_firewall_managed"}})},
	} {
		t.Run(test.name, func(t *testing.T) {
			a, output, _, api := newWAFTestApp(t, wafTestZone(wafTestZoneA, "alpha.example"), wafTestZone(wafTestZoneB, "beta.example"))
			api.hook = func(r request) (response, error, bool) {
				return test.reply, nil, strings.Contains(r.URL, wafTestZoneB) && strings.HasSuffix(r.URL, test.path)
			}
			if err := a.dispatch([]string{"waf", "managed", "add", "cloudflare", "--yes", "--json"}); err == nil {
				t.Fatal("expected preflight failure")
			}
			if len(api.writes()) != 0 {
				t.Fatalf("preflight failure caused writes: %#v", api.writes())
			}
			wafTestJSONReport(t, output, "failed")
		})
	}
}

func TestWAFManagedAvailabilityFollowsAndValidatesCursors(t *testing.T) {
	const nextCursor = "opaque+/=& cursor"
	for _, test := range []struct {
		name      string
		found     bool
		malformed bool
	}{
		{"target on second page", true, false},
		{"repeated cursor", false, false},
		{"malformed cursor", false, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			a, output, _, api := newWAFTestApp(t)
			reads := 0
			api.hook = func(r request) (response, error, bool) {
				u, err := url.Parse(r.URL)
				if err != nil {
					t.Fatal(err)
				}
				if r.Method != http.MethodGet || u.Path != "/client/v4/zones/"+wafTestZoneA+"/rulesets" {
					return response{}, nil, false
				}
				reads++
				if reads > 2 {
					t.Fatalf("continued beyond a found target or repeated cursor: %s", r.URL)
				}
				if reads == 1 && u.RawQuery != "" {
					t.Fatalf("first availability request should have no cursor: %s", r.URL)
				}
				if reads == 2 && u.Query().Get("cursor") != nextCursor {
					t.Fatalf("opaque cursor was not preserved through query encoding: %s", r.URL)
				}
				id := wafTestOWASPID
				if test.found && reads == 2 {
					id = wafTestManagedID
				}
				var after any = nextCursor
				if test.malformed {
					after = 123
				}
				return response{Status: http.StatusOK, Body: compactJSON(map[string]any{
					"success":     true,
					"result":      []any{map[string]any{"id": id, "kind": "managed", "phase": wafTestPhase}},
					"result_info": map[string]any{"cursors": map[string]any{"after": after}},
				})}, nil, true
			}
			err := a.dispatch([]string{"waf", "managed", "add", "cloudflare", "--yes", "--json"})
			if test.found {
				if err != nil || reads != 2 || len(api.writes()) != 1 {
					t.Fatalf("second-page managed ruleset: error=%v reads=%d writes=%#v", err, reads, api.writes())
				}
				wafTestJSONReport(t, output, "applied")
			} else {
				if err == nil || len(api.writes()) != 0 {
					t.Fatalf("invalid cursor caused mutation: error=%v writes=%#v", err, api.writes())
				}
				wafTestJSONReport(t, output, "failed")
			}
		})
	}
}

func TestWAFManagedRejectsUnknownManagedRuleBeforeWriting(t *testing.T) {
	a, _, _, api := newWAFTestApp(t)
	if err := a.dispatch([]string{"waf", "managed", "add", "cloudflare", "--rule", "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee", "--yes"}); err == nil {
		t.Fatal("accepted a rule not in the managed ruleset")
	}
	if len(api.writes()) != 0 {
		t.Fatal("unknown managed rule caused mutation")
	}
}

func TestWAFManagedReadsAccountDefinitionOnlyForSelectedRules(t *testing.T) {
	for _, selected := range []bool{false, true} {
		t.Run(fmt.Sprintf("selected=%t", selected), func(t *testing.T) {
			a, _, _, api := newWAFTestApp(t, wafTestZone(wafTestZoneA, "alpha.example"), wafTestZone(wafTestZoneB, "beta.example"))
			args := []string{"waf", "managed", "add", "cloudflare", "--yes"}
			if selected {
				args = append(args, "--rule", wafTestRuleA)
			}
			if err := a.dispatch(args); err != nil {
				t.Fatal(err)
			}
			definitions, availability := 0, 0
			for _, r := range api.requests {
				if r.Method == http.MethodGet && strings.Contains(r.URL, "/accounts/") {
					definitions++
					if !strings.HasSuffix(r.URL, "/accounts/"+testAccountID+"/rulesets/"+wafTestManagedID) {
						t.Fatalf("wrong account definition endpoint: %s", r.URL)
					}
				}
				if r.Method == http.MethodGet && strings.Contains(r.URL, "/zones/") && strings.HasSuffix(r.URL, "/rulesets") {
					availability++
				}
			}
			wantDefinitions := 0
			if selected {
				wantDefinitions = 1
			}
			if definitions != wantDefinitions || availability != 2 {
				t.Fatalf("account definition reads=%d want=%d; zone availability reads=%d want=2", definitions, wantDefinitions, availability)
			}
		})
	}
}

func TestWAFManagedInvalidAccountDefinitionPreventsMutation(t *testing.T) {
	for _, test := range []struct {
		name, key, value string
	}{
		{"wrong ID", "id", wafTestOWASPID},
		{"wrong kind", "kind", "custom"},
		{"wrong phase", "phase", "http_response_firewall_managed"},
	} {
		t.Run(test.name, func(t *testing.T) {
			a, _, _, api := newWAFTestApp(t)
			definition := map[string]any{"id": wafTestManagedID, "kind": "managed", "phase": wafTestPhase, "rules": []any{map[string]any{"id": wafTestRuleA}}}
			definition[test.key] = test.value
			api.hook = func(r request) (response, error, bool) {
				return wafTestEnvelope(definition), nil, strings.Contains(r.URL, "/accounts/")
			}
			if err := a.dispatch([]string{"waf", "managed", "add", "cloudflare", "--rule", wafTestRuleA, "--yes"}); err == nil {
				t.Fatal("invalid managed ruleset definition accepted")
			}
			if len(api.writes()) != 0 {
				t.Fatal("invalid definition caused mutation")
			}
		})
	}
}

func TestWAFManagedNewSelectedOnlyOWASPDeploymentFailsBeforeWriting(t *testing.T) {
	a, _, _, api := newWAFTestApp(t)
	if err := a.dispatch([]string{"waf", "managed", "add", "owasp", "--rule", wafTestRuleA, "--yes"}); err == nil {
		t.Fatal("individual OWASP deployment without a score threshold rule accepted")
	}
	if len(api.writes()) != 0 {
		t.Fatal("unsupported OWASP selection caused mutation")
	}
}

func TestWAFManagedExistingOWASPDeploymentAcceptsAdditionalRule(t *testing.T) {
	a, _, _, api := newWAFTestApp(t)
	deployment := wafTestDeployment(true)
	deployment["action_parameters"] = map[string]any{
		"id": wafTestOWASPID,
		"overrides": map[string]any{
			"categories": []any{map[string]any{"category": "paranoia-level-4", "enabled": false}},
			"rules":      []any{map[string]any{"id": wafTestRuleB, "action": "managed_challenge", "score_threshold": 40}},
		},
	}
	api.entries[wafTestZoneA] = wafTestEntry(deployment)
	if err := a.dispatch([]string{"waf", "managed", "add", "owasp", "--rule", wafTestRuleA, "--yes"}); err != nil {
		t.Fatal(err)
	}
	writes := api.writes()
	if len(writes) != 1 || writes[0].Method != http.MethodPatch {
		t.Fatalf("expected one OWASP rule patch: %#v", writes)
	}
	params := wafTestBody(t, writes[0])["action_parameters"].(map[string]any)
	overrides := params["overrides"].(map[string]any)
	if _, exists := overrides["enabled"]; exists {
		t.Fatalf("existing OWASP deployment defaults changed: %s", compactJSON(params))
	}
	rules := overrides["rules"].([]any)
	if len(rules) != 2 {
		t.Fatalf("expected appended rule override: %s", compactJSON(params))
	}
	selected := false
	for _, item := range rules {
		rule := item.(map[string]any)
		selected = selected || (rule["id"] == wafTestRuleA && rule["enabled"] == true)
		if rule["id"] == wafTestRuleB && (rule["action"] != "managed_challenge" || stringValue(rule["score_threshold"]) != "40") {
			t.Fatalf("OWASP score configuration changed: %s", compactJSON(rule))
		}
	}
	if !selected {
		t.Fatalf("requested OWASP rule not enabled: %s", compactJSON(params))
	}
}

func TestWAFManagedAlreadyEnabledDeploymentIsUnchanged(t *testing.T) {
	a, output, _, api := newWAFTestApp(t)
	api.entries[wafTestZoneA] = wafTestEntry(wafTestDeployment(true))
	if err := a.dispatch([]string{"waf", "managed", "add", "cloudflare", "--yes", "--json"}); err != nil {
		t.Fatal(err)
	}
	if len(api.writes()) != 0 {
		t.Fatalf("already enabled deployment caused writes: %#v", api.writes())
	}
	wafTestJSONReport(t, output, "unchanged")
}

func TestWAFManagedSelectedRulesRespectPinnedVersion(t *testing.T) {
	for _, version := range []string{"42", "41"} {
		t.Run(version, func(t *testing.T) {
			a, _, _, api := newWAFTestApp(t)
			deployment := wafTestDeployment(true)
			deployment["action_parameters"].(map[string]any)["version"] = version
			api.entries[wafTestZoneA] = wafTestEntry(deployment)
			err := a.dispatch([]string{"waf", "managed", "add", "cloudflare", "--rule", wafTestRuleA, "--yes"})
			if version == "41" {
				if err == nil || len(api.writes()) != 0 {
					t.Fatalf("unverified pinned version: err=%v writes=%#v", err, api.writes())
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			writes := api.writes()
			if len(writes) != 1 {
				t.Fatalf("verified pinned version writes=%#v", writes)
			}
			if params := wafTestBody(t, writes[0])["action_parameters"].(map[string]any); params["version"] != version {
				t.Fatalf("pinned version changed: %s", compactJSON(params))
			}
		})
	}
}

func TestWAFManagedRequiresConfirmationAndDryRunNeverWrites(t *testing.T) {
	for _, test := range []struct {
		name, input string
		flags       []string
		wantWrites  int
	}{
		{"yes", "yes\n", nil, 1},
		{"no", "n\n", nil, 0},
		{"default no", "\n", nil, 0},
		{"no input", "", nil, 0},
		{"unterminated input", "y", nil, 0},
		{"dry run", "yes\n", []string{"--dry-run"}, 0},
		{"dry run with yes", "", []string{"-n", "-y"}, 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			a, output, stderr, api := newWAFTestApp(t)
			a.in = strings.NewReader(test.input)
			args := append([]string{"waf", "managed", "add", "cloudflare", "--json"}, test.flags...)
			err := a.dispatch(args)
			if test.wantWrites > 0 && err != nil {
				t.Fatal(err)
			}
			if len(api.writes()) != test.wantWrites {
				t.Fatalf("writes=%d want=%d error=%v", len(api.writes()), test.wantWrites, err)
			}
			if len(test.flags) == 0 && !strings.Contains(strings.ToLower(stderr.String()), "are you sure") {
				t.Fatalf("missing confirmation prompt on stderr: %s", stderr)
			}
			if len(test.flags) > 0 {
				if err != nil {
					t.Fatal(err)
				}
				wafTestJSONReport(t, output, "planned")
			} else if test.wantWrites > 0 {
				wafTestJSONReport(t, output, "applied")
			}
		})
	}
}

func TestWAFManagedStaleEntrypointPreventsMutation(t *testing.T) {
	a, output, _, api := newWAFTestApp(t)
	api.entries[wafTestZoneA] = wafTestEntry(wafTestDeployment(false))
	reads := 0
	api.hook = func(r request) (response, error, bool) {
		if r.Method == http.MethodGet && strings.HasSuffix(r.URL, "/entrypoint") {
			reads++
			if reads == 2 {
				api.entries[wafTestZoneA]["version"] = "8"
			}
		}
		return response{}, nil, false
	}
	if err := a.dispatch([]string{"waf", "managed", "add", "cloudflare", "--yes", "--json"}); err == nil {
		t.Fatal("expected concurrent modification to fail")
	}
	if reads != 2 || len(api.writes()) != 0 {
		t.Fatalf("stale entrypoint: reads=%d writes=%#v", reads, api.writes())
	}
	wafTestJSONReport(t, output, "failed")
}

func TestWAFManagedStopsAfterFailedMutationWithoutRetrying(t *testing.T) {
	for _, test := range []struct {
		name  string
		reply response
		err   error
	}{
		{"server", wafTestFailure(503), nil},
		{"rate limit", wafTestFailure(429), nil},
		{"transport", response{}, errors.New("connection reset after sending body")},
		{"invalid success", wafTestEnvelope(map[string]any{}), nil},
	} {
		t.Run(test.name, func(t *testing.T) {
			a, output, _, api := newWAFTestApp(t, wafTestZone(wafTestZoneA, "alpha.example"), wafTestZone(wafTestZoneB, "beta.example"), wafTestZone(wafTestZoneC, "gamma.example"))
			api.hook = func(r request) (response, error, bool) {
				return test.reply, test.err, r.Method != http.MethodGet && strings.Contains(r.URL, wafTestZoneB)
			}
			if err := a.dispatch([]string{"waf", "managed", "add", "cloudflare", "--yes", "--json"}); err == nil {
				t.Fatal("expected mutation failure")
			}
			writes := api.writes()
			if len(writes) != 2 || !strings.Contains(writes[0].URL, wafTestZoneA) || !strings.Contains(writes[1].URL, wafTestZoneB) {
				t.Fatalf("must stop after the first failed mutation without retry: %#v", writes)
			}
			wafTestJSONReport(t, output, "applied", "failed", "not_applied")
		})
	}
}

func TestWAFManagedRejectsWrongAccountAndConflictingZoneDuplicates(t *testing.T) {
	for _, test := range []string{"wrong account", "conflicting duplicate"} {
		t.Run(test, func(t *testing.T) {
			zone := wafTestZone(wafTestZoneA, "alpha.example")
			a, _, _, api := newWAFTestApp(t, zone)
			if test == "wrong account" {
				zone["account"] = map[string]any{"id": "ffffffffffffffffffffffffffffffff"}
			} else {
				api.pages = [][]any{{zone, wafTestZone(wafTestZoneA, "different.example")}}
			}
			if err := a.dispatch([]string{"waf", "managed", "add", "cloudflare", "--yes"}); err == nil {
				t.Fatal("invalid account zone listing accepted")
			}
			if len(api.writes()) != 0 {
				t.Fatal("invalid zone listing caused mutation")
			}
		})
	}
}

func TestWAFManagedIncompleteZoneListingPreventsEveryWAFRequest(t *testing.T) {
	zone := wafTestZone(wafTestZoneA, "alpha.example")
	for _, test := range []struct {
		name  string
		pages []map[string]any
	}{
		{"malformed row", []map[string]any{{"result": []any{zone, nil}, "result_info": map[string]any{"page": 1, "total_pages": 1}}}},
		{"missing pagination", []map[string]any{{"result": []any{zone}}}},
		{"missing page", []map[string]any{{"result": []any{zone}, "result_info": map[string]any{"total_pages": 1}}}},
		{"wrong page", []map[string]any{{"result": []any{zone}, "result_info": map[string]any{"page": 2, "total_pages": 2}}}},
		{"invalid page count", []map[string]any{{"result": []any{zone}, "result_info": map[string]any{"page": 1, "total_pages": 1.5}}}},
		{"changing page count", []map[string]any{
			{"result": []any{zone}, "result_info": map[string]any{"page": 1, "total_pages": 2}},
			{"result": []any{wafTestZone(wafTestZoneB, "beta.example")}, "result_info": map[string]any{"page": 2, "total_pages": 3}},
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			a, _, _, api := newWAFTestApp(t)
			api.hook = func(r request) (response, error, bool) {
				u, err := url.Parse(r.URL)
				if err != nil {
					t.Fatal(err)
				}
				if u.Path != "/client/v4/zones" {
					return response{}, nil, false
				}
				page, _ := strconv.Atoi(u.Query().Get("page"))
				if page < 1 || page > len(test.pages) {
					t.Fatalf("continued past inconsistent pagination: %s", r.URL)
				}
				envelope := test.pages[page-1]
				envelope["success"] = true
				return response{Status: http.StatusOK, Body: compactJSON(envelope)}, nil, true
			}
			if err := a.dispatch([]string{"waf", "managed", "add", "cloudflare", "--yes"}); err == nil {
				t.Fatal("incomplete account zone listing accepted")
			}
			for _, r := range api.requests {
				if r.Method != http.MethodGet || strings.Contains(r.URL, "/rulesets") {
					t.Fatalf("incomplete zone list caused WAF request: %s %s", r.Method, r.URL)
				}
			}
		})
	}
}

func TestWAFManagedAliasesAndExplicitAccount(t *testing.T) {
	for alias, id := range map[string]string{"cloudflare": wafTestManagedID, "owasp": wafTestOWASPID, wafTestManagedID: wafTestManagedID} {
		t.Run(alias, func(t *testing.T) {
			a, _, _, api := newWAFTestApp(t)
			a.env.values["CF_ACCOUNT_ID"] = "ffffffffffffffffffffffffffffffff"
			if err := a.dispatch([]string{"waf", "managed", "add", alias, "--account", testAccountID, "--yes"}); err != nil {
				t.Fatal(err)
			}
			writes := api.writes()
			if len(writes) != 1 || !strings.Contains(string(writes[0].Body), `"id":"`+id+`"`) {
				t.Fatalf("alias did not deploy expected ruleset %s: %#v", id, writes)
			}
		})
	}
}

func TestWAFManagedInvalidArgumentsMakeNoRequests(t *testing.T) {
	for _, args := range [][]string{
		{"waf", "managed", "add"},
		{"waf", "managed", "add", "unknown"},
		{"waf", "managed", "add", "cloudflare", "--rule", "invalid"},
		{"waf", "managed", "add", "cloudflare", "--exclude", ""},
		{"waf", "managed", "add", "cloudflare", "--exclude"},
		{"waf", "managed", "add", "cloudflare", "--unknown"},
		{"waf", "managed", "add", "cloudflare", "extra"},
	} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			a, _, _, api := newWAFTestApp(t)
			if err := a.dispatch(args); err == nil {
				t.Fatal("invalid arguments accepted")
			}
			if len(api.requests) != 0 {
				t.Fatalf("invalid arguments made requests: %#v", api.requests)
			}
		})
	}
}

func TestWAFHelpIsOfflineAndUsesExecutableName(t *testing.T) {
	for _, args := range [][]string{
		{"waf", "--help"},
		{"waf", "managed", "--help"},
		{"waf", "managed", "add", "--help"},
		{"waf", "managed", "add", "cloudflare", "--help"},
	} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			var output bytes.Buffer
			a := &App{out: &output}
			if handled, code := a.handleHelp(args); !handled || code != 0 || !strings.Contains(output.String(), "cf waf") || !strings.Contains(output.String(), "Full guide") {
				t.Fatalf("offline help failed: handled=%t code=%d output=%s", handled, code, &output)
			}
		})
	}
	for _, args := range [][]string{{"waf"}, {"waf", "managed"}} {
		var output bytes.Buffer
		a := &App{out: &output}
		if !isScopedUsageOnlyCommand(args) {
			t.Errorf("scoped help would require authentication: %v", args)
		}
		if err := a.dispatch(args); err != nil || output.String() != helpText(nil, strings.Join(args, " ")) {
			t.Errorf("scoped offline help failed: args=%v error=%v output=%s", args, err, &output)
		}
	}
	if got := renderFullHelp("waf", "renamed-cf"); !strings.Contains(got, "renamed-cf waf managed add") || strings.Contains(got, " cf waf") {
		t.Fatalf("help does not use renamed executable: %s", got)
	}
	if !strings.Contains(helpText(nil, ""), "  waf ") {
		t.Fatal("root help is missing WAF commands")
	}
}
