package app

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

type wafGetNoInput struct{}

func (wafGetNoInput) Read([]byte) (int, error) {
	panic("waf managed get must not read stdin")
}

func wafGetReport(t *testing.T, output *bytes.Buffer, rulesetID string, statuses map[string]string) map[string]map[string]any {
	t.Helper()
	var report struct {
		AccountID string           `json:"account_id"`
		RulesetID string           `json:"ruleset_id"`
		Zones     []map[string]any `json:"zones"`
	}
	if err := json.Unmarshal(output.Bytes(), &report); err != nil {
		t.Fatalf("stdout must contain exactly one JSON report: %s (%v)", output, err)
	}
	if report.AccountID != testAccountID || report.RulesetID != rulesetID {
		t.Fatalf("incorrect report account/ruleset: %s", output)
	}
	if len(report.Zones) != len(statuses) {
		t.Fatalf("expected %d unique zones: %s", len(statuses), output)
	}
	result := make(map[string]map[string]any, len(report.Zones))
	for _, zone := range report.Zones {
		id, _ := zone["id"].(string)
		name, _ := zone["name"].(string)
		want, exists := statuses[id]
		if !exists || result[id] != nil || name == "" || zone["status"] != want {
			t.Fatalf("unexpected zone result (want statuses %#v): %#v", statuses, zone)
		}
		result[id] = zone
	}
	return result
}

func wafGetAssertReads(t *testing.T, api *wafTestAPI, zoneIDs ...string) {
	t.Helper()
	want := make(map[string]int, len(zoneIDs))
	for _, id := range zoneIDs {
		want[id]++
	}
	got := make(map[string]int)
	for _, r := range api.requests {
		if r.Method != http.MethodGet {
			t.Fatalf("get must be read-only: %s %s", r.Method, r.URL)
		}
		u, err := url.Parse(r.URL)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(u.Path, "/rulesets") {
			continue
		}
		parts := strings.Split(strings.Trim(strings.TrimPrefix(u.Path, "/client/v4"), "/"), "/")
		if len(parts) != 6 || parts[0] != "zones" || parts[2] != "rulesets" || parts[3] != "phases" || parts[4] != wafTestPhase || parts[5] != "entrypoint" {
			t.Fatalf("get must inspect only the zone phase entrypoint: %s", r.URL)
		}
		got[parts[1]]++
	}
	if len(got) != len(want) {
		t.Fatalf("unexpected WAF reads: got %#v, want %#v", got, want)
	}
	for id, count := range want {
		if got[id] != count {
			t.Fatalf("unexpected entrypoint read count for %s: got %d, want %d", id, got[id], count)
		}
	}
}

func TestWAFManagedGetDeploymentStates(t *testing.T) {
	for _, test := range []struct {
		name   string
		entry  func() map[string]any
		status string
	}{
		{"enabled", func() map[string]any { return wafTestEntry(wafTestDeployment(true)) }, "enabled"},
		{"disabled", func() map[string]any { return wafTestEntry(wafTestDeployment(false)) }, "disabled"},
		{"enabled omitted defaults true", func() map[string]any {
			rule := wafTestDeployment(true)
			delete(rule, "enabled")
			return wafTestEntry(rule)
		}, "enabled"},
		{"no entrypoint", func() map[string]any { return nil }, "not_deployed"},
		{"empty entrypoint", func() map[string]any {
			entry := wafTestEntry()
			entry["rules"] = []any{}
			return entry
		}, "not_deployed"},
		{"other ruleset only", func() map[string]any {
			rule := wafTestDeployment(true)
			rule["action_parameters"].(map[string]any)["id"] = wafTestOWASPID
			return wafTestEntry(rule)
		}, "not_deployed"},
	} {
		t.Run(test.name, func(t *testing.T) {
			a, output, diagnostics, api := newWAFTestApp(t)
			a.in = wafGetNoInput{}
			api.entries[wafTestZoneA] = test.entry()
			if err := a.dispatch([]string{"waf", "managed", "get", wafTestManagedID, "--json"}); err != nil {
				t.Fatal(err)
			}
			wafGetReport(t, output, wafTestManagedID, map[string]string{wafTestZoneA: test.status})
			wafGetAssertReads(t, api, wafTestZoneA)
			if strings.Contains(strings.ToLower(diagnostics.String()), "are you sure") {
				t.Fatalf("get must not prompt: %s", diagnostics)
			}
		})
	}
}

func TestWAFManagedGetExclusionsPaginateAndDeduplicateZones(t *testing.T) {
	a, output, _, api := newWAFTestApp(t)
	alpha := wafTestZone(wafTestZoneA, "alpha.example")
	beta := wafTestZone(wafTestZoneB, "beta.example")
	gamma := wafTestZone(wafTestZoneC, "gamma.example")
	gamma["status"] = "pending"
	api.pages = [][]any{{alpha, beta}, {gamma, gamma}}
	api.entries[wafTestZoneC] = wafTestEntry(wafTestDeployment(true))
	a.in = wafGetNoInput{}
	if err := a.dispatch([]string{"waf", "managed", "get", "cloudflare", "--exclude", "ALPHA.EXAMPLE.", "--exclude", wafTestZoneB, "--exclude", "alpha.example", "--json"}); err != nil {
		t.Fatal(err)
	}
	wafGetReport(t, output, wafTestManagedID, map[string]string{wafTestZoneA: "excluded", wafTestZoneB: "excluded", wafTestZoneC: "enabled"})
	wafGetAssertReads(t, api, wafTestZoneC)
}

func TestWAFManagedGetExclusionsValidatedBeforeWAFReads(t *testing.T) {
	t.Run("unknown exclusion", func(t *testing.T) {
		a, _, _, api := newWAFTestApp(t)
		if err := a.dispatch([]string{"waf", "managed", "get", "cloudflare", "--exclude", "typo.example"}); err == nil {
			t.Fatal("unknown exclusion must be rejected")
		}
		wafGetAssertReads(t, api)
	})
	t.Run("all excluded", func(t *testing.T) {
		a, output, _, api := newWAFTestApp(t)
		if err := a.dispatch([]string{"waf", "managed", "get", "cloudflare", "--exclude", wafTestZoneA, "--json"}); err != nil {
			t.Fatal(err)
		}
		wafGetReport(t, output, wafTestManagedID, map[string]string{wafTestZoneA: "excluded"})
		wafGetAssertReads(t, api)
	})
}

func TestWAFManagedGetPreservesScopeAndOverrides(t *testing.T) {
	const expression = `(http.host eq "protected.example")`
	overrides := map[string]any{
		"enabled": false,
		"rules": []any{
			map[string]any{"id": wafTestRuleA, "enabled": true},
			map[string]any{"id": wafTestRuleB, "enabled": false, "action": "log"},
		},
	}
	for _, asJSON := range []bool{true, false} {
		name := "text"
		if asJSON {
			name = "json"
		}
		t.Run(name, func(t *testing.T) {
			a, output, diagnostics, api := newWAFTestApp(t)
			rule := wafTestDeployment(true)
			rule["expression"] = expression
			rule["action_parameters"].(map[string]any)["overrides"] = overrides
			api.entries[wafTestZoneA] = wafTestEntry(rule)
			a.in = wafGetNoInput{}
			args := []string{"waf", "managed", "get", "cloudflare"}
			if asJSON {
				args = append(args, "--json")
			}
			if err := a.dispatch(args); err != nil {
				t.Fatal(err)
			}
			if asJSON {
				zones := wafGetReport(t, output, wafTestManagedID, map[string]string{wafTestZoneA: "enabled"})
				encoded := string(compactJSON(zones[wafTestZoneA]))
				for _, detail := range []string{string(compactJSON(expression)), string(compactJSON(overrides)), wafTestExecute} {
					if !strings.Contains(encoded, detail) {
						t.Errorf("JSON must preserve deployment scope and overrides (%s): %s", detail, output)
					}
				}
			} else {
				text := output.String() + diagnostics.String()
				if !strings.Contains(text, expression) || !strings.Contains(strings.ToLower(text), "override") {
					t.Fatalf("text report must show scope and explain overrides: %s", text)
				}
				if !strings.Contains(strings.ToLower(text), "deployment") || !strings.Contains(strings.ToLower(text), "rule") {
					t.Fatalf("text must explain the distinction between deployment and underlying rules: %s", text)
				}
			}
			wafGetAssertReads(t, api, wafTestZoneA)
		})
	}
}

func TestWAFManagedGetContinuesAfterZoneReadError(t *testing.T) {
	a, output, _, api := newWAFTestApp(t, wafTestZone(wafTestZoneA, "alpha.example"), wafTestZone(wafTestZoneB, "beta.example"), wafTestZone(wafTestZoneC, "gamma.example"))
	api.entries[wafTestZoneB] = wafTestEntry(wafTestDeployment(false))
	api.hook = func(r request) (response, error, bool) {
		if strings.Contains(r.URL, "/zones/"+wafTestZoneA+"/") {
			return wafTestFailure(http.StatusForbidden), nil, true
		}
		return response{}, nil, false
	}
	if err := a.dispatch([]string{"waf", "managed", "get", "cloudflare", "--json"}); err == nil {
		t.Fatal("partial read failure must produce a nonzero result")
	}
	zones := wafGetReport(t, output, wafTestManagedID, map[string]string{wafTestZoneA: "error", wafTestZoneB: "disabled", wafTestZoneC: "not_deployed"})
	if detail, _ := zones[wafTestZoneA]["error"].(string); detail == "" {
		t.Fatalf("failed zone must include error details: %s", output)
	}
	wafGetAssertReads(t, api, wafTestZoneA, wafTestZoneB, wafTestZoneC)
}

func TestWAFManagedGetRejectsMalformedEntrypoints(t *testing.T) {
	for _, test := range []struct {
		name   string
		change func(map[string]any)
	}{
		{"duplicate deployments", func(entry map[string]any) {
			duplicate := wafTestDeployment(false)
			duplicate["id"] = wafTestRuleA
			entry["rules"] = append(entry["rules"].([]any), duplicate)
		}},
		{"wrong phase", func(entry map[string]any) { entry["phase"] = "http_request_firewall_custom" }},
		{"missing rules", func(entry map[string]any) { delete(entry, "rules") }},
		{"null rules", func(entry map[string]any) { entry["rules"] = nil }},
		{"invalid rule", func(entry map[string]any) { entry["rules"] = []any{nil} }},
		{"invalid enabled", func(entry map[string]any) { entry["rules"].([]any)[0].(map[string]any)["enabled"] = "true" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			a, output, _, api := newWAFTestApp(t)
			entry := wafTestEntry(wafTestDeployment(true))
			test.change(entry)
			api.entries[wafTestZoneA] = entry
			if err := a.dispatch([]string{"waf", "managed", "get", "cloudflare", "--json"}); err == nil {
				t.Fatal("malformed deployment must not be reported as enabled or absent")
			}
			wafGetReport(t, output, wafTestManagedID, map[string]string{wafTestZoneA: "error"})
			wafGetAssertReads(t, api, wafTestZoneA)
		})
	}
}

func TestWAFManagedGetAliasesAndExplicitAccount(t *testing.T) {
	for alias, id := range map[string]string{"cloudflare": wafTestManagedID, "owasp": wafTestOWASPID, wafTestManagedID: wafTestManagedID} {
		for _, flag := range []string{"--account", "--account-id"} {
			t.Run(alias+flag, func(t *testing.T) {
				a, output, _, api := newWAFTestApp(t)
				a.env.values["CF_ACCOUNT_ID"] = "ffffffffffffffffffffffffffffffff"
				rule := wafTestDeployment(true)
				rule["action_parameters"].(map[string]any)["id"] = id
				api.entries[wafTestZoneA] = wafTestEntry(rule)
				if err := a.dispatch([]string{"waf", "managed", "get", alias, flag, testAccountID, "--json"}); err != nil {
					t.Fatal(err)
				}
				wafGetReport(t, output, id, map[string]string{wafTestZoneA: "enabled"})
				wafGetAssertReads(t, api, wafTestZoneA)
			})
		}
	}
}

func TestWAFManagedGetResolvesAccountNameOrSoleAccount(t *testing.T) {
	for _, explicitName := range []bool{true, false} {
		name := "sole account"
		if explicitName {
			name = "account name"
		}
		t.Run(name, func(t *testing.T) {
			a, output, _, api := newWAFTestApp(t)
			a.env.values["CF_ACCOUNT_ID"] = ""
			a.in = wafGetNoInput{}
			accountsRead := 0
			api.hook = func(r request) (response, error, bool) {
				u, err := url.Parse(r.URL)
				if err != nil {
					t.Fatal(err)
				}
				if u.Path != "/client/v4/accounts" {
					return response{}, nil, false
				}
				accountsRead++
				accounts := []any{map[string]any{"id": testAccountID, "name": "Example"}}
				if explicitName {
					accounts = append(accounts, map[string]any{"id": "ffffffffffffffffffffffffffffffff", "name": "Other account"})
				}
				return wafTestEnvelope(accounts), nil, true
			}
			args := []string{"waf", "managed", "get", "cloudflare", "--json"}
			if explicitName {
				args = append(args, "--account", "Example")
			}
			if err := a.dispatch(args); err != nil {
				t.Fatal(err)
			}
			if accountsRead != 1 {
				t.Fatalf("expected one account lookup, got %d", accountsRead)
			}
			wafGetReport(t, output, wafTestManagedID, map[string]string{wafTestZoneA: "not_deployed"})
			wafGetAssertReads(t, api, wafTestZoneA)
		})
	}
}

func TestWAFManagedGetInvalidArgumentsMakeNoRequests(t *testing.T) {
	for _, tail := range [][]string{
		{}, {"unknown"}, {"cloudflare", "extra"}, {"cloudflare", "--unknown"},
		{"cloudflare", "--exclude"}, {"cloudflare", "--exclude", ""},
		{"cloudflare", "--rule", wafTestRuleA}, {"cloudflare", "--yes"}, {"cloudflare", "-y"},
		{"cloudflare", "--dry-run"}, {"cloudflare", "-n"},
	} {
		t.Run(strings.Join(tail, " "), func(t *testing.T) {
			a, _, _, api := newWAFTestApp(t)
			a.in = wafGetNoInput{}
			if err := a.dispatch(append([]string{"waf", "managed", "get"}, tail...)); err == nil {
				t.Fatal("invalid get arguments accepted")
			}
			if len(api.requests) != 0 {
				t.Fatalf("invalid arguments made API requests: %#v", api.requests)
			}
		})
	}
}

func TestWAFManagedGetHelpIsOffline(t *testing.T) {
	for _, args := range [][]string{
		{"waf", "managed", "get", "--help"},
		{"waf", "managed", "get", wafTestManagedID, "--help"},
	} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			var output bytes.Buffer
			a := &App{out: &output, in: wafGetNoInput{}}
			if handled, code := a.handleHelp(args); !handled || code != 0 || !strings.Contains(output.String(), "waf managed get") {
				t.Fatalf("get help must be available without config, credentials, or stdin: handled=%t code=%d output=%s", handled, code, &output)
			}
		})
	}
}
