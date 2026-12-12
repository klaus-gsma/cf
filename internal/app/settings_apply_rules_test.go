package app

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func settingsApplyRulesBaseline(t *testing.T, rules ...string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "baseline.json")
	baseline := `{"schema_version":1,"name":"multiple constraints","rules":[` + strings.Join(rules, ",") + `]}`
	if err := os.WriteFile(path, []byte(baseline), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

const (
	settingsMinTTL = `{"path":"browser_cache_ttl","operator":"min","value":3600,"remediation":3600}`
	settingsMaxTTL = `{"path":"browser_cache_ttl","operator":"max","value":14400,"remediation":14400}`
)

func TestSettingsApplyUsesFailedRuleForPatchAndReport(t *testing.T) {
	for _, tc := range []struct {
		name, first, second string
	}{
		{"minimum first", settingsMinTTL, settingsMaxTTL},
		{"maximum first", settingsMaxTTL, settingsMinTTL},
		{"passing rule needs no remedy", `{"path":"browser_cache_ttl","operator":"min","value":3600}`, settingsMaxTTL},
		{"same operator", `{"path":"browser_cache_ttl","operator":"max","value":86400,"remediation":3600}`, settingsMaxTTL},
	} {
		t.Run(tc.name, func(t *testing.T) {
			zones := []settingsApplyCountsZone{{
				id: settingsApplyCountsAlphaID, name: "alpha.example",
				settings: []any{map[string]any{"id": "browser_cache_ttl", "editable": true, "value": 28800}},
			}}
			app, fake, out, _ := newSettingsApplyCountsApp(t, zones)
			err := app.runSettingsBaselineApply([]string{
				settingsApplyRulesBaseline(t, tc.first, tc.second), "--all-zones", "--account", settingsApplyCountsAccountID, "--yes", "--json",
			})
			if err != nil {
				t.Fatalf("apply: %v\n%s", err, out)
			}
			patches := settingsApplyCountsPatchRequests(fake.requests)
			if len(patches) != 1 || !strings.HasSuffix(patches[0].url, "/settings/browser_cache_ttl") || patches[0].body != `{"value":14400}` {
				t.Fatalf("unexpected PATCH requests: %#v", patches)
			}
			var plan settingsApplyPlan
			if err := json.Unmarshal(out.Bytes(), &plan); err != nil {
				t.Fatal(err)
			}
			if len(plan.Errors) != 0 || len(plan.Updates) != 1 || len(plan.Updates[0].Changes) != 1 {
				t.Fatalf("unexpected plan: %#v", plan)
			}
			change := plan.Updates[0].Changes[0]
			if change.Path != "browser_cache_ttl" || change.Operator != "max" || change.Expected != float64(14400) ||
				change.Before != float64(28800) || change.After != float64(14400) {
				t.Fatalf("change describes the wrong rule: %#v", change)
			}
		})
	}
}

func TestSettingsApplyRejectsInvalidCombinedPlanBeforePatch(t *testing.T) {
	for _, tc := range []struct {
		name, first, second, reason string
	}{
		{"passing minimum would fail", settingsMinTTL,
			`{"path":"browser_cache_ttl","operator":"max","value":14400,"remediation":1800}`,
			"remediation does not satisfy the rule (rules[0], min)"},
		{"passing child becomes unknown", `{"path":"security_header.enabled","operator":"eq","value":true}`,
			`{"path":"security_header","operator":"eq","value":{"max_age":3600}}`,
			"setting is missing (rules[0], eq)"},
		{"no remedy on failed rule", settingsMinTTL,
			`{"path":"browser_cache_ttl","operator":"max","value":14400}`,
			"failing rule has no remediation value (rules[1], max)"},
		{"competing values", settingsMaxTTL,
			`{"path":"browser_cache_ttl","operator":"max","value":7200,"remediation":7200}`,
			"another remediation overrides the requested value (rules[0], max)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			settings := append(settingsApplyCountsDetails(true, 0, "off"), map[string]any{"id": "browser_cache_ttl", "editable": true, "value": 28800})
			zones := []settingsApplyCountsZone{{id: settingsApplyCountsAlphaID, name: "alpha.example", settings: settings}}
			app, fake, _, stderr := newSettingsApplyCountsApp(t, zones)
			err := app.runSettingsBaselineApply([]string{
				settingsApplyRulesBaseline(t, tc.first, tc.second), "--all-zones", "--account", settingsApplyCountsAccountID, "--yes",
			})
			if err == nil || !strings.Contains(stderr.String(), tc.reason) {
				t.Fatalf("expected %q, got %v\n%s", tc.reason, err, stderr)
			}
			if patches := settingsApplyCountsPatchRequests(fake.requests); len(patches) != 0 {
				t.Fatalf("unexpected PATCH requests: %#v", patches)
			}
		})
	}
}
