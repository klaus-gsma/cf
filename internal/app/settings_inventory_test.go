package app

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"
)

func TestSettingsScanPreservesSuccessfulReads(t *testing.T) {
	const base = cloudflareAPIBase + "/zones/" + settingsApplyCountsAlphaID + "/settings/"
	var reads []string
	a, _ := newCompletionTestApp(nil, transportFunc(func(_ context.Context, r request) (response, error) {
		if r.Method != http.MethodGet || !strings.HasPrefix(r.URL, base) {
			t.Fatalf("unexpected request: %s %s", r.Method, r.URL)
		}
		id := strings.TrimPrefix(r.URL, base)
		reads = append(reads, id)
		switch id {
		case "denied":
			return response{Status: http.StatusForbidden}, nil
		case "broken":
			return settingsApplyCountsResponse(map[string]any{"id": id, "value": nil}, nil), nil
		case "missing":
			return response{Status: http.StatusNotFound}, nil
		case "future_setting":
			return settingsApplyCountsResponse(map[string]any{
				"id": id, "value": map[string]any{"count": 0, "enabled": false}, "editable": false,
			}, nil), nil
		}
		t.Fatalf("unexpected setting %q", id)
		return response{}, nil
	}))
	baseline := &settingsBaseline{}
	for _, path := range []string{"missing", "denied.child", "broken", "future_setting.absent", "future_setting.enabled"} {
		baseline.Rules = append(baseline.Rules, settingsRule{
			Path: path, Operator: "missing", Raw: map[string]any{"path": path, "operator": "missing"},
		})
	}
	scan := settingsScan{app: a}
	zones := []settingsZoneWithAccount{{Zone: settingsZone{ID: settingsApplyCountsAlphaID}}}
	entries, err := scan.read(zones, settingsRuleIDs(baseline))
	if err != nil || len(entries) != 1 || !slices.Equal(reads, []string{"broken", "denied", "future_setting", "missing"}) {
		t.Fatalf("err=%v entries=%v reads=%v", err, entries, reads)
	}
	entry := entries[0]
	if entry.Error != nil || len(entry.SettingErrors) != 3 || len(entry.Settings) != 1 || entry.SettingDetails["future_setting"]["editable"] != false {
		t.Fatalf("partial inventory: %s", jsonString(entry))
	}
	want := map[string]string{
		"broken": "UNKNOWN", "denied.child": "UNKNOWN", "missing": "UNKNOWN",
		"future_setting.absent": "PASS", "future_setting.enabled": "FAIL",
	}
	for _, result := range settingsEvaluate(entries, baseline) {
		path := result.Rule["path"].(string)
		if want[path] != result.Status {
			t.Fatalf("unexpected result for %s: %+v", path, result)
		}
		delete(want, path)
	}
	if len(want) != 0 {
		t.Fatalf("missing evaluations: %v", want)
	}
	rows := settingsFlattenInventory(entries)
	if len(rows) != 5 || rows[0]["path"] != "broken" || rows[0]["status"] != "UNKNOWN" ||
		rows[2]["path"] != "future_setting.count" || jsonString(rows[2]["value"]) != "0" || rows[3]["value"] != false {
		t.Fatalf("flattened partial inventory: %s", jsonString(rows))
	}
	if rows := settingsLookupRows(entries, "denied.*"); len(rows) != 1 || rows[0]["error"] == nil {
		t.Fatalf("lost setting failure during lookup: %v", rows)
	}
}

func TestSettingsScanStopsAfterAuthenticationOrRateLimit(t *testing.T) {
	for _, status := range []int{http.StatusUnauthorized, http.StatusTooManyRequests} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			calls := 0
			a, _ := newCompletionTestApp(nil, transportFunc(func(_ context.Context, r request) (response, error) {
				calls++
				if strings.HasSuffix(r.URL, "/settings/ssl") {
					return settingsApplyCountsResponse(map[string]any{"id": "ssl", "value": "strict"}, nil), nil
				}
				return response{Status: status}, nil
			}))
			scan := settingsScan{app: a}
			first, err := scan.read([]settingsZoneWithAccount{{Zone: settingsZone{ID: settingsApplyCountsAlphaID}}}, []string{"ssl", "tls_1_3", "websockets"})
			if err != nil || len(first) != 1 || first[0].Settings["ssl"] != "strict" || len(first[0].SettingErrors) != 2 {
				t.Fatalf("lost progress: err=%v entries=%v", err, first)
			}
			next, err := scan.read([]settingsZoneWithAccount{{Zone: settingsZone{ID: settingsApplyCountsBetaID}}}, []string{"ssl"})
			if err != nil || len(next) != 1 || next[0].Error == nil || calls != 2 {
				t.Fatalf("continued after HTTP %d: err=%v entries=%v requests=%d", status, err, next, calls)
			}
		})
	}
}

func TestSettingsScanRejectsUnsafePathsAndCancellation(t *testing.T) {
	a, _ := newCompletionTestApp(nil, transportFunc(func(_ context.Context, r request) (response, error) {
		t.Fatalf("unexpected request to %q", r.URL)
		return response{}, nil
	}))
	scan := settingsScan{app: a}
	zones := []settingsZoneWithAccount{{Zone: settingsZone{ID: settingsApplyCountsAlphaID}}}
	for _, id := range []string{"", "..", "a.b", "a/b", "a?b", "a%2Fb"} {
		if _, err := scan.read(zones, []string{id}); err == nil {
			t.Errorf("accepted invalid ID %q", id)
		}
	}
	ctx, cancel := context.WithCancel(a.ctx)
	a.ctx = ctx
	cancel()
	if _, err := scan.read(zones, []string{"ssl"}); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled scan: %v", err)
	}
}
