package app

import (
	"context"
	"fmt"
	"net/http"
	"testing"
)

func TestSettingsZonePages(t *testing.T) {
	zone := func(i int) map[string]any {
		return map[string]any{
			"id": fmt.Sprintf("%032x", i), "name": fmt.Sprintf("zone%d.example.com", i),
			"account": map[string]any{"id": testAccountID}, "status": "active",
		}
	}
	one := []any{zone(1)}
	two := []any{zone(2)}
	full := make([]any, 50)
	for i := range full {
		full[i] = zone(i + 1)
	}
	foreign := zone(2)
	foreign["account"] = map[string]any{"id": "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"}
	inactive := zone(2)
	inactive["status"] = "pending"
	p1 := map[string]any{"page": 1, "per_page": 1, "count": 1, "total_count": 2}
	p2 := map[string]any{"page": 2, "per_page": 1, "count": 1, "total_count": 2}
	for _, tc := range []struct {
		name  string
		pages []response
		valid bool
	}{
		{"derive pages from count", []response{
			settingsApplyCountsResponse(one, p1), settingsApplyCountsResponse(two, p2),
		}, true},
		{"missing totals on a full page", []response{settingsApplyCountsResponse(full, nil)}, false},
		{"misreported count", []response{settingsApplyCountsResponse(one, map[string]any{"count": 2})}, false},
		{"repeated page", []response{
			settingsApplyCountsResponse(one, p1), settingsApplyCountsResponse(two, p1),
		}, false},
		{"duplicate zone", []response{
			settingsApplyCountsResponse(one, p1), settingsApplyCountsResponse(one, p2),
		}, false},
		{"changed count", []response{
			settingsApplyCountsResponse(one, p1), settingsApplyCountsResponse([]any{zone(2), zone(3)}, map[string]any{"total_pages": 2, "total_count": 3}),
		}, false},
		{"malformed zone", []response{settingsApplyCountsResponse([]any{zone(1), nil}, nil)}, false},
		{"unverified zone", []response{settingsApplyCountsResponse([]any{zone(1), map[string]any{"id": zone(2)["id"], "name": "test.example.com", "status": "active"}}, nil)}, false},
		{"different account", []response{settingsApplyCountsResponse([]any{zone(1), foreign}, nil)}, false},
		{"wrong status", []response{settingsApplyCountsResponse([]any{zone(1), inactive}, nil)}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			requests := 0
			app, _ := newCompletionTestApp(nil, transportFunc(func(_ context.Context, r request) (response, error) {
				requests++
				want := fmt.Sprintf("%s/zones?per_page=50&page=%d&account.id=%s&status=active", cloudflareAPIBase, requests, testAccountID)
				if requests > len(tc.pages) || r.Method != http.MethodGet || r.URL != want {
					t.Fatalf("unexpected request %s %s", r.Method, r.URL)
				}
				return tc.pages[requests-1], nil
			}))
			zones, err := app.fetchSettingsZones(&settingsOptions{accountRef: testAccountID})
			if tc.valid {
				if err != nil || len(zones) != 2 || zones[1].Zone.Name != "zone2.example.com" {
					t.Fatalf("zones=%v err=%v", zones, err)
				}
			} else if err == nil || len(zones) != 0 {
				t.Fatalf("accepted incomplete listing: zones=%v err=%v", zones, err)
			}
		})
	}
}
