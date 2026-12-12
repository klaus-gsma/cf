package app

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

func TestAccountAdminListAndInfo(t *testing.T) {
	const other = "11111111111111111111111111111111"
	a, out := newCompletionTestApp(map[string]string{"CF_ACCOUNT_ID": other}, transportFunc(func(_ context.Context, r request) (response, error) {
		if r.Method != http.MethodGet {
			t.Fatalf("unexpected method %s", r.Method)
		}
		switch r.URL {
		case cloudflareAPIBase + "/accounts?per_page=50&page=1":
			return response{Status: 200, Body: compactJSON(map[string]any{
				"success":     true,
				"result_info": map[string]int{"page": 1, "per_page": 1, "total_count": 2},
				"result":      []any{map[string]string{"name": "Secondary", "id": other}},
			})}, nil
		case cloudflareAPIBase + "/accounts?per_page=50&page=2":
			return response{Status: 200, Body: compactJSON(map[string]any{
				"success":     true,
				"result_info": map[string]int{"page": 2, "per_page": 1, "total_count": 2},
				"result":      []any{map[string]string{"name": "First account", "id": testAccountID}},
			})}, nil
		case cloudflareAPIBase + "/accounts/" + testAccountID:
			return zoneRateTestEnvelope(map[string]any{
				"name": "First account", "id": testAccountID, "type": "standard",
				"settings": map[string]bool{"enforce_twofactor": false},
			}), nil
		default:
			t.Fatalf("unexpected request %s", r.URL)
			return response{}, nil
		}
	}))
	if err := a.runAccountAdmin([]string{"list", "--json"}); err != nil {
		t.Fatal(err)
	}
	var accounts []map[string]string
	if err := decodeJSON(out.Bytes(), &accounts); err != nil || len(accounts) != 2 || accounts[1]["id"] != testAccountID {
		t.Fatalf("list = %s, %v", out, err)
	}
	out.Reset()
	if err := a.runAccountAdmin([]string{"info", "--account", "First account"}); err != nil || !strings.Contains(out.String(), testAccountID) || !strings.Contains(out.String(), "standard") || !strings.Contains(out.String(), "false") {
		t.Fatalf("info = %s, %v", out, err)
	}
}

func TestAccountAdminUsage(t *testing.T) {
	charge := func(currency, unit, amount string) map[string]any {
		return map[string]any{
			"BillingAccountId": testAccountID, "BillingPeriodStart": "2026-01-01T00:00:00Z",
			"ServiceName": "Workers", "BillingCurrency": currency, "ConsumedUnit": unit,
			"ConsumedQuantity": json.Number("9007199254740993"), "BilledCost": json.Number(amount), "CumulatedContractedCost": 1234,
		}
	}
	rows := []any{charge("USD", "Count", "0.1"), charge("USD", "Count", "0.2"), charge("EUR", "Count", "0.04"), charge("USD", "GB", "0.000001")}
	url := cloudflareAPIBase + "/accounts/" + testAccountID + "/billable-usage"
	a, out := newCompletionTestApp(map[string]string{"CF_ACCOUNT_ID": testAccountID}, transportFunc(func(_ context.Context, r request) (response, error) {
		if r.Method != http.MethodGet || r.URL != url {
			t.Fatalf("unexpected request %s %s (want GET %s)", r.Method, r.URL, url)
		}
		return zoneRateTestEnvelope(rows), nil
	}))
	if err := a.runAccountAdmin([]string{"usage"}); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"18014398509481986 Count", "USD 0.3", "EUR 0.04", "USD 0.000001", "9007199254740993 GB"} {
		if !strings.Contains(out.String(), want) || strings.Contains(out.String(), "USD 1234") || strings.Contains(out.String(), "0.3000") {
			t.Fatalf("expected separate exact charges including %q in %s", want, out)
		}
	}
	out.Reset()
	url += "?from=2026-01-01&to=2026-01-31"
	if err := a.runAccountAdmin([]string{"usage", "--from=2026-01-01", "--to", "2026-01-31", "--json"}); err != nil || strings.TrimSpace(out.String()) != jsonString(rows) {
		t.Fatalf("raw usage = %s, %v", out, err)
	}
}

func TestAccountAdminZoneUsage(t *testing.T) {
	a, out, _, api := newZoneRateTestApp(t)
	other := zoneRateTestZone(zoneRateTestOtherZoneID, "example.net", testAccountID)
	other["status"] = "pending"
	other["plan"] = map[string]string{"legacy_id": "pro"}
	api.pages = append(api.pages, []any{other})
	if err := a.runAccountAdmin([]string{"usage", "--zones", "--json"}); err != nil {
		t.Fatal(err)
	}
	want := map[string]any{
		"account_id": testAccountID, "visible_zones": 2, "by_plan": map[string]int{"free": 1, "pro": 1},
		"by_status": map[string]int{"active": 1, "pending": 1},
	}
	if strings.TrimSpace(out.String()) != jsonString(want) || len(api.requests) != 2 {
		t.Fatalf("unexpected zone summary %s from %d calls", out, len(api.requests))
	}
	for _, r := range api.requests {
		if !strings.Contains(r.URL, "account.id="+testAccountID) || strings.Contains(r.URL, "status=") {
			t.Fatalf("wrong scope %s", r.URL)
		}
	}
}

func TestAccountAdminRejectsBadInputAndUnexpectedResponses(t *testing.T) {
	for _, args := range [][]string{
		{"other"}, {"list", "--account", "Example"}, {"info", "--zones"}, {"info", "--account", "--json"},
		{"usage", "--zones", "--from=2026-01-01", "--to=2026-01-31"}, {"usage", "--from", "2026-01-01"},
		{"usage", "--from=2026-01-01", "--to=2026-02-30"}, {"usage", "--from=2026-03-01", "--to=2026-01-31"},
		{"usage", "--account=Example", "--account=Second"}, {"usage", "--to=2026-12-31", "--to=2026-11-30"},
	} {
		if err := (&App{}).runAccountAdmin(args); err == nil {
			t.Errorf("accepted %q", args)
		}
	}
	for _, tc := range []struct {
		action string
		data   any
	}{
		{"info", map[string]string{"id": "other"}},
		{"usage", []any{map[string]string{"BillingAccountId": "other"}}},
		{"usage", []any{map[string]string{"BillingAccountId": testAccountID}}},
		{"usage", []any{map[string]string{"BillingAccountId": testAccountID, "BillingPeriodStart": "2026-01-01T00:00:00Z", "BillingCurrency": "USD", "ServiceName": "X", "ConsumedUnit": "", "ConsumedQuantity": "bad"}}},
	} {
		a, out := newCompletionTestApp(map[string]string{"CF_ACCOUNT_ID": testAccountID}, transportFunc(func(_ context.Context, r request) (response, error) {
			return zoneRateTestEnvelope(tc.data), nil
		}))
		if err := a.runAccountAdmin([]string{tc.action, "--json"}); err == nil || out.Len() != 0 {
			t.Fatalf("unexpected response accepted for %s: %s, %v", tc.action, out, err)
		}
	}
}
