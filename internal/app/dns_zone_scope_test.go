package app

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func TestDNSSelectedAccountFiltersExactAndInferredZones(t *testing.T) {
	for _, tc := range []struct {
		name        string
		hint        string
		defaultZone string
		reverse     bool
	}{
		{name: "inferred"},
		{name: "inferred reversed", reverse: true},
		{name: "explicit name", hint: "EXAMPLE.COM."},
		{name: "saved name", defaultZone: "EXAMPLE.COM.", reverse: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, _, _, api := newZoneRateTestApp(t)
			a.env.values["CF_ZONE_ID"] = tc.defaultZone
			correct := zoneRateTestZone(zoneRateTestZoneID, "example.com", testAccountID)
			other := zoneRateTestZone(zoneRateTestOtherZoneID, "example.com", zoneRateTestOtherAccount)
			api.pages = [][]any{{other}, {correct}}
			if tc.reverse {
				api.pages[0], api.pages[1] = api.pages[1], api.pages[0]
			}
			zone, err := a.resolveZone(a.ctx, "www.example.com", tc.hint)
			if err != nil || zone.ID != zoneRateTestZoneID || zone.Plan != "free" || len(api.requests) != 2 {
				t.Fatalf("zone=%#v err=%v requests=%v", zone, err, api.requests)
			}
			for _, r := range api.requests {
				u, err := url.Parse(r.URL)
				if err != nil {
					t.Fatal(err)
				}
				wantName := ""
				if tc.hint != "" || tc.defaultZone != "" {
					wantName = "example.com"
				}
				if u.Query().Get("account.id") != testAccountID || u.Query().Get("name") != wantName {
					t.Fatalf("zone scope missing: %s", r.URL)
				}
			}
		})
	}
}

func TestDNSSelectedAccountRejectsUnverifiedZone(t *testing.T) {
	for _, accountID := range []string{"", zoneRateTestOtherAccount} {
		a, _, _, api := newZoneRateTestApp(t)
		delete(a.env.values, "CF_ZONE_ID")
		api.pages = [][]any{{zoneRateTestZone(zoneRateTestZoneID, "example.com", accountID)}}
		err := a.runDNS([]string{"delete", "example.com", "A", "--yes"})
		if err == nil || len(api.requests) != 1 || !strings.Contains(api.requests[0].URL, "/zones?") {
			t.Fatalf("unverified zone owner %q, err=%v requests=%v", accountID, err, api.requests)
		}
	}
}

func TestDNSAmbiguityStopsBeforeAccessingRecords(t *testing.T) {
	for _, args := range [][]string{
		{"add", "www.example.com", "A", "192.0.2.3"},
		{"set", "example.com", "MX", "0", "mail.example.com", "--zone", "example.com"},
		{"delete", "example.com", "TXT", "--yes"},
		{"spf", "add", "example.com", "include:_spf.example.net"},
		{"backup", "www.example.com"},
		{"import", "-", "--yes"},
		{"import", "-", "--yes", "--zone", "example.com"},
	} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			a, _, _, api := newZoneRateTestApp(t)
			delete(a.env.values, "CF_ACCOUNT_ID")
			delete(a.env.values, "CF_ZONE_ID")
			a.in = strings.NewReader("www.example.com. IN A 192.0.2.3\n")
			api.pages = [][]any{
				{zoneRateTestZone(zoneRateTestZoneID, "example.com", testAccountID)},
				{zoneRateTestZone(zoneRateTestOtherZoneID, "EXAMPLE.COM.", zoneRateTestOtherAccount)},
			}
			err := a.runDNS(args)
			if err == nil || !strings.Contains(err.Error(), "--zone <zone-id>") || len(api.requests) != 2 {
				t.Fatalf("want ambiguity after both pages, err=%v requests=%v", err, api.requests)
			}
			for _, r := range api.requests {
				if r.Method != http.MethodGet || !strings.Contains(r.URL, "/zones?") {
					t.Fatalf("request after ambiguous match: %s %s", r.Method, r.URL)
				}
			}
		})
	}
}

func TestDNSMostSpecificZoneWinsAndNamedZoneMustMatchExactly(t *testing.T) {
	a, _, _, api := newZoneRateTestApp(t)
	delete(a.env.values, "CF_ACCOUNT_ID")
	delete(a.env.values, "CF_ZONE_ID")
	api.pages = [][]any{
		{zoneRateTestZone(zoneRateTestZoneID, "example.com", testAccountID), zoneRateTestZone(zoneRateTestOtherZoneID, "example.com", zoneRateTestOtherAccount)},
		{zoneRateTestZone(dnsAddTestZoneID, "app.example.com", testAccountID)},
	}
	zone, err := a.resolveZone(a.ctx, "mail.app.example.com", "")
	if err != nil || zone.ID != dnsAddTestZoneID {
		t.Fatalf("child zone=%#v err=%v", zone, err)
	}
	if _, err := a.resolveZone(a.ctx, "mail.app.example.com", "mail.app.example.com"); err == nil {
		t.Fatal("explicit zone name fell back to an ancestor")
	}
}

func TestDNSZoneIDScope(t *testing.T) {
	a, _, _, api := newZoneRateTestApp(t)
	a.env.values["CF_ZONE_ID"] = zoneRateTestZoneID
	zone, err := a.resolveZone(a.ctx, "example.com", zoneRateTestOtherZoneID)
	if err != nil || zone.ID != zoneRateTestOtherZoneID || len(api.requests) != 0 {
		t.Fatalf("explicit ID should avoid enumeration: zone=%#v err=%v requests=%v", zone, err, api.requests)
	}
	api.zone = zoneRateTestZone(zoneRateTestZoneID, "example.com", zoneRateTestOtherAccount)
	if err := a.runDNS([]string{"delete", "example.com", "A", "--yes"}); err == nil || !strings.Contains(err.Error(), "CF_ZONE_ID") || len(api.requests) != 1 {
		t.Fatalf("stale default zone should stop after its ownership check: err=%v requests=%v", err, api.requests)
	}
	api.zone = zoneRateTestZone(zoneRateTestZoneID, "example.com", testAccountID)
	zone, err = a.resolveZone(a.ctx, "example.com", "")
	if err != nil || zone.ID != zoneRateTestZoneID || zone.Name != "example.com" {
		t.Fatalf("verified default zone=%#v err=%v", zone, err)
	}
	delete(a.env.values, "CF_ACCOUNT_ID")
	zone, err = a.resolveZone(a.ctx, "example.com", "")
	if err != nil || zone.ID != zoneRateTestZoneID || len(api.requests) != 2 {
		t.Fatalf("unscoped default zone=%#v err=%v requests=%v", zone, err, api.requests)
	}
}

func TestDNSImportUsesSelectedAccountForAllZonePlans(t *testing.T) {
	for _, hint := range []string{"", "example.com"} {
		a, _, _, api := newZoneRateTestApp(t)
		delete(a.env.values, "CF_ZONE_ID")
		api.pages = [][]any{{
			zoneRateTestZone(zoneRateTestZoneID, "example.com", zoneRateTestOtherAccount),
			zoneRateTestZone(zoneRateTestOtherZoneID, "example.com", testAccountID),
		}}
		records := []dnsImportRecord{{Name: "www.example.com"}}
		plans, err := a.resolveDNSImportZonePlans(records, hint)
		if err != nil || len(plans) != 1 || plans[0].zone.ID != zoneRateTestOtherZoneID {
			t.Fatalf("hint=%q plans=%v err=%v", hint, plans, err)
		}
	}
}

func TestDNSAccountNameLookupWithoutTotalPages(t *testing.T) {
	for _, duplicate := range []bool{false, true} {
		a, _, _, api := newZoneRateTestApp(t)
		a.env.values["CF_ACCOUNT_ID"] = "Selected"
		delete(a.env.values, "CF_ZONE_ID")
		api.zone = zoneRateTestZone(zoneRateTestZoneID, "example.com", testAccountID)
		api.pages = [][]any{{api.zone}}
		api.hook = func(r request) (response, error, bool) {
			if !strings.Contains(r.URL, "/accounts?") {
				return response{}, nil, false
			}
			page := len(api.requests)
			rows := []any{}
			if page == 1 {
				for i := 0; i < 50; i++ {
					name := fmt.Sprintf("Other %d", i)
					if duplicate && i == 0 {
						name = "Selected"
					}
					rows = append(rows, map[string]any{"name": name, "id": fmt.Sprintf("%032x", i+1)})
				}
			} else if page == 2 && strings.Contains(r.URL, "&page=2") {
				rows = append(rows, map[string]any{"name": "Selected", "id": testAccountID})
			} else {
				t.Fatalf("unexpected page: %s", r.URL)
			}
			return response{Status: 200, Body: compactJSON(map[string]any{"success": true, "result": rows,
				"result_info": map[string]any{"page": page, "total_count": 51, "per_page": 50}})}, nil, true
		}
		zone, err := a.resolveZone(a.ctx, "example.com", "")
		if duplicate {
			if err == nil || !strings.Contains(err.Error(), "More than one account") || len(api.requests) != 2 {
				t.Fatalf("ambiguous account returned %v after %v", err, api.requests)
			}
		} else if err != nil || zone.ID != zoneRateTestZoneID || len(api.requests) != 3 || !strings.Contains(api.requests[2].URL, "account.id="+testAccountID) {
			t.Fatalf("zone=%#v err=%v requests=%v", zone, err, api.requests)
		}
	}
}
