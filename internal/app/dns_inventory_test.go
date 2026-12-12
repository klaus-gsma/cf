package app

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func TestDNSInventoryListAllPages(t *testing.T) {
	a, out, _, api := newZoneRateTestApp(t)
	api.hook = func(r request) (response, error, bool) {
		u, err := url.Parse(r.URL)
		if err != nil || r.Method != http.MethodGet {
			t.Fatal(r)
		}
		if !strings.HasSuffix(u.Path, "/dns_records") {
			if u.Query().Get("name") != "example.com" || u.Query().Get("account.id") != testAccountID {
				t.Fatalf("unexpected zone query: %s", r.URL)
			}
			return response{}, nil, false
		}
		q := u.Query()
		if !strings.Contains(u.Path, zoneRateTestZoneID) || q.Has("name.exact") || q.Get("type") != "TXT" {
			t.Fatalf("expected zone-wide TXT query: %s", r.URL)
		}
		page := len(api.requests) - 1
		var row any = dnsPaginationRecord("ignored")
		if page == 2 {
			row = map[string]any{"id": "wanted", "type": "TXT", "name": "_token.example.com", "content": `"one" "two"`, "ttl": 300}
		}
		return response{Status: 200, Body: compactJSON(map[string]any{
			"success": true, "result": []any{row},
			"result_info": map[string]any{"page": page, "per_page": 1, "total_count": 2, "count": 1},
		})}, nil, true
	}
	if err := a.runDNSInventory([]string{"list", "EXAMPLE.COM.", "--type=txt", "--json"}); err != nil {
		t.Fatal(err)
	}
	var rows []map[string]any
	if err := decodeJSON(out.Bytes(), &rows); err != nil || len(rows) != 1 ||
		rows[0]["zone_id"] != zoneRateTestZoneID || rows[0]["zone_name"] != "example.com" || rows[0]["id"] != "wanted" ||
		len(api.requests) != 3 {
		t.Fatalf("wrong listing: %s requests=%v err=%v", out, api.requests, err)
	}
}

func TestDNSInventorySearchAccount(t *testing.T) {
	a, out, _, api := newZoneRateTestApp(t)
	a.env.values["CF_ACCOUNT_ID"] = zoneRateTestOtherAccount
	api.pages = append(api.pages, []any{zoneRateTestZone(zoneRateTestOtherZoneID, "example.org", testAccountID)})
	api.hook = func(r request) (response, error, bool) {
		if r.Method != http.MethodGet {
			t.Fatal(r)
		}
		if strings.Contains(r.URL, "/zones?") {
			if !strings.Contains(r.URL, "account.id="+testAccountID) {
				t.Fatalf("wrong account: %s", r.URL)
			}
			return response{}, nil, false
		}
		host := "www.example.com"
		if strings.Contains(r.URL, zoneRateTestOtherZoneID) {
			host = "www.example.org"
		}
		return zoneRateTestEnvelope([]any{
			map[string]any{"id": "wanted", "type": "A", "name": host, "content": "192.0.2.10", "tags": []string{"Team:Web"}},
			map[string]any{"id": "ignored", "type": "A", "name": host, "content": "192.0.2.100"},
		}), nil, true
	}
	if err := a.runDNSInventory([]string{"search", "--content", "192.0.2.10", "--all-zones", "--account", testAccountID}); err != nil {
		t.Fatal(err)
	}
	if len(api.requests) != 4 || !strings.Contains(out.String(), "example.com  A www.example.com") ||
		!strings.Contains(out.String(), "example.org  A www.example.org") || strings.Contains(out.String(), "ignored") {
		t.Fatalf("unexpected scan: %s requests=%v", out, api.requests)
	}
}

func TestDNSInventoryExactOwnerAndCombinedFilters(t *testing.T) {
	a, out, _, api := newZoneRateTestApp(t)
	delete(a.env.values, "CF_ZONE_ID")
	api.hook = func(r request) (response, error, bool) {
		if !strings.Contains(r.URL, "/dns_records?") {
			return response{}, nil, false
		}
		if !strings.Contains(r.URL, "name.exact=www.example.com") || !strings.Contains(r.URL, "type=AAAA") {
			t.Fatalf("missing owner or address family: %s", r.URL)
		}
		row := func(id, host, ip, tag, comment string, proxied bool) map[string]any {
			return map[string]any{"id": id, "type": "AAAA", "name": host, "content": ip,
				"proxied": proxied, "comment": comment, "tags": []string{tag}}
		}
		return zoneRateTestEnvelope([]any{
			row("target", "www.example.com", "2001:db8:0::1", "Team:Web", "New Site", false),
			row("sibling", "example.com", "2001:db8::1", "Team:Web", "New Site", false),
			row("address", "www.example.com", "2001:db8::2", "Team:Web", "New Site", false),
			row("tag", "www.example.com", "2001:db8::1", "Team:web", "New Site", false),
			row("note", "www.example.com", "2001:db8::1", "Team:Web", "Legacy", false),
			row("proxy", "www.example.com", "2001:db8::1", "Team:Web", "New Site", true),
		}), nil, true
	}
	err := a.runDNSInventory([]string{"search", "WWW.example.com.", "--ip=2001:db8::1", "--tag", "team:Web", "--comment=site", "--proxied", "false"})
	if err != nil || strings.Count(out.String(), "id=") != 1 || !strings.Contains(out.String(), "id=target") {
		t.Fatalf("unexpected result: err=%v out=%s", err, out)
	}
}

func TestDNSInventoryExactContent(t *testing.T) {
	for _, tc := range []struct{ flag, value, kind, content string }{
		{"--ip", "192.0.2.1", "A", "192.0.2.1"},
		{"--content", "onetwo", "TXT", `"one" "two"`},
		{"--content", "MAIL.example.net.", "MX", "0 mail.example.net"},
	} {
		o, err := parseDNSInventory([]string{"search", "--all-zones", tc.flag, tc.value})
		if err != nil || !o.matches(map[string]any{"type": tc.kind, "content": tc.content}) {
			t.Fatalf("did not match %v: %v", tc, err)
		}
	}
}

func TestDNSInventoryRejectsAmbiguousOrUnscopedSearch(t *testing.T) {
	for _, args := range [][]string{
		{"list"}, {"list", ""}, {"list", ".."}, {"list", "example.com", "--zone=example.org"},
		{"list", "--all-zones"}, {"list", "example.com", "--type", " "},
		{"search", "--all-zones"}, {"search", "--zone", "example.com", "--all-zones", "--type=A"},
		{"search", "--type", "TXT"}, {"search", "--ip", "192.0.2.1"}, {"search", "--content", "a"},
		{"search", "--name=."}, {"search", "example.com", "--hostname", "example.net"},
		{"search", "--all-zones", "--content", ""}, {"search", "192.0.2.1", "--content=other"},
		{"search", "--all-zones", "--ip", "2001:db8::1", "--type", "A"}, {"search", "--ip", "bad", "--all-zones"},
		{"search", "--all-zones", "--type", "MX", "--account", "--json"},
		{"search", "--all-zones", "--unknown"}, {"search", "--all-zones=false", "--tag=x"},
	} {
		a, _, _, api := newZoneRateTestApp(t)
		delete(a.env.values, "CF_ZONE_ID")
		if err := a.runDNSInventory(args); err == nil || len(api.requests) != 0 {
			t.Errorf("%v: error=%v requests=%v", args, err, api.requests)
		}
	}
}

func TestDNSInventoryFailsClosedOnScopeAndPartialPages(t *testing.T) {
	a, out, _, api := newZoneRateTestApp(t)
	api.pages = [][]any{{zoneRateTestZone(zoneRateTestZoneID, "example.com", zoneRateTestOtherAccount)}}
	if err := a.runDNSInventory([]string{"search", "--all-zones", "--type", "A"}); err == nil || len(api.requests) != 1 || out.Len() != 0 {
		t.Fatalf("wrong account: err=%v requests=%v output=%s", err, api.requests, out)
	}
	for _, count := range []int{0, 2} {
		a, out, _, api := newZoneRateTestApp(t)
		api.hook = func(r request) (response, error, bool) {
			if !strings.Contains(r.URL, "/dns_records?") {
				return response{}, nil, false
			}
			rows := []any{}
			if count > 0 {
				rows = append(rows, dnsPaginationRecord("missed-page"))
			}
			return response{Status: 200, Body: compactJSON(map[string]any{
				"success": true, "result": rows,
				"result_info": map[string]any{"total_pages": len(rows), "total_count": count},
			})}, nil, true
		}
		err := a.runDNSInventory([]string{"list", "example.com", "--json"})
		if count == 0 && (err != nil || strings.TrimSpace(out.String()) != "[]") || count != 0 && (err == nil || out.Len() != 0) {
			t.Fatalf("count=%d err=%v out=%s", count, err, out)
		}
	}
}
