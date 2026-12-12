package app

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func TestAPIAccountScopesNamedZone(t *testing.T) {
	const selected = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	const correctZone = "22222222222222222222222222222222"
	const otherZone = "11111111111111111111111111111111"
	for _, tc := range []struct {
		path, wantPath string
		args           []string
		accountReads   int
	}{
		{"/zones/{zone_id}", "/zones/" + correctZone, []string{"--account", selected, "--zone", "example.com"}, 0},
		{"/accounts/{account_id}/zones/{zone_id}", "/accounts/" + selected + "/zones/" + correctZone, []string{"--account-id=Second", "--zone-id=example.com"}, 1},
		{"/zones/{zone_id}", "/zones/" + correctZone, []string{"--account=Second"}, 1},
		{"/zones/{zone_id}", "/zones/" + otherZone, nil, 0},
	} {
		t.Run(strings.Join(tc.args, " "), func(t *testing.T) {
			var accounts, lookups, writes int
			app, _ := newCompletionTestApp(map[string]string{
				"CF_ACCOUNT_ID": testAccountID, "CF_ZONE_ID": "example.com",
			}, transportFunc(func(_ context.Context, r request) (response, error) {
				u, err := url.Parse(r.URL)
				if err != nil {
					t.Fatal(err)
				}
				switch {
				case r.Method == http.MethodGet && u.Path == "/client/v4/accounts":
					accounts++
					return zoneRateTestEnvelope([]any{map[string]string{"id": selected, "name": "Second"}}), nil
				case r.Method == http.MethodGet && u.Path == "/client/v4/zones":
					lookups++
					owner, id := selected, correctZone
					if tc.args == nil {
						owner, id = testAccountID, otherZone
					}
					if u.Query().Get("account.id") != owner || u.Query().Get("name") != "example.com" {
						t.Fatalf("unexpected zone query %s", u.RawQuery)
					}
					return zoneRateTestEnvelope([]any{zoneRateTestZone(id, "example.com", owner)}), nil
				case r.Method == http.MethodPatch && r.URL == cloudflareAPIBase+tc.wantPath:
					writes++
					return zoneRateTestEnvelope(true), nil
				default:
					t.Fatalf("unexpected request %s %s", r.Method, r.URL)
					return response{}, nil
				}
			}))
			if err := app.runAPI(append([]string{"PATCH", tc.path}, tc.args...)); err != nil {
				t.Fatal(err)
			}
			if accounts != tc.accountReads || lookups != 1 || writes != 1 {
				t.Fatalf("account reads %d, zone reads %d, writes %d", accounts, lookups, writes)
			}
		})
	}
}

func TestAPIVerifiesZoneOwnership(t *testing.T) {
	const zoneID = "11111111111111111111111111111111"
	const other = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	for _, tc := range []struct {
		name, hint, owner string
		write             bool
	}{
		{"saved zone in another account", "", other, false},
		{"explicit mismatch", zoneID, other, false},
		{"missing owner", zoneID, "", false},
		{"out of scope name response", "example.com", other, false},
		{"explicit match", zoneID, testAccountID, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var reads, writes int
			app, _ := newCompletionTestApp(map[string]string{"CF_ZONE_ID": zoneID, "CF_ACCOUNT_ID": other}, transportFunc(func(_ context.Context, r request) (response, error) {
				zone := zoneRateTestZone(zoneID, "example.com", tc.owner)
				if r.Method == http.MethodGet {
					reads++
					if strings.HasPrefix(r.URL, cloudflareAPIBase+"/zones?") {
						return zoneRateTestEnvelope([]any{zone}), nil
					}
					if r.URL == cloudflareAPIBase+"/zones/"+zoneID {
						return zoneRateTestEnvelope(zone), nil
					}
				}
				if r.Method != http.MethodDelete || r.URL != cloudflareAPIBase+"/zones/"+zoneID {
					t.Fatalf("unexpected request %s %s", r.Method, r.URL)
				}
				writes++
				return zoneRateTestEnvelope(true), nil
			}))
			args := []string{"DELETE", "/zones/{zone_id}", "--account", testAccountID}
			if tc.hint != "" {
				args = append(args, "--zone", tc.hint)
			}
			err := app.runAPI(args)
			if reads != 1 || tc.write && (err != nil || writes != 1) || !tc.write && (err == nil || writes != 0) {
				t.Fatalf("reads %d, writes %d, error %v", reads, writes, err)
			}
		})
	}
}

func TestAPIInvalidScopeStopsBeforeIO(t *testing.T) {
	for _, args := range [][]string{
		{"/accounts/{account_id}", "--account", ""},
		{"/zones/{zone_id}", "--account-id= "},
		{"/zones/{zone_id}", "--zone="},
		{"/zones/{zone_id}", "--zone-id", " "},
		{"/zones/{zone_id}", "--account", "--zone=example.com"},
		{"/zones/{zone_id}", "--data-binary", "--account=Second"},
		{"/zones/{zone_id}", "--zone=example.com", "--zone-id=example.net"},
		{"/zones/{zone_id}", "--account-id", "Second", "--account=First"},
		{"/zones", "--account", "Second"},
		{"/accounts/{account_id}", "--zone=example.com"},
	} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			app, _ := newCompletionTestApp(map[string]string{"CF_ACCOUNT_ID": testAccountID, "CF_ZONE_ID": "example.com"}, transportFunc(func(_ context.Context, r request) (response, error) {
				t.Fatalf("unexpected request %s %s", r.Method, r.URL)
				return response{}, nil
			}))
			if err := app.runAPI(append([]string{"PATCH"}, args...)); err == nil {
				t.Fatal("expected invalid scope to fail")
			}
		})
	}
}
