package app

import (
	"errors"
	"net/http"
	"strings"
	"testing"
)

func TestZoneAdminList(t *testing.T) {
	a, out, _, api := newZoneRateTestApp(t)
	first := zoneRateTestZone(zoneRateTestOtherZoneID, "alpha.example", testAccountID)
	api.pages = append(api.pages, []any{first})
	if err := a.runZoneAdmin([]string{"list", "--status=ACTIVE", "--json"}); err != nil {
		t.Fatal(err)
	}
	var rows []zoneOverview
	if err := decodeJSON(out.Bytes(), &rows); err != nil || len(rows) != 2 ||
		rows[0].ID != zoneRateTestOtherZoneID || rows[1].Plan != "free" || rows[1].AccountID != testAccountID {
		t.Fatalf("unexpected sorted listing %s (%v)", out, err)
	}
	if len(api.requests) != 2 {
		t.Fatalf("expected one GET per page: %v", api.requests)
	}
	for _, r := range api.requests {
		if !strings.Contains(r.URL, "account.id="+testAccountID) || !strings.Contains(r.URL, "status=active") {
			t.Fatalf("missing filters: %v", r)
		}
	}
	out.Reset()
	api.pages[1] = []any{api.zone}
	if err := a.runZoneAdmin([]string{"list"}); err == nil || out.Len() != 0 {
		t.Fatalf("duplicate page presented as complete: %s (%v)", out, err)
	}
	api.pages = [][]any{{}}
	if err := a.runZoneAdmin([]string{"list", "--json"}); err != nil || strings.TrimSpace(out.String()) != "[]" {
		t.Fatalf("empty zone list: %s (%v)", out, err)
	}
}

func TestZoneAdminSingleZoneViews(t *testing.T) {
	a, out, _, api := newZoneRateTestApp(t)
	api.zone["name_servers"] = []string{"a.ns.cloudflare.com", "b.ns.cloudflare.com"}
	api.zone["original_name_servers"] = []string{"old.example.net"}
	api.zone["activated_on"] = "2025-06-05T10:20:30Z"
	api.zone["paused"] = true
	api.zone["type"] = "full"
	a.env.values["CF_ACCOUNT_ID"] = zoneRateTestOtherAccount
	if err := a.runZoneAdmin([]string{"info", "EXAMPLE.com.", "--account", "Example"}); err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{"example.com", zoneRateTestZoneID, "Example", testAccountID, "Free Website", "active", "full", "a.ns.cloudflare.com", "2025-06-05"} {
		if !strings.Contains(out.String(), expected) {
			t.Fatalf("missing %q in %s", expected, out)
		}
	}
	if len(api.requests) != 3 || !strings.Contains(api.requests[1].URL, "&name=example.com") || api.subscriptionReads() != 0 {
		t.Fatalf("expected only account lookup, exact zone and details: %v", api.requests)
	}
	out.Reset()
	if err := a.runZoneAdmin([]string{"nameservers", zoneRateTestZoneID, "--account-id=" + testAccountID}); err != nil ||
		out.String() != "a.ns.cloudflare.com\nb.ns.cloudflare.com\n" {
		t.Fatalf("expected only assigned nameservers: %s (%v)", out, err)
	}
	out.Reset()
	if err := a.runZoneAdmin([]string{"status", zoneRateTestZoneID, "--account", testAccountID}); err != nil ||
		!strings.Contains(out.String(), "active (paused)") {
		t.Fatalf("missing paused status: %s (%v)", out, err)
	}
	out.Reset()
	if err := a.runZoneAdmin([]string{"info", zoneRateTestZoneID, "--json"}); err == nil || out.Len() != 0 {
		t.Fatalf("direct ID escaped default account: %s (%v)", out, err)
	}
	if len(api.writes()) != 0 {
		t.Fatal("unexpected write during lookup")
	}
}

func TestZoneAdminAddPlanCreateAndRepeat(t *testing.T) {
	a, out, _, api := newZoneRateTestApp(t)
	api.pages = [][]any{{}}
	api.zone["status"] = "pending"
	api.zone["type"] = "full"
	api.zone["name_servers"] = []string{"a.ns.cloudflare.com", "b.ns.cloudflare.com"}
	api.hook = func(r request) (response, error, bool) {
		if r.Method != http.MethodPost {
			return response{}, nil, false
		}
		var got map[string]any
		want := map[string]any{"account": map[string]any{"id": testAccountID}, "name": "example.com", "type": "full"}
		if r.URL != a.client.base+"/zones" || decodeJSON(r.Body, &got) != nil || !jsonEqual(got, want) {
			t.Fatalf("wrong create request %s %s", r.URL, r.Body)
		}
		api.pages = [][]any{{api.zone}}
		return zoneRateTestEnvelope(api.zone), nil, true
	}
	for _, step := range []struct {
		action, flag string
		writes       int
	}{
		{"planned", "-n", 0},
		{"planned", "--dry-run", 0},
		{"created", "", 1},
		{"unchanged", "", 1},
		{"unchanged", "-n", 1},
	} {
		args := []string{"add", "EXAMPLE.com.", "--json"}
		if step.flag != "" {
			args = append(args, step.flag)
		}
		out.Reset()
		if err := a.runZoneAdmin(args); err != nil {
			t.Fatal(err)
		}
		var report struct {
			Action string       `json:"action"`
			DryRun bool         `json:"dry_run"`
			Zone   zoneOverview `json:"zone"`
		}
		if err := decodeJSON(out.Bytes(), &report); err != nil || report.Action != step.action ||
			report.DryRun != (step.flag != "") || report.Zone.AccountID != testAccountID || report.Zone.Type != "full" ||
			report.Zone.Name != "example.com" || len(api.writes()) != step.writes {
			t.Fatalf("unexpected %v result: %s (%v), writes %v", args, out, err, api.writes())
		}
		if step.writes == 1 && (report.Zone.Status != "pending" || len(report.Zone.NameServers) != 2) {
			t.Fatalf("missing activation data: %s", out)
		}
	}
}

func TestZoneAdminAddRejectsUncertainScope(t *testing.T) {
	for _, matches := range [][]any{
		{zoneRateTestZone(zoneRateTestZoneID, "other.example", testAccountID)},
		{zoneRateTestZone(zoneRateTestZoneID, "example.com", zoneRateTestOtherAccount)},
		{zoneRateTestZone(zoneRateTestZoneID, "example.com", testAccountID), zoneRateTestZone(zoneRateTestOtherZoneID, "example.com", testAccountID)},
	} {
		a, out, _, api := newZoneRateTestApp(t)
		api.pages = [][]any{matches}
		if err := a.runZoneAdmin([]string{"add", "example.com"}); err == nil || len(api.writes()) != 0 || out.Len() != 0 {
			t.Fatalf("unexpected add for %v: %s (%v)", matches, out, err)
		}
	}
}

func TestZoneAdminAddDoesNotRetryOrConfirmWrongZone(t *testing.T) {
	for _, interrupted := range []bool{false, true} {
		a, out, _, api := newZoneRateTestApp(t)
		api.pages = [][]any{{}}
		api.hook = func(r request) (response, error, bool) {
			if r.Method != http.MethodPost {
				return response{}, nil, false
			}
			if interrupted {
				return response{}, errors.New("connection interrupted"), true
			}
			return zoneRateTestEnvelope(zoneRateTestZone(zoneRateTestZoneID, "example.com", zoneRateTestOtherAccount)), nil, true
		}
		err := a.runZoneAdmin([]string{"add", "example.com", "--json"})
		if err == nil || !strings.Contains(err.Error(), "before retrying") || len(api.writes()) != 1 || out.Len() != 0 {
			t.Fatalf("unverified creation: %s (%v) writes %v", out, err, api.writes())
		}
	}
}

func TestZoneAdminInvalidArgumentsNeedNoLookup(t *testing.T) {
	a, _, _, api := newZoneRateTestApp(t)
	for _, args := range [][]string{
		{}, {"list", "example.com"}, {"list", "--dry-run"}, {"list", "--status", "bad"},
		{"add", "https://example.com"}, {"add", "*.example.com"}, {"add", zoneRateTestZoneID},
		{"add", "192.0.2.1"}, {"add", "example.com", "--account", "--dry-run"},
		{"info"}, {"info", "example.com", "--account", "one", "--account-id=two"},
		{"nameservers", "example.com", "example.net"}, {"status", "example.com", "--status=active"},
	} {
		if err := a.runZoneAdmin(args); err == nil || len(api.requests) != 0 {
			t.Fatalf("accepted invalid arguments %v: %v %v", args, api.requests, err)
		}
	}
}
