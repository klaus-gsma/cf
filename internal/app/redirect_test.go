package app

import (
	"bytes"
	"fmt"
	"net/http"
	"strings"
	"testing"
)

const (
	redirectTestSource      = "https://www.example.com/coverage/"
	redirectTestDestination = "https://www.example.net/coverage-maps"
	redirectTestPhase       = "http_request_dynamic_redirect"
)

type redirectFixture struct {
	zoneAPI      *zoneRateTestAPI
	ruleset      map[string]any
	lookupStatus int
	writeStatus  int
}

func newRedirectFixture(t *testing.T, selectedZoneID string) (*App, *bytes.Buffer, *redirectFixture) {
	t.Helper()
	a, out, _, zones := newZoneRateTestApp(t)
	delete(a.env.values, "CF_ZONE_ID")
	zones.zone = zoneRateTestZone(zoneRateTestZoneID, "example.com", testAccountID)
	zones.pages = [][]any{{zones.zone}}
	f := &redirectFixture{zoneAPI: zones, ruleset: map[string]any{
		"id": cacheTestRulesetID, "kind": "zone", "phase": redirectTestPhase,
		"rules": []any{map[string]any{
			"id": cacheTestAlphaID, "ref": "other", "action": "redirect", "expression": "false", "enabled": true,
			"action_parameters": map[string]any{"from_value": map[string]any{"target_url": map[string]any{"value": "/other"}}},
		}},
	}}
	base := cloudflareAPIBase + "/zones/" + selectedZoneID + "/rulesets"
	zones.hook = func(r request) (response, error, bool) {
		if r.Method == http.MethodGet && r.URL == base+"/phases/"+redirectTestPhase+"/entrypoint" {
			switch f.lookupStatus {
			case 0:
				return zoneRateTestEnvelope(f.ruleset), nil, true
			case http.StatusNotFound:
				return response{Status: http.StatusNotFound, Body: []byte(`{"success":false,"errors":[{"code":10003,"message":"could not find entrypoint ruleset for phase http_request_dynamic_redirect"}]}`)}, nil, true
			default:
				return zoneRateTestFailure(f.lookupStatus), nil, true
			}
		}
		if r.Method != http.MethodPost {
			return response{}, nil, false
		}
		if f.writeStatus != 0 {
			return zoneRateTestFailure(f.writeStatus), nil, true
		}
		var body map[string]any
		if err := decodeJSON(r.Body, &body); err != nil {
			t.Fatal(err)
		}
		var rule map[string]any
		switch r.URL {
		case base:
			if f.lookupStatus != http.StatusNotFound || body["kind"] != "zone" || body["phase"] != redirectTestPhase {
				t.Fatalf("unexpected ruleset creation: %s", r.Body)
			}
			rules, ok := body["rules"].([]any)
			if !ok || len(rules) != 1 {
				t.Fatalf("entry point must start with one rule: %s", r.Body)
			}
			rule = cacheTestBodyMap(t, rules[0])
			body["id"] = cacheTestRulesetID
			f.ruleset = body
			f.lookupStatus = 0
		case base + "/" + cacheTestRulesetID + "/rules":
			rule = body
			f.ruleset["rules"] = append(cacheRules(f.ruleset), rule)
		default:
			t.Fatalf("unexpected POST %s", r.URL)
		}
		rule["id"] = cacheTestNewID
		if n := len(zones.writes()); n > 1 {
			rule["id"] = fmt.Sprintf("%032x", n)
		}
		return zoneRateTestEnvelope(f.ruleset), nil, true
	}
	return a, out, f
}

func TestRedirectAddAndRepeat(t *testing.T) {
	a, out, f := newRedirectFixture(t, zoneRateTestZoneID)
	args := []string{"redirect", "add", redirectTestSource, redirectTestDestination, "308", "--json"}
	if err := a.dispatch(args); err != nil {
		t.Fatal(err)
	}
	writes := f.zoneAPI.writes()
	if len(writes) != 1 || !strings.HasSuffix(writes[0].URL, "/"+cacheTestRulesetID+"/rules") {
		t.Fatalf("expected one rule append, got %v", writes)
	}
	var rule struct {
		Action     string
		Expression string
		Parameters struct {
			Config struct {
				Target   struct{ Value string } `json:"target_url"`
				Status   int                    `json:"status_code"`
				Preserve bool                   `json:"preserve_query_string"`
			} `json:"from_value"`
		} `json:"action_parameters"`
	}
	if err := decodeJSON(writes[0].Body, &rule); err != nil {
		t.Fatal(err)
	}
	target := rule.Parameters.Config
	if rule.Action != "redirect" || strings.Trim(rule.Expression, "()") != `http.request.full_uri eq "https://www.example.com/coverage/"` ||
		target.Target.Value != redirectTestDestination || target.Status != 308 || target.Preserve {
		t.Fatalf("unexpected static redirect: %s", writes[0].Body)
	}

	out.Reset()
	if err := a.dispatch(args); err != nil || len(f.zoneAPI.writes()) != 1 || !strings.Contains(out.String(), "unchanged") {
		t.Fatalf("identical second add: err=%v writes=%d output=%s", err, len(f.zoneAPI.writes()), out)
	}
	args[3] = "https://www.example.net/other"
	if err := a.dispatch(args); err == nil || len(f.zoneAPI.writes()) != 1 {
		t.Fatalf("conflicting redirect should preserve existing rule: err=%v writes=%d", err, len(f.zoneAPI.writes()))
	}
}

func TestRedirectAddMissingEntrypointAndPreview(t *testing.T) {
	a, out, f := newRedirectFixture(t, zoneRateTestOtherZoneID)
	f.lookupStatus = http.StatusNotFound
	f.zoneAPI.pages = append(f.zoneAPI.pages, []any{zoneRateTestZone(zoneRateTestOtherZoneID, "www.example.com", testAccountID)})
	source := redirectTestSource + "?language=en&region=gb"
	destination := redirectTestDestination + "?edition=2026#map"
	args := []string{"redirect", "add", source, destination, "302"}
	if err := a.dispatch(append(args, "-n", "--json")); err != nil {
		t.Fatal(err)
	}
	var preview map[string]any
	if err := decodeJSON(out.Bytes(), &preview); err != nil || preview["dry_run"] != true || preview["zone_id"] != zoneRateTestOtherZoneID || len(f.zoneAPI.writes()) != 0 {
		t.Fatalf("unexpected preview: %s err=%v writes=%d", out, err, len(f.zoneAPI.writes()))
	}
	if err := a.dispatch(args); err != nil {
		t.Fatal(err)
	}
	writes := f.zoneAPI.writes()
	if len(writes) != 1 || writes[0].URL != cloudflareAPIBase+"/zones/"+zoneRateTestOtherZoneID+"/rulesets" {
		t.Fatalf("expected creation in most specific source zone, got %v", writes)
	}
	rule := cacheTestBodyMap(t, cacheRules(f.ruleset)[0])
	if strings.Trim(stringValue(rule["expression"]), "()") != fmt.Sprintf("http.request.full_uri eq %q", source) {
		t.Fatalf("source URL with query was changed: %s", rule["expression"])
	}
	cfg := cacheTestBodyMap(t, cacheTestBodyMap(t, rule["action_parameters"])["from_value"])
	if cacheTestBodyMap(t, cfg["target_url"])["value"] != destination {
		t.Fatalf("destination URL was changed: %v", cfg)
	}
}

func TestRedirectPreserveQueryIdentity(t *testing.T) {
	a, out, f := newRedirectFixture(t, zoneRateTestZoneID)
	args := []string{"redirect", "add", redirectTestSource, redirectTestDestination, "308", "--json"}
	if err := a.dispatch(append(args, "--preserve-query-string")); err != nil {
		t.Fatal(err)
	}
	writes := f.zoneAPI.writes()
	if len(writes) != 1 {
		t.Fatalf("expected one rule creation, got %d", len(writes))
	}
	rules := cacheRules(f.ruleset)
	rule := cacheTestBodyMap(t, rules[len(rules)-1])
	action := cacheTestBodyMap(t, cacheTestBodyMap(t, rule["action_parameters"])["from_value"])
	if action["preserve_query_string"] != true {
		t.Fatalf("expected to preserve the query in the created rule, got %v", action)
	}

	assertRepeat := func(wantConflict bool, flags ...string) {
		t.Helper()
		out.Reset()
		err := a.dispatch(append(args, flags...))
		if wantConflict {
			if err == nil || !strings.Contains(err.Error(), "conflicts") {
				t.Fatalf("expected a conflict for %v, got %v", flags, err)
			}
		} else if err != nil || !strings.Contains(out.String(), "unchanged") {
			t.Fatalf("expected an unchanged rule for %v, got %s, %v", flags, out, err)
		}
		if len(f.zoneAPI.writes()) != 1 {
			t.Fatalf("repeat with %v wrote another rule", flags)
		}
	}
	assertRepeat(false, "--preserve-query-string")
	assertRepeat(true)
	delete(action, "preserve_query_string") // An existing rule can omit Cloudflare's default.
	assertRepeat(false)
	assertRepeat(true, "--preserve-query-string")
}

func TestRedirectPreservedQueryLoop(t *testing.T) {
	for _, tc := range []struct{ source, destination string }{
		{redirectTestSource, redirectTestSource + "?edition=fixed"},
		{redirectTestSource + "?src=mail", redirectTestSource + "#map"},
		{redirectTestSource + "?src=mail", "https://www.example.com/co%76erage/?edition=fixed"},
		{redirectTestSource + "?", redirectTestSource},
	} {
		args := []string{tc.source, tc.destination, "308"}
		if _, err := parseRedirectAdd(args); err != nil {
			t.Errorf("accepted without preservation expected for %v: %v", tc, err)
		}
		a, _, f := newRedirectFixture(t, zoneRateTestZoneID)
		err := a.dispatch(append([]string{"redirect", "add", "--preserve-query-string"}, args...))
		if err == nil || !strings.Contains(err.Error(), "loop") || len(f.zoneAPI.requests) != 0 {
			t.Errorf("expected local loop rejection for %v, got err=%v requests=%d", tc, err, len(f.zoneAPI.requests))
		}
	}
}

func TestRedirectAddRejectsInvalidRequests(t *testing.T) {
	for _, args := range [][]string{
		{redirectTestSource, redirectTestDestination}, {redirectTestSource, redirectTestDestination, "300"},
		{"/coverage/", redirectTestDestination, "308"}, {redirectTestSource, "javascript:alert(1)", "308"},
		{redirectTestSource + "#section", redirectTestDestination, "308"},
		{redirectTestSource, redirectTestSource + "#section", "308"},
		{redirectTestSource, redirectTestDestination, "308", "--preserve_query_string"},
	} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			a, _, f := newRedirectFixture(t, zoneRateTestZoneID)
			if err := a.dispatch(append([]string{"redirect", "add"}, args...)); err == nil || len(f.zoneAPI.requests) != 0 {
				t.Fatalf("invalid arguments must fail locally: err=%v requests=%d", err, len(f.zoneAPI.requests))
			}
		})
	}
}

func TestRedirectAddFailsClosed(t *testing.T) {
	for _, condition := range []string{"unauthorized", "ambiguous zone", "wrong explicit zone", "failed mutation"} {
		t.Run(condition, func(t *testing.T) {
			a, _, f := newRedirectFixture(t, zoneRateTestZoneID)
			args := []string{"redirect", "add", redirectTestSource, redirectTestDestination, "308"}
			wantWrites := 0
			switch condition {
			case "unauthorized":
				f.lookupStatus = http.StatusForbidden
			case "ambiguous zone":
				delete(a.env.values, "CF_ACCOUNT_ID")
				f.zoneAPI.pages = append(f.zoneAPI.pages, []any{zoneRateTestZone(zoneRateTestOtherZoneID, "example.com", zoneRateTestOtherAccount)})
			case "wrong explicit zone":
				f.zoneAPI.zone["name"] = "other.example"
				args = append(args, "--zone", zoneRateTestZoneID)
			case "failed mutation":
				f.writeStatus = http.StatusServiceUnavailable
				wantWrites = 1
			}
			if err := a.dispatch(args); err == nil || len(f.zoneAPI.writes()) != wantWrites {
				t.Fatalf("%s: err=%v writes=%d, want %d", condition, err, len(f.zoneAPI.writes()), wantWrites)
			}
		})
	}
}

func TestRedirectURLMatching(t *testing.T) {
	o, err := parseRedirectAdd([]string{"https://EXAMPLE.com:443/map?q=café&lang=en", redirectTestDestination, "308"})
	if err != nil || o.source != "https://example.com/map?q=caf%C3%A9&lang=en" {
		t.Fatalf("unexpected browser request URL %q: %v", o.source, err)
	}
	for _, args := range [][]string{
		{"https://[www.example.com]/coverage/", redirectTestDestination, "308"},
		{redirectTestSource, "https://[invalid]/maps", "308"},
		{redirectTestSource, "https://www.example.com/co%76erage/", "308"},
		{redirectTestSource, "https://www.example.com/old/%2e%2e/coverage/", "308"},
	} {
		if _, err := parseRedirectAdd(args); err == nil {
			t.Errorf("accepted invalid redirect %q", args)
		}
	}
	if _, err := parseRedirectAdd([]string{"https://example.com/a%2Fb", "https://example.com/a/b", "308"}); err != nil {
		t.Errorf("encoded slash is distinct from a path separator: %v", err)
	}
}
