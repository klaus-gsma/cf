package app

import (
	"bytes"
	"context"
	"net/http"
	"reflect"
	"strings"
	"testing"
)

func newRuleTraceFixture(t *testing.T) (*App, *bytes.Buffer, *zoneRateTestAPI) {
	t.Helper()
	a, out, _, api := newZoneRateTestApp(t)
	delete(a.env.values, "CF_ZONE_ID")
	api.hook = func(r request) (response, error, bool) {
		if r.Method == http.MethodGet {
			return response{}, nil, false
		}
		if r.Method != http.MethodPost || r.URL != cloudflareAPIBase+"/accounts/"+testAccountID+"/request-tracer/trace" {
			t.Fatalf("unexpected request %s %s", r.Method, r.URL)
		}
		var payload map[string]any
		if err := decodeJSON(r.Body, &payload); err != nil || payload["skip_response"] != true {
			t.Fatalf("trace must skip the origin: %v %s", err, r.Body)
		}
		return zoneRateTestEnvelope(map[string]any{
			"trace": []any{
				map[string]any{"type": "rule", "matched": true, "description": "Other product", "action": "log"},
				map[string]any{
					"type": "phase", "step_name": redirectPhase,
					"trace": []any{
						map[string]any{"type": "rule", "matched": false, "description": "Missed rule"},
						map[string]any{"type": "rule", "matched": true, "description": "Apex to www", "action": "redirect"},
					},
				},
			},
			"future_field": "preserved",
		}), nil, true
	}
	return a, out, api
}

func TestRuleSimulateCommand(t *testing.T) {
	a, out, api := newRuleTraceFixture(t)
	if err := a.dispatch([]string{"rule", "simulate", "https://example.com"}); err != nil {
		t.Fatal(err)
	}
	if len(api.requests) != 1 {
		t.Fatalf("expected one simulation without zone, ruleset or website requests: %v", api.requests)
	}
	var body map[string]any
	if err := decodeJSON(api.requests[0].Body, &body); err != nil || len(body) != 3 || body["method"] != "GET" || body["url"] != "https://example.com/" {
		t.Fatalf("unexpected payload %s, %v", api.requests[0].Body, err)
	}
	for _, want := range []string{"Cloudflare Rules simulator", "origin skipped", "GET  https://example.com/", redirectPhase, "Apex to www"} {
		if !strings.Contains(out.String(), want) || strings.Contains(out.String(), "Missed rule") {
			t.Fatalf("expected %q and only matches in %s", want, out)
		}
	}
}

func TestRedirectSimulateAlias(t *testing.T) {
	for _, mode := range []string{"--all", "--json"} {
		a, out, api := newRuleTraceFixture(t)
		run := func(group string) string {
			t.Helper()
			out.Reset()
			if err := a.dispatch([]string{group, "simulate", "https://example.com/foo?bar=two",
				"--country", "GB", "-H", "Accept-Language: en", "--cookie", "theme=dark", mode}); err != nil {
				t.Fatal(err)
			}
			return out.String()
		}
		want, got := run("rule"), run("redirect")
		if len(api.requests) != 2 || !reflect.DeepEqual(api.requests[0], api.requests[1]) {
			t.Fatalf("alias changed the simulation request: %v", api.requests)
		}
		if got != want || !strings.Contains(got, "Other product") || !strings.Contains(got, "Missed rule") {
			t.Fatalf("%s: alias must preserve the complete result, got %s, want %s", mode, got, want)
		}
	}
}

func TestRuleSimulateFiltersOnlyAffectOutput(t *testing.T) {
	a, out, api := newRuleTraceFixture(t)
	const src = "https://example.com/"
	if err := a.dispatch([]string{"rule", "simulate", src}); err != nil {
		t.Fatal(err)
	}
	for _, group := range []string{"rule", "redirect"} {
		out.Reset()
		if err := a.dispatch([]string{group, "simulate", src, "--only=redirects", "--all", "--explain"}); err != nil {
			t.Fatal(err)
		}
		for _, want := range []string{"Showing redirects only", redirectPhase, "Apex to www", "would redirect", "Missed rule", "action was skipped"} {
			if !strings.Contains(out.String(), want) || strings.Contains(out.String(), "Other product") {
				t.Fatalf("%s: expected %q and no unrelated product in %s", group, want, out)
			}
		}
	}
	out.Reset()
	if err := a.dispatch([]string{"rule", "simulate", "--only", "cache", src}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "No matching steps for --only cache") || strings.Contains(out.String(), redirectPhase) {
		t.Fatalf("unexpected empty filter output: %s", out)
	}
	if len(api.requests) != 4 {
		t.Fatalf("expected one request per simulation, got %d", len(api.requests))
	}
	for _, req := range api.requests[1:] {
		if !reflect.DeepEqual(req, api.requests[0]) {
			t.Fatalf("display options changed request: %v", req)
		}
	}
}

func TestRuleSimulateRejectsUnsupportedCommands(t *testing.T) {
	a, _, api := newRuleTraceFixture(t)
	const src = "https://example.com/"
	for _, cmd := range [][]string{
		{"trace", src}, {"simulate", src}, {"rule", "trace", src},
		{"redirect", "test", src, "--trace"}, {"redirect", "test", "--trace", src},
		{"redirect", "simulate", src, "--live"}, {"redirect", "simulate", src, "--type", "redirect"},
		{"rule", "simulate", src, "--phase", redirectPhase}, {"rule", "simulate", src, "--type", "redirect"},
	} {
		if err := a.dispatch(cmd); err == nil {
			t.Errorf("unexpectedly accepted %v", cmd)
		}
	}
	if len(api.requests) != 0 {
		t.Fatalf("unsupported commands sent requests: %v", api.requests)
	}
}

func TestRuleTraceSimulatedRequest(t *testing.T) {
	a, out, api := newRuleTraceFixture(t)
	const source = "https://example.com/Shop%2FHere?tag=a&tag=b"
	err := a.dispatch([]string{"rule", "simulate", source, "--method=post", "--protocol", "HTTP/1.1",
		"--country", "gb", "--city=London", "--cookie", "theme=dark", "--cookie=lang=fr",
		"-H", "User-Agent: Test Browser", "--header=Accept-Language: fr", "--body", "hello\nworld", "--all"})
	if err != nil || len(api.requests) != 1 || !strings.Contains(out.String(), "Missed rule") || !strings.Contains(out.String(), "London, GB") {
		t.Fatalf("request: %v %s", err, out)
	}
	req := api.requests[0]
	want := map[string]any{
		"method": "POST", "protocol": "HTTP/1.1", "url": source, "skip_response": true,
		"headers": map[string]any{"User-Agent": "Test Browser", "Accept-Language": "fr"},
		"cookies": map[string]any{"theme": "dark", "lang": "fr"},
		"body":    map[string]any{"plain_text": "hello\nworld"},
		"context": map[string]any{"geoloc": map[string]any{"iso_code": "GB", "city": "London"}},
	}
	var got map[string]any
	if err := decodeJSON(req.Body, &got); err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("payload: %v %s", err, req.Body)
	}
	if len(req.Headers) != 2 || req.Headers[0].Name != "Authorization" || req.Headers[1].Name != "Content-Type" || req.Headers[1].Value != "application/json" {
		t.Fatalf("simulated headers escaped the payload: %v", req.Headers)
	}
	if strings.Contains(out.String(), "Test Browser") || strings.Contains(out.String(), "dark") || strings.Contains(out.String(), "hello") {
		t.Fatalf("unexpected simulated request data in output: %s", out)
	}
}

func TestRuleTraceAccountResolutionAndJSON(t *testing.T) {
	for _, tc := range []struct {
		name, account, zone string
		flags               []string
		lookup              string
	}{
		{"automatic", "", "", nil, "/zones?"},
		{"saved account", testAccountID, "", nil, ""},
		{"explicit account ignores saved zone", zoneRateTestOtherAccount, zoneRateTestOtherZoneID, []string{"--account-id", testAccountID}, ""},
		{"named account", "", "", []string{"--account=Example"}, "/accounts?"},
		{"saved zone", "", zoneRateTestZoneID, nil, "/zones/" + zoneRateTestZoneID},
		{"named zone", testAccountID, "", []string{"--zone", "example.com"}, "/zones?"},
		{"explicit scope", zoneRateTestOtherAccount, "", []string{"--zone", zoneRateTestZoneID, "--account", testAccountID}, "/zones/" + zoneRateTestZoneID},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, out, api := newRuleTraceFixture(t)
			a.env.values["CF_ACCOUNT_ID"], a.env.values["CF_ZONE_ID"] = tc.account, tc.zone
			cmd := append([]string{"rule", "simulate", "https://www.example.com/", "--json"}, tc.flags...)
			if err := a.dispatch(cmd); err != nil {
				t.Fatal(err)
			}
			if (tc.lookup == "" && len(api.requests) != 1) || tc.lookup != "" && (len(api.requests) != 2 || !strings.Contains(api.requests[0].URL, tc.lookup)) {
				t.Fatalf("unexpected lookup: %v", api.requests)
			}
			var result map[string]any
			if err := decodeJSON(out.Bytes(), &result); err != nil || result["future_field"] != "preserved" || result["trace"] == nil || !strings.Contains(out.String(), "Missed rule") {
				t.Fatalf("unexpected JSON: %v %s", err, out)
			}
		})
	}
}

func TestRuleTraceRejectsWrongScope(t *testing.T) {
	for _, scenario := range []string{"account", "hostname", "ambiguous zone", "missing account"} {
		t.Run(scenario, func(t *testing.T) {
			a, _, api := newRuleTraceFixture(t)
			args := []string{"rule", "simulate", "https://example.com/"}
			switch scenario {
			case "account":
				args = append(args, "--zone", zoneRateTestZoneID, "--account", zoneRateTestOtherAccount)
			case "hostname":
				args = append(args, "--zone", zoneRateTestZoneID)
				api.zone["name"] = "other.test"
			case "ambiguous zone":
				delete(a.env.values, "CF_ACCOUNT_ID")
				api.pages[0] = append(api.pages[0], zoneRateTestZone(zoneRateTestOtherZoneID, "example.com", zoneRateTestOtherAccount))
			case "missing account":
				delete(a.env.values, "CF_ACCOUNT_ID")
				args = append(args, "--zone", zoneRateTestZoneID)
				delete(api.zone, "account")
			}
			if err := a.dispatch(args); err == nil || len(api.writes()) != 0 {
				t.Fatalf("expected no trace: %v %v", err, api.requests)
			}
		})
	}
}

func TestRuleTraceRejectsInvalidInputLocally(t *testing.T) {
	a, _, api := newRuleTraceFixture(t)
	const src = "https://example.com/"
	for _, args := range [][]string{
		{"example.com"}, {"https://user@example.com"}, {"http://example.com/#secret"}, {"ftp://example.com"}, {src, src},
		{src, "--unknown"}, {src, "--zone", "elsewhere.com"}, {src, "--account", "abc", "--account-id", "def"},
		{src, "--country", "G1"}, {src, "--country", "GBR"}, {src, "--country", "GB", "--country=US"}, {src, "--city", "--json"},
		{src, "--header", "broken"}, {src, "-H", "Foo: private", "--header", "foo: public"}, {src, "-H", "X-Test: x\r\nInjected: yes"},
		{src, "--cookie", "missing-value"}, {src, "--cookie", "lang=en", "--cookie", "lang=fr"},
		{src, "--body", "private"}, {src, "--method", "invalid"}, {src, "--protocol", "ftp"}, {src, "--live"}, {src, "--trace"},
		{src, "--only"}, {src, "--only", "--explain"}, {src, "--only=other"}, {src, "--only", "cache", "--only", "redirects"},
		{src, "--explain", "--json"}, {src, "--json", "--only=redirects"},
	} {
		err := a.dispatch(append([]string{"rule", "simulate"}, args...))
		if err == nil || strings.Contains(err.Error(), "private") {
			t.Errorf("invalid input %v: %v", args, err)
		}
	}
	for _, args := range [][]string{{src, "--live", "--trace"}, {"--trace", src, "--live"}, {src, "--country", "GB"}} {
		if err := a.runRedirectTest(args); err == nil {
			t.Errorf("accepted %v", args)
		}
	}
	if len(api.requests) != 0 {
		t.Fatalf("sent requests on invalid input: %v", api.requests)
	}
}

func TestRuleTraceAPIErrors(t *testing.T) {
	a, out, api := newRuleTraceFixture(t)
	api.hook = func(request) (response, error, bool) {
		return response{Status: 403, Body: []byte(`{"success":false,"errors":[{"code":10000,"message":"Denied trace-param trace-header trace-data trace-cookie"}]}`)}, nil, true
	}
	err := a.dispatch([]string{"rule", "simulate", "https://example.com/?q=trace-param", "--method", "POST", "--body", "trace-data", "--cookie", "locale=trace-cookie", "-H", "X-Example: trace-header", "--json"})
	if err == nil || !strings.Contains(err.Error(), "Allow Request Tracer Read") || strings.Contains(err.Error(), "trace-") || out.Len() != 0 || len(api.requests) != 1 {
		t.Fatalf("expected redacted failure with a useful hint, got %v %s", err, out)
	}
	err = a.dispatch([]string{"rule", "simulate", "https://example.com/?preview", "--cookie", "a=b"})
	if err == nil || !strings.Contains(err.Error(), "Allow Request Tracer Read") {
		t.Fatalf("permission hint was lost to redaction: %v", err)
	}
	api.hook = func(request) (response, error, bool) {
		return zoneRateTestEnvelope(nil), nil, true
	}
	if err := a.dispatch([]string{"rule", "simulate", "https://example.com/"}); err == nil || out.Len() != 0 {
		t.Fatalf("accepted missing result: %v %s", err, out)
	}
}

func TestRuleTraceHintUsesUnresolvedHop(t *testing.T) {
	a, out, f := newRedirectFixture(t, zoneRateTestZoneID)
	first := diagnosticRule(t, 1, "https://example.com/old", "https://www.example.com/new#section", "301")
	next := diagnosticRule(t, 2, "example.com", "www", "to", "@")
	next["expression"] = `http.host eq "www.example.com" and ip.src.country eq "GB"`
	f.ruleset["rules"] = []any{first, next}
	if err := a.runRedirectTest([]string{"https://example.com/old"}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "cf rule simulate https://www.example.com/new\n") || len(f.zoneAPI.writes()) != 0 {
		t.Fatalf("expected a trace hint for the second request only: %s", out)
	}
}

func TestRuleSimulateOfflineHelp(t *testing.T) {
	t.Setenv("CF_CONFIG_FILE", t.TempDir())
	for _, args := range [][]string{{"rule", "simulate", "--help"}, {"help", "rule", "simulate"}} {
		got := runOfflineHelp(t, args...)
		for _, word := range []string{"Rules", "--country", "--all", "--only", "--explain", "Allow Request Tracer Read"} {
			if !strings.Contains(got, word) {
				t.Errorf("%v: expected %s in %s", args, word, got)
			}
		}
	}
	if got := runOfflineHelp(t, "rule"); !strings.Contains(got, "cf rule simulate") {
		t.Errorf("missing simulation command: %s", got)
	}
	var out, stderr bytes.Buffer
	if code := Run(context.Background(), []string{"rule", "simulate"}, dnsPanicReader{}, &out, &stderr); code != 1 || stderr.Len() != 0 || !strings.Contains(out.String(), "cf rule simulate <url>") {
		t.Fatalf("missing URL should show usage offline: %d %s %s", code, &out, &stderr)
	}
	for _, term := range []string{"rules simulator", "trace"} {
		if got := runOfflineHelp(t, "help", "search", term); !strings.Contains(got, "cf rule simulate --help") {
			t.Errorf("missing simulator for %q: %s", term, got)
		}
	}
	if got := runOfflineHelp(t, "redirect", "test", "--help"); strings.Contains(got, "--trace") || !strings.Contains(got, "cf rule simulate") {
		t.Errorf("incorrect local redirect guide: %s", got)
	}
}

func TestRedirectSimulateOfflineHelp(t *testing.T) {
	t.Setenv("CF_CONFIG_FILE", t.TempDir())
	if got := runOfflineHelp(t, "redirect", "--help"); !strings.Contains(got, "cf redirect simulate") {
		t.Fatalf("missing simulator in redirect help: %s", got)
	}
	guide := runOfflineHelp(t, "redirect", "simulate", "--help")
	for _, want := range []string{"cf redirect simulate <url>", "Alias for cf rule simulate", "across products", "--country", "--all", "--json", "--only", "--explain"} {
		if !strings.Contains(guide, want) {
			t.Errorf("missing %q in %s", want, guide)
		}
	}
	var out, stderr bytes.Buffer
	if code := Run(context.Background(), []string{"redirect", "simulate"}, dnsPanicReader{}, &out, &stderr); code != 1 || stderr.Len() != 0 || out.String() != guide {
		t.Fatalf("missing URL should show alias usage offline: %d %s %s", code, &out, &stderr)
	}
	if got := runOfflineHelp(t, "help", "search", "redirect simulate"); !strings.Contains(got, "cf redirect simulate --help") {
		t.Fatalf("missing alias in redirect search: %s", got)
	}
}
