package app

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
)

const (
	zoneRateTestZoneID       = "11111111111111111111111111111111"
	zoneRateTestOtherZoneID  = "22222222222222222222222222222222"
	zoneRateTestOtherAccount = "ffffffffffffffffffffffffffffffff"
)

type zoneRateTestAPI struct {
	t            *testing.T
	zone         map[string]any
	pages        [][]any
	subscription map[string]any
	plans        []any
	requests     []request
	hook         func(request) (response, error, bool)
}

func zoneRateTestEnvelope(result any) response {
	return response{Status: http.StatusOK, Body: compactJSON(map[string]any{"success": true, "result": result})}
}

func zoneRateTestFailure(status int) response {
	return response{Status: status, Body: []byte(`{"success":false,"errors":[{"code":1000,"message":"test failure"}]}`)}
}

func zoneRateTestZone(id, name, account string) map[string]any {
	return map[string]any{
		"id": id, "name": name, "status": "active",
		"account": map[string]any{"id": account, "name": "GSMA"},
		"plan":    map[string]any{"id": "0feeeeeeeeeeeeeeeeeeeeeeeeeeeeee", "name": "Free Website", "legacy_id": "free"},
	}
}

func newZoneRateTestApp(t *testing.T) (*App, *bytes.Buffer, *bytes.Buffer, *zoneRateTestAPI) {
	t.Helper()
	zone := zoneRateTestZone(zoneRateTestZoneID, "gsmasignal.com", testAccountID)
	api := &zoneRateTestAPI{
		t: t, zone: zone, pages: [][]any{{zone}},
		subscription: map[string]any{
			"id": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "state": "Paid", "frequency": "not-applicable", "price": 0,
			"rate_plan": map[string]any{"id": "free", "public_name": "Cloudflare Free Plan", "currency": "USD", "scope": "zone", "externally_managed": false},
		},
		plans: []any{
			map[string]any{"id": "free", "name": "CF_FREE", "frequency": "monthly", "currency": "USD", "components": []any{map[string]any{"name": "zones", "default": 1, "unit_price": 0}}},
			map[string]any{"id": "enterprise", "name": "CF_ENT", "frequency": "monthly", "currency": "USD", "components": []any{map[string]any{"name": "zones", "default": 1, "unit_price": 0}}},
		},
	}
	a, output := newCompletionTestApp(map[string]string{
		"CF_ACCOUNT_ID": testAccountID, "CF_API_RETRIES": "20", "CF_ZONE_ID": zoneRateTestOtherZoneID,
	}, transportFunc(func(_ context.Context, r request) (response, error) { return api.respond(r) }))
	a.in = strings.NewReader("")
	return a, output, a.err.(*bytes.Buffer), api
}

func (api *zoneRateTestAPI) respond(r request) (response, error) {
	api.t.Helper()
	api.requests = append(api.requests, r)
	if api.hook != nil {
		if reply, err, handled := api.hook(r); handled {
			return reply, err
		}
	}
	u, err := url.Parse(r.URL)
	if err != nil {
		api.t.Fatal(err)
	}
	path := strings.TrimPrefix(u.Path, "/client/v4")
	if path == "/accounts" && r.Method == http.MethodGet {
		return zoneRateTestEnvelope([]any{map[string]any{"id": testAccountID, "name": "GSMA"}}), nil
	}
	if path == "/zones" && r.Method == http.MethodGet {
		if account := u.Query().Get("account.id"); account != "" && account != testAccountID {
			api.t.Fatalf("zone lookup used wrong account: %s", r.URL)
		}
		page, _ := strconv.Atoi(u.Query().Get("page"))
		if page == 0 {
			page = 1
		}
		if page < 1 || page > len(api.pages) {
			api.t.Fatalf("unexpected zone page: %s", r.URL)
		}
		return response{Status: http.StatusOK, Body: compactJSON(map[string]any{
			"success": true, "result": api.pages[page-1],
			"result_info": map[string]any{"page": page, "total_pages": len(api.pages)},
		})}, nil
	}
	base := "/zones/" + zoneRateTestZoneID
	if r.Method == http.MethodGet {
		switch path {
		case base:
			return zoneRateTestEnvelope(api.zone), nil
		case base + "/subscription":
			return zoneRateTestEnvelope(api.subscription), nil
		case base + "/available_rate_plans":
			return zoneRateTestEnvelope(api.plans), nil
		}
	}
	if r.Method == http.MethodPut && path == base+"/subscription" {
		var body map[string]any
		if err := decodeJSON(r.Body, &body); err != nil {
			api.t.Fatal(err)
		}
		api.subscription["rate_plan"] = body["rate_plan"]
		return zoneRateTestEnvelope(api.subscription), nil
	}
	api.t.Fatalf("unexpected request: %s %s %s", r.Method, r.URL, r.Body)
	return response{}, nil
}

func (api *zoneRateTestAPI) writes() []request {
	var writes []request
	for _, r := range api.requests {
		if r.Method != http.MethodGet {
			writes = append(writes, r)
		}
	}
	return writes
}

func (api *zoneRateTestAPI) subscriptionReads() int {
	count := 0
	for _, r := range api.requests {
		if r.Method == http.MethodGet && strings.HasSuffix(r.URL, "/subscription") {
			count++
		}
	}
	return count
}

func zoneRateTestReport(t *testing.T, output *bytes.Buffer, status string) {
	t.Helper()
	if _, err := decodeAny(output.Bytes()); err != nil {
		t.Fatalf("stdout must be one JSON document: %s (%v)", output, err)
	}
	if !strings.Contains(output.String(), `"`+status+`"`) {
		t.Fatalf("report missing status %s: %s", status, output)
	}
}

func TestZoneRateUpdatesOnlyRequestedPlan(t *testing.T) {
	for _, noun := range []string{"rate", "plan"} {
		t.Run(noun, func(t *testing.T) {
			a, output, stderr, api := newZoneRateTestApp(t)
			if err := a.dispatch([]string{"zone", zoneRateTestZoneID, "set", noun, "ENTERPRISE", "--yes", "--json"}); err != nil {
				t.Fatal(err)
			}
			writes := api.writes()
			if len(writes) != 1 || writes[0].Method != http.MethodPut || string(writes[0].Body) != `{"rate_plan":{"id":"enterprise"}}` {
				t.Fatalf("expected only a canonical plan update without frequency: %#v", writes)
			}
			if api.subscriptionReads() != 2 {
				t.Fatalf("subscription must be read before preview and again before write: %#v", api.requests)
			}
			for _, r := range api.requests {
				if strings.Contains(r.URL, zoneRateTestOtherZoneID) || strings.Contains(r.URL, "/zones?") {
					t.Fatalf("explicit zone ID must not use CF_ZONE_ID or enumerate zones: %s", r.URL)
				}
			}
			for _, fragment := range []string{"gsmasignal.com", "free", "enterprise"} {
				if !strings.Contains(strings.ToLower(stderr.String()), fragment) {
					t.Fatalf("preview missing %q: %s", fragment, stderr)
				}
			}
			if strings.Contains(stderr.String(), "Are you sure") {
				t.Fatalf("--yes should skip prompt: %s", stderr)
			}
			zoneRateTestReport(t, output, "submitted")
		})
	}
}

func TestZoneRateNameIsExactAndAccountScoped(t *testing.T) {
	for _, flag := range []string{"--account", "--account-id"} {
		t.Run(flag, func(t *testing.T) {
			a, _, _, api := newZoneRateTestApp(t)
			a.env.values["CF_ACCOUNT_ID"] = zoneRateTestOtherAccount
			api.pages = [][]any{{zoneRateTestZone(zoneRateTestOtherZoneID, "unrelated.example", testAccountID)}, {api.zone}}
			if err := a.dispatch([]string{"zone", "GSMASIGNAL.COM.", "set", "rate", "enterprise", flag, testAccountID, "--yes"}); err != nil {
				t.Fatal(err)
			}
			pages := 0
			for _, r := range api.requests {
				u, _ := url.Parse(r.URL)
				if u.Path == "/client/v4/zones" {
					pages++
					if u.Query().Get("account.id") != testAccountID {
						t.Fatalf("explicit account did not scope zone listing: %s", r.URL)
					}
				}
			}
			if pages != 2 || len(api.writes()) != 1 {
				t.Fatalf("paginated resolution failed: pages=%d writes=%d", pages, len(api.writes()))
			}
		})
	}
	for _, test := range []string{"subdomain", "ambiguous", "wrong account"} {
		t.Run(test, func(t *testing.T) {
			a, _, _, api := newZoneRateTestApp(t)
			name := "gsmasignal.com"
			switch test {
			case "subdomain":
				name = "www.gsmasignal.com"
			case "ambiguous":
				api.pages[0] = append(api.pages[0], zoneRateTestZone(zoneRateTestOtherZoneID, name, testAccountID))
			case "wrong account":
				name = zoneRateTestZoneID
				api.zone["account"] = map[string]any{"id": zoneRateTestOtherAccount, "name": "Other"}
			}
			if err := a.dispatch([]string{"zone", name, "set", "rate", "enterprise", "--yes"}); err == nil {
				t.Fatal("unsafe zone resolution accepted")
			}
			if len(api.writes()) != 0 {
				t.Fatal("unsafe zone resolution changed subscription")
			}
		})
	}
}

func TestZoneRateAccountNameAndDefaultScope(t *testing.T) {
	for _, account := range []string{"", "GSMA"} {
		t.Run(account, func(t *testing.T) {
			a, _, _, api := newZoneRateTestApp(t)
			args := []string{"zone", "gsmasignal.com", "set", "rate", "enterprise", "--yes"}
			if account != "" {
				args = append(args, "--account", account)
			}
			if err := a.dispatch(args); err != nil {
				t.Fatal(err)
			}
			for _, r := range api.requests {
				u, _ := url.Parse(r.URL)
				if u.Path == "/client/v4/zones" && u.Query().Get("account.id") != testAccountID {
					t.Fatalf("default or named account not applied: %s", r.URL)
				}
			}
		})
	}
}

func TestZoneRateConfirmationAndDryRun(t *testing.T) {
	for _, test := range []struct {
		name, input string
		flags       []string
		writes      int
		wantError   bool
	}{
		{"yes", "yes\n", nil, 1, false},
		{"uppercase y", " Y \n", nil, 1, false},
		{"no", "n\n", nil, 0, true},
		{"empty", "\n", nil, 0, true},
		{"EOF", "", nil, 0, true},
		{"partial EOF", "yes", nil, 0, true},
		{"dry run", "yes\n", []string{"--dry-run", "--json"}, 0, false},
		{"dry run and yes", "", []string{"-n", "-y", "--json"}, 0, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			a, output, stderr, api := newZoneRateTestApp(t)
			a.in = strings.NewReader(test.input)
			api.hook = func(r request) (response, error, bool) {
				if r.Method == http.MethodPut {
					preview := strings.ToLower(stderr.String())
					if !strings.Contains(preview, "are you sure") || !strings.Contains(preview, "free") || !strings.Contains(preview, "enterprise") {
						t.Fatalf("write occurred before complete preview/confirmation: %s", stderr)
					}
				}
				return response{}, nil, false
			}
			args := append([]string{"zone", zoneRateTestZoneID, "set", "rate", "enterprise"}, test.flags...)
			err := a.dispatch(args)
			if (err != nil) != test.wantError || len(api.writes()) != test.writes {
				t.Fatalf("error=%v writes=%d wantError=%t wantWrites=%d", err, len(api.writes()), test.wantError, test.writes)
			}
			if strings.HasPrefix(test.name, "dry run") {
				zoneRateTestReport(t, output, "planned")
				if strings.Contains(stderr.String(), "Are you sure") {
					t.Fatal("dry run should not prompt")
				}
			}
		})
	}
}

func TestZoneRateSamePlanIsNoOp(t *testing.T) {
	a, output, stderr, api := newZoneRateTestApp(t)
	if err := a.dispatch([]string{"zone", zoneRateTestZoneID, "set", "rate", "free", "--json"}); err != nil {
		t.Fatal(err)
	}
	if len(api.writes()) != 0 || strings.Contains(stderr.String(), "Are you sure") {
		t.Fatalf("unchanged plan should not prompt or write: %s %#v", stderr, api.writes())
	}
	for _, r := range api.requests {
		if strings.HasSuffix(r.URL, "/available_rate_plans") {
			t.Fatal("unchanged plan should not need rate-plan availability")
		}
	}
	zoneRateTestReport(t, output, "unchanged")
}

func TestZoneRateDeferredDowngradeReportsSubmitted(t *testing.T) {
	a, output, _, api := newZoneRateTestApp(t)
	api.subscription["rate_plan"] = map[string]any{"id": "enterprise", "public_name": "Enterprise"}
	api.subscription["frequency"] = "monthly"
	api.hook = func(r request) (response, error, bool) {
		if r.Method == http.MethodPut {
			// A scheduled downgrade may return the plan active until renewal.
			return zoneRateTestEnvelope(api.subscription), nil, true
		}
		return response{}, nil, false
	}
	if err := a.dispatch([]string{"zone", zoneRateTestZoneID, "set", "rate", "free", "--yes", "--json"}); err != nil {
		t.Fatal(err)
	}
	if writes := api.writes(); len(writes) != 1 || string(writes[0].Body) != `{"rate_plan":{"id":"free"}}` {
		t.Fatalf("downgrade request incorrect: %#v", writes)
	}
	zoneRateTestReport(t, output, "submitted")
	if strings.Contains(output.String(), `"applied"`) {
		t.Fatalf("deferred downgrade claimed already applied: %s", output)
	}
}

func TestZoneRatePreflightFailuresNeverWrite(t *testing.T) {
	for _, test := range []string{"zone error", "zone mismatch", "subscription error", "subscription malformed", "plans error", "plans malformed", "plans incomplete", "unavailable"} {
		t.Run(test, func(t *testing.T) {
			a, _, stderr, api := newZoneRateTestApp(t)
			api.hook = func(r request) (response, error, bool) {
				path := strings.TrimPrefix(r.URL, cloudflareAPIBase)
				base := "/zones/" + zoneRateTestZoneID
				switch {
				case test == "zone error" && path == base:
					return zoneRateTestFailure(403), nil, true
				case test == "zone mismatch" && path == base:
					return zoneRateTestEnvelope(zoneRateTestZone(zoneRateTestOtherZoneID, "gsmasignal.com", testAccountID)), nil, true
				case test == "subscription error" && path == base+"/subscription":
					return zoneRateTestFailure(403), nil, true
				case test == "subscription malformed" && path == base+"/subscription":
					return zoneRateTestEnvelope(map[string]any{"rate_plan": "free"}), nil, true
				case test == "plans error" && path == base+"/available_rate_plans":
					return zoneRateTestFailure(503), nil, true
				case test == "plans malformed" && path == base+"/available_rate_plans":
					return zoneRateTestEnvelope(map[string]any{}), nil, true
				case test == "plans incomplete" && path == base+"/available_rate_plans":
					return response{Status: http.StatusOK, Body: compactJSON(map[string]any{"success": true, "result": api.plans, "result_info": map[string]any{"count": 2, "total_count": 3}})}, nil, true
				case test == "unavailable" && path == base+"/available_rate_plans":
					return zoneRateTestEnvelope([]any{api.plans[0]}), nil, true
				}
				return response{}, nil, false
			}
			if err := a.dispatch([]string{"zone", zoneRateTestZoneID, "set", "rate", "enterprise"}); err == nil {
				t.Fatal("preflight failure was accepted")
			}
			if len(api.writes()) != 0 || strings.Contains(stderr.String(), "Are you sure") {
				t.Fatalf("preflight failure should not prompt or write: %s %#v", stderr, api.writes())
			}
		})
	}
}

func TestZoneRateStaleSubscriptionPreventsWrite(t *testing.T) {
	for _, change := range []string{"plan", "frequency"} {
		t.Run(change, func(t *testing.T) {
			a, _, _, api := newZoneRateTestApp(t)
			api.hook = func(r request) (response, error, bool) {
				if r.Method == http.MethodGet && strings.HasSuffix(r.URL, "/subscription") && api.subscriptionReads() == 2 {
					if change == "plan" {
						api.subscription["rate_plan"] = map[string]any{"id": "pro"}
					} else {
						api.subscription["frequency"] = "yearly"
					}
				}
				return response{}, nil, false
			}
			if err := a.dispatch([]string{"zone", zoneRateTestZoneID, "set", "rate", "enterprise", "--yes"}); err == nil {
				t.Fatal("stale subscription accepted")
			}
			if len(api.writes()) != 0 {
				t.Fatal("stale subscription caused a write")
			}
		})
	}
}

func TestZoneRateFailedWritesAreNotRetried(t *testing.T) {
	for _, test := range []struct {
		name  string
		reply response
		err   error
	}{
		{"HTTP 429", zoneRateTestFailure(429), nil},
		{"HTTP 503", zoneRateTestFailure(503), nil},
		{"transport", response{}, errors.New("connection reset after sending body")},
		{"logical failure", response{Status: 200, Body: []byte(`{"success":false}`)}, nil},
		{"empty result", zoneRateTestEnvelope(map[string]any{}), nil},
		{"wrong plan", zoneRateTestEnvelope(map[string]any{"id": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "state": "Paid", "rate_plan": map[string]any{"id": "pro"}}), nil},
	} {
		t.Run(test.name, func(t *testing.T) {
			a, output, _, api := newZoneRateTestApp(t)
			api.hook = func(r request) (response, error, bool) {
				return test.reply, test.err, r.Method == http.MethodPut
			}
			if err := a.dispatch([]string{"zone", zoneRateTestZoneID, "set", "rate", "enterprise", "--yes", "--json"}); err == nil {
				t.Fatal("mutation failure accepted")
			}
			if len(api.writes()) != 1 {
				t.Fatalf("mutation was retried: %#v", api.writes())
			}
			if strings.Contains(output.String(), `"submitted"`) {
				t.Fatalf("failed write reported submitted: %s", output)
			}
		})
	}
}

func TestZoneRateReportsNonSuccessfulSubscriptionStates(t *testing.T) {
	for _, state := range []string{"Failed", "Cancelled", "Expired", "AwaitingPayment"} {
		for _, jsonOutput := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/json=%t", state, jsonOutput), func(t *testing.T) {
				a, output, _, api := newZoneRateTestApp(t)
				api.hook = func(r request) (response, error, bool) {
					if r.Method != http.MethodPut {
						return response{}, nil, false
					}
					api.subscription["state"] = state
					api.subscription["rate_plan"] = map[string]any{"id": "enterprise", "public_name": "Enterprise"}
					return zoneRateTestEnvelope(api.subscription), nil, true
				}
				args := []string{"zone", zoneRateTestZoneID, "set", "rate", "enterprise", "--yes"}
				if jsonOutput {
					args = append(args, "--json")
				}
				if err := a.dispatch(args); err == nil {
					t.Fatalf("subscription state %s returned success", state)
				}
				if len(api.writes()) != 1 {
					t.Fatalf("non-success state caused retries: %#v", api.writes())
				}
				if !strings.Contains(output.String(), state) {
					t.Fatalf("result did not expose subscription state %s: %s", state, output)
				}
				if jsonOutput {
					status := "failed"
					if state == "AwaitingPayment" {
						status = "pending_payment"
					}
					zoneRateTestReport(t, output, status)
				}
			})
		}
	}
}

func TestZoneRateMalformedZoneListingNeverWrites(t *testing.T) {
	for _, test := range []struct {
		name string
		row  any
	}{
		{"null row", nil},
		{"non-object row", "gsmasignal.com"},
		{"missing ID", map[string]any{"name": "gsmasignal.com", "account": map[string]any{"id": testAccountID}}},
		{"invalid ID", zoneRateTestZone("not-a-zone-id", "gsmasignal.com", testAccountID)},
		{"invalid account", zoneRateTestZone(zoneRateTestZoneID, "gsmasignal.com", "not-an-account-id")},
	} {
		t.Run(test.name, func(t *testing.T) {
			a, _, _, api := newZoneRateTestApp(t)
			api.pages = [][]any{{api.zone, test.row}}
			if err := a.dispatch([]string{"zone", "gsmasignal.com", "set", "rate", "enterprise", "--yes"}); err == nil {
				t.Fatal("malformed listing was accepted")
			}
			for _, r := range api.requests {
				if r.Method != http.MethodGet || !strings.Contains(r.URL, "/zones?") {
					t.Fatalf("malformed listing caused a downstream request: %s %s", r.Method, r.URL)
				}
			}
		})
	}
}

func TestZoneRateInvalidArgumentsMakeNoRequests(t *testing.T) {
	for _, args := range [][]string{
		{"zone", "gsmasignal.com", "set"},
		{"zone", "gsmasignal.com", "set", "rate"},
		{"zone", "gsmasignal.com", "set", "rate", "enterprise", "extra"},
		{"zone", "gsmasignal.com", "delete", "rate", "enterprise"},
		{"zone", "gsmasignal.com", "set", "price", "enterprise"},
		{"zone", "gsmasignal.com", "set", "rate", "enterprise", "--account"},
		{"zone", "gsmasignal.com", "set", "rate", "enterprise", "--account="},
		{"zone", "gsmasignal.com", "set", "rate", "enterprise", "--account", "GSMA", "--account", "GSMA"},
		{"zone", "gsmasignal.com", "set", "rate", "enterprise", "--unknown"},
		{"zone", "gsmasignal.com", "set", "rate", "../enterprise"},
	} {
		t.Run(fmt.Sprint(args), func(t *testing.T) {
			a, _, _, api := newZoneRateTestApp(t)
			if err := a.dispatch(args); err == nil {
				t.Fatal("invalid arguments accepted")
			}
			if len(api.requests) != 0 {
				t.Fatalf("invalid arguments made requests: %#v", api.requests)
			}
		})
	}
}

type zoneRateNoInput struct{}

func (zoneRateNoInput) Read([]byte) (int, error) { panic("get rate must not read input") }

func TestZoneGetRateReadsCurrentSubscriptionWithoutPrompt(t *testing.T) {
	for _, noun := range []string{"rate", "plan"} {
		t.Run(noun, func(t *testing.T) {
			a, output, stderr, api := newZoneRateTestApp(t)
			a.in = zoneRateNoInput{}
			if err := a.dispatch([]string{"zone", zoneRateTestZoneID, "get", noun, "--json"}); err != nil {
				t.Fatal(err)
			}
			var report map[string]any
			if err := decodeJSON(output.Bytes(), &report); err != nil {
				t.Fatalf("expected one JSON document: %s (%v)", output, err)
			}
			for key, expected := range map[string]string{"zone_id": zoneRateTestZoneID, "zone_name": "gsmasignal.com", "account_id": testAccountID, "account_name": "GSMA"} {
				if report[key] != expected {
					t.Errorf("%s = %#v, want %s", key, report[key], expected)
				}
			}
			plan, _ := report["current_plan"].(map[string]any)
			if plan["id"] != "free" || plan["name"] != "Cloudflare Free Plan" {
				t.Errorf("unexpected current plan: %#v", plan)
			}
			var expected map[string]any
			if err := decodeJSON(compactJSON(api.subscription), &expected); err != nil || !jsonEqual(report["subscription"], expected) {
				t.Errorf("subscription details missing or altered: %#v", report["subscription"])
			}
			if len(api.requests) != 2 || api.subscriptionReads() != 1 || len(api.writes()) != 0 {
				t.Fatalf("get must read only zone details and subscription: %#v", api.requests)
			}
			if stderr.Len() != 0 {
				t.Fatalf("get produced a preview or prompt: %s", stderr)
			}
		})
	}
}

func TestZoneGetRateUsesExactNameAndExplicitAccount(t *testing.T) {
	a, output, stderr, api := newZoneRateTestApp(t)
	a.in = zoneRateNoInput{}
	a.env.values["CF_ACCOUNT_ID"] = zoneRateTestOtherAccount
	if err := a.dispatch([]string{"zone", "GSMASIGNAL.COM.", "get", "rate", "--account-id", testAccountID}); err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{"gsmasignal.com", "GSMA", "free"} {
		if !strings.Contains(output.String(), expected) {
			t.Errorf("text output missing %q: %s", expected, output)
		}
	}
	if api.subscriptionReads() != 1 || len(api.writes()) != 0 || stderr.Len() != 0 {
		t.Fatalf("unexpected get behavior: requests=%#v stderr=%s", api.requests, stderr)
	}
	for _, r := range api.requests {
		if strings.Contains(r.URL, "/available_rate_plans") {
			t.Fatalf("get should not read available plans: %s", r.URL)
		}
	}
}

func TestZoneGetRateRejectsMutationOptionsAndExtraArguments(t *testing.T) {
	for _, extra := range [][]string{{"--yes"}, {"-y"}, {"--dry-run"}, {"-n"}, {"enterprise"}, {"extra", "--json"}} {
		t.Run(strings.Join(extra, " "), func(t *testing.T) {
			a, _, _, api := newZoneRateTestApp(t)
			args := append([]string{"zone", zoneRateTestZoneID, "get", "rate"}, extra...)
			if err := a.dispatch(args); err == nil || len(api.requests) != 0 {
				t.Fatalf("invalid get arguments should fail before requests: error=%v requests=%#v", err, api.requests)
			}
		})
	}
}

func TestZoneGetRatePropagatesReadErrors(t *testing.T) {
	for _, mode := range []string{"zone denied", "subscription denied", "malformed subscription"} {
		t.Run(mode, func(t *testing.T) {
			a, _, _, api := newZoneRateTestApp(t)
			a.in = zoneRateNoInput{}
			api.hook = func(r request) (response, error, bool) {
				if mode == "zone denied" && strings.HasSuffix(r.URL, "/zones/"+zoneRateTestZoneID) {
					return zoneRateTestFailure(http.StatusForbidden), nil, true
				}
				if strings.HasSuffix(r.URL, "/subscription") {
					if mode == "subscription denied" {
						return zoneRateTestFailure(http.StatusForbidden), nil, true
					}
					if mode == "malformed subscription" {
						return zoneRateTestEnvelope(map[string]any{"rate_plan": map[string]any{"id": ""}}), nil, true
					}
				}
				return response{}, nil, false
			}
			if err := a.dispatch([]string{"zone", zoneRateTestZoneID, "get", "rate"}); err == nil {
				t.Fatal("read error was accepted")
			}
			if len(api.writes()) != 0 {
				t.Fatalf("get error caused writes: %#v", api.writes())
			}
		})
	}
}

func TestZoneHelpIsOfflineAndUsesExecutableName(t *testing.T) {
	for _, args := range [][]string{
		{"zone", "--help"}, {"zone", "gsmasignal.com", "--help"},
		{"zone", "gsmasignal.com", "set", "rate", "--help"},
		{"zone", "gsmasignal.com", "set", "rate", "enterprise", "--help"},
		{"zone", "gsmasignal.com", "get", "rate", "--help"},
		{"zone", "gsmasignal.com", "get", "plan", "--help"},
	} {
		var output bytes.Buffer
		a := &App{out: &output}
		if handled, code := a.handleHelp(args); !handled || code != 0 || !strings.Contains(output.String(), "zone") || !strings.Contains(output.String(), "Options:") {
			t.Fatalf("offline help failed for %v: handled=%t code=%d output=%s", args, handled, code, &output)
		}
	}
	var output bytes.Buffer
	a := &App{out: &output}
	if !isScopedUsageOnlyCommand([]string{"zone"}) {
		t.Fatal("bare zone help should not require authentication")
	}
	if err := a.dispatch([]string{"zone"}); err != nil || !strings.Contains(output.String(), "set rate") {
		t.Fatalf("bare zone help failed: %v %s", err, &output)
	}
	if got := mustHelpText("zone", "renamed-cf"); !strings.Contains(got, "renamed-cf zone") || strings.Contains(got, " cf zone") {
		t.Fatalf("help does not use executable name: %s", got)
	}
}
