package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func aigResponse(result any) response {
	return response{Status: http.StatusOK, Body: compactJSON(map[string]any{"success": true, "result": result})}
}

func aigCreditBalance() map[string]any {
	return map[string]any{
		"balance": 1234, "has_default_payment_method": true,
		"payment_method": map[string]any{"brand": "visa", "last4": "4242"},
		"topup_config":   map[string]any{"amount": nil, "threshold": nil},
	}
}

func newAIGTestApp(reply func(request) (response, error)) (*App, *bytes.Buffer, *bytes.Buffer, *[]request) {
	var requests []request
	application, output := newCompletionTestApp(map[string]string{
		"CF_ACCOUNT_ID": testAccountID, "CF_API_RETRIES": "20",
	}, transportFunc(func(_ context.Context, input request) (response, error) {
		requests = append(requests, input)
		return reply(input)
	}))
	application.in = strings.NewReader("")
	return application, output, application.err.(*bytes.Buffer), &requests
}

func TestAIGDollarConversionIsExact(t *testing.T) {
	for input, want := range map[string]uint64{
		"10": 1000, "10.0": 1000, "10.00": 1000, "0010.00": 1000,
		"10.01": 1001, "19.99": 1999, "1000": 100000,
		"1234567.89": 123456789, "90071992547409.91": aigMaxCents,
	} {
		t.Run(input, func(t *testing.T) {
			got, err := parseAIGDollars(input)
			if err != nil || got != want {
				t.Fatalf("parseAIGDollars(%q) = %d, %v; want %d", input, got, err, want)
			}
		})
	}
	for _, input := range []string{"", "0", "-10", "+10", "9.99", "0.01", ".10", "10.", "10.001", "10.000", "1e2", "NaN", "Inf", "$10.00", "1,000", " 10", "10 ", "１０", "90071992547409.92", "90071992547410", "18446744073709551615", strings.Repeat("9", 100)} {
		t.Run("reject "+input, func(t *testing.T) {
			if _, err := parseAIGDollars(input); err == nil {
				t.Fatalf("accepted invalid amount %q", input)
			}
		})
	}
}

func TestAIGTopupSendsCentsAndReportsInitiatedPayment(t *testing.T) {
	for _, jsonOutput := range []bool{false, true} {
		t.Run(map[bool]string{false: "text", true: "json"}[jsonOutput], func(t *testing.T) {
			result := map[string]any{"onboarding": true, "payment_intent_id": "in_test", "client_secret": "payment-secret"}
			a, output, stderr, requests := newAIGTestApp(func(request) (response, error) { return aigResponse(result), nil })
			args := []string{"aig", "topup", "10.00", "--payment-method", "pm_test", "--yes"}
			if jsonOutput {
				args = append(args, "--json")
			}
			if err := a.dispatch(args); err != nil {
				t.Fatal(err)
			}
			if len(*requests) != 1 {
				t.Fatalf("payment requests = %d", len(*requests))
			}
			r := (*requests)[0]
			if r.Method != http.MethodPost || r.URL != cloudflareAPIBase+"/accounts/"+testAccountID+"/ai-gateway/billing/topup" || string(r.Body) != `{"amount":1000,"payment_method_id":"pm_test"}` {
				t.Fatalf("unexpected payment request: %#v", r)
			}
			if len(r.Headers) < 1 || r.Headers[0].Name != "Authorization" || r.Headers[0].Value != "Bearer test-token" {
				t.Fatalf("missing configured auth: %#v", r.Headers)
			}
			if stderr.Len() != 0 {
				t.Fatalf("unexpected stderr: %s", stderr)
			}
			if jsonOutput {
				var got map[string]any
				if err := decodeJSON(output.Bytes(), &got); err != nil || !jsonEqual(got, result) {
					t.Fatalf("JSON = %s (%v)", output, err)
				}
			} else {
				for _, fragment := range []string{"Top-up initiated: $10.00 (1000 cents).", "topup-status in_test --account " + testAccountID, "Payment authentication may be required"} {
					if !strings.Contains(output.String(), fragment) {
						t.Fatalf("output missing %q: %s", fragment, output)
					}
				}
				if strings.Contains(output.String(), "payment-secret") || strings.Contains(output.String(), "completed") {
					t.Fatalf("unsafe or misleading output: %s", output)
				}
			}
		})
	}
}

func TestAIGTopupDoesNotRetryOrClaimSuccessOnFailure(t *testing.T) {
	for _, test := range []struct {
		name  string
		reply response
		err   error
	}{
		{"transport", response{}, errors.New("connection reset")},
		{"server", response{Status: 503, Body: []byte(`{"success":false,"errors":[{"message":"unavailable"}]}`)}, nil},
		{"rate limit", response{Status: 429, Body: []byte(`{"success":false}`)}, nil},
		{"permission", response{Status: 403, Body: []byte(`{"success":false}`)}, nil},
		{"logical", response{Status: 200, Body: []byte(`{"success":false}`)}, nil},
		{"invalid JSON", response{Status: 200, Body: []byte(`{`)}, nil},
		{"missing payment", aigResponse(map[string]any{}), nil},
	} {
		t.Run(test.name, func(t *testing.T) {
			a, output, _, requests := newAIGTestApp(func(request) (response, error) { return test.reply, test.err })
			if err := a.dispatch([]string{"aig", "topup", "10.00", "--yes"}); err == nil {
				t.Fatal("expected payment failure")
			}
			if len(*requests) != 1 || output.Len() != 0 {
				t.Fatalf("requests=%d output=%s", len(*requests), output)
			}
		})
	}
}

func TestAIGTopupRequiresAffirmativeConfirmation(t *testing.T) {
	for _, test := range []struct {
		name, input string
		confirmed   bool
	}{
		{"yes", "yes\n", true},
		{"y", "y\n", true},
		{"case and whitespace", " YES \r\n", true},
		{"no", "no\n", false},
		{"default no", "\n", false},
		{"unknown answer", "sure\n", false},
		{"unavailable input", "", false},
		{"incomplete input", "y", false},
	} {
		for _, billingAlias := range []bool{false, true} {
			t.Run(test.name+map[bool]string{false: " direct", true: " billing JSON"}[billingAlias], func(t *testing.T) {
				a, output, stderr, requests := newAIGTestApp(func(r request) (response, error) {
					if r.Method == http.MethodGet && r.URL == cloudflareAPIBase+"/accounts/"+testAccountID+"/ai-gateway/billing/credit-balance" {
						return aigResponse(aigCreditBalance()), nil
					}
					if r.Method == http.MethodGet && r.URL == cloudflareAPIBase+"/accounts/"+testAccountID+"/payment-methods/pm_selected" {
						return aigResponse(map[string]any{"id": "pm_selected", "type": "CREDIT_CARD", "last_four": "1111"}), nil
					}
					if r.Method != http.MethodPost || !strings.HasSuffix(r.URL, "/billing/topup") {
						t.Fatalf("unexpected request: %#v", r)
					}
					return aigResponse(map[string]any{"payment_intent_id": "in_confirmed", "client_secret": nil}), nil
				})
				a.in = strings.NewReader(test.input)
				args := []string{"aig", "topup", "10.00"}
				if billingAlias {
					args = []string{"aig", "billing", "topup", "10.00", "--json", "--payment-method", "pm_selected"}
				}
				err := a.dispatch(args)
				for _, fragment := range []string{"$10.00 (1000 cents)", testAccountID, "Current balance: $12.34 USD", "Are you sure? [y/N]", "5% credit-purchase fee"} {
					if !strings.Contains(stderr.String(), fragment) {
						t.Fatalf("confirmation missing %q: %s", fragment, stderr)
					}
				}
				paymentLabel := "Card to be charged: visa ending in 4242 (default payment method)"
				reads := 1
				if billingAlias {
					paymentLabel = "Card to be charged: Card ending in 1111 (payment method pm_selected)"
					reads++
					if strings.Contains(stderr.String(), "4242") {
						t.Fatalf("default card displayed for an explicit selection: %s", stderr)
					}
				}
				if !strings.Contains(stderr.String(), paymentLabel) {
					t.Fatalf("confirmation missing payment method: %s", stderr)
				}
				if test.confirmed {
					if err != nil || len(*requests) != reads+1 {
						t.Fatalf("confirmed top-up: %v requests=%#v", err, *requests)
					}
					if (*requests)[reads].Method != http.MethodPost || !strings.Contains(string((*requests)[reads].Body), `"amount":1000`) {
						t.Fatalf("wrong payment: %#v", (*requests)[reads])
					}
					if billingAlias {
						if _, err := decodeAny(output.Bytes()); err != nil {
							t.Fatalf("confirmation polluted JSON output: %q (%v)", output.String(), err)
						}
					}
				} else {
					if err == nil || len(*requests) != reads || output.Len() != 0 {
						t.Fatalf("unconfirmed top-up: %v requests=%#v output=%s", err, *requests, output)
					}
					if test.input == "" && !strings.Contains(err.Error(), "--yes") {
						t.Fatalf("unavailable input error: %v", err)
					}
				}
				for _, r := range (*requests)[:reads] {
					if r.Method != http.MethodGet {
						t.Fatalf("preview sent a payment: %#v", r)
					}
				}
			})
		}
	}
}

func TestAIGTopupConfirmationNamesResolvedAccount(t *testing.T) {
	a, _, stderr, requests := newAIGTestApp(func(r request) (response, error) {
		if r.Method != http.MethodGet {
			t.Fatalf("unconfirmed payment made a request: %#v", r)
		}
		if strings.Contains(r.URL, "/accounts?") {
			return aigResponse([]any{map[string]any{"id": testAccountID, "name": "My account"}}), nil
		}
		if r.URL != cloudflareAPIBase+"/accounts/"+testAccountID+"/ai-gateway/billing/credit-balance" {
			t.Fatalf("billing preview used the wrong account: %#v", r)
		}
		return aigResponse(aigCreditBalance()), nil
	})
	a.in = strings.NewReader("n\n")
	if err := a.dispatch([]string{"aig", "topup", "10.00", "--account", "My account"}); err == nil {
		t.Fatal("cancelled top-up succeeded")
	}
	if len(*requests) != 2 || !strings.Contains(stderr.String(), "My account ("+testAccountID+")") {
		t.Fatalf("account confirmation: requests=%#v stderr=%s", *requests, stderr)
	}
}

type aigInputFunc func([]byte) (int, error)

func (f aigInputFunc) Read(p []byte) (int, error) { return f(p) }

func TestAIGTopupShowsPreviewBeforeReadingConfirmation(t *testing.T) {
	a, output, stderr, requests := newAIGTestApp(func(r request) (response, error) {
		if r.Method == http.MethodGet {
			return aigResponse(aigCreditBalance()), nil
		}
		return aigResponse(map[string]any{"payment_intent_id": "in_test"}), nil
	})
	a.in = aigInputFunc(func(p []byte) (int, error) {
		if len(*requests) != 1 || (*requests)[0].Method != http.MethodGet || output.Len() != 0 {
			t.Fatalf("payment or output before confirmation: requests=%#v stdout=%s", *requests, output)
		}
		previous := -1
		for _, fragment := range []string{"Current balance: $12.34 USD", "Card to be charged: visa ending in 4242", "Are you sure? [y/N] "} {
			position := strings.Index(stderr.String(), fragment)
			if position <= previous {
				t.Fatalf("preview absent or out of order before input: %s", stderr)
			}
			previous = position
		}
		return copy(p, "yes\n"), nil
	})
	if err := a.dispatch([]string{"aig", "topup", "10.00", "--json"}); err != nil {
		t.Fatal(err)
	}
	if len(*requests) != 2 || (*requests)[1].Method != http.MethodPost {
		t.Fatalf("confirmed requests: %#v", *requests)
	}
	if _, err := decodeAny(output.Bytes()); err != nil {
		t.Fatalf("preview polluted JSON: %s (%v)", output, err)
	}
}

func TestAIGTopupPreviewFailureDoesNotPromptOrPay(t *testing.T) {
	for _, test := range []struct {
		name     string
		reply    response
		err      error
		mutation func(map[string]any)
	}{
		{name: "network failure", err: errors.New("connection reset")},
		{name: "permission denied", reply: response{Status: 403, Body: []byte(`{"success":false}`)}},
		{name: "invalid JSON", reply: response{Status: 200, Body: []byte(`{`)}},
		{name: "missing balance", mutation: func(r map[string]any) { delete(r, "balance") }},
		{name: "null balance", mutation: func(r map[string]any) { r["balance"] = nil }},
		{name: "string balance", mutation: func(r map[string]any) { r["balance"] = "1234" }},
		{name: "missing default flag", mutation: func(r map[string]any) { delete(r, "has_default_payment_method") }},
		{name: "no default", mutation: func(r map[string]any) { r["has_default_payment_method"] = false }},
		{name: "null card", mutation: func(r map[string]any) { r["payment_method"] = nil }},
		{name: "missing last four", mutation: func(r map[string]any) { r["payment_method"] = map[string]any{"brand": "visa"} }},
		{name: "invalid last four", mutation: func(r map[string]any) { r["payment_method"] = map[string]any{"last4": "4242\n"} }},
	} {
		t.Run(test.name, func(t *testing.T) {
			a, output, stderr, requests := newAIGTestApp(func(request) (response, error) {
				if test.mutation == nil {
					return test.reply, test.err
				}
				result := aigCreditBalance()
				test.mutation(result)
				return aigResponse(result), nil
			})
			a.in = aigInputFunc(func([]byte) (int, error) {
				t.Fatal("read confirmation after a failed preview")
				return 0, nil
			})
			if err := a.dispatch([]string{"aig", "topup", "10.00"}); err == nil {
				t.Fatal("failed preview succeeded")
			}
			if len(*requests) != 1 || (*requests)[0].Method != http.MethodGet || output.Len() != 0 || strings.Contains(stderr.String(), "Are you sure?") {
				t.Fatalf("failed preview prompted or paid: requests=%#v stdout=%s stderr=%s", *requests, output, stderr)
			}
		})
	}
}

func TestAIGTopupSelectedCardMustBeResolved(t *testing.T) {
	for _, test := range []struct {
		name  string
		card  map[string]any
		valid bool
	}{
		{"selected card without a default", map[string]any{"id": "pm_selected", "type": "CREDIT_CARD", "last_four": "1111", "address": "private address", "payment_email": "private@example.com"}, true},
		{"wrong card", map[string]any{"id": "pm_other", "last_four": "9999"}, false},
		{"missing last four", map[string]any{"id": "pm_selected", "type": "CREDIT_CARD"}, false},
		{"non card", map[string]any{"id": "pm_selected", "type": "ACH_DIRECT_DEBIT", "last_four": "1111"}, false},
		{"failed lookup", nil, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			a, _, stderr, requests := newAIGTestApp(func(r request) (response, error) {
				if strings.HasSuffix(r.URL, "/credit-balance") {
					result := aigCreditBalance()
					result["has_default_payment_method"], result["payment_method"] = false, nil
					return aigResponse(result), nil
				}
				if r.URL == cloudflareAPIBase+"/accounts/"+testAccountID+"/payment-methods/pm_selected" {
					if test.card == nil {
						return response{Status: 403, Body: []byte(`{"success":false}`)}, nil
					}
					return aigResponse(test.card), nil
				}
				return aigResponse(map[string]any{"payment_intent_id": "in_test"}), nil
			})
			a.in = strings.NewReader("yes\n")
			err := a.dispatch([]string{"aig", "topup", "10.00", "--payment-method", "pm_selected"})
			if test.valid {
				if err != nil || len(*requests) != 3 || !strings.Contains(stderr.String(), "Card ending in 1111 (payment method pm_selected)") {
					t.Fatalf("selected card: err=%v requests=%#v stderr=%s", err, *requests, stderr)
				}
			} else if err == nil || len(*requests) != 2 || strings.Contains(stderr.String(), "Are you sure?") {
				t.Fatalf("unresolved card prompted or paid: err=%v requests=%#v stderr=%s", err, *requests, stderr)
			}
			for _, r := range (*requests)[:2] {
				if r.Method != http.MethodGet {
					t.Fatalf("card lookup sent payment: %#v", r)
				}
			}
			if strings.Contains(stderr.String(), "private") {
				t.Fatalf("card preview exposed unrelated billing details: %s", stderr)
			}
		})
	}
}

func TestAIGBalanceFormatting(t *testing.T) {
	for raw, want := range map[string]string{
		"0": "$0.00 USD", "1234": "$12.34 USD", "-125": "-$1.25 USD",
		"1234.5": "$12.35 USD", "-1234.5": "-$12.35 USD", "1.25e3": "$12.50 USD",
		"9007199254740991": "$90071992547409.91 USD",
	} {
		got, err := formatAIGBalance(json.Number(raw))
		if err != nil || got != want {
			t.Errorf("balance %s: %q (%v); want %q", raw, got, err, want)
		}
	}
}

func TestAIGTopupYesFlagsSkipOnlyConfirmation(t *testing.T) {
	for _, flag := range []string{"--yes", "-y"} {
		t.Run(flag, func(t *testing.T) {
			a, _, stderr, requests := newAIGTestApp(func(request) (response, error) {
				return aigResponse(map[string]any{"payment_intent_id": "in_script"}), nil
			})
			if err := a.dispatch([]string{"aig", "topup", "10.00", flag}); err != nil || len(*requests) != 1 || stderr.Len() != 0 {
				t.Fatalf("top-up with %s: %v requests=%#v stderr=%s", flag, err, *requests, stderr)
			}
			*requests = nil
			if err := a.dispatch([]string{"aig", "topup", "9.99", flag}); err == nil || len(*requests) != 0 {
				t.Fatalf("%s bypassed amount validation: %v requests=%#v", flag, err, *requests)
			}
		})
	}
}

func TestAIGInvalidInputMakesNoRequests(t *testing.T) {
	for _, args := range [][]string{
		{"topup"}, {"topup", "9.99"}, {"topup", "10.001"}, {"topup", "10", "20"},
		{"topup", "10", "--retry", "2"}, {"topup", "10", "--account="}, {"topup", "10", "--account"},
		{"topup", "10", "--force"}, {"topup", "10", "-f"}, {"balance", "--yes"}, {"topup-status", "in_test", "--yes"},
		{"balance", "extra"}, {"balance", "--type", "all"}, {"topup-status", ""},
		{"usage", "--group", "week"}, {"usage", "--start", "yesterday"}, {"usage", "--start", "20", "--end", "10"},
		{"invoices", "--type", "bogus"}, {"auto-topup", "set", "10.00"},
		{"list", "--page", "0"}, {"list", "--per-page=101"}, {"get", "../billing"},
		{"create", "BAD-ID"}, {"create", strings.Repeat("a", 65)}, {"update", "test"},
		{"create", "test", "collect_logs=truthy"}, {"create", "test", "cache_ttl=-1"},
		{"create", "test", "retry_max_attempts=6"}, {"update", "test", "retry_delay=60001"},
		{"create", "test", "workers_ai_billing_mode=standard"}, {"create", "test", "id=other"},
		{"create", "test", "authentication=true", "authentication=false"},
		{"update", "test", "spend_limits=oops"}, {"update", "test", "otel={}"},
		{"create", "test", "spend_limits={}"}, {"billing", "delete", "test"},
	} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			a, _, _, requests := newAIGTestApp(func(request) (response, error) { return aigResponse(map[string]any{}), nil })
			if err := a.dispatch(append([]string{"aig"}, args...)); err == nil {
				t.Fatal("invalid input succeeded")
			}
			if len(*requests) != 0 {
				t.Fatalf("invalid input made requests: %#v", *requests)
			}
		})
	}
}

func TestAIGBillingRoutesAndQueries(t *testing.T) {
	for _, test := range []struct {
		args               []string
		method, path, body string
	}{
		{[]string{"balance"}, "GET", "credit-balance", ""},
		{[]string{"credits"}, "GET", "credit-balance", ""},
		{[]string{"billing"}, "GET", "credit-balance", ""},
		{[]string{"billing", "--json"}, "GET", "credit-balance", ""},
		{[]string{"billing", "balance"}, "GET", "credit-balance", ""},
		{[]string{"billing", "topup", "10.01", "--json", "--yes"}, "POST", "topup", `{"amount":1001}`},
		{[]string{"topup-status", "in_test"}, "POST", "topup/status", `{"payment_intent_id":"in_test"}`},
		{[]string{"topup-limits"}, "GET", "topup/limits", ""},
		{[]string{"auto-topup", "--json"}, "GET", "topup/config", ""},
		{[]string{"invoices"}, "GET", "invoice-history?type=all", ""},
		{[]string{"invoices", "--type=manual"}, "GET", "invoice-history?type=manual", ""},
		{[]string{"invoice-preview"}, "GET", "invoice-preview", ""},
		{[]string{"usage"}, "GET", "usage-history?end_time=1791117296789&start_time=1790512496789&value_grouping_window=day", ""},
		{[]string{"billing", "usage", "--json"}, "GET", "usage-history?end_time=1791117296789&start_time=1790512496789&value_grouping_window=day", ""},
		{[]string{"usage", "--group=hour"}, "GET", "usage-history?end_time=1791117296789&start_time=1790512496789&value_grouping_window=hour", ""},
		{[]string{"usage", "--start=0"}, "GET", "usage-history?start_time=0&value_grouping_window=day", ""},
		{[]string{"usage", "--end=2000"}, "GET", "usage-history?end_time=2000&value_grouping_window=day", ""},
		{[]string{"usage", "--group=hour", "--start=1970-01-01T00:00:01Z", "--end=2000"}, "GET", "usage-history?end_time=2000&start_time=1000&value_grouping_window=hour", ""},
	} {
		t.Run(strings.Join(test.args, " "), func(t *testing.T) {
			a, output, _, requests := newAIGTestApp(func(request) (response, error) {
				return aigResponse(map[string]any{"payment_intent_id": "in_test", "status": "pending", "pagination": map[string]any{"has_more": true}}), nil
			})
			a.now = func() time.Time { return time.Date(2026, 10, 4, 12, 34, 56, 789000000, time.UTC) }
			if err := a.dispatch(append([]string{"aig"}, test.args...)); err != nil {
				t.Fatal(err)
			}
			if len(*requests) != 1 {
				t.Fatalf("requests = %d", len(*requests))
			}
			r := (*requests)[0]
			if r.Method != test.method || r.URL != cloudflareAPIBase+"/accounts/"+testAccountID+"/ai-gateway/billing/"+test.path || string(r.Body) != test.body {
				t.Fatalf("unexpected request: %#v", r)
			}
			if !strings.Contains(output.String(), `"pagination":{"has_more":true}`) || strings.Contains(output.String(), `"success"`) {
				t.Fatalf("result or pagination was lost: %s", output)
			}
		})
	}
}

func TestAIGAccountSelection(t *testing.T) {
	otherID := strings.Repeat("1", 32)
	for _, account := range []string{otherID, "Other account"} {
		t.Run(account, func(t *testing.T) {
			a, _, _, requests := newAIGTestApp(func(r request) (response, error) {
				if strings.Contains(r.URL, "/accounts?") {
					return aigResponse([]any{map[string]any{"id": otherID, "name": "Other account"}}), nil
				}
				return aigResponse(map[string]any{"balance": 1000}), nil
			})
			if err := a.dispatch([]string{"aig", "balance", "--account", account}); err != nil {
				t.Fatal(err)
			}
			if !strings.Contains((*requests)[len(*requests)-1].URL, "/accounts/"+otherID+"/") {
				t.Fatalf("explicit account was not used: %#v", *requests)
			}
		})
	}
	a, _, _, requests := newAIGTestApp(func(request) (response, error) {
		return aigResponse([]any{map[string]any{"id": testAccountID, "name": "First"}, map[string]any{"id": otherID, "name": "Second"}}), nil
	})
	delete(a.env.values, "CF_ACCOUNT_ID")
	if err := a.dispatch([]string{"aig", "topup", "10"}); err == nil || !strings.Contains(err.Error(), "Multiple Cloudflare accounts") {
		t.Fatalf("ambiguous accounts error = %v", err)
	}
	if len(*requests) != 1 || (*requests)[0].Method != "GET" {
		t.Fatalf("ambiguous account submitted payment: %#v", *requests)
	}
}

func TestAIGGatewayCRUD(t *testing.T) {
	current := map[string]any{
		"id": "my-gateway", "collect_logs": true, "cache_ttl": 300, "cache_invalidate_on_update": false,
		"rate_limiting_interval": 60, "rate_limiting_limit": 50, "workers_ai_billing_mode": "unified",
		"authentication": true, "byok_only": true, "created_at": "yesterday", "is_default": false,
		"spend_limits": map[string]any{"enabled": true, "rules": []any{}},
	}
	t.Run("create", func(t *testing.T) {
		a, _, _, requests := newAIGTestApp(func(request) (response, error) { return aigResponse(current), nil })
		if err := a.dispatch([]string{"aig", "create", "my-gateway", "workers_ai_billing_mode=unified", "authentication=true"}); err != nil {
			t.Fatal(err)
		}
		r := (*requests)[0]
		want := `{"authentication":true,"cache_invalidate_on_update":false,"cache_ttl":0,"collect_logs":true,"id":"my-gateway","rate_limiting_interval":0,"rate_limiting_limit":0,"workers_ai_billing_mode":"unified"}`
		if len(*requests) != 1 || r.Method != "POST" || !strings.HasSuffix(r.URL, "/gateways") || string(r.Body) != want {
			t.Fatalf("create request: %#v", r)
		}
	})
	t.Run("update preserves settings", func(t *testing.T) {
		a, _, _, requests := newAIGTestApp(func(request) (response, error) { return aigResponse(current), nil })
		if err := a.dispatch([]string{"aig", "update", "my-gateway", "collect_logs=false", "retry_delay=60000", "cache_ttl=null"}); err != nil {
			t.Fatal(err)
		}
		if len(*requests) != 2 || (*requests)[0].Method != "GET" || (*requests)[1].Method != "PUT" {
			t.Fatalf("update requests: %#v", *requests)
		}
		var payload map[string]any
		if err := decodeJSON((*requests)[1].Body, &payload); err != nil {
			t.Fatal(err)
		}
		for _, key := range []string{"authentication", "byok_only", "workers_ai_billing_mode", "spend_limits"} {
			if !jsonEqual(payload[key], current[key]) {
				t.Fatalf("setting %s lost: %#v", key, payload)
			}
		}
		for _, key := range []string{"id", "created_at", "is_default"} {
			if _, exists := payload[key]; exists {
				t.Fatalf("sent response-only field %s", key)
			}
		}
		if payload["collect_logs"] != false || payload["cache_ttl"] != nil || stringValue(payload["retry_delay"]) != "60000" || stringValue(payload["rate_limiting_limit"]) != "50" {
			t.Fatalf("update payload: %#v", payload)
		}
	})
	t.Run("incomplete get prevents put", func(t *testing.T) {
		a, _, _, requests := newAIGTestApp(func(request) (response, error) { return aigResponse(map[string]any{"id": "test"}), nil })
		if err := a.dispatch([]string{"aig", "update", "test", "collect_logs=false"}); err == nil || len(*requests) != 1 {
			t.Fatalf("incomplete update: err=%v requests=%#v", err, *requests)
		}
	})
	for _, test := range []struct {
		args   []string
		input  string
		writes int
	}{
		{[]string{"delete", "my-gateway", "--yes"}, "", 1},
		{[]string{"del", "my-gateway", "--force"}, "", 1},
		{[]string{"rm", "my-gateway"}, "yes\n", 1},
		{[]string{"delete", "my-gateway"}, "no\n", 0},
		{[]string{"delete", "my-gateway"}, "", 0},
	} {
		t.Run(strings.Join(test.args, " ")+test.input, func(t *testing.T) {
			a, _, _, requests := newAIGTestApp(func(request) (response, error) { return aigResponse(current), nil })
			a.in = strings.NewReader(test.input)
			err := a.dispatch(append([]string{"aig"}, test.args...))
			if test.writes == 1 && err != nil {
				t.Fatal(err)
			}
			if len(*requests) != test.writes {
				t.Fatalf("delete requests: %#v", *requests)
			}
			if test.writes == 1 && (*requests)[0].Method != "DELETE" {
				t.Fatal("wrong method")
			}
		})
	}
}

func TestAIGGatewayReadsAndAliases(t *testing.T) {
	for _, action := range []string{"get", "show", "list", "ls", "url"} {
		t.Run(action, func(t *testing.T) {
			var result any = map[string]any{"id": "my-gateway"}
			args := []string{"aig", action, "my-gateway"}
			path := "/gateways/my-gateway"
			if action == "list" || action == "ls" {
				args = []string{"aig", action, "--search", "one & two", "--page=2", "--per-page=100"}
				path = "/gateways?page=2&per_page=100&search=" + url.QueryEscape("one & two")
				result = []any{result}
			} else if action == "url" {
				args = append(args, "openai")
				path += "/url/openai"
				result = "https://gateway.ai.cloudflare.com/v1/account/my-gateway/openai"
			}
			a, output, _, requests := newAIGTestApp(func(request) (response, error) { return aigResponse(result), nil })
			if err := a.dispatch(args); err != nil {
				t.Fatal(err)
			}
			if len(*requests) != 1 || (*requests)[0].Method != "GET" || !strings.HasSuffix((*requests)[0].URL, path) {
				t.Fatalf("requests: %#v", *requests)
			}
			if action == "url" && output.String() != result.(string)+"\n" {
				t.Fatalf("URL output: %s", output)
			}
		})
	}
}

func TestAIGHelpAndRenamedExecutable(t *testing.T) {
	for _, args := range [][]string{{"aig", "--help"}, {"aig", "topup", "--help"}, {"aig", "topup", "10.00", "--help"}, {"aig", "billing", "topup", "--help"}} {
		var output bytes.Buffer
		a := &App{out: &output}
		if handled, code := a.handleHelp(args); !handled || code != 0 || !strings.Contains(output.String(), "cf aig") || !strings.Contains(output.String(), "Options:") {
			t.Fatalf("help failed: %v", args)
		}
	}
	if got := mustHelpText("aig", "cg"); !strings.Contains(got, "cg aig topup <dollars>") || strings.Contains(got, "cf aig") {
		t.Fatalf("renamed help: %s", got)
	}
	if !strings.Contains(usageText, "cf aig") || !isScopedUsageOnlyCommand([]string{"aig"}) {
		t.Fatal("aig missing from offline usage")
	}
	parsed, err := parseAIGTime("2026-09-01T01:00:00+01:00")
	if err != nil || parsed != time.Date(2026, 9, 1, 0, 0, 0, 0, time.UTC).UnixMilli() {
		t.Fatalf("time=%d %v", parsed, err)
	}
}

func TestAIGBashCompletion(t *testing.T) {
	a, _ := newCompletionTestApp(map[string]string{"CF_COMPLETION_ACCOUNT_LOOKUP": "off"}, nil)
	definition, err := a.completionAsset("bash")
	if err != nil {
		t.Fatal(err)
	}
	script := string(definition) + `
set -e
has_reply() {
  local reply
  for reply in "${COMPREPLY[@]}"; do
    [[ "$reply" == "$1" ]] && return 0
  done
  return 1
}
COMP_WORDS=(cf aig ""); COMP_CWORD=2; _cf_go
has_reply topup
has_reply list
has_reply billing
COMP_WORDS=(cf aig topup 10.00 --p); COMP_CWORD=4; _cf_go
has_reply --payment-method
COMP_WORDS=(cf aig topup 10.00 --y); COMP_CWORD=4; _cf_go
has_reply --yes
COMP_WORDS=(cf aig billing topup 10.00 -y); COMP_CWORD=5; _cf_go
has_reply -y
COMP_WORDS=(cf aig balance --y); COMP_CWORD=3; _cf_go
! has_reply --yes
COMP_WORDS=(cf aig billing ""); COMP_CWORD=3; _cf_go
has_reply topup
! has_reply delete
COMP_WORDS=(cf aig billing invoices --type ""); COMP_CWORD=5; _cf_go
has_reply manual
has_reply auto
COMP_WORDS=(cf aig update my-gateway workers_ai_billing_mode=); COMP_CWORD=4; _cf_go
has_reply workers_ai_billing_mode=unified
has_reply workers_ai_billing_mode=postpaid
COMP_WORDS=(cf aig update my-gateway spend_); COMP_CWORD=4; _cf_go
has_reply spend_limits=
COMP_WORDS=(cf aig usage --group ""); COMP_CWORD=4; _cf_go
has_reply day
has_reply hour
COMP_WORDS=(cf aig delete my-gateway --y); COMP_CWORD=4; _cf_go
has_reply --yes
`
	path := filepath.Join(t.TempDir(), "aig-completion.bash")
	if err := os.WriteFile(path, []byte(script), 0o600); err != nil {
		t.Fatal(err)
	}
	if output, err := exec.Command("bash", path).CombinedOutput(); err != nil {
		t.Fatalf("AI Gateway Bash completion: %v\n%s", err, output)
	}
}

func TestAIGCompletionDefinitions(t *testing.T) {
	a, _ := newCompletionTestApp(map[string]string{"CF_COMPLETION_ACCOUNT_LOOKUP": "off"}, nil)
	for _, shell := range []string{"bash", "zsh", "fish"} {
		definition, err := a.completionAsset(shell)
		if err != nil {
			t.Fatal(err)
		}
		for _, fragment := range []string{"aig", "topup", "topup-status", "payment-method", "workers_ai_billing_mode=unified", "auto-topup"} {
			if !strings.Contains(string(definition), fragment) {
				t.Fatalf("%s completion is missing %s", shell, fragment)
			}
		}
	}
}
