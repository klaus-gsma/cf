package app

import (
	"bytes"
	"context"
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

func TestAIGTopupOpensDashboard(t *testing.T) {
	dashboard := "https://dash.cloudflare.com/" + testAccountID + "/ai/ai-gateway/credits"
	for _, test := range []struct {
		args    []string
		openErr error
	}{
		{[]string{"aig", "topup"}, nil},
		{[]string{"aig", "billing", "topup"}, nil},
		{[]string{"aig", "topup", "--yes"}, nil},
		{[]string{"aig", "billing", "topup", "-y", "--payment-method", "pm_test", "--json"}, nil},
		{[]string{"aig", "topup", "--json"}, errors.New("no browser installed")},
	} {
		t.Run(strings.Join(test.args, " "), func(t *testing.T) {
			a, output, stderr, _ := newAIGTestApp(func(r request) (response, error) {
				t.Fatalf("unexpected request: %s %s", r.Method, r.URL)
				return response{}, nil
			})
			var opened []string
			a.openURL = func(target string) error {
				opened = append(opened, target)
				return test.openErr
			}
			input := strings.NewReader("yes\n")
			a.in = input
			if code := a.report(a.dispatch(test.args)); code == 0 {
				t.Fatal("top-up reported success")
			}
			if len(opened) != 1 || opened[0] != dashboard {
				t.Fatalf("browser opened %q, want [%q]", opened, dashboard)
			}
			for _, fragment := range []string{dashboard, "Top-up credits", "amount", "Confirm and pay"} {
				if !strings.Contains(stderr.String(), fragment) {
					t.Errorf("dashboard guidance missing %q: %s", fragment, stderr)
				}
			}
			if test.openErr != nil && !strings.Contains(stderr.String(), test.openErr.Error()) {
				t.Errorf("browser failure missing from guidance: %s", stderr)
			}
			if output.Len() != 0 || strings.Contains(stderr.String(), "Are you sure?") || input.Len() != len("yes\n") {
				t.Errorf("unexpected output or confirmation: stdout=%q stderr=%q unread=%d", output, stderr, input.Len())
			}
		})
	}
}

func TestAIGTopupOpensNamedAccount(t *testing.T) {
	accountID := strings.Repeat("1", 32)
	a, _, _, requests := newAIGTestApp(func(r request) (response, error) {
		if r.Method != http.MethodGet || !strings.HasPrefix(r.URL, cloudflareAPIBase+"/accounts?") {
			t.Fatalf("unexpected request: %s %s", r.Method, r.URL)
		}
		return aigResponse([]any{map[string]any{"id": accountID, "name": "Other account"}}), nil
	})
	var opened []string
	a.openURL = func(target string) error {
		opened = append(opened, target)
		return nil
	}
	err := a.dispatch([]string{"aig", "topup", "--account", "Other account"})
	target := "https://dash.cloudflare.com/" + accountID + "/ai/ai-gateway/credits"
	if err == nil || len(*requests) != 1 || len(opened) != 1 || opened[0] != target {
		t.Fatalf("named account handoff: err=%v requests=%#v opened=%q", err, *requests, opened)
	}
}

func TestLocalCommandsRequireAuthBeforeAccountLookup(t *testing.T) {
	for _, test := range []struct {
		args  []string
		saved string
	}{
		{[]string{"aig", "topup"}, ""},
		{[]string{"aig", "billing", "topup"}, "Saved name"},
		{[]string{"aig", "topup", "--account", "Other account"}, testAccountID},
		{[]string{"aig", "billing", "topup", "--account-id=not-an-id"}, testAccountID},
		{[]string{"use", "Other account"}, testAccountID},
	} {
		t.Run(strings.Join(test.args, " "), func(t *testing.T) {
			a, output, stderr, _ := newAIGTestApp(func(r request) (response, error) {
				t.Fatalf("unauthenticated request to %s", r.URL)
				return response{}, nil
			})
			a.auth, a.client.auth = authConfig{}, authConfig{}
			a.env.values["CF_ACCOUNT_ID"] = test.saved
			a.openURL = func(target string) error {
				t.Fatalf("opened %s without resolving the requested account", target)
				return nil
			}
			if code := a.report(a.dispatch(test.args)); code != 1 || output.Len() != 0 ||
				!strings.Contains(stderr.String(), "32-character") || !strings.Contains(stderr.String(), "CF_API_TOKEN") {
				t.Fatalf("code=%d stdout=%q stderr=%q", code, output, stderr)
			}
		})
	}
}

func TestLocalCommandsRejectInvalidAccountIDsFromLookup(t *testing.T) {
	for _, args := range [][]string{{"use", "Other"}, {"aig", "topup", "--account", "Other"}} {
		a, _, _, _ := newAIGTestApp(func(request) (response, error) {
			return aigResponse([]any{map[string]any{"id": "malformed", "name": "Other"}}), nil
		})
		a.openURL = func(target string) error {
			t.Fatalf("opened %s with invalid ID", target)
			return nil
		}
		if err := a.dispatch(args); err == nil || !strings.Contains(err.Error(), "invalid account ID") {
			t.Fatalf("%v: expected invalid account ID, got %v", args, err)
		}
	}
}

func TestAIGInvalidInputMakesNoRequests(t *testing.T) {
	for _, args := range [][]string{
		{"topup", ""}, {"topup", "50.00", "--account", "Other account"},
		{"billing", "topup", "--account", "Other account", "50.00"}, {"topup", "10", "20"},
		{"topup", "--retry", "2"}, {"topup", "--account="}, {"topup", "--account"},
		{"topup", "--account", "-y"}, {"topup", "--payment-method", "-y"},
		{"topup", "--force"}, {"topup", "-f"}, {"balance", "--yes"}, {"topup-status", "in_test", "--yes"},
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
			a.openURL = func(target string) error {
				t.Fatalf("invalid input opened %s", target)
				return nil
			}
			err := a.dispatch(append([]string{"aig"}, args...))
			if err == nil || strings.Contains(err.Error(), "https://dash.cloudflare.com/") {
				t.Fatalf("expected validation error for invalid input, got %v", err)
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
	a.openURL = func(target string) error {
		t.Fatalf("ambiguous account opened %s", target)
		return nil
	}
	if err := a.dispatch([]string{"aig", "topup"}); err == nil || !strings.Contains(err.Error(), "Multiple Cloudflare accounts") {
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
	for _, args := range [][]string{{"aig", "--help"}, {"aig", "topup", "--help"}, {"aig", "topup", "--account", "Other account", "--help"}, {"aig", "billing", "topup", "--help"}} {
		var output bytes.Buffer
		a := &App{out: &output}
		if handled, code := a.handleHelp(args); !handled || code != 0 || !strings.Contains(output.String(), "cf aig") || !strings.Contains(output.String(), "Full guide") {
			t.Fatalf("help failed: %v", args)
		}
	}
	if got := renderFullHelp("aig", "cg"); !strings.Contains(got, "cg aig topup\n") || strings.Contains(got, "cf aig") {
		t.Fatalf("renamed help: %s", got)
	}
	if !strings.Contains(helpText(nil, ""), "  aig ") || !isScopedUsageOnlyCommand([]string{"aig"}) {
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
COMP_WORDS=(cf aig topup -); COMP_CWORD=3; _cf_go
has_reply --account
if has_reply --payment-method || has_reply --yes || has_reply -y; then exit 1; fi
COMP_WORDS=(cf aig billing topup -); COMP_CWORD=4; _cf_go
has_reply --account
if has_reply --payment-method || has_reply --yes || has_reply -y; then exit 1; fi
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
		for _, fragment := range []string{"aig", "topup", "topup-status", "workers_ai_billing_mode=unified", "auto-topup"} {
			if !strings.Contains(string(definition), fragment) {
				t.Fatalf("%s completion is missing %s", shell, fragment)
			}
		}
	}
}
