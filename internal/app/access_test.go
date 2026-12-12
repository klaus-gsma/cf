package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

const (
	accessTestAccountID = "abcdef0123456789abcdef0123456789"
	accessTestAppID     = "11111111-1111-4111-8111-111111111111"
	accessTestOtherID   = "22222222-2222-4222-8222-222222222222"
	accessTestPolicyID  = "33333333-3333-4333-8333-333333333333"
	accessTestNewID     = "44444444-4444-4444-8444-444444444444"
)

const accessTestDefinition = `{
  "name": "Portal staging",
  "type": "self_hosted",
  "domain": "portal.staging.example.com",
  "destinations": [
    {"type":"public","uri":"portal.staging.example.com"},
    {"type":"public","uri":"api.staging.example.com"},
    {"type":"public","uri":"admin.staging.example.com"},
    {"type":"public","uri":"reports.staging.example.com"},
    {"type":"public","uri":"portal.staging.example.net"},
    {"type":"public","uri":"api.staging.example.net"}
  ],
  "policies": [{
    "name":"Allow Jamie",
    "decision":"allow",
    "include":[{"email":{"email":"jamie@example.com"}}]
  }]
}`

type accessTestAPI struct {
	t           *testing.T
	pages       [][]any
	pageInfo    []map[string]any
	application map[string]any
	requests    []request
	hook        func(request) (response, error, bool)
}

func accessTestEnvelope(result any) response {
	return response{Status: http.StatusOK, Body: compactJSON(map[string]any{"success": true, "result": result})}
}

func newAccessTestApp(t *testing.T) (*App, *bytes.Buffer, *accessTestAPI) {
	t.Helper()
	api := &accessTestAPI{
		t: t, pages: [][]any{{}},
		application: map[string]any{
			"id": accessTestAppID, "name": "Portal staging", "type": "self_hosted",
			"domain": "portal.staging.example.com", "session_duration": "48h", "app_launcher_visible": true,
			"policies": []any{map[string]any{"id": accessTestPolicyID, "precedence": 1}},
		},
	}
	output, stderr := &bytes.Buffer{}, &bytes.Buffer{}
	a := &App{
		ctx: context.Background(), in: strings.NewReader(""), out: output, err: stderr,
		env: &Environment{values: map[string]string{"CF_ACCOUNT_ID": accessTestAccountID, "CF_API_RETRIES": "3"}},
	}
	a.client = &Client{
		base: cloudflareAPIBase, transport: api,
		debug: func(string, ...any) {}, sleep: func(time.Duration) {}, retryWriter: stderr,
	}
	return a, output, api
}

func (api *accessTestAPI) Do(_ context.Context, r request) (response, error) {
	api.t.Helper()
	api.requests = append(api.requests, r)
	if api.hook != nil {
		if result, err, handled := api.hook(r); handled {
			return result, err
		}
	}
	u, err := url.Parse(r.URL)
	if err != nil {
		api.t.Fatal(err)
	}
	accountPath := "/client/v4/accounts/" + accessTestAccountID
	appsPath := accountPath + "/access/apps"
	policiesPath := accountPath + "/access/policies"
	switch {
	case r.Method == http.MethodGet && u.Path == "/client/v4/accounts":
		return accessTestEnvelope([]any{map[string]any{"id": accessTestAccountID, "name": "Example"}}), nil
	case r.Method == http.MethodGet && u.Path == appsPath:
		page, _ := strconv.Atoi(u.Query().Get("page"))
		if page < 1 || page > len(api.pages) || u.Query().Get("per_page") != "100" {
			api.t.Fatalf("unexpected Access application pagination: %s", r.URL)
		}
		total := 0
		for _, items := range api.pages {
			total += len(items)
		}
		info := map[string]any{"page": page, "per_page": 100, "total_pages": len(api.pages), "total_count": total}
		if api.pageInfo != nil {
			info = api.pageInfo[page-1]
		}
		return response{Status: http.StatusOK, Body: compactJSON(map[string]any{
			"success": true, "result": api.pages[page-1], "result_info": info,
		})}, nil
	case r.Method == http.MethodGet && u.Path == appsPath+"/"+accessTestAppID:
		return accessTestEnvelope(api.application), nil
	case r.Method == http.MethodGet && u.Path == policiesPath+"/"+accessTestPolicyID:
		return accessTestEnvelope(map[string]any{"id": accessTestPolicyID, "name": "Existing policy", "decision": "allow", "reusable": true}), nil
	case r.Method == http.MethodPost && u.Path == policiesPath:
		body := accessTestRequestBody(api.t, r)
		body["id"], body["reusable"] = accessTestNewID, true
		return accessTestEnvelope(body), nil
	case (r.Method == http.MethodPost && u.Path == appsPath) || (r.Method == http.MethodPut && u.Path == appsPath+"/"+accessTestAppID):
		body := accessTestRequestBody(api.t, r)
		body["id"] = accessTestAppID
		return accessTestEnvelope(body), nil
	case r.Method == http.MethodDelete && u.Path == appsPath+"/"+accessTestAppID:
		return accessTestEnvelope(map[string]any{"id": accessTestAppID}), nil
	default:
		api.t.Fatalf("unexpected Access request: %s %s", r.Method, r.URL)
		return response{}, nil
	}
}

func accessTestRequestBody(t *testing.T, r request) map[string]any {
	t.Helper()
	var body map[string]any
	if err := decodeJSON(r.Body, &body); err != nil {
		t.Fatalf("decode request body %s: %v", r.Body, err)
	}
	return body
}

func (api *accessTestAPI) writes() []request {
	var writes []request
	for _, r := range api.requests {
		if r.Method != http.MethodGet {
			writes = append(writes, r)
		}
	}
	return writes
}

func accessTestFile(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "access.json")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func accessTestBody(t *testing.T) map[string]any {
	t.Helper()
	var body map[string]any
	if err := decodeJSON([]byte(accessTestDefinition), &body); err != nil {
		t.Fatal(err)
	}
	return body
}

func accessTestReferenceDefinition(t *testing.T) string {
	t.Helper()
	body := accessTestBody(t)
	body["policies"] = []any{map[string]any{"id": accessTestPolicyID, "precedence": 7}}
	return string(compactJSON(body))
}

func TestAccessAddCreatesReusablePolicyThenSixHostnameApplication(t *testing.T) {
	a, output, api := newAccessTestApp(t)
	if err := a.runAccess([]string{"add", "--file", accessTestFile(t, accessTestDefinition), "--json"}); err != nil {
		t.Fatal(err)
	}
	writes := api.writes()
	if len(writes) != 2 || writes[0].Method != http.MethodPost || !strings.HasSuffix(writes[0].URL, "/access/policies") || writes[1].Method != http.MethodPost || !strings.HasSuffix(writes[1].URL, "/access/apps") {
		t.Fatalf("expected policy creation before application creation: %#v", writes)
	}
	policy := accessTestRequestBody(t, writes[0])
	wantedPolicy := accessTestBody(t)["policies"].([]any)[0]
	if !jsonEqual(policy, wantedPolicy) {
		t.Fatalf("policy rules changed: got %s want %s", compactJSON(policy), compactJSON(wantedPolicy))
	}
	application := accessTestRequestBody(t, writes[1])
	wanted := accessTestBody(t)
	wanted["policies"] = []any{map[string]any{"id": accessTestNewID, "precedence": 1}}
	if string(compactJSON(application["destinations"])) != string(compactJSON(wanted["destinations"])) || application["domain"] != wanted["domain"] || application["name"] != wanted["name"] || application["type"] != "self_hosted" {
		t.Fatalf("application destinations or identity changed: %s", writes[1].Body)
	}
	refs, ok := application["policies"].([]any)
	if !ok || len(refs) != 1 {
		t.Fatalf("application policies = %#v", application["policies"])
	}
	ref, ok := refs[0].(map[string]any)
	if !ok || len(ref) != 2 || ref["id"] != accessTestNewID || stringValue(ref["precedence"]) != "1" {
		t.Fatalf("application must contain only reusable policy references: %#v", refs)
	}
	var result map[string]any
	if err := decodeJSON(output.Bytes(), &result); err != nil || result["id"] != accessTestAppID {
		t.Fatalf("application JSON output = %q, err=%v", output, err)
	}
}

func TestAccessCreateReadsStdinAndInfersPrimaryDomain(t *testing.T) {
	a, output, api := newAccessTestApp(t)
	body := accessTestBody(t)
	delete(body, "domain")
	a.in = strings.NewReader(string(compactJSON(body)))
	if err := a.runAccess([]string{"create", "--file", "-"}); err != nil {
		t.Fatal(err)
	}
	writes := api.writes()
	if len(writes) != 2 {
		t.Fatalf("writes = %#v", writes)
	}
	application := accessTestRequestBody(t, writes[1])
	if application["domain"] != "portal.staging.example.com" || !strings.Contains(output.String(), accessTestAppID) {
		t.Fatalf("primary domain or creation report = %s / %s", writes[1].Body, output)
	}
}

func TestAccessDryRunPreviewsPolicyAndApplicationWithoutMutation(t *testing.T) {
	a, output, api := newAccessTestApp(t)
	if err := a.runAccess([]string{"add", "--file", accessTestFile(t, accessTestDefinition), "--dry-run"}); err != nil {
		t.Fatal(err)
	}
	if len(api.writes()) != 0 {
		t.Fatalf("dry run mutated Access: %#v", api.writes())
	}
	var plan struct {
		AccountID string `json:"account_id"`
		Requests  []struct {
			Method string         `json:"method"`
			URL    string         `json:"url"`
			Body   map[string]any `json:"body"`
		} `json:"requests"`
	}
	if err := decodeJSON(output.Bytes(), &plan); err != nil || plan.AccountID != accessTestAccountID || len(plan.Requests) != 2 {
		t.Fatalf("preview = %s, err=%v", output, err)
	}
	if plan.Requests[0].Method != http.MethodPost || !strings.HasSuffix(plan.Requests[0].URL, "/access/policies") || plan.Requests[1].Method != http.MethodPost || !strings.HasSuffix(plan.Requests[1].URL, "/access/apps") {
		t.Fatalf("preview request order = %#v", plan.Requests)
	}
	if !strings.Contains(string(compactJSON(plan.Requests[1].Body["policies"])), "$new-policy-1") {
		t.Fatalf("application preview omitted its symbolic policy reference: %s", output)
	}
}

func TestAccessAddAttachesExistingPolicyWithoutChangingIt(t *testing.T) {
	a, _, api := newAccessTestApp(t)
	if err := a.runAccess([]string{"add", "--file", accessTestFile(t, accessTestReferenceDefinition(t))}); err != nil {
		t.Fatal(err)
	}
	writes := api.writes()
	if len(writes) != 1 || writes[0].Method != http.MethodPost || !strings.HasSuffix(writes[0].URL, "/access/apps") {
		t.Fatalf("existing policy was mutated: %#v", writes)
	}
	verified := false
	for _, r := range api.requests {
		if r.Method == http.MethodGet && strings.HasSuffix(r.URL, "/access/policies/"+accessTestPolicyID) {
			verified = true
		}
	}
	if !verified {
		t.Fatal("existing reusable policy was not verified before attachment")
	}
	ref := accessTestRequestBody(t, writes[0])["policies"].([]any)[0].(map[string]any)
	if ref["id"] != accessTestPolicyID || stringValue(ref["precedence"]) != "7" {
		t.Fatalf("existing policy reference changed: %#v", ref)
	}
}

func TestAccessUnusablePolicyNeverCreatesApplication(t *testing.T) {
	for _, test := range []struct {
		name  string
		refs  bool
		reply response
	}{
		{name: "policy creation rejected", reply: response{Status: http.StatusForbidden, Body: []byte(`{"success":false,"errors":[{"code":1000,"message":"policy denied"}]}`)}},
		{name: "created policy missing ID", reply: accessTestEnvelope(map[string]any{"name": "Allow Jamie", "reusable": true})},
		{name: "referenced policy mismatch", refs: true, reply: accessTestEnvelope(map[string]any{"id": accessTestOtherID, "name": "Other policy", "reusable": true})},
	} {
		t.Run(test.name, func(t *testing.T) {
			a, _, api := newAccessTestApp(t)
			api.hook = func(r request) (response, error, bool) {
				if strings.Contains(r.URL, "/access/policies") {
					return test.reply, nil, true
				}
				return response{}, nil, false
			}
			definition := accessTestDefinition
			if test.refs {
				definition = accessTestReferenceDefinition(t)
			}
			if err := a.runAccess([]string{"add", "--file", accessTestFile(t, definition)}); err == nil {
				t.Fatal("unusable policy was accepted")
			}
			for _, r := range api.writes() {
				if !strings.HasSuffix(r.URL, "/access/policies") || r.Method != http.MethodPost {
					t.Fatalf("unusable policy caused an application write: %#v", api.writes())
				}
			}
			if test.refs && len(api.writes()) != 0 || !test.refs && len(api.writes()) != 1 {
				t.Fatalf("policy failure made unexpected writes: %#v", api.writes())
			}
		})
	}
}

func TestAccessSetSendsFullReplacementWithoutMergingOldFields(t *testing.T) {
	a, _, api := newAccessTestApp(t)
	if err := a.runAccess([]string{"update", accessTestAppID, "--file", accessTestFile(t, accessTestReferenceDefinition(t))}); err != nil {
		t.Fatal(err)
	}
	writes := api.writes()
	if len(writes) != 1 || writes[0].Method != http.MethodPut || !strings.HasSuffix(writes[0].URL, "/access/apps/"+accessTestAppID) {
		t.Fatalf("update request = %#v", writes)
	}
	body := accessTestRequestBody(t, writes[0])
	for _, field := range []string{"id", "session_duration", "app_launcher_visible"} {
		if _, found := body[field]; found {
			t.Fatalf("full replacement inherited old %s: %s", field, writes[0].Body)
		}
	}
}

func TestAccessGetResolvesApplicationNameAndAccount(t *testing.T) {
	for _, explicit := range []bool{false, true} {
		t.Run(strconv.FormatBool(explicit), func(t *testing.T) {
			a, output, api := newAccessTestApp(t)
			api.pages = [][]any{{api.application}}
			args := []string{"show", "Portal staging"}
			if explicit {
				args = append(args, "--account", "Example")
			}
			if err := a.runAccess(args); err != nil {
				t.Fatal(err)
			}
			if len(api.writes()) != 0 || !strings.Contains(output.String(), accessTestAppID) {
				t.Fatalf("get changed resources or omitted the app: %s", output)
			}
			listedAccounts := false
			for _, r := range api.requests {
				u, _ := url.Parse(r.URL)
				if u.Path == "/client/v4/accounts" {
					listedAccounts = true
				}
			}
			if listedAccounts != explicit {
				t.Fatalf("account listing = %v, explicit account name = %v", listedAccounts, explicit)
			}
		})
	}
}

func TestAccessListFetchesEveryPage(t *testing.T) {
	a, output, api := newAccessTestApp(t)
	api.pages = [][]any{{api.application}, {map[string]any{"id": accessTestOtherID, "name": "Other app", "type": "self_hosted", "domain": "other.example.com"}}}
	if err := a.runAccess([]string{"ls", "--json"}); err != nil {
		t.Fatal(err)
	}
	var result []map[string]any
	if err := decodeJSON(output.Bytes(), &result); err != nil || len(result) != 2 || result[0]["id"] != accessTestAppID || result[1]["id"] != accessTestOtherID {
		t.Fatalf("list output = %s, err=%v", output, err)
	}
	if len(api.requests) != 2 || len(api.writes()) != 0 {
		t.Fatalf("list requests = %#v", api.requests)
	}
}

func TestAccessCountOnlyPaginationChecksNamesBeforeWrites(t *testing.T) {
	for _, args := range [][]string{
		{"delete", "Portal staging", "--yes"},
		{"set", "Portal staging", "--hostname", "app.example.com", "--allow-email", "jamie@example.com"},
		{"add", "Portal staging", "--hostname", "app.example.com", "--allow-email", "jamie@example.com"},
	} {
		t.Run(args[0], func(t *testing.T) {
			a, _, api := newAccessTestApp(t)
			other := map[string]any{"id": accessTestOtherID, "name": "Portal staging"}
			api.pages = [][]any{{api.application}, {other}}
			want := "found 2"
			if args[0] == "add" {
				api.application["name"] = "Different app"
				want = "already exists"
			}
			api.pageInfo = []map[string]any{
				{"page": 1, "per_page": 1, "count": 1, "total_count": 2},
				{"page": 2, "per_page": 1, "count": 1, "total_count": 2},
			}
			err := a.runAccess(args)
			if err == nil || !strings.Contains(err.Error(), want) || len(api.requests) != 2 || len(api.writes()) != 0 {
				t.Fatalf("err=%v requests=%v", err, api.requests)
			}
		})
	}
}

func TestAccessCountOnlyFindsUniqueNameOnLastPage(t *testing.T) {
	a, output, api := newAccessTestApp(t)
	api.pages = [][]any{{map[string]any{"id": accessTestOtherID, "name": "Other"}}, {api.application}}
	api.pageInfo = []map[string]any{{"total_count": 2}, {"total_count": 2}}
	if err := a.runAccess([]string{"get", "Portal staging"}); err != nil || !strings.Contains(output.String(), accessTestAppID) {
		t.Fatalf("lookup failed: err=%v output=%s", err, output)
	}
}

func TestAccessDeleteRejectsUncertainNameLookup(t *testing.T) {
	for _, tc := range []struct {
		name string
		info []map[string]any
	}{
		{"missing totals", []map[string]any{nil}},
		{"full capped page", []map[string]any{{"per_page": 1}}},
		{"wrong count", []map[string]any{{"total_pages": 1, "count": 2}}},
		{"wrong page", []map[string]any{{"total_pages": 1, "page": 2}}},
		{"contradictory totals", []map[string]any{{"total_count": 2, "total_pages": 1}}},
		{"invalid size", []map[string]any{{"total_count": 1, "per_page": 0}}},
		{"null page count", []map[string]any{{"total_count": 1, "total_pages": nil}}},
		{"changed count", []map[string]any{{"total_pages": 2, "total_count": 3}, {"total_pages": 2, "total_count": 2}}},
		{"changed size", []map[string]any{{"total_pages": 2, "per_page": 1}, {"total_pages": 2, "per_page": 2}}},
		{"dropped count", []map[string]any{{"total_pages": 2, "total_count": 3}, {"total_pages": 2}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, _, api := newAccessTestApp(t)
			api.pages = [][]any{{api.application}, {map[string]any{"id": accessTestOtherID, "name": "Other"}}}
			api.pageInfo = tc.info
			err := a.runAccess([]string{"delete", "Portal staging", "--yes"})
			if err == nil || len(api.writes()) != 0 {
				t.Fatalf("uncertain lookup: err=%v writes=%v", err, api.writes())
			}
		})
	}
}

func TestAccessDeleteByIDBypassesListing(t *testing.T) {
	a, _, api := newAccessTestApp(t)
	api.pages = nil
	err := a.runAccess([]string{"delete", accessTestAppID, "--yes"})
	if err != nil || len(api.requests) != 2 || api.requests[0].Method != http.MethodGet || api.requests[1].Method != http.MethodDelete {
		t.Fatalf("delete by ID: err=%v requests=%v", err, api.requests)
	}
}

func TestAccessUnnamedApplicationsDoNotBlockListingOrNameLookup(t *testing.T) {
	a, output, api := newAccessTestApp(t)
	unnamed := map[string]any{"id": accessTestOtherID, "type": "app_launcher"}
	api.pages = [][]any{{unnamed}, {api.application}}
	if err := a.runAccess([]string{"list"}); err != nil || !strings.Contains(output.String(), accessTestOtherID) || !strings.Contains(output.String(), "(unnamed)") {
		t.Fatalf("list: %v, output=%s", err, output)
	}
	output.Reset()
	if err := a.runAccess([]string{"list", "--json"}); err != nil {
		t.Fatal(err)
	}
	var result []map[string]any
	if err := decodeJSON(output.Bytes(), &result); err != nil || len(result) != 2 || !jsonEqual(result[0], unnamed) {
		t.Fatalf("list JSON changed the unnamed application: %v, output=%s", err, output)
	}
	if err := a.runAccess([]string{"get", "Portal staging"}); err != nil {
		t.Fatal(err)
	}
	if err := a.runAccess(accessTestFlagArgs(t)); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("duplicate check skipped a later named application: %v", err)
	}
	api.pages = [][]any{{unnamed}}
	if err := a.runAccess(append(accessTestFlagArgs(t), "--dry-run")); err != nil || len(api.writes()) != 0 {
		t.Fatalf("add preview: %v, writes=%v", err, api.writes())
	}
}

func TestAccessUnnamedApplicationByID(t *testing.T) {
	a, output, api := newAccessTestApp(t)
	delete(api.application, "name")
	if err := a.runAccess([]string{"get", accessTestAppID}); err != nil || !strings.Contains(output.String(), accessTestAppID) {
		t.Fatalf("get by ID: %v, output=%s", err, output)
	}
	args := []string{"set", accessTestAppID, "--hostname", "app.example.com", "--allow-email", "user@example.com"}
	if err := a.runAccess(args); err == nil || !strings.Contains(err.Error(), "--name") || len(api.writes()) != 0 {
		t.Fatalf("set without name: %v, writes=%v", err, api.writes())
	}
	if err := a.runAccess(append(args, "--name", "App", "--dry-run")); err != nil || len(api.writes()) != 0 {
		t.Fatalf("set with explicit name: %v, writes=%v", err, api.writes())
	}
}

func TestAccessListStillRequiresValidStringIDs(t *testing.T) {
	for _, id := range []any{nil, "invalid", json.Number("12345678901234567890123456789012")} {
		a, _, api := newAccessTestApp(t)
		api.pages = [][]any{{map[string]any{"id": id}}}
		if err := a.runAccess([]string{"list"}); err == nil {
			t.Fatalf("accepted malformed application ID %v", id)
		}
	}
}

func TestAccessListRejectsRepeatedApplicationIDs(t *testing.T) {
	a, _, api := newAccessTestApp(t)
	api.pages = [][]any{{api.application}, {api.application}}
	if err := a.runAccess([]string{"list", "--json"}); err == nil {
		t.Fatal("listing succeeded despite an unstable repeated application ID")
	}
}

func TestAccessAddRejectsDuplicateNameBeforeCreatingPolicies(t *testing.T) {
	a, _, api := newAccessTestApp(t)
	api.pages = [][]any{{api.application}}
	if err := a.runAccess([]string{"add", "--file", accessTestFile(t, accessTestDefinition)}); err == nil {
		t.Fatal("duplicate application name was accepted")
	}
	if len(api.writes()) != 0 {
		t.Fatalf("duplicate application preflight created policies: %#v", api.writes())
	}
}

func TestAccessInvalidDefinitionsNeverMakeRequests(t *testing.T) {
	for _, test := range []struct {
		name string
		edit func(map[string]any)
		raw  string
	}{
		{name: "invalid JSON", raw: `{"name":`},
		{name: "array", raw: `[]`},
		{name: "missing name", edit: func(body map[string]any) { delete(body, "name") }},
		{name: "wrong application type", edit: func(body map[string]any) { body["type"] = "warp" }},
		{name: "missing policy", edit: func(body map[string]any) { delete(body, "policies") }},
		{name: "empty policies", edit: func(body map[string]any) { body["policies"] = []any{} }},
		{name: "private destination", edit: func(body map[string]any) {
			body["destinations"] = []any{map[string]any{"type": "private", "hostname": "private.example.com"}}
		}},
		{name: "destination scheme", edit: func(body map[string]any) {
			body["destinations"] = []any{map[string]any{"type": "public", "uri": "https://example.com"}}
		}},
		{name: "mixed policy reference and definition", edit: func(body map[string]any) { body["policies"].([]any)[0].(map[string]any)["id"] = accessTestPolicyID }},
	} {
		t.Run(test.name, func(t *testing.T) {
			a, _, api := newAccessTestApp(t)
			definition := test.raw
			if test.edit != nil {
				body := accessTestBody(t)
				test.edit(body)
				definition = string(compactJSON(body))
			}
			if err := a.runAccess([]string{"add", "--file", accessTestFile(t, definition)}); err == nil {
				t.Fatal("invalid definition was accepted")
			}
			if len(api.requests) != 0 {
				t.Fatalf("invalid input made API requests: %#v", api.requests)
			}
		})
	}
}

func TestAccessIrrelevantAndUnknownOptionsFailBeforeRequests(t *testing.T) {
	for _, args := range [][]string{
		{"list", "--file", "unused.json"},
		{"get", accessTestAppID, "--dry-run"},
		{"add", "--yes", "--file", "unused.json"},
		{"delete", accessTestAppID, "--file", "unused.json"},
		{"add", "--file"},
		{"list", "--unknown"},
	} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			a, _, api := newAccessTestApp(t)
			if err := a.runAccess(args); err == nil || len(api.requests) != 0 {
				t.Fatalf("invalid arguments: error=%v requests=%#v", err, api.requests)
			}
		})
	}
}

func TestAccessApplicationFailureReportsCreatedPolicyWithoutRetryOrCleanup(t *testing.T) {
	for _, transportFailure := range []bool{false, true} {
		t.Run(strconv.FormatBool(transportFailure), func(t *testing.T) {
			a, output, api := newAccessTestApp(t)
			api.hook = func(r request) (response, error, bool) {
				if r.Method != http.MethodPost || !strings.HasSuffix(r.URL, "/access/apps") {
					return response{}, nil, false
				}
				if transportFailure {
					return response{}, errors.New("connection reset after application write"), true
				}
				return response{Status: http.StatusServiceUnavailable, Body: []byte(`{"success":false,"errors":[{"code":1000,"message":"application failed"}]}`)}, nil, true
			}
			err := a.runAccess([]string{"add", "--file", accessTestFile(t, accessTestDefinition)})
			if err == nil || !strings.Contains(err.Error(), accessTestNewID) {
				t.Fatalf("application failure omitted its created policy ID: %v", err)
			}
			if len(api.writes()) != 2 {
				t.Fatalf("application failure retried or cleaned up uncertain resources: %#v", api.writes())
			}
			if strings.Contains(output.String(), accessTestAppID) {
				t.Fatalf("failed application printed success: %s", output)
			}
		})
	}
}

func TestAccessDeletePromptsAndOnlyDeletesApplication(t *testing.T) {
	for _, test := range []struct {
		name    string
		flags   []string
		input   string
		deleted bool
	}{
		{name: "declined", input: "n\n"},
		{name: "confirmed", input: "yes\n", deleted: true},
		{name: "noninteractive", flags: []string{"--yes"}, deleted: true},
		{name: "preview", flags: []string{"--dry-run"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			a, _, api := newAccessTestApp(t)
			a.in = strings.NewReader(test.input)
			err := a.runAccess(append([]string{"delete", accessTestAppID}, test.flags...))
			if test.name == "declined" {
				if err == nil {
					t.Fatal("declined deletion should cancel")
				}
			} else if err != nil {
				t.Fatal(err)
			}
			writes := api.writes()
			if test.deleted {
				if len(writes) != 1 || writes[0].Method != http.MethodDelete || !strings.HasSuffix(writes[0].URL, "/access/apps/"+accessTestAppID) {
					t.Fatalf("deletion changed an unexpected resource: %#v", writes)
				}
			} else if len(writes) != 0 {
				t.Fatalf("declined or preview deletion mutated Access: %#v", writes)
			}
		})
	}
}

func TestAccessSetAndDeleteRejectUnsupportedApplications(t *testing.T) {
	for _, tc := range []struct {
		name         string
		kind         string
		destinations []any
	}{
		{"SaaS", "saas", nil},
		{"missing type", "", nil},
		{"private", "self_hosted", []any{map[string]any{"type": "private", "hostname": "app.example.com"}}},
		{"mixed", "self_hosted", []any{map[string]any{"type": "public", "uri": "app.example.com"}, map[string]any{"type": "preview_worker", "worker_id": "worker"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, ref := range []string{accessTestAppID, "App"} {
				for _, args := range [][]string{
					{"delete", ref, "--yes"}, {"rm", ref, "--dry-run"},
					{"set", ref, "--hostname", "app.example.com", "--allow-email", "user@example.com"},
				} {
					a, output, api := newAccessTestApp(t)
					// The detail lookup, not the name listing, determines eligibility.
					api.pages = [][]any{{map[string]any{"name": "App", "id": accessTestAppID, "type": "self_hosted"}}}
					api.application["name"], api.application["type"] = "App", tc.kind
					if tc.destinations != nil {
						api.application["destinations"] = tc.destinations
					}
					err := a.runAccess(args)
					if err == nil || !strings.Contains(err.Error(), "self_hosted") || len(api.writes()) != 0 || output.Len() != 0 {
						t.Fatalf("%v: err=%v, writes=%v, output=%s", args, err, api.writes(), output)
					}
				}
			}
		})
	}
}

func TestAccessDeleteRechecksExactNameOnDetailLookup(t *testing.T) {
	a, _, api := newAccessTestApp(t)
	api.pages = [][]any{{map[string]any{"name": "Previous name", "id": accessTestAppID}}}
	if err := a.runAccess([]string{"delete", "Previous name", "--yes"}); err == nil || len(api.writes()) != 0 {
		t.Fatalf("renamed application accepted: %v, writes=%v", err, api.writes())
	}
	api.application["destinations"] = []any{map[string]any{"type": "public", "uri": "app.example.com"}}
	api.pages = [][]any{{api.application}}
	if err := a.runAccess([]string{"delete", "Portal staging", "--yes"}); err != nil || len(api.writes()) != 1 {
		t.Fatalf("public application deletion: %v, writes=%v", err, api.writes())
	}
}
