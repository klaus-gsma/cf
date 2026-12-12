package app

import (
	"bytes"
	"context"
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
	tokenCorePermissionID = "11111111111111111111111111111111"
	tokenCoreTokenID      = "22222222222222222222222222222222"
	tokenCoreOtherID      = "33333333333333333333333333333333"
	tokenCoreSecret       = "cfat_abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG"
	tokenCoreRolledSecret = "cfat_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789abcdefg"
)

type tokenCoreAPI struct {
	t        *testing.T
	catalog  []any
	pages    [][]any
	token    map[string]any
	requests []request
	posted   map[string]any
	hook     func(request) (response, error, bool)
}

func tokenCoreEnvelope(result any) response {
	return response{Status: http.StatusOK, Body: compactJSON(map[string]any{"success": true, "result": result})}
}

func newTokenCoreApp(t *testing.T) (*App, *bytes.Buffer, *tokenCoreAPI) {
	t.Helper()
	api := &tokenCoreAPI{
		t: t,
		catalog: []any{map[string]any{
			"id": tokenCorePermissionID, "name": "Access: Policies Write",
			"scopes": []any{"com.cloudflare.api.account"}, "is_selectable": true,
		}},
		pages: [][]any{{}},
		token: map[string]any{"id": tokenCoreTokenID, "name": "Existing token", "status": "active", "policies": []any{}},
	}
	a, output := newCompletionTestApp(map[string]string{"CF_ACCOUNT_ID": testAccountID, "CF_API_RETRIES": "20"}, transportFunc(func(_ context.Context, r request) (response, error) {
		return api.respond(r)
	}))
	a.now = func() time.Time { return time.Date(2026, time.December, 2, 12, 0, 0, 0, time.UTC) }
	return a, output, api
}

func (api *tokenCoreAPI) respond(r request) (response, error) {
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
	base := "/client/v4/accounts/" + testAccountID + "/tokens"
	switch {
	case r.Method == http.MethodGet && u.Path == base+"/permission_groups":
		return tokenCoreEnvelope(api.catalog), nil
	case r.Method == http.MethodGet && u.Path == base:
		page, _ := strconv.Atoi(u.Query().Get("page"))
		if page == 0 {
			page = 1
		}
		if page > len(api.pages) || u.Query().Get("per_page") != "50" {
			api.t.Fatalf("unexpected token pagination: %s", r.URL)
		}
		total := 0
		for _, rows := range api.pages {
			total += len(rows)
		}
		return response{Status: http.StatusOK, Body: compactJSON(map[string]any{
			"success": true, "result": api.pages[page-1],
			"result_info": map[string]any{"page": page, "per_page": 50, "total_count": total, "total_pages": len(api.pages)},
		})}, nil
	case r.Method == http.MethodGet && u.Path == base+"/"+tokenCoreTokenID:
		return tokenCoreEnvelope(api.token), nil
	case r.Method == http.MethodPost && u.Path == base:
		if err := decodeJSON(r.Body, &api.posted); err != nil {
			api.t.Fatal(err)
		}
		return tokenCoreEnvelope(map[string]any{
			"id": tokenCoreTokenID, "name": api.posted["name"], "status": "active", "policies": api.posted["policies"], "value": tokenCoreSecret,
		}), nil
	case r.Method == http.MethodPut && u.Path == base+"/"+tokenCoreTokenID+"/value":
		if len(r.Body) != 0 {
			api.t.Fatalf("rotate must use the documented bodyless request, got %s", r.Body)
		}
		return tokenCoreEnvelope(tokenCoreRolledSecret), nil
	case r.Method == http.MethodDelete && u.Path == base+"/"+tokenCoreTokenID:
		return tokenCoreEnvelope(map[string]any{"id": tokenCoreTokenID}), nil
	default:
		api.t.Fatalf("unexpected request: %s %s", r.Method, r.URL)
		return response{}, nil
	}
}

func (api *tokenCoreAPI) writes() []request {
	var result []request
	for _, r := range api.requests {
		if r.Method != http.MethodGet {
			result = append(result, r)
		}
	}
	return result
}

func tokenCoreCreateArgs(secretFile string) []string {
	return []string{"create", "Access Policy Sync", "--permission", "Access: Policies Write", "--scope", "account", "--secret-file", secretFile, "--json"}
}

func tokenCoreFindPlan(value any) map[string]any {
	switch value := value.(type) {
	case map[string]any:
		if value["name"] == "Access Policy Sync" && value["policies"] != nil {
			return value
		}
		for _, child := range value {
			if result := tokenCoreFindPlan(child); result != nil {
				return result
			}
		}
	case []any:
		for _, child := range value {
			if result := tokenCoreFindPlan(child); result != nil {
				return result
			}
		}
	}
	return nil
}

func tokenCoreOutputPlan(t *testing.T, output *bytes.Buffer) map[string]any {
	t.Helper()
	value, err := decodeAny(output.Bytes())
	if err != nil {
		t.Fatalf("invalid JSON preview: %s (%v)", output, err)
	}
	plan := tokenCoreFindPlan(value)
	if plan == nil {
		t.Fatalf("preview did not contain the proposed token request: %s", output)
	}
	return plan
}

func TestTokenCreateUsesAccountTokenPermissionsAndKeepsSecretPrivate(t *testing.T) {
	a, output, api := newTokenCoreApp(t)
	secretFile := filepath.Join(t.TempDir(), "access-policy-sync.token")
	args := append(tokenCoreCreateArgs(secretFile), "--permission", tokenCorePermissionID, "--expires", "2027-01-02T12:00:00Z", "--not-before", "2026-12-03T12:00:00Z")
	if err := a.runToken(args); err != nil {
		t.Fatal(err)
	}
	want := map[string]any{
		"name": "Access Policy Sync", "expires_on": "2027-01-02T12:00:00Z", "not_before": "2026-12-03T12:00:00Z",
		"policies": []any{map[string]any{
			"effect": "allow", "permission_groups": []any{map[string]any{"id": tokenCorePermissionID}},
			"resources": map[string]any{"com.cloudflare.api.account." + testAccountID: "*"},
		}},
	}
	if !jsonEqual(api.posted, want) || len(api.writes()) != 1 {
		t.Fatalf("wrong create payload: %s; writes=%d", compactJSON(api.posted), len(api.writes()))
	}
	value, err := os.ReadFile(secretFile)
	if err != nil || strings.TrimSpace(string(value)) != tokenCoreSecret {
		t.Fatalf("secret was not saved: err=%v", err)
	}
	info, err := os.Stat(secretFile)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("secret file mode = %v, err=%v", info, err)
	}
	if strings.Contains(output.String(), tokenCoreSecret) || strings.Contains(a.err.(*bytes.Buffer).String(), tokenCoreSecret) {
		t.Fatal("created secret appeared in ordinary output")
	}
	if !strings.Contains(output.String(), tokenCoreTokenID) {
		t.Fatalf("creation report omitted token ID: %s", output)
	}
	for _, r := range api.requests {
		if strings.Contains(r.URL, "/iam/") || strings.Contains(r.URL, "/user/tokens") {
			t.Fatalf("account token creation used another permission domain: %s", r.URL)
		}
		if r.Method == http.MethodGet && strings.HasSuffix(strings.Split(r.URL, "?")[0], "/tokens") {
			u, _ := url.Parse(r.URL)
			if u.Query().Get("include_expired") != "true" {
				t.Fatalf("duplicate preflight omitted expired tokens: %s", r.URL)
			}
		}
	}
}

func TestTokenDryRunsDoNotMutateOrCreateSecretFiles(t *testing.T) {
	for _, action := range []string{"create", "rotate", "revoke"} {
		t.Run(action, func(t *testing.T) {
			a, output, api := newTokenCoreApp(t)
			secretFile := filepath.Join(t.TempDir(), "unused.token")
			args := []string{action, tokenCoreTokenID, "--dry-run", "--json"}
			if action == "create" {
				args = append(tokenCoreCreateArgs(secretFile), "--dry-run")
			} else if action == "rotate" {
				args = append(args, "--secret-file", secretFile)
			}
			if err := a.runToken(args); err != nil {
				t.Fatal(err)
			}
			if len(api.writes()) != 0 {
				t.Fatalf("dry-run issued %d writes", len(api.writes()))
			}
			if _, err := os.Lstat(secretFile); !os.IsNotExist(err) {
				t.Fatalf("dry-run touched the secret destination: %v", err)
			}
			if _, err := decodeAny(output.Bytes()); err != nil {
				t.Fatalf("invalid JSON dry-run: %s", output)
			}
			if action == "create" {
				plan := tokenCoreOutputPlan(t, output)
				policies := plan["policies"].([]any)
				resource := policies[0].(map[string]any)["resources"]
				if !jsonEqual(resource, map[string]any{"com.cloudflare.api.account." + testAccountID: "*"}) {
					t.Fatalf("preview omitted the exact scope: %s", output)
				}
			}
		})
	}
}

func TestTokenCreateExplicitResourcesArePreserved(t *testing.T) {
	for _, resources := range []map[string]any{
		{"com.cloudflare.api.account." + testAccountID: map[string]any{"com.cloudflare.api.account.zone." + tokenCoreOtherID: "*"}},
		{"com.cloudflare.api.account.zone." + tokenCoreOtherID: "*"},
	} {
		t.Run(jsonString(resources), func(t *testing.T) {
			a, output, api := newTokenCoreApp(t)
			resourceFile := filepath.Join(t.TempDir(), "resources.json")
			if err := os.WriteFile(resourceFile, compactJSON(resources), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := a.runToken([]string{"create", "Access Policy Sync", "--permission", tokenCorePermissionID, "--resources-file", resourceFile, "--dry-run", "--json"}); err != nil {
				t.Fatal(err)
			}
			plan := tokenCoreOutputPlan(t, output)
			policies := plan["policies"].([]any)
			if !jsonEqual(policies[0].(map[string]any)["resources"], resources) || len(api.writes()) != 0 {
				t.Fatalf("explicit resource scope was changed: %s", output)
			}
		})
	}
}

func TestTokenCreateRejectsUnsupportedPermissionChoices(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(*tokenCoreAPI)
	}{
		{"not selectable", func(api *tokenCoreAPI) { api.catalog[0].(map[string]any)["is_selectable"] = false }},
		{"zone permission with account scope", func(api *tokenCoreAPI) {
			api.catalog[0].(map[string]any)["scopes"] = []any{"com.cloudflare.api.account.zone"}
		}},
		{"ambiguous name", func(api *tokenCoreAPI) {
			api.catalog = append(api.catalog, map[string]any{"id": tokenCoreOtherID, "name": "Access: Policies Write", "scopes": []any{"com.cloudflare.api.account"}, "is_selectable": true})
		}},
		{"missing scope", func(api *tokenCoreAPI) { delete(api.catalog[0].(map[string]any), "scopes") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, _, api := newTokenCoreApp(t)
			tc.edit(api)
			err := a.runToken(tokenCoreCreateArgs(filepath.Join(t.TempDir(), "refused.token")))
			if err == nil || len(api.writes()) != 0 {
				t.Fatalf("invalid permission must fail before creation: err=%v writes=%d", err, len(api.writes()))
			}
		})
	}
}

func TestTokenCreateAllowsUnknownSelectabilityAndRejectsDuplicateName(t *testing.T) {
	t.Run("optional selectability omitted", func(t *testing.T) {
		a, _, api := newTokenCoreApp(t)
		delete(api.catalog[0].(map[string]any), "is_selectable")
		if err := a.runToken([]string{"create", "Access Policy Sync", "--permission", tokenCorePermissionID, "--scope", "account", "--dry-run"}); err != nil {
			t.Fatalf("omitted optional selectability must not mean false: %v", err)
		}
	})
	t.Run("existing name across pages", func(t *testing.T) {
		a, _, api := newTokenCoreApp(t)
		api.pages = [][]any{{api.token}, {map[string]any{"id": tokenCoreOtherID, "name": "Access Policy Sync", "status": "expired"}}}
		err := a.runToken(tokenCoreCreateArgs(filepath.Join(t.TempDir(), "duplicate.token")))
		if err == nil || len(api.writes()) != 0 {
			t.Fatalf("duplicate token should fail before POST: %v", err)
		}
	})
}

func TestTokenCreateValidatesArgumentsAndTimeBeforeRequests(t *testing.T) {
	for _, args := range [][]string{
		{"create", "Name", "--permission", tokenCorePermissionID, "--dry-run"},
		{"create", "Name", "--permission", tokenCorePermissionID, "--scope", "account"},
		{"create", "Name", "--permission", tokenCorePermissionID, "--scope", "account", "--resources-file", "resources.json", "--dry-run"},
		{"create", "Name", "--permission", tokenCorePermissionID, "--scope", "account", "--expires", "2020-01-01T00:00:00Z", "--dry-run"},
		{"create", "Name", "--permission", tokenCorePermissionID, "--scope", "account", "--expires", "2027-01-01T00:00:00Z", "--not-before", "2027-01-02T00:00:00Z", "--dry-run"},
		{"create", "Name", "--permission", tokenCorePermissionID, "--scope", "account", "--expires", "tomorrow", "--dry-run"},
		{"get", "../token"},
		{"list", "--permission", tokenCorePermissionID},
		{"revoke", tokenCoreTokenID, "--expires", "2027-01-01T00:00:00Z"},
	} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			a, _, api := newTokenCoreApp(t)
			if err := a.runToken(args); err == nil || len(api.requests) != 0 {
				t.Fatalf("invalid options contacted API: err=%v requests=%d", err, len(api.requests))
			}
		})
	}
}

func TestTokenCreateRejectsMalformedExplicitResources(t *testing.T) {
	for _, data := range []string{"null", "[]", "{}", `{"scope":true}`, `{"scope":{"nested":{"too":"deep"}}}`, `{"scope":"*"} {"other":"*"}`} {
		t.Run(data, func(t *testing.T) {
			a, _, api := newTokenCoreApp(t)
			resourceFile := filepath.Join(t.TempDir(), "invalid.json")
			if err := os.WriteFile(resourceFile, []byte(data), 0o600); err != nil {
				t.Fatal(err)
			}
			err := a.runToken([]string{"create", "Name", "--permission", tokenCorePermissionID, "--resources-file", resourceFile, "--dry-run"})
			if err == nil || len(api.writes()) != 0 {
				t.Fatalf("invalid resource shape did not stop create: %v", err)
			}
		})
	}
}

func TestTokenCreateDoesNotRetryAnAmbiguousFailure(t *testing.T) {
	a, output, api := newTokenCoreApp(t)
	api.hook = func(r request) (response, error, bool) {
		if r.Method == http.MethodPost {
			return response{}, errors.New("connection closed after sending request"), true
		}
		return response{}, nil, false
	}
	err := a.runToken(tokenCoreCreateArgs(filepath.Join(t.TempDir(), "unknown.token")))
	if err == nil || len(api.writes()) != 1 {
		t.Fatalf("creation failure must not retry: err=%v writes=%d", err, len(api.writes()))
	}
	if !strings.Contains(strings.ToLower(err.Error()+output.String()), "inspect") {
		t.Fatalf("ambiguous create did not direct user to inspect existing tokens: err=%v output=%s", err, output)
	}
}

func TestTokenListIncludesAllPagesAndGetNeverPrintsSecret(t *testing.T) {
	a, output, api := newTokenCoreApp(t)
	api.pages = [][]any{{api.token}, {map[string]any{"id": tokenCoreOtherID, "name": "Second token", "status": "expired"}}}
	if err := a.runToken([]string{"list", "--include-expired", "--json"}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(output.String(), tokenCoreTokenID) || !strings.Contains(output.String(), tokenCoreOtherID) {
		t.Fatalf("list omitted a page: %s", output)
	}
	for _, r := range api.requests {
		u, _ := url.Parse(r.URL)
		if u.Query().Get("include_expired") != "true" {
			t.Fatalf("list lost include-expired: %s", r.URL)
		}
	}
	api.token["value"] = tokenCoreSecret
	output.Reset()
	if err := a.runToken([]string{"get", tokenCoreTokenID, "--json"}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(output.String(), tokenCoreSecret) || len(api.writes()) != 0 {
		t.Fatalf("get exposed secret or mutated account: %s", output)
	}
}

func TestTokenRotateAndRevokeUseDocumentedResponses(t *testing.T) {
	for _, action := range []string{"rotate", "revoke"} {
		t.Run(action, func(t *testing.T) {
			a, output, api := newTokenCoreApp(t)
			secretFile := filepath.Join(t.TempDir(), "rotated.token")
			args := []string{action, tokenCoreTokenID, "--json"}
			if action == "rotate" {
				args = append(args, "--secret-file", secretFile)
			}
			if err := a.runToken(args); err != nil {
				t.Fatal(err)
			}
			if len(api.writes()) != 1 || len(api.requests) < 2 || api.requests[0].Method != http.MethodGet {
				t.Fatalf("expected detail preflight and one mutation: %+v", api.requests)
			}
			if action == "rotate" {
				secret, err := os.ReadFile(secretFile)
				if err != nil || strings.TrimSpace(string(secret)) != tokenCoreRolledSecret {
					t.Fatalf("rotated secret not saved: %v", err)
				}
			}
			if strings.Contains(output.String(), tokenCoreRolledSecret) || strings.Contains(a.err.(*bytes.Buffer).String(), tokenCoreRolledSecret) {
				t.Fatal("rotated secret appeared in normal output")
			}
		})
	}
}

func TestTokenRotationReportsOnlyCurrentMetadata(t *testing.T) {
	for _, stage := range []string{"planned", "complete", "partial", "unknown"} {
		t.Run(stage, func(t *testing.T) {
			a, output, api := newTokenCoreApp(t)
			api.token["token_suffix"] = "OLD"
			api.token["modified_on"] = "2026-01-01T00:00:00Z"
			args := []string{"rotate", tokenCoreTokenID, "--json", "--secret-file", filepath.Join(t.TempDir(), "new.token")}
			wantRequests := 2
			wantToken := map[string]any{"id": tokenCoreTokenID, "name": api.token["name"]}
			if stage == "planned" {
				args = append(args, "--dry-run")
				wantRequests = 1
				wantToken = api.token
			}
			api.hook = func(r request) (response, error, bool) {
				if r.Method == http.MethodPut {
					switch stage {
					case "partial":
						return tokenCoreEnvelope(nil), nil, true
					case "unknown":
						return response{}, errors.New("request interrupted"), true
					}
				}
				return response{}, nil, false
			}
			err := a.runToken(args)
			if (err != nil) != (stage == "partial" || stage == "unknown") || len(api.requests) != wantRequests {
				t.Fatalf("unexpected rotation result: err=%v requests=%d", err, len(api.requests))
			}
			var report tokenMutationReport
			if err := decodeJSON(output.Bytes(), &report); err != nil || report.Stage != stage || !jsonEqual(report.Token, wantToken) {
				t.Fatalf("unexpected rotation report: %s (%v)", output, err)
			}
		})
	}
}

func TestTokenPermissionLookupUsesAccountCatalogAndExposesAvailability(t *testing.T) {
	a, output, api := newTokenCoreApp(t)
	api.catalog[0].(map[string]any)["is_selectable"] = false
	if err := a.runToken([]string{"permissions", "get", "access: policies write", "--json"}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(output.String(), tokenCorePermissionID) || !strings.Contains(output.String(), "is_selectable") || !strings.Contains(output.String(), "false") || !strings.Contains(output.String(), "com.cloudflare.api.account") {
		t.Fatalf("permission inspection omitted availability or scope: %s", output)
	}
	if len(api.requests) != 1 || !strings.HasSuffix(api.requests[0].URL, "/tokens/permission_groups") {
		t.Fatalf("lookup used an unexpected API: %+v", api.requests)
	}
}

func TestTokenPermissionCatalogPreservesServerPaginationSize(t *testing.T) {
	a, output, api := newTokenCoreApp(t)
	rows := []any{
		api.catalog[0],
		map[string]any{"id": tokenCoreOtherID, "name": "Second permission"},
		map[string]any{"id": strings.Repeat("4", 32), "name": "Third permission"},
	}
	api.hook = func(r request) (response, error, bool) {
		u, err := url.Parse(r.URL)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.HasSuffix(u.Path, "/tokens/permission_groups") {
			return response{}, nil, false
		}
		page, _ := strconv.Atoi(u.Query().Get("page"))
		if page == 0 {
			page = 1
		}
		if page < 1 || page > len(rows) || page > 1 && u.Query().Get("per_page") != "1" {
			t.Fatalf("catalogue changed the server page size and could skip permissions: %s", r.URL)
		}
		return response{Status: http.StatusOK, Body: compactJSON(map[string]any{
			"success": true, "result": []any{rows[page-1]},
			"result_info": map[string]any{"page": page, "per_page": 1, "total_count": len(rows), "total_pages": len(rows)},
		})}, nil, true
	}
	if err := a.runToken([]string{"permissions", "list", "--json"}); err != nil {
		t.Fatal(err)
	}
	if len(api.requests) != len(rows) || len(api.writes()) != 0 {
		t.Fatalf("expected one read per catalogue page: %+v", api.requests)
	}
	for _, row := range rows {
		if !strings.Contains(output.String(), row.(map[string]any)["id"].(string)) {
			t.Fatalf("catalogue omitted a permission: %s", output)
		}
	}
}

func TestTokenMutationsRejectUnexpectedSuccessResponses(t *testing.T) {
	for _, action := range []string{"create", "rotate", "revoke"} {
		t.Run(action, func(t *testing.T) {
			a, _, api := newTokenCoreApp(t)
			api.hook = func(r request) (response, error, bool) {
				if r.Method == http.MethodGet {
					return response{}, nil, false
				}
				switch action {
				case "create":
					return tokenCoreEnvelope(map[string]any{"id": tokenCoreTokenID, "name": "Access Policy Sync", "status": "active"}), nil, true
				case "rotate":
					return tokenCoreEnvelope(map[string]any{"value": tokenCoreRolledSecret}), nil, true
				default:
					return tokenCoreEnvelope(map[string]any{"id": tokenCoreOtherID}), nil, true
				}
			}
			secretFile := filepath.Join(t.TempDir(), "not-saved.token")
			args := []string{action, tokenCoreTokenID, "--json"}
			if action == "create" {
				args = tokenCoreCreateArgs(secretFile)
			} else if action == "rotate" {
				args = append(args, "--secret-file", secretFile)
			}
			if err := a.runToken(args); err == nil || len(api.writes()) != 1 {
				t.Fatalf("unexpected success response must fail without retrying: err=%v writes=%d", err, len(api.writes()))
			}
		})
	}
}

func TestTokenSecretDestinationFailureStopsMutation(t *testing.T) {
	for _, action := range []string{"create", "rotate"} {
		t.Run(action, func(t *testing.T) {
			a, _, api := newTokenCoreApp(t)
			secretFile := filepath.Join(t.TempDir(), "existing.token")
			if err := os.WriteFile(secretFile, []byte("existing secret"), 0o600); err != nil {
				t.Fatal(err)
			}
			args := []string{"rotate", tokenCoreTokenID, "--secret-file", secretFile}
			if action == "create" {
				args = tokenCoreCreateArgs(secretFile)
			}
			if err := a.runToken(args); err == nil || len(api.writes()) != 0 {
				t.Fatalf("unusable secret destination must stop remote mutation: err=%v writes=%d", err, len(api.writes()))
			}
			original, err := os.ReadFile(secretFile)
			if err != nil || string(original) != "existing secret" {
				t.Fatal("existing secret file was changed")
			}
		})
	}
}
