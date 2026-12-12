package app

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const accountVerifyTestID = "a1b2c3d4a1b2c3d4a1b2c3d4a1b2c3d4"

func accountVerifyTestFile(t *testing.T, value string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "account-token")
	if err := os.WriteFile(path, []byte(value+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestAccountTokenVerifyFileUsesIsolatedCredentialAndWhitelistedReport(t *testing.T) {
	secret := "cfat_" + strings.Repeat("a", 40)
	path := accountVerifyTestFile(t, secret)
	requests := 0
	a, output := newCompletionTestApp(map[string]string{"CF_ACCOUNT_ID": testAccountID, "CF_API_TOKEN": "management-token"}, transportFunc(func(_ context.Context, r request) (response, error) {
		requests++
		if r.Method != http.MethodGet || r.URL != cloudflareAPIBase+"/accounts/"+testAccountID+"/tokens/verify" {
			t.Fatalf("unexpected verify request: %s %s", r.Method, r.URL)
		}
		authHeaders := 0
		for _, h := range r.Headers {
			if h.Name == "Authorization" {
				authHeaders++
				if h.Value != "Bearer "+secret {
					t.Fatal("verification did not use file credential")
				}
			}
			if h.Name == "X-Auth-Key" || h.Name == "X-Auth-Email" {
				t.Fatal("verification leaked management authentication")
			}
		}
		if authHeaders != 1 {
			t.Fatal("verification must send exactly one authorization header")
		}
		return userTestEnvelope(map[string]any{"id": accountVerifyTestID, "status": "active", "expires_on": "2030-01-02T03:04:05+01:00", "not_before": "2020-01-01T00:00:00Z", "value": secret, "unrelated": "omit-me"}), nil
	}))
	previousClient := a.client
	previousAuth := a.client.auth
	a.auth = authConfig{mode: authGlobalKey, key: "management-key", email: "admin@example.com"}
	if err := a.verifyAccountToken("", path, true); err != nil {
		t.Fatal(err)
	}
	if requests != 1 {
		t.Fatalf("verify requests = %d, want 1", requests)
	}
	if a.client != previousClient || !jsonEqual(a.client.auth.headers, previousAuth.headers) || a.auth.mode != authGlobalKey || a.env.Get("CF_API_TOKEN") != "management-token" {
		t.Fatal("file verification modified original app authentication or environment")
	}
	var got map[string]any
	if err := decodeJSON(output.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	want := map[string]any{"account_id": testAccountID, "id": accountVerifyTestID, "status": "active", "expires_on": "2030-01-02T02:04:05Z", "not_before": "2020-01-01T00:00:00Z"}
	if !jsonEqual(got, want) || strings.Contains(output.String(), secret) {
		t.Fatalf("unexpected verification metadata: %s", output)
	}
}

func TestAccountTokenVerifyUsesCurrentBearerAndAccountEndpoint(t *testing.T) {
	requests := 0
	a, output := newCompletionTestApp(map[string]string{}, transportFunc(func(_ context.Context, r request) (response, error) {
		requests++
		if r.Method != http.MethodGet || r.URL != cloudflareAPIBase+"/accounts/"+testAccountID+"/tokens/verify" {
			t.Fatalf("unexpected verify request: %s %s", r.Method, r.URL)
		}
		if r.Headers[0].Name != "Authorization" || r.Headers[0].Value != "Bearer test-token" {
			t.Fatal("verification did not use the configured bearer token")
		}
		return userTestEnvelope(map[string]any{"id": accountVerifyTestID, "status": "active"}), nil
	}))
	if err := a.verifyAccountToken(testAccountID, "", false); err != nil {
		t.Fatal(err)
	}
	if requests != 1 || !strings.Contains(output.String(), "Account API token: active") {
		t.Fatalf("unexpected verification: requests=%d output=%s", requests, output)
	}
}

func TestAccountTokenVerifyRejectsInactiveAndMalformedResponses(t *testing.T) {
	for _, tc := range []struct {
		name       string
		result     map[string]any
		wantReport bool
	}{
		{"disabled", map[string]any{"id": accountVerifyTestID, "status": "disabled"}, true},
		{"expired", map[string]any{"id": accountVerifyTestID, "status": "expired"}, true},
		{"unknown status", map[string]any{"id": accountVerifyTestID, "status": "surprise"}, false},
		{"missing ID", map[string]any{"status": "active"}, false},
		{"invalid ID", map[string]any{"id": "not-an-id", "status": "active"}, false},
		{"invalid timestamp", map[string]any{"id": accountVerifyTestID, "status": "active", "expires_on": "not-a-date"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, output := newCompletionTestApp(map[string]string{}, transportFunc(func(_ context.Context, r request) (response, error) {
				return userTestEnvelope(tc.result), nil
			}))
			if err := a.verifyAccountToken(testAccountID, "", true); err == nil {
				t.Fatal("invalid or inactive token must fail verification")
			}
			if (output.Len() > 0) != tc.wantReport {
				t.Fatalf("unexpected verification output: %s", output)
			}
		})
	}
}

func TestAccountTokenVerifyRejectsInvalidSetupBeforeRequests(t *testing.T) {
	path := accountVerifyTestFile(t, strings.Repeat("b", 40))
	for _, tc := range []struct {
		name, account, file string
		mode                authMode
	}{
		{"file with name", "Example", path, authToken},
		{"file without account", "", path, authToken},
		{"global key", testAccountID, "", authGlobalKey},
		{"no credential", testAccountID, "", authNone},
		{"missing secret file", testAccountID, filepath.Join(t.TempDir(), "missing"), authToken},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, _ := newCompletionTestApp(map[string]string{}, transportFunc(func(_ context.Context, r request) (response, error) {
				t.Fatalf("invalid setup made request: %s", r.URL)
				return response{}, nil
			}))
			a.auth.mode = tc.mode
			if err := a.verifyAccountToken(tc.account, tc.file, false); err == nil {
				t.Fatal("invalid verification setup accepted")
			}
		})
	}
}

func TestAccountTokenVerifyRedactsFileCredentialErrorsWithoutFallback(t *testing.T) {
	secret := "cfat_" + strings.Repeat("c", 40)
	path := accountVerifyTestFile(t, secret)
	requests := 0
	a, output := newCompletionTestApp(map[string]string{}, transportFunc(func(_ context.Context, r request) (response, error) {
		requests++
		return response{Status: http.StatusForbidden, Body: compactJSON(map[string]any{"success": false, "errors": []any{map[string]any{"code": 10000, "message": "rejected Bearer " + secret}}})}, nil
	}))
	err := a.verifyAccountToken(testAccountID, path, true)
	if err == nil || strings.Contains(err.Error(), secret) || strings.Contains(output.String(), secret) || requests != 1 {
		t.Fatalf("verification did not safely fail: requests=%d error=%v", requests, err)
	}
	if output.Len() != 0 {
		t.Fatalf("failed verification printed a result: %s", output)
	}
}
