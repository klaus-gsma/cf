package app

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAuthVerifyPreservesExistingCredentialRoutes(t *testing.T) {
	for _, globalKey := range []bool{false, true} {
		t.Run(map[bool]string{false: "user token", true: "global key"}[globalKey], func(t *testing.T) {
			wantPath := "/user/tokens/verify"
			if globalKey {
				wantPath = "/user"
			}
			calls := 0
			a, output := newCompletionTestApp(map[string]string{"CF_ACCOUNT_ID": testAccountID}, transportFunc(func(_ context.Context, r request) (response, error) {
				calls++
				if r.Method != http.MethodGet || r.URL != cloudflareAPIBase+wantPath {
					t.Fatalf("unexpected request: %s %s", r.Method, r.URL)
				}
				if globalKey {
					return userTestEnvelope(map[string]any{"id": strings.Repeat("1", 32), "email": "test@example.com"}), nil
				}
				return userTestEnvelope(map[string]any{"id": strings.Repeat("1", 32), "status": "active"}), nil
			}))
			if globalKey {
				a.auth = authConfig{mode: authGlobalKey, headers: []header{{Name: "X-Auth-Key", Value: "test-key"}, {Name: "X-Auth-Email", Value: "test@example.com"}}}
				a.client.auth = a.auth
			}
			if err := a.dispatch([]string{"auth", "verify", "--json"}); err != nil {
				t.Fatal(err)
			}
			var result map[string]any
			if err := decodeJSON(output.Bytes(), &result); err != nil {
				t.Fatalf("invalid verification JSON: %v", err)
			}
			if calls != 1 || result["success"] != true {
				t.Fatalf("unexpected verification result: requests=%d output=%s", calls, output)
			}
		})
	}
}

func TestAuthVerifyTokenExitStatusAndOutput(t *testing.T) {
	for _, tc := range []struct {
		name string
		args []string
	}{
		{"user", []string{"auth", "verify"}},
		{"account", []string{"auth", "verify", "--account", testAccountID}},
		{"account alias", []string{"token", "verify", "--account", testAccountID}},
	} {
		for _, status := range []string{"active", "disabled", "expired"} {
			for _, format := range []string{"text", "json"} {
				t.Run(tc.name+"/"+status+"/"+format, func(t *testing.T) {
					a, out := newCompletionTestApp(nil, transportFunc(func(context.Context, request) (response, error) {
						return userTestEnvelope(map[string]any{"id": accountVerifyTestID, "status": status}), nil
					}))
					args := tc.args
					if format == "json" {
						args = append(args, "--json")
					}
					want := 0
					if status != "active" {
						want = 1
					}
					if got := a.report(a.dispatch(args)); got != want {
						t.Fatalf("exit = %d, want %d. stderr = %s", got, want, a.err)
					}
					if format == "text" {
						if !strings.Contains(out.String(), "API token: "+status+"  id="+accountVerifyTestID) {
							t.Fatalf("missing token status in %s", out)
						}
						return
					}
					var report map[string]any
					if err := decodeJSON(out.Bytes(), &report); err != nil {
						t.Fatal(err)
					}
					// User verification preserves the API envelope. Account
					// verification emits a whitelisted metadata report.
					if tc.name == "user" {
						if report["success"] != true {
							t.Fatalf("missing verification envelope in %s", out)
						}
						report, _ = mapValue(report["result"])
					}
					if report["status"] != status || report["id"] != accountVerifyTestID {
						t.Fatalf("missing verification metadata in %s", out)
					}
				})
			}
		}
	}
}

func TestAuthVerifyRejectsInvalidUserTokenStatus(t *testing.T) {
	for _, status := range []any{nil, "unknown", true} {
		a, out := newCompletionTestApp(nil, transportFunc(func(context.Context, request) (response, error) {
			return userTestEnvelope(map[string]any{"id": accountVerifyTestID, "status": status}), nil
		}))
		if code := a.report(a.dispatch([]string{"auth", "verify", "--json"})); code != 1 || out.Len() != 0 {
			t.Fatalf("status %v: exit = %d, output = %s", status, code, out)
		}
	}
}

func TestAuthVerifyRejectsInvalidOptionsBeforeRequests(t *testing.T) {
	for _, args := range [][]string{
		{"--account"}, {"--account="}, {"--account", "Example", "--account-id", testAccountID},
		{"--token-file"}, {"--token-file="}, {"--token-file", "one", "--token-file", "two"},
		{"--dry-run"}, {"unexpected"}, {"--account", "--token-file"},
	} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			a, _ := newCompletionTestApp(nil, transportFunc(func(context.Context, request) (response, error) {
				t.Fatal("invalid options made an API request")
				return response{}, nil
			}))
			if err := a.dispatch(append([]string{"auth", "verify"}, args...)); err == nil {
				t.Fatal("invalid options were accepted")
			}
		})
	}
}

type authVerificationRoundTripper func(*http.Request) (*http.Response, error)

func (f authVerificationRoundTripper) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestRunAccountTokenFileVerificationUsesOnlySuppliedSecret(t *testing.T) {
	directory := t.TempDir()
	secret := "cfat_" + strings.Repeat("a", 40)
	path := filepath.Join(directory, "token")
	if err := os.WriteFile(path, []byte(secret+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CF_CONFIG_FILE", filepath.Join(directory, "missing.env"))
	for _, name := range []string{"CF_API_TOKEN", "CLOUDFLARE_API_TOKEN", "CF_API_KEY", "CLOUDFLARE_API_KEY", "CF_API_EMAIL", "CLOUDFLARE_EMAIL", "CF_ACCOUNT_ID"} {
		t.Setenv(name, "")
	}
	// File authentication must also work when unrelated configured auth is invalid.
	t.Setenv("CF_API_TOKEN", "unrelated\nmalformed")
	t.Setenv("CF_DEBUG", "1")
	previousFactory := newHTTPClient
	t.Cleanup(func() { newHTTPClient = previousFactory })
	calls := 0
	newHTTPClient = func() *http.Client {
		return &http.Client{Transport: authVerificationRoundTripper(func(r *http.Request) (*http.Response, error) {
			calls++
			if r.Method != http.MethodGet || r.URL.String() != cloudflareAPIBase+"/accounts/"+testAccountID+"/tokens/verify" {
				t.Fatalf("unexpected verification request: %s %s", r.Method, r.URL)
			}
			if r.Header.Get("Authorization") != "Bearer "+secret || r.Header.Get("X-Auth-Key") != "" {
				t.Fatal("verification used unrelated credentials")
			}
			body := `{"success":true,"result":{"id":"11111111111111111111111111111111","status":"active"}}`
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body)), Header: http.Header{}, Request: r}, nil
		})}
	}
	for _, family := range []string{"auth", "token"} {
		var out, stderr bytes.Buffer
		args := []string{family, "verify", "--account=" + testAccountID, "--token-file=" + path, "--json"}
		if code := Run(context.Background(), args, strings.NewReader(""), &out, &stderr); code != 0 {
			t.Fatalf("%s verification exit=%d: %s", family, code, &stderr)
		}
		if !strings.Contains(out.String(), "active") || strings.Contains(out.String()+stderr.String(), secret) {
			t.Fatal("verification omitted status or exposed the secret")
		}
	}
	if calls != 2 {
		t.Fatalf("requests=%d, want one verification per command", calls)
	}
}
