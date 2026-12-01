package app

import (
	"context"
	"net/http"
	"strings"
	"testing"
)

func dnsAddCreatedRequest(t *testing.T, requests []dnsAddTestRequest) dnsAddTestRequest {
	t.Helper()
	for _, request := range requests {
		if request.method != "GET" {
			return request
		}
	}
	t.Fatalf("no create request in %#v", requests)
	return dnsAddTestRequest{}
}

func TestDNSAddAddressProxyCouplingProxiedRequestOverDNSOnlyOwner(t *testing.T) {
	existing := []map[string]any{{
		"id": "existing-aaaa", "type": "AAAA", "name": "www.example.com",
		"content": "2001:db8::1", "proxied": false, "ttl": 300,
	}}

	t.Run("confirmation accepts owner-wide proxying", func(t *testing.T) {
		application, transport, _, errors := newDNSAddTestApp(t, existing, strings.NewReader("yes\n"))
		if err := application.runDNSWrite("add", dnsAddArgs("www.example.com", "A", "192.0.2.10")); err != nil {
			t.Fatalf("dns add: %v", err)
		}
		if dnsAddMutationCount(transport.requests) != 1 {
			t.Fatalf("mutation count = %d, requests=%#v", dnsAddMutationCount(transport.requests), transport.requests)
		}
		created := dnsAddCreatedRequest(t, transport.requests)
		if proxied, ok := created.body["proxied"].(bool); !ok || !proxied {
			t.Fatalf("created proxied = %#v, want true", created.body["proxied"])
		}
		prompt := errors.String()
		for _, fragment := range []string{"AAAA", "2001:db8::1", "[y/N]"} {
			if !strings.Contains(prompt, fragment) {
				t.Errorf("proxy-coupling confirmation missing %q: %s", fragment, prompt)
			}
		}
		if !strings.Contains(strings.ToLower(prompt), "prox") {
			t.Errorf("confirmation does not explain the proxy effect: %s", prompt)
		}
	})

	for _, test := range []struct {
		name      string
		input     string
		wantError string
	}{
		{name: "decline", input: "n\n", wantError: "Cancelled"},
		{name: "input unavailable", input: "", wantError: "Confirmation input is unavailable"},
	} {
		t.Run(test.name, func(t *testing.T) {
			application, transport, output, _ := newDNSAddTestApp(t, existing, strings.NewReader(test.input))
			err := application.runDNSWrite("add", dnsAddArgs("www.example.com", "A", "192.0.2.10"))
			if err == nil || !strings.Contains(err.Error(), test.wantError) {
				t.Fatalf("error = %v, want %q", err, test.wantError)
			}
			if dnsAddMutationCount(transport.requests) != 0 || output.Len() != 0 {
				t.Fatalf("unconfirmed proxy change mutated records or wrote stdout: requests=%#v stdout=%q", transport.requests, output.String())
			}
		})
	}

	t.Run("rrset rejects implicit owner-wide proxying", func(t *testing.T) {
		application, transport, output, _ := newDNSAddTestApp(t, existing, dnsPanicReader{})
		err := application.runDNSWrite("add", dnsAddArgs("www.example.com", "A", "192.0.2.10", "--rrset"))
		if err == nil || !strings.Contains(strings.ToLower(err.Error()), "prox") {
			t.Fatalf("error = %v, want proxy-coupling error", err)
		}
		if dnsAddMutationCount(transport.requests) != 0 || output.Len() != 0 {
			t.Fatalf("--rrset proxy conflict mutated records or wrote stdout: requests=%#v stdout=%q", transport.requests, output.String())
		}
	})

	t.Run("force warns and creates proxied", func(t *testing.T) {
		application, transport, _, errors := newDNSAddTestApp(t, existing, dnsPanicReader{})
		if err := application.runDNSWrite("add", dnsAddArgs("www.example.com", "A", "192.0.2.10", "--force")); err != nil {
			t.Fatalf("forced dns add: %v", err)
		}
		if dnsAddMutationCount(transport.requests) != 1 {
			t.Fatalf("mutation count = %d, requests=%#v", dnsAddMutationCount(transport.requests), transport.requests)
		}
		created := dnsAddCreatedRequest(t, transport.requests)
		if proxied, ok := created.body["proxied"].(bool); !ok || !proxied {
			t.Fatalf("created proxied = %#v, want true", created.body["proxied"])
		}
		warning := errors.String()
		if !strings.Contains(warning, "Warning:") || !strings.Contains(strings.ToLower(warning), "prox") {
			t.Fatalf("forced proxy-coupling warning = %q", warning)
		}
	})
}

func TestDNSAddAddressProxyCouplingDNSOnlyRequestOverProxiedOwner(t *testing.T) {
	existing := []map[string]any{{
		"id": "existing-aaaa", "type": "AAAA", "name": "www.example.com",
		"content": "2001:db8::1", "proxied": true, "ttl": 1,
	}}
	args := func(extra ...string) []string {
		base := dnsAddArgs("www.example.com", "A", "192.0.2.10", "--proxied", "false")
		return append(base, extra...)
	}

	t.Run("confirmation may add as proxied", func(t *testing.T) {
		application, transport, _, errors := newDNSAddTestApp(t, existing, strings.NewReader("yes\n"))
		if err := application.runDNSWrite("add", args()); err != nil {
			t.Fatalf("dns add: %v", err)
		}
		if dnsAddMutationCount(transport.requests) != 1 {
			t.Fatalf("mutation count = %d, requests=%#v", dnsAddMutationCount(transport.requests), transport.requests)
		}
		created := dnsAddCreatedRequest(t, transport.requests)
		if proxied, ok := created.body["proxied"].(bool); !ok || !proxied {
			t.Fatalf("created proxied = %#v, want the explicitly accepted effective value true", created.body["proxied"])
		}
		prompt := errors.String()
		if !strings.Contains(prompt, "[y/N]") || !strings.Contains(strings.ToLower(prompt), "prox") {
			t.Fatalf("effective-proxy confirmation = %q", prompt)
		}
	})

	for _, test := range []struct {
		name      string
		input     string
		wantError string
	}{
		{name: "abort", input: "n\n", wantError: "Cancelled"},
		{name: "input unavailable", input: "", wantError: "Confirmation input is unavailable"},
	} {
		t.Run(test.name, func(t *testing.T) {
			application, transport, output, _ := newDNSAddTestApp(t, existing, strings.NewReader(test.input))
			err := application.runDNSWrite("add", args())
			if err == nil || !strings.Contains(err.Error(), test.wantError) {
				t.Fatalf("error = %v, want %q", err, test.wantError)
			}
			if dnsAddMutationCount(transport.requests) != 0 || output.Len() != 0 {
				t.Fatalf("declined effective-proxy add mutated records or wrote stdout: requests=%#v stdout=%q", transport.requests, output.String())
			}
		})
	}

	t.Run("rrset rejects unachievable DNS-only intent", func(t *testing.T) {
		application, transport, output, _ := newDNSAddTestApp(t, existing, dnsPanicReader{})
		err := application.runDNSWrite("add", args("--rrset"))
		if err == nil || !strings.Contains(strings.ToLower(err.Error()), "prox") {
			t.Fatalf("error = %v, want proxy-coupling error", err)
		}
		if dnsAddMutationCount(transport.requests) != 0 || output.Len() != 0 {
			t.Fatalf("--rrset unachievable DNS-only add mutated records or wrote stdout: requests=%#v stdout=%q", transport.requests, output.String())
		}
	})

	t.Run("force warns and skips unachievable DNS-only add", func(t *testing.T) {
		application, transport, output, errors := newDNSAddTestApp(t, existing, dnsPanicReader{})
		if err := application.runDNSWrite("add", args("--force")); err != nil {
			t.Fatalf("forced dns add: %v", err)
		}
		if dnsAddMutationCount(transport.requests) != 0 || output.Len() != 0 {
			t.Fatalf("forced unachievable DNS-only add mutated records or wrote stdout: requests=%#v stdout=%q", transport.requests, output.String())
		}
		warning := errors.String()
		if !strings.Contains(warning, "Warning:") || !strings.Contains(strings.ToLower(warning), "prox") || !strings.Contains(strings.ToLower(warning), "skip") {
			t.Fatalf("forced DNS-only skip warning = %q", warning)
		}
	})
}

func TestDNSAddAddressProxyCouplingMatchingEffectiveStatusUsesRRSetPolicy(t *testing.T) {
	for _, test := range []struct {
		name            string
		existingProxied bool
		proxiedFlag     string
	}{
		{name: "both DNS-only", existingProxied: false, proxiedFlag: "false"},
		{name: "both proxied", existingProxied: true, proxiedFlag: "true"},
	} {
		t.Run(test.name+" across address families", func(t *testing.T) {
			existing := []map[string]any{{
				"id": "existing-aaaa", "type": "AAAA", "name": "www.example.com",
				"content": "2001:db8::1", "proxied": test.existingProxied, "ttl": 1,
			}}
			application, transport, _, errors := newDNSAddTestApp(t, existing, dnsPanicReader{})
			args := dnsAddArgs("www.example.com", "A", "192.0.2.10", "--proxied", test.proxiedFlag)
			if err := application.runDNSWrite("add", args); err != nil {
				t.Fatalf("dns add: %v", err)
			}
			if dnsAddMutationCount(transport.requests) != 1 {
				t.Fatalf("mutation count = %d, requests=%#v", dnsAddMutationCount(transport.requests), transport.requests)
			}
			if strings.Contains(errors.String(), "[y/N]") || strings.Contains(errors.String(), "Warning:") {
				t.Fatalf("matching effective status unexpectedly prompted or warned: %q", errors.String())
			}
		})
	}

	t.Run("same-type multiplicity still confirms", func(t *testing.T) {
		existing := []map[string]any{{
			"id": "existing-a", "type": "A", "name": "www.example.com",
			"content": "192.0.2.1", "proxied": false, "ttl": 300,
		}}
		application, transport, _, errors := newDNSAddTestApp(t, existing, strings.NewReader("yes\n"))
		args := dnsAddArgs("www.example.com", "A", "192.0.2.10", "--proxied", "false")
		if err := application.runDNSWrite("add", args); err != nil {
			t.Fatalf("dns add: %v", err)
		}
		if dnsAddMutationCount(transport.requests) != 1 {
			t.Fatalf("mutation count = %d, requests=%#v", dnsAddMutationCount(transport.requests), transport.requests)
		}
		for _, fragment := range []string{"Existing A RRset", "as another RRset member? [y/N]"} {
			if !strings.Contains(errors.String(), fragment) {
				t.Errorf("same-type RRset confirmation missing %q: %s", fragment, errors.String())
			}
		}
	})
}

func TestDNSAddForceRetryDoesNotClaimDNSOnlyConcurrentDuplicateSatisfiedProxiedRequest(t *testing.T) {
	getCount, postCount := 0, 0
	transport := dnsAddTransportFunc(func(_ context.Context, input request) (response, error) {
		switch {
		case input.Method == http.MethodGet && strings.HasSuffix(input.URL, "/user"):
			return dnsAddTestResponse(dnsAddTestUser), nil
		case input.Method == http.MethodGet:
			getCount++
			existingAAAA := map[string]any{
				"id": "existing-aaaa", "type": "AAAA", "name": "www.example.com",
				"content": "2001:db8::1", "proxied": false, "ttl": 300,
			}
			if getCount == 1 {
				return dnsAddTestResponse([]any{existingAAAA}), nil
			}
			return dnsAddTestResponse([]any{
				existingAAAA,
				map[string]any{
					"id": "concurrent-a", "type": "A", "name": "www.example.com",
					"content": "192.0.2.10", "proxied": false, "ttl": 300,
				},
			}), nil
		case input.Method == http.MethodPost:
			postCount++
			return response{
				Status: http.StatusConflict, Headers: make(http.Header),
				Body: compactJSON(map[string]any{
					"success": false,
					"errors":  []any{map[string]any{"code": 81057, "message": "record already exists"}},
				}),
			}, nil
		default:
			t.Fatalf("unexpected request: %s %s", input.Method, input.URL)
			return response{}, nil
		}
	})
	application, _, output, errors := newDNSAddTestApp(t, nil, dnsPanicReader{})
	application.client.transport = transport

	if err := application.runDNSWrite("add", dnsAddArgs("www.example.com", "A", "192.0.2.10", "--force")); err != nil {
		t.Fatalf("forced concurrent duplicate: %v", err)
	}
	if getCount != 2 || postCount != 1 {
		t.Fatalf("requests: GET=%d POST=%d, want GET=2 POST=1", getCount, postCount)
	}
	if output.Len() != 0 {
		t.Fatalf("failed create wrote success output: %q", output.String())
	}
	warning := strings.ToLower(errors.String())
	if !strings.Contains(warning, "duplicate") || !strings.Contains(warning, "skipped") {
		t.Fatalf("retry warning = %q, want duplicate skipped", errors.String())
	}
	if strings.Contains(warning, "desired state as satisfied") {
		t.Fatalf("retry incorrectly claims the proxied request is satisfied by a DNS-only duplicate: %q", errors.String())
	}
}
