package app

import (
	"bytes"
	"context"
	"net/http"
	"strings"
	"testing"
	"time"
)

func dnsAddTestRequestIndex(requests []dnsAddTestRequest, method, suffix string) int {
	for index, request := range requests {
		if request.method == method && strings.HasSuffix(request.url, suffix) {
			return index
		}
	}
	return -1
}

func TestDNSAddAutomaticallyAttributesAuthenticatedUser(t *testing.T) {
	application, transport, _, _ := newDNSAddTestApp(t, nil, nil)
	if err := application.runDNSWrite("add", dnsAddArgs("www.example.com", "A", "192.0.2.10")); err != nil {
		t.Fatalf("dns add: %v", err)
	}

	userIndex := dnsAddTestRequestIndex(transport.requests, http.MethodGet, "/user")
	postIndex := dnsAddTestRequestIndex(transport.requests, http.MethodPost, "/dns_records")
	if userIndex < 0 || postIndex < 0 || userIndex > postIndex {
		t.Fatalf("requests = %#v, want GET /user before the DNS mutation", transport.requests)
	}
	if got := stringValue(transport.requests[postIndex].body["comment"]); got != "Added by: Ada Lovelace <ada@example.com>" {
		t.Fatalf("created comment = %q", got)
	}
}

func TestDNSAddPreservesCommentAndAttributesRequesterBeforeActor(t *testing.T) {
	application, transport, _, _ := newDNSAddTestApp(t, nil, nil)
	args := dnsAddArgs(
		"www.example.com", "A", "192.0.2.10",
		"--comment", "CHG",
		"--requested-by", "Grace Hopper <grace@example.com>",
	)
	if err := application.runDNSWrite("add", args); err != nil {
		t.Fatalf("dns add: %v", err)
	}

	postIndex := dnsAddTestRequestIndex(transport.requests, http.MethodPost, "/dns_records")
	if postIndex < 0 {
		t.Fatalf("requests = %#v, want DNS POST", transport.requests)
	}
	want := "CHG; Requested by: Grace Hopper <grace@example.com>; Added by: Ada Lovelace <ada@example.com>"
	if got := stringValue(transport.requests[postIndex].body["comment"]); got != want {
		t.Fatalf("created comment = %q, want %q", got, want)
	}
}

func TestDNSAddDoesNotDuplicateExistingAttribution(t *testing.T) {
	tests := []struct {
		name    string
		comment string
		extra   []string
		want    string
	}{
		{
			name:    "actor already attributed",
			comment: "change CHG-42; Added by: Ada Lovelace <ada@example.com>",
			want:    "change CHG-42; Added by: Ada Lovelace <ada@example.com>",
		},
		{
			name:    "requester already attributed",
			comment: "CHG; Requested by: Grace Hopper <grace@example.com>",
			extra:   []string{"--requested-by", "Grace Hopper <grace@example.com>"},
			want:    "CHG; Requested by: Grace Hopper <grace@example.com>; Added by: Ada Lovelace <ada@example.com>",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			application, transport, _, _ := newDNSAddTestApp(t, nil, nil)
			extra := append([]string{"--comment", test.comment}, test.extra...)
			if err := application.runDNSWrite("add", dnsAddArgs("www.example.com", "A", "192.0.2.10", extra...)); err != nil {
				t.Fatalf("dns add: %v", err)
			}
			postIndex := dnsAddTestRequestIndex(transport.requests, http.MethodPost, "/dns_records")
			if postIndex < 0 {
				t.Fatalf("requests = %#v, want DNS POST", transport.requests)
			}
			if got := stringValue(transport.requests[postIndex].body["comment"]); got != test.want {
				t.Fatalf("created comment = %q, want %q", got, test.want)
			}
		})
	}
}

func TestDNSRequestedByIsAddOnly(t *testing.T) {
	application, transport, _, _ := newDNSAddTestApp(t, nil, nil)
	err := application.runDNSWrite("set", dnsAddArgs(
		"www.example.com", "A", "192.0.2.10",
		"--requested-by", "Grace Hopper <grace@example.com>",
	))
	if err == nil || !strings.Contains(err.Error(), "only supported by cf dns add") {
		t.Fatalf("dns set error = %v, want add-only --requested-by error", err)
	}
	if len(transport.requests) != 0 {
		t.Fatalf("invalid dns set made requests: %#v", transport.requests)
	}
}

func TestDNSAddRequiresRequestedByFullNameAndEmail(t *testing.T) {
	for _, requestedBy := range []string{
		"grace@example.com",
		"Grace Hopper",
		"Grace Hopper <grace@example.com>; Added by: Mallory <mallory@example.com>",
	} {
		t.Run(requestedBy, func(t *testing.T) {
			application, transport, _, _ := newDNSAddTestApp(t, nil, nil)
			err := application.runDNSWrite("add", dnsAddArgs(
				"www.example.com", "A", "192.0.2.10", "--requested-by", requestedBy,
			))
			if err == nil || !strings.Contains(err.Error(), "Full Name <email>") {
				t.Fatalf("dns add error = %v, want strict --requested-by format error", err)
			}
			if len(transport.requests) != 0 {
				t.Fatalf("invalid --requested-by made requests: %#v", transport.requests)
			}
		})
	}
}

func TestDNSAddIdentityLookupFailureNeverMutatesDNS(t *testing.T) {
	tests := []struct {
		name          string
		identityReply response
		wantError     []string
	}{
		{
			name: "missing User Details Read permission",
			identityReply: response{
				Status:  http.StatusForbidden,
				Headers: make(http.Header),
				Body: compactJSON(map[string]any{
					"success": false,
					"errors": []any{map[string]any{
						"code": 10000, "message": "Authentication error",
					}},
				}),
			},
			wantError: []string{"user details read"},
		},
		{
			name:          "incomplete user profile",
			identityReply: dnsAddTestResponse(map[string]any{"id": "test-user-id", "email": "ada@example.com"}),
			wantError:     []string{"name", "email"},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var requests []dnsAddTestRequest
			transport := dnsAddTransportFunc(func(_ context.Context, input request) (response, error) {
				requests = append(requests, dnsAddTestRequest{method: input.Method, url: input.URL})
				switch {
				case input.Method == http.MethodGet && strings.HasSuffix(input.URL, "/user"):
					return test.identityReply, nil
				case input.Method == http.MethodGet && strings.Contains(input.URL, "/dns_records?"):
					return dnsAddTestResponse([]any{}), nil
				default:
					return dnsAddTestResponse(map[string]any{"id": "unexpected-mutation"}), nil
				}
			})
			output, errors := &bytes.Buffer{}, &bytes.Buffer{}
			application := &App{
				ctx: context.Background(), in: strings.NewReader(""), out: output, err: errors,
				env: &Environment{values: map[string]string{}},
				client: &Client{
					base: "https://api.example.test", transport: transport,
					debug: func(string, ...any) {}, sleep: func(time.Duration) {}, retryWriter: errors,
				},
			}

			err := application.runDNSWrite("add", dnsAddArgs("www.example.com", "A", "192.0.2.10"))
			if err == nil {
				t.Fatal("dns add succeeded despite the unusable identity response")
			}
			for _, fragment := range test.wantError {
				if !strings.Contains(strings.ToLower(err.Error()), fragment) {
					t.Errorf("dns add error = %q, want actionable %q hint", err, fragment)
				}
			}
			if dnsAddTestRequestIndex(requests, http.MethodGet, "/user") < 0 {
				t.Fatalf("requests = %#v, want GET /user", requests)
			}
			if got := dnsAddMutationCount(requests); got != 0 {
				t.Fatalf("identity lookup failure made %d DNS mutation(s): %#v", got, requests)
			}
			if output.Len() != 0 {
				t.Fatalf("stdout = %q, want empty output", output.String())
			}
		})
	}
}
