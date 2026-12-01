package app

import (
	"bytes"
	"context"
	"net/http"
	"strings"
	"testing"
	"time"
)

type dnsSetAttributionRequest struct {
	method string
	url    string
	body   map[string]any
}

type dnsSetAttributionTransport struct {
	t        *testing.T
	record   map[string]any
	requests []dnsSetAttributionRequest
}

func (transport *dnsSetAttributionTransport) Do(_ context.Context, input request) (response, error) {
	transport.t.Helper()
	var body map[string]any
	if len(input.Body) > 0 {
		decoded, err := decodeAny(input.Body)
		if err != nil {
			transport.t.Fatalf("decode DNS set request body: %v", err)
		}
		var ok bool
		body, ok = decoded.(map[string]any)
		if !ok {
			transport.t.Fatalf("DNS set request body = %#v, want object", decoded)
		}
	}
	transport.requests = append(transport.requests, dnsSetAttributionRequest{
		method: input.Method,
		url:    input.URL,
		body:   body,
	})

	switch {
	case input.Method == http.MethodGet && strings.HasSuffix(input.URL, "/user"):
		return dnsAddTestResponse(map[string]any{
			"id":         "current-user-id",
			"first_name": "Alice",
			"last_name":  "Operator",
			"email":      "alice@example.com",
		}), nil
	case input.Method == http.MethodGet && strings.HasSuffix(input.URL, "/zones/"+dnsAddTestZoneID):
		return dnsAddTestResponse(map[string]any{
			"id": dnsAddTestZoneID, "name": "example.com",
			"plan": map[string]any{"legacy_id": "business"},
		}), nil
	case input.Method == http.MethodGet && strings.Contains(input.URL, "/dns_records?"):
		return dnsAddTestResponse([]any{transport.record}), nil
	case input.Method == http.MethodPut && strings.Contains(input.URL, "/dns_records/"):
		updated := make(map[string]any, len(body)+1)
		for key, value := range body {
			updated[key] = value
		}
		updated["id"] = stringValue(transport.record["id"])
		return dnsAddTestResponse(updated), nil
	default:
		transport.t.Fatalf("unexpected DNS set request: %s %s", input.Method, input.URL)
		return response{}, nil
	}
}

func newDNSSetAttributionTestApp(t *testing.T, comment string) (*App, *dnsSetAttributionTransport) {
	t.Helper()
	output, errors := &bytes.Buffer{}, &bytes.Buffer{}
	record := map[string]any{
		"id":      "existing-record-id",
		"type":    "A",
		"name":    "www.example.com",
		"content": "192.0.2.1",
		"proxied": true,
		"ttl":     1,
		"comment": comment,
	}
	transport := &dnsSetAttributionTransport{t: t, record: record}
	application := &App{
		ctx: context.Background(), in: strings.NewReader(""), out: output, err: errors,
		env:  &Environment{values: map[string]string{}},
		auth: authConfig{mode: authToken, token: "test-token"},
		dnsCommentLimits: map[string]int{
			dnsAddTestZoneID: dnsCommentMaximumCharacters,
		},
	}
	application.client = &Client{
		base: "https://api.example.test", transport: transport,
		debug: func(string, ...any) {}, sleep: func(time.Duration) {}, retryWriter: errors,
	}
	return application, transport
}

func dnsSetAttributionPut(t *testing.T, requests []dnsSetAttributionRequest) dnsSetAttributionRequest {
	t.Helper()
	var mutations []dnsSetAttributionRequest
	for _, request := range requests {
		if request.method == http.MethodPut {
			mutations = append(mutations, request)
		}
	}
	if len(mutations) != 1 {
		t.Fatalf("PUT requests = %#v, want exactly one", mutations)
	}
	return mutations[0]
}

func TestDNSSetPreservesExistingCommentAndAppendsCurrentEditor(t *testing.T) {
	application, transport := newDNSSetAttributionTestApp(t, "Provisioned by migration")
	if err := application.runDNSWrite("set", dnsAddArgs("www.example.com", "A", "192.0.2.2")); err != nil {
		t.Fatalf("dns set: %v", err)
	}

	userIndex, putIndex := -1, -1
	for index, request := range transport.requests {
		if request.method == http.MethodGet && strings.HasSuffix(request.url, "/user") {
			userIndex = index
		}
		if request.method == http.MethodPut {
			putIndex = index
		}
	}
	if userIndex < 0 || putIndex < 0 || userIndex > putIndex {
		t.Fatalf("requests = %#v, want GET /user before the DNS mutation", transport.requests)
	}
	put := dnsSetAttributionPut(t, transport.requests)
	if got, want := stringValue(put.body["comment"]), "Provisioned by migration; Edited by: Alice Operator <alice@example.com>"; got != want {
		t.Fatalf("updated comment = %q, want %q", got, want)
	}
	if got := stringValue(put.body["content"]); got != "192.0.2.2" {
		t.Fatalf("updated content = %q, want new DNS value", got)
	}
}

func TestDNSSetPreservesMultipleEditorsBeforeAppendingCurrentEditor(t *testing.T) {
	existing := "Note; Edited by: Bob <b@x.io>; Edited by: Cy <c@x.io>"
	application, transport := newDNSSetAttributionTestApp(t, existing)
	if err := application.runDNSWrite("set", dnsAddArgs("www.example.com", "A", "192.0.2.2")); err != nil {
		t.Fatalf("dns set: %v", err)
	}

	put := dnsSetAttributionPut(t, transport.requests)
	want := existing + "; Edited by: Alice Operator <alice@example.com>"
	if got := stringValue(put.body["comment"]); got != want {
		t.Fatalf("updated comment = %q, want %q", got, want)
	}
}

func TestDNSSetDoesNotAddEditedWhenCurrentUserIsAlreadyAttributed(t *testing.T) {
	tests := []struct {
		name    string
		comment string
	}{
		{name: "added", comment: "Added by: Alice Operator <alice@example.com>"},
		{name: "requested", comment: "Requested by: Alice Operator <alice@example.com>; Added by: Bob Builder <bob@example.com>"},
		{name: "edited", comment: "Edited by: Bob Builder <bob@example.com>; Edited by: Alice Operator <alice@example.com>"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			application, transport := newDNSSetAttributionTestApp(t, test.comment)
			if err := application.runDNSWrite("set", dnsAddArgs("www.example.com", "A", "192.0.2.2")); err != nil {
				t.Fatalf("dns set: %v", err)
			}

			put := dnsSetAttributionPut(t, transport.requests)
			if got := stringValue(put.body["comment"]); got != test.comment {
				t.Fatalf("updated comment = %q, want unchanged %q", got, test.comment)
			}
		})
	}
}

func TestDNSSetRejectsRequestedByBeforeAnyAPIRequest(t *testing.T) {
	application, transport := newDNSSetAttributionTestApp(t, "Existing comment")
	err := application.runDNSWrite("set", dnsAddArgs(
		"www.example.com", "A", "192.0.2.2", "--requested-by", "Requester Name <requester@example.com>",
	))
	if err == nil || !strings.Contains(err.Error(), "only supported by cf dns add") {
		t.Fatalf("dns set --requested-by error = %v", err)
	}
	if len(transport.requests) != 0 {
		t.Fatalf("invalid dns set made API requests: %#v", transport.requests)
	}
}
