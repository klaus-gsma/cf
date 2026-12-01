package app

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

const dnsAddTestZoneID = "0123456789abcdef0123456789abcdef"

type dnsAddTestRequest struct {
	method string
	url    string
	body   map[string]any
}

type dnsAddTestTransport struct {
	t        *testing.T
	records  []map[string]any
	requests []dnsAddTestRequest
}

var dnsAddTestUser = map[string]any{
	"id":         "test-user-id",
	"first_name": "Ada",
	"last_name":  "Lovelace",
	"email":      "ada@example.com",
}

type dnsAddTransportFunc func(context.Context, request) (response, error)

func (function dnsAddTransportFunc) Do(ctx context.Context, input request) (response, error) {
	return function(ctx, input)
}

func (transport *dnsAddTestTransport) Do(_ context.Context, input request) (response, error) {
	transport.t.Helper()
	var body map[string]any
	if len(input.Body) > 0 {
		decoded, err := decodeAny(input.Body)
		if err != nil {
			transport.t.Fatalf("decode DNS request body: %v", err)
		}
		var ok bool
		body, ok = decoded.(map[string]any)
		if !ok {
			transport.t.Fatalf("DNS request body = %#v, want object", decoded)
		}
	}
	transport.requests = append(transport.requests, dnsAddTestRequest{method: input.Method, url: input.URL, body: body})

	switch {
	case input.Method == http.MethodGet && strings.HasSuffix(input.URL, "/user"):
		return dnsAddTestResponse(dnsAddTestUser), nil
	case input.Method == http.MethodGet && strings.HasSuffix(input.URL, "/zones/"+dnsAddTestZoneID):
		return dnsAddTestResponse(map[string]any{
			"id": dnsAddTestZoneID, "name": "example.com",
			"plan": map[string]any{"legacy_id": "pro"},
		}), nil
	case input.Method == http.MethodGet && strings.Contains(input.URL, "/dns_records?"):
		result := make([]any, 0, len(transport.records))
		for _, record := range transport.records {
			result = append(result, record)
		}
		return dnsAddTestResponse(result), nil
	case input.Method == http.MethodPost && strings.HasSuffix(input.URL, "/dns_records"):
		created := make(map[string]any, len(body)+1)
		for key, value := range body {
			created[key] = value
		}
		created["id"] = "created-record-id"
		return dnsAddTestResponse(created), nil
	case input.Method == http.MethodPut && strings.Contains(input.URL, "/dns_records/"):
		updated := make(map[string]any, len(body)+1)
		for key, value := range body {
			updated[key] = value
		}
		updated["id"] = input.URL[strings.LastIndex(input.URL, "/")+1:]
		return dnsAddTestResponse(updated), nil
	case input.Method == http.MethodDelete && strings.Contains(input.URL, "/dns_records/"):
		return dnsAddTestResponse(map[string]any{"id": input.URL[strings.LastIndex(input.URL, "/")+1:]}), nil
	default:
		transport.t.Fatalf("unexpected DNS request: %s %s", input.Method, input.URL)
		return response{}, nil
	}
}

func dnsAddTestResponse(result any) response {
	return response{
		Status: http.StatusOK, Headers: make(http.Header),
		Body: compactJSON(map[string]any{"success": true, "result": result}),
	}
}

func newDNSAddTestApp(t *testing.T, records []map[string]any, input io.Reader) (*App, *dnsAddTestTransport, *bytes.Buffer, *bytes.Buffer) {
	t.Helper()
	if input == nil {
		input = strings.NewReader("")
	}
	output, errors := &bytes.Buffer{}, &bytes.Buffer{}
	transport := &dnsAddTestTransport{t: t, records: records}
	application := &App{
		ctx: context.Background(), in: input, out: output, err: errors,
		env: &Environment{values: map[string]string{}},
		dnsCommentLimits: map[string]int{
			dnsAddTestZoneID: dnsCommentMaximumCharacters,
		},
	}
	application.client = &Client{
		base: "https://api.example.test", transport: transport,
		debug: func(string, ...any) {}, sleep: func(time.Duration) {}, retryWriter: errors,
	}
	return application, transport, output, errors
}

func dnsAddArgs(name, recordType, content string, extra ...string) []string {
	args := []string{name, recordType, content, "--zone", dnsAddTestZoneID}
	return append(args, extra...)
}

func dnsAddMutationCount(requests []dnsAddTestRequest) int {
	count := 0
	for _, request := range requests {
		if request.method != http.MethodGet {
			count++
		}
	}
	return count
}

func TestDNSAddPreflightsThenCreatesWhenRRSetDoesNotExist(t *testing.T) {
	application, transport, output, errors := newDNSAddTestApp(t, []map[string]any{
		{"id": "unrelated", "type": "A", "name": "other.example.com", "content": "192.0.2.1"},
	}, nil)
	if err := application.runDNSWrite("add", dnsAddArgs("www.example.com", "A", "192.0.2.10")); err != nil {
		t.Fatalf("dns add: %v", err)
	}
	if len(transport.requests) != 3 {
		t.Fatalf("requests = %#v, want DNS preflight, user lookup, and POST", transport.requests)
	}
	var preflight *dnsAddTestRequest
	for index := range transport.requests {
		if transport.requests[index].method == http.MethodGet && strings.Contains(transport.requests[index].url, "/dns_records?") {
			preflight = &transport.requests[index]
			break
		}
	}
	if preflight == nil || !strings.Contains(preflight.url, "name=www.example.com") || strings.Contains(preflight.url, "type=") {
		t.Fatalf("requests = %#v, want a name-only DNS preflight for RRset and CNAME conflict checks", transport.requests)
	}
	post := transport.requests[len(transport.requests)-1]
	if post.method != http.MethodPost {
		t.Fatalf("last request = %#v, want POST", post)
	}
	if got := stringValue(post.body["content"]); got != "192.0.2.10" {
		t.Fatalf("created content = %q", got)
	}
	if !strings.Contains(output.String(), "created A www.example.com -> 192.0.2.10") {
		t.Fatalf("output = %q", output.String())
	}
	if errors.Len() != 0 {
		t.Fatalf("stderr = %q", errors.String())
	}
}

func TestDNSSetDoesNotMutateUnexpectedRecords(t *testing.T) {
	desired := map[string]any{
		"id": "wanted", "type": "A", "name": "www.example.com", "content": "192.0.2.1",
		"proxied": false, "ttl": 1,
	}
	application, transport, _, _ := newDNSAddTestApp(t, []map[string]any{
		desired,
		{"id": "sibling", "type": "A", "name": "other.example.com", "content": "192.0.2.2", "proxied": false, "ttl": 1},
	}, nil)
	if err := application.runDNSWrite("set", dnsAddArgs("www.example.com", "A", "192.0.2.10")); err != nil {
		t.Fatalf("dns set: %v", err)
	}
	mutations := make([]dnsAddTestRequest, 0, 1)
	for _, request := range transport.requests {
		if request.method != http.MethodGet {
			mutations = append(mutations, request)
		}
	}
	if len(mutations) != 1 || mutations[0].method != http.MethodPut || !strings.HasSuffix(mutations[0].url, "/dns_records/wanted") {
		t.Fatalf("mutations = %#v, want one PUT of the requested unique ID", mutations)
	}
}

func TestDNSSetRejectsDuplicateRecordIDsBeforeMutation(t *testing.T) {
	desired := map[string]any{
		"id": "duplicate", "type": "A", "name": "www.example.com", "content": "192.0.2.1",
		"proxied": false, "ttl": 1,
	}
	application, transport, _, _ := newDNSAddTestApp(t, []map[string]any{desired, desired}, nil)
	err := application.runDNSWrite("set", dnsAddArgs("www.example.com", "A", "192.0.2.10"))
	if err == nil || !strings.Contains(err.Error(), "repeated DNS record id") {
		t.Fatalf("dns set error = %v, want repeated-ID failure", err)
	}
	if mutations := dnsAddMutationCount(transport.requests); mutations != 0 {
		t.Fatalf("mutation count = %d, want 0", mutations)
	}
}

func TestDNSAddDistinctRRSetMemberPromptsOrUsesExplicitMode(t *testing.T) {
	existing := []map[string]any{{
		"id": "existing-a", "type": "A", "name": "www.example.com.", "content": "192.0.2.1",
		"proxied": true, "ttl": 1,
	}}

	t.Run("confirm", func(t *testing.T) {
		application, transport, output, errors := newDNSAddTestApp(t, existing, strings.NewReader("yes\n"))
		if err := application.runDNSWrite("add", dnsAddArgs("www.example.com", "A", "192.0.2.2")); err != nil {
			t.Fatalf("dns add: %v", err)
		}
		if dnsAddMutationCount(transport.requests) != 1 {
			t.Fatalf("mutation count = %d", dnsAddMutationCount(transport.requests))
		}
		for _, fragment := range []string{"Existing A RRset", "A www.example.com. -> 192.0.2.1", "Add A www.example.com -> 192.0.2.2 as another RRset member? [y/N]"} {
			if !strings.Contains(errors.String(), fragment) {
				t.Errorf("stderr missing %q: %s", fragment, errors.String())
			}
		}
		if !strings.Contains(output.String(), "created A") {
			t.Fatalf("stdout = %q", output.String())
		}
	})

	t.Run("decline", func(t *testing.T) {
		application, transport, output, _ := newDNSAddTestApp(t, existing, strings.NewReader("n\n"))
		err := application.runDNSWrite("add", dnsAddArgs("www.example.com", "A", "192.0.2.2"))
		if err == nil || err.Error() != "Cancelled." {
			t.Fatalf("error = %v, want Cancelled", err)
		}
		if dnsAddMutationCount(transport.requests) != 0 || output.Len() != 0 {
			t.Fatalf("declined add mutated records or wrote stdout: requests=%#v stdout=%q", transport.requests, output.String())
		}
	})

	t.Run("input unavailable", func(t *testing.T) {
		application, transport, _, _ := newDNSAddTestApp(t, existing, strings.NewReader(""))
		err := application.runDNSWrite("add", dnsAddArgs("www.example.com", "A", "192.0.2.2"))
		if err == nil || !strings.Contains(err.Error(), "--rrset or --force") {
			t.Fatalf("error = %v", err)
		}
		if dnsAddMutationCount(transport.requests) != 0 {
			t.Fatalf("unconfirmed add made a mutation: %#v", transport.requests)
		}
	})

	for _, flag := range []string{"--rrset", "--force"} {
		t.Run(strings.TrimPrefix(flag, "--"), func(t *testing.T) {
			application, transport, _, errors := newDNSAddTestApp(t, existing, strings.NewReader(""))
			if err := application.runDNSWrite("add", dnsAddArgs("www.example.com", "A", "192.0.2.2", flag)); err != nil {
				t.Fatalf("dns add %s: %v", flag, err)
			}
			if dnsAddMutationCount(transport.requests) != 1 {
				t.Fatalf("mutation count = %d", dnsAddMutationCount(transport.requests))
			}
			if strings.Contains(errors.String(), "[y/N]") {
				t.Fatalf("%s unexpectedly prompted: %q", flag, errors.String())
			}
		})
	}
}

func TestDNSAddDuplicateModesNeverCreateAnotherRecord(t *testing.T) {
	existing := []map[string]any{{
		"id": "existing-aaaa", "type": "AAAA", "name": "www.example.com", "content": "2001:db8::1",
		"proxied": false, "ttl": 300, "comment": "metadata does not define identity",
	}}
	for _, test := range []struct {
		name    string
		flag    string
		wantErr bool
	}{
		{name: "default", wantErr: true},
		{name: "rrset", flag: "--rrset", wantErr: true},
		{name: "force", flag: "--force"},
	} {
		t.Run(test.name, func(t *testing.T) {
			application, transport, output, errors := newDNSAddTestApp(t, existing, nil)
			args := dnsAddArgs("www.example.com", "AAAA", "2001:0DB8:0:0:0:0:0:1")
			if test.flag != "" {
				args = append(args, test.flag)
			}
			err := application.runDNSWrite("add", args)
			if (err != nil) != test.wantErr {
				t.Fatalf("error = %v, wantErr=%v", err, test.wantErr)
			}
			if err != nil && !strings.Contains(err.Error(), "Duplicate DNS record") {
				t.Fatalf("error = %v", err)
			}
			if dnsAddMutationCount(transport.requests) != 0 || output.Len() != 0 {
				t.Fatalf("duplicate add mutated records or wrote stdout: requests=%#v stdout=%q", transport.requests, output.String())
			}
			if test.flag == "--force" && !strings.Contains(errors.String(), "Warning:") {
				t.Fatalf("forced duplicate warning = %q", errors.String())
			}
		})
	}
}

func TestDNSAddNormalizesCNAMEIdentity(t *testing.T) {
	application, transport, _, _ := newDNSAddTestApp(t, []map[string]any{{
		"id": "existing-cname", "type": "CNAME", "name": "www.example.com.", "content": "TARGET.EXAMPLE.NET.",
	}}, nil)
	err := application.runDNSWrite("add", dnsAddArgs("WWW.EXAMPLE.COM.", "cname", "target.example.net"))
	if err == nil || !strings.Contains(err.Error(), "Duplicate DNS record") {
		t.Fatalf("error = %v", err)
	}
	if dnsAddMutationCount(transport.requests) != 0 {
		t.Fatalf("normalized CNAME duplicate made a mutation: %#v", transport.requests)
	}
}

func TestDNSAddRejectsDocumentedCNAMEAddressConflictsInEveryMode(t *testing.T) {
	tests := []struct {
		name         string
		existingType string
		existingData string
		proposedType string
		proposedData string
	}{
		{name: "CNAME over A", existingType: "A", existingData: "192.0.2.1", proposedType: "CNAME", proposedData: "target.example.net"},
		{name: "A over CNAME", existingType: "CNAME", existingData: "target.example.net", proposedType: "A", proposedData: "192.0.2.1"},
		{name: "second distinct CNAME", existingType: "CNAME", existingData: "first.example.net", proposedType: "CNAME", proposedData: "second.example.net"},
	}
	for _, test := range tests {
		for _, flag := range []string{"", "--rrset", "--force"} {
			name := test.name
			if flag != "" {
				name += " " + strings.TrimPrefix(flag, "--")
			}
			t.Run(name, func(t *testing.T) {
				application, transport, output, _ := newDNSAddTestApp(t, []map[string]any{{
					"id": "conflicting-record", "type": test.existingType, "name": "www.example.com", "content": test.existingData,
				}}, nil)
				args := dnsAddArgs("www.example.com", test.proposedType, test.proposedData)
				if flag != "" {
					args = append(args, flag)
				}
				err := application.runDNSWrite("add", args)
				if err == nil || !strings.Contains(err.Error(), "incompatible record") {
					t.Fatalf("error = %v", err)
				}
				if dnsAddMutationCount(transport.requests) != 0 || output.Len() != 0 {
					t.Fatalf("CNAME conflict mutated records or wrote stdout: requests=%#v stdout=%q", transport.requests, output.String())
				}
			})
		}
	}
}

func TestDNSAddForceReconcilesConcurrentDuplicateAfterFailedCreate(t *testing.T) {
	getCount, postCount := 0, 0
	transport := dnsAddTransportFunc(func(_ context.Context, input request) (response, error) {
		switch {
		case input.Method == http.MethodGet && strings.HasSuffix(input.URL, "/user"):
			return dnsAddTestResponse(dnsAddTestUser), nil
		case input.Method == http.MethodGet:
			getCount++
			if getCount == 1 {
				return dnsAddTestResponse([]any{}), nil
			}
			return dnsAddTestResponse([]any{map[string]any{
				"id": "concurrent-record", "type": "A", "name": "www.example.com", "content": "192.0.2.10",
				"proxied": true, "ttl": 1, "comment": "Added by: Ada Lovelace <ada@example.com>",
			}}), nil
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
	output, errors := &bytes.Buffer{}, &bytes.Buffer{}
	application := &App{
		ctx: context.Background(), in: strings.NewReader(""), out: output, err: errors,
		env: &Environment{values: map[string]string{}},
		dnsCommentLimits: map[string]int{
			dnsAddTestZoneID: dnsCommentMaximumCharacters,
		},
		client: &Client{
			base: "https://api.example.test", transport: transport,
			debug: func(string, ...any) {}, sleep: func(time.Duration) {}, retryWriter: errors,
		},
	}
	if err := application.runDNSWrite("add", dnsAddArgs("www.example.com", "A", "192.0.2.10", "--force")); err != nil {
		t.Fatalf("forced concurrent duplicate: %v", err)
	}
	if getCount != 2 || postCount != 1 {
		t.Fatalf("requests: GET=%d POST=%d, want GET=2 POST=1", getCount, postCount)
	}
	if output.Len() != 0 || !strings.Contains(errors.String(), "desired state as satisfied") {
		t.Fatalf("stdout=%q stderr=%q", output.String(), errors.String())
	}
}

type dnsPanicReader struct{}

func (dnsPanicReader) Read([]byte) (int, error) { panic("TXT add attempted to prompt") }

func TestDNSAddAllowsDistinctTXTButRejectsLogicalDuplicates(t *testing.T) {
	t.Run("distinct values do not prompt", func(t *testing.T) {
		application, transport, _, errors := newDNSAddTestApp(t, []map[string]any{{
			"id": "txt-one", "type": "TXT", "name": "verify.example.com", "content": "Token=One",
		}}, dnsPanicReader{})
		if err := application.runDNSWrite("add", dnsAddArgs("verify.example.com", "TXT", "token=one")); err != nil {
			t.Fatalf("dns add TXT: %v", err)
		}
		if dnsAddMutationCount(transport.requests) != 1 || strings.Contains(errors.String(), "[y/N]") {
			t.Fatalf("distinct TXT handling: requests=%#v stderr=%q", transport.requests, errors.String())
		}
	})

	t.Run("quoted chunks compare as logical content", func(t *testing.T) {
		existing := []map[string]any{{
			"id": "txt-long", "type": "TXT", "name": "verify.example.com", "content": `"first part" " second part"`,
		}}
		application, transport, _, _ := newDNSAddTestApp(t, existing, nil)
		err := application.runDNSWrite("add", dnsAddArgs("verify.example.com", "TXT", "first part second part"))
		if err == nil || !strings.Contains(err.Error(), "Duplicate DNS record") {
			t.Fatalf("error = %v", err)
		}
		if dnsAddMutationCount(transport.requests) != 0 {
			t.Fatalf("logical TXT duplicate made a mutation: %#v", transport.requests)
		}
	})

	t.Run("meaningful whitespace remains distinct", func(t *testing.T) {
		application, transport, _, _ := newDNSAddTestApp(t, []map[string]any{{
			"id": "txt-space", "type": "TXT", "name": "verify.example.com", "content": "value one",
		}}, dnsPanicReader{})
		if err := application.runDNSWrite("add", dnsAddArgs("verify.example.com", "TXT", "value  one")); err != nil {
			t.Fatalf("dns add TXT: %v", err)
		}
		if dnsAddMutationCount(transport.requests) != 1 {
			t.Fatalf("mutation count = %d", dnsAddMutationCount(transport.requests))
		}
	})
}

func TestDNSAddFlagsAreMutuallyExclusiveAndAddOnly(t *testing.T) {
	application, transport, _, _ := newDNSAddTestApp(t, nil, nil)
	err := application.runDNSWrite("add", dnsAddArgs("www.example.com", "A", "192.0.2.1", "--rrset", "--force"))
	if err == nil || !strings.Contains(err.Error(), "either --rrset or --force") {
		t.Fatalf("mutually exclusive error = %v", err)
	}
	if len(transport.requests) != 0 {
		t.Fatalf("invalid flags made requests: %#v", transport.requests)
	}

	for _, flag := range []string{"--rrset", "--force"} {
		application, transport, _, _ := newDNSAddTestApp(t, nil, nil)
		err := application.runDNSWrite("set", dnsAddArgs("www.example.com", "A", "192.0.2.1", flag))
		if err == nil || !strings.Contains(err.Error(), "only supported by cf dns add") {
			t.Fatalf("set %s error = %v", flag, err)
		}
		if len(transport.requests) != 0 {
			t.Fatalf("set %s made requests: %#v", flag, transport.requests)
		}
	}
}
