package app

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"
)

const (
	openTestAccountID      = "5a3a364ae5d9bd35c307be39ce3f7e64"
	openTestOtherAccountID = "0123456789abcdef0123456789abcdef"
	openTestZoneID         = "fedcba9876543210fedcba9876543210"
)

type openTestRequest struct {
	method string
	url    string
}

type openTestTransport struct {
	reply    response
	err      error
	requests []openTestRequest
}

func (transport *openTestTransport) Do(_ context.Context, input request) (response, error) {
	transport.requests = append(transport.requests, openTestRequest{method: input.Method, url: input.URL})
	if transport.err != nil {
		return response{}, transport.err
	}
	return transport.reply, nil
}

type openTestSequenceTransport struct {
	replies  []response
	requests []openTestRequest
}

func (transport *openTestSequenceTransport) Do(_ context.Context, input request) (response, error) {
	transport.requests = append(transport.requests, openTestRequest{method: input.Method, url: input.URL})
	index := len(transport.requests) - 1
	if index >= len(transport.replies) {
		return response{}, errors.New("unexpected extra open test request")
	}
	return transport.replies[index], nil
}

func openTestResponse(status int, success bool, result any, apiErrors ...any) response {
	return openTestPaginatedResponse(status, success, result, 1, 1, apiErrors...)
}

func openTestPaginatedResponse(status int, success bool, result any, page, totalPages int, apiErrors ...any) response {
	return response{
		Status:  status,
		Headers: make(http.Header),
		Body: compactJSON(map[string]any{
			"success": success,
			"errors":  apiErrors,
			"result":  result,
			"result_info": map[string]any{
				"page":        page,
				"per_page":    50,
				"total_pages": totalPages,
			},
		}),
	}
}

func openTestZone(name, accountID string) map[string]any {
	return map[string]any{
		"id":   openTestZoneID,
		"name": name,
		"account": map[string]any{
			"id":   accountID,
			"name": "Test account",
		},
	}
}

func newOpenTestAppWithTransport(requestTransport transport, values map[string]string) (*App, *[]string, *bytes.Buffer) {
	if values == nil {
		values = map[string]string{}
	}
	output, errorsOutput := &bytes.Buffer{}, &bytes.Buffer{}
	opened := []string{}
	application := &App{
		ctx: context.Background(), in: strings.NewReader(""), out: output, err: errorsOutput,
		env: &Environment{values: values},
		openURL: func(target string) error {
			opened = append(opened, target)
			return nil
		},
	}
	application.client = &Client{
		base: "https://api.example.test", transport: requestTransport,
		debug: func(string, ...any) {}, sleep: func(time.Duration) {}, retryWriter: errorsOutput,
	}
	return application, &opened, output
}

func newOpenTestApp(reply response, values map[string]string) (*App, *openTestTransport, *[]string, *bytes.Buffer) {
	requestTransport := &openTestTransport{reply: reply}
	application, opened, output := newOpenTestAppWithTransport(requestTransport, values)
	return application, requestTransport, opened, output
}

func TestOpenZoneUsesExactDashboardOverviewAndDNSURLs(t *testing.T) {
	tests := []struct {
		name    string
		args    []string
		wantURL string
	}{
		{
			name:    "overview normalizes case and trailing dot",
			args:    []string{"open", "EXAMPLE.ORG."},
			wantURL: "https://dash.cloudflare.com/" + openTestAccountID + "/example.org",
		},
		{
			name:    "DNS records",
			args:    []string{"open", "example.org", "dns"},
			wantURL: "https://dash.cloudflare.com/" + openTestAccountID + "/example.org/dns/records",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			application, requestTransport, opened, output := newOpenTestApp(
				openTestResponse(http.StatusOK, true, []any{openTestZone("example.org", openTestAccountID)}),
				nil,
			)
			if err := application.dispatch(test.args); err != nil {
				t.Fatalf("%v failed: %v", test.args, err)
			}
			if len(requestTransport.requests) != 1 || requestTransport.requests[0].method != http.MethodGet {
				t.Fatalf("zone lookup requests = %#v, want one GET", requestTransport.requests)
			}
			if len(*opened) != 1 || (*opened)[0] != test.wantURL {
				t.Fatalf("opened URLs = %#v, want [%q]", *opened, test.wantURL)
			}
			if got, want := output.String(), "Opened "+test.wantURL+"\n"; got != want {
				t.Fatalf("output = %q, want %q", got, want)
			}
		})
	}
}

func TestOpenZoneIDHydratesCanonicalNameAndAccountBeforeOpening(t *testing.T) {
	zone := openTestZone("ExAmPlE.OrG.", openTestAccountID)
	application, requestTransport, opened, output := newOpenTestApp(
		openTestResponse(http.StatusOK, true, zone), nil,
	)

	if err := application.dispatch([]string{"open", strings.ToUpper(openTestZoneID), "dns"}); err != nil {
		t.Fatalf("open by zone ID failed: %v", err)
	}
	wantLookup := "https://api.example.test/zones/" + openTestZoneID
	if len(requestTransport.requests) != 1 || requestTransport.requests[0] != (openTestRequest{method: http.MethodGet, url: wantLookup}) {
		t.Fatalf("zone hydration requests = %#v, want GET %s", requestTransport.requests, wantLookup)
	}
	wantURL := "https://dash.cloudflare.com/" + openTestAccountID + "/example.org/dns/records"
	if len(*opened) != 1 || (*opened)[0] != wantURL {
		t.Fatalf("opened URLs = %#v, want [%q]", *opened, wantURL)
	}
	if got, want := output.String(), "Opened "+wantURL+"\n"; got != want {
		t.Fatalf("output = %q, want %q", got, want)
	}
}

func TestOpenZonePaginatesAndRequiresAnExactNormalizedName(t *testing.T) {
	requestTransport := &openTestSequenceTransport{replies: []response{
		openTestPaginatedResponse(http.StatusOK, true, []any{
			openTestZone("www.example.org", openTestAccountID),
			openTestZone("example.org.example", openTestAccountID),
		}, 1, 2),
		openTestPaginatedResponse(http.StatusOK, true, []any{
			openTestZone("EXAMPLE.ORG.", openTestAccountID),
		}, 2, 2),
	}}
	application, opened, _ := newOpenTestAppWithTransport(requestTransport, nil)

	if err := application.dispatch([]string{"open", "example.org"}); err != nil {
		t.Fatalf("open paginated exact zone failed: %v", err)
	}
	if len(requestTransport.requests) != 2 {
		t.Fatalf("zone lookup requests = %#v, want two pages", requestTransport.requests)
	}
	for index, captured := range requestTransport.requests {
		parsed, err := url.Parse(captured.url)
		if err != nil {
			t.Fatalf("parse request %d URL %q: %v", index+1, captured.url, err)
		}
		if got, want := parsed.Query().Get("page"), strconv.Itoa(index+1); got != want {
			t.Fatalf("request %d page = %q, want %q", index+1, got, want)
		}
	}
	wantURL := "https://dash.cloudflare.com/" + openTestAccountID + "/example.org"
	if len(*opened) != 1 || (*opened)[0] != wantURL {
		t.Fatalf("opened URLs = %#v, want exact normalized match %q", *opened, wantURL)
	}
}

func TestOpenZoneUsesConfiguredAccountAsZoneListFilter(t *testing.T) {
	tests := []struct {
		name        string
		values      map[string]string
		wantAccount string
	}{
		{name: "no default account", values: map[string]string{}},
		{
			name:        "hex default account",
			values:      map[string]string{"CF_ACCOUNT_ID": openTestAccountID},
			wantAccount: openTestAccountID,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			application, requestTransport, opened, _ := newOpenTestApp(
				openTestResponse(http.StatusOK, true, []any{openTestZone("example.org", openTestAccountID)}),
				test.values,
			)
			if err := application.dispatch([]string{"open", "example.org"}); err != nil {
				t.Fatalf("open failed: %v", err)
			}
			if len(requestTransport.requests) != 1 {
				t.Fatalf("requests = %#v, want one zone-list request", requestTransport.requests)
			}
			parsed, err := url.Parse(requestTransport.requests[0].url)
			if err != nil {
				t.Fatalf("parse request URL %q: %v", requestTransport.requests[0].url, err)
			}
			if got := parsed.Query().Get("account.id"); got != test.wantAccount {
				t.Fatalf("account.id filter = %q, want %q (URL %s)", got, test.wantAccount, parsed)
			}
			if len(*opened) != 1 {
				t.Fatalf("opened URLs = %#v, want one", *opened)
			}
		})
	}
}

func TestOpenZoneRejectsAmbiguousAndIncompleteZoneResultsBeforeOpening(t *testing.T) {
	tests := []struct {
		name     string
		result   []any
		wantText []string
	}{
		{
			name: "same zone in two accounts",
			result: []any{
				openTestZone("example.org", openTestAccountID),
				openTestZone("example.org", openTestOtherAccountID),
			},
			wantText: []string{"more than one", "cf use"},
		},
		{
			name:     "zone missing account id",
			result:   []any{openTestZone("example.org", "")},
			wantText: []string{"account", "id"},
		},
		{
			name:     "zone not found",
			result:   []any{openTestZone("example.com", openTestAccountID)},
			wantText: []string{"example.org", "find"},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			application, requestTransport, opened, output := newOpenTestApp(
				openTestResponse(http.StatusOK, true, test.result), nil,
			)
			err := application.dispatch([]string{"open", "example.org"})
			if err == nil {
				t.Fatal("open unexpectedly succeeded")
			}
			message := strings.ToLower(err.Error())
			for _, fragment := range test.wantText {
				if !strings.Contains(message, strings.ToLower(fragment)) {
					t.Errorf("error %q does not contain %q", err, fragment)
				}
			}
			if len(requestTransport.requests) != 1 {
				t.Fatalf("requests = %#v, want one completed zone lookup", requestTransport.requests)
			}
			if len(*opened) != 0 || output.Len() != 0 {
				t.Fatalf("failed resolution opened a browser or wrote success: opened=%#v output=%q", *opened, output.String())
			}
		})
	}
}

func TestOpenZoneRejectsInvalidArgumentsWithoutLookupOrBrowser(t *testing.T) {
	tests := []struct {
		name     string
		args     []string
		wantText string
	}{
		{name: "missing zone", args: []string{"open"}, wantText: "zone"},
		{name: "empty normalized zone", args: []string{"open", "."}, wantText: "zone"},
		{name: "unknown destination", args: []string{"open", "example.org", "workers"}, wantText: "dns"},
		{name: "too many arguments", args: []string{"open", "example.org", "dns", "extra"}, wantText: "usage"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			application, requestTransport, opened, output := newOpenTestApp(
				openTestResponse(http.StatusOK, true, []any{openTestZone("example.org", openTestAccountID)}), nil,
			)
			err := application.dispatch(test.args)
			if err == nil || !strings.Contains(strings.ToLower(err.Error()), test.wantText) {
				t.Fatalf("error = %v, want text containing %q", err, test.wantText)
			}
			if len(requestTransport.requests) != 0 || len(*opened) != 0 || output.Len() != 0 {
				t.Fatalf("invalid arguments had side effects: requests=%#v opened=%#v output=%q", requestTransport.requests, *opened, output.String())
			}
		})
	}
}

func TestOpenZoneDoesNotOpenBrowserWhenZoneLookupFails(t *testing.T) {
	tests := []struct {
		name           string
		reply          response
		transportError error
		wantText       string
	}{
		{
			name:           "transport failure",
			transportError: errors.New("offline zone lookup failed"),
			wantText:       "offline zone lookup failed",
		},
		{
			name: "Cloudflare API failure",
			reply: openTestResponse(http.StatusForbidden, false, nil, map[string]any{
				"code": 9109, "message": "Invalid access token",
			}),
			wantText: "Invalid access token",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			application, requestTransport, opened, output := newOpenTestApp(test.reply, nil)
			requestTransport.err = test.transportError
			err := application.dispatch([]string{"open", "example.org"})
			if err == nil || !strings.Contains(err.Error(), test.wantText) {
				t.Fatalf("error = %v, want text containing %q", err, test.wantText)
			}
			if len(requestTransport.requests) != 1 {
				t.Fatalf("requests = %#v, want one failed lookup", requestTransport.requests)
			}
			if len(*opened) != 0 || output.Len() != 0 {
				t.Fatalf("failed lookup opened a browser or wrote success: opened=%#v output=%q", *opened, output.String())
			}
		})
	}
}

func TestOpenZonePropagatesBrowserFailureWithoutSuccessOutput(t *testing.T) {
	application, requestTransport, opened, output := newOpenTestApp(
		openTestResponse(http.StatusOK, true, []any{openTestZone("example.org", openTestAccountID)}), nil,
	)
	application.openURL = func(target string) error {
		*opened = append(*opened, target)
		return errors.New("test browser unavailable")
	}

	err := application.dispatch([]string{"open", "example.org", "dns"})
	if err == nil || !strings.Contains(err.Error(), "test browser unavailable") {
		t.Fatalf("error = %v, want opener failure", err)
	}
	if len(requestTransport.requests) != 1 {
		t.Fatalf("requests = %#v, want one successful lookup", requestTransport.requests)
	}
	wantURL := "https://dash.cloudflare.com/" + openTestAccountID + "/example.org/dns/records"
	if len(*opened) != 1 || (*opened)[0] != wantURL {
		t.Fatalf("opener attempts = %#v, want [%q]", *opened, wantURL)
	}
	if output.Len() != 0 {
		t.Fatalf("failed opener wrote success output %q", output.String())
	}
}
