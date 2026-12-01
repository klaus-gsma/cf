package app

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestDiagnosticURLRedactsEveryQueryValue(t *testing.T) {
	const queryless = "https://api.cloudflare.com/client/v4/zones"
	if got := diagnosticURL(queryless); got != queryless {
		t.Fatalf("queryless diagnostic URL = %q, want %q", got, queryless)
	}

	raw := queryless + "?token=first-secret&token=second-secret&blank=&encoded=s%2Fecret&flag"
	got := diagnosticURL(raw)
	for _, secret := range []string{"first-secret", "second-secret", "s%2Fecret", "flag"} {
		if strings.Contains(got, secret) {
			t.Errorf("diagnostic URL exposed %q: %s", secret, got)
		}
	}
	if strings.Count(got, "token=") != 2 || !strings.Contains(got, "blank=") || !strings.Contains(got, "encoded=") {
		t.Errorf("diagnostic URL did not preserve valid parameter names and repeats: %s", got)
	}

	malformed := queryless + "?token=percent%ZZsecret"
	if got := diagnosticURL(malformed); strings.Contains(got, "percent") || !strings.Contains(got, "%3Credacted%3E") {
		t.Errorf("malformed diagnostic URL was not redacted fail-closed: %s", got)
	}
}

func TestAPIDryRunRedactsQueryAndCustomHeaderValues(t *testing.T) {
	var output bytes.Buffer
	a := &App{
		ctx: context.Background(), out: &output, env: &Environment{values: map[string]string{}},
		auth:   authConfig{mode: authToken, headers: []header{{Name: "Authorization", Value: "Bearer auth-secret"}}},
		client: &Client{base: cloudflareAPIBase},
	}
	if err := a.runAPI([]string{
		"GET", "/zones", "--query", "token=query-secret", "--header", "X-Custom: header-secret", "--dry-run",
	}); err != nil {
		t.Fatalf("runAPI dry run failed: %v", err)
	}
	got := output.String()
	for _, secret := range []string{"auth-secret", "query-secret", "header-secret"} {
		if strings.Contains(got, secret) {
			t.Errorf("dry-run output exposed %q:\n%s", secret, got)
		}
	}
	for _, want := range []string{"token=%3Credacted%3E", "Authorization: Bearer <redacted>", "X-Custom: <redacted>"} {
		if !strings.Contains(got, want) {
			t.Errorf("dry-run output missing %q:\n%s", want, got)
		}
	}
}

func TestClientDiagnosticsRedactQueryValuesAndTransportEchoes(t *testing.T) {
	const endpoint = "https://api.cloudflare.com/client/v4/zones?token=query-secret"
	var debug bytes.Buffer
	c := &Client{
		transport: transportFunc(func(context.Context, request) (response, error) {
			return response{}, fmt.Errorf("Get %q: echoed query-secret", endpoint)
		}),
		debug: func(format string, values ...any) { fmt.Fprintf(&debug, format, values...) },
		sleep: func(time.Duration) {},
	}
	_, err := c.requestInput(context.Background(), request{Method: http.MethodGet, URL: endpoint}, 1)
	if err == nil {
		t.Fatal("requestInput succeeded after transport failures")
	}
	for name, diagnostic := range map[string]string{"error": err.Error(), "debug": debug.String()} {
		if strings.Contains(diagnostic, "query-secret") {
			t.Errorf("%s exposed query value: %s", name, diagnostic)
		}
		if !strings.Contains(diagnostic, "%3Credacted%3E") {
			t.Errorf("%s missing redacted URL: %s", name, diagnostic)
		}
	}

	queryless := diagnosticTransportDetail(errors.New("connection refused"), "https://api.cloudflare.com/client/v4/zones")
	if queryless != "connection refused" {
		t.Fatalf("queryless transport detail = %q, want original detail", queryless)
	}
	responseErr := cloudflareResponseError(http.StatusBadRequest, http.MethodGet, endpoint, nil, false)
	if strings.Contains(responseErr.Error(), "query-secret") || !strings.Contains(responseErr.Error(), "token=%3Credacted%3E") {
		t.Fatalf("response error did not redact endpoint: %v", responseErr)
	}
}

func TestTransportDetailRedactsNormalizedQueryValueRepresentations(t *testing.T) {
	endpoint := "https://api.cloudflare.com/client/v4/zones?token=query%2Dsecret&space=one+two"
	detail := diagnosticTransportDetail(
		errors.New("normalized query%2dsecret, decoded QUERY-SECRET, and re-encoded one%20two or one+two"),
		endpoint,
	)
	for _, secret := range []string{"query%2dsecret", "QUERY-SECRET", "one%20two", "one+two"} {
		if strings.Contains(detail, secret) {
			t.Errorf("transport detail exposed %q: %s", secret, detail)
		}
	}
}

func TestTransportDetailRedactsMixedEncodedHeaderRepresentations(t *testing.T) {
	headers := []header{{Name: "X-Custom", Value: "A+b-._~09"}}
	detail := diagnosticTransportDetail(
		errors.New(`echoes %41%2Bb%2D.\u005f~%30\u0039 and A\u002bb-._~09`),
		"https://api.cloudflare.com/client/v4/zones",
		headers,
	)
	for _, secret := range []string{"%41%2Bb%2D.\\u005f~%30\\u0039", `A\u002bb-._~09`} {
		if strings.Contains(detail, secret) {
			t.Errorf("transport detail exposed encoded header %q: %s", secret, detail)
		}
	}
	if count := strings.Count(detail, diagnosticRedactedValue); count != 2 {
		t.Fatalf("redacted occurrences = %d, want 2: %s", count, detail)
	}
}

func TestTransportAndResponseDetailsRedactRequestHeaders(t *testing.T) {
	headers := []header{
		{Name: "X-Custom", Value: "header-secret"},
		{Name: "Authorization", Value: "Bearer auth-secret"},
	}
	transportDetail := diagnosticTransportDetail(
		errors.New("transport echoed header-secret and auth-secret"),
		"https://api.cloudflare.com/client/v4/zones",
		headers,
	)
	if strings.Contains(transportDetail, "header-secret") || strings.Contains(transportDetail, "auth-secret") {
		t.Fatalf("transport detail exposed a request header: %s", transportDetail)
	}

	data := []byte(`{"success":false,"errors":[{"message":"invalid query-secret, header-secret, auth-secret"}]}`)
	err := cloudflareResponseError(
		http.StatusBadRequest,
		http.MethodGet,
		"https://api.cloudflare.com/client/v4/zones?token=query-secret",
		data,
		false,
		headers,
	)
	for _, secret := range []string{"query-secret", "header-secret", "auth-secret"} {
		if strings.Contains(err.Error(), secret) {
			t.Errorf("HTTP error exposed %q: %v", secret, err)
		}
	}

	envelopeErr := cloudflareEnvelopeError(data)
	sanitized := diagnosticRequestError(
		envelopeErr,
		"https://api.cloudflare.com/client/v4/zones?token=query-secret",
		headers,
	)
	for _, secret := range []string{"query-secret", "header-secret", "auth-secret"} {
		if strings.Contains(sanitized.Error(), secret) {
			t.Errorf("logical response error exposed %q: %v", secret, sanitized)
		}
	}
	if original, ok := envelopeErr.(*exitError); !ok {
		t.Fatalf("logical response error type = %T, want *exitError", envelopeErr)
	} else if got, ok := sanitized.(*exitError); !ok || got.code != original.code || got.prefix != original.prefix {
		t.Fatalf("sanitized logical error semantics = %#v, want code=%d prefix=%t", sanitized, original.code, original.prefix)
	}
}

func TestMalformedDiagnosticInputsDoNotEchoValues(t *testing.T) {
	if _, err := parseUserHeader("X-Secret: value\nexposed"); err == nil || strings.Contains(err.Error(), "exposed") {
		t.Fatalf("malformed header diagnostic = %v", err)
	}
	if _, err := parseUserHeader("Authorization Bearer top-secret: ignored"); err == nil || strings.Contains(err.Error(), "top-secret") {
		t.Fatalf("malformed header-name diagnostic = %v", err)
	}
	if got, err := parseUserHeader("X-Test!#$%&'*+-.^_`|~: value"); err != nil || got.Name != "X-Test!#$%&'*+-.^_`|~" {
		t.Fatalf("valid token header = %#v, %v", got, err)
	}
	a := &App{env: &Environment{values: map[string]string{}}, client: &Client{base: cloudflareAPIBase}}
	options, err := a.parseAPIOptions([]string{"GET", "/zones", "--query", "malformed-secret"})
	if err != nil {
		t.Fatalf("parseAPIOptions failed before query validation: %v", err)
	}
	if err := a.prepareAPIOptions(&options); err == nil || strings.Contains(err.Error(), "malformed-secret") {
		t.Fatalf("malformed query diagnostic = %v", err)
	}
}
