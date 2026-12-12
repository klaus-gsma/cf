package app

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestSplitVerbose(t *testing.T) {
	for _, tc := range []struct {
		input, want string
		verbose     bool
	}{
		{"-v dns get example.com", "dns get example.com", true},
		{"rule -v simulate https://example.com/ --verbose", "rule simulate https://example.com/", true},
		{"dns add x TXT test --comment -v --verbose", "dns add x TXT test --comment -v", true},
		{"dns add x TXT test --comment --verbose", "dns add x TXT test --comment --verbose", false},
		{"api POST /path -d -v", "api POST /path -d -v", false},
		{"api POST /path --data=--verbose -v", "api POST /path --data=--verbose", true},
		{"api /path -- --verbose", "api /path -- --verbose", false},
		{"help dns get --verbose", "help dns get --verbose", false},
		{"help search -v", "help search -v", false},
		{"__complete api-body POST /path --verbose", "__complete api-body POST /path --verbose", false},
		{"zone --account -v x get plan --verbose", "zone --account -v x get plan", true},
		{"redirect simulate https://example.com/ --body -v", "redirect simulate https://example.com/ --body -v", false},
	} {
		args := strings.Fields(tc.input)
		got, verbose := splitVerbose(args)
		if !slices.Equal(got, strings.Fields(tc.want)) || verbose != tc.verbose || !slices.Equal(args, strings.Fields(tc.input)) {
			t.Errorf("%s: got %v, verbose %t", tc.input, got, verbose)
		}
	}
}

func TestGlobalVerboseOffline(t *testing.T) {
	t.Setenv("CF_CONFIG_FILE", t.TempDir())
	for _, args := range [][]string{{"-v", "redirect", "templates", "--json"}, {"redirect", "--verbose", "templates", "--json"}, {"redirect", "templates", "--json", "-v"}} {
		var out, diag bytes.Buffer
		code := Run(context.Background(), args, dnsPanicReader{}, &out, &diag)
		if code != 0 || out.String() != runOfflineHelp(t, "redirect", "templates", "--json") ||
			!strings.Contains(diag.String(), "cf: redirect templates") || !strings.Contains(diag.String(), "exit 0  HTTP requests 0") {
			t.Fatalf("%v: %d %s", args, code, &diag)
		}
	}
	for _, args := range [][]string{{"help", "--verbose"}, {"help", "search", "-v"}, {"help", "dns", "get", "-v"}, {"redirect", "list", "--help=full"}} {
		if !strings.Contains(runOfflineHelp(t, args...), "-v, --verbose") {
			t.Errorf("missing verbose help in %v", args)
		}
	}
}

func TestVerboseRequestMetadataOnly(t *testing.T) {
	var diag bytes.Buffer
	log := &verboseLog{out: &diag}
	secret := "sensitive-data"
	input := request{Method: "GET", URL: cloudflareAPIBase + "/zones/" + secret + "?q=" + secret, Body: []byte(secret), Headers: []header{{Name: "Authorization", Value: secret}}}
	net := verboseTransport{transportFunc(func(_ context.Context, r request) (response, error) {
		if r.URL != input.URL || string(r.Body) != secret || r.Headers[0].Value != secret {
			t.Fatal("changed request")
		}
		return response{Status: 200, Body: []byte(secret)}, nil
	}), log}
	if resp, err := net.Do(context.Background(), input); err != nil || string(resp.Body) != secret {
		t.Fatal("changed response")
	}
	r2 := verboseR2Client{r2RoundTripFunc(func(*http.Request) (*http.Response, error) {
		return nil, errors.New(secret)
	}), log}
	if _, err := r2.Do(&http.Request{Method: "PUT"}); err == nil {
		t.Fatal("lost transport error")
	}
	log.finish(time.Now(), 1)
	output := diag.String()
	if strings.Contains(output, secret) || !strings.Contains(output, "GET /zones/{zone_id}  200 OK") || !strings.Contains(output, "PUT R2  transport error") || !strings.Contains(output, "exit 1  HTTP requests 2") {
		t.Fatal(output)
	}
}

func TestVerboseTarget(t *testing.T) {
	for url, want := range map[string]string{
		cloudflareAPIBase + "/zones/private/settings/min_tls_version": "/zones/{zone_id}/settings/min_tls_version",
		cloudflareAPIBase + "/zones/private/dns_records?name=private": "/zones/{zone_id}/dns_records",
		cloudflareAPIBase + "/unknown/private":                        "Cloudflare API",
		"https://example.net/private":                                 "website",
	} {
		if got := verboseTarget(request{Method: "GET", URL: url}); got != want {
			t.Errorf("%s: got %q, want %q", url, got, want)
		}
	}
}
