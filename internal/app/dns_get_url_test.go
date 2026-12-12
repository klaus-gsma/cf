package app

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func TestDNSGetAcceptsURLAsRecordName(t *testing.T) {
	const host = "11111111-2222-4333-8444-555555555555-auth.example.com"
	records := []map[string]any{{
		"id": "url-record", "type": "A", "name": host, "content": "192.0.2.10",
	}}
	application, transport, output, errors := newDNSAddTestApp(t, records, nil)
	err := application.runDNS([]string{
		"get", "https://user:password@" + host + ":8443/login?next=%2F#fragment",
		"A", "--zone", dnsAddTestZoneID,
	})
	if err != nil {
		t.Fatalf("dns get URL: %v", err)
	}

	requestURL := ""
	for _, request := range transport.requests {
		if request.method == http.MethodGet && strings.Contains(request.url, "/dns_records?") {
			requestURL = request.url
			break
		}
	}
	parsedRequestURL, parseErr := url.Parse(requestURL)
	if requestURL == "" || parseErr != nil || parsedRequestURL.Query().Get("name") != host {
		t.Fatalf("DNS record request URL = %q, want normalized hostname %q", requestURL, host)
	}
	if !strings.Contains(output.String(), host) || errors.Len() != 0 {
		t.Fatalf("stdout=%q stderr=%q", output.String(), errors.String())
	}
}

func TestDNSGetRejectsURLWithoutHostname(t *testing.T) {
	application, transport, _, _ := newDNSAddTestApp(t, nil, nil)
	err := application.runDNS([]string{
		"get", "https:///missing-host", "--zone", dnsAddTestZoneID,
	})
	if err == nil || !strings.Contains(err.Error(), "does not contain a hostname") {
		t.Fatalf("error = %v, want missing hostname error", err)
	}
	if len(transport.requests) != 0 {
		t.Fatalf("invalid URL made API requests: %#v", transport.requests)
	}
}
