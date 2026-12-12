package app

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

func TestDNSAddMXPostsSeparatePriorityAndExchange(t *testing.T) {
	const owner = "example.org"
	const exchange = "example-org0i1i.mail.protection.example.net"
	for _, test := range []struct {
		name     string
		fields   []string
		priority json.Number
		ttl      json.Number
	}{
		{"inline TTL", []string{"3600", "IN", "MX", "0", exchange}, "0", "3600"},
		{"class only", []string{"IN", "MX", "10", exchange}, "10", "1"},
		{"bare", []string{"MX", "65535", exchange}, "65535", "1"},
	} {
		t.Run(test.name, func(t *testing.T) {
			application, transport, _, _ := newDNSAddTestApp(t, nil, nil)
			args := append([]string{"add", owner}, test.fields...)
			args = append(args, "--zone", dnsAddTestZoneID)
			if err := application.runDNS(args); err != nil {
				t.Fatalf("dns add MX: %v", err)
			}
			if dnsAddMutationCount(transport.requests) != 1 {
				t.Fatalf("requests = %#v, want one mutation", transport.requests)
			}
			post := transport.requests[len(transport.requests)-1]
			if post.method != http.MethodPost || post.body["type"] != "MX" || post.body["name"] != owner ||
				post.body["content"] != exchange || post.body["priority"] != test.priority ||
				post.body["ttl"] != test.ttl || post.body["proxied"] != false {
				t.Fatalf("unexpected MX creation request: %#v", post)
			}
		})
	}
}

func TestDNSAddMXRejectsInvalidRDataBeforeAPI(t *testing.T) {
	for _, test := range []struct {
		name   string
		fields []string
	}{
		{"nonnumeric priority", []string{"high", "mail.example.net"}},
		{"negative priority", []string{"-1", "mail.example.net"}},
		{"priority out of range", []string{"65536", "mail.example.net"}},
		{"missing exchange", []string{"0"}},
		{"empty exchange", []string{"0", ""}},
	} {
		t.Run(test.name, func(t *testing.T) {
			application, transport, _, _ := newDNSAddTestApp(t, nil, nil)
			args := append([]string{"add", "example.com", "3600", "IN", "MX"}, test.fields...)
			args = append(args, "--zone", dnsAddTestZoneID)
			if err := application.runDNS(args); err == nil {
				t.Fatal("expected invalid MX error")
			}
			if len(transport.requests) != 0 {
				t.Fatalf("invalid MX made API requests: %#v", transport.requests)
			}
		})
	}
}

func TestDNSAddMXUsesExchangeAndPriorityForDuplicateChecks(t *testing.T) {
	existing := []map[string]any{{
		"id": "existing-mx", "type": "MX", "name": "example.com", "content": "mail.example.net",
		"data": map[string]any{"target": "MAIL.example.net.", "priority": 10},
	}}
	args := []string{"add", "example.com", "MX", "0", "mail.example.net", "--zone", dnsAddTestZoneID}

	t.Run("distinct priority still requires confirmation", func(t *testing.T) {
		application, transport, _, stderr := newDNSAddTestApp(t, existing, strings.NewReader("n\n"))
		if err := application.runDNS(args); err == nil || err.Error() != "Cancelled." {
			t.Fatalf("dns add MX error = %v, want cancellation", err)
		}
		if dnsAddMutationCount(transport.requests) != 0 || !strings.Contains(stderr.String(), "[y/N]") {
			t.Fatalf("requests = %#v, stderr = %q, want confirmation without mutation", transport.requests, stderr.String())
		}
	})

	t.Run("distinct priority can add with rrset", func(t *testing.T) {
		application, transport, _, _ := newDNSAddTestApp(t, existing, nil)
		if err := application.runDNS(append(args, "--rrset")); err != nil {
			t.Fatalf("dns add distinct MX priority: %v", err)
		}
		if dnsAddMutationCount(transport.requests) != 1 || transport.requests[len(transport.requests)-1].body["priority"] != json.Number("0") {
			t.Fatalf("requests = %#v, want one creation with priority zero", transport.requests)
		}
	})

	t.Run("same priority with another exchange can add", func(t *testing.T) {
		application, transport, _, _ := newDNSAddTestApp(t, existing, nil)
		otherExchange := []string{"add", "example.com", "MX", "10", "backup.example.net", "--zone", dnsAddTestZoneID, "--rrset"}
		if err := application.runDNS(otherExchange); err != nil {
			t.Fatalf("dns add distinct MX exchange: %v", err)
		}
		if dnsAddMutationCount(transport.requests) != 1 || transport.requests[len(transport.requests)-1].body["content"] != "backup.example.net" {
			t.Fatalf("requests = %#v, want one creation for backup.example.net", transport.requests)
		}
	})

	t.Run("same priority and exchange are a duplicate", func(t *testing.T) {
		application, transport, _, _ := newDNSAddTestApp(t, existing, nil)
		duplicate := []string{"add", "example.com", "MX", "10", "mail.example.net", "--zone", dnsAddTestZoneID, "--rrset"}
		if err := application.runDNS(duplicate); err == nil || !strings.Contains(strings.ToLower(err.Error()), "duplicate") {
			t.Fatalf("dns add MX error = %v, want duplicate", err)
		}
		if dnsAddMutationCount(transport.requests) != 0 {
			t.Fatalf("duplicate MX made a mutation: %#v", transport.requests)
		}
	})
}
