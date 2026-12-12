package app

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
)

func TestMailCheckReadsOnlyRequestedNames(t *testing.T) {
	records := []map[string]any{
		{"id": "mx", "name": "example.com", "type": "MX", "priority": 0, "content": "mx.example.net"},
		{"id": "web", "name": "example.com", "type": "CNAME", "content": "web.example.net", "proxied": true},
		{"id": "txt", "name": "example.com", "type": "TXT", "content": "verification=unrelated"},
		{"id": "spf", "name": "example.com", "type": "TXT", "content": `"v=spf1 include:" "_spf.example.net -all"`},
		{"id": "dmarc", "name": "_dmarc.example.com", "type": "TXT", "content": "v=DMARC1; p=reject"},
		{"id": "dkim", "name": "sel._domainkey.example.com", "type": "TXT", "content": `"v=DKIM1; p=Y" "WJj"`},
		{"id": "other", "name": "other.example.com", "type": "TXT", "content": "v=spf1 ~all"},
	}
	a, transport, out, _ := newDNSAddTestApp(t, records, dnsPanicReader{})
	if err := a.runMailCheck([]string{"check", "EXAMPLE.com.", "--selector=SEL", "--zone", dnsAddTestZoneID, "--json"}); err != nil {
		t.Fatal(err)
	}
	var report struct {
		Domain string
		Checks []mailCheckResult
	}
	if err := json.Unmarshal(out.Bytes(), &report); err != nil || report.Domain != "example.com" || len(report.Checks) != 4 {
		t.Fatalf("unexpected report: %v %s", err, out)
	}
	for i, want := range []string{"MX 0 mx.example.net", "TXT v=spf1 include:_spf.example.net -all", "TXT v=DMARC1; p=reject", "TXT v=DKIM1; p=YWJj"} {
		check := report.Checks[i]
		if check.Status != "pass" || len(check.Records) != 1 || check.Records[0] != want {
			t.Fatalf("check %d = %+v", i, check)
		}
	}
	if len(transport.requests) != 4 || !strings.HasSuffix(transport.requests[0].url, "/zones/"+dnsAddTestZoneID) {
		t.Fatalf("expected a zone lookup and three exact-name reads, got %v", transport.requests)
	}
	for i, name := range []string{"example.com", "_dmarc.example.com", "sel._domainkey.example.com"} {
		req := transport.requests[i+1]
		if req.method != http.MethodGet || !strings.Contains(req.url, "&name.exact="+name) {
			t.Errorf("unexpected request: %+v", req)
		}
	}
	// The domain report reuses the same checks without any extra calls.
	results, err := a.checkMailRecords(zoneRef{ID: dnsAddTestZoneID}, "example.com", "", records)
	if err != nil || len(transport.requests) != 4 || !jsonEqual(results, report.Checks[:3]) {
		t.Fatalf("shared inventory report: %+v %v", results, err)
	}
}

func TestMailCheckRejectsMismatchedZoneIDBeforeReadingRecords(t *testing.T) {
	for _, flags := range [][]string{nil, {"--zone", dnsAddTestZoneID}} {
		a, transport, out, _ := newDNSAddTestApp(t, nil, dnsPanicReader{})
		if flags == nil {
			a.env.values["CF_ZONE_ID"] = dnsAddTestZoneID
		}
		err := a.runMailCheck(append([]string{"check", "other.example.net"}, flags...))
		if err == nil || !strings.Contains(err.Error(), "outside zone example.com") || out.Len() != 0 ||
			len(transport.requests) != 1 || !strings.HasSuffix(transport.requests[0].url, "/zones/"+dnsAddTestZoneID) {
			t.Fatalf("expected a zone mismatch without DNS lookups: %v %s %+v", err, out, transport.requests)
		}
	}
}

func TestMailCheckIndividualLookups(t *testing.T) {
	for _, tc := range []struct {
		command, owner, recordType, content, status, detail string
	}{
		{"mx", "example.com", "MX", "0 .", "pass", "Null MX"},
		{"mx", "example.com", "MX", "30 .", "warn", "priority 0"},
		{"mx", "example.com", "MX", "0 192.0.2.1", "warn", "server names"},
		{"spf", "example.com", "TXT", "v=spf10 -all", "warn", "No matching"},
		{"spf", "example.com", "TXT", "v=spf1 redirect=_spf.example.net", "pass", "Local terms"},
		{"spf", "example.com", "TXT", "v=spf1 include:bad -all", "warn", "Invalid SPF"},
		{"spf", "example.com", "TXT", "v=spf1 +all", "warn", "every sender"},
		{"spf", "example.com", "TXT", "v=spf1 -all a", "warn", "unreachable"},
		{"spf", "example.com", "TXT", "v=spf1 -all redirect=_spf.example.net", "warn", "ineffective"},
		{"spf", "example.com", "TXT", "v=spf1 " + strings.Repeat("mx ", 11) + "-all", "warn", "10 DNS"},
		{"dmarc", "_dmarc.example.com", "TXT", "v=DMARC1; p=none;", "pass", "monitor only"},
		{"dmarc", "_dmarc.example.com", "TXT", "v=DMARC1; p=other", "warn", "Unrecognized"},
		{"dmarc", "_dmarc.example.com", "TXT", "v=DMARC1; p=reject; p=none", "warn", "repeated"},
		{"dkim", "s._domainkey.example.com", "CNAME", "s.provider.example.net", "unknown", "CNAME configured"},
		{"dkim", "s._domainkey.example.com", "TXT", "p=YWJj", "pass", "Encoded DKIM"},
		{"dkim", "s._domainkey.example.com", "TXT", "v=DKIM1; p=;", "warn", "revoked"},
		{"dkim", "s._domainkey.example.com", "TXT", "v=DKIM1; p=bad!", "warn", "base64"},
	} {
		t.Run(tc.command+" "+tc.detail, func(t *testing.T) {
			records := []map[string]any{{"id": "id", "type": tc.recordType, "name": tc.owner, "content": tc.content}}
			a, transport, out, _ := newDNSAddTestApp(t, records, dnsPanicReader{})
			a.env.values["CF_ZONE_ID"] = dnsAddTestZoneID
			args := []string{tc.command, "example.com"}
			if tc.command == "dkim" {
				args = append(args, "--selector", "s")
			}
			if err := a.runMailCheck(args); err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(out.String(), tc.status) || !strings.Contains(out.String(), tc.detail) || len(transport.requests) != 2 {
				t.Fatalf("unexpected result %s, requests %v", out, transport.requests)
			}
		})
	}
}

func TestMailCheckMissingConflictingAndHiddenRecords(t *testing.T) {
	records := []map[string]any{
		{"name": "example.com", "type": "MX", "content": "0 ."},
		{"name": "example.com", "type": "MX", "content": "20 mx.example.net"},
		{"name": "example.com", "type": "TXT", "content": "v=spf1 -all"},
		{"name": "example.com", "type": "TXT", "content": "v=spf1 ~all"},
		{"name": "_dmarc.example.com", "type": "TXT", "content": "verification=other"},
		{"name": "selector1._domainkey.example.com", "type": "CNAME", "proxied": true, "content": "key.example.net"},
	}
	checks, err := (&App{}).checkMailRecords(zoneRef{}, "example.com", "selector1", records)
	if err != nil || len(checks) != 4 {
		t.Fatalf("unexpected report: %v %v", checks, err)
	}
	for i, detail := range []string{"null MX", "Multiple", "No matching", "Proxying"} {
		if checks[i].Status != "warn" || !strings.Contains(checks[i].Message, detail) {
			t.Fatalf("missing %s in %+v", detail, checks[i])
		}
	}
}

func TestMailCheckRejectsInvalidOptionsAndFailedLookups(t *testing.T) {
	a, transport, out, _ := newDNSAddTestApp(t, nil, dnsPanicReader{})
	a.env.values["CF_ZONE_ID"] = dnsAddTestZoneID
	for _, args := range [][]string{
		{"unknown"}, {"check"}, {"spf", "https://example.com"}, {"mx", "192.0.2.1"},
		{"check", "example.com", "other.com"}, {"check", "example.com", "--unknown"},
		{"mx", "example.com", "--selector=s"}, {"dkim", "example.com"}, {"dkim", "example.com", "--selector", "s._domainkey"},
		{"check", "example.com", "--selector=s", "--selector=s2"}, {"check", "example.com", "--zone", "a", "--zone", "b"},
	} {
		if err := a.runMailCheck(args); err == nil || len(transport.requests) != 0 {
			t.Fatalf("invalid command made a request or succeeded: %v %v", args, err)
		}
	}
	a.client.transport = dnsAddTransportFunc(func(ctx context.Context, req request) (response, error) {
		if strings.HasSuffix(req.URL, "/zones/"+dnsAddTestZoneID) {
			return transport.Do(ctx, req)
		}
		return response{}, errors.New("mock lookup failed")
	})
	if err := a.runMailCheck([]string{"check", "example.com"}); err == nil || out.Len() != 0 {
		t.Fatalf("failure must not produce a missing-record report: %v %s", err, out)
	}
}
