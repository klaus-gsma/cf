package app

import (
	"context"
	"slices"
	"strings"
	"testing"
)

const dnsCheckHeader = ";; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 42\n"

func dnsCheckMockDig(t *testing.T, script string) {
	t.Helper()
	dir := t.TempDir()
	writeTestExecutable(t, dir, "dig", "#!/bin/sh\n"+script)
	t.Setenv("PATH", dir)
}

func TestDNSCheckComparesTypedAnswers(t *testing.T) {
	dnsCheckMockDig(t, `
test -z "$CF_API_TOKEN" || exit 9
test "$6" = '-q' && test "$7" = 'example.com.' && test "$8" = '-t' || exit 8
printf '%s\n' ';; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 42' ';; ANSWER SECTION:'
case "$9" in
    MX) printf '%s\n' 'example.com. 12 IN MX 10 other.example.net.' 'EXAMPLE.com. 60 IN MX 0 MAIL.example.net.' ;;
    TXT) printf '%s\n' 'example.com. 1 IN TXT "foo  " "BAR"' ;;
    AAAA) printf '%s\n' 'example.com. 3 IN AAAA 2001:db8::1' ;;
    CAA) printf '%s\n' 'example.com. 123 IN CAA 0 issue "ca.example"' ;;
    *) exit 12 ;;
esac
`)
	t.Setenv("CF_API_TOKEN", "must-not-reach-dig")
	records := []map[string]any{
		{"type": "MX", "priority": 0, "content": "mail.example.net", "name": "example.com", "id": "mx0"},
		{"type": "MX", "content": "10 other.example.net", "name": "example.com", "id": "mx10"},
		{"type": "TXT", "content": `"foo" "  BAR"`, "name": "example.com", "id": "txt"},
		{"type": "AAAA", "content": "2001:db8:0:0:0:0:0:1", "name": "example.com", "id": "v6"},
		{"type": "CAA", "data": map[string]any{"flags": 0, "tag": "issue", "value": "ca.example"}, "name": "example.com", "id": "caa"},
		{"type": "A", "content": "192.0.2.9", "name": "other.example.com", "id": "other"},
	}
	a, transport, out, _ := newDNSAddTestApp(t, records, dnsPanicReader{})
	if err := a.runDNSCheck([]string{"EXAMPLE.COM.", "--zone=" + dnsAddTestZoneID, "--json"}); err != nil {
		t.Fatalf("dns check: %v, %s", err, out)
	}
	var results []dnsCheckResult
	if err := decodeJSON(out.Bytes(), &results); err != nil || len(results) != 4 {
		t.Fatalf("unexpected JSON: %v, %s", err, out)
	}
	for i, kind := range []string{"AAAA", "CAA", "MX", "TXT"} {
		r := results[i]
		if r.Status != "pass" || r.Type != kind || r.Name != "example.com" || len(r.Public) == 0 || !slices.Equal(r.Configured, r.Public) {
			t.Fatalf("incorrect check: %+v", r)
		}
	}
	if dnsAddMutationCount(transport.requests) != 0 || !strings.Contains(transport.requests[len(transport.requests)-1].url, "name.exact=example.com") {
		t.Fatalf("unexpected requests: %+v", transport.requests)
	}

	records[0]["priority"] = 1
	out.Reset()
	if err := a.runDNSCheck([]string{"example.com", "mx", "--zone", dnsAddTestZoneID}); err == nil || !strings.Contains(out.String(), "warn") ||
		!strings.Contains(out.String(), "1 mail.example.net") || !strings.Contains(out.String(), "0 mail.example.net") {
		t.Fatalf("expected priority mismatch: %v, %s", err, out)
	}
}

func TestDNSCheckHydratesZoneIDForScopeAndApex(t *testing.T) {
	dnsCheckMockDig(t, `
printf '%s\n' ';; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 42'
case "$7/$9" in
    example.com./A) printf '%s\n' 'example.com. 60 IN A 192.0.2.1' ;;
    example.com./CNAME) ;;
    *) exit 12 ;;
esac
`)
	for _, saved := range []bool{false, true} {
		record := map[string]any{"id": "alias", "type": "CNAME", "name": "example.com", "content": "target.example.net"}
		a, transport, out, _ := newDNSAddTestApp(t, []map[string]any{record}, dnsPanicReader{})
		scope := []string{"--zone", dnsAddTestZoneID}
		if saved {
			a.env.values["CF_ZONE_ID"] = dnsAddTestZoneID
			scope = nil
		}
		if err := a.runDNSCheck(append([]string{"outside.example.net"}, scope...)); err == nil || !strings.Contains(err.Error(), "outside zone") || len(transport.requests) != 1 {
			t.Fatalf("unverified scope, saved=%v: %v %v", saved, err, transport.requests)
		}
		if err := a.runDNSCheck(append([]string{"example.com", "CNAME"}, scope...)); err != nil || !strings.Contains(out.String(), "Flattened CNAME resolves") {
			t.Fatalf("flattened apex, saved=%v: %v %s", saved, err, out)
		}
	}
}

func TestDNSCheckProxyFlatteningAndDoctor(t *testing.T) {
	dnsCheckMockDig(t, `
printf '%s\n' ';; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 42'
case "$7/$9" in
    www.example.com./CNAME) printf '%s\n' 'www.example.com. 1 IN CNAME other.test.' ;;
    www.example.com./A) printf '%s\n' 'www.example.com. 1 IN CNAME other.test.' 'other.test. 2 IN A 192.0.2.2' ;;
    */A) printf '%s\n' "$7 60 IN A 192.0.2.1" ;;
    */CNAME) ;;
    *) exit 12 ;;
esac
`)
	a := &App{ctx: context.Background()}
	zone := zoneRef{Name: "example.com"}
	records := []map[string]any{
		{"name": "app.example.com", "type": "A", "content": "192.0.2.123", "proxied": false},
		{"name": "app.example.com", "type": "AAAA", "content": "2001:db8::1", "proxied": true},
		{"name": "example.com", "type": "CNAME", "content": "other.test"},
		{"name": "www.example.com", "type": "CNAME", "content": "other.test"},
		{"name": "www.example.com", "type": "TXT", "content": "ignore"},
		{"name": "mail.example.com", "type": "CNAME", "content": "other.test", "settings": map[string]any{"flatten_cname": true}},
		{"name": "same.example.com", "type": "CNAME", "content": "app.example.com"},
		{"name": "edge.example.com", "type": "CNAME", "content": "other.test", "proxied": true},
		{"name": "unverified.example.com", "type": "CNAME", "content": "other.test"},
	}
	for _, tc := range []struct{ name, kind, status, message string }{
		{"app.example.com", "A", "pass", "Proxied"},
		{"www.example.com", "ADDRESS", "pass", "matches and resolves"},
		{"example.com", "CNAME", "pass", "Flattened"},
		{"mail.example.com", "CNAME", "pass", "Flattened"},
		{"same.example.com", "CNAME", "pass", "Flattened"},
		{"edge.example.com", "CNAME", "pass", "Flattened"},
		{"unverified.example.com", "CNAME", "unknown", "flattening"},
		{"missing.example.com", "ADDRESS", "warn", "No matching records"},
		{"missing.example.com", "A", "warn", "No explicit record"},
	} {
		results, err := a.checkDNSRecords(zone, tc.name, tc.kind, records)
		if err != nil || len(results) != 1 || results[0].Status != tc.status || !strings.Contains(results[0].Message, tc.message) {
			t.Errorf("check %s %s: %v %+v", tc.name, tc.kind, err, results)
		}
	}
}

func TestDNSCheckPausedZoneBypassesStoredProxy(t *testing.T) {
	dnsCheckMockDig(t, `
printf '%s\n' ';; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 42'
case "$9" in
    A) printf '%s\n' 'example.com. 60 IN A 192.0.2.1' ;;
    CNAME) printf '%s\n' 'www.example.com. 60 IN CNAME other.test.' ;;
    *) exit 12 ;;
esac
`)
	a := &App{ctx: context.Background()}
	zone := zoneRef{Name: "example.com", Paused: true}
	records := []map[string]any{
		{"name": "example.com", "type": "A", "content": "192.0.2.2", "proxied": true},
		{"name": "www.example.com", "type": "CNAME", "content": "other.test", "proxied": true},
	}
	for _, tc := range []struct{ name, kind, status string }{
		{"example.com", "A", "warn"},
		{"www.example.com", "CNAME", "pass"},
	} {
		results, err := a.checkDNSRecords(zone, tc.name, tc.kind, records)
		if err != nil || len(results) != 1 || results[0].Status != tc.status {
			t.Errorf("paused zone %s: %v %+v", tc.name, err, results)
		}
	}
}

func TestDNSCheckLookupFailureAndAbsence(t *testing.T) {
	for _, tc := range []struct{ name, status, script string }{
		{"negative", "warn", `printf '%s\n' ';; ->>HEADER<<- opcode: QUERY, status: NXDOMAIN, id: 4'`},
		{"no data", "warn", `printf '%s\n' ';; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 4'`},
		{"resolver failed", "unknown", `printf '%s\n' ';; ->>HEADER<<- opcode: QUERY, status: SERVFAIL, id: 4'`},
		{"unusable response", "unknown", `printf '%s\n' 'example.com. 3 IN A 192.0.2.1'`},
		{"timeout", "unknown", "exit 9"},
		{"missing dig", "unknown", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.script != "" {
				dnsCheckMockDig(t, tc.script)
			} else {
				t.Setenv("PATH", t.TempDir())
			}
			a, _, out, _ := newDNSAddTestApp(t, []map[string]any{{"name": "example.com", "id": "a", "type": "A", "content": "192.0.2.1"}}, nil)
			if err := a.runDNSCheck([]string{"example.com", "--zone", dnsAddTestZoneID, "--json"}); err == nil {
				t.Fatalf("expected nonzero result, got %s", out)
			}
			var results []dnsCheckResult
			if err := decodeJSON(out.Bytes(), &results); err != nil || len(results) != 1 || results[0].Status != tc.status {
				t.Fatalf("expected %s: %s", tc.status, out)
			}
		})
	}
}

func TestDNSCheckAnswerRestrictsOwner(t *testing.T) {
	answer := dnsCheckHeader + "example.com. 300 IN CNAME alias.example.\nother.example. 300 IN A 192.0.2.1\nalias.example. 1 IN A 192.0.2.2\n"
	if got, err := parseDNSCheckAnswer(answer, "example.com", "A", false); err != nil || len(got) != 0 {
		t.Fatalf("unexpected A: %v %v", got, err)
	}
	if got, err := parseDNSCheckAnswer(answer, "example.com", "A", true); err != nil || !slices.Equal(got, []string{"192.0.2.2"}) {
		t.Fatalf("wrong address: %v %v", got, err)
	}
	if _, err := parseDNSCheckAnswer(dnsCheckHeader+"example.com. 300 IN CNAME example.com.\n", "example.com", "A", true); err == nil {
		t.Fatal("accepted circular alias")
	}
}

func TestDNSCheckRejectsInvalidInputLocally(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	a, transport, _, _ := newDNSAddTestApp(t, nil, dnsPanicReader{})
	for _, args := range [][]string{nil, {""}, {"."}, {"example"}, {"example..com"}, {"+trace.example.com"}, {"@1.1.1.1"}, {"example.com", "-x"}, {"example.com", "bogus"}, {"example.com", "--zone", "--json"}, {"example.com", "--zone=x", "--zone", "y"}} {
		if err := a.runDNSCheck(args); err == nil || len(transport.requests) != 0 {
			t.Errorf("accepted %q: %v %v", args, err, transport.requests)
		}
	}
}
