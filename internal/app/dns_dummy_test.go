package app

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
)

func TestDNSAddDummyEquivalentToA(t *testing.T) {
	duplicate := map[string]any{
		"id": "existing", "type": "A", "name": "www.example.com",
		"content": "192.0.2.1", "proxied": true, "ttl": 1,
	}
	for _, test := range []struct {
		name    string
		host    string
		typeArg string
		flags   []string
		records []map[string]any
	}{
		{name: "defaults", host: "www.example.com", typeArg: "DUMMY"},
		{name: "case insensitive", host: "WWW.Example.COM.", typeArg: "dUmMy"},
		{name: "DNS-only hostname default", host: "mail.example.com", typeArg: "DUMMY"},
		{
			name: "options", host: "www.example.com", typeArg: "DUMMY",
			flags: []string{"--proxied", "false", "--ttl", "300", "--comment", "placeholder", "--tag", "test", "--requested-by", "Grace Hopper <grace@example.com>"},
		},
		{name: "duplicate rejected", host: "www.example.com", typeArg: "DUMMY", records: []map[string]any{duplicate}},
		{name: "force skips duplicate", host: "www.example.com", typeArg: "DUMMY", records: []map[string]any{duplicate}, flags: []string{"--force"}},
		{name: "rrset rejects duplicate", host: "www.example.com", typeArg: "DUMMY", records: []map[string]any{duplicate}, flags: []string{"--rrset"}},
		{
			name: "CNAME conflict", host: "www.example.com", typeArg: "DUMMY",
			records: []map[string]any{{"id": "alias", "type": "CNAME", "name": "www.example.com", "content": "origin.example.net"}},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			explicit, explicitTransport, explicitOutput, explicitErrors := newDNSAddTestApp(t, test.records, nil)
			explicitErr := explicit.runDNSWrite("add", dnsAddArgs(test.host, "A", "192.0.2.1", test.flags...))

			dummy, dummyTransport, dummyOutput, dummyErrors := newDNSAddTestApp(t, test.records, nil)
			args := append([]string{test.host, test.typeArg, "--zone", dnsAddTestZoneID}, test.flags...)
			dummyErr := dummy.runDNSWrite("add", args)

			if fmt.Sprint(dummyErr) != fmt.Sprint(explicitErr) {
				t.Fatalf("DUMMY error = %v, explicit A error = %v", dummyErr, explicitErr)
			}
			if !reflect.DeepEqual(dummyTransport.requests, explicitTransport.requests) {
				t.Fatalf("DUMMY requests = %#v, explicit A requests = %#v", dummyTransport.requests, explicitTransport.requests)
			}
			if dummyOutput.String() != explicitOutput.String() || dummyErrors.String() != explicitErrors.String() {
				t.Fatalf("DUMMY output = %q / %q, explicit A output = %q / %q", dummyOutput, dummyErrors, explicitOutput, explicitErrors)
			}
		})
	}
}

func TestDNSAddDummyRejectsContentBeforeRequests(t *testing.T) {
	application, transport, _, _ := newDNSAddTestApp(t, nil, nil)
	err := application.runDNSWrite("add", []string{"www.example.com", "DUMMY", "203.0.113.1", "--zone", dnsAddTestZoneID})
	if err == nil || !strings.Contains(err.Error(), "Unknown argument: 203.0.113.1") {
		t.Fatalf("error = %v, want unexpected content argument", err)
	}
	if len(transport.requests) != 0 {
		t.Fatalf("requests = %#v, want none", transport.requests)
	}
}
