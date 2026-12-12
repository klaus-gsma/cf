package app

import (
	"bytes"
	"context"
	"net/http"
	"strings"
	"testing"
)

func TestDNSUpdateMXPreferenceAndExchange(t *testing.T) {
	for _, tc := range []struct {
		current int
		flags   []string
		want    string
	}{
		{0, []string{"--set-priority", "10"}, `{"priority":10}`},
		{10, []string{"--set-priority=0", "--set-content=MX.example.net."}, `{"priority":0}`},
		{0, []string{"--set-content", "NEW.example.net.", "--ttl=3600", "--tag=mail"}, `{"content":"new.example.net","tags":["mail"],"ttl":3600}`},
	} {
		target := map[string]any{"id": dnsUpdateID, "name": "example.com", "type": "MX", "priority": tc.current, "content": "mx.example.net", "ttl": 1}
		sibling := map[string]any{"id": dnsUpdateOther, "name": "example.com", "type": "MX", "priority": 20, "content": "mx.example.net"}
		a, transport, out := dnsUpdateFixture(t, sibling, target)
		args := []string{"example.com", "MX", "--content", "mx.example.net", "--priority", stringValue(tc.current)}
		args = append(args, tc.flags...)
		if err := a.runDNSUpdate(append(args, "-n", "--json")); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(out.String(), `"after":`+tc.want) || dnsAddMutationCount(transport.requests) != 0 {
			t.Fatalf("invalid preview: %s, requests=%v", out, transport.requests)
		}
		out.Reset()
		if err := a.runDNSUpdate(args); err != nil {
			t.Fatal(err)
		}
		post := transport.requests[len(transport.requests)-1]
		if post.method != http.MethodPatch || jsonString(post.body) != tc.want || sibling["priority"] != 20 ||
			strings.Contains(out.String(), "%!") || dnsAddTestRequestIndex(transport.requests, http.MethodGet, "/user") >= 0 {
			t.Fatalf("unexpected mutation %v, output %s", transport.requests, out)
		}
		repeat := append([]string{"example.com", "MX", "--id", dnsUpdateID}, tc.flags...)
		if err := a.runDNSUpdate(repeat); err != nil || dnsAddMutationCount(transport.requests) != 1 {
			t.Fatalf("expected no-op, got %v %v", err, transport.requests)
		}
	}
}

func TestDNSUpdateContentCheck(t *testing.T) {
	for _, tc := range []struct{ typ, old, value, want string }{
		{"A", "192.0.2.1", "192.0.2.2", `{"content":"192.0.2.2"}`},
		{"AAAA", "2001:db8::1", "2001:0DB8::2", `{"content":"2001:db8::2"}`},
		{"CNAME", "old.example.org", "NEW.example.org.", `{"content":"new.example.org"}`},
		{"TXT", `"old" "text"`, " Fresh text ", `{"content":" Fresh text "}`},
		{"CAA", `0 issue "pki.goog"`, `0 issue "letsencrypt.org"`, `{"data":{"flags":0,"tag":"issue","value":"letsencrypt.org"}}`},
		{"SRV", "10 20 443 old.example.org", "10 20 443 new.example.org", `{"data":{"port":443,"priority":10,"target":"new.example.org","weight":20}}`},
		{"URI", `20 10 "https://old.example.org"`, `30 10 "https://new.example.org"`, `{"data":{"target":"https://new.example.org","weight":10},"priority":30}`},
	} {
		t.Run(tc.typ, func(t *testing.T) {
			target := map[string]any{"id": dnsUpdateID, "name": "example.com", "type": tc.typ, "content": tc.old}
			a, transport, _ := dnsUpdateFixture(t, target)
			args := []string{"example.com", tc.typ, "--set-content", tc.value}
			for range 2 {
				if err := a.runDNSUpdate(args); err != nil {
					t.Fatal(err)
				}
			}
			i := dnsAddTestRequestIndex(transport.requests, http.MethodPatch, dnsUpdateID)
			if i < 0 || dnsAddMutationCount(transport.requests) != 1 || jsonString(transport.requests[i].body) != tc.want {
				t.Fatalf("expected exactly %s: %v", tc.want, transport.requests)
			}
		})
	}
}

func TestDNSUpdatePreservesTXTPresentation(t *testing.T) {
	for _, tc := range []struct{ supplied, sent, equivalent string }{
		{`"say \"yes\"" " now"`, `"say \"yes\"" " now"`, `"say \034yes\034 now"`},
		{`"a\032b"`, `"a\032b"`, "a b"},
		{"", `""`, `""`},
	} {
		target := map[string]any{"id": dnsUpdateID, "name": "example.com", "type": "TXT", "content": "old"}
		a, transport, _ := dnsUpdateFixture(t, target)
		for _, value := range []string{tc.supplied, tc.equivalent} {
			if err := a.runDNSUpdate([]string{"example.com", "TXT", "--set-content", value}); err != nil {
				t.Fatal(err)
			}
		}
		if dnsAddMutationCount(transport.requests) != 1 || target["content"] != tc.sent {
			t.Fatalf("expected one update preserving %q: %v", tc.sent, transport.requests)
		}
	}
}

func TestDNSUpdateRejectsDuplicateOrConflictingContent(t *testing.T) {
	for _, tc := range []struct{ typ, old, other, replacement string }{
		{"A", "192.0.2.1", "192.0.2.2", "192.0.2.2"},
		{"TXT", "note", `"ta" "ken"`, "taken"},
		{"TXT", "note", "v=spf1 -all", "v=spf1 a ~all"},
		{"MX", "a.example.com", "b.example.com", "."},
		{"MX", "a.example.com", "b.example.com", "B.example.com."},
	} {
		target := map[string]any{"id": dnsUpdateID, "name": "example.com", "type": tc.typ, "content": tc.old, "priority": 0}
		other := map[string]any{"id": dnsUpdateOther, "name": "example.com", "type": tc.typ, "content": tc.other, "priority": 0}
		a, transport, _ := dnsUpdateFixture(t, target, other)
		err := a.runDNSUpdate([]string{"example.com", "--id", dnsUpdateID, "--set-content", tc.replacement, "--tag=production"})
		if err == nil || dnsAddMutationCount(transport.requests) != 0 {
			t.Errorf("unexpected result for %v: %v %v", tc, err, transport.requests)
		}
	}
}

func TestDNSUpdateRejectsInvalidChangesBeforeLookup(t *testing.T) {
	for _, args := range [][]string{
		{"A", "--set-content=example.com"}, {"CNAME", "--set-content=example.com."},
		{"A", "--set-priority=0"}, {"MX", "--set-priority=65536"}, {"MX", "--set-priority=1", "--set-content=."},
		{"MX", "--set-content=0 mx.example.org"}, {"A", "--ttl=0"}, {"A", "--ttl=29"}, {"A", "--ttl=86401"},
		{"TXT", "--proxied=false"}, {"A", "--proxied=true", "--ttl", "300"}, {"A", "--proxied", "--dry-run"},
		{"TXT", "--set-content", "-n"}, {"TXT", "--set-content", "a", "--set-content=b"}, {"MX", "--set-priority", "0", "--set-priority=10"},
	} {
		a, transport, _ := dnsUpdateFixture(t)
		if err := a.runDNSUpdate(append([]string{"example.com"}, args...)); err == nil || len(transport.requests) != 0 {
			t.Errorf("bad arguments %v: %v, %v", args, err, transport.requests)
		}
	}
}

func TestDNSProxyCommand(t *testing.T) {
	record := map[string]any{"id": dnsUpdateID, "name": "example.com", "type": "A", "content": "192.0.2.1", "ttl": 3600, "proxied": false}
	txt := map[string]any{"id": dnsUpdateOther, "name": "example.com", "type": "TXT", "content": "example"}
	a, transport, out := dnsUpdateFixture(t, txt, record)
	if err := a.runDNSProxy([]string{"example.com", "on", "-n"}); err != nil ||
		!strings.Contains(out.String(), "proxied  false -> true") || !strings.Contains(out.String(), "ttl  3600 -> 1") ||
		dnsAddMutationCount(transport.requests) != 0 {
		t.Fatalf("proxy preview: %v, %s", err, out)
	}
	for _, args := range [][]string{{"example.com", "on"}, {"example.com", "A", "on", "--content=192.0.2.1"}} {
		if err := a.runDNSProxy(args); err != nil {
			t.Fatal(err)
		}
	}
	i := dnsAddTestRequestIndex(transport.requests, http.MethodPatch, dnsUpdateID)
	if i < 0 || dnsAddMutationCount(transport.requests) != 1 || jsonString(transport.requests[i].body) != `{"proxied":true,"ttl":1}` {
		t.Fatalf("unexpected proxy change: %v", transport.requests)
	}
	if err := a.runDNSUpdate([]string{"example.com", "A", "--ttl", "60"}); err == nil || dnsAddMutationCount(transport.requests) != 1 {
		t.Fatal("accepted a manual TTL for a proxied record")
	}
	if err := a.runDNSUpdate([]string{"example.com", "A", "--ttl", "3600", "--proxied=false", "--comment", "Changed"}); err != nil {
		t.Fatal(err)
	}
	body := transport.requests[len(transport.requests)-1].body
	if len(body) != 3 || body["proxied"] != false || stringValue(body["ttl"]) != "3600" || !strings.HasPrefix(stringValue(body["comment"]), "Changed; Edited by:") {
		t.Fatalf("wrong combined edit %v", body)
	}
}

func TestDNSProxyCommandChecksBothFamilies(t *testing.T) {
	record := map[string]any{"id": dnsUpdateID, "name": "example.com", "type": "A", "content": "192.0.2.1", "ttl": 1, "proxied": true}
	sibling := map[string]any{"id": dnsUpdateOther, "name": "example.com", "type": "AAAA", "content": "2001:db8::1", "proxied": true}
	a, transport, out := dnsUpdateFixture(t, sibling, record)
	var warnings bytes.Buffer
	a.err = &warnings
	if err := a.runDNSProxy([]string{"example.com", "off"}); err == nil || dnsAddMutationCount(transport.requests) != 0 {
		t.Fatal("ambiguous proxy command must not write")
	}
	if err := a.runDNSProxy([]string{"example.com", "A", "off", "--json"}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(transport.requests[len(transport.requests)-2].url, "type=") ||
		!strings.Contains(warnings.String(), "remain effectively proxied") || !strings.Contains(out.String(), "remain effectively proxied") ||
		jsonString(transport.requests[len(transport.requests)-1].body) != `{"proxied":false}` || sibling["proxied"] != true {
		t.Fatalf("sibling handling: %v, %s, %s", transport.requests, warnings.String(), out)
	}
	sibling["proxied"] = false
	warnings.Reset()
	if err := a.runDNSProxy([]string{"example.com", "on", "--id", dnsUpdateID}); err != nil ||
		!strings.Contains(warnings.String(), "every A and AAAA") {
		t.Fatalf("owner-wide impact warning missing: %v %s", err, warnings.String())
	}
}

func TestDNSUpdateRejectsUnconfirmedValue(t *testing.T) {
	record := map[string]any{"id": dnsUpdateID, "name": "example.com", "type": "MX", "content": "mx.example.org", "priority": 20, "ttl": 1}
	a, transport, _ := dnsUpdateFixture(t, record)
	a.client.transport = dnsAddTransportFunc(func(ctx context.Context, req request) (response, error) {
		if req.Method == http.MethodPatch {
			return dnsAddTestResponse(record), nil
		}
		return transport.Do(ctx, req)
	})
	for _, flag := range []string{"--set-priority=0", "--ttl=300", "--set-content=new.example.org"} {
		if err := a.runDNSUpdate([]string{"example.com", "MX", flag}); err == nil || !strings.Contains(err.Error(), "did not confirm") {
			t.Fatalf("%s accepted unconfirmed changes: %v", flag, err)
		}
	}
}

func TestDNSProxyCommandRefusesInvalidTargetsAndOptions(t *testing.T) {
	record := map[string]any{"id": dnsUpdateID, "name": "example.com", "type": "CNAME", "content": "target.example.net", "proxied": false, "proxiable": false, "ttl": 60}
	a, transport, _ := dnsUpdateFixture(t, record)
	for _, args := range [][]string{
		{}, {"example.com"}, {"example.com", "TXT", "on"}, {"example.com", "toggle"},
		{"example.com", "on", "--set-content", "www.example.com"}, {"example.com", "on", "--proxied=false"},
		{"example.com", "CNAME", "off", "--content", "--dry-run"},
	} {
		if err := a.runDNSProxy(args); err == nil || len(transport.requests) != 0 {
			t.Errorf("invalid proxy args %v: %v, %v", args, err, transport.requests)
		}
	}
	if err := a.runDNSProxy([]string{"example.com", "on"}); err == nil || !strings.Contains(err.Error(), "ineligible") {
		t.Fatalf("accepted an ineligible record: %v", err)
	}
	if err := a.runDNSUpdate([]string{"example.com", "CNAME", "--ttl=30"}); err == nil ||
		!strings.Contains(err.Error(), "Enterprise") || dnsAddMutationCount(transport.requests) != 0 {
		t.Fatalf("accepted a short TTL on a Pro zone: %v, %v", err, transport.requests)
	}
}
