package app

import (
	"io"
	"strings"
	"testing"
)

func TestDNSWriteDirectMXExchange(t *testing.T) {
	for _, action := range []string{"add", "set"} {
		for _, syntax := range []string{"MX", "IN MX", "3600 IN MX"} {
			for _, tc := range []struct{ priority, exchange, want string }{
				{"0", "@", ""}, {"0", "@.", ""}, {"10", "@", ""}, {"10", ".", ""},
				{"0", ".", "."}, {"0", dnsSetMXExchange, dnsSetMXExchange},
				{"0", dnsSetMXExchange + ".", dnsSetMXExchange},
			} {
				args := append([]string{action, dnsSetMXOwner}, strings.Fields(syntax)...)
				args = append(args, tc.priority, tc.exchange)
				t.Run(strings.Join(args, " "), func(t *testing.T) {
					app, transport, _, _ := newDNSAddTestApp(t, nil, dnsPanicReader{})
					err := app.runDNS(append(args, "--zone", dnsAddTestZoneID))
					if tc.want == "" {
						if err == nil || len(transport.requests) != 0 {
							t.Fatalf("expected refusal before lookup, got %v and %v", err, transport.requests)
						}
						return
					}
					if err != nil || dnsAddMutationCount(transport.requests) != 1 {
						t.Fatalf("expected one create, got %v and %v", err, transport.requests)
					}
					body := transport.requests[len(transport.requests)-1].body
					if body["content"] != tc.want || stringValue(body["priority"]) != tc.priority {
						t.Fatalf("unexpected MX body %v", body)
					}
				})
			}
		}
	}
}

func TestDNSAddNullMXMustStandAlone(t *testing.T) {
	for _, targets := range [][2]string{{".", "mx.example.net"}, {"mx.example.net", "."}} {
		existing := map[string]any{"id": "old", "type": "MX", "name": "example.com", "content": targets[0], "priority": 0}
		app, transport, _, _ := newDNSAddTestApp(t, []map[string]any{existing}, dnsPanicReader{})
		err := app.runDNS([]string{"add", "example.com", "MX", "0", targets[1], "--force", "--zone", dnsAddTestZoneID})
		if err == nil || !strings.Contains(err.Error(), "null MX") || dnsAddMutationCount(transport.requests) != 0 {
			t.Fatalf("targets %v: %v, requests %v", targets, err, transport.requests)
		}
	}
}

func TestDNSAddPreservesSingleSPFPolicy(t *testing.T) {
	verification := dnsDeleteSubdomainsRecord("check", "TXT", "example.com", "site-verification=token")
	policy := dnsDeleteSubdomainsRecord("policy", "TXT", "example.com", `"V=sp" "f1 include:mail.example.net -all"`)
	for _, flags := range [][]string{nil, {"--force"}, {"--rrset"}, {"--dry-run"}} {
		app, transport, _, _ := newDNSAddTestApp(t, []map[string]any{verification, policy}, dnsPanicReader{})
		err := app.runDNSWrite("add", dnsAddArgs("example.com", "TXT", `"v=spf1 " "mx -all"`, flags...))
		if err == nil || !strings.Contains(err.Error(), "cf dns spf add") || dnsAddMutationCount(transport.requests) != 0 {
			t.Fatalf("flags %v: %v, requests %v", flags, err, transport.requests)
		}
	}
	for _, tc := range []struct {
		existing map[string]any
		content  string
	}{
		{verification, "v=spf1 mx -all"}, {policy, "site-verification=token"}, {policy, "v=spf10 other"},
	} {
		app, transport, _, _ := newDNSAddTestApp(t, []map[string]any{tc.existing}, dnsPanicReader{})
		if err := app.runDNSWrite("add", dnsAddArgs("example.com", "TXT", tc.content)); err != nil || dnsAddMutationCount(transport.requests) != 1 {
			t.Fatalf("adding %q: %v, requests %v", tc.content, err, transport.requests)
		}
	}
}

func TestDNSSetSurvivingAddresses(t *testing.T) {
	const name = "www.example.com"
	for _, pair := range [][4]string{{"A", "192.0.2.10", "AAAA", "2001:db8::1"}, {"AAAA", "2001:db8::1", "A", "192.0.2.10"}} {
		for _, tc := range []struct {
			name            string
			proxied         bool
			flags           []string
			answer          string
			wantError, warn bool
			writes          int
		}{
			{"impossible", true, []string{"--proxied", "false"}, "", true, false, 0},
			{"impossible preview", true, []string{"--proxied=false", "--dry-run"}, "", true, false, 0},
			{"decline", false, nil, "n\n", true, true, 0},
			{"confirm", false, nil, "y\n", false, true, 1},
			{"explicit", false, []string{"--proxied=true"}, "", false, true, 1},
			{"preview", false, []string{"--dry-run"}, "", false, true, 0},
			{"unchanged", true, nil, "", false, false, 1},
		} {
			t.Run(pair[0]+"/"+tc.name, func(t *testing.T) {
				var input io.Reader = dnsPanicReader{}
				if tc.answer != "" {
					input = strings.NewReader(tc.answer)
				}
				sibling := dnsDeleteSubdomainsRecord("sibling", pair[2], name, pair[3])
				sibling["proxied"] = tc.proxied
				app, transport, out, warnings := newDNSAddTestApp(t, []map[string]any{sibling}, input)
				err := app.runDNSWrite("set", dnsAddArgs(name, pair[0], pair[1], tc.flags...))
				if (err != nil) != tc.wantError || dnsAddMutationCount(transport.requests) != tc.writes ||
					strings.Contains(warnings.String(), pair[3]) != tc.warn || strings.Contains(transport.requests[0].url, "&type=") {
					t.Fatalf("error %v, warnings %s, requests %v", err, warnings, transport.requests)
				}
				if tc.name == "preview" && !strings.Contains(out.String(), "would create") {
					t.Fatal(out.String())
				}
			})
		}
		old := dnsDeleteSubdomainsRecord("old", pair[0], name, pair[1])
		old["proxied"] = true
		app, transport, _, _ := newDNSAddTestApp(t, []map[string]any{old}, dnsPanicReader{})
		if err := app.runDNSWrite("set", dnsAddArgs(name, pair[0], pair[1], "--proxied", "false")); err != nil || dnsAddMutationCount(transport.requests) != 1 || transport.requests[len(transport.requests)-1].body["proxied"] != false {
			t.Fatalf("replacing the only proxied record: %v, %v", err, transport.requests)
		}
	}
}

func TestDNSSetRejectsAddressAndCNAMEConflicts(t *testing.T) {
	for _, pair := range [][4]string{{"CNAME", "www.example.net", "A", "192.0.2.1"}, {"AAAA", "2001:db8::1", "CNAME", "www.example.net"}} {
		record := dnsDeleteSubdomainsRecord("existing", pair[2], "example.com", pair[3])
		app, transport, _, _ := newDNSAddTestApp(t, []map[string]any{record}, dnsPanicReader{})
		err := app.runDNSWrite("set", dnsAddArgs("example.com", pair[0], pair[1]))
		if err == nil || !strings.Contains(err.Error(), "incompatible") || dnsAddMutationCount(transport.requests) != 0 {
			t.Fatalf("setting %v: %v, %v", pair, err, transport.requests)
		}
	}
}

func TestDNSWriteRejectsMalformedInputBeforeLookup(t *testing.T) {
	for _, action := range []string{"add", "set"} {
		for _, args := range [][]string{
			{"TXT", "--dry-run"}, {"TXT", "value", "--comment", "--dry-run"}, {"TXT", "value", "--tag", "--dry-run"},
			{"TXT", "value", "--zone", ""}, {"TXT", "value", "--zone", "--dry-run"}, {"A", "::1"}, {"AAAA", "192.0.2.1"},
			{"AAAA", "fe80::1%en0"}, {"CNAME", "bad target"}, {"3600", "IN", "MX", "0", "--dry-run"},
		} {
			app, transport, _, _ := newDNSAddTestApp(t, nil, dnsPanicReader{})
			if err := app.runDNS(append([]string{action, "example.com"}, args...)); err == nil || len(transport.requests) != 0 {
				t.Fatalf("%s %v: %v, %v", action, args, err, transport.requests)
			}
		}
	}
}

func TestDNSWritePreviewUsesProposedPayload(t *testing.T) {
	for _, tc := range []struct {
		action, want string
		existing     bool
	}{
		{"add", "would create", false}, {"add", "would create", true}, {"set", "would create", false}, {"set", "would update", true},
	} {
		var records []map[string]any
		if tc.existing {
			records = append(records, dnsDeleteSubdomainsRecord("stored", "MX", "example.com", "10 mx.old.net"))
		}
		app, transport, out, _ := newDNSAddTestApp(t, records, dnsPanicReader{})
		err := app.runDNS([]string{tc.action, "example.com", "3600", "IN", "MX", "0", "mx.example.net.", "--zone=" + dnsAddTestZoneID, "--comment=--dry-run", "--tag", "team:mail", "--dry-run"})
		if err != nil || dnsAddMutationCount(transport.requests) != 0 {
			t.Fatalf("%v: %v, %v", tc, err, transport.requests)
		}
		for _, fragment := range []string{tc.want, "priority=0 mx.example.net", "ttl=3600", "comment=--dry-run", "ada@example.com", "tags=team:mail", "zone=" + dnsAddTestZoneID} {
			if !strings.Contains(out.String(), fragment) {
				t.Fatalf("%v expected %q in %q", tc, fragment, out.String())
			}
		}
		updated := tc.existing && tc.action == "set"
		if strings.Contains(out.String(), "id=stored") != updated || strings.Contains(out.String(), "previous=priority=10 mx.old.net") != updated {
			t.Fatal(out.String())
		}
	}
}

func TestDNSDeleteRejectsEmptyPositionalsBeforeLookup(t *testing.T) {
	for _, args := range [][]string{
		{"example.com", ""}, {"example.com", " \t "}, {"example.com", "", "--include-subdomains"},
		{"a.example.com", "b.example.com", ""}, {"", "example.com", "A"}, {"example.com", " ", "AAAA"},
		{"example.com", "TXT", "--content", "--dry-run"}, {"example.com", "--zone="},
	} {
		app, transport, _, _ := newDNSDeleteSubdomainsTestApp(t, nil, dnsPanicReader{})
		if err := app.runDNSDelete(append(args, "--yes")); err == nil || len(transport.requests) != 0 {
			t.Fatalf("%q: %v, %v", args, err, transport.requests)
		}
	}
}

func TestDNSDeleteDryRunHonorsSelectors(t *testing.T) {
	pages := [][]map[string]any{
		{dnsDeleteSubdomainsRecord("primary", "MX", "example.com", "0 mx.example.net"), dnsDeleteSubdomainsRecord("literal", "TXT", "example.com", "--dry-run")},
		{dnsDeleteSubdomainsRecord("secondary", "MX", "example.com", "20 mx.example.net")},
	}
	for _, tc := range []struct {
		args []string
		ids  []string
	}{
		{nil, []string{"primary", "secondary", "literal"}},
		{[]string{"MX"}, []string{"primary", "secondary"}},
		{[]string{"MX", "--content", "mx.example.net", "--priority", "0", "--yes"}, []string{"primary"}},
		{[]string{"MX", "--content", "mx.example.net"}, nil},
		{[]string{"TXT", "--content=--dry-run"}, []string{"literal"}},
	} {
		app, transport, out, _ := newDNSDeleteSubdomainsTestApp(t, pages, dnsPanicReader{})
		args := append([]string{"example.com"}, tc.args...)
		err := app.runDNSDelete(append(args, "--dry-run", "--zone", dnsAddTestZoneID))
		if (err != nil) != (tc.ids == nil) || len(transport.deletes) != 0 || strings.Count(out.String(), "would delete") != len(tc.ids) {
			t.Fatalf("%q: %v, %q, deletes %v", args, err, out.String(), transport.deletes)
		}
		for _, id := range tc.ids {
			if !strings.Contains(out.String(), "id="+id) {
				t.Fatalf("missing %s in %s", id, out.String())
			}
		}
	}
}

func TestDNSDeleteBulkDisplaysStructuredRecord(t *testing.T) {
	record := map[string]any{"id": "srv", "type": "SRV", "name": "example.com", "data": map[string]any{"priority": 0, "weight": 5, "port": 443, "target": "service.example.net"}}
	app, transport, out, _ := newDNSDeleteSubdomainsTestApp(t, [][]map[string]any{{record}}, dnsPanicReader{})
	if err := app.runDNSDelete(dnsDeleteSubdomainsArgs("example.com", "--yes")); err != nil || len(transport.deletes) != 1 || !strings.Contains(out.String(), "0 5 443 service.example.net") {
		t.Fatalf("got %v, %v, %q", err, transport.deletes, out.String())
	}
}
