package app

import (
	"net/url"
	"slices"
	"strings"
	"testing"
)

func TestDNSDeleteTXTContentTargetsOnlyExactNameTypeAndValue(t *testing.T) {
	pages := [][]map[string]any{
		{
			dnsDeleteSubdomainsRecord("case", "TXT", "example.com", "Verification token"),
			dnsDeleteSubdomainsRecord("prefix", "TXT", "example.com", "verification token suffix"),
			dnsDeleteSubdomainsRecord("spf", "TXT", "example.com", `"v=spf1 include:mail.example.net -all"`),
			dnsDeleteSubdomainsRecord("child", "TXT", "child.example.com", "verification token"),
			dnsDeleteSubdomainsRecord("different-type", "CAA", "example.com", "verification token"),
		},
		{
			dnsDeleteSubdomainsRecord("exact", "TXT", "example.com.", `"verification\032" "token"`),
		},
	}
	application, transport, output, diagnostics := newDNSDeleteSubdomainsTestApp(t, pages, strings.NewReader("yes\n"))
	args := []string{"rm", "EXAMPLE.COM.", "txt", "--content", "verification token", "--zone", dnsAddTestZoneID}
	if err := application.runDNS(args); err != nil {
		t.Fatalf("dns rm TXT --content: %v", err)
	}
	if got := transport.deletes; !slices.Equal(got, []string{"exact"}) {
		t.Fatalf("deleted IDs = %v, want [exact]", got)
	}
	if got := dnsDeleteSubdomainsListPages(t, transport.requests, "name.exact"); !slices.Equal(got, []int{1, 2}) {
		t.Fatalf("exact-name query pages = %v, want [1 2]", got)
	}
	for _, request := range transport.requests[:2] {
		parsed, err := url.Parse(request.url)
		if err != nil {
			t.Fatal(err)
		}
		if query := parsed.Query(); query.Get("name.exact") != "example.com" || query.Get("type") != "TXT" {
			t.Fatalf("unexpected DNS list filters: %v", query)
		}
	}
	for _, fragment := range []string{"id=exact", "Delete 1 DNS record?"} {
		if !strings.Contains(diagnostics.String(), fragment) {
			t.Errorf("confirmation missing %q: %s", fragment, diagnostics)
		}
	}
	if !strings.Contains(output.String(), "id=exact") || strings.Count(diagnostics.String(), "id=") != 1 {
		t.Fatalf("output = %q, confirmation = %q", output, diagnostics)
	}
}

func TestDNSDeleteTXTContentHandlesEmptyAndFlagLikeValues(t *testing.T) {
	for _, test := range []struct {
		name    string
		content []string
		stored  string
	}{
		{name: "empty", content: []string{"--content="}, stored: `""`},
		{name: "empty separate", content: []string{"--content", ""}, stored: `""`},
		{name: "yes", content: []string{"--content", "--yes"}, stored: `"--yes"`},
		{name: "help", content: []string{"--content", "--help"}, stored: `"--help"`},
	} {
		t.Run(test.name, func(t *testing.T) {
			missingValue := dnsDeleteSubdomainsRecord("missing-value", "TXT", "example.com", "")
			delete(missingValue, "content")
			pages := [][]map[string]any{{
				missingValue,
				dnsDeleteSubdomainsRecord("exact", "TXT", "example.com", test.stored),
			}}
			application, transport, _, diagnostics := newDNSDeleteSubdomainsTestApp(t, pages, strings.NewReader("yes\n"))
			args := append([]string{"dns", "delete", "example.com", "TXT", "--zone", dnsAddTestZoneID}, test.content...)
			if path, requested := commandHelpRequest(args); requested {
				t.Fatalf("content value was treated as help for %q", path)
			}
			if err := application.dispatch(args); err != nil {
				t.Fatalf("DNS delete: %v", err)
			}
			if got := transport.deletes; !slices.Equal(got, []string{"exact"}) {
				t.Fatalf("deleted IDs = %v, want [exact]", got)
			}
			if !strings.Contains(diagnostics.String(), "Delete 1 DNS record?") {
				t.Fatalf("expected confirmation: %s", diagnostics)
			}
		})
	}
}

func TestDNSDeleteContentRejectsInvalidSelectorsBeforeLookup(t *testing.T) {
	for _, test := range []struct {
		name string
		args []string
		want []string
	}{
		{name: "type omitted", args: []string{"example.com", "--content=token", "--yes"}, want: []string{"exactly one", "type"}},
		{name: "multiple owners", args: []string{"example.com", "other.example.com", "A", "--content=192.0.2.1"}, want: []string{"exactly one"}},
		{name: "subdomains", args: []string{"example.com", "TXT", "--content=token", "--include-subdomains"}, want: []string{"cannot be combined with --include-subdomains"}},
		{name: "duplicate content", args: []string{"example.com", "TXT", "--content=", "--content=token"}, want: []string{"may only be specified once"}},
		{name: "missing content value", args: []string{"example.com", "TXT", "--content"}, want: []string{"requires a value"}},
		{name: "priority without content", args: []string{"example.com", "MX", "--priority=10", "--yes"}, want: []string{"--priority", "--content"}},
		{name: "priority on wrong type", args: []string{"example.com", "A", "--content=192.0.2.1", "--priority=10", "--yes"}, want: []string{"--priority", "MX"}},
		{name: "negative priority", args: []string{"example.com", "MX", "--content=mail.example.com", "--priority", "-1"}, want: []string{"--priority", "65535"}},
		{name: "overflow priority", args: []string{"example.com", "MX", "--content=mail.example.com", "--priority=65536"}, want: []string{"--priority", "65535"}},
		{name: "duplicate priority", args: []string{"example.com", "MX", "--content=mail.example.com", "--priority=0", "--priority=10"}, want: []string{"--priority", "may only be specified once"}},
		{name: "missing priority value", args: []string{"example.com", "MX", "--content=mail.example.com", "--priority"}, want: []string{"--priority", "requires a value"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			application, transport, _, _ := newDNSDeleteSubdomainsTestApp(t, nil, dnsPanicReader{})
			err := application.runDNSDelete(test.args)
			for _, fragment := range test.want {
				if err == nil || !strings.Contains(strings.ToLower(err.Error()), strings.ToLower(fragment)) {
					t.Fatalf("DNS delete error = %v, want %q", err, fragment)
				}
			}
			if len(transport.requests) != 0 {
				t.Fatalf("unexpected DNS requests: %v", transport.requests)
			}
		})
	}
}

func TestDNSDeleteContentMatchesOtherTypesWithoutPicker(t *testing.T) {
	const owner = "example.com"
	for _, test := range []struct {
		recordType string
		input      string
		stored     string
		unrelated  string
	}{
		{recordType: "A", input: "192.0.2.10", stored: "192.0.2.10", unrelated: "192.0.2.100"},
		{recordType: "AAAA", input: "2001:0DB8:0000:0000:0000:0000:0000:1", stored: "2001:db8::1", unrelated: "2001:db8::10"},
		{recordType: "CNAME", input: "ORIGIN.example.net.", stored: "origin.example.net", unrelated: "origin.example.net.example.com"},
		{recordType: "NS", input: "NS1.example.net.", stored: "ns1.example.net", unrelated: "ns2.example.net"},
	} {
		t.Run(test.recordType, func(t *testing.T) {
			pages := [][]map[string]any{{
				dnsDeleteSubdomainsRecord("other-content", test.recordType, owner, test.unrelated),
				dnsDeleteSubdomainsRecord("other-name", test.recordType, "child."+owner, test.stored),
				dnsDeleteSubdomainsRecord("other-type", "TXT", owner, test.stored),
				dnsDeleteSubdomainsRecord("exact", test.recordType, owner, test.stored),
			}}
			application, transport, _, diagnostics := newDNSDeleteSubdomainsTestApp(t, pages, dnsPanicReader{})
			args := []string{"delete", owner, test.recordType, "--content", test.input, "--yes", "--zone", dnsAddTestZoneID}
			if err := application.runDNS(args); err != nil {
				t.Fatalf("dns delete %s --content: %v", test.recordType, err)
			}
			if got := transport.deletes; !slices.Equal(got, []string{"exact"}) || diagnostics.Len() != 0 {
				t.Fatalf("deleted IDs = %v, diagnostics = %q", got, diagnostics)
			}
		})
	}
}

func TestDNSDeleteCAAContentMatchesStructuredRecord(t *testing.T) {
	const owner = "example.com"
	selected := dnsDeleteSubdomainsRecord("issue", "CAA", owner, "")
	delete(selected, "content")
	selected["data"] = map[string]any{"flags": 0, "tag": "issue", "value": "letsencrypt.org"}
	unrelated := dnsDeleteSubdomainsRecord("issuewild", "CAA", owner, `0 issuewild "letsencrypt.org"`)
	application, transport, _, _ := newDNSDeleteSubdomainsTestApp(t, [][]map[string]any{{selected, unrelated}}, dnsPanicReader{})
	args := []string{"delete", owner, "CAA", "--content", `0 issue "letsencrypt.org"`, "--yes", "--zone", dnsAddTestZoneID}
	if err := application.runDNS(args); err != nil || !slices.Equal(transport.deletes, []string{"issue"}) {
		t.Fatalf("dns delete CAA error = %v, deleted IDs = %v", err, transport.deletes)
	}
}

func TestDNSDeleteMXContentAndPriority(t *testing.T) {
	const owner = "example.com"
	const target = "mail.example.net"
	primary := dnsDeleteSubdomainsRecord("primary", "MX", owner, "")
	delete(primary, "content")
	primary["priority"] = 40
	primary["data"] = map[string]any{"priority": 0, "target": target}
	secondary := dnsDeleteSubdomainsRecord("secondary", "MX", owner, "MAIL.example.net.")
	secondary["priority"] = 65535
	otherTarget := dnsDeleteSubdomainsRecord("different-target", "MX", owner, "backup.example.net")
	otherTarget["priority"] = 0
	pages := [][]map[string]any{{primary, otherTarget}, {secondary}}

	for _, test := range []struct {
		name      string
		content   string
		priority  []string
		wantID    string
		wantError string
	}{
		{name: "structured zero", content: "MAIL.EXAMPLE.NET.", priority: []string{"--priority", "0"}, wantID: "primary"},
		{name: "top level maximum", content: target, priority: []string{"--priority=65535"}, wantID: "secondary"},
		{name: "unique target without priority", content: "backup.example.net", wantID: "different-target"},
		{name: "ambiguous target without priority", content: target, wantError: "multiple"},
		{name: "priority matches neither record", content: target, priority: []string{"--priority=42"}, wantError: "No MX record"},
		{name: "structured priority takes precedence", content: target, priority: []string{"--priority=40"}, wantError: "No MX record"},
	} {
		t.Run(test.name, func(t *testing.T) {
			application, transport, _, diagnostics := newDNSDeleteSubdomainsTestApp(t, pages, dnsPanicReader{})
			args := append([]string{"rm", owner, "mx", "--zone", dnsAddTestZoneID, "--yes"}, test.priority...)
			args = append(args, "--content", test.content)
			err := application.runDNS(args)
			if test.wantError != "" {
				if err == nil || !strings.Contains(strings.ToLower(err.Error()), strings.ToLower(test.wantError)) {
					t.Fatalf("dns rm MX error = %v, want %q", err, test.wantError)
				}
				if len(transport.deletes) != 0 {
					t.Fatalf("deleted IDs on selection error = %v", transport.deletes)
				}
			} else if err != nil || !slices.Equal(transport.deletes, []string{test.wantID}) || diagnostics.Len() != 0 {
				t.Fatalf("dns rm MX error = %v, deleted IDs = %v, diagnostics = %q", err, transport.deletes, diagnostics)
			}
			if got := dnsDeleteSubdomainsListPages(t, transport.requests, "name.exact"); !slices.Equal(got, []int{1, 2}) {
				t.Fatalf("exact-name query pages = %v, want [1 2]", got)
			}
		})
	}
}

func TestDNSDeleteMXContentKeepsFinalConfirmation(t *testing.T) {
	selected := dnsDeleteSubdomainsRecord("selected", "MX", "example.com", "mail.example.net")
	selected["priority"] = 0
	other := dnsDeleteSubdomainsRecord("other-priority", "MX", "example.com", "mail.example.net")
	other["priority"] = 20
	application, transport, _, diagnostics := newDNSDeleteSubdomainsTestApp(t, [][]map[string]any{{selected, other}}, strings.NewReader("n\n"))
	args := []string{"delete", "example.com", "MX", "--zone", dnsAddTestZoneID, "--content", "mail.example.net", "--priority=0"}
	if err := application.runDNS(args); err == nil || !strings.Contains(err.Error(), "Cancelled") {
		t.Fatalf("dns delete MX error = %v, want cancellation", err)
	}
	if len(transport.deletes) != 0 || !strings.Contains(diagnostics.String(), "priority=0") ||
		!strings.Contains(diagnostics.String(), "Delete 1 DNS record?") || strings.Contains(diagnostics.String(), "id=other-priority") {
		t.Fatalf("deleted IDs = %v, confirmation = %q", transport.deletes, diagnostics)
	}
}

func TestDNSDeleteTXTContentNoMatchLeavesOtherTXTRecords(t *testing.T) {
	pages := [][]map[string]any{{dnsDeleteSubdomainsRecord("unrelated", "TXT", "example.com", "verification")}}
	application, transport, _, _ := newDNSDeleteSubdomainsTestApp(t, pages, dnsPanicReader{})
	args := []string{"example.com", "TXT", "--zone", dnsAddTestZoneID, "--content=verify", "--yes"}
	if err := application.runDNSDelete(args); err == nil || !strings.Contains(err.Error(), "No TXT record with matching content") {
		t.Fatalf("DNS delete error = %v, want no matching content", err)
	}
	if len(transport.deletes) != 0 {
		t.Fatalf("deleted unrelated IDs: %v", transport.deletes)
	}
}
