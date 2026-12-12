package app

import (
	"slices"
	"strings"
	"testing"
)

func TestDNSWriteRequiresContentBeforeOptions(t *testing.T) {
	for _, action := range []string{"add", "set"} {
		for _, syntax := range []string{"TXT", "IN TXT", "3600 IN TXT"} {
			for _, tail := range [][]string{
				nil, {""}, {"  "}, {"-n", "--zone", dnsAddTestZoneID},
				{"--zone=example.net"}, {"--comment=note"}, {"--force"}, {"--"},
			} {
				args := append([]string{action, "example.com"}, strings.Fields(syntax)...)
				args = append(args, tail...)
				app, transport, _, _ := newDNSAddTestApp(t, nil, dnsPanicReader{})
				app.env.values["CF_ZONE_ID"] = dnsAddTestZoneID
				if err := app.runDNS(args); err == nil || len(transport.requests) != 0 {
					t.Fatalf("dns %q: error %v, requests %v", args, err, transport.requests)
				}
			}
		}
	}
}

func TestDNSWriteMissingOptionValueBeforeIO(t *testing.T) {
	for _, prefix := range [][]string{
		{"add", "example.com", "TXT", "text"},
		{"set", "example.com", "TXT", "text"},
		{"import", "-", "--yes"},
		{"caa", "add", "example.com", "--bundle", "aws"},
	} {
		for _, tail := range [][]string{
			{"--comment", "--zone=example.net"}, {"--tag", "-n"}, {"--tags", "--force"},
			{"--zone", "--tag=env:test"}, {"--comment", ""}, {"--tag="}, {"--tags", "  "},
		} {
			args := append(slices.Clone(prefix), tail...)
			app, transport, _, _ := newDNSAddTestApp(t, nil, dnsPanicReader{})
			app.env.values["CF_ZONE_ID"] = dnsAddTestZoneID
			err := app.runDNS(args)
			flag, _, _ := strings.Cut(tail[0], "=")
			if err == nil || !strings.Contains(err.Error(), flag+" requires") || len(transport.requests) != 0 {
				t.Fatalf("dns %q: error %v, requests %v", args, err, transport.requests)
			}
		}
	}
}

func TestDNSCAAMissingValueBeforeShortFlag(t *testing.T) {
	for _, args := range [][]string{
		{"add", "example.com", "CAA", "0", "issue", "-n"},
		{"set", "example.com", "3600", "IN", "CAA", "0", "issue", "-n"},
		{"caa", "add", "example.com", "0", "issue", "-n"},
	} {
		app, transport, _, _ := newDNSAddTestApp(t, nil, dnsPanicReader{})
		if err := app.runDNS(args); err == nil || len(transport.requests) != 0 {
			t.Fatalf("dns %q: error %v, requests %v", args, err, transport.requests)
		}
	}
}

func TestDNSWritePreservesQuotedTXTAndInlineOptions(t *testing.T) {
	for _, action := range []string{"add", "set"} {
		for _, content := range []string{`"-n"`, `"--zone=example.net"`, `"--dry-" "run"`} {
			app, transport, _, _ := newDNSAddTestApp(t, nil, dnsPanicReader{})
			err := app.runDNS([]string{action, "example.com", "TXT", content, "--zone", dnsAddTestZoneID, "--comment=--dry-run", "--tag=-n"})
			if err != nil || dnsAddMutationCount(transport.requests) != 1 {
				t.Fatalf("%s %q: error %v, requests %v", action, content, err, transport.requests)
			}
			body := transport.requests[len(transport.requests)-1].body
			if body["content"] != content || !strings.HasPrefix(stringValue(body["comment"]), "--dry-run") || dnsTags(body) != "-n" {
				t.Fatalf("unexpected DNS body: %v", body)
			}
		}
	}
}
