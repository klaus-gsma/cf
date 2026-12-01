package app

import (
	"net/http"
	"strings"
	"testing"
)

func TestDNSImportRejectsIdenticalAddressRecordsWithMixedProxyIntentBeforeDeduplication(t *testing.T) {
	path := writeDNSImportTestFile(t, strings.Join([]string{
		"www.example.com. A 192.0.2.10 ; --proxy",
		"www.example.com. A 192.0.2.10 ; --no-proxy",
	}, "\n")+"\n")

	tests := []struct {
		name  string
		flags []string
	}{
		{name: "interactive"},
		{name: "rrset", flags: []string{"--rrset", "--yes"}},
		{name: "force", flags: []string{"--force", "--yes"}},
		{name: "replace rrset", flags: []string{"--replace-rrset", "--yes"}},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			application, transport, output, warnings := newDNSImportTestApp(t, nil, nil)

			err := application.runDNSImport(dnsImportTestArgs(path, test.flags...))
			if err == nil || !strings.Contains(strings.ToLower(err.Error()), "mixed proxy intent") {
				t.Fatalf("error = %v, want mixed proxy-intent error before deduplication", err)
			}
			if !strings.Contains(err.Error(), "lines 1 and 2") {
				t.Fatalf("error = %q, want both conflicting source lines", err)
			}
			if len(transport.requests) != 0 {
				t.Fatalf("mixed proxy intent made requests before failing: %#v", transport.requests)
			}
			if output.Len() != 0 || warnings.Len() != 0 {
				t.Fatalf("mixed proxy intent produced output before failing: stdout=%q stderr=%q", output.String(), warnings.String())
			}
		})
	}
}

func TestDNSImportInteractiveCanReplaceProxiedAddressRRSetWithDNSOnly(t *testing.T) {
	existing := dnsImportExistingRecord("existing-a", "A", "www.example.com", "192.0.2.1")
	existing["proxied"] = true
	path := writeDNSImportTestFile(t, "www.example.com. A 192.0.2.10 ; --no-proxy\n")
	application, transport, _, prompts := newDNSImportTestApp(t, []map[string]any{existing}, strings.NewReader("r\ny\n"))

	if err := application.runDNSImport(dnsImportTestArgs(path)); err != nil {
		t.Fatalf("dns import: %v", err)
	}
	if got := dnsImportRequestCount(transport.requests, http.MethodGet); got != 1 {
		t.Fatalf("DNS record GET count = %d, want 1; requests = %#v", got, transport.requests)
	}
	batch := dnsImportBatchRequest(t, transport.requests)
	deletes := batchItems(batch.body, "deletes")
	if len(deletes) != 1 || stringValue(deletes[0].(map[string]any)["id"]) != "existing-a" {
		t.Fatalf("batch deletes = %#v, want only existing-a", deletes)
	}
	posts := dnsImportPostedRecords(t, batch)
	if len(posts) != 1 || stringValue(posts[0]["type"]) != "A" || stringValue(posts[0]["content"]) != "192.0.2.10" || posts[0]["proxied"] != false {
		t.Fatalf("batch posts = %#v, want one DNS-only replacement A record", posts)
	}
	prompt := prompts.String()
	if !strings.Contains(prompt, "[r]eplace") || !strings.Contains(prompt, "Apply 1 create(s) and 1 delete(s)") {
		t.Fatalf("replacement prompt = %q, want replace choice and final batch confirmation", prompt)
	}
}
