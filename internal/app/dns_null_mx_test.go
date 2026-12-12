package app

import (
	"net/http"
	"strings"
	"testing"
)

func TestDNSImportRejectsInvalidNullMXBeforeLookup(t *testing.T) {
	const null = "example.com. MX 0 .\n"
	const regular = "example.com. MX 0 mail.example.net.\n"
	for _, input := range []string{
		"example.com. MX 10 .\n",
		"example.com. MX 0 ..\n",
		null + regular,
		regular + null,
	} {
		path := writeDNSImportTestFile(t, input)
		for _, mode := range []string{"--force", "--rrset", "--replace-rrset"} {
			app, transport, _, _ := newDNSImportTestApp(t, nil, dnsPanicReader{})
			err := app.runDNSImport(dnsImportTestArgs(path, mode, "--yes"))
			if err == nil || !strings.Contains(err.Error(), "MX") || len(transport.requests) != 0 {
				t.Fatalf("input %q, %s: error %v, requests %v", input, mode, err, transport.requests)
			}
		}
	}
}

func TestDNSImportNullMXConflictWithExistingRecords(t *testing.T) {
	for _, tc := range []struct {
		existing map[string]any
		exchange string
	}{
		{map[string]any{"content": "0 ."}, "mail.example.net"},
		{map[string]any{"data": map[string]any{"target": ".", "priority": 0}}, "mail.example.net"},
		{map[string]any{"content": "mail.example.net", "priority": 0}, "."},
	} {
		tc.existing["id"], tc.existing["name"], tc.existing["type"] = "old", "example.com", "MX"
		path := writeDNSImportTestFile(t, "example.com. 3600 IN MX 0 "+strings.TrimSuffix(tc.exchange, ".")+".\n")
		for _, mode := range []string{"--rrset", "--force", "--replace-rrset", "interactive"} {
			app, transport, _, stderr := newDNSImportTestApp(t, []map[string]any{tc.existing}, strings.NewReader("a\ns\n"))
			args := dnsImportTestArgs(path, "--yes")
			if mode != "interactive" {
				args = append(args, mode)
			}
			err := app.runDNSImport(args)
			if (err != nil) != (mode == "--rrset") {
				t.Fatalf("existing %v, %s: unexpected error %v", tc.existing, mode, err)
			}
			if mode == "interactive" && !strings.Contains(stderr.String(), "add is not valid") {
				t.Fatalf("conflicting MX addition was offered: %s", stderr)
			}
			if mode != "--replace-rrset" {
				if dnsImportRequestCount(transport.requests, http.MethodPost) != 0 {
					t.Fatalf("existing %v, %s made a write: %v", tc.existing, mode, transport.requests)
				}
				continue
			}
			batch := dnsImportBatchRequest(t, transport.requests)
			deletes := batchItems(batch.body, "deletes")
			posts := dnsImportPostedRecords(t, batch)
			if len(deletes) != 1 || deletes[0].(map[string]any)["id"] != "old" ||
				len(posts) != 1 || posts[0]["content"] != tc.exchange || stringValue(posts[0]["priority"]) != "0" {
				t.Fatalf("unexpected replacement: %v", batch.body)
			}
		}
	}
}

func TestDNSImportNullMXIsScopedToOwnerAndRecognizesDuplicates(t *testing.T) {
	path := writeDNSImportTestFile(t, "example.com. MX 0 .\nother.example.com. MX 0 mx.example.net.\nother.example.com. MX 10 backup.example.net.\n")
	existing := dnsImportExistingRecord("old", "MX", "example.com", "0 .")
	app, transport, _, _ := newDNSImportTestApp(t, []map[string]any{existing}, dnsPanicReader{})
	if err := app.runDNSImport(dnsImportTestArgs(path, "--force", "--yes")); err != nil {
		t.Fatal(err)
	}
	batch := dnsImportBatchRequest(t, transport.requests)
	posts := dnsImportPostedRecords(t, batch)
	if len(batchItems(batch.body, "deletes")) != 0 || len(posts) != 2 ||
		posts[0]["content"] != "mx.example.net" || posts[1]["content"] != "backup.example.net" {
		t.Fatalf("unexpected batch: %v", batch.body)
	}
}

func TestDNSMalformedRootTargetCannotSelectNullMX(t *testing.T) {
	app, transport, _, _ := newDNSDeleteSubdomainsTestApp(t, nil, dnsPanicReader{})
	err := app.runDNSDelete([]string{"example.com", "MX", "--content", "..", "--priority", "0", "--yes"})
	if err == nil || !strings.Contains(err.Error(), "empty label") || len(transport.requests) != 0 {
		t.Fatalf("error %v, requests %v", err, transport.requests)
	}
}
