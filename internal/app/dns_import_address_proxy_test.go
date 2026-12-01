package app

import (
	"net/http"
	"strings"
	"testing"
)

func dnsImportAddressProxyExistingRecord(id, recordType, name, content string, proxied bool) map[string]any {
	record := dnsImportExistingRecord(id, recordType, name, content)
	record["proxied"] = proxied
	return record
}

func TestDNSImportRejectsMixedIncomingAddressProxyIntentBeforeRecordLookup(t *testing.T) {
	path := writeDNSImportTestFile(t, strings.Join([]string{
		"www.example.com. A 192.0.2.10 ; --proxy",
		"www.example.com. AAAA 2001:db8::10 ; --no-proxy",
	}, "\n")+"\n")
	application, transport, _, _ := newDNSImportTestApp(t, nil, nil)

	err := application.runDNSImport(dnsImportTestArgs(path, "--yes"))
	if err == nil || !strings.Contains(strings.ToLower(err.Error()), "prox") {
		t.Fatalf("error = %v, want mixed address proxy-intent error", err)
	}
	if got := dnsImportRequestCount(transport.requests, http.MethodGet); got != 0 {
		t.Fatalf("mixed proxy intent made %d DNS-record GET(s), want 0; requests = %#v", got, transport.requests)
	}
	if got := dnsImportRequestCount(transport.requests, http.MethodPost); got != 0 {
		t.Fatalf("mixed proxy intent made %d mutation(s), want 0; requests = %#v", got, transport.requests)
	}
}

func TestDNSImportAddingProxiedAddressToDNSOnlyOwner(t *testing.T) {
	existing := []map[string]any{
		dnsImportAddressProxyExistingRecord("existing-a", "A", "www.example.com", "192.0.2.10", false),
	}
	path := writeDNSImportTestFile(t, "www.example.com. AAAA 2001:db8::10\n")

	t.Run("interactive confirms owner-wide proxy effect", func(t *testing.T) {
		application, transport, _, errors := newDNSImportTestApp(t, existing, strings.NewReader("a\ny\n"))

		if err := application.runDNSImport(dnsImportTestArgs(path)); err != nil {
			t.Fatalf("dns import: %v", err)
		}
		batch := dnsImportBatchRequest(t, transport.requests)
		posts := dnsImportPostedRecords(t, batch)
		if len(posts) != 1 || stringValue(posts[0]["type"]) != "AAAA" || posts[0]["proxied"] != true {
			t.Fatalf("batch posts = %#v, want one proxied AAAA record", posts)
		}
		if len(batchItems(batch.body, "deletes")) != 0 {
			t.Fatalf("interactive add unexpectedly deleted existing addresses: %#v", batch.body)
		}
		prompt := strings.ToLower(errors.String())
		if !strings.Contains(prompt, "192.0.2.10") || !strings.Contains(prompt, "prox") || !strings.Contains(prompt, "[a]dd") {
			t.Fatalf("prompt does not explain the owner-wide proxy effect: %q", errors.String())
		}
	})

	t.Run("force warns and proceeds", func(t *testing.T) {
		application, transport, _, errors := newDNSImportTestApp(t, existing, nil)

		if err := application.runDNSImport(dnsImportTestArgs(path, "--force", "--yes")); err != nil {
			t.Fatalf("dns import: %v", err)
		}
		posts := dnsImportPostedRecords(t, dnsImportBatchRequest(t, transport.requests))
		if len(posts) != 1 || stringValue(posts[0]["type"]) != "AAAA" || posts[0]["proxied"] != true {
			t.Fatalf("batch posts = %#v, want one proxied AAAA record", posts)
		}
		warning := strings.ToLower(errors.String())
		if !strings.Contains(warning, "warning") || !strings.Contains(warning, "prox") {
			t.Fatalf("force warning does not explain the owner-wide proxy effect: %q", errors.String())
		}
	})

	t.Run("rrset aborts", func(t *testing.T) {
		rrsetPath := writeDNSImportTestFile(t, strings.Join([]string{
			"safe.example.com. A 192.0.2.20",
			"www.example.com. AAAA 2001:db8::10",
		}, "\n")+"\n")
		application, transport, _, _ := newDNSImportTestApp(t, existing, nil)

		err := application.runDNSImport(dnsImportTestArgs(rrsetPath, "--rrset", "--yes"))
		if err == nil || !strings.Contains(strings.ToLower(err.Error()), "prox") {
			t.Fatalf("error = %v, want owner-wide proxy conflict", err)
		}
		if got := dnsImportRequestCount(transport.requests, http.MethodPost); got != 0 {
			t.Fatalf("--rrset proxy conflict made %d mutation(s), want 0; requests = %#v", got, transport.requests)
		}
	})
}

func TestDNSImportAddingDNSOnlyAddressToProxiedOwner(t *testing.T) {
	existing := []map[string]any{
		dnsImportAddressProxyExistingRecord("existing-aaaa", "AAAA", "www.example.com", "2001:db8::10", true),
	}
	path := writeDNSImportTestFile(t, "www.example.com. A 192.0.2.10 ; --no-proxy\n")

	t.Run("interactive can explicitly add as proxied", func(t *testing.T) {
		application, transport, _, errors := newDNSImportTestApp(t, existing, strings.NewReader("p\ny\n"))

		if err := application.runDNSImport(dnsImportTestArgs(path)); err != nil {
			t.Fatalf("dns import: %v", err)
		}
		batch := dnsImportBatchRequest(t, transport.requests)
		posts := dnsImportPostedRecords(t, batch)
		if len(posts) != 1 || stringValue(posts[0]["type"]) != "A" || posts[0]["proxied"] != true {
			t.Fatalf("batch posts = %#v, want requested A record promoted to proxied", posts)
		}
		if len(batchItems(batch.body, "deletes")) != 0 {
			t.Fatalf("add-as-proxied unexpectedly deleted existing addresses: %#v", batch.body)
		}
		prompt := strings.ToLower(errors.String())
		if !strings.Contains(prompt, "2001:db8::10") || !strings.Contains(prompt, "proxied") || !strings.Contains(prompt, "[p]") {
			t.Fatalf("prompt does not offer an explicit add-as-proxied choice: %q", errors.String())
		}
	})

	t.Run("rrset aborts", func(t *testing.T) {
		application, transport, _, _ := newDNSImportTestApp(t, existing, nil)

		err := application.runDNSImport(dnsImportTestArgs(path, "--rrset", "--yes"))
		if err == nil || !strings.Contains(strings.ToLower(err.Error()), "prox") {
			t.Fatalf("error = %v, want unachievable DNS-only proxy conflict", err)
		}
		if got := dnsImportRequestCount(transport.requests, http.MethodPost); got != 0 {
			t.Fatalf("--rrset proxy conflict made %d mutation(s), want 0; requests = %#v", got, transport.requests)
		}
	})

	t.Run("force warns, skips, and completes safe batch items", func(t *testing.T) {
		batchPath := writeDNSImportTestFile(t, strings.Join([]string{
			"www.example.com. A 192.0.2.10 ; --no-proxy",
			"safe.example.com. A 192.0.2.20",
		}, "\n")+"\n")
		application, transport, output, errors := newDNSImportTestApp(t, existing, nil)

		if err := application.runDNSImport(dnsImportTestArgs(batchPath, "--force", "--yes")); err != nil {
			t.Fatalf("dns import: %v", err)
		}
		posts := dnsImportPostedRecords(t, dnsImportBatchRequest(t, transport.requests))
		if len(posts) != 1 || stringValue(posts[0]["name"]) != "safe.example.com" || posts[0]["proxied"] != true {
			t.Fatalf("batch posts = %#v, want only the safe proxied record", posts)
		}
		warning := strings.ToLower(errors.String())
		if !strings.Contains(warning, "warning") || !strings.Contains(warning, "prox") || !strings.Contains(output.String(), "1 skipped") {
			t.Fatalf("stdout=%q stderr=%q, want proxy warning and one skipped record", output.String(), errors.String())
		}
	})
}

func TestDNSImportReplaceRRSetRejectsDNSOnlyAddressWhenProxiedOtherFamilySurvives(t *testing.T) {
	existing := []map[string]any{
		dnsImportAddressProxyExistingRecord("old-a", "A", "www.example.com", "192.0.2.1", false),
		dnsImportAddressProxyExistingRecord("surviving-aaaa", "AAAA", "www.example.com", "2001:db8::1", true),
	}
	path := writeDNSImportTestFile(t, strings.Join([]string{
		"www.example.com. A 192.0.2.10 ; --no-proxy",
		"safe.example.com. A 192.0.2.20",
	}, "\n")+"\n")
	application, transport, output, _ := newDNSImportTestApp(t, existing, nil)

	err := application.runDNSImport(dnsImportTestArgs(path, "--replace-rrset", "--yes"))
	if err == nil || !strings.Contains(strings.ToLower(err.Error()), "prox") || !strings.Contains(strings.ToLower(err.Error()), "surviv") {
		t.Fatalf("error = %v, want surviving-other-family proxy conflict", err)
	}
	if got := dnsImportRequestCount(transport.requests, http.MethodGet); got != 2 {
		t.Fatalf("DNS-record GET count = %d, want one exact-owner preflight per incoming owner; requests=%#v", got, transport.requests)
	}
	if got := dnsImportRequestCount(transport.requests, http.MethodPost); got != 0 {
		t.Fatalf("unsafe replacement made %d batch POST(s), want none; requests=%#v", got, transport.requests)
	}
	if output.Len() != 0 {
		t.Fatalf("unsafe replacement wrote success output: %q", output.String())
	}
	assertDNSImportRequestsUseFakeEndpoint(t, transport.requests)
}

func TestDNSImportReplaceRRSetCanMakeBothAddressFamiliesDNSOnly(t *testing.T) {
	existing := []map[string]any{
		dnsImportAddressProxyExistingRecord("old-a", "A", "www.example.com", "192.0.2.1", true),
		dnsImportAddressProxyExistingRecord("old-aaaa", "AAAA", "www.example.com", "2001:db8::1", true),
		dnsImportExistingRecord("untouched-txt", "TXT", "www.example.com", "verification=keep"),
		dnsImportAddressProxyExistingRecord("other-owner-a", "A", "other.example.com", "192.0.2.200", true),
	}
	path := writeDNSImportTestFile(t, strings.Join([]string{
		"www.example.com. A 192.0.2.10 ; --no-proxy",
		"www.example.com. AAAA 2001:db8::10 ; --no-proxy",
	}, "\n")+"\n")
	application, transport, _, errors := newDNSImportTestApp(t, existing, nil)

	if err := application.runDNSImport(dnsImportTestArgs(path, "--replace-rrset", "--yes")); err != nil {
		t.Fatalf("dns import: %v", err)
	}
	batch := dnsImportBatchRequest(t, transport.requests)
	deletes := batchItems(batch.body, "deletes")
	if len(deletes) != 2 {
		t.Fatalf("batch deletes = %#v, want the two touched A/AAAA records", deletes)
	}
	deletedIDs := make(map[string]bool, len(deletes))
	for _, raw := range deletes {
		deletedIDs[stringValue(raw.(map[string]any)["id"])] = true
	}
	if !deletedIDs["old-a"] || !deletedIDs["old-aaaa"] || deletedIDs["untouched-txt"] || deletedIDs["other-owner-a"] {
		t.Fatalf("deleted IDs = %#v, want only old-a and old-aaaa", deletedIDs)
	}
	posts := dnsImportPostedRecords(t, batch)
	if len(posts) != 2 {
		t.Fatalf("batch posts = %#v, want replacement A and AAAA", posts)
	}
	postedTypes := make(map[string]bool, len(posts))
	for _, record := range posts {
		postedTypes[stringValue(record["type"])] = true
		if record["proxied"] != false || stringValue(record["name"]) != "www.example.com" {
			t.Errorf("replacement post = %#v, want DNS-only www.example.com address", record)
		}
	}
	if !postedTypes["A"] || !postedTypes["AAAA"] {
		t.Fatalf("posted types = %#v, want A and AAAA", postedTypes)
	}
	if got := batchItems(batch.body, "patches"); len(got) != 0 {
		t.Fatalf("batch patches = %#v, want none", got)
	}
	if got := batchItems(batch.body, "puts"); len(got) != 0 {
		t.Fatalf("batch puts = %#v, want none", got)
	}
	if strings.Contains(strings.ToLower(errors.String()), "warning") {
		t.Fatalf("complete two-family DNS-only replacement unexpectedly warned: %q", errors.String())
	}
	if got := dnsImportRequestCount(transport.requests, http.MethodGet); got != 1 {
		t.Fatalf("DNS-record GET count = %d, want one; requests=%#v", got, transport.requests)
	}
	if got := dnsImportRequestCount(transport.requests, http.MethodPost); got != 1 {
		t.Fatalf("batch POST count = %d, want one; requests=%#v", got, transport.requests)
	}
	assertDNSImportRequestsUseFakeEndpoint(t, transport.requests)
}

func TestDNSImportReplaceRRSetProxiedAddressLeavesDNSOnlyOtherFamilyStoredState(t *testing.T) {
	existing := []map[string]any{
		dnsImportAddressProxyExistingRecord("old-a", "A", "www.example.com", "192.0.2.1", false),
		dnsImportAddressProxyExistingRecord("surviving-aaaa", "AAAA", "www.example.com", "2001:db8::1", false),
	}
	path := writeDNSImportTestFile(t, "www.example.com. A 192.0.2.10 ; --proxy\n")
	application, transport, _, errors := newDNSImportTestApp(t, existing, nil)

	if err := application.runDNSImport(dnsImportTestArgs(path, "--replace-rrset", "--yes")); err != nil {
		t.Fatalf("dns import: %v", err)
	}
	batch := dnsImportBatchRequest(t, transport.requests)
	deletes := batchItems(batch.body, "deletes")
	if len(deletes) != 1 || stringValue(deletes[0].(map[string]any)["id"]) != "old-a" {
		t.Fatalf("batch deletes = %#v, want only old-a", deletes)
	}
	posts := dnsImportPostedRecords(t, batch)
	if len(posts) != 1 || stringValue(posts[0]["type"]) != "A" || stringValue(posts[0]["content"]) != "192.0.2.10" || posts[0]["proxied"] != true {
		t.Fatalf("batch posts = %#v, want one proxied replacement A", posts)
	}
	if got := batchItems(batch.body, "patches"); len(got) != 0 {
		t.Fatalf("batch patches = %#v, surviving AAAA must not be changed", got)
	}
	if got := batchItems(batch.body, "puts"); len(got) != 0 {
		t.Fatalf("batch puts = %#v, surviving AAAA must not be changed", got)
	}
	warning := strings.ToLower(errors.String())
	if !strings.Contains(warning, "warning") || !strings.Contains(warning, "prox") || !strings.Contains(warning, "stored proxy flags will not be changed") {
		t.Fatalf("replacement proxy-effect warning = %q", errors.String())
	}
	if got := dnsImportRequestCount(transport.requests, http.MethodGet); got != 1 {
		t.Fatalf("DNS-record GET count = %d, want one; requests=%#v", got, transport.requests)
	}
	if got := dnsImportRequestCount(transport.requests, http.MethodPost); got != 1 {
		t.Fatalf("batch POST count = %d, want one; requests=%#v", got, transport.requests)
	}
	assertDNSImportRequestsUseFakeEndpoint(t, transport.requests)
}

func assertDNSImportRequestsUseFakeEndpoint(t *testing.T, requests []dnsImportTestRequest) {
	t.Helper()
	for _, request := range requests {
		if !strings.HasPrefix(request.url, "https://api.example.test/") {
			t.Fatalf("request escaped fake transport endpoint: %s %s", request.method, request.url)
		}
	}
}
