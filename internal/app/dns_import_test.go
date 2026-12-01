package app

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const dnsImportTestZoneID = "abcdef0123456789abcdef0123456789"

type dnsImportTestRequest struct {
	method string
	url    string
	body   map[string]any
}

type dnsImportTestTransport struct {
	t             *testing.T
	records       []map[string]any
	zones         []zoneRef
	recordsByZone map[string][]map[string]any
	requests      []dnsImportTestRequest
	batchResult   any
	batchErr      error
}

func (transport *dnsImportTestTransport) Do(_ context.Context, input request) (response, error) {
	transport.t.Helper()
	var body map[string]any
	if len(input.Body) > 0 {
		decoded, err := decodeAny(input.Body)
		if err != nil {
			transport.t.Fatalf("decode DNS import request body: %v", err)
		}
		var ok bool
		body, ok = decoded.(map[string]any)
		if !ok {
			transport.t.Fatalf("DNS import request body = %#v, want object", decoded)
		}
	}
	transport.requests = append(transport.requests, dnsImportTestRequest{
		method: input.Method,
		url:    input.URL,
		body:   body,
	})

	switch {
	case input.Method == http.MethodGet && strings.HasSuffix(input.URL, "/zones/"+dnsImportTestZoneID):
		return dnsImportTestResponse(map[string]any{
			"id": dnsImportTestZoneID, "name": "example.com", "status": "active",
		}), nil
	case input.Method == http.MethodGet && strings.Contains(input.URL, "/zones?"):
		zones := transport.zones
		if zones == nil {
			zones = []zoneRef{{ID: dnsImportTestZoneID, Name: "example.com", Status: "active"}}
		}
		items := make([]any, 0, len(zones))
		for _, zone := range zones {
			items = append(items, map[string]any{"id": zone.ID, "name": zone.Name, "status": zone.Status})
		}
		return dnsImportTestResponse(items), nil
	case input.Method == http.MethodGet && strings.Contains(input.URL, "/dns_records?"):
		records := transport.records
		if transport.recordsByZone != nil {
			records = transport.recordsByZone[dnsImportTestRequestZoneID(input.URL)]
		}
		items := make([]any, 0, len(records))
		for _, record := range records {
			items = append(items, record)
		}
		return dnsImportTestResponse(items), nil
	case input.Method == http.MethodPost && strings.HasSuffix(input.URL, "/dns_records/batch"):
		if transport.batchErr != nil {
			return response{}, transport.batchErr
		}
		result := transport.batchResult
		if result == nil {
			result = map[string]any{
				"deletes": batchItems(body, "deletes"),
				"patches": batchItems(body, "patches"),
				"posts":   batchItems(body, "posts"),
				"puts":    batchItems(body, "puts"),
			}
		}
		return dnsImportTestResponse(result), nil
	default:
		transport.t.Fatalf("unexpected DNS import request: %s %s", input.Method, input.URL)
		return response{}, nil
	}
}

func dnsImportTestRequestZoneID(rawURL string) string {
	const marker = "/zones/"
	start := strings.Index(rawURL, marker)
	if start < 0 {
		return ""
	}
	remainder := rawURL[start+len(marker):]
	if end := strings.IndexByte(remainder, '/'); end >= 0 {
		return remainder[:end]
	}
	return remainder
}

func batchItems(body map[string]any, key string) []any {
	items, ok := body[key].([]any)
	if !ok {
		return []any{}
	}
	return items
}

func dnsImportTestResponse(result any) response {
	return response{
		Status:  http.StatusOK,
		Headers: make(http.Header),
		Body: compactJSON(map[string]any{
			"success": true,
			"result":  result,
		}),
	}
}

func newDNSImportTestApp(t *testing.T, records []map[string]any, input io.Reader) (*App, *dnsImportTestTransport, *bytes.Buffer, *bytes.Buffer) {
	t.Helper()
	if input == nil {
		input = strings.NewReader("")
	}
	output, errors := &bytes.Buffer{}, &bytes.Buffer{}
	transport := &dnsImportTestTransport{t: t, records: records}
	application := &App{
		ctx: context.Background(), in: input, out: output, err: errors,
		env: &Environment{values: map[string]string{}},
		// Most import tests exercise parsing and RRset planning rather than
		// attribution. Cache a stable paid-zone actor and limit so those tests stay
		// offline and do not need unrelated GET /user or zone-plan fixtures.
		dnsActor: &dnsAttributionIdentity{Name: "Import Test Operator", Email: "import-test@example.com"},
		dnsCommentLimits: map[string]int{
			dnsImportTestZoneID: dnsCommentMaximumCharacters,
		},
	}
	application.client = &Client{
		base: "https://api.example.test", transport: transport,
		debug: func(string, ...any) {}, sleep: func(time.Duration) {}, retryWriter: errors,
	}
	return application, transport, output, errors
}

func newDNSImportMultiZoneTestApp(t *testing.T, zones []zoneRef, records map[string][]map[string]any, input io.Reader) (*App, *dnsImportTestTransport, *bytes.Buffer, *bytes.Buffer) {
	t.Helper()
	application, transport, output, errors := newDNSImportTestApp(t, nil, input)
	transport.zones = zones
	transport.recordsByZone = records
	for _, zone := range zones {
		application.dnsCommentLimits[zone.ID] = dnsCommentMaximumCharacters
	}
	return application, transport, output, errors
}

func writeDNSImportTestFile(t *testing.T, contents string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "records.zone")
	if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
		t.Fatalf("write DNS import fixture: %v", err)
	}
	return path
}

func dnsImportTestArgs(path string, extra ...string) []string {
	args := []string{path, "--zone", dnsImportTestZoneID}
	return append(args, extra...)
}

func dnsImportRequestCount(requests []dnsImportTestRequest, method string) int {
	count := 0
	for _, request := range requests {
		if request.method == method && (method != http.MethodGet || strings.Contains(request.url, "/dns_records?")) {
			count++
		}
	}
	return count
}

func dnsImportBatchRequest(t *testing.T, requests []dnsImportTestRequest) dnsImportTestRequest {
	t.Helper()
	var batches []dnsImportTestRequest
	for _, request := range requests {
		if request.method == http.MethodPost && strings.HasSuffix(request.url, "/dns_records/batch") {
			batches = append(batches, request)
		}
	}
	if len(batches) != 1 {
		t.Fatalf("batch request count = %d, want 1; requests = %#v", len(batches), requests)
	}
	return batches[0]
}

func dnsImportExistingRecord(id, recordType, name, content string) map[string]any {
	return map[string]any{
		"id": id, "type": recordType, "name": name, "content": content,
		"proxied": false, "ttl": 1,
	}
}

func dnsImportPostedRecords(t *testing.T, request dnsImportTestRequest) []map[string]any {
	t.Helper()
	raw := batchItems(request.body, "posts")
	records := make([]map[string]any, 0, len(raw))
	for _, item := range raw {
		record, ok := item.(map[string]any)
		if !ok {
			t.Fatalf("batch post = %#v, want object", item)
		}
		records = append(records, record)
	}
	return records
}

func TestDNSImportCreatesMissingRecordsInOneBatch(t *testing.T) {
	path := writeDNSImportTestFile(t, "www.example.com. 300 IN A 192.0.2.10\n")
	application, transport, output, errors := newDNSImportTestApp(t, nil, nil)

	if err := application.runDNSImport(dnsImportTestArgs(path, "--yes")); err != nil {
		t.Fatalf("dns import: %v", err)
	}
	if got := dnsImportRequestCount(transport.requests, http.MethodGet); got != 1 {
		t.Fatalf("records GET count = %d, want 1; requests = %#v", got, transport.requests)
	}
	batch := dnsImportBatchRequest(t, transport.requests)
	if !strings.HasSuffix(batch.url, "/zones/"+dnsImportTestZoneID+"/dns_records/batch") {
		t.Fatalf("batch URL = %q", batch.url)
	}
	for _, key := range []string{"deletes", "patches", "posts", "puts"} {
		if _, ok := batch.body[key].([]any); !ok {
			t.Fatalf("batch %s = %#v, want an array (including when empty)", key, batch.body[key])
		}
	}
	posts := dnsImportPostedRecords(t, batch)
	if len(posts) != 1 || stringValue(posts[0]["name"]) != "www.example.com" || stringValue(posts[0]["content"]) != "192.0.2.10" {
		t.Fatalf("batch posts = %#v", posts)
	}
	if stringValue(posts[0]["type"]) != "A" || stringValue(posts[0]["ttl"]) != "300" || posts[0]["proxied"] != true {
		t.Fatalf("batch A payload = %#v", posts[0])
	}
	if len(batchItems(batch.body, "deletes")) != 0 || len(batchItems(batch.body, "patches")) != 0 || len(batchItems(batch.body, "puts")) != 0 {
		t.Fatalf("unexpected non-create operations: %#v", batch.body)
	}
	if !strings.Contains(output.String(), "Applied DNS import: 1 created, 0 deleted in one batch.") || errors.Len() != 0 {
		t.Fatalf("stdout=%q stderr=%q", output.String(), errors.String())
	}
}

func TestDNSImportExactExistingDuplicateModes(t *testing.T) {
	existing := []map[string]any{
		dnsImportExistingRecord("existing-a", "A", "www.example.com", "192.0.2.10"),
	}
	path := writeDNSImportTestFile(t, "www.example.com. A 192.0.2.10\n")

	t.Run("default unchanged", func(t *testing.T) {
		application, transport, output, _ := newDNSImportTestApp(t, existing, nil)
		if err := application.runDNSImport(dnsImportTestArgs(path)); err != nil {
			t.Fatalf("dns import: %v", err)
		}
		if dnsImportRequestCount(transport.requests, http.MethodGet) != 1 || dnsImportRequestCount(transport.requests, http.MethodPost) != 0 {
			t.Fatalf("requests = %#v, want one GET and no mutation", transport.requests)
		}
		if !strings.Contains(output.String(), "0 create, 0 delete, 1 unchanged") || !strings.Contains(output.String(), "No DNS changes to apply.") {
			t.Fatalf("stdout = %q", output.String())
		}
	})

	t.Run("rrset aborts whole import", func(t *testing.T) {
		mixedPath := writeDNSImportTestFile(t, strings.Join([]string{
			"api.example.com. A 192.0.2.20",
			"www.example.com. A 192.0.2.10",
		}, "\n")+"\n")
		application, transport, _, _ := newDNSImportTestApp(t, existing, nil)
		err := application.runDNSImport(dnsImportTestArgs(mixedPath, "--rrset", "--yes"))
		if err == nil || !strings.Contains(err.Error(), "--rrset aborts the whole import") {
			t.Fatalf("error = %v", err)
		}
		if dnsImportRequestCount(transport.requests, http.MethodPost) != 0 {
			t.Fatalf("duplicate --rrset import mutated records: %#v", transport.requests)
		}
	})

	t.Run("force warns and continues", func(t *testing.T) {
		mixedPath := writeDNSImportTestFile(t, strings.Join([]string{
			"www.example.com. A 192.0.2.10",
			"api.example.com. A 192.0.2.20",
		}, "\n")+"\n")
		application, transport, _, errors := newDNSImportTestApp(t, existing, nil)
		if err := application.runDNSImport(dnsImportTestArgs(mixedPath, "--force", "--yes")); err != nil {
			t.Fatalf("dns import: %v", err)
		}
		posts := dnsImportPostedRecords(t, dnsImportBatchRequest(t, transport.requests))
		if len(posts) != 1 || stringValue(posts[0]["name"]) != "api.example.com" {
			t.Fatalf("batch posts = %#v", posts)
		}
		if !strings.Contains(errors.String(), "Warning: duplicate DNS record already exists; skipped") {
			t.Fatalf("stderr = %q", errors.String())
		}
	})
}

func TestDNSImportOrdinaryDistinctTXTIsAdditive(t *testing.T) {
	existing := []map[string]any{
		dnsImportExistingRecord("txt-old", "TXT", "example.com", "google-site-verification=old"),
	}
	path := writeDNSImportTestFile(t, "example.com. TXT \"google-site-verification=new\"\n")
	application, transport, _, errors := newDNSImportTestApp(t, existing, nil)

	if err := application.runDNSImport(dnsImportTestArgs(path, "--yes")); err != nil {
		t.Fatalf("dns import: %v", err)
	}
	posts := dnsImportPostedRecords(t, dnsImportBatchRequest(t, transport.requests))
	if len(posts) != 1 || stringValue(posts[0]["content"]) != "google-site-verification=new" {
		t.Fatalf("batch posts = %#v", posts)
	}
	if len(batchItems(dnsImportBatchRequest(t, transport.requests).body, "deletes")) != 0 {
		t.Fatalf("ordinary TXT import unexpectedly replaced existing TXT")
	}
	if strings.Contains(errors.String(), "Choose") {
		t.Fatalf("ordinary distinct TXT prompted for an RRset decision: %q", errors.String())
	}
}

func TestDNSImportSingletonTXTConflictModes(t *testing.T) {
	existing := []map[string]any{
		dnsImportExistingRecord("spf-old", "TXT", "example.com", "v=spf1 -all"),
	}
	path := writeDNSImportTestFile(t, "example.com. TXT \"v=spf1 include:_spf.example.net -all\"\n")

	t.Run("interactive replace", func(t *testing.T) {
		application, transport, _, errors := newDNSImportTestApp(t, existing, strings.NewReader("r\ny\n"))
		if err := application.runDNSImport(dnsImportTestArgs(path)); err != nil {
			t.Fatalf("dns import: %v", err)
		}
		batch := dnsImportBatchRequest(t, transport.requests)
		if got := batchItems(batch.body, "deletes"); len(got) != 1 || stringValue(got[0].(map[string]any)["id"]) != "spf-old" {
			t.Fatalf("batch deletes = %#v", got)
		}
		if got := dnsImportPostedRecords(t, batch); len(got) != 1 || !strings.Contains(stringValue(got[0]["content"]), "include:_spf.example.net") {
			t.Fatalf("batch posts = %#v", got)
		}
		for _, fragment := range []string{"add is not valid for this conflict", "Apply 1 create(s) and 1 delete(s)"} {
			if !strings.Contains(errors.String(), fragment) {
				t.Errorf("stderr missing %q: %s", fragment, errors.String())
			}
		}
	})

	t.Run("interactive skip", func(t *testing.T) {
		application, transport, output, _ := newDNSImportTestApp(t, existing, strings.NewReader("s\n"))
		if err := application.runDNSImport(dnsImportTestArgs(path)); err != nil {
			t.Fatalf("dns import: %v", err)
		}
		if dnsImportRequestCount(transport.requests, http.MethodPost) != 0 || !strings.Contains(output.String(), "1 skipped") {
			t.Fatalf("requests=%#v stdout=%q", transport.requests, output.String())
		}
	})

	t.Run("interactive abort", func(t *testing.T) {
		application, transport, _, _ := newDNSImportTestApp(t, existing, strings.NewReader("t\n"))
		err := application.runDNSImport(dnsImportTestArgs(path))
		if err == nil || err.Error() != "Cancelled." {
			t.Fatalf("error = %v, want Cancelled", err)
		}
		if dnsImportRequestCount(transport.requests, http.MethodPost) != 0 {
			t.Fatalf("aborted import mutated records: %#v", transport.requests)
		}
	})

	t.Run("rrset errors", func(t *testing.T) {
		application, transport, _, _ := newDNSImportTestApp(t, existing, nil)
		err := application.runDNSImport(dnsImportTestArgs(path, "--rrset", "--yes"))
		if err == nil || !strings.Contains(err.Error(), "conflicts with an existing") || !strings.Contains(err.Error(), "--replace-rrset") {
			t.Fatalf("error = %v", err)
		}
		if dnsImportRequestCount(transport.requests, http.MethodPost) != 0 {
			t.Fatalf("--rrset singleton conflict mutated records: %#v", transport.requests)
		}
	})

	t.Run("force warns and skips", func(t *testing.T) {
		application, transport, output, errors := newDNSImportTestApp(t, existing, nil)
		if err := application.runDNSImport(dnsImportTestArgs(path, "--force", "--yes")); err != nil {
			t.Fatalf("dns import: %v", err)
		}
		if dnsImportRequestCount(transport.requests, http.MethodPost) != 0 || !strings.Contains(output.String(), "1 skipped") {
			t.Fatalf("requests=%#v stdout=%q", transport.requests, output.String())
		}
		if !strings.Contains(errors.String(), "Warning: conflicting SPF TXT record skipped") {
			t.Fatalf("stderr = %q", errors.String())
		}
	})
}

func TestDNSImportInteractiveChoiceAppliesToWholeRRSet(t *testing.T) {
	existing := []map[string]any{
		dnsImportExistingRecord("a-old", "A", "www.example.com", "192.0.2.1"),
	}
	path := writeDNSImportTestFile(t, strings.Join([]string{
		"www.example.com. A 192.0.2.2",
		"www.example.com. A 192.0.2.3",
	}, "\n")+"\n")

	t.Run("add then confirm", func(t *testing.T) {
		application, transport, _, errors := newDNSImportTestApp(t, existing, strings.NewReader("a\ny\n"))
		if err := application.runDNSImport(dnsImportTestArgs(path)); err != nil {
			t.Fatalf("dns import: %v", err)
		}
		batch := dnsImportBatchRequest(t, transport.requests)
		if len(dnsImportPostedRecords(t, batch)) != 2 || len(batchItems(batch.body, "deletes")) != 0 {
			t.Fatalf("batch body = %#v", batch.body)
		}
		if strings.Count(errors.String(), "Choose [a]dd") != 1 || !strings.Contains(errors.String(), "Apply 2 create(s) and 0 delete(s)") {
			t.Fatalf("stderr = %q", errors.String())
		}
	})

	t.Run("replace then confirm", func(t *testing.T) {
		application, transport, _, errors := newDNSImportTestApp(t, existing, strings.NewReader("r\ny\n"))
		if err := application.runDNSImport(dnsImportTestArgs(path)); err != nil {
			t.Fatalf("dns import: %v", err)
		}
		batch := dnsImportBatchRequest(t, transport.requests)
		if len(dnsImportPostedRecords(t, batch)) != 2 || len(batchItems(batch.body, "deletes")) != 1 {
			t.Fatalf("batch body = %#v", batch.body)
		}
		if strings.Count(errors.String(), "Choose [a]dd") != 1 || !strings.Contains(errors.String(), "Apply 2 create(s) and 1 delete(s)") {
			t.Fatalf("stderr = %q", errors.String())
		}
	})

	t.Run("skip whole RRset", func(t *testing.T) {
		application, transport, output, _ := newDNSImportTestApp(t, existing, strings.NewReader("s\n"))
		if err := application.runDNSImport(dnsImportTestArgs(path)); err != nil {
			t.Fatalf("dns import: %v", err)
		}
		if dnsImportRequestCount(transport.requests, http.MethodPost) != 0 || !strings.Contains(output.String(), "2 skipped") {
			t.Fatalf("requests=%#v stdout=%q", transport.requests, output.String())
		}
	})

	t.Run("abort before mutation", func(t *testing.T) {
		application, transport, _, _ := newDNSImportTestApp(t, existing, strings.NewReader("t\n"))
		err := application.runDNSImport(dnsImportTestArgs(path))
		if err == nil || err.Error() != "Cancelled." {
			t.Fatalf("error = %v, want Cancelled", err)
		}
		if dnsImportRequestCount(transport.requests, http.MethodPost) != 0 {
			t.Fatalf("aborted import mutated records: %#v", transport.requests)
		}
	})

	t.Run("decline final confirmation", func(t *testing.T) {
		application, transport, _, _ := newDNSImportTestApp(t, existing, strings.NewReader("a\nn\n"))
		err := application.runDNSImport(dnsImportTestArgs(path))
		if err == nil || err.Error() != "Cancelled." {
			t.Fatalf("error = %v, want Cancelled", err)
		}
		if dnsImportRequestCount(transport.requests, http.MethodPost) != 0 {
			t.Fatalf("declined import mutated records: %#v", transport.requests)
		}
	})
}

func TestDNSImportLaterRRSetAbortDiscardsEarlierPlannedChanges(t *testing.T) {
	existing := []map[string]any{
		dnsImportExistingRecord("a-old", "A", "www.example.com", "192.0.2.1"),
	}
	path := writeDNSImportTestFile(t, strings.Join([]string{
		"api.example.com. A 192.0.2.20",
		"www.example.com. A 192.0.2.2",
	}, "\n")+"\n")
	application, transport, _, _ := newDNSImportTestApp(t, existing, strings.NewReader("t\n"))

	err := application.runDNSImport(dnsImportTestArgs(path))
	if err == nil || err.Error() != "Cancelled." {
		t.Fatalf("error = %v, want Cancelled", err)
	}
	if dnsImportRequestCount(transport.requests, http.MethodGet) != 2 || dnsImportRequestCount(transport.requests, http.MethodPost) != 0 {
		t.Fatalf("requests = %#v, want two exact-owner planning GETs and no mutation", transport.requests)
	}
}

func TestDNSImportReplaceRRSetDeletesOldAndPostsCompleteIncomingSet(t *testing.T) {
	existing := []map[string]any{
		dnsImportExistingRecord("a-one", "A", "www.example.com", "192.0.2.1"),
		dnsImportExistingRecord("a-two", "A", "www.example.com", "192.0.2.2"),
	}
	path := writeDNSImportTestFile(t, strings.Join([]string{
		"www.example.com. A 192.0.2.2",
		"www.example.com. A 192.0.2.3",
	}, "\n")+"\n")
	application, transport, _, _ := newDNSImportTestApp(t, existing, nil)

	if err := application.runDNSImport(dnsImportTestArgs(path, "--replace-rrset", "--yes")); err != nil {
		t.Fatalf("dns import: %v", err)
	}
	batch := dnsImportBatchRequest(t, transport.requests)
	deletes := batchItems(batch.body, "deletes")
	posts := dnsImportPostedRecords(t, batch)
	if len(deletes) != 2 || len(posts) != 2 {
		t.Fatalf("batch body = %#v", batch.body)
	}
	deleteIDs := map[string]bool{}
	for _, raw := range deletes {
		deleteIDs[stringValue(raw.(map[string]any)["id"])] = true
	}
	if !deleteIDs["a-one"] || !deleteIDs["a-two"] {
		t.Fatalf("batch deletes = %#v", deletes)
	}
	postContents := map[string]bool{}
	for _, post := range posts {
		postContents[stringValue(post["content"])] = true
	}
	if !postContents["192.0.2.2"] || !postContents["192.0.2.3"] {
		t.Fatalf("batch posts = %#v", posts)
	}
}

func TestDNSImportDryRunNeverMutates(t *testing.T) {
	path := writeDNSImportTestFile(t, "www.example.com. A 192.0.2.10\n")
	application, transport, output, errors := newDNSImportTestApp(t, nil, nil)

	if err := application.runDNSImport(dnsImportTestArgs(path, "--dry-run")); err != nil {
		t.Fatalf("dns import: %v", err)
	}
	if dnsImportRequestCount(transport.requests, http.MethodGet) != 1 || dnsImportRequestCount(transport.requests, http.MethodPost) != 0 {
		t.Fatalf("requests = %#v, want one GET and no mutation", transport.requests)
	}
	if !strings.Contains(output.String(), "Dry run: no DNS changes were applied.") || strings.Contains(errors.String(), "Apply ") {
		t.Fatalf("stdout=%q stderr=%q", output.String(), errors.String())
	}
}

func TestDNSImportDryRunShowsEffectivePayloadDetails(t *testing.T) {
	path := writeDNSImportTestFile(t, strings.Join([]string{
		`www 300 IN A 192.0.2.10 ; operator note cf_tags=owner:dns,cf-proxied:false`,
		`_service._tcp 120 IN SRV 10 5 443 target`,
		`alias IN CNAME target ; cf_tags=cf-flatten-cname,cf-proxied:false`,
	}, "\n")+"\n")
	application, transport, output, _ := newDNSImportTestApp(t, nil, nil)

	if err := application.runDNSImport(dnsImportTestArgs(path, "--dry-run")); err != nil {
		t.Fatalf("dns import: %v", err)
	}
	if dnsImportRequestCount(transport.requests, http.MethodPost) != 0 {
		t.Fatalf("dry run mutated DNS: %#v", transport.requests)
	}
	for _, fragment := range []string{
		"ttl=300  proxied=false  comment=operator note; Added by: Import Test Operator <import-test@example.com>  tags=owner:dns",
		`ttl=120  proxied=false  comment=Added by: Import Test Operator <import-test@example.com>  data={"port":443,"priority":10,"target":"target.example.com","weight":5}`,
		`comment=Added by: Import Test Operator <import-test@example.com>  settings={"flatten_cname":true}`,
	} {
		if !strings.Contains(output.String(), fragment) {
			t.Errorf("plan is missing %q:\n%s", fragment, output.String())
		}
	}
}

func TestDNSImportLaterInvalidRecordMakesNoRequests(t *testing.T) {
	path := writeDNSImportTestFile(t, strings.Join([]string{
		"www.example.com. A 192.0.2.10",
		"bad.example.com. FOO unsupported",
	}, "\n")+"\n")
	application, transport, _, _ := newDNSImportTestApp(t, nil, nil)

	err := application.runDNSImport(dnsImportTestArgs(path, "--yes"))
	if err == nil || !strings.Contains(err.Error(), "record type FOO is not supported") {
		t.Fatalf("error = %v", err)
	}
	if len(transport.requests) != 0 {
		t.Fatalf("invalid import made requests: %#v", transport.requests)
	}
}

func TestDNSImportExplicitStdinPromptPolicy(t *testing.T) {
	zoneText := "www.example.com. A 192.0.2.10\n"

	t.Run("missing prompt input fails final confirmation", func(t *testing.T) {
		application, transport, _, _ := newDNSImportTestApp(t, nil, strings.NewReader(zoneText))
		application.openPromptInput = func() (io.ReadCloser, error) {
			return nil, fmt.Errorf("no controlling terminal")
		}
		err := application.runDNSImport([]string{"-", "--zone", dnsImportTestZoneID})
		if err == nil || !strings.Contains(err.Error(), "controlling terminal") || !strings.Contains(err.Error(), "--yes") {
			t.Fatalf("error = %v", err)
		}
		if dnsImportRequestCount(transport.requests, http.MethodGet) != 1 || dnsImportRequestCount(transport.requests, http.MethodPost) != 0 {
			t.Fatalf("requests = %#v", transport.requests)
		}
	})

	t.Run("missing prompt input fails unresolved conflict", func(t *testing.T) {
		existing := []map[string]any{
			dnsImportExistingRecord("a-old", "A", "www.example.com", "192.0.2.1"),
		}
		application, transport, _, _ := newDNSImportTestApp(t, existing, strings.NewReader(zoneText))
		application.openPromptInput = func() (io.ReadCloser, error) {
			return nil, fmt.Errorf("no controlling terminal")
		}
		err := application.runDNSImport([]string{"-", "--zone", dnsImportTestZoneID, "--yes"})
		if err == nil || !strings.Contains(err.Error(), "controlling terminal") || !strings.Contains(err.Error(), "--rrset") {
			t.Fatalf("error = %v", err)
		}
		if dnsImportRequestCount(transport.requests, http.MethodGet) != 1 || dnsImportRequestCount(transport.requests, http.MethodPost) != 0 {
			t.Fatalf("requests = %#v", transport.requests)
		}
	})
}

func TestDNSImportPerRecordProxyMetadataOverridesCommandDefault(t *testing.T) {
	path := writeDNSImportTestFile(t, strings.Join([]string{
		"legacy.example.com. A 192.0.2.1 ; --no-proxy",
		"tagged.example.com. A 192.0.2.2 ; cf_tags=cf-proxied:false",
		"global.example.com. A 192.0.2.3",
	}, "\n")+"\n")
	application, transport, _, _ := newDNSImportTestApp(t, nil, nil)

	if err := application.runDNSImport(dnsImportTestArgs(path, "--proxy", "--yes")); err != nil {
		t.Fatalf("dns import: %v", err)
	}
	posts := dnsImportPostedRecords(t, dnsImportBatchRequest(t, transport.requests))
	proxied := map[string]bool{}
	for _, post := range posts {
		value, ok := post["proxied"].(bool)
		if !ok {
			t.Fatalf("proxied value = %#v in post %#v", post["proxied"], post)
		}
		proxied[stringValue(post["name"])] = value
	}
	if proxied["legacy.example.com"] || proxied["tagged.example.com"] || !proxied["global.example.com"] {
		t.Fatalf("proxied payloads = %#v, posts = %#v", proxied, posts)
	}
}

func TestDNSImportMalformedBatchResultReportsUncertainOutcome(t *testing.T) {
	path := writeDNSImportTestFile(t, "www.example.com. A 192.0.2.10\n")
	application, transport, _, _ := newDNSImportTestApp(t, nil, nil)
	transport.batchResult = map[string]any{
		"deletes": []any{}, "patches": []any{}, "posts": map[string]any{}, "puts": []any{},
	}

	err := application.runDNSImport(dnsImportTestArgs(path, "--yes"))
	if err == nil || !strings.Contains(err.Error(), "unexpected posts result count") || !strings.Contains(err.Error(), "outcome may need verification") {
		t.Fatalf("error = %v", err)
	}
	if dnsImportRequestCount(transport.requests, http.MethodGet) != 1 || dnsImportRequestCount(transport.requests, http.MethodPost) != 1 {
		t.Fatalf("requests = %#v, want one exact-owner GET and one batch POST", transport.requests)
	}
	batch := dnsImportBatchRequest(t, transport.requests)
	if len(dnsImportPostedRecords(t, batch)) != 1 {
		t.Fatalf("batch body = %#v", batch.body)
	}
}

func TestDNSImportAcceptsNullUnusedBatchResultGroups(t *testing.T) {
	path := writeDNSImportTestFile(t, strings.Join([]string{
		"kd.staging.example.com. CNAME staging.example.com.",
		"sm.staging.example.com. CNAME staging.example.com.",
		"cn.staging.example.com. CNAME staging.example.com.",
	}, "\n")+"\n")
	application, transport, output, errors := newDNSImportTestApp(t, nil, nil)
	transport.batchResult = map[string]any{
		"deletes": nil,
		"patches": nil,
		"posts": []any{
			map[string]any{"id": "kd-record"},
			map[string]any{"id": "sm-record"},
			map[string]any{"id": "cn-record"},
		},
		"puts": nil,
	}

	if err := application.runDNSImport(dnsImportTestArgs(path, "--yes")); err != nil {
		t.Fatalf("dns import: %v", err)
	}
	if dnsImportRequestCount(transport.requests, http.MethodGet) != 3 || dnsImportRequestCount(transport.requests, http.MethodPost) != 1 {
		t.Fatalf("requests = %#v, want three exact-owner GETs and one batch POST", transport.requests)
	}
	batch := dnsImportBatchRequest(t, transport.requests)
	if len(dnsImportPostedRecords(t, batch)) != 3 {
		t.Fatalf("batch body = %#v", batch.body)
	}
	if !strings.Contains(output.String(), "Applied DNS import: 3 created, 0 deleted in one batch.") || errors.Len() != 0 {
		t.Fatalf("stdout=%q stderr=%q", output.String(), errors.String())
	}
}

func TestDNSImportNullExpectedBatchResultGroupReportsUncertainOutcome(t *testing.T) {
	path := writeDNSImportTestFile(t, "www.example.com. A 192.0.2.10\n")
	application, transport, _, _ := newDNSImportTestApp(t, nil, nil)
	transport.batchResult = map[string]any{
		"deletes": []any{}, "patches": []any{}, "posts": nil, "puts": []any{},
	}

	err := application.runDNSImport(dnsImportTestArgs(path, "--yes"))
	if err == nil || !strings.Contains(err.Error(), "unexpected posts result count") || !strings.Contains(err.Error(), "outcome may need verification") {
		t.Fatalf("error = %v", err)
	}
	if dnsImportRequestCount(transport.requests, http.MethodGet) != 1 || dnsImportRequestCount(transport.requests, http.MethodPost) != 1 {
		t.Fatalf("requests = %#v, want one GET and one batch POST", transport.requests)
	}
}

func TestDNSImportRejectsNSCoexistenceWithinInputBeforeRequests(t *testing.T) {
	path := writeDNSImportTestFile(t, strings.Join([]string{
		"delegated.example.com. NS ns1.example.net.",
		"delegated.example.com. TXT \"delegation-verification=abc123\"",
	}, "\n")+"\n")
	application, transport, _, _ := newDNSImportTestApp(t, nil, nil)

	err := application.runDNSImport(dnsImportTestArgs(path, "--yes"))
	if err == nil || !strings.Contains(err.Error(), "NS") || !strings.Contains(strings.ToLower(err.Error()), "coexist") {
		t.Fatalf("error = %v, want NS coexistence input error", err)
	}
	if len(transport.requests) != 0 {
		t.Fatalf("invalid NS coexistence made requests: %#v", transport.requests)
	}
}

func TestDNSImportExistingNSCoexistenceModes(t *testing.T) {
	tests := []struct {
		name           string
		incoming       string
		existing       map[string]any
		wantPostedType string
		wantDeletedID  string
	}{
		{
			name:           "incoming NS conflicts with TXT",
			incoming:       "delegated.example.com. NS ns1.example.net.\n",
			existing:       dnsImportExistingRecord("txt-old", "TXT", "delegated.example.com", "delegation-verification=abc123"),
			wantPostedType: "NS",
			wantDeletedID:  "txt-old",
		},
		{
			name:           "incoming MX conflicts with NS",
			incoming:       "delegated.example.com. MX 10 mail.example.net.\n",
			existing:       dnsImportExistingRecord("ns-old", "NS", "delegated.example.com", "ns1.example.net"),
			wantPostedType: "MX",
			wantDeletedID:  "ns-old",
		},
	}

	for _, test := range tests {
		t.Run(test.name+" force skips", func(t *testing.T) {
			path := writeDNSImportTestFile(t, test.incoming)
			application, transport, output, errors := newDNSImportTestApp(t, []map[string]any{test.existing}, nil)
			if err := application.runDNSImport(dnsImportTestArgs(path, "--force", "--yes")); err != nil {
				t.Fatalf("dns import: %v", err)
			}
			if dnsImportRequestCount(transport.requests, http.MethodGet) != 1 || dnsImportRequestCount(transport.requests, http.MethodPost) != 0 {
				t.Fatalf("requests = %#v, want one planning GET and no mutation", transport.requests)
			}
			if !strings.Contains(output.String(), "1 skipped") || !strings.Contains(errors.String(), "Warning: conflicting DNS RRset skipped") {
				t.Fatalf("stdout=%q stderr=%q", output.String(), errors.String())
			}
		})

		t.Run(test.name+" replace removes conflict", func(t *testing.T) {
			path := writeDNSImportTestFile(t, test.incoming)
			application, transport, _, _ := newDNSImportTestApp(t, []map[string]any{test.existing}, nil)
			if err := application.runDNSImport(dnsImportTestArgs(path, "--replace-rrset", "--yes")); err != nil {
				t.Fatalf("dns import: %v", err)
			}
			batch := dnsImportBatchRequest(t, transport.requests)
			deletes := batchItems(batch.body, "deletes")
			posts := dnsImportPostedRecords(t, batch)
			if len(deletes) != 1 || stringValue(deletes[0].(map[string]any)["id"]) != test.wantDeletedID {
				t.Fatalf("batch deletes = %#v", deletes)
			}
			if len(posts) != 1 || stringValue(posts[0]["type"]) != test.wantPostedType {
				t.Fatalf("batch posts = %#v", posts)
			}
		})
	}
}

func TestDNSImportConservativeTTLValidationHappensBeforeRequests(t *testing.T) {
	t.Run("TTL 30 is rejected", func(t *testing.T) {
		path := writeDNSImportTestFile(t, "www.example.com. 30 IN A 192.0.2.10\n")
		application, transport, _, _ := newDNSImportTestApp(t, nil, nil)
		err := application.runDNSImport(dnsImportTestArgs(path, "--yes"))
		if err == nil || !strings.Contains(err.Error(), "TTL 30") {
			t.Fatalf("error = %v, want TTL 30 validation error", err)
		}
		if len(transport.requests) != 0 {
			t.Fatalf("invalid TTL import made requests: %#v", transport.requests)
		}
	})

	t.Run("TTL 60 is accepted", func(t *testing.T) {
		path := writeDNSImportTestFile(t, "www.example.com. 60 IN A 192.0.2.10\n")
		application, transport, _, _ := newDNSImportTestApp(t, nil, nil)
		if err := application.runDNSImport(dnsImportTestArgs(path, "--yes")); err != nil {
			t.Fatalf("dns import: %v", err)
		}
		batch := dnsImportBatchRequest(t, transport.requests)
		posts := dnsImportPostedRecords(t, batch)
		if len(posts) != 1 || stringValue(posts[0]["ttl"]) != "60" {
			t.Fatalf("batch posts = %#v", posts)
		}
	})
}

func TestDNSImportOverConservativeBatchLimitNeverPosts(t *testing.T) {
	var zone strings.Builder
	for index := 0; index < 201; index++ {
		fmt.Fprintf(&zone, "host%03d.example.com. A 192.0.2.10\n", index)
	}
	path := writeDNSImportTestFile(t, zone.String())
	application, transport, output, _ := newDNSImportTestApp(t, nil, nil)

	err := application.runDNSImport(dnsImportTestArgs(path, "--yes"))
	if err == nil || !strings.Contains(err.Error(), "201 batch operations") || !strings.Contains(err.Error(), "200") {
		t.Fatalf("error = %v, want 201-operation batch limit error", err)
	}
	if dnsImportRequestCount(transport.requests, http.MethodGet) != 201 || dnsImportRequestCount(transport.requests, http.MethodPost) != 0 {
		t.Fatalf("requests = %#v, want one exact-owner planning GET per record and no batch POST", transport.requests)
	}
	if !strings.Contains(output.String(), "host200.example.com") {
		t.Fatal("over-limit import did not print its complete plan before failing")
	}
}

func TestDNSImportZoneIDSuppliesOriginAndValidatesMembership(t *testing.T) {
	t.Run("relative owner uses resolved zone name", func(t *testing.T) {
		path := writeDNSImportTestFile(t, "@ IN A 192.0.2.10\nwww CNAME @\n")
		application, transport, _, _ := newDNSImportTestApp(t, nil, nil)
		if err := application.runDNSImport(dnsImportTestArgs(path, "--yes")); err != nil {
			t.Fatalf("dns import: %v", err)
		}
		posts := dnsImportPostedRecords(t, dnsImportBatchRequest(t, transport.requests))
		if len(posts) != 2 || stringValue(posts[0]["name"]) != "example.com" || stringValue(posts[1]["name"]) != "www.example.com" || stringValue(posts[1]["content"]) != "example.com" {
			t.Fatalf("batch posts = %#v", posts)
		}
	})

	t.Run("absolute owner outside resolved zone is rejected", func(t *testing.T) {
		path := writeDNSImportTestFile(t, "www.other.example. A 192.0.2.10\n")
		application, transport, _, _ := newDNSImportTestApp(t, nil, nil)
		err := application.runDNSImport(dnsImportTestArgs(path, "--yes"))
		if err == nil || !strings.Contains(err.Error(), "outside zone example.com") {
			t.Fatalf("error = %v, want zone-membership error", err)
		}
		if dnsImportRequestCount(transport.requests, http.MethodGet) != 0 || dnsImportRequestCount(transport.requests, http.MethodPost) != 0 {
			t.Fatalf("requests = %#v, want zone lookup only and no DNS request", transport.requests)
		}
	})
}

func TestDNSImportTransportFailureReportsUncertainOutcomeWithoutRetry(t *testing.T) {
	path := writeDNSImportTestFile(t, "www.example.com. A 192.0.2.10\n")
	application, transport, _, _ := newDNSImportTestApp(t, nil, nil)
	transport.batchErr = fmt.Errorf("connection reset after write")

	err := application.runDNSImport(dnsImportTestArgs(path, "--yes"))
	if err == nil || !strings.Contains(err.Error(), "outcome is uncertain") || !strings.Contains(err.Error(), "verify the zone's DNS records") {
		t.Fatalf("error = %v, want uncertain-outcome guidance", err)
	}
	if dnsImportRequestCount(transport.requests, http.MethodPost) != 1 {
		t.Fatalf("requests = %#v, want exactly one batch attempt", transport.requests)
	}
}

func TestDNSImportInfersAndBatchesMultipleZones(t *testing.T) {
	const (
		firstZoneID  = "11111111111111111111111111111111"
		secondZoneID = "22222222222222222222222222222222"
	)
	zones := []zoneRef{
		{ID: firstZoneID, Name: "4yfn.com", Status: "active"},
		{ID: secondZoneID, Name: "mwcbarcelona.com", Status: "active"},
	}
	path := writeDNSImportTestFile(t, strings.Join([]string{
		"sfdc4yfn20260826._domainkey.4yfn.com. IN CNAME sfdc4yfn20260826.qwv26q.custdkim.salesforce.com.",
		"sfdc4yfn20260826A._domainkey.4yfn.com. IN CNAME sfdc4yfn20260826A.pjg9ts.custdkim.salesforce.com.",
		"sfdcmwcb20260826._domainkey.mwcbarcelona.com. IN CNAME sfdcmwcb20260826.o9h36c.custdkim.salesforce.com.",
		"sfdcmwcb20260826A._domainkey.mwcbarcelona.com. IN CNAME sfdcmwcb20260826A.r7k39n.custdkim.salesforce.com.",
	}, "\n")+"\n")
	application, transport, output, _ := newDNSImportMultiZoneTestApp(t, zones, nil, nil)

	if err := application.runDNSImport([]string{path, "--yes"}); err != nil {
		t.Fatalf("dns import: %v", err)
	}
	if got := dnsImportRequestCount(transport.requests, http.MethodGet); got != 4 {
		t.Fatalf("records GET count = %d, want four exact-owner lookups; requests = %#v", got, transport.requests)
	}
	batches := make(map[string]dnsImportTestRequest)
	for _, request := range transport.requests {
		if request.method == http.MethodPost && strings.HasSuffix(request.url, "/dns_records/batch") {
			batches[dnsImportTestRequestZoneID(request.url)] = request
		}
	}
	if len(batches) != 2 {
		t.Fatalf("batch count = %d, want 2; requests = %#v", len(batches), transport.requests)
	}
	if posts := dnsImportPostedRecords(t, batches[firstZoneID]); len(posts) != 2 || !strings.HasSuffix(stringValue(posts[0]["name"]), ".4yfn.com") || !strings.HasSuffix(stringValue(posts[1]["name"]), ".4yfn.com") {
		t.Fatalf("first-zone posts = %#v", posts)
	}
	if posts := dnsImportPostedRecords(t, batches[secondZoneID]); len(posts) != 2 || !strings.HasSuffix(stringValue(posts[0]["name"]), ".mwcbarcelona.com") || !strings.HasSuffix(stringValue(posts[1]["name"]), ".mwcbarcelona.com") {
		t.Fatalf("second-zone posts = %#v", posts)
	}
	for _, fragment := range []string{
		"DNS import plan for zone 4yfn.com:",
		"DNS import plan for zone mwcbarcelona.com:",
		"Applied DNS import to zone 4yfn.com: 2 created, 0 deleted in one batch.",
		"Applied DNS import to zone mwcbarcelona.com: 2 created, 0 deleted in one batch.",
	} {
		if !strings.Contains(output.String(), fragment) {
			t.Errorf("output is missing %q:\n%s", fragment, output.String())
		}
	}
}

func TestDNSImportMultiZonePreflightCompletesBeforeMutation(t *testing.T) {
	const (
		firstZoneID  = "11111111111111111111111111111111"
		secondZoneID = "22222222222222222222222222222222"
	)
	zones := []zoneRef{
		{ID: firstZoneID, Name: "4yfn.com", Status: "active"},
		{ID: secondZoneID, Name: "mwcbarcelona.com", Status: "active"},
	}
	path := writeDNSImportTestFile(t, strings.Join([]string{
		"new.4yfn.com. IN CNAME target.salesforce.com.",
		"existing.mwcbarcelona.com. IN CNAME target.salesforce.com.",
	}, "\n")+"\n")
	existing := dnsImportExistingRecord("existing-cname", "CNAME", "existing.mwcbarcelona.com", "target.salesforce.com")
	application, transport, _, _ := newDNSImportMultiZoneTestApp(t, zones, map[string][]map[string]any{
		secondZoneID: {existing},
	}, nil)

	err := application.runDNSImport([]string{path, "--rrset", "--yes"})
	if err == nil || !strings.Contains(err.Error(), "--rrset aborts the whole import") {
		t.Fatalf("error = %v, want cross-zone preflight conflict", err)
	}
	if got := dnsImportRequestCount(transport.requests, http.MethodGet); got != 2 {
		t.Fatalf("records GET count = %d, want 2; requests = %#v", got, transport.requests)
	}
	if got := dnsImportRequestCount(transport.requests, http.MethodPost); got != 0 {
		t.Fatalf("batch POST count = %d, want 0; requests = %#v", got, transport.requests)
	}
}

func TestDNSImportCommandMetadataAppliesToEveryRecord(t *testing.T) {
	path := writeDNSImportTestFile(t, strings.Join([]string{
		"one.example.com. IN A 192.0.2.10 ; per-record note cf_tags=record:specific",
		"two.example.com. IN A 192.0.2.20",
	}, "\n")+"\n")
	application, transport, _, _ := newDNSImportTestApp(t, nil, nil)

	if err := application.runDNSImport(dnsImportTestArgs(path,
		"--comment", "import ticket",
		"--requested-by", "Grace Hopper <grace@example.com>",
		"--tag", "owner:dns",
		"--tags", "source:import,team:platform",
		"--yes",
	)); err != nil {
		t.Fatalf("dns import: %v", err)
	}
	posts := dnsImportPostedRecords(t, dnsImportBatchRequest(t, transport.requests))
	if len(posts) != 2 {
		t.Fatalf("posts = %#v, want two records", posts)
	}
	wantComments := []string{
		"per-record note; import ticket; Requested by: Grace Hopper <grace@example.com>; Added by: Import Test Operator <import-test@example.com>",
		"import ticket; Requested by: Grace Hopper <grace@example.com>; Added by: Import Test Operator <import-test@example.com>",
	}
	wantTags := [][]string{
		{"record:specific", "owner:dns", "source:import", "team:platform"},
		{"owner:dns", "source:import", "team:platform"},
	}
	for index, post := range posts {
		if comment := stringValue(post["comment"]); comment != wantComments[index] {
			t.Errorf("post %d comment = %q, want %q", index, comment, wantComments[index])
		}
		rawTags, ok := post["tags"].([]any)
		if !ok || len(rawTags) != len(wantTags[index]) {
			t.Errorf("post %d tags = %#v, want %#v", index, post["tags"], wantTags[index])
			continue
		}
		for tagIndex, want := range wantTags[index] {
			if got := stringValue(rawTags[tagIndex]); got != want {
				t.Errorf("post %d tag %d = %q, want %q", index, tagIndex, got, want)
			}
		}
	}
}
