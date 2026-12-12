package app

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
)

type dnsBatchTestTransport struct {
	base          *dnsAddTestTransport
	batchResponse *response
	batchErr      error
	userResponse  *response
}

func (transport *dnsBatchTestTransport) Do(ctx context.Context, input request) (response, error) {
	transport.base.t.Helper()
	if input.Method == http.MethodGet && strings.HasSuffix(input.URL, "/user") && transport.userResponse != nil {
		transport.base.requests = append(transport.base.requests, dnsAddTestRequest{method: input.Method, url: input.URL})
		return *transport.userResponse, nil
	}
	if input.Method == http.MethodGet && strings.Contains(input.URL, "/dns_records?") && len(transport.base.records) >= dnsRecordsPerPage {
		transport.base.requests = append(transport.base.requests, dnsAddTestRequest{method: input.Method, url: input.URL})
		parsed, err := url.Parse(input.URL)
		if err != nil {
			transport.base.t.Fatal(err)
		}
		page, err := strconv.Atoi(parsed.Query().Get("page"))
		if err != nil || page < 1 {
			transport.base.t.Fatalf("invalid list page in %s", input.URL)
		}
		start := (page - 1) * dnsRecordsPerPage
		end := min(start+dnsRecordsPerPage, len(transport.base.records))
		if start >= len(transport.base.records) {
			transport.base.t.Fatalf("unexpected list page in %s", input.URL)
		}
		return response{
			Status: http.StatusOK, Headers: make(http.Header),
			Body: compactJSON(map[string]any{
				"success": true, "result": transport.base.records[start:end],
				"result_info": map[string]any{
					"page": page, "total_pages": (len(transport.base.records) + dnsRecordsPerPage - 1) / dnsRecordsPerPage,
				},
			}),
		}, nil
	}
	if input.Method != http.MethodPost || !strings.HasSuffix(input.URL, "/dns_records/batch") {
		return transport.base.Do(ctx, input)
	}
	decoded, err := decodeAny(input.Body)
	if err != nil {
		transport.base.t.Fatal(err)
	}
	body, ok := decoded.(map[string]any)
	if !ok {
		transport.base.t.Fatalf("batch body = %#v, want an object", decoded)
	}
	transport.base.requests = append(transport.base.requests, dnsAddTestRequest{method: input.Method, url: input.URL, body: body})
	if transport.batchErr != nil {
		return response{}, transport.batchErr
	}
	if transport.batchResponse != nil {
		return *transport.batchResponse, nil
	}
	result := make(map[string]any)
	for _, group := range []string{"deletes", "patches", "puts", "posts"} {
		items := make([]any, 0)
		for _, raw := range batchItems(body, group) {
			item, ok := raw.(map[string]any)
			if !ok {
				transport.base.t.Fatalf("batch %s item = %#v, want an object", group, raw)
			}
			copy := make(map[string]any, len(item)+1)
			for key, value := range item {
				copy[key] = value
			}
			if group == "posts" {
				copy["id"] = "dummy-record-id"
			}
			items = append(items, copy)
		}
		result[group] = items
	}
	return dnsAddTestResponse(result), nil
}

func newDNSBatchTestApp(t *testing.T, records []map[string]any) (*App, *dnsBatchTestTransport, *bytes.Buffer, *bytes.Buffer) {
	t.Helper()
	application, base, output, errors := newDNSAddTestApp(t, records, dnsPanicReader{})
	transport := &dnsBatchTestTransport{base: base}
	application.client.transport = transport
	return application, transport, output, errors
}

func dnsDummySetTestArgs(name, recordType string, flags ...string) []string {
	return append([]string{name, recordType, "--zone", dnsAddTestZoneID}, flags...)
}

func dnsSetTestBatch(t *testing.T, requests []dnsAddTestRequest) dnsAddTestRequest {
	t.Helper()
	var mutation *dnsAddTestRequest
	for index := range requests {
		item := &requests[index]
		if item.method == http.MethodGet {
			if mutation != nil {
				t.Fatalf("lookup occurred after mutation: %#v", requests)
			}
			continue
		}
		if mutation != nil || item.method != http.MethodPost || !strings.HasSuffix(item.url, "/zones/"+dnsAddTestZoneID+"/dns_records/batch") {
			t.Fatalf("mutations = %#v, want exactly one zone-scoped DNS batch", requests)
		}
		mutation = item
	}
	if mutation == nil {
		t.Fatalf("no DNS mutation in %#v", requests)
	}
	return *mutation
}

func dnsSetTestRecord(t *testing.T, batch dnsAddTestRequest, group string) map[string]any {
	t.Helper()
	items := batchItems(batch.body, group)
	if len(items) != 1 {
		t.Fatalf("batch %s = %#v, want one record", group, items)
	}
	record, ok := items[0].(map[string]any)
	if !ok {
		t.Fatalf("batch %s record = %#v, want an object", group, items[0])
	}
	return record
}

func TestDNSSetDummyReplacesAAtApexAndHonorsOptions(t *testing.T) {
	for _, test := range []struct {
		name    string
		host    string
		typeArg string
		flags   []string
	}{
		{name: "apex", host: "example.com", typeArg: "DUMMY"},
		{name: "case and options", host: "EXAMPLE.COM.", typeArg: "dUmMy", flags: []string{"--proxied", "false", "--ttl", "300", "--comment", "holding", "--tag", "role:placeholder"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			application, transport, output, _ := newDNSBatchTestApp(t, []map[string]any{{
				"id": "existing-a", "type": "A", "name": "example.com", "content": "203.0.113.5",
				"comment": "Original; Added by: Grace Hopper <grace@example.com>", "proxied": false, "ttl": 600,
			}})
			if err := application.runDNSWrite("set", dnsDummySetTestArgs(test.host, test.typeArg, test.flags...)); err != nil {
				t.Fatal(err)
			}
			batch := dnsSetTestBatch(t, transport.base.requests)
			record := dnsSetTestRecord(t, batch, "puts")
			if stringValue(record["id"]) != "existing-a" || stringValue(record["type"]) != "A" || stringValue(record["name"]) != "example.com" || stringValue(record["content"]) != "192.0.2.1" {
				t.Fatalf("replacement = %#v", record)
			}
			if len(batchItems(batch.body, "deletes")) != 0 || len(batchItems(batch.body, "posts")) != 0 {
				t.Fatalf("single A replacement has unexpected operations: %#v", batch.body)
			}
			comment := stringValue(record["comment"])
			if !strings.Contains(comment, "Added by: Grace Hopper <grace@example.com>") || !strings.Contains(comment, "Edited by: Ada Lovelace <ada@example.com>") {
				t.Fatalf("replacement attribution = %q", comment)
			}
			if test.flags == nil {
				if !strings.Contains(comment, "Original") || record["proxied"] != true || stringValue(record["ttl"]) != "1" {
					t.Fatalf("replacement defaults = %#v", record)
				}
			} else if !strings.Contains(comment, "holding") || strings.Contains(comment, "Original") || record["proxied"] != false || stringValue(record["ttl"]) != "300" || fmt.Sprint(record["tags"]) != "[role:placeholder]" {
				t.Fatalf("replacement options = %#v", record)
			}
			if !strings.Contains(output.String(), "updated A example.com -> 192.0.2.1") {
				t.Fatalf("stdout = %q", output.String())
			}
		})
	}
}

func TestDNSSetDummyReplacesCNAMEInOneBatch(t *testing.T) {
	application, transport, output, _ := newDNSBatchTestApp(t, []map[string]any{{
		"id": "alias", "type": "CNAME", "name": "www.example.com", "content": "origin.example.net",
		"comment": "Legacy origin; Added by: Grace Hopper <grace@example.com>",
	}})
	if err := application.runDNSWrite("set", dnsDummySetTestArgs("www.example.com", "DUMMY")); err != nil {
		t.Fatal(err)
	}
	batch := dnsSetTestBatch(t, transport.base.requests)
	deleted := dnsSetTestRecord(t, batch, "deletes")
	record := dnsSetTestRecord(t, batch, "posts")
	if stringValue(deleted["id"]) != "alias" || len(batchItems(batch.body, "puts")) != 0 {
		t.Fatalf("CNAME replacement operations = %#v", batch.body)
	}
	if stringValue(record["type"]) != "A" || stringValue(record["content"]) != "192.0.2.1" {
		t.Fatalf("replacement = %#v", record)
	}
	if got := stringValue(record["comment"]); !strings.Contains(got, "Legacy origin") || !strings.Contains(got, "Added by: Grace Hopper <grace@example.com>") || !strings.Contains(got, "Edited by: Ada Lovelace <ada@example.com>") {
		t.Fatalf("replacement attribution = %q", got)
	}
	if !strings.Contains(output.String(), "created A www.example.com -> 192.0.2.1") {
		t.Fatalf("stdout = %q", output.String())
	}
}

func TestDNSSetDummyReplacesAddressGroupAndPreservesOtherRecords(t *testing.T) {
	application, transport, _, _ := newDNSBatchTestApp(t, []map[string]any{
		{"id": "keep-a", "type": "A", "name": "example.com", "content": "203.0.113.1"},
		{"id": "extra-a", "type": "A", "name": "EXAMPLE.COM.", "content": "203.0.113.2"},
		{"id": "ipv6", "type": "AAAA", "name": "example.com", "content": "2001:db8::1"},
		{"id": "mail", "type": "MX", "name": "example.com", "content": "mail.example.com"},
		{"id": "verification", "type": "TXT", "name": "example.com", "content": "token"},
		{"id": "issuer", "type": "CAA", "name": "example.com", "content": "0 issue letsencrypt.org"},
		{"id": "nameserver", "type": "NS", "name": "example.com", "content": "ns.example.net"},
		{"id": "sibling", "type": "A", "name": "other.example.net", "content": "203.0.113.3"},
		{"id": "descendant", "type": "A", "name": "www.example.com", "content": "203.0.113.4"},
	})
	if err := application.runDNSWrite("set", dnsDummySetTestArgs("example.com", "DUMMY")); err != nil {
		t.Fatal(err)
	}
	batch := dnsSetTestBatch(t, transport.base.requests)
	for _, item := range transport.base.requests {
		if item.method == http.MethodGet && strings.Contains(item.url, "/dns_records?") {
			parsed, err := url.Parse(item.url)
			if err != nil {
				t.Fatal(err)
			}
			if parsed.Query().Get("name") != "example.com" || parsed.Query().Get("type") != "" {
				t.Fatalf("lookup = %s, want exact owner and all types", item.url)
			}
		}
	}
	if got := stringValue(dnsSetTestRecord(t, batch, "puts")["id"]); got != "keep-a" {
		t.Fatalf("retained ID = %q", got)
	}
	deletes := batchItems(batch.body, "deletes")
	if len(deletes) != 2 {
		t.Fatalf("deleted records = %#v", deletes)
	}
	want := map[string]bool{"extra-a": true, "ipv6": true}
	for _, raw := range deletes {
		id := stringValue(raw.(map[string]any)["id"])
		if !want[id] {
			t.Fatalf("unexpected deleted ID %q", id)
		}
		delete(want, id)
	}
	if len(want) != 0 || len(batchItems(batch.body, "posts")) != 0 {
		t.Fatalf("unexpected replacement operations: %#v", batch.body)
	}
}

func TestDNSSetDummyCreatesWhenNoAddressRecordExists(t *testing.T) {
	application, transport, output, _ := newDNSBatchTestApp(t, []map[string]any{{
		"id": "mail", "type": "MX", "name": "example.com", "content": "mail.example.com",
	}})
	if err := application.runDNSWrite("set", dnsDummySetTestArgs("example.com", "DUMMY")); err != nil {
		t.Fatal(err)
	}
	if dnsAddMutationCount(transport.base.requests) != 1 {
		t.Fatalf("requests = %#v", transport.base.requests)
	}
	post := transport.base.requests[len(transport.base.requests)-1]
	if post.method != http.MethodPost || !strings.HasSuffix(post.url, "/dns_records") || stringValue(post.body["type"]) != "A" || stringValue(post.body["content"]) != "192.0.2.1" {
		t.Fatalf("created record = %#v", post)
	}
	if stringValue(post.body["comment"]) != "Added by: Ada Lovelace <ada@example.com>" || !strings.Contains(output.String(), "created A example.com -> 192.0.2.1") {
		t.Fatalf("created comment/output = %#v / %q", post.body, output.String())
	}
}

func TestDNSSetDummyRejectsExtraContentBeforeRequests(t *testing.T) {
	application, transport, _, _ := newDNSBatchTestApp(t, nil)
	err := application.runDNSWrite("set", []string{"example.com", "DUMMY", "203.0.113.1", "--zone", dnsAddTestZoneID})
	if err == nil || !strings.Contains(err.Error(), "Unknown argument: 203.0.113.1") {
		t.Fatalf("error = %v, want unexpected content argument", err)
	}
	if len(transport.base.requests) != 0 {
		t.Fatalf("invalid DUMMY command made requests: %#v", transport.base.requests)
	}
}

func TestDNSSetDummyValidatesAttributionBeforeDeleting(t *testing.T) {
	application, transport, output, _ := newDNSBatchTestApp(t, []map[string]any{{
		"id": "alias", "type": "CNAME", "name": "example.com", "content": "origin.example.net",
	}})
	invalidUser := dnsAddTestResponse(map[string]any{"id": "user", "email": "ada@example.com"})
	transport.userResponse = &invalidUser
	if err := application.runDNSWrite("set", dnsDummySetTestArgs("example.com", "DUMMY")); err == nil {
		t.Fatal("replacement succeeded with unusable attribution identity")
	}
	if dnsAddMutationCount(transport.base.requests) != 0 || output.Len() != 0 {
		t.Fatalf("invalid attribution mutated DNS or printed success: %#v / %q", transport.base.requests, output.String())
	}
}

func TestDNSSetDummyBatchFailureDoesNotRetryOrReportSuccess(t *testing.T) {
	for _, test := range []struct {
		name  string
		reply response
		err   error
	}{
		{name: "HTTP failure", reply: response{Status: http.StatusServiceUnavailable, Headers: make(http.Header), Body: []byte(`{"success":false,"errors":[{"code":1000,"message":"batch rejected"}]}`)}},
		{name: "transport failure", err: fmt.Errorf("connection reset after write")},
		{name: "missing replacement result", reply: dnsAddTestResponse(map[string]any{"deletes": []any{map[string]any{"id": "alias"}}, "posts": []any{}})},
		{name: "invalid batch result", reply: dnsAddTestResponse([]any{})},
	} {
		t.Run(test.name, func(t *testing.T) {
			application, transport, output, _ := newDNSBatchTestApp(t, []map[string]any{{
				"id": "alias", "type": "CNAME", "name": "example.com", "content": "origin.example.net",
			}})
			application.env.values["CF_API_RETRIES"] = "3"
			transport.batchResponse = &test.reply
			transport.batchErr = test.err
			if err := application.runDNSWrite("set", dnsDummySetTestArgs("example.com", "DUMMY")); err == nil {
				t.Fatal("replacement succeeded despite the failed or malformed batch result")
			}
			dnsSetTestBatch(t, transport.base.requests)
			if output.Len() != 0 {
				t.Fatalf("failed replacement printed success: %q", output.String())
			}
		})
	}
}

func TestDNSSetDummyOverBatchLimitDoesNotMutate(t *testing.T) {
	records := make([]map[string]any, 201)
	for index := range records {
		records[index] = map[string]any{
			"id": fmt.Sprintf("address-%d", index), "type": "A", "name": "example.com", "content": fmt.Sprintf("192.0.2.%d", index),
		}
	}
	application, transport, output, _ := newDNSBatchTestApp(t, records)
	err := application.runDNSWrite("set", dnsDummySetTestArgs("example.com", "DUMMY"))
	if err == nil || !strings.Contains(err.Error(), "200") {
		t.Fatalf("error = %v, want batch-limit error", err)
	}
	if dnsAddMutationCount(transport.base.requests) != 0 || output.Len() != 0 {
		t.Fatalf("oversize replacement mutated DNS or printed success: %#v / %q", transport.base.requests, output.String())
	}
}
