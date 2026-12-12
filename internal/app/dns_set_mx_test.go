package app

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

const (
	dnsSetMXOwner    = "example.org"
	dnsSetMXExchange = "example-org0i1i.mail.protection.example.net"
)

func dnsSetMXArgs() []string {
	return []string{"set", dnsSetMXOwner, "3600", "IN", "MX", "0", dnsSetMXExchange, "--zone", dnsAddTestZoneID}
}

func assertDNSSetMXPayload(t *testing.T, body map[string]any) {
	t.Helper()
	if body["type"] != "MX" || body["name"] != dnsSetMXOwner || body["content"] != dnsSetMXExchange ||
		body["priority"] != json.Number("0") || body["ttl"] != json.Number("3600") || body["proxied"] != false {
		t.Fatalf("unexpected MX set payload: %#v", body)
	}
}

func TestDNSSetMXCreatesWhenMissing(t *testing.T) {
	application, transport, _, _ := newDNSAddTestApp(t, []map[string]any{{
		"id": "address", "type": "A", "name": dnsSetMXOwner, "content": "192.0.2.1",
	}}, nil)
	if err := application.runDNS(dnsSetMXArgs()); err != nil {
		t.Fatalf("dns set MX: %v", err)
	}
	post := transport.requests[len(transport.requests)-1]
	if dnsAddMutationCount(transport.requests) != 1 || post.method != http.MethodPost || !strings.HasSuffix(post.url, "/dns_records") {
		t.Fatalf("requests = %#v, want one POST", transport.requests)
	}
	assertDNSSetMXPayload(t, post.body)
}

func TestDNSSetMXSingleMemberUsesDirectUpdate(t *testing.T) {
	application, transport, _, _ := newDNSAddTestApp(t, []map[string]any{{
		"id": "primary", "type": "MX", "name": dnsSetMXOwner, "content": "old.example.net", "priority": 10,
	}}, nil)
	if err := application.runDNS(dnsSetMXArgs()); err != nil {
		t.Fatal(err)
	}
	if dnsAddMutationCount(transport.requests) != 1 {
		t.Fatalf("requests = %#v, want one mutation", transport.requests)
	}
	put := transport.requests[len(transport.requests)-1]
	if put.method != http.MethodPut || !strings.HasSuffix(put.url, "/dns_records/primary") {
		t.Fatalf("request = %#v, want PUT of primary", put)
	}
	assertDNSSetMXPayload(t, put.body)
}

func TestDNSSetMXBatchesUpdateAndDelete(t *testing.T) {
	for _, test := range []struct {
		name      string
		extras    map[string]any
		keepID    string
		deleteID  string
		batchFail bool
	}{
		{
			name: "replace first record",
			extras: map[string]any{
				"id": "second-mx", "type": "MX", "name": dnsSetMXOwner, "content": dnsSetMXExchange, "priority": 10,
			},
			keepID: "first-mx", deleteID: "second-mx",
		},
		{
			name: "keep equivalent second record",
			extras: map[string]any{
				"id": "second-mx", "type": "MX", "name": dnsSetMXOwner,
				"data": map[string]any{"target": strings.ToUpper(dnsSetMXExchange) + ".", "priority": 0},
			},
			keepID: "second-mx", deleteID: "first-mx",
		},
		{
			name: "batch failure has no fallback",
			extras: map[string]any{
				"id": "second-mx", "type": "MX", "name": dnsSetMXOwner, "content": "other.example.net", "priority": 10,
			},
			keepID: "first-mx", deleteID: "second-mx", batchFail: true,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			application, transport, output, _ := newDNSBatchTestApp(t, []map[string]any{
				{"id": "first-mx", "type": "MX", "name": dnsSetMXOwner, "content": "previous.example.net", "priority": 0},
				test.extras,
				{"id": "address", "type": "A", "name": dnsSetMXOwner, "content": "192.0.2.1"},
				{"id": "other-owner", "type": "MX", "name": "other.example.com", "content": "other.example.net", "priority": 0},
			})
			if test.batchFail {
				transport.batchResponse = &response{
					Status: http.StatusBadRequest,
					Body:   []byte(`{"success":false,"errors":[{"code":1004,"message":"test batch rejection"}]}`),
				}
			}

			err := application.runDNS(dnsSetMXArgs())
			if test.batchFail {
				if err == nil || !strings.Contains(err.Error(), "test batch rejection") || output.Len() != 0 {
					t.Fatalf("dns set MX error = %v, output = %q, want rejection without success", err, output.String())
				}
			} else if err != nil {
				t.Fatalf("dns set MX: %v", err)
			} else if !strings.Contains(output.String(), "priority=0") || !strings.Contains(output.String(), "id="+test.keepID) {
				t.Fatalf("missing updated ID or priority in %q", output.String())
			}

			batch := dnsSetTestBatch(t, transport.base.requests)
			updated := dnsSetTestRecord(t, batch, "puts")
			assertDNSSetMXPayload(t, updated)
			deleted := dnsSetTestRecord(t, batch, "deletes")
			if updated["id"] != test.keepID || deleted["id"] != test.deleteID || len(deleted) != 1 ||
				len(batchItems(batch.body, "posts")) != 0 || len(batchItems(batch.body, "patches")) != 0 {
				t.Fatalf("batch = %#v, want PUT of %s and DELETE of %s", batch.body, test.keepID, test.deleteID)
			}
		})
	}
}

func TestDNSSetMXRejectsInvalidPriorityBeforeAPI(t *testing.T) {
	application, transport, _, _ := newDNSAddTestApp(t, nil, nil)
	args := dnsSetMXArgs()
	args[5] = "65536"
	if err := application.runDNS(args); err == nil || !strings.Contains(err.Error(), "MX priority") {
		t.Fatalf("dns set MX error = %v, want invalid priority", err)
	}
	if len(transport.requests) != 0 {
		t.Fatalf("invalid MX set made API requests: %#v", transport.requests)
	}
}
