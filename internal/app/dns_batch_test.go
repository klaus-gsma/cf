package app

import (
	"fmt"
	"strings"
	"testing"
)

func TestDNSSetBatchLimitAcrossPages(t *testing.T) {
	for _, count := range []int{200, 201} {
		t.Run(fmt.Sprint(count), func(t *testing.T) {
			records := make([]map[string]any, count)
			for i := range records {
				records[i] = map[string]any{
					"id": fmt.Sprintf("txt-%d", i), "type": "TXT", "name": "example.com",
					"content": fmt.Sprintf("previous=%d", i),
				}
			}
			a, transport, output, _ := newDNSBatchTestApp(t, records)
			err := a.runDNSWrite("set", dnsAddArgs("example.com", "TXT", "current=value"))
			if count > 200 {
				if err == nil || !strings.Contains(err.Error(), "200") || dnsAddMutationCount(transport.base.requests) != 0 || output.Len() != 0 {
					t.Fatalf("oversize replacement: err=%v, writes=%d, output=%s", err, dnsAddMutationCount(transport.base.requests), output)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			batch := dnsSetTestBatch(t, transport.base.requests)
			updated := dnsSetTestRecord(t, batch, "puts")
			if updated["id"] != "txt-0" || updated["content"] != "current=value" || len(batchItems(batch.body, "deletes")) != count-1 {
				t.Fatalf("unexpected batch: %v", batch.body)
			}
		})
	}
}

func TestDNSSetRejectsMismatchedBatchResults(t *testing.T) {
	for _, test := range []struct {
		name       string
		keepID     string
		deletedIDs []string
		priority   int
	}{
		{"wrong retained ID", "unrelated", []string{"second", "third"}, 0},
		{"wrong removed ID", "first", []string{"second", "other"}, 0},
		{"repeated removed ID", "first", []string{"second", "second"}, 0},
		{"missing removed ID", "first", []string{"second"}, 0},
		{"wrong priority", "first", []string{"second", "third"}, 10},
	} {
		t.Run(test.name, func(t *testing.T) {
			a, transport, output, _ := newDNSBatchTestApp(t, []map[string]any{
				{"id": "first", "type": "MX", "name": dnsSetMXOwner, "content": "old.example.org", "priority": 0},
				{"id": "second", "type": "MX", "name": dnsSetMXOwner, "content": "next.example.org", "priority": 10},
				{"id": "third", "type": "MX", "name": dnsSetMXOwner, "content": "backup.example.org", "priority": 20},
			})
			var deletes []map[string]any
			for _, id := range test.deletedIDs {
				deletes = append(deletes, map[string]any{"id": id})
			}
			reply := dnsAddTestResponse(map[string]any{
				"deletes": deletes,
				"puts":    []map[string]any{{"id": test.keepID, "type": "MX", "name": dnsSetMXOwner, "content": dnsSetMXExchange, "priority": test.priority}},
			})
			transport.batchResponse = &reply
			if err := a.runDNS(dnsSetMXArgs()); err == nil || !strings.Contains(err.Error(), "unexpected") || output.Len() != 0 {
				t.Fatalf("invalid batch response: err=%v, output=%q", err, output.String())
			}
			batch := dnsSetTestBatch(t, transport.base.requests)
			if len(batchItems(batch.body, "deletes")) != 2 {
				t.Fatalf("expected both deletes in one request, got %v", batch.body)
			}
		})
	}
}

func TestDNSSetBatchDryRun(t *testing.T) {
	for _, test := range []struct {
		name    string
		args    []string
		records []map[string]any
		want    [][]string
	}{
		{
			name: "TXT shows both the overwritten and removed values",
			args: []string{"set", "example.com", "TXT", "new-token", "--zone", dnsAddTestZoneID},
			records: []map[string]any{
				{"id": "reused", "type": "TXT", "name": "example.com", "content": "v=spf1 -all"},
				{"id": "removed", "type": "TXT", "name": "example.com", "content": "old-token"},
			},
			want: [][]string{
				{"would replace", "id=reused", `"new-token"`, `previous="v=spf1 -all"`},
				{"would delete", "id=removed", `"old-token"`},
			},
		},
		{
			name: "MX reuses existing second member",
			args: dnsSetMXArgs(),
			records: []map[string]any{
				{"id": "remove-mx", "type": "MX", "name": dnsSetMXOwner, "content": "old.example.com", "priority": 10},
				{"id": "keep-mx", "type": "MX", "name": dnsSetMXOwner, "content": dnsSetMXExchange, "priority": 0},
				{"id": "preserve-txt", "type": "TXT", "name": dnsSetMXOwner, "content": "token"},
			},
			want: [][]string{
				{"would replace", "id=keep-mx", "priority=0", dnsSetMXExchange},
				{"would delete", "id=remove-mx", "old.example.com"},
			},
		},
		{
			name: "DUMMY retains A and removes AAAA",
			args: []string{"set", "example.com", "DUMMY", "--zone", dnsAddTestZoneID},
			records: []map[string]any{
				{"id": "keep-a", "type": "A", "name": "example.com", "content": "192.0.2.2"},
				{"id": "remove-aaaa", "type": "AAAA", "name": "example.com", "content": "2001:db8::1"},
			},
			want: [][]string{
				{"would replace", "id=keep-a", "192.0.2.1"},
				{"would delete", "id=remove-aaaa", "2001:db8::1"},
			},
		},
		{
			name:    "DUMMY changes record type",
			args:    []string{"set", "example.com", "DUMMY", "--zone", dnsAddTestZoneID},
			records: []map[string]any{{"id": "remove-alias", "type": "CNAME", "name": "example.com", "content": "alias.example.org"}},
			want: [][]string{
				{"would replace", "192.0.2.1"},
				{"would delete", "id=remove-alias", "alias.example.org"},
			},
		},
		{
			name: "DUMMY creates missing A",
			args: []string{"set", "example.com", "DUMMY", "--zone", dnsAddTestZoneID},
			want: [][]string{{"would create", "192.0.2.1"}},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			a, transport, output, _ := newDNSBatchTestApp(t, test.records)
			if err := a.runDNS(append(test.args, "--dry-run")); err != nil {
				t.Fatal(err)
			}
			if dnsAddMutationCount(transport.base.requests) != 0 || strings.Contains(output.String(), "preserve-txt") {
				t.Fatalf("unexpected write or unrelated record: requests=%v, output=%q", transport.base.requests, output.String())
			}
			lines := strings.Split(strings.TrimSpace(output.String()), "\n")
			if len(lines) != len(test.want) {
				t.Fatalf("want %d lines in preview, got %q", len(test.want), output.String())
			}
			for i, fragments := range test.want {
				for _, fragment := range fragments {
					if !strings.Contains(lines[i], fragment) {
						t.Errorf("missing %q in %q", fragment, lines[i])
					}
				}
			}
		})
	}
}
