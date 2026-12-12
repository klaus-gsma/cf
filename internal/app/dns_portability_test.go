package app

import (
	"bytes"
	"context"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDNSDiffComparesBINDRecordsAndMetadata(t *testing.T) {
	current := "www.example.com. 1 IN A 192.0.2.1 ; website cf_tags=cf-proxied:true,team:Ops\n" +
		"@ 300 IN MX 0 MAIL.EXAMPLE.COM.\n" +
		"@ 300 IN TXT \"onetwo\" ; Foo cf_tags=region:EU,team:web\n" +
		"@ 300 IN CAA 0 issue \"example.com\"\n"
	a, _, out := newDNSBackupTestApp(t, current)
	a.in = strings.NewReader("$ORIGIN example.com.\n$TTL 5m\n" +
		"@ IN TXT \"one\" \"two\" ; Foo cf_tags=Team:web,Region:EU\n" +
		"@ IN MX 0 mail\n" +
		"@ IN CAA 0 issue \"example.net\"\n" +
		"www 1 IN A 192.0.2.1 ; website cf_tags=team:Ops,cf-proxied:false\n" +
		"www 1 IN A 192.0.2.2\n")
	if err := a.runDNSPortability([]string{"diff", "EXAMPLE.COM.", "-", "--json"}); err != nil {
		t.Fatal(err)
	}
	var result struct {
		Added, Removed []map[string]any
		Unchanged      int
	}
	if err := decodeJSON(out.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if result.Unchanged != 2 || len(result.Added) != 2 || len(result.Removed) != 3 || result.Added[1]["proxied"] != true || result.Removed[1]["proxied"] != false {
		t.Fatalf("wrong comparison %s", out)
	}
}

func TestDNSDiffExactOwnerAndDuplicateValues(t *testing.T) {
	backup := filepath.Join(t.TempDir(), "www.zone")
	old := "@ 60 IN A 192.0.2.5\nwww 60 IN A 192.0.2.2\nwww 60 IN A 192.0.2.2\n"
	if err := os.WriteFile(backup, []byte(old), 0600); err != nil {
		t.Fatal(err)
	}
	current := "text.www 30 IN TXT \"unchanged\"\nwww 60 IN A 192.0.2.2\nwww 300 IN A 192.0.2.2\n"
	a, _, out := newDNSBackupTestApp(t, current)
	if err := a.runDNSPortability([]string{"diff", "www.example.com", backup}); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"1 added  1 removed  1 unchanged", "- A www.example.com", "+ A www.example.com", "ttl=60", "ttl=300"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("missing %q in %s", want, out)
		}
	}
	if strings.Contains(out.String(), "text.www") || strings.Contains(out.String(), "192.0.2.5") {
		t.Fatalf("unrelated owner: %s", out)
	}
}

func TestDNSDiffRejectsBadSnapshots(t *testing.T) {
	valid := "www 60 IN A 192.0.2.1\n"
	for _, bad := range []string{"", "$INCLUDE /path/to/records\n", "@ IN TXT \"unclosed\n", "other.net. IN TXT test\n", "www 60 IN A invalid\n"} {
		for _, side := range []bool{true, false} {
			local, current := valid, bad
			if side {
				local, current = bad, valid
			}
			a, _, out := newDNSBackupTestApp(t, current)
			a.in = strings.NewReader(local)
			if err := a.runDNSPortability([]string{"diff", "example.com", "-"}); err == nil || out.Len() > 0 {
				t.Fatalf("bad input %q side=%v, err=%v, out=%s", bad, side, err, out)
			}
		}
	}
}

func TestDNSCopyMXAcrossZonesAndNoOp(t *testing.T) {
	const zone2 = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	target := map[string]any{"id": dnsUpdateID, "type": "MX", "priority": 0, "content": "mx.example.net", "name": "example.com", "zone_id": dnsAddTestZoneID, "tags": []any{"team:Ops"}, "ttl": 3600, "comment": "Inbound", "meta": map[string]any{"managed": true}}
	other := map[string]any{"id": dnsUpdateOther, "type": "MX", "priority": 20, "content": "mx.example.net", "name": "example.com", "ttl": 1}
	a, transport, out, _ := newDNSAddTestApp(t, []map[string]any{target, other}, dnsPanicReader{})
	a.env.values["CF_ZONE_ID"] = dnsAddTestZoneID
	destination := a.client.base + "/zones/" + zone2
	var writes int
	var destRecords []map[string]any
	a.client.transport = dnsAddTransportFunc(func(ctx context.Context, req request) (response, error) {
		switch {
		case req.Method == http.MethodGet && req.URL == destination:
			return dnsAddTestResponse(map[string]any{"id": zone2, "name": "example.net", "plan": map[string]any{"legacy_id": "pro"}}), nil
		case req.Method == http.MethodGet && strings.HasPrefix(req.URL, destination+"/dns_records?"):
			if !strings.Contains(req.URL, "name.exact=example.net") {
				t.Fatal(req.URL)
			}
			if len(destRecords) == 0 {
				return dnsAddTestResponse([]any{}), nil
			}
			return dnsAddTestResponse(destRecords), nil
		case req.Method == http.MethodGet:
			return transport.Do(ctx, req)
		case req.Method == http.MethodPost && req.URL == destination+"/dns_records":
			writes++
			var got map[string]any
			if err := decodeJSON(req.Body, &got); err != nil {
				t.Fatal(err)
			}
			want := map[string]any{"type": "MX", "priority": 0, "content": "mx.example.net", "name": "example.net", "ttl": 3600, "proxied": false, "comment": "Inbound; " + dnsUpdateAdded, "tags": []any{"team:Ops"}}
			if jsonString(got) != jsonString(want) {
				t.Fatalf("unexpected POST %s, want %s", jsonString(got), jsonString(want))
			}
			got["id"] = "destination"
			destRecords = append(destRecords, got)
			return dnsAddTestResponse(got), nil
		default:
			t.Fatalf("unexpected %s %s", req.Method, req.URL)
		}
		return response{}, nil
	})
	args := []string{"copy", "example.com", "example.net", "MX", "--content=MX.EXAMPLE.NET.", "--priority", "0", "--target-zone", zone2, "--json"}
	for _, action := range []string{"planned", "created", "unchanged"} {
		out.Reset()
		cmd := args
		if action == "planned" {
			cmd = append(cmd, "-n")
		}
		if err := a.runDNSPortability(cmd); err != nil {
			t.Fatal(err)
		}
		var result map[string]any
		if err := decodeJSON(out.Bytes(), &result); err != nil || result["action"] != action || result["source_record_id"] != dnsUpdateID || result["target_zone_id"] != zone2 {
			t.Fatalf("%s: %v %s", action, err, out)
		}
		if action == "planned" && writes != 0 || action != "planned" && writes != 1 {
			t.Fatalf("%s: writes=%d", action, writes)
		}
	}
}

func TestDNSCopyPickerAndNonInteractiveSelectors(t *testing.T) {
	records := []map[string]any{
		{"id": dnsUpdateID, "name": "www.example.com", "type": "TXT", "content": "\"one\" \"two\"", "ttl": 60},
		{"id": dnsUpdateOther, "name": "www.example.com", "type": "TXT", "content": "other", "ttl": 1},
	}
	var buf bytes.Buffer
	got, err := dnsCopyPicker.chooseKeys(context.Background(), strings.NewReader(" \x1b[B\r"), &buf, records, 2, 70)
	if err != nil || len(got) != 1 || got[0] != 1 || !strings.Contains(buf.String(), "record to copy") {
		t.Fatalf("picker chose %v, err=%v, %s", got, err, &buf)
	}
	a, transport, out, _ := newDNSAddTestApp(t, records, dnsPanicReader{})
	a.env.values["CF_ZONE_ID"] = dnsAddTestZoneID
	args := []string{"copy", "www.example.com", "new.example.com", "TXT", "--dry-run"}
	if err := a.runDNSPortability(args); err == nil || !strings.Contains(err.Error(), "--id") {
		t.Fatalf("expected ambiguity, got %v", err)
	}
	for _, flag := range []string{"--id=" + dnsUpdateID, "--content=onetwo"} {
		out.Reset()
		if err := a.runDNSPortability(append(args, flag)); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(out.String(), "Dry run: would create TXT new.example.com") || !strings.Contains(out.String(), "onetwo") || strings.Contains(out.String(), "other") {
			t.Fatal(out)
		}
	}
	if dnsAddMutationCount(transport.requests) != 0 {
		t.Fatal(transport.requests)
	}
}

func TestDNSCopyPreventsConflicts(t *testing.T) {
	const target = "new.example.com"
	for _, tc := range []struct {
		typ, content, siblingType, siblingContent string
		proxied                                   bool
	}{
		{"A", "192.0.2.1", "CNAME", "example.com", false},
		{"A", "192.0.2.1", "AAAA", "2001:db8::1", true},
		{"A", "192.0.2.1", "NS", "ns.example.net", false},
		{"TXT", "v=spf1 -all", "TXT", "\"v=spf1 \" \"~all\"", false},
		{"MX", "mx.example.net", "MX", ".", false},
		{"CNAME", target, "TXT", "hello", false},
	} {
		a, transport, _, _ := newDNSAddTestApp(t, []map[string]any{
			{"name": "example.com", "id": dnsUpdateID, "type": tc.typ, "content": tc.content, "proxied": tc.proxied, "priority": 0, "ttl": 1},
			{"name": target, "id": dnsUpdateOther, "type": tc.siblingType, "content": tc.siblingContent, "proxied": false, "priority": 0, "ttl": 1},
		}, dnsPanicReader{})
		a.env.values["CF_ZONE_ID"] = dnsAddTestZoneID
		if err := a.runDNSPortability([]string{"copy", "example.com", target, tc.typ}); err == nil || dnsAddMutationCount(transport.requests) != 0 {
			t.Errorf("%v: err=%v, requests=%v", tc, err, transport.requests)
		}
	}
}

func TestDNSPortabilityRejectsUnsafeArguments(t *testing.T) {
	for _, args := range [][]string{
		{"copy", "example.com", "example.com", "A"},
		{"copy", "example.com", "bad:port", "A"},
		{"copy", "example.com", "example.net", "A", "--content", "192.0.2.1", "--priority", "0"},
		{"copy", "example.com", "example.net", "MX", "--priority=0"},
		{"copy", "example.com", "example.net", "MX", "--content", "--dry-run"},
		{"copy", "example.com", "example.net", "MX", "--id", "../id"},
		{"copy", "example.com", "example.net", "TXT", "--id", dnsUpdateID, "--content=xyz"},
		{"copy", "example.com", "example.net", "TXT", "--zone", "example.com", "--zone", "other.com"},
		{"copy", "example.com", "example.net", "--force"},
		{"diff", "example.com", "-", "--dry-run"},
	} {
		if _, err := parseDNSPortability(args); err == nil {
			t.Errorf("accepted %v", args)
		}
	}
}

func TestDNSCopyRejectsUnconfirmedCreateMetadata(t *testing.T) {
	for _, mismatch := range []string{"proxied", "ttl", "comment", "tags", "settings", "name", "content", ""} {
		t.Run("change_"+mismatch, func(t *testing.T) {
			source := map[string]any{"name": "old.example.com", "id": dnsUpdateID, "type": "A", "content": "192.0.2.1", "proxied": true, "ttl": 1, "tags": []string{"team:Ops", "qa"}, "settings": map[string]any{"ipv4_only": true}}
			a, transport, out, _ := newDNSAddTestApp(t, []map[string]any{source}, dnsPanicReader{})
			a.env.values["CF_ZONE_ID"] = dnsAddTestZoneID
			a.client.transport = dnsAddTransportFunc(func(ctx context.Context, req request) (response, error) {
				if req.Method == http.MethodGet {
					return transport.Do(ctx, req)
				}
				if req.Method != http.MethodPost {
					t.Fatalf("unexpected method %s", req.Method)
				}
				var body map[string]any
				if err := decodeJSON(req.Body, &body); err != nil {
					t.Fatal(err)
				}
				body["id"] = "created"
				body["ttl"] = 300
				body["tags"] = []string{"QA", "Team:Ops"}
				switch mismatch {
				case "proxied":
					body["proxied"] = false
				case "ttl":
					body["ttl"] = 600
				case "tags":
					body["tags"] = []string{"qa", "team:ops"}
				case "comment", "settings", "name", "content":
					delete(body, mismatch)
				}
				return dnsAddTestResponse(body), nil
			})
			err := a.runDNSPortability([]string{"copy", "old.example.com", "new.example.com", "A"})
			if mismatch == "" {
				if err != nil || !strings.Contains(out.String(), "created A new.example.com") {
					t.Fatalf("auto TTL and equivalent tags: %v %s", err, out)
				}
			} else if err == nil || !strings.Contains(err.Error(), "did not confirm") || out.Len() > 0 {
				t.Fatalf("unverified create: %v %s", err, out)
			}
		})
	}
}

func TestDNSCopyStructuredAndPaidSettings(t *testing.T) {
	source := map[string]any{"type": "SRV", "ttl": 60, "priority": 0, "data": map[string]any{"weight": 5, "port": 8080, "target": "www.example.com", "service": "old", "name": "old.example.com"}}
	srv, err := dnsCopyOptions(source, "_new._tcp.example.com")
	if err != nil {
		t.Fatal(err)
	}
	payload := dnsPayload(srv)
	if payload["content"] != nil || payload["priority"] != nil || jsonString(payload["data"]) != jsonString(map[string]any{"priority": 0, "weight": 5, "port": 8080, "target": "www.example.com"}) || !dnsCopyValueMatches(source, payload) {
		t.Fatalf("wrong SRV body: %v", payload)
	}
	a, transport, _, _ := newDNSAddTestApp(t, nil, dnsPanicReader{})
	a.dnsCommentLimits[dnsAddTestZoneID] = 100
	zone := zoneRef{ID: dnsAddTestZoneID, Name: "example.com", Plan: "free"}
	opts := dnsWriteOptions{name: "alias.example.com", recordType: "CNAME", content: "other.example.net", ttl: 1}
	flatten := map[string]any{"settings": map[string]any{"flatten_cname": true}}
	if _, err := a.dnsCopyPayload(zone, flatten, opts); err == nil {
		t.Fatal("allowed per-record flattening on Free")
	}
	opts.name = zone.Name
	if result, err := a.dnsCopyPayload(zone, flatten, opts); err != nil || result["settings"] != nil {
		t.Fatalf("unexpected apex flattening: %v %v", result, err)
	}
	opts.tags = []string{"team:ops"}
	if _, err := a.dnsCopyPayload(zone, flatten, opts); err == nil {
		t.Fatal("allowed tags on Free")
	}
	if dnsAddMutationCount(transport.requests) != 0 {
		t.Fatal(transport.requests)
	}
}
