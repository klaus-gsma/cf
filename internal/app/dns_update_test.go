package app

import (
	"bytes"
	"context"
	"maps"
	"net/http"
	"strings"
	"testing"
)

const (
	dnsUpdateID    = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	dnsUpdateOther = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	dnsUpdateAdded = "Added by: Ada Lovelace <ada@example.com>"
	dnsUpdateBy    = "Grace Hopper <grace@example.com>"
)

func dnsUpdateFixture(t *testing.T, records ...map[string]any) (*App, *dnsAddTestTransport, *bytes.Buffer) {
	t.Helper()
	a, transport, out, _ := newDNSAddTestApp(t, records, dnsPanicReader{})
	a.env.values["CF_ZONE_ID"] = dnsAddTestZoneID
	a.client.transport = dnsAddTransportFunc(func(ctx context.Context, req request) (response, error) {
		if req.Method == http.MethodGet {
			return transport.Do(ctx, req)
		}
		if req.Method != http.MethodPatch || req.URL != a.client.base+"/zones/"+dnsAddTestZoneID+"/dns_records/"+dnsUpdateID {
			t.Fatalf("unexpected write: %s %s", req.Method, req.URL)
		}
		var body map[string]any
		if err := decodeJSON(req.Body, &body); err != nil {
			t.Fatal(err)
		}
		transport.requests = append(transport.requests, dnsAddTestRequest{method: req.Method, url: req.URL, body: body})
		for _, r := range records {
			if r["id"] == dnsUpdateID {
				maps.Copy(r, body)
				return dnsAddTestResponse(r), nil
			}
		}
		t.Fatal("updated a missing record")
		return response{}, nil
	})
	return a, transport, out
}

func TestDNSUpdateMissingRequesterAndTags(t *testing.T) {
	other := map[string]any{"id": dnsUpdateOther, "name": "example.com", "type": "MX", "priority": 20, "content": "mx.example.net"}
	target := map[string]any{
		"id": dnsUpdateID, "type": "MX", "name": "example.com", "priority": 0,
		"content": "mx.example.net", "ttl": 3600, "proxied": false, "tags": []string{"team:Ops", "old"},
		"comment": "Mail; primary; " + dnsUpdateAdded + "; Edited by: Lee <lee@example.com>",
	}
	a, transport, out := dnsUpdateFixture(t, other, target)
	before := jsonString(transport.records)
	args := []string{"dns", "update", "EXAMPLE.com.", "mx", "--content", "MX.example.net.", "--priority=0",
		"--requested-by", dnsUpdateBy, "--tag", "TEAM:Ops", "--tags=prod,env:live", "--remove-tag", "old", "--json"}
	want := map[string]any{
		"comment": "Mail; primary; Requested by: " + dnsUpdateBy + "; " + dnsUpdateAdded + "; Edited by: Lee <lee@example.com>",
		"tags":    []any{"team:Ops", "prod", "env:live"},
	}
	for _, action := range []string{"planned", "updated", "unchanged"} {
		out.Reset()
		cmd := args
		if action == "planned" {
			cmd = append(cmd, "-n")
		}
		if err := a.dispatch(cmd); err != nil {
			t.Fatal(err)
		}
		var result map[string]any
		if err := decodeJSON(out.Bytes(), &result); err != nil || result["action"] != action || result["record_id"] != dnsUpdateID {
			t.Fatalf("expected %s: %s (%v)", action, out, err)
		}
		if action != "unchanged" && !jsonEqual(result["after"], want) {
			t.Fatalf("wrong patch in %s", out)
		}
		if action == "planned" && (jsonString(transport.records) != before || dnsAddMutationCount(transport.requests) != 0) {
			t.Fatal("preview changed records")
		}
	}
	i := dnsAddTestRequestIndex(transport.requests, http.MethodPatch, dnsUpdateID)
	if i < 0 || !jsonEqual(transport.requests[i].body, want) || dnsAddMutationCount(transport.requests) != 1 {
		t.Fatalf("expected one metadata-only PATCH: %v", transport.requests)
	}
}

func TestDNSUpdateCommentAndRequesterIndependently(t *testing.T) {
	const credit = "Added by: Joe <joe@example.net>; Edited by: Ada Lovelace <ada@example.com>"
	record := map[string]any{"id": dnsUpdateID, "name": "example.com", "type": "TXT", "content": `"text" "value"`,
		"comment": "Original; Requested by: Jo <jo@example.org>; Added by: Joe <joe@example.net>", "tags": []string{"keep"}}
	a, transport, out := dnsUpdateFixture(t,
		map[string]any{"id": dnsUpdateOther, "name": "example.com", "type": "TXT", "content": "text"}, record)
	for i, tc := range []struct{ option, want string }{
		{"--requested-by=" + dnsUpdateBy, "Original; Requested by: " + dnsUpdateBy + "; " + credit},
		{"--comment=New note", "New note; Requested by: " + dnsUpdateBy + "; " + credit},
		{"--clear-comment", "Requested by: " + dnsUpdateBy + "; " + credit},
		{"--clear-requested-by", credit},
	} {
		out.Reset()
		if err := a.dispatch([]string{"dns", "update", "example.com", "TXT", "--content", "textvalue", tc.option}); err != nil {
			t.Fatal(err)
		}
		last := transport.requests[len(transport.requests)-1].body
		if dnsAddMutationCount(transport.requests) != i+1 || len(last) != 1 || last["comment"] != tc.want || !strings.Contains(out.String(), tc.want) {
			t.Fatalf("%s: patch=%v output=%s", tc.option, last, out)
		}
	}
}

func TestDNSUpdateTagsOnlyByID(t *testing.T) {
	record := map[string]any{"id": dnsUpdateID, "name": "example.com", "type": "A", "content": "192.0.2.1", "comment": "Unmodified"}
	a, transport, _ := dnsUpdateFixture(t, record, map[string]any{"id": dnsUpdateOther, "name": "example.com", "type": "TXT", "content": "other"})
	a.env.values["CF_FIRST_NAME"] = "Incomplete identity"
	for i, flag := range []string{"--add-tag=env:prod", "--remove-tag=ENV:prod", "--clear-tags"} {
		if err := a.dispatch([]string{"dns", "update", "example.com", "--id=" + dnsUpdateID, flag}); err != nil {
			t.Fatal(err)
		}
		last := transport.requests[len(transport.requests)-1].body
		if i == 0 && jsonString(last) != `{"tags":["env:prod"]}` || i == 1 && jsonString(last) != `{"tags":[]}` {
			t.Fatalf("unexpected payload %v", last)
		}
	}
	if dnsAddTestRequestIndex(transport.requests, http.MethodGet, "/user") >= 0 || dnsAddMutationCount(transport.requests) != 2 || record["comment"] != "Unmodified" {
		t.Fatalf("unexpected lookups or mutation: %v", transport.requests)
	}
}

func TestDNSUpdateFreeAndPaidCommentLimits(t *testing.T) {
	const compact = "Note;R:<grace@example.com>;A:<joe@example.com>;E:<ada@example.com>"
	r := map[string]any{"id": dnsUpdateID, "name": "example.com", "type": "A", "content": "192.0.2.1", "comment": "Note;A:<joe@example.com>"}
	a, transport, _ := dnsUpdateFixture(t, r)
	useDNSAttributionZonePlan(t, a, "free", "example.com")
	cmd := []string{"dns", "update", "example.com", "--requested-by", dnsUpdateBy}
	if err := a.dispatch(append(cmd, "--tag=ops")); err == nil || dnsAddMutationCount(transport.requests) != 0 {
		t.Fatalf("Free-zone tags should block the whole change: %v", err)
	}
	if err := a.dispatch(cmd); err != nil || r["comment"] != compact {
		t.Fatalf("Free attribution: %v, got %v", err, r)
	}
	for _, limit := range []int{100, 500} {
		a.dnsCommentLimits[dnsAddTestZoneID] = limit
		if err := a.dispatch(append(cmd, "--comment", strings.Repeat("界", limit-1))); err == nil || !strings.Contains(err.Error(), "attribution") ||
			dnsAddMutationCount(transport.requests) != 1 || r["comment"] != compact {
			t.Fatalf("unexpected truncation or write: %v, %v", err, r)
		}
	}
}

func TestDNSUpdateBlankTXTContent(t *testing.T) {
	for _, text := range []string{"", "  "} {
		for _, flags := range [][]string{{"--content", text}, {"--content=" + text}} {
			cmd := []string{"example.com", "TXT", "--tag=ops"}
			o, err := parseDNSUpdate(append(cmd, flags...))
			if err != nil || o.match == nil || !o.match.matches(map[string]any{"type": "TXT", "content": `"` + text + `"`}) {
				t.Fatalf("could not select TXT with %q: %v", flags, err)
			}
		}
	}
}

func TestDNSUpdateRejectsInvalidOptionsLocally(t *testing.T) {
	for _, args := range [][]string{
		{}, {"example.com"}, {"example.com", "", "--clear-tags"}, {"example.com", "MX", "--priority", "0", "--tag", "test"},
		{"example.com", "--content=foo", "--tag", "test"}, {"example.com", "A", "--content=bad", "--clear-tags"},
		{"example.com", "TXT", "--tag", "ops", "--content", "--dry-run"}, {"example.com", "A", "--content=", "--tag=ops"},
		{"example.com", "MX", "--content=mx.example.net", "--priority=65536", "--clear-tags"},
		{"example.com", "--id=../record", "--tag=ok"}, {"example.com", "TXT", "--content=x", "--id=" + dnsUpdateID, "--tag=ok"},
		{"example.com", "--comment", "--dry-run"}, {"example.com", "--comment", "A\nB"}, {"example.com", "--comment", dnsUpdateAdded},
		{"example.com", "--clear-tags", "--tag=ok"}, {"example.com", "--clear-comment", "--comment=text"},
		{"example.com", "--requested-by", "a@example.org"}, {"example.com", "--requested-by", dnsUpdateBy, "--clear-requested-by"},
		{"example.com", "--clear-requested-by=true"}, {"example.com", "--tags=a,b", "--remove-tag=A"},
		{"example.com", "--tag", "--dry-run"}, {"example.com", "--tag", "a", "--yes"},
	} {
		a, transport, _ := dnsUpdateFixture(t)
		if err := a.dispatch(append([]string{"dns", "update"}, args...)); err == nil || len(transport.requests) != 0 {
			t.Errorf("expected rejection for %v, got %v, %v", args, err, transport.requests)
		}
	}
}

func TestDNSUpdateRequiresUniqueMatchAndConfirmation(t *testing.T) {
	record := map[string]any{"id": dnsUpdateID, "name": "example.com", "type": "MX", "content": "mx.test", "priority": 0}
	a, transport, _ := dnsUpdateFixture(t, record,
		map[string]any{"id": dnsUpdateOther, "name": "example.com", "type": "MX", "content": "mx.test", "priority": 20})
	cmd := []string{"dns", "update", "example.com", "MX", "--tag", "ops"}
	for _, flags := range [][]string{nil, {"--content=mx.test"}, {"--content=mx.test", "--priority=30"}, {"--content=other.test"}} {
		if err := a.dispatch(append(cmd, flags...)); err == nil || dnsAddMutationCount(transport.requests) != 0 {
			t.Fatalf("expected selection to fail: %v, %v", flags, err)
		}
	}
	// An accepted write must return the intended record and metadata.
	a.client.transport = dnsAddTransportFunc(func(ctx context.Context, req request) (response, error) {
		if req.Method == http.MethodPatch {
			return dnsAddTestResponse(record), nil
		}
		return transport.Do(ctx, req)
	})
	if err := a.dispatch(append(cmd, "--id", dnsUpdateID)); err == nil || !strings.Contains(err.Error(), "did not confirm") {
		t.Fatalf("unconfirmed write: %v", err)
	}
	record["tags"] = []string{"ops"}
	unconfirmed := maps.Clone(record)
	delete(unconfirmed, "tags")
	if dnsMetadataConfirmed(record, unconfirmed, map[string]any{"tags": []string{}}) {
		t.Fatal("an omitted tag list cannot confirm removal of the last tag")
	}
}
