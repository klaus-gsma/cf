package app

import (
	"context"
	"net/http"
	"strings"
	"testing"
)

const (
	mailSetupSPFID  = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	mailSetupMSMX   = "example-com0i1i.mail.protection.outlook.com"
	mailSetupAuthor = "Added by: Ada Lovelace <ada@example.com>"
)

func mailSetupTXT(id, value string) map[string]any {
	return map[string]any{"id": id, "type": "TXT", "name": "example.com", "content": value}
}

func TestMailSetupPreviewApplyAndRepeat(t *testing.T) {
	const before = "v=spf1 ip4:192.0.2.1 include:vendor.test ~all"
	const after = "v=spf1 ip4:192.0.2.1 include:vendor.test include:spf.protection.outlook.com ~all"
	spf := mailSetupTXT(mailSetupSPFID, `"v=spf1 ip4:192.0.2.1 " "include:vendor.test ~all"`)
	spf["comment"] = "Existing sender list"
	spf["tags"] = []string{"keep"}
	records := []map[string]any{spf, mailSetupTXT("other", "unrelated")}
	a, transport, out, _ := newDNSBatchTestApp(t, records)
	a.env.values["CF_ZONE_ID"] = dnsAddTestZoneID
	args := []string{"EXAMPLE.com.", "microsoft365", "--mx", strings.ToUpper(mailSetupMSMX) + ".", "--priority", "0", "--verification=MS=ms1234", "--json"}
	if err := a.runMailSetup(args); err != nil {
		t.Fatal(err)
	}
	var plan mailSetupPlan
	if err := decodeJSON(out.Bytes(), &plan); err != nil || plan.Action != "planned" || !plan.DryRun ||
		plan.SPFBefore != before || len(plan.Creates) != 2 || len(plan.Patches) != 1 || dnsAddMutationCount(transport.base.requests) != 0 {
		t.Fatalf("preview=%s error=%v", out, err)
	}
	mx := map[string]any{"name": "example.com", "type": "MX", "content": mailSetupMSMX, "priority": 0, "id": "mx"}
	verification := mailSetupTXT("verify", "MS=ms1234")
	for _, r := range []map[string]any{mx, verification} {
		r["comment"], r["ttl"], r["proxied"] = mailSetupAuthor, 1, false
	}
	updated := mailSetupTXT(mailSetupSPFID, after)
	reply := dnsAddTestResponse(map[string]any{"patches": []any{updated}, "posts": []any{verification, mx}})
	transport.batchResponse = &reply
	out.Reset()
	if err := a.runMailSetup(append(args, "--yes")); err != nil {
		t.Fatal(err)
	}
	batch := dnsSetTestBatch(t, transport.base.requests)
	posts := batchItems(batch.body, "posts")
	patches := batchItems(batch.body, "patches")
	if !strings.Contains(out.String(), `"action":"applied"`) || len(patches) != 1 || len(posts) != 2 || len(batchItems(batch.body, "deletes"))+len(batchItems(batch.body, "puts")) != 0 {
		t.Fatalf("invalid batch %v, output %s", batch, out)
	}
	patch, _ := mapValue(patches[0])
	target, _ := mapValue(posts[1])
	if len(patch) != 2 || patch["id"] != mailSetupSPFID || patch["content"] != "\""+after+"\"" ||
		target["content"] != mailSetupMSMX || stringValue(target["priority"]) != "0" || target["proxied"] != false || target["comment"] == nil {
		t.Fatalf("unexpected write %#v", batch.body)
	}
	transport.base.records = []map[string]any{updated, mx, verification}
	out.Reset()
	if err := a.runMailSetup(append(args, "--yes")); err != nil || !strings.Contains(out.String(), `"action":"unchanged"`) || dnsAddMutationCount(transport.base.requests) != 1 {
		t.Fatalf("repeat %v, output %s, requests %v", err, out, transport.base.requests)
	}
}

func TestMailSetupGooglePreview(t *testing.T) {
	for _, legacy := range []bool{true, false} {
		var records []map[string]any
		if legacy {
			records = append(records, map[string]any{"name": "example.com", "type": "MX", "content": "ASPMX.L.GOOGLE.COM.", "priority": 1, "id": "old"})
		}
		a, tr, out, _ := newDNSBatchTestApp(t, records)
		if err := a.runMailSetup([]string{"example.com", "google-workspace", "--zone", dnsAddTestZoneID, "--verification", "google-site-verification=ABC_123", "-n"}); err != nil {
			t.Fatal(err)
		}
		s := out.String()
		if !strings.Contains(s, "v=spf1 include:_spf.google.com ~all") || !strings.Contains(s, "google-site-verification=ABC_123") ||
			strings.Contains(s, "smtp.google.com") == legacy || strings.Contains(s, "alt4.aspmx.l.google.com") != legacy || dnsAddMutationCount(tr.base.requests) != 0 {
			t.Fatalf("legacy=%v, got %s", legacy, s)
		}
	}
}

func TestMailSetupCloudflareUsesAssignedPriorities(t *testing.T) {
	a, tr, out, _ := newDNSBatchTestApp(t, nil)
	routes := []map[string]any{
		{"name": "@", "type": "MX", "content": "route1.mx.cloudflare.net", "priority": 12},
		{"name": "example.com", "type": "MX", "content": "route2.mx.cloudflare.net", "priority": 35},
		{"name": "example.com.", "type": "MX", "content": "route3.mx.cloudflare.net", "priority": 77},
		{"name": "example.com", "type": "TXT", "content": "ignore"},
	}
	a.client.transport = dnsAddTransportFunc(func(ctx context.Context, req request) (response, error) {
		if req.Method == http.MethodGet && strings.HasSuffix(req.URL, "/zones/"+dnsAddTestZoneID+"/email/routing/dns") {
			return dnsAddTestResponse(routes), nil
		}
		return tr.Do(ctx, req)
	})
	args := []string{"example.com", "cloudflare", "--zone", dnsAddTestZoneID}
	if err := a.runMailSetup(args); err != nil {
		t.Fatal(err)
	}
	for _, part := range []string{"priority=12 route1", "priority=35 route2", "priority=77 route3", "include:_spf.mx.cloudflare.net ~all"} {
		if !strings.Contains(out.String(), part) {
			t.Fatalf("missing %q in %s", part, out)
		}
	}
	routes[0]["content"] = "other.test"
	if err := a.runMailSetup(append(args, "--yes")); err == nil || dnsAddMutationCount(tr.base.requests) != 0 || strings.Contains(out.String(), "ignore") {
		t.Fatalf("unexpected assignments or write: %v, %s", err, out)
	}
}

func TestMailSetupConflictsAbortBeforeWriting(t *testing.T) {
	for _, records := range [][]map[string]any{
		{{"name": "example.com", "type": "MX", "content": "other.test", "priority": 0, "id": "old"}},
		{{"name": "example.com", "type": "MX", "content": "smtp.google.com", "priority": 42, "id": "old"}},
		{mailSetupTXT("one", "v=spf1 -all"), mailSetupTXT("two", "v=spf1 ~all")},
		{mailSetupTXT(mailSetupSPFID, "v=spf1 -include:_spf.google.com -all")},
		{mailSetupTXT(mailSetupSPFID, "v=spf1 -all include:_spf.google.com")},
		{mailSetupTXT(mailSetupSPFID, "v=spf1 broken -all")},
		{mailSetupTXT(mailSetupSPFID, "v=spf1 "+strings.Repeat("mx ", 10)+"~all")},
	} {
		a, tr, _, _ := newDNSBatchTestApp(t, records)
		err := a.runMailSetup([]string{"example.com", "google-workspace", "--yes", "--zone", dnsAddTestZoneID})
		if err == nil || dnsAddMutationCount(tr.base.requests) != 0 {
			t.Fatalf("records %v, err %v, requests %v", records, err, tr.base.requests)
		}
	}
}

func TestMailSetupValidation(t *testing.T) {
	for _, args := range [][]string{
		{"192.0.2.1", "cloudflare"},
		{"example.com", "microsoft365"}, {"example.com", "microsoft365", "--mx", "mx.example.com"},
		{"example.com", "microsoft365", "--mx", mailSetupMSMX, "--priority", "65536"},
		{"example.com", "microsoft365", "--mx", mailSetupMSMX, "--verification", "v=spf1 +all"},
		{"example.com", "google-workspace", "--verification", "MS=ms1234"},
		{"example.com", "google-workspace", "--priority", "0"}, {"example.com", "cloudflare", "--dry-run", "--yes"},
		{"example.com", "cloudflare", "--zone", "--dry-run"}, {"*.example.com", "google-workspace"},
	} {
		a, tr, _, _ := newDNSBatchTestApp(t, nil)
		if err := a.runMailSetup(args); err == nil || len(tr.base.requests) != 0 {
			t.Fatalf("invalid args %v, err %v", args, err)
		}
	}
}

func TestMailSetupPreservesRedirectAndRecognizesEquivalentInclude(t *testing.T) {
	template := mailSetupTemplate{include: "include:_spf.google.com"}
	const existing = "v=spf1 ip4:192.0.2.10 redirect=vendor.test"
	if got, err := template.mergeSPF(existing); err != nil || got != "v=spf1 ip4:192.0.2.10 include:_spf.google.com redirect=vendor.test" {
		t.Fatalf("SPF redirect changed unexpectedly: %s, %v", got, err)
	}
	const same = "v=spf1 +INCLUDE:_SPF.Google.com. -all"
	if got, err := template.mergeSPF(same); err != nil || got != same {
		t.Fatalf("equivalent include changed: %s, %v", got, err)
	}
}

func TestMailSetupMissingBatchConfirmation(t *testing.T) {
	a, tr, out, _ := newDNSBatchTestApp(t, []map[string]any{mailSetupTXT(mailSetupSPFID, "v=spf1 -all")})
	reply := dnsAddTestResponse(map[string]any{"posts": []any{map[string]any{"id": "mx"}}})
	tr.batchResponse = &reply
	err := a.runMailSetup([]string{"example.com", "google-workspace", "--zone", dnsAddTestZoneID, "--yes"})
	if err == nil || !strings.Contains(err.Error(), "patches") || out.Len() != 0 || dnsAddMutationCount(tr.base.requests) != 1 {
		t.Fatalf("expected one failed batch, got %v, output %s", err, out)
	}
}

func TestMailSetupRequiresPostedMetadata(t *testing.T) {
	for _, tc := range []struct {
		name, field string
		value       any
	}{
		{"missing attribution", "comment", nil},
		{"different attribution", "comment", "unrelated"},
		{"wrong TTL", "ttl", 300},
		{"invalid TTL", "ttl", "1"},
		{"wrong proxy status", "proxied", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			spf := mailSetupTXT(mailSetupSPFID, "v=spf1 include:_spf.google.com ~all")
			a, tr, out, _ := newDNSBatchTestApp(t, []map[string]any{spf})
			mx := map[string]any{"id": "mx", "type": "MX", "name": "example.com", "content": "smtp.google.com", "priority": 1, "comment": mailSetupAuthor, "ttl": 1, "proxied": false}
			if tc.value == nil {
				delete(mx, tc.field)
			} else {
				mx[tc.field] = tc.value
			}
			reply := dnsAddTestResponse(map[string]any{"posts": []any{mx}})
			tr.batchResponse = &reply
			err := a.runMailSetup([]string{"example.com", "google-workspace", "--zone", dnsAddTestZoneID, "--yes"})
			if err == nil || !strings.Contains(err.Error(), "did not confirm") || out.Len() != 0 || dnsAddMutationCount(tr.base.requests) != 1 {
				t.Fatalf("expected an unconfirmed write with no retry, got %v, output %s", err, out)
			}
		})
	}
}
