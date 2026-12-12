package app

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestDNSCAAAddUsesStructuredPayload(t *testing.T) {
	application, transport, _, errors := newDNSAddTestApp(t, nil, nil)
	if err := application.runDNS([]string{
		"caa", "add", "example.com", "0", "issue", "amazontrust.com", "--zone", dnsAddTestZoneID,
	}); err != nil {
		t.Fatalf("dns caa add: %v", err)
	}
	post := transport.requests[len(transport.requests)-1]
	if post.method != http.MethodPost {
		t.Fatalf("last request = %#v, want POST", post)
	}
	if _, exists := post.body["content"]; exists {
		t.Fatalf("CAA request unexpectedly contains content: %#v", post.body)
	}
	data, ok := post.body["data"].(map[string]any)
	if !ok {
		t.Fatalf("CAA request data = %#v, want object", post.body["data"])
	}
	if fmt.Sprint(data["flags"]) != "0" || stringValue(data["tag"]) != "issue" || stringValue(data["value"]) != "amazontrust.com" {
		t.Fatalf("CAA request data = %#v", data)
	}
	if errors.Len() != 0 {
		t.Fatalf("stderr = %q", errors.String())
	}
}

func TestGenericDNSCAAAddUsesStructuredPayload(t *testing.T) {
	application, transport, _, _ := newDNSAddTestApp(t, nil, nil)
	if err := application.runDNSWrite("add", dnsAddArgs("example.com", "CAA", `0 issue "amazontrust.com"`)); err != nil {
		t.Fatalf("dns add CAA: %v", err)
	}
	post := transport.requests[len(transport.requests)-1]
	if _, exists := post.body["content"]; exists {
		t.Fatalf("CAA request unexpectedly contains content: %#v", post.body)
	}
	data := post.body["data"].(map[string]any)
	if stringValue(data["tag"]) != "issue" || stringValue(data["value"]) != "amazontrust.com" {
		t.Fatalf("CAA request data = %#v", data)
	}
}

func TestDNSCAARemoveDeletesOnlyExactTuple(t *testing.T) {
	records := []any{
		map[string]any{
			"id": "keep", "type": "CAA", "name": "example.com", "content": `0 issue "amazontrust.com"`,
			"data": map[string]any{"flags": float64(0), "tag": "issue", "value": "amazontrust.com"},
		},
		map[string]any{
			"id": "remove", "type": "CAA", "name": "example.com", "content": `0 issuewild "awstrust.com"`,
			"data": map[string]any{"flags": float64(0), "tag": "issuewild", "value": "awstrust.com"},
		},
	}
	var deleted []string
	transport := dnsAddTransportFunc(func(_ context.Context, input request) (response, error) {
		switch {
		case input.Method == http.MethodGet && strings.Contains(input.URL, "/dns_records?"):
			return dnsAddTestResponse(records), nil
		case input.Method == http.MethodDelete && strings.Contains(input.URL, "/dns_records/"):
			deleted = append(deleted, input.URL[strings.LastIndex(input.URL, "/")+1:])
			return dnsAddTestResponse(map[string]any{"id": deleted[len(deleted)-1]}), nil
		default:
			t.Fatalf("unexpected CAA request: %s %s", input.Method, input.URL)
			return response{}, nil
		}
	})
	output, errors := &bytes.Buffer{}, &bytes.Buffer{}
	application := &App{
		ctx: context.Background(), in: strings.NewReader(""), out: output, err: errors,
		env: &Environment{values: map[string]string{}},
	}
	application.client = &Client{
		base: "https://api.example.test", transport: transport,
		debug: func(string, ...any) {}, sleep: func(time.Duration) {}, retryWriter: errors,
	}
	if err := application.runDNS([]string{
		"caa", "remove", "example.com", "0", "issuewild", "awstrust.com", "--zone", dnsAddTestZoneID, "--yes",
	}); err != nil {
		t.Fatalf("dns caa remove: %v", err)
	}
	if len(deleted) != 1 || deleted[0] != "remove" {
		t.Fatalf("deleted IDs = %#v, want [remove]", deleted)
	}
	if !strings.Contains(output.String(), "deleted CAA example.com") || errors.Len() != 0 {
		t.Fatalf("stdout=%q stderr=%q", output.String(), errors.String())
	}
}

func TestDNSCAARemoveAllDeletesOnlyCAAAtExactOwner(t *testing.T) {
	pages := [][]map[string]any{{
		{"id": "remove-issue", "type": "CAA", "name": "example.com", "content": `0 issue "digicert.com"`, "data": map[string]any{"flags": 0, "tag": "issue", "value": "digicert.com"}},
		{"id": "remove-wild", "type": "CAA", "name": "example.com.", "content": `0 issuewild "pki.goog"`, "data": map[string]any{"flags": 0, "tag": "issuewild", "value": "pki.goog"}},
		{"id": "keep-a", "type": "A", "name": "example.com", "content": "192.0.2.10"},
		{"id": "keep-child", "type": "CAA", "name": "child.example.com", "content": `0 issue "amazontrust.com"`, "data": map[string]any{"flags": 0, "tag": "issue", "value": "amazontrust.com"}},
	}}
	args := []string{"caa", "remove", "example.com", "--all", "--zone", dnsAddTestZoneID}
	want := "remove-issue,remove-wild"
	got := runDNSDeleteNonInteractiveTest(t, pages, append(args, "--yes"))
	if strings.Join(got.deletes, ",") != want {
		t.Fatalf("deleted IDs = %#v, want %s", got.deletes, want)
	}

	application, transport, _, stderr := newDNSDeleteSubdomainsTestApp(t, pages, strings.NewReader("yes\n"))
	if err := application.runDNS(args); err != nil {
		t.Fatalf("dns caa remove --all with confirmation: %v", err)
	}
	if !strings.Contains(stderr.String(), "Delete 2 DNS records? [y/N]") {
		t.Fatalf("stderr = %q, want confirmation for both CAA records", stderr.String())
	}
	if strings.Join(transport.deletes, ",") != want {
		t.Fatalf("deleted IDs = %#v, want %s", transport.deletes, want)
	}
}

func TestDNSCAARemoveAllRejectsSelectors(t *testing.T) {
	for _, args := range [][]string{
		{"caa", "remove", "example.com", "--bundle", "aws", "--all", "--yes"},
		{"caa", "remove", "example.com", "0", "issue", "digicert.com", "--all", "--yes"},
		{"caa", "remove", "example.com", "--all", "--all", "--yes"},
	} {
		application, transport, _, _ := newDNSAddTestApp(t, nil, nil)
		err := application.runDNS(args)
		if err == nil || !strings.Contains(err.Error(), "--all") {
			t.Fatalf("runDNS(%q) error = %v, want --all conflict", args, err)
		}
		if len(transport.requests) != 0 {
			t.Fatalf("invalid --all deletion made API requests: %#v", transport.requests)
		}
	}
}

func TestDNSCAARejectsFlagsOutsideCloudflareRange(t *testing.T) {
	application, transport, _, _ := newDNSAddTestApp(t, nil, nil)
	err := application.runDNS([]string{
		"caa", "add", "example.com", "256", "issue", "amazontrust.com", "--zone", dnsAddTestZoneID,
	})
	if err == nil || !strings.Contains(err.Error(), "0 through 255") {
		t.Fatalf("error = %v, want flags range error", err)
	}
	if len(transport.requests) != 0 {
		t.Fatalf("invalid CAA record made API requests: %#v", transport.requests)
	}
}

func TestGenericDNSAddAcceptsBindFieldOrderWithTTL(t *testing.T) {
	application, transport, _, _ := newDNSAddTestApp(t, nil, nil)
	if err := application.runDNSWrite("add", []string{
		"example.com.", "300", "IN", "CAA", "0", "issue", "amazontrust.com", "--zone", dnsAddTestZoneID,
	}); err != nil {
		t.Fatalf("dns add CAA in BIND field order: %v", err)
	}
	post := transport.requests[len(transport.requests)-1]
	data, ok := post.body["data"].(map[string]any)
	if !ok || fmt.Sprint(data["flags"]) != "0" || stringValue(data["tag"]) != "issue" || stringValue(data["value"]) != "amazontrust.com" {
		t.Fatalf("CAA request data = %#v", post.body["data"])
	}
	if fmt.Sprint(post.body["ttl"]) != "300" {
		t.Fatalf("CAA request TTL = %#v, want 300", post.body["ttl"])
	}
}

func TestDNSCAAAddKeepsCompactCAASpecificSyntax(t *testing.T) {
	application, transport, _, _ := newDNSAddTestApp(t, nil, nil)
	err := application.runDNS([]string{
		"caa", "add", "example.com.", "CAA", "0", "issue", "amazontrust.com", "--zone", dnsAddTestZoneID,
	})
	if err == nil || !strings.Contains(err.Error(), "CAA flags") {
		t.Fatalf("error = %v, want compact-syntax flags error", err)
	}
	if len(transport.requests) != 0 {
		t.Fatalf("invalid dns caa syntax made API requests: %#v", transport.requests)
	}
}

func TestGenericDNSRemoveAcceptsBindCAARecord(t *testing.T) {
	pages := [][]map[string]any{{
		{
			"id": "remove-caa", "type": "CAA", "name": "example.com", "content": `0 issue "amazontrust.com"`,
			"data": map[string]any{"flags": float64(0), "tag": "issue", "value": "amazontrust.com"},
		},
		{
			"id": "keep-caa", "type": "CAA", "name": "example.com", "content": `0 issuewild "amazontrust.com"`,
			"data": map[string]any{"flags": float64(0), "tag": "issuewild", "value": "amazontrust.com"},
		},
	}}
	got := runDNSDeleteNonInteractiveTest(t, pages, []string{
		"remove", "example.com.", "CAA", "0", "issue", "amazontrust.com", "--zone", dnsAddTestZoneID, "--yes",
	})
	if strings.Join(got.deletes, ",") != "remove-caa" {
		t.Fatalf("deleted IDs = %#v, want [remove-caa]", got.deletes)
	}
}

func TestGenericDNSAddAcceptsSeparateCAARDataFields(t *testing.T) {
	application, transport, _, _ := newDNSAddTestApp(t, nil, nil)
	if err := application.runDNSWrite("add", []string{
		"example.com.", "CAA", "0", "issuewild", "amazonaws.com", "--zone", dnsAddTestZoneID,
	}); err != nil {
		t.Fatalf("dns add CAA with separate RDATA fields: %v", err)
	}
	post := transport.requests[len(transport.requests)-1]
	data, ok := post.body["data"].(map[string]any)
	if !ok || stringValue(data["tag"]) != "issuewild" || stringValue(data["value"]) != "amazonaws.com" {
		t.Fatalf("CAA request data = %#v", post.body["data"])
	}
}

func TestDNSImportParsesBindCAARecord(t *testing.T) {
	records, err := parseDNSImport(strings.NewReader("example.com. 300 IN CAA 0 issue \"amazontrust.com\"\n"), "")
	if err != nil {
		t.Fatalf("parse CAA zone record: %v", err)
	}
	if len(records) != 1 {
		t.Fatalf("record count = %d, want 1", len(records))
	}
	payload := records[0].payload()
	data, ok := payload["data"].(map[string]any)
	if !ok || fmt.Sprint(data["flags"]) != "0" || stringValue(data["tag"]) != "issue" || stringValue(data["value"]) != "amazontrust.com" {
		t.Fatalf("CAA import payload = %#v", payload)
	}
	if _, exists := payload["content"]; exists {
		t.Fatalf("CAA import payload unexpectedly contains content: %#v", payload)
	}
}

func TestDNSCAAAddAWSBundleCreatesEightRecords(t *testing.T) {
	application, transport, _, _ := newDNSAddTestApp(t, nil, nil)
	if err := application.runDNS([]string{
		"caa", "add", "example.com", "--bundle", "aws", "--ttl", "300", "--zone", dnsAddTestZoneID,
	}); err != nil {
		t.Fatalf("dns caa add --bundle aws: %v", err)
	}
	want := []string{
		"issue:amazon.com", "issue:amazontrust.com", "issue:awstrust.com", "issue:amazonaws.com",
		"issuewild:amazon.com", "issuewild:amazontrust.com", "issuewild:awstrust.com", "issuewild:amazonaws.com",
	}
	var got []string
	for _, request := range transport.requests {
		if request.method != http.MethodPost || !strings.HasSuffix(request.url, "/dns_records") {
			continue
		}
		data, ok := request.body["data"].(map[string]any)
		if !ok {
			t.Fatalf("CAA bundle request data = %#v", request.body["data"])
		}
		if fmt.Sprint(data["flags"]) != "0" || fmt.Sprint(request.body["ttl"]) != "300" {
			t.Fatalf("CAA bundle request = %#v", request.body)
		}
		tags := dnsRecordTagValues(request.body)
		if strings.Join(tags, ",") != "caa-aws" {
			t.Fatalf("CAA bundle tags = %#v, want [caa-aws]", request.body["tags"])
		}
		got = append(got, stringValue(data["tag"])+":"+stringValue(data["value"]))
	}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("created CAA bundle records = %#v, want %#v", got, want)
	}
}

func TestDNSCAAAddCombinesAndDeduplicatesBundles(t *testing.T) {
	application, transport, _, _ := newDNSAddTestApp(t, nil, nil)
	if err := application.runDNS([]string{
		"caa", "add", "example.org",
		"--bundle", "digicert", "--bundle", "google", "--bundle", "gts",
		"--tag", "owner:dns",
		"--zone", dnsAddTestZoneID,
	}); err != nil {
		t.Fatalf("dns caa add with multiple bundles: %v", err)
	}
	want := []string{
		"issue:digicert.com", "issue:pki.goog",
		"issuewild:digicert.com", "issuewild:pki.goog",
	}
	var got []string
	for _, request := range transport.requests {
		if request.method == http.MethodPost && strings.HasSuffix(request.url, "/dns_records") {
			data := request.body["data"].(map[string]any)
			wantTag := "caa-digicert"
			if stringValue(data["value"]) == "pki.goog" {
				wantTag = "caa-google"
			}
			tags := dnsRecordTagValues(request.body)
			if strings.Join(tags, ",") != "owner:dns,"+wantTag {
				t.Fatalf("CAA bundle tags = %#v, want [owner:dns %s]", request.body["tags"], wantTag)
			}
			got = append(got, stringValue(data["tag"])+":"+stringValue(data["value"]))
		}
	}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("created records = %#v, want %#v", got, want)
	}
}

func TestDNSCAARemoveCombinesBundles(t *testing.T) {
	pages := [][]map[string]any{{
		{"id": "digicert-issue", "type": "CAA", "name": "example.org", "content": `0 issue "digicert.com"`, "data": map[string]any{"flags": float64(0), "tag": "issue", "value": "digicert.com"}},
		{"id": "google-issue", "type": "CAA", "name": "example.org", "content": `0 issue "pki.goog"`, "data": map[string]any{"flags": float64(0), "tag": "issue", "value": "pki.goog"}},
		{"id": "digicert-wild", "type": "CAA", "name": "example.org", "content": `0 issuewild "digicert.com"`, "data": map[string]any{"flags": float64(0), "tag": "issuewild", "value": "digicert.com"}},
		{"id": "google-wild", "type": "CAA", "name": "example.org", "content": `0 issuewild "pki.goog"`, "data": map[string]any{"flags": float64(0), "tag": "issuewild", "value": "pki.goog"}},
		{"id": "keep", "type": "CAA", "name": "example.org", "content": `0 issue "amazontrust.com"`, "data": map[string]any{"flags": float64(0), "tag": "issue", "value": "amazontrust.com"}},
	}}
	got := runDNSDeleteNonInteractiveTest(t, pages, []string{
		"caa", "remove", "example.org",
		"--bundle", "digicert", "--bundle=google",
		"--zone", dnsAddTestZoneID, "--yes",
	})
	want := "digicert-issue,google-issue,digicert-wild,google-wild"
	if strings.Join(got.deletes, ",") != want {
		t.Fatalf("deleted IDs = %#v, want %s", got.deletes, want)
	}
}

func TestDNSCAASingleIssuerBundlesCreateIssueAndIssuewild(t *testing.T) {
	for _, test := range []struct {
		bundle string
		issuer string
	}{
		{bundle: "digicert", issuer: "digicert.com"},
		{bundle: "google", issuer: "pki.goog"},
		{bundle: "letsencrypt", issuer: "letsencrypt.org"},
		{bundle: "sectigo", issuer: "sectigo.com"},
	} {
		t.Run(test.bundle, func(t *testing.T) {
			application, transport, _, _ := newDNSAddTestApp(t, nil, nil)
			if err := application.runDNS([]string{
				"caa", "add", "example.com", "--bundle=" + test.bundle, "--zone", dnsAddTestZoneID,
			}); err != nil {
				t.Fatalf("dns caa add --bundle %s: %v", test.bundle, err)
			}
			var got []string
			for _, request := range transport.requests {
				if request.method == http.MethodPost && strings.HasSuffix(request.url, "/dns_records") {
					data := request.body["data"].(map[string]any)
					got = append(got, stringValue(data["tag"])+":"+stringValue(data["value"]))
				}
			}
			want := []string{"issue:" + test.issuer, "issuewild:" + test.issuer}
			if strings.Join(got, ",") != strings.Join(want, ",") {
				t.Fatalf("created records = %#v, want %#v", got, want)
			}
		})
	}
}

func TestDNSCAAUnknownBundleFailsBeforeAPIRequests(t *testing.T) {
	application, transport, _, _ := newDNSAddTestApp(t, nil, nil)
	err := application.runDNS([]string{"caa", "add", "example.com", "--bundle", "unknown"})
	if err == nil || !strings.Contains(err.Error(), dnsCAABundleNames) {
		t.Fatalf("error = %v, want available bundle names", err)
	}
	if len(transport.requests) != 0 {
		t.Fatalf("unknown bundle made API requests: %#v", transport.requests)
	}
}

func TestDNSCAARemoveBundleDeletesOnlyExactBundleMembers(t *testing.T) {
	_, issuers, _ := dnsCAABundle("aws")
	page := make([]map[string]any, 0, len(issuers)*2+1)
	for index, fields := range dnsCAABundleRecords(issuers) {
		page = append(page, map[string]any{
			"id": fmt.Sprintf("aws-%d", index), "type": "CAA", "name": "example.com", "content": fields.content(),
			"data": fields.data(),
		})
	}
	page = append(page, map[string]any{
		"id": "keep-digicert", "type": "CAA", "name": "example.com", "content": `0 issue "digicert.com"`,
		"data": map[string]any{"flags": 0, "tag": "issue", "value": "digicert.com"},
	})
	got := runDNSDeleteNonInteractiveTest(t, [][]map[string]any{page}, []string{
		"caa", "remove", "example.com", "--bundle=aws", "--zone", dnsAddTestZoneID, "--yes",
	})
	if len(got.deletes) != 8 {
		t.Fatalf("deleted IDs = %#v, want eight AWS bundle records", got.deletes)
	}
	if strings.Contains(strings.Join(got.deletes, ","), "keep-digicert") {
		t.Fatalf("bundle removal deleted unrelated CAA record: %#v", got.deletes)
	}
}

func TestDNSCAARemoveAbsentBundleIsIdempotent(t *testing.T) {
	got := runDNSDeleteNonInteractiveTest(t, nil, []string{
		"caa", "remove", "example.com", "--bundle", "aws", "--zone", dnsAddTestZoneID, "--yes",
	})
	if len(got.deletes) != 0 {
		t.Fatalf("absent bundle deleted records: %#v", got.deletes)
	}
	if !strings.Contains(got.errors, "already absent") {
		t.Fatalf("stderr = %q, want idempotent no-op message", got.errors)
	}
}

func TestDNSCAADryRunAdd(t *testing.T) {
	for _, tc := range []struct {
		name  string
		args  []string
		count int
	}{
		{"single", []string{"caa", "create", "example.com", "0", "issue", "digicert.com", "--dry-run"}, 1},
		{"bundle", []string{"caa", "add", "example.com", "--dry-run", "--bundle", "digicert", "--bundle=digicert"}, 2},
		{"BIND", []string{"add", "example.com", "300", "IN", "CAA", "0", "issue", "digicert.com", "--dry-run"}, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			app, transport, out, _ := newDNSAddTestApp(t, nil, dnsPanicReader{})
			if err := app.runDNS(append(tc.args, "--zone", dnsAddTestZoneID)); err != nil {
				t.Fatal(err)
			}
			if len(transport.requests) == 0 || dnsAddMutationCount(transport.requests) != 0 {
				t.Fatalf("expected reads only, got %#v", transport.requests)
			}
			if strings.Count(out.String(), "Dry run: would create") != tc.count || !strings.Contains(out.String(), "digicert.com") || (tc.count > 1 && !strings.Contains(out.String(), "issuewild")) {
				t.Fatalf("unexpected creation preview: %q", out)
			}
		})
	}
}

func TestDNSCAADryRunDelete(t *testing.T) {
	pages := [][]map[string]any{{
		{"id": "single", "type": "CAA", "name": "example.com", "data": map[string]any{"flags": 0, "tag": "issue", "value": "digicert.com"}},
		{"id": "wild", "type": "CAA", "name": "example.com", "data": map[string]any{"flags": 0, "tag": "issuewild", "value": "digicert.com"}},
		{"id": "other", "type": "CAA", "name": "example.com", "content": `0 issue "pki.goog"`},
		{"id": "child", "type": "CAA", "name": "sub.example.com", "content": `0 issue "digicert.com"`},
	}}
	for _, tc := range []struct {
		name  string
		args  []string
		count int
	}{
		{"exact", []string{"caa", "delete", "example.com", "0", "issue", "digicert.com", "--dry-run"}, 1},
		{"bundle", []string{"caa", "rm", "example.com", "--dry-run", "--bundle=digicert", "--force"}, 2},
		{"all", []string{"caa", "remove", "example.com", "--dry-run", "--all", "--yes"}, 3},
		{"BIND", []string{"del", "example.com", "3600", "IN", "CAA", "0", "issue", "digicert.com", "--yes", "--dry-run"}, 1},
		{"generic", []string{"delete", "example.com", "CAA", "--dry-run"}, 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := runDNSDeleteNonInteractiveTest(t, pages, append(tc.args, "--zone", dnsAddTestZoneID))
			if len(got.deletes) != 0 || strings.Contains(got.errors, "[y/N]") {
				t.Fatalf("unexpected deletion or prompt: %#v", got)
			}
			if strings.Count(got.output, "Dry run: would delete") != tc.count || !strings.Contains(got.output, "digicert.com") || strings.Contains(got.output, "id=child") {
				t.Fatalf("unexpected deletion preview: %q", got.output)
			}
			for i, id := range []string{"single", "wild", "other"} {
				if strings.Contains(got.output, "id="+id) != (i < tc.count) {
					t.Errorf("unexpected selection for %s: %q", id, got.output)
				}
			}
		})
	}
}

func TestDNSCAARejectsMissingValuesBeforeDryRun(t *testing.T) {
	for _, args := range [][]string{
		{"add", "example.com", "CAA", "0", "issue", "--dry-run"},
		{"set", "example.com", "300", "IN", "CAA", "0", "issue", "--dry-run"},
		{"delete", "example.com", "CAA", "0", "issue", "--dry-run", "--yes"},
		{"caa", "add", "example.com", "0", "issue", "--dry-run"},
		{"caa", "remove", "example.com", "0", "issue", "--dry-run", "--yes"},
		{"caa", "add", "example.com", "--bundle", "--dry-run"},
		{"caa", "add", "example.com", "--bundle", "google", "--comment", "--dry-run"},
		{"caa", "delete", "example.com", "--all", "--zone", "--dry-run"},
		{"caa", "delete", "example.com", "--bundle", "google", "--zone", "--dry-run"},
		{"caa", "remove", "example.com", "0", "issue", "pki.goog", "--zone", "--dry-run"},
	} {
		app, transport, _, _ := newDNSAddTestApp(t, nil, dnsPanicReader{})
		app.env.values["CF_ZONE_ID"] = dnsAddTestZoneID
		if err := app.runDNS(args); err == nil || len(transport.requests) != 0 {
			t.Errorf("expected invalid %q to fail before requests, got err=%v requests=%v", args, err, transport.requests)
		}
	}
}
