package app

import (
	"bytes"
	"context"
	"net/http"
	"strings"
	"testing"
	"time"
)

type dnsImportAttributionTransport struct {
	t          *testing.T
	plan       string
	records    []map[string]any
	user       map[string]any
	userStatus int
	forbidUser bool
	requests   []dnsImportTestRequest
}

func (transport *dnsImportAttributionTransport) Do(_ context.Context, input request) (response, error) {
	transport.t.Helper()
	var body map[string]any
	if len(input.Body) > 0 {
		decoded, err := decodeAny(input.Body)
		if err != nil {
			transport.t.Fatalf("decode DNS import attribution request body: %v", err)
		}
		var ok bool
		body, ok = decoded.(map[string]any)
		if !ok {
			transport.t.Fatalf("DNS import attribution request body = %#v, want object", decoded)
		}
	}
	transport.requests = append(transport.requests, dnsImportTestRequest{
		method: input.Method,
		url:    input.URL,
		body:   body,
	})

	switch {
	case input.Method == http.MethodGet && strings.HasSuffix(input.URL, "/user"):
		if transport.forbidUser {
			transport.t.Fatal("DNS import unexpectedly resolved the actor after planning a non-applicable import")
		}
		if transport.userStatus != 0 {
			return response{
				Status:  transport.userStatus,
				Headers: make(http.Header),
				Body: compactJSON(map[string]any{
					"success": false,
					"errors": []any{map[string]any{
						"code": 9109, "message": "User Details Read is required",
					}},
				}),
			}, nil
		}
		user := transport.user
		if user == nil {
			user = map[string]any{
				"id": "current-user-id", "first_name": "Ada", "last_name": "Lovelace", "email": "ada@example.com",
			}
		}
		return dnsImportTestResponse(user), nil
	case input.Method == http.MethodGet && strings.HasSuffix(input.URL, "/zones/"+dnsImportTestZoneID):
		zone := map[string]any{
			"id": dnsImportTestZoneID, "name": "example.com", "status": "active",
		}
		if transport.plan != "" {
			zone["plan"] = map[string]any{"legacy_id": transport.plan}
		}
		return dnsImportTestResponse(zone), nil
	case input.Method == http.MethodGet && strings.Contains(input.URL, "/dns_records?"):
		items := make([]any, 0, len(transport.records))
		for _, record := range transport.records {
			items = append(items, record)
		}
		return dnsImportTestResponse(items), nil
	case input.Method == http.MethodPost && strings.HasSuffix(input.URL, "/dns_records/batch"):
		return dnsImportTestResponse(map[string]any{
			"deletes": batchItems(body, "deletes"),
			"patches": batchItems(body, "patches"),
			"posts":   batchItems(body, "posts"),
			"puts":    batchItems(body, "puts"),
		}), nil
	default:
		transport.t.Fatalf("unexpected DNS import attribution request: %s %s", input.Method, input.URL)
		return response{}, nil
	}
}

func newDNSImportAttributionTestApp(t *testing.T, transport *dnsImportAttributionTransport) (*App, *bytes.Buffer, *bytes.Buffer) {
	t.Helper()
	output, errors := &bytes.Buffer{}, &bytes.Buffer{}
	application := &App{
		ctx: context.Background(), in: strings.NewReader(""), out: output, err: errors,
		env:  &Environment{values: map[string]string{}},
		auth: authConfig{mode: authToken, token: "test-token"},
	}
	application.client = &Client{
		base: "https://api.example.test", transport: transport,
		debug: func(string, ...any) {}, sleep: func(time.Duration) {}, retryWriter: errors,
	}
	return application, output, errors
}

func dnsImportAttributionRequestCount(requests []dnsImportTestRequest, method, suffix string) int {
	count := 0
	for _, request := range requests {
		if request.method == method && strings.HasSuffix(request.url, suffix) {
			count++
		}
	}
	return count
}

func dnsImportPlanText(output string) string {
	if end := strings.Index(output, "\nSummary:"); end >= 0 {
		if lineEnd := strings.Index(output[end+1:], "\n"); lineEnd >= 0 {
			return output[:end+1+lineEnd+1]
		}
	}
	return output
}

func TestDNSImportPaidAttributionUsesOneAPIIdentityForAllPosts(t *testing.T) {
	path := writeDNSImportTestFile(t, strings.Join([]string{
		"one.example.com. CNAME target.example.com. ; deployment note; Requested by: Grace Hopper <grace@example.com>",
		"two.example.com. CNAME target.example.com.",
		"three.example.com. CNAME target.example.com. ; Added by: Ada Lovelace <ADA@example.com>",
	}, "\n")+"\n")
	transport := &dnsImportAttributionTransport{t: t, plan: "business"}
	application, output, _ := newDNSImportAttributionTestApp(t, transport)

	if err := application.runDNSImport(dnsImportTestArgs(path, "--yes")); err != nil {
		t.Fatalf("paid-zone dns import: %v", err)
	}

	if got := dnsImportAttributionRequestCount(transport.requests, http.MethodGet, "/user"); got != 1 {
		t.Fatalf("GET /user count = %d, want one identity lookup for the whole import; requests = %#v", got, transport.requests)
	}
	batch := dnsImportBatchRequest(t, transport.requests)
	posts := dnsImportPostedRecords(t, batch)
	if len(posts) != 3 {
		t.Fatalf("batch posts = %#v, want three", posts)
	}
	wantComments := map[string]string{
		"one.example.com":   "deployment note; Requested by: Grace Hopper <grace@example.com>; Added by: Ada Lovelace <ada@example.com>",
		"two.example.com":   "Added by: Ada Lovelace <ada@example.com>",
		"three.example.com": "Added by: Ada Lovelace <ADA@example.com>",
	}
	for _, post := range posts {
		name := stringValue(post["name"])
		comment := stringValue(post["comment"])
		if comment != wantComments[name] {
			t.Errorf("%s comment = %q, want %q", name, comment, wantComments[name])
		}
		if strings.Count(strings.ToLower(comment), "added by:") != 1 {
			t.Errorf("%s comment = %q, want exactly one Added by role", name, comment)
		}
		if !strings.Contains(output.String(), "comment="+comment) {
			t.Errorf("printed plan does not show batch comment %q:\n%s", comment, output.String())
		}
	}

	recordsIndex, userIndex, batchIndex := -1, -1, -1
	for index, request := range transport.requests {
		switch {
		case request.method == http.MethodGet && strings.Contains(request.url, "/dns_records?"):
			recordsIndex = index
		case request.method == http.MethodGet && strings.HasSuffix(request.url, "/user"):
			userIndex = index
		case request.method == http.MethodPost:
			batchIndex = index
		}
	}
	if recordsIndex < 0 || userIndex <= recordsIndex || batchIndex <= userIndex {
		t.Fatalf("request order = %#v, want planning GET before attribution lookup before batch", transport.requests)
	}
}

func TestDNSImportFreeAttributionUsesLocalIdentityAndCompactsBindComment(t *testing.T) {
	path := writeDNSImportTestFile(t, strings.Join([]string{
		"one.example.com. A 192.0.2.10 ; operator note; Requested by: Grace Hopper <grace@example.com>",
		"two.example.com. A 192.0.2.11 ; Added by: Klaus Dudas <KLAUS@example.com>",
	}, "\n")+"\n")
	transport := &dnsImportAttributionTransport{t: t, plan: "free"}
	application, output, _ := newDNSImportAttributionTestApp(t, transport)
	application.env.values = map[string]string{
		"CF_FIRST_NAME": "Klaus", "CF_LAST_NAME": "Dudas", "CF_API_EMAIL": "klaus@example.com",
	}

	if err := application.runDNSImport(dnsImportTestArgs(path, "--yes")); err != nil {
		t.Fatalf("Free-zone dns import: %v", err)
	}

	if got := dnsImportAttributionRequestCount(transport.requests, http.MethodGet, "/user"); got != 0 {
		t.Fatalf("GET /user count = %d, configured identity must avoid profile lookup; requests = %#v", got, transport.requests)
	}
	if got := dnsImportAttributionRequestCount(transport.requests, http.MethodGet, "/zones/"+dnsImportTestZoneID); got != 1 {
		t.Fatalf("zone detail GET count = %d, want the one normal hydration lookup to also supply the plan", got)
	}
	posts := dnsImportPostedRecords(t, dnsImportBatchRequest(t, transport.requests))
	wantComments := map[string]string{
		"one.example.com": "operator note;R:<grace@example.com>;A:<klaus@example.com>",
		"two.example.com": "A:<KLAUS@example.com>",
	}
	for _, post := range posts {
		name := stringValue(post["name"])
		comment := stringValue(post["comment"])
		if comment != wantComments[name] {
			t.Errorf("%s comment = %q, want compact Free-zone comment %q", name, comment, wantComments[name])
		}
		if !strings.Contains(output.String(), "comment="+comment) {
			t.Errorf("printed plan does not show batch comment %q:\n%s", comment, output.String())
		}
	}
}

func TestDNSImportReplaceRRSetTreatsAdditionalIncomingRecordsAsCreates(t *testing.T) {
	existing := dnsImportExistingRecord("old-a", "A", "www.example.com", "192.0.2.1")
	existing["comment"] = "Added by: Previous Operator <previous@example.com>"
	path := writeDNSImportTestFile(t, strings.Join([]string{
		"www.example.com. A 192.0.2.2 ; replacement note; Requested by: Grace Hopper <grace@example.com>",
		"www.example.com. A 192.0.2.3 ; Added by: Ada Lovelace <ADA@example.com>",
	}, "\n")+"\n")
	transport := &dnsImportAttributionTransport{
		t: t, plan: "business", records: []map[string]any{existing},
	}
	application, _, _ := newDNSImportAttributionTestApp(t, transport)

	if err := application.runDNSImport(dnsImportTestArgs(path, "--replace-rrset", "--yes")); err != nil {
		t.Fatalf("replace-rrset dns import: %v", err)
	}

	batch := dnsImportBatchRequest(t, transport.requests)
	if deletes := batchItems(batch.body, "deletes"); len(deletes) != 1 || stringValue(deletes[0].(map[string]any)["id"]) != "old-a" {
		t.Fatalf("batch deletes = %#v, want old RRset member", deletes)
	}
	posts := dnsImportPostedRecords(t, batch)
	if len(posts) != 2 {
		t.Fatalf("batch posts = %#v, want complete incoming RRset", posts)
	}
	wantComments := map[string]string{
		"192.0.2.2": "replacement note; Requested by: Grace Hopper <grace@example.com>; Added by: Ada Lovelace <ada@example.com>",
		"192.0.2.3": "Added by: Ada Lovelace <ADA@example.com>",
	}
	for _, post := range posts {
		comment := stringValue(post["comment"])
		if want := wantComments[stringValue(post["content"])]; comment != want {
			t.Errorf("replacement post %#v comment = %q, want %q", post, comment, want)
		}
		if strings.Contains(comment, "Previous Operator") || strings.Contains(comment, "Edited by") {
			t.Errorf("replacement create comment = %q, want incoming BIND comment plus Added by attribution", comment)
		}
	}
}

func TestDNSImportReplaceRRSetAttributesMatchedRecordsAsEdits(t *testing.T) {
	t.Run("exact RDATA and one-to-one replacement preserve history", func(t *testing.T) {
		exact := dnsImportExistingRecord("old-exact", "A", "www.example.com", "192.0.2.1")
		exact["comment"] = "Added by: Previous Operator <previous@example.com>"
		replaced := dnsImportExistingRecord("old-replaced", "A", "www.example.com", "192.0.2.2")
		replaced["comment"] = "Requested by: Grace Hopper <grace@example.com>; Added by: Previous Operator <previous@example.com>"
		path := writeDNSImportTestFile(t, strings.Join([]string{
			"www.example.com. A 192.0.2.1 ; exact-match note",
			"www.example.com. A 192.0.2.3 ; replacement note",
		}, "\n")+"\n")
		transport := &dnsImportAttributionTransport{
			t: t, plan: "business", records: []map[string]any{exact, replaced},
		}
		application, output, _ := newDNSImportAttributionTestApp(t, transport)

		if err := application.runDNSImport(dnsImportTestArgs(path, "--replace-rrset", "--yes")); err != nil {
			t.Fatalf("replace-rrset dns import: %v", err)
		}

		posts := dnsImportPostedRecords(t, dnsImportBatchRequest(t, transport.requests))
		wantComments := map[string]string{
			"192.0.2.1": "exact-match note; Added by: Previous Operator <previous@example.com>; Edited by: Ada Lovelace <ada@example.com>",
			"192.0.2.3": "replacement note; Requested by: Grace Hopper <grace@example.com>; Added by: Previous Operator <previous@example.com>; Edited by: Ada Lovelace <ada@example.com>",
		}
		for _, post := range posts {
			comment := stringValue(post["comment"])
			if want := wantComments[stringValue(post["content"])]; comment != want {
				t.Errorf("replacement post %#v comment = %q, want edited attribution %q", post, comment, want)
			}
			if !strings.Contains(output.String(), "comment="+comment) {
				t.Errorf("printed plan does not show edited batch comment %q:\n%s", comment, output.String())
			}
		}
		if got := dnsImportAttributionRequestCount(transport.requests, http.MethodGet, "/user"); got != 1 {
			t.Fatalf("GET /user count = %d, want one identity lookup for both edits", got)
		}
	})

	t.Run("Free one-to-one replacement uses compact editor", func(t *testing.T) {
		existing := dnsImportExistingRecord("old-a", "A", "www.example.com", "192.0.2.1")
		existing["comment"] = "Requested by: Grace Hopper <grace@example.com>; Added by: Previous Operator <previous@example.com>"
		path := writeDNSImportTestFile(t, "www.example.com. A 192.0.2.2 ; replacement note\n")
		transport := &dnsImportAttributionTransport{
			t: t, plan: "free", records: []map[string]any{existing},
		}
		application, _, _ := newDNSImportAttributionTestApp(t, transport)
		application.env.values = map[string]string{
			"CF_FIRST_NAME": "Klaus", "CF_LAST_NAME": "Dudas", "CF_API_EMAIL": "klaus@example.com",
		}

		if err := application.runDNSImport(dnsImportTestArgs(path, "--replace-rrset", "--yes")); err != nil {
			t.Fatalf("Free replace-rrset dns import: %v", err)
		}
		posts := dnsImportPostedRecords(t, dnsImportBatchRequest(t, transport.requests))
		if len(posts) != 1 {
			t.Fatalf("batch posts = %#v, want one", posts)
		}
		want := "replacement note;R:<grace@example.com>;A:<previous@example.com>;E:<klaus@example.com>"
		if got := stringValue(posts[0]["comment"]); got != want {
			t.Fatalf("Free replacement comment = %q, want %q", got, want)
		}
	})

	t.Run("cross-type replacement is a create", func(t *testing.T) {
		existing := dnsImportExistingRecord("old-cname", "CNAME", "www.example.com", "old.example.net")
		existing["comment"] = "Added by: Previous Operator <previous@example.com>"
		path := writeDNSImportTestFile(t, "www.example.com. A 192.0.2.10 ; new address\n")
		transport := &dnsImportAttributionTransport{
			t: t, plan: "business", records: []map[string]any{existing},
		}
		application, _, _ := newDNSImportAttributionTestApp(t, transport)

		if err := application.runDNSImport(dnsImportTestArgs(path, "--replace-rrset", "--yes")); err != nil {
			t.Fatalf("cross-type replace-rrset dns import: %v", err)
		}
		posts := dnsImportPostedRecords(t, dnsImportBatchRequest(t, transport.requests))
		if len(posts) != 1 {
			t.Fatalf("batch posts = %#v, want one", posts)
		}
		want := "new address; Added by: Ada Lovelace <ada@example.com>"
		if got := stringValue(posts[0]["comment"]); got != want {
			t.Fatalf("cross-type replacement comment = %q, want create attribution %q", got, want)
		}
	})
}

func TestDNSImportDryRunPlanMatchesAttributedBatchPlan(t *testing.T) {
	path := writeDNSImportTestFile(t, "www.example.com. CNAME target.example.com. ; release note\n")

	dryTransport := &dnsImportAttributionTransport{t: t, plan: "business"}
	dryApplication, dryOutput, _ := newDNSImportAttributionTestApp(t, dryTransport)
	if err := dryApplication.runDNSImport(dnsImportTestArgs(path, "--dry-run")); err != nil {
		t.Fatalf("dry-run dns import: %v", err)
	}
	if got := dnsImportAttributionRequestCount(dryTransport.requests, http.MethodPost, "/dns_records/batch"); got != 0 {
		t.Fatalf("dry run made %d batch request(s): %#v", got, dryTransport.requests)
	}

	applyTransport := &dnsImportAttributionTransport{t: t, plan: "business"}
	applyApplication, applyOutput, _ := newDNSImportAttributionTestApp(t, applyTransport)
	if err := applyApplication.runDNSImport(dnsImportTestArgs(path, "--yes")); err != nil {
		t.Fatalf("applied dns import: %v", err)
	}
	if got, want := dnsImportPlanText(dryOutput.String()), dnsImportPlanText(applyOutput.String()); got != want {
		t.Fatalf("dry-run plan differs from applied plan:\ndry:\n%s\napply:\n%s", got, want)
	}
	post := dnsImportPostedRecords(t, dnsImportBatchRequest(t, applyTransport.requests))[0]
	comment := stringValue(post["comment"])
	if comment != "release note; Added by: Ada Lovelace <ada@example.com>" || !strings.Contains(dryOutput.String(), "comment="+comment) {
		t.Fatalf("dry-run output = %q, applied comment = %q", dryOutput.String(), comment)
	}
}

func TestDNSImportNoOpDoesNotResolveAttribution(t *testing.T) {
	path := writeDNSImportTestFile(t, "www.example.com. A 192.0.2.10\n")
	tests := []struct {
		name  string
		extra []string
	}{
		{name: "unchanged"},
		{name: "force-skipped duplicate", extra: []string{"--force", "--yes"}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			transport := &dnsImportAttributionTransport{
				t: t,
				records: []map[string]any{
					dnsImportExistingRecord("existing-a", "A", "www.example.com", "192.0.2.10"),
				},
				// Deliberately omit the zone plan: a no-op must not perform a
				// second zone lookup just to determine the comment limit.
			}
			application, _, _ := newDNSImportAttributionTestApp(t, transport)
			args := dnsImportTestArgs(path, test.extra...)
			if err := application.runDNSImport(args); err != nil {
				t.Fatalf("no-op dns import: %v", err)
			}
			if got := dnsImportAttributionRequestCount(transport.requests, http.MethodGet, "/user"); got != 0 {
				t.Fatalf("no-op GET /user count = %d, want zero; requests = %#v", got, transport.requests)
			}
			if got := dnsImportAttributionRequestCount(transport.requests, http.MethodGet, "/zones/"+dnsImportTestZoneID); got != 1 {
				t.Fatalf("zone detail GET count = %d, want only normal hydration and no comment-plan lookup", got)
			}
			if got := dnsImportAttributionRequestCount(transport.requests, http.MethodPost, "/dns_records/batch"); got != 0 {
				t.Fatalf("no-op made %d batch request(s): %#v", got, transport.requests)
			}
		})
	}
}

func TestDNSImportAttributionFailuresAreAtomic(t *testing.T) {
	path := writeDNSImportTestFile(t, "www.example.com. A 192.0.2.10\n")

	t.Run("user lookup fails", func(t *testing.T) {
		transport := &dnsImportAttributionTransport{t: t, plan: "business", userStatus: http.StatusForbidden}
		application, output, _ := newDNSImportAttributionTestApp(t, transport)
		err := application.runDNSImport(dnsImportTestArgs(path, "--yes"))
		if err == nil || !strings.Contains(err.Error(), "GET /user failed") || !strings.Contains(err.Error(), "User Details Read") {
			t.Fatalf("dns import error = %v, want actionable attribution identity failure", err)
		}
		if got := dnsImportAttributionRequestCount(transport.requests, http.MethodPost, "/dns_records/batch"); got != 0 {
			t.Fatalf("identity failure made %d batch request(s): %#v", got, transport.requests)
		}
		if strings.Contains(output.String(), "DNS import plan") {
			t.Fatalf("unattributed plan was printed before attribution failed: %q", output.String())
		}
	})

	t.Run("zone plan lookup fails", func(t *testing.T) {
		transport := &dnsImportAttributionTransport{t: t}
		application, output, _ := newDNSImportAttributionTestApp(t, transport)
		application.env.values = map[string]string{
			"CF_FIRST_NAME": "Klaus", "CF_LAST_NAME": "Dudas", "CF_API_EMAIL": "klaus@example.com",
		}
		err := application.runDNSImport(dnsImportTestArgs(path, "--yes"))
		if err == nil || !strings.Contains(err.Error(), "plan needed to determine the DNS comment limit") {
			t.Fatalf("dns import error = %v, want missing-plan attribution failure", err)
		}
		if got := dnsImportAttributionRequestCount(transport.requests, http.MethodGet, "/zones/"+dnsImportTestZoneID); got != 2 {
			t.Fatalf("zone detail GET count = %d, want hydration plus one attribution plan lookup", got)
		}
		if got := dnsImportAttributionRequestCount(transport.requests, http.MethodGet, "/user"); got != 0 {
			t.Fatalf("configured identity unexpectedly used GET /user %d time(s)", got)
		}
		if got := dnsImportAttributionRequestCount(transport.requests, http.MethodPost, "/dns_records/batch"); got != 0 {
			t.Fatalf("plan lookup failure made %d batch request(s): %#v", got, transport.requests)
		}
		if strings.Contains(output.String(), "DNS import plan") {
			t.Fatalf("unattributed plan was printed before plan lookup failed: %q", output.String())
		}
	})
}

func TestDNSImportOverBatchLimitFailsBeforeAttributionLookups(t *testing.T) {
	var zone strings.Builder
	for index := 0; index < 201; index++ {
		zone.WriteString("host")
		zone.WriteString(string(rune('a' + index%26)))
		zone.WriteString(string(rune('a' + (index/26)%26)))
		zone.WriteString(".example.com. A 192.0.2.10\n")
	}
	path := writeDNSImportTestFile(t, zone.String())
	transport := &dnsImportAttributionTransport{
		t: t,
		// There is deliberately no plan in the normal zone hydration response.
		// If the import tries to attribute these unappliable posts, GET /user
		// fails the test immediately and a plan lookup would be observable below.
		forbidUser: true,
	}
	application, _, _ := newDNSImportAttributionTestApp(t, transport)

	err := application.runDNSImport(dnsImportTestArgs(path, "--yes"))
	if err == nil || !strings.Contains(err.Error(), "201 batch operations") || !strings.Contains(err.Error(), "200") {
		t.Fatalf("dns import error = %v, want all-plan-safe batch limit failure", err)
	}
	if got := dnsImportAttributionRequestCount(transport.requests, http.MethodGet, "/zones/"+dnsImportTestZoneID); got != 1 {
		t.Fatalf("zone detail GET count = %d, want only normal hydration and no attribution plan lookup", got)
	}
	if got := dnsImportAttributionRequestCount(transport.requests, http.MethodPost, "/dns_records/batch"); got != 0 {
		t.Fatalf("over-limit import made %d batch request(s): %#v", got, transport.requests)
	}
}
