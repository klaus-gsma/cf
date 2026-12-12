package app

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"strings"
	"testing"
	"time"
)

type dnsDeleteSubdomainsRequest struct {
	method string
	url    string
}

type dnsDeleteSubdomainsTransport struct {
	t        *testing.T
	pages    [][]map[string]any
	requests []dnsDeleteSubdomainsRequest
	deletes  []string
}

func (transport *dnsDeleteSubdomainsTransport) Do(_ context.Context, input request) (response, error) {
	transport.t.Helper()
	transport.requests = append(transport.requests, dnsDeleteSubdomainsRequest{
		method: input.Method,
		url:    input.URL,
	})

	switch {
	case input.Method == http.MethodGet && strings.HasSuffix(input.URL, "/zones/"+dnsAddTestZoneID):
		return dnsAddTestResponse(map[string]any{
			"id": dnsAddTestZoneID, "name": "example.com", "status": "active",
		}), nil
	case input.Method == http.MethodGet && strings.Contains(input.URL, "/dns_records?"):
		parsed, err := url.Parse(input.URL)
		if err != nil {
			transport.t.Fatalf("parse DNS list URL: %v", err)
		}
		query := parsed.Query()
		if query.Get("name.endswith") == "" && query.Get("name") == "" && query.Get("name.exact") == "" {
			transport.t.Fatalf("DNS list request has neither exact nor suffix name filter: %s", input.URL)
		}
		pages := transport.pages
		if len(pages) == 0 {
			pages = [][]map[string]any{{}}
		}
		pageNumber, err := strconv.Atoi(query.Get("page"))
		if err != nil || pageNumber < 1 || pageNumber > len(pages) {
			transport.t.Fatalf("DNS list page = %q, want 1..%d", query.Get("page"), len(pages))
		}
		items := make([]any, 0, len(pages[pageNumber-1]))
		for _, record := range pages[pageNumber-1] {
			items = append(items, record)
		}
		return response{
			Status:  http.StatusOK,
			Headers: make(http.Header),
			Body: compactJSON(map[string]any{
				"success": true,
				"result":  items,
				"result_info": map[string]any{
					"page":        pageNumber,
					"per_page":    100,
					"total_pages": len(pages),
				},
			}),
		}, nil
	case input.Method == http.MethodDelete && strings.Contains(input.URL, "/dns_records/"):
		id := path.Base(input.URL)
		transport.deletes = append(transport.deletes, id)
		return dnsAddTestResponse(map[string]any{"id": id}), nil
	default:
		transport.t.Fatalf("unexpected DNS delete request: %s %s", input.Method, input.URL)
		return response{}, nil
	}
}

func newDNSDeleteSubdomainsTestApp(t *testing.T, pages [][]map[string]any, input io.Reader) (*App, *dnsDeleteSubdomainsTransport, *bytes.Buffer, *bytes.Buffer) {
	t.Helper()
	if input == nil {
		input = strings.NewReader("")
	}
	output, errors := &bytes.Buffer{}, &bytes.Buffer{}
	transport := &dnsDeleteSubdomainsTransport{t: t, pages: pages}
	application := &App{
		ctx: context.Background(), in: input, out: output, err: errors,
		env: &Environment{values: map[string]string{}},
	}
	application.client = &Client{
		base: "https://api.example.test", transport: transport,
		debug: func(string, ...any) {}, sleep: func(time.Duration) {}, retryWriter: errors,
	}
	return application, transport, output, errors
}

func dnsDeleteSubdomainsRecord(id, recordType, name, content string) map[string]any {
	return map[string]any{
		"id": id, "type": recordType, "name": name, "content": content,
		"proxied": false, "ttl": 300,
	}
}

func dnsDeleteSubdomainsArgs(name string, extra ...string) []string {
	args := []string{name, "--zone", dnsAddTestZoneID}
	return append(args, extra...)
}

func dnsDeleteSubdomainsListPages(t *testing.T, requests []dnsDeleteSubdomainsRequest, filterName string) []int {
	t.Helper()
	var pages []int
	for _, request := range requests {
		if request.method != http.MethodGet || !strings.Contains(request.url, "/dns_records?") {
			continue
		}
		parsed, err := url.Parse(request.url)
		if err != nil {
			t.Fatalf("parse recorded DNS list URL: %v", err)
		}
		query := parsed.Query()
		if query.Get(filterName) == "" {
			continue
		}
		pageNumber, err := strconv.Atoi(query.Get("page"))
		if err != nil {
			t.Fatalf("parse recorded DNS list page: %v", err)
		}
		pages = append(pages, pageNumber)
	}
	return pages
}

func TestDNSDeleteIncludeSubdomainsListsEveryPaginatedMatchBeforeOnePrompt(t *testing.T) {
	pages := [][]map[string]any{
		{
			dnsDeleteSubdomainsRecord("base-a", "A", "a.example.com", "192.0.2.10"),
			dnsDeleteSubdomainsRecord("sibling-from-exact", "A", "b.example.com", "192.0.2.20"),
			dnsDeleteSubdomainsRecord("child-txt", "TXT", "child.a.example.com", "child verification"),
		},
		{
			dnsDeleteSubdomainsRecord("base-txt", "TXT", "a.example.com.", "base verification"),
			dnsDeleteSubdomainsRecord("nested-cname", "CNAME", "deep.child.a.example.com", "origin.example.net"),
			dnsDeleteSubdomainsRecord("mixed-case-child", "AAAA", "Mixed.A.Example.Com.", "2001:db8::10"),
			dnsDeleteSubdomainsRecord("suffix-confusion", "A", "not-a.example.com", "192.0.2.30"),
		},
	}
	application, transport, output, errors := newDNSDeleteSubdomainsTestApp(t, pages, strings.NewReader("yes\n"))

	err := application.runDNSDelete(dnsDeleteSubdomainsArgs("a.example.com", "--include-subdomains"))
	if err != nil {
		t.Fatalf("dns delete --include-subdomains: %v", err)
	}
	if got := dnsDeleteSubdomainsListPages(t, transport.requests, "name"); len(got) != 0 {
		t.Fatalf("include-subdomains made a redundant exact-name query; exact pages=%#v requests=%#v", got, transport.requests)
	}
	if got := dnsDeleteSubdomainsListPages(t, transport.requests, "name.endswith"); len(got) != 2 || got[0] != 1 || got[1] != 2 {
		t.Fatalf("descendant DNS list pages = %#v, want [1 2]; requests=%#v", got, transport.requests)
	}
	for _, request := range transport.requests {
		if request.method != http.MethodGet || !strings.Contains(request.url, "/dns_records?") {
			continue
		}
		parsed, parseErr := url.Parse(request.url)
		if parseErr != nil {
			t.Fatalf("parse DNS list request: %v", parseErr)
		}
		if got := parsed.Query().Get("name.endswith"); got != "a.example.com" {
			t.Fatalf("name.endswith = %q, want base name without a leading dot", got)
		}
	}

	confirmation := errors.String()
	prompt := "Delete 5 DNS records? [y/N]"
	promptAt := strings.Index(confirmation, prompt)
	if promptAt < 0 {
		t.Fatalf("confirmation missing total-count prompt %q: %s", prompt, confirmation)
	}
	if strings.Count(confirmation, "[y/N]") != 1 {
		t.Fatalf("confirmation prompt count = %d, want one: %s", strings.Count(confirmation, "[y/N]"), confirmation)
	}
	for _, fragment := range []string{
		"A a.example.com -> 192.0.2.10",
		`TXT a.example.com. -> "base verification"`,
		`TXT child.a.example.com -> "child verification"`,
		"CNAME deep.child.a.example.com -> origin.example.net",
		"AAAA Mixed.A.Example.Com. -> 2001:db8::10",
	} {
		listedAt := strings.Index(confirmation, fragment)
		if listedAt < 0 {
			t.Errorf("confirmation missing matched record %q: %s", fragment, confirmation)
		} else if listedAt > promptAt {
			t.Errorf("matched record %q was listed after the prompt: %s", fragment, confirmation)
		}
	}
	for _, excluded := range []string{"b.example.com", "not-a.example.com"} {
		if strings.Contains(confirmation, excluded) {
			t.Errorf("confirmation included non-descendant %q: %s", excluded, confirmation)
		}
	}

	wantDeleted := []string{"base-a", "child-txt", "base-txt", "nested-cname", "mixed-case-child"}
	if strings.Join(transport.deletes, ",") != strings.Join(wantDeleted, ",") {
		t.Fatalf("deleted IDs = %#v, want %#v", transport.deletes, wantDeleted)
	}
	if got := strings.Count(output.String(), "deleted "); got != len(wantDeleted) {
		t.Fatalf("deleted output count = %d, want %d: %s", got, len(wantDeleted), output.String())
	}
}

func TestDNSDeleteWithoutIncludeSubdomainsRetainsExactNameBehavior(t *testing.T) {
	pages := [][]map[string]any{{
		dnsDeleteSubdomainsRecord("base-a", "A", "a.example.com.", "192.0.2.10"),
		dnsDeleteSubdomainsRecord("child-a", "A", "child.a.example.com", "192.0.2.11"),
		dnsDeleteSubdomainsRecord("nested-txt", "TXT", "deep.child.a.example.com", "nested"),
	}}
	application, transport, output, errors := newDNSDeleteSubdomainsTestApp(t, pages, dnsPanicReader{})

	if err := application.runDNSDelete(dnsDeleteSubdomainsArgs("A.Example.Com", "--force")); err != nil {
		t.Fatalf("forced exact-name dns delete: %v", err)
	}
	if got, want := strings.Join(transport.deletes, ","), "base-a"; got != want {
		t.Fatalf("deleted IDs = %q, want %q", got, want)
	}
	if strings.Contains(output.String(), "child.a.example.com") || strings.Contains(output.String(), "deep.child.a.example.com") {
		t.Fatalf("exact-name deletion included descendants: %s", output.String())
	}
	if strings.Contains(errors.String(), "[y/N]") {
		t.Fatalf("--force prompted for confirmation: %s", errors.String())
	}
}

func TestDNSDeleteIncludeSubdomainsAppliesOptionalTypeAcrossHierarchy(t *testing.T) {
	pages := [][]map[string]any{{
		dnsDeleteSubdomainsRecord("base-a", "A", "a.example.com", "192.0.2.10"),
		dnsDeleteSubdomainsRecord("base-txt", "TXT", "a.example.com", "base"),
		dnsDeleteSubdomainsRecord("child-a", "A", "child.a.example.com", "192.0.2.11"),
		dnsDeleteSubdomainsRecord("nested-txt", "TXT", "deep.child.a.example.com", "nested"),
		dnsDeleteSubdomainsRecord("sibling-a", "A", "b.example.com", "192.0.2.12"),
	}}
	application, transport, output, errors := newDNSDeleteSubdomainsTestApp(t, pages, dnsPanicReader{})

	args := []string{"a.example.com", "a", "--zone", dnsAddTestZoneID, "--include-subdomains", "--force"}
	if err := application.runDNSDelete(args); err != nil {
		t.Fatalf("typed dns delete --include-subdomains: %v", err)
	}
	wantDeleted := []string{"base-a", "child-a"}
	if strings.Join(transport.deletes, ",") != strings.Join(wantDeleted, ",") {
		t.Fatalf("deleted IDs = %#v, want %#v", transport.deletes, wantDeleted)
	}
	if strings.Contains(output.String(), "TXT ") || strings.Contains(output.String(), "b.example.com") {
		t.Fatalf("typed hierarchy deletion included an excluded record: %s", output.String())
	}
	if strings.Contains(errors.String(), "[y/N]") {
		t.Fatalf("--force prompted for confirmation: %s", errors.String())
	}
	for _, request := range transport.requests {
		if request.method != http.MethodGet || !strings.Contains(request.url, "/dns_records?") {
			continue
		}
		parsed, err := url.Parse(request.url)
		if err != nil {
			t.Fatal(err)
		}
		if got := parsed.Query().Get("type"); got != "A" {
			t.Fatalf("hierarchical type filter = %q, want A: %s", got, request.url)
		}
	}
}

func TestDNSDeleteIncludeSubdomainsAllowsDescendantOnlyMatches(t *testing.T) {
	pages := [][]map[string]any{{
		dnsDeleteSubdomainsRecord("child-only", "TXT", "child.a.example.com", "verification"),
	}}
	application, transport, output, errors := newDNSDeleteSubdomainsTestApp(t, pages, dnsPanicReader{})

	if err := application.runDNSDelete(dnsDeleteSubdomainsArgs("a.example.com", "--include-subdomains", "--force")); err != nil {
		t.Fatalf("descendant-only dns delete: %v", err)
	}
	if got := strings.Join(transport.deletes, ","); got != "child-only" {
		t.Fatalf("deleted IDs = %q, want child-only", got)
	}
	if !strings.Contains(output.String(), "deleted TXT child.a.example.com") {
		t.Fatalf("descendant-only output = %q", output.String())
	}
	if strings.Contains(errors.String(), "[y/N]") {
		t.Fatalf("--force prompted for confirmation: %s", errors.String())
	}
}

func TestDNSDeleteIncludeSubdomainsDeclineListsMatchesWithoutDeleting(t *testing.T) {
	pages := [][]map[string]any{{
		dnsDeleteSubdomainsRecord("base-a", "A", "a.example.com", "192.0.2.10"),
		dnsDeleteSubdomainsRecord("child-a", "A", "child.a.example.com", "192.0.2.11"),
	}}
	application, transport, output, errors := newDNSDeleteSubdomainsTestApp(t, pages, strings.NewReader("n\n"))

	err := application.runDNSDelete(dnsDeleteSubdomainsArgs("a.example.com", "--include-subdomains"))
	if err == nil || err.Error() != "Cancelled." {
		t.Fatalf("error = %v, want Cancelled", err)
	}
	for _, fragment := range []string{"A a.example.com ->", "A child.a.example.com ->", "Delete 2 DNS records? [y/N]"} {
		if !strings.Contains(errors.String(), fragment) {
			t.Errorf("declined confirmation missing %q: %s", fragment, errors.String())
		}
	}
	if len(transport.deletes) != 0 || output.Len() != 0 {
		t.Fatalf("declined hierarchy deletion mutated records or wrote stdout: deletes=%#v stdout=%q", transport.deletes, output.String())
	}
}

func TestDNSDeleteIncludeSubdomainsRequiresSelectionForRepeatedDescendantRecords(t *testing.T) {
	pages := [][]map[string]any{
		{
			dnsDeleteSubdomainsRecord("base-a", "A", "a.example.com", "192.0.2.10"),
			dnsDeleteSubdomainsRecord("child-a", "A", "child.a.example.com", "192.0.2.11"),
		},
		{
			dnsDeleteSubdomainsRecord("second-child-a", "a", "CHILD.a.example.com.", "192.0.2.12"),
		},
	}
	application, transport, output, errors := newDNSDeleteSubdomainsTestApp(t, pages, dnsPanicReader{})

	err := application.runDNSDelete(dnsDeleteSubdomainsArgs("a.example.com", "--include-subdomains"))
	if err == nil || !strings.Contains(err.Error(), "interactive terminal") {
		t.Fatalf("error = %v, want an interactive selection error", err)
	}
	if got := dnsDeleteSubdomainsListPages(t, transport.requests, "name.endswith"); len(got) != 2 || got[0] != 1 || got[1] != 2 {
		t.Fatalf("descendant DNS list pages = %v, want [1 2]", got)
	}
	if len(transport.deletes) != 0 || output.Len() != 0 || errors.Len() != 0 {
		t.Fatalf("unselected hierarchy deletion: deletes=%v stdout=%q stderr=%q", transport.deletes, output.String(), errors.String())
	}
}

func TestDNSDeleteIncludeSubdomainsUnavailableConfirmationListsMatchesWithoutDeleting(t *testing.T) {
	pages := [][]map[string]any{{
		dnsDeleteSubdomainsRecord("base-a", "A", "a.example.com", "192.0.2.10"),
		dnsDeleteSubdomainsRecord("child-a", "A", "child.a.example.com", "192.0.2.11"),
	}}
	application, transport, output, errors := newDNSDeleteSubdomainsTestApp(t, pages, strings.NewReader(""))

	err := application.runDNSDelete(dnsDeleteSubdomainsArgs("a.example.com", "--include-subdomains"))
	if err == nil || !strings.Contains(err.Error(), "Confirmation input is unavailable") {
		t.Fatalf("error = %v, want unavailable-confirmation error", err)
	}
	for _, fragment := range []string{"A a.example.com ->", "A child.a.example.com ->", "Delete 2 DNS records? [y/N]"} {
		if !strings.Contains(errors.String(), fragment) {
			t.Errorf("unavailable confirmation missing %q: %s", fragment, errors.String())
		}
	}
	if len(transport.deletes) != 0 || output.Len() != 0 {
		t.Fatalf("unconfirmed hierarchy deletion mutated records or wrote stdout: deletes=%#v stdout=%q", transport.deletes, output.String())
	}
}

func TestDNSDeleteIncludeSubdomainsNoMatchesFailsWithoutMutation(t *testing.T) {
	pages := [][]map[string]any{{
		dnsDeleteSubdomainsRecord("sibling", "A", "b.example.com", "192.0.2.20"),
		dnsDeleteSubdomainsRecord("suffix-confusion", "A", "not-a.example.com", "192.0.2.30"),
	}}
	application, transport, output, errors := newDNSDeleteSubdomainsTestApp(t, pages, dnsPanicReader{})

	err := application.runDNSDelete(dnsDeleteSubdomainsArgs("a.example.com", "--include-subdomains", "--force"))
	if err == nil || !strings.Contains(err.Error(), "No records found for a.example.com") {
		t.Fatalf("error = %v, want no-match error", err)
	}
	if len(transport.deletes) != 0 || output.Len() != 0 {
		t.Fatalf("no-match hierarchy deletion mutated records or wrote stdout: deletes=%#v stdout=%q", transport.deletes, output.String())
	}
	if strings.Contains(errors.String(), "[y/N]") {
		t.Fatalf("no-match hierarchy deletion prompted: %s", errors.String())
	}
}

func TestDNSDeleteIncludeSubdomainsRejectsNameOutsideSelectedZoneBeforeListing(t *testing.T) {
	application, transport, output, errors := newDNSDeleteSubdomainsTestApp(t, nil, dnsPanicReader{})

	err := application.runDNSDelete(dnsDeleteSubdomainsArgs("outside.test", "--include-subdomains", "--force"))
	if err == nil || !strings.Contains(err.Error(), "outside.test is not within zone example.com") {
		t.Fatalf("error = %v, want selected-zone boundary error", err)
	}
	if got := dnsDeleteSubdomainsListPages(t, transport.requests, "name.endswith"); len(got) != 0 {
		t.Fatalf("out-of-zone hierarchy deletion listed DNS records: pages=%#v requests=%#v", got, transport.requests)
	}
	if len(transport.deletes) != 0 || output.Len() != 0 {
		t.Fatalf("out-of-zone hierarchy deletion mutated records or wrote stdout: deletes=%#v stdout=%q", transport.deletes, output.String())
	}
	if strings.Contains(errors.String(), "[y/N]") {
		t.Fatalf("out-of-zone hierarchy deletion prompted: %s", errors.String())
	}
}
