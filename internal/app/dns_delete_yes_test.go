package app

import (
	"net/http"
	"reflect"
	"strings"
	"testing"
)

type dnsDeleteNonInteractiveResult struct {
	requests []dnsDeleteSubdomainsRequest
	deletes  []string
	output   string
	errors   string
}

func runDNSDeleteNonInteractiveTest(t *testing.T, pages [][]map[string]any, args []string) dnsDeleteNonInteractiveResult {
	t.Helper()
	application, transport, output, errors := newDNSDeleteSubdomainsTestApp(t, pages, dnsPanicReader{})
	if err := application.runDNS(args); err != nil {
		t.Fatalf("cf dns %s: %v", strings.Join(args, " "), err)
	}
	return dnsDeleteNonInteractiveResult{
		requests: append([]dnsDeleteSubdomainsRequest(nil), transport.requests...),
		deletes:  append([]string(nil), transport.deletes...),
		output:   output.String(),
		errors:   errors.String(),
	}
}

func assertDNSDeleteFetchedBeforeMutation(t *testing.T, requests []dnsDeleteSubdomainsRequest, wantListPages int) {
	t.Helper()
	listCount := 0
	deleteCount := 0
	mutationStarted := false
	for _, request := range requests {
		switch {
		case request.method == http.MethodGet && strings.Contains(request.url, "/dns_records?"):
			if mutationStarted {
				t.Fatalf("DNS records were listed after deletion began: %#v", requests)
			}
			listCount++
		case request.method == http.MethodDelete && strings.Contains(request.url, "/dns_records/"):
			if listCount != wantListPages {
				t.Fatalf("DNS deletion began after %d list page(s), want all %d first: %#v", listCount, wantListPages, requests)
			}
			mutationStarted = true
			deleteCount++
		}
	}
	if listCount != wantListPages {
		t.Fatalf("DNS list request count = %d, want %d: %#v", listCount, wantListPages, requests)
	}
	if deleteCount == 0 {
		t.Fatalf("no DNS delete request followed the list request(s): %#v", requests)
	}
}

func TestDNSDeleteMultipleNamesPlansBeforeDeleting(t *testing.T) {
	pages := [][]map[string]any{{
		dnsDeleteSubdomainsRecord("first", "A", "a.example.com", "192.0.2.1"),
		dnsDeleteSubdomainsRecord("second", "TXT", "b.example.com", "value"),
	}}
	got := runDNSDeleteNonInteractiveTest(t, pages, []string{"delete", "a.example.com", "b.example.com", "--zone", dnsAddTestZoneID, "--yes"})
	assertDNSDeleteFetchedBeforeMutation(t, got.requests, 2)
	if !reflect.DeepEqual(got.deletes, []string{"first", "second"}) {
		t.Fatalf("deleted IDs = %v", got.deletes)
	}
}

func TestDNSDeleteMultipleNamesMissingMatchDoesNotDelete(t *testing.T) {
	pages := [][]map[string]any{{dnsDeleteSubdomainsRecord("first", "A", "a.example.com", "192.0.2.1")}}
	application, transport, _, _ := newDNSDeleteSubdomainsTestApp(t, pages, dnsPanicReader{})
	if err := application.runDNSDelete([]string{"a.example.com", "missing.example.com", "--zone", dnsAddTestZoneID, "--yes"}); err == nil {
		t.Fatal("missing name should fail")
	}
	if len(transport.deletes) != 0 {
		t.Fatalf("deleted IDs = %v, want none", transport.deletes)
	}
}

func TestDNSDeleteYesIsNonInteractiveAliasForForceAcrossCommandAliases(t *testing.T) {
	pages := [][]map[string]any{{
		dnsDeleteSubdomainsRecord("base-a", "A", "a.example.com", "192.0.2.10"),
	}}
	tests := []struct {
		name string
		args func(flag string) []string
	}{
		{
			name: "delete with policy before zone",
			args: func(flag string) []string {
				return []string{"delete", "a.example.com", flag, "--zone", dnsAddTestZoneID}
			},
		},
		{
			name: "del with policy after equals zone",
			args: func(flag string) []string {
				return []string{"del", "a.example.com", "--zone=" + dnsAddTestZoneID, flag}
			},
		},
		{
			name: "rm typed with policy last",
			args: func(flag string) []string {
				return []string{"rm", "a.example.com", "A", "--zone", dnsAddTestZoneID, flag}
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			results := make(map[string]dnsDeleteNonInteractiveResult, 3)
			for _, flag := range []string{"--yes", "--force", "-f"} {
				results[flag] = runDNSDeleteNonInteractiveTest(t, pages, test.args(flag))
			}

			want := results["--force"]
			for _, flag := range []string{"--yes", "-f"} {
				got := results[flag]
				if !reflect.DeepEqual(got, want) {
					t.Errorf("%s result differs from --force:\n got: %#v\nwant: %#v", flag, got, want)
				}
			}
			if got := strings.Join(want.deletes, ","); got != "base-a" {
				t.Fatalf("deleted IDs = %q, want base-a", got)
			}
			if strings.Contains(want.errors, "[y/N]") {
				t.Fatalf("non-interactive DNS delete prompted for confirmation: %s", want.errors)
			}
			assertDNSDeleteFetchedBeforeMutation(t, want.requests, 1)
		})
	}
}

func TestDNSDeleteRepeatedMixedNonInteractiveAliasesAreIdempotent(t *testing.T) {
	pages := [][]map[string]any{{
		dnsDeleteSubdomainsRecord("base-a", "A", "a.example.com", "192.0.2.10"),
	}}
	got := runDNSDeleteNonInteractiveTest(t, pages, []string{
		"rm", "a.example.com", "--yes", "--yes", "--force", "-f", "--zone", dnsAddTestZoneID,
	})

	if want := []string{"base-a"}; !reflect.DeepEqual(got.deletes, want) {
		t.Fatalf("deleted IDs = %#v, want %#v", got.deletes, want)
	}
	if strings.Contains(got.errors, "[y/N]") {
		t.Fatalf("repeated non-interactive aliases prompted for confirmation: %s", got.errors)
	}
	if count := strings.Count(got.output, "deleted A a.example.com"); count != 1 {
		t.Fatalf("delete output count = %d, want 1: %s", count, got.output)
	}
	assertDNSDeleteFetchedBeforeMutation(t, got.requests, 1)
}

func TestDNSDeleteYesIncludeSubdomainsFetchesEveryPageBeforeDeleting(t *testing.T) {
	pages := [][]map[string]any{
		{
			dnsDeleteSubdomainsRecord("base-a", "A", "a.example.com", "192.0.2.10"),
			dnsDeleteSubdomainsRecord("sibling-a", "A", "b.example.com", "192.0.2.20"),
		},
		{
			dnsDeleteSubdomainsRecord("child-a", "A", "child.a.example.com", "192.0.2.11"),
			dnsDeleteSubdomainsRecord("child-txt", "TXT", "child.a.example.com", "verification"),
		},
	}
	tests := []struct {
		name string
		args []string
	}{
		{
			name: "delete yes before include-subdomains",
			args: []string{"delete", "a.example.com", "A", "--yes", "--include-subdomains", "--zone", dnsAddTestZoneID},
		},
		{
			name: "del yes between include-subdomains and zone",
			args: []string{"del", "a.example.com", "A", "--include-subdomains", "--yes", "--zone=" + dnsAddTestZoneID},
		},
		{
			name: "rm yes last",
			args: []string{"rm", "a.example.com", "A", "--include-subdomains", "--zone", dnsAddTestZoneID, "--yes"},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got := runDNSDeleteNonInteractiveTest(t, pages, test.args)
			if want := []string{"base-a", "child-a"}; !reflect.DeepEqual(got.deletes, want) {
				t.Fatalf("deleted IDs = %#v, want %#v", got.deletes, want)
			}
			if strings.Contains(got.errors, "[y/N]") {
				t.Fatalf("--yes prompted for confirmation: %s", got.errors)
			}
			for _, fragment := range []string{"deleted A a.example.com", "deleted A child.a.example.com"} {
				if !strings.Contains(got.output, fragment) {
					t.Errorf("delete output is missing %q: %s", fragment, got.output)
				}
			}
			for _, excluded := range []string{"b.example.com", "child-txt", "verification"} {
				if strings.Contains(got.output, excluded) {
					t.Errorf("delete output includes excluded match %q: %s", excluded, got.output)
				}
			}
			assertDNSDeleteFetchedBeforeMutation(t, got.requests, len(pages))
		})
	}
}

func TestDNSDeleteYesDoesNotMakeUnknownOptionsValid(t *testing.T) {
	tests := []struct {
		name        string
		args        []string
		wantUnknown string
	}{
		{
			name:        "delete near miss",
			args:        []string{"delete", "a.example.com", "--yess", "--zone", dnsAddTestZoneID},
			wantUnknown: "--yess",
		},
		{
			name:        "del assigned value",
			args:        []string{"del", "a.example.com", "--zone=" + dnsAddTestZoneID, "--yes=true"},
			wantUnknown: "--yes=true",
		},
		{
			name:        "rm recognized yes plus unknown",
			args:        []string{"rm", "a.example.com", "--include-subdomains", "--yes", "--forcefully", "--zone", dnsAddTestZoneID},
			wantUnknown: "--forcefully",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			application, transport, output, errors := newDNSDeleteSubdomainsTestApp(t, nil, dnsPanicReader{})
			err := application.runDNS(test.args)
			if err == nil || !strings.Contains(err.Error(), "Unknown argument:") || !strings.Contains(err.Error(), test.wantUnknown) {
				t.Fatalf("error = %v, want unknown-argument error containing %q", err, test.wantUnknown)
			}
			if len(transport.requests) != 0 || len(transport.deletes) != 0 {
				t.Fatalf("unknown option made API requests: requests=%#v deletes=%#v", transport.requests, transport.deletes)
			}
			if output.Len() != 0 || errors.Len() != 0 {
				t.Fatalf("unknown option wrote output: stdout=%q stderr=%q", output.String(), errors.String())
			}
		})
	}
}
