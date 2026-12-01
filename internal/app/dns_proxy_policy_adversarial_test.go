package app

import (
	"net/http"
	"strings"
	"testing"
)

func TestDNSImportUnchangedDuplicatePlanShowsStoredProxyState(t *testing.T) {
	existing := dnsImportAddressProxyExistingRecord("existing-a", "A", "www.example.com", "192.0.2.10", false)
	existing["ttl"] = 300
	path := writeDNSImportTestFile(t, "www.example.com. A 192.0.2.10 ; --proxy\n")
	application, transport, output, _ := newDNSImportTestApp(t, []map[string]any{existing}, nil)

	if err := application.runDNSImport(dnsImportTestArgs(path)); err != nil {
		t.Fatalf("dns import: %v", err)
	}
	if got := dnsImportRequestCount(transport.requests, http.MethodPost); got != 0 {
		t.Fatalf("unchanged duplicate made %d mutation(s), want 0; requests=%#v", got, transport.requests)
	}
	plan := output.String()
	if !strings.Contains(plan, "unchanged A www.example.com -> 192.0.2.10") ||
		!strings.Contains(plan, "id=existing-a") ||
		!strings.Contains(plan, "proxied=false") ||
		!strings.Contains(plan, "ttl=300") {
		t.Fatalf("unchanged plan does not show the stored record state:\n%s", plan)
	}
	if strings.Contains(plan, "unchanged A www.example.com -> 192.0.2.10 (line 1)  ttl=1  proxied=true") {
		t.Fatalf("unchanged plan incorrectly presents incoming metadata as stored state:\n%s", plan)
	}
}

func TestDNSImportProxyImpactSkipAppliesToBothAddressFamilies(t *testing.T) {
	existing := []map[string]any{
		dnsImportAddressProxyExistingRecord("existing-a", "A", "www.example.com", "192.0.2.1", false),
	}
	path := writeDNSImportTestFile(t, strings.Join([]string{
		"www.example.com. A 192.0.2.10 ; --proxy",
		"www.example.com. AAAA 2001:db8::10 ; --proxy",
	}, "\n")+"\n")
	application, transport, output, prompts := newDNSImportTestApp(t, existing, strings.NewReader("s\n"))

	if err := application.runDNSImport(dnsImportTestArgs(path)); err != nil {
		t.Fatalf("dns import: %v", err)
	}
	if got := dnsImportRequestCount(transport.requests, http.MethodPost); got != 0 {
		t.Fatalf("skipped address owner made %d mutation(s), want 0; requests=%#v", got, transport.requests)
	}
	if !strings.Contains(output.String(), "0 create, 0 delete, 0 unchanged, 2 skipped") {
		t.Fatalf("skip plan did not account for both address families:\n%s", output.String())
	}
	if strings.Count(prompts.String(), "Choose [a]dd") != 1 || !strings.Contains(prompts.String(), "2001:db8::10") {
		t.Fatalf("owner-wide skip prompt = %q, want one decision showing both families", prompts.String())
	}
	if strings.Contains(prompts.String(), "Apply ") {
		t.Fatalf("zero-operation skip unexpectedly requested final confirmation: %q", prompts.String())
	}
}

func TestDNSImportLaterProxyImpactAbortDiscardsEarlierApproval(t *testing.T) {
	existing := []map[string]any{
		dnsImportAddressProxyExistingRecord("one-a", "A", "one.example.com", "192.0.2.1", false),
		dnsImportAddressProxyExistingRecord("two-a", "A", "two.example.com", "192.0.2.2", false),
	}
	path := writeDNSImportTestFile(t, strings.Join([]string{
		"one.example.com. AAAA 2001:db8::1 ; --proxy",
		"two.example.com. AAAA 2001:db8::2 ; --proxy",
	}, "\n")+"\n")
	application, transport, output, prompts := newDNSImportTestApp(t, existing, strings.NewReader("a\nt\n"))

	err := application.runDNSImport(dnsImportTestArgs(path))
	if err == nil || err.Error() != "Cancelled." {
		t.Fatalf("error = %v, want Cancelled", err)
	}
	if got := dnsImportRequestCount(transport.requests, http.MethodPost); got != 0 {
		t.Fatalf("aborted proxy preflight made %d mutation(s), want 0; requests=%#v", got, transport.requests)
	}
	if output.Len() != 0 {
		t.Fatalf("aborted proxy preflight printed a completed plan: %q", output.String())
	}
	if strings.Count(prompts.String(), "Choose [a]dd") != 2 || strings.Contains(prompts.String(), "Apply ") {
		t.Fatalf("proxy preflight prompts = %q, want two owner decisions and no final apply prompt", prompts.String())
	}
}

func TestDNSImportForceProxyPolicyIsIndependentOfOwnerOrder(t *testing.T) {
	existing := []map[string]any{
		dnsImportAddressProxyExistingRecord("existing-aaaa", "AAAA", "blocked.example.com", "2001:db8::1", true),
	}
	lines := []string{
		"blocked.example.com. A 192.0.2.10 ; --no-proxy",
		"safe.example.com. A 192.0.2.20 ; --proxy",
	}

	for _, test := range []struct {
		name  string
		input []string
	}{
		{name: "blocked first", input: lines},
		{name: "safe first", input: []string{lines[1], lines[0]}},
	} {
		t.Run(test.name, func(t *testing.T) {
			path := writeDNSImportTestFile(t, strings.Join(test.input, "\n")+"\n")
			application, transport, output, warnings := newDNSImportTestApp(t, existing, nil)

			if err := application.runDNSImport(dnsImportTestArgs(path, "--force", "--yes")); err != nil {
				t.Fatalf("dns import: %v", err)
			}
			posts := dnsImportPostedRecords(t, dnsImportBatchRequest(t, transport.requests))
			if len(posts) != 1 || stringValue(posts[0]["name"]) != "safe.example.com" || posts[0]["proxied"] != true {
				t.Fatalf("posts = %#v, want only safe.example.com regardless of owner order", posts)
			}
			if !strings.Contains(output.String(), "1 create, 0 delete, 0 unchanged, 1 skipped") {
				t.Fatalf("summary = %q", output.String())
			}
			warning := strings.ToLower(warnings.String())
			if !strings.Contains(warning, "warning") || !strings.Contains(warning, "blocked.example.com") || !strings.Contains(warning, "prox") {
				t.Fatalf("warning = %q", warnings.String())
			}
		})
	}
}

func TestDNSImportDryRunPlanShowsInteractiveProxyPromotion(t *testing.T) {
	existing := []map[string]any{
		dnsImportAddressProxyExistingRecord("existing-aaaa", "AAAA", "www.example.com", "2001:db8::1", true),
	}
	path := writeDNSImportTestFile(t, "www.example.com. A 192.0.2.10 ; --no-proxy\n")
	application, transport, output, _ := newDNSImportTestApp(t, existing, strings.NewReader("p\n"))

	if err := application.runDNSImport(dnsImportTestArgs(path, "--dry-run")); err != nil {
		t.Fatalf("dns import: %v", err)
	}
	if got := dnsImportRequestCount(transport.requests, http.MethodPost); got != 0 {
		t.Fatalf("dry run made %d mutation(s), want 0; requests=%#v", got, transport.requests)
	}
	plan := output.String()
	if !strings.Contains(plan, "create A www.example.com -> 192.0.2.10 (line 1)  ttl=1  proxied=true") ||
		strings.Contains(plan, "create A www.example.com -> 192.0.2.10 (line 1)  ttl=1  proxied=false") {
		t.Fatalf("dry-run plan does not show the accepted effective proxy state:\n%s", plan)
	}
	if !strings.Contains(plan, "Dry run: no DNS changes were applied.") {
		t.Fatalf("dry-run result missing from output:\n%s", plan)
	}
}
