package app

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func TestDNSSPFPatchesOnlySelectedTXTContent(t *testing.T) {
	const owner = "example.com"
	const recordID = "spf-policy"
	records := []any{
		map[string]any{"id": "verification", "type": "TXT", "name": owner, "content": "site-verification=abc"},
		map[string]any{"id": "similar-version", "type": "TXT", "name": owner, "content": "v=spf10 -all"},
		map[string]any{"id": "deeper", "type": "TXT", "name": "sub." + owner, "content": "v=spf1 -all"},
		map[string]any{"id": "legacy-type", "type": "SPF", "name": owner, "content": "v=spf1 -all"},
	}
	tinyChunk := strings.Repeat(" ip4:192.0.2.1", 19)
	policy := map[string]any{
		"id": recordID, "type": "TXT", "name": owner,
		"content": `"V=SPF1` + tinyChunk[:255-6] + `" "` + tinyChunk[255-6:] + ` -include:reject.example.net ~all exp=spf-explain.example.net"`,
		"ttl":     3600, "comment": "Owner comment", "tags": []any{"env:production"},
	}
	wantPolicies := []string{
		"V=SPF1" + tinyChunk + " -include:reject.example.net include:_spf.example.net ~all exp=spf-explain.example.net",
		"V=SPF1" + tinyChunk + " -include:reject.example.net ~all exp=spf-explain.example.net",
	}
	records = append(records, policy)
	application, _, output, _ := newDNSAddTestApp(t, nil, nil)
	listRequests, patchRequests := 0, 0
	application.client.transport = dnsAddTransportFunc(func(_ context.Context, input request) (response, error) {
		inputURL, err := url.Parse(input.URL)
		if err != nil {
			t.Fatalf("parse request URL: %v", err)
		}
		switch input.Method {
		case http.MethodGet:
			listRequests++
			query := inputURL.Query()
			if query.Get("name.exact") != owner || query.Get("type") != "TXT" || query.Get("page") != "1" {
				t.Fatalf("SPF preflight query = %s", inputURL.RawQuery)
			}
			return dnsAddTestResponse(records), nil
		case http.MethodPatch:
			if inputURL.Path != "/zones/"+dnsAddTestZoneID+"/dns_records/"+recordID {
				t.Fatalf("updated record path = %s", inputURL.Path)
			}
			data, err := decodeAny(input.Body)
			if err != nil {
				t.Fatalf("decode PATCH: %v", err)
			}
			payload, ok := data.(map[string]any)
			if !ok || len(payload) != 1 {
				t.Fatalf("PATCH must send only TXT content, got %s", input.Body)
			}
			content := stringValue(payload["content"])
			if patchRequests >= len(wantPolicies) {
				t.Fatalf("unexpected extra PATCH: %q", content)
			}
			want := wantPolicies[patchRequests]
			patchRequests++
			if got, ok := parsePresentedDNSTXT(content); !ok || got != want {
				t.Fatalf("PATCH content = %q, want quoted %q", content, want)
			}
			policy["content"] = content
			return dnsAddTestResponse(policy), nil
		default:
			t.Fatalf("unexpected method: %s", input.Method)
			return response{}, nil
		}
	})
	for range 2 {
		if err := application.runDNS([]string{"spf", "add", "Example.COM.", "include:_spf.example.net", "--zone=" + dnsAddTestZoneID}); err != nil {
			t.Fatalf("dns spf add: %v", err)
		}
	}
	if err := application.runDNS([]string{"spf", "remove", owner, "include:_spf.example.net", "--zone", dnsAddTestZoneID}); err != nil {
		t.Fatalf("dns spf remove: %v", err)
	}
	if listRequests != 3 || patchRequests != 2 {
		t.Fatalf("list requests = %d, PATCH requests = %d, want 3 and 2", listRequests, patchRequests)
	}
	if !strings.Contains(output.String(), "updated TXT example.com") || !strings.Contains(output.String(), "unchanged SPF example.com") {
		t.Fatalf("output = %q, want update and no-op confirmation", output.String())
	}
}

func TestDNSSPFRequiresOnePolicy(t *testing.T) {
	for _, test := range []struct {
		name     string
		policies []string
		wantErr  string
	}{
		{name: "absent", policies: []string{"site-verification=abc", "v=spf10 ~all"}, wantErr: "No SPF TXT record"},
		{name: "ambiguous", policies: []string{`"v=sp" "f1 -all"`, "V=SPF1 ~all"}, wantErr: "Multiple SPF TXT records"},
		{name: "ambiguous including a malformed policy", policies: []string{"v=spf1 -all", "v=spf1\tmx ~all"}, wantErr: "Multiple SPF TXT records"},
		{name: "malformed separators", policies: []string{"v=spf1\tmx -all"}, wantErr: "Use spaces"},
	} {
		t.Run(test.name, func(t *testing.T) {
			var records []map[string]any
			for _, text := range test.policies {
				records = append(records, map[string]any{"id": text, "type": "TXT", "name": "example.com", "content": text})
			}
			application, transport, _, _ := newDNSAddTestApp(t, records, nil)
			for _, action := range []string{"add", "remove"} {
				args := []string{"spf", action, "example.com", "a", "--zone", dnsAddTestZoneID}
				for _, command := range [][]string{args, append(args, "--dry-run")} {
					err := application.runDNS(command)
					if err == nil || !strings.Contains(err.Error(), test.wantErr) {
						t.Fatalf("dns %v error = %v, want %q", command, err, test.wantErr)
					}
				}
			}
			if dnsAddMutationCount(transport.requests) != 0 {
				t.Fatalf("no write allowed when policy is missing or ambiguous: %#v", transport.requests)
			}
		})
	}
}

func TestDNSSPFEditsWholeTerms(t *testing.T) {
	tests := []struct {
		name    string
		action  string
		policy  string
		term    string
		want    string
		wantErr string
	}{
		{"remove matching term and retain qualifier on sibling", "remove", "include:mail.example.net -include:mail.example.net include:mail.example.net.test ~all", "+INCLUDE:MAIL.example.net", "-include:mail.example.net include:mail.example.net.test ~all", ""},
		{"remove exact duplicates", "remove", "mx mx ~all", "+MX", "~all", ""},
		{"duplicate add", "add", "mx ~all", "+MX", "mx ~all", ""},
		{"absent removal", "remove", "mx ~all", "a", "mx ~all", ""},
		{"retain untouched modifiers and macros", "add", "foo=aBc exists:%{IR}.example.net redirect=_spf.example.net", "ip6:2001:db8::/48", "foo=aBc exists:%{IR}.example.net ip6:2001:db8::/48 redirect=_spf.example.net", ""},
		{"macros remain case-sensitive", "remove", "exists:%{s}.example.net exists:%{S}.example.net ~all", "exists:%{s}.example.net", "exists:%{S}.example.net ~all", ""},
		{"unknown modifier values remain case-sensitive", "remove", "custom=UPPER custom=upper ~all", "CUSTOM=upper", "custom=UPPER ~all", ""},
		{"add redirect", "add", "mx", "redirect=_spf.example.net", "mx redirect=_spf.example.net", ""},
		{"second redirect", "add", "redirect=_spf.example.net", "redirect=other.example.net", "", "already has the redirect modifier"},
		{"unreachable redirect", "add", "-all", "redirect=other.example.net", "", "takes precedence"},
		{"existing redirect", "add", "redirect=_spf.example.net", "-all", "", "takes precedence"},
		{"second all", "add", "~all", "-all", "", "all mechanism already exists"},
		{"duplicate after all", "add", "~all mx", "mx", "~all mx", ""},
		{"remove all with ignored redirect", "remove", "-all redirect=_spf.example.net", "-all", "", "would activate"},
		{"remove all with ignored mechanism", "remove", "-all mx", "-all", "", "would activate"},
		{"remove duplicate all", "remove", "mx -all -all", "-all", "mx", ""},
		{"remove all with explanation", "remove", "-all exp=why.example.net", "-all", "exp=why.example.net", ""},
		{"add all before trailing modifier", "add", "mx exp=why.example.net", "-all", "mx -all exp=why.example.net", ""},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			terms := make([]dnsSPFTerm, 0)
			for _, term := range strings.Fields(test.policy) {
				terms = append(terms, splitDNSSPFTerm(term))
			}
			target := splitDNSSPFTerm(test.term)
			got, changed, err := editDNSSPF(terms, target, test.action)
			if test.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), test.wantErr) {
					t.Fatalf("error = %v, want %q", err, test.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			rendered := make([]string, 0, len(got))
			for _, term := range got {
				rendered = append(rendered, term.text)
			}
			if policy := strings.Join(rendered, " "); policy != test.want || changed != (test.policy != test.want) {
				t.Fatalf("policy = %q, changed = %t, want %q", policy, changed, test.want)
			}
		})
	}
}

func TestDNSSPFTermSyntax(t *testing.T) {
	for _, term := range []string{
		"a", "mx:mail.example.net/24//64", "?a//128", "ptr", "+include:_spf.example.net.",
		"exists:%{ir}.%{v}._spf.%{d}", "exists:%{l1r/=}.example.net", "redirect=%{d}",
		"ip4:192.0.2.1", "ip4:192.0.2.0/24", "ip6:2001:db8::/64", "-all",
		`vendor-extension=Case"\Value`, "vendor-empty=",
	} {
		if !validateDNSSPFTerm(splitDNSSPFTerm(term)) {
			t.Errorf("rejected valid term %q", term)
		}
	}
	for _, term := range []string{
		"", "v=spf1", "ip4:192.0.2.0/31 -all", "mx\t", "mx/33", "a//129", "a/",
		"include:", "include:..example.net", "include:localhost", "include:example.net/path",
		"ptr:example.net/24", "ip4:203.0.113.0/33", "ip6:192.0.2.0", "ip6:fe80::1%en0",
		"ip6:fd12::/001", "redirect=", "+redirect=example.net", "exp=example.net/path",
		"all:example.net", "exists:%{c}.example.net", "vendor=raw%",
	} {
		if validateDNSSPFTerm(splitDNSSPFTerm(term)) {
			t.Errorf("accepted invalid term %q", term)
		}
	}
}

func TestDNSSPFDryRunEdit(t *testing.T) {
	for _, tc := range []struct {
		name string
		args []string
		want string
	}{
		{"add", []string{"add", "example.com", "mx", "--dry-run", "--zone=" + dnsAddTestZoneID}, "v=spf1 a mx -all"},
		{"remove", []string{"remove", "example.com", "a", "--zone", dnsAddTestZoneID, "--dry-run"}, "v=spf1 -all"},
		{"unchanged", []string{"add", "example.com", "a", "--zone", dnsAddTestZoneID, "--dry-run"}, "unchanged SPF"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			app, tr, out, _ := newDNSAddTestApp(t, []map[string]any{
				{"id": "verification", "name": "example.com", "type": "TXT", "content": "site-verification=xyz"},
				{"id": "policy", "name": "example.com", "type": "TXT", "content": `"v=spf1 a" " -all"`},
			}, dnsPanicReader{})
			if err := app.runDNS(append([]string{"spf"}, tc.args...)); err != nil {
				t.Fatal(err)
			}
			if len(tr.requests) != 1 || tr.requests[0].method != http.MethodGet {
				t.Fatalf("expected one preflight GET, got %v", tr.requests)
			}
			if !strings.Contains(out.String(), tc.want) || strings.Contains(out.String(), "site-verification") {
				t.Fatalf("unexpected SPF preview: %q", out)
			}
			if tc.name != "unchanged" && (!strings.Contains(out.String(), "Dry run: would update SPF") || !strings.Contains(out.String(), "id=policy") || !strings.Contains(out.String(), "v=spf1 a -all")) {
				t.Fatalf("missing original SPF or ID: %q", out)
			}
		})
	}
}

func TestDNSSPFRejectsInvalidPreviewOptions(t *testing.T) {
	for _, flags := range [][]string{{"--zone", "--dry-run"}, {"--zone=", "--dry-run"}, {"--zone", "example.com", "--zone=example.com", "--dry-run"}, {"--dry-run", "--yes"}} {
		app, tr, _, _ := newDNSAddTestApp(t, nil, dnsPanicReader{})
		args := append([]string{"spf", "add", "example.com", "mx"}, flags...)
		if err := app.runDNS(args); err == nil || len(tr.requests) != 0 {
			t.Errorf("expected invalid %q to fail before requests, got err=%v requests=%v", args, err, tr.requests)
		}
	}
}
