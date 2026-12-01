package app

import (
	"net/http"
	"strings"
	"testing"
)

func TestDNSWriteCerosCNAMEProxyDefaults(t *testing.T) {
	tests := []struct {
		name        string
		action      string
		content     string
		extra       []string
		wantProxied bool
		wantContent string
	}{
		{
			name:        "add exact target defaults DNS-only",
			action:      "add",
			content:     "view.ceros.com",
			wantProxied: false,
			wantContent: "view.ceros.com",
		},
		{
			name:        "add target match ignores case and trailing dot",
			action:      "add",
			content:     "VIEW.CEROS.COM.",
			wantProxied: false,
			wantContent: "view.ceros.com",
		},
		{
			name:        "add explicit proxy overrides target default",
			action:      "add",
			content:     "view.ceros.com",
			extra:       []string{"--proxied", "true"},
			wantProxied: true,
			wantContent: "view.ceros.com",
		},
		{
			name:        "set create uses target default",
			action:      "set",
			content:     "view.ceros.com.",
			wantProxied: false,
			wantContent: "view.ceros.com",
		},
		{
			name:        "near miss remains proxied",
			action:      "add",
			content:     "preview.ceros.com.",
			wantProxied: true,
			wantContent: "preview.ceros.com",
		},
		{
			name:        "subdomain of target remains proxied",
			action:      "add",
			content:     "assets.view.ceros.com.",
			wantProxied: true,
			wantContent: "assets.view.ceros.com",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			application, transport, _, _ := newDNSAddTestApp(t, nil, nil)
			args := dnsAddArgs("campaign.example.com", "CNAME", test.content, test.extra...)
			if err := application.runDNSWrite(test.action, args); err != nil {
				t.Fatalf("dns %s: %v", test.action, err)
			}
			mutation := dnsAddCreatedRequest(t, transport.requests)
			if mutation.method != http.MethodPost {
				t.Fatalf("mutation = %#v, want POST", mutation)
			}
			if got, ok := mutation.body["proxied"].(bool); !ok || got != test.wantProxied {
				t.Fatalf("proxied = %#v, want %v; body = %#v", mutation.body["proxied"], test.wantProxied, mutation.body)
			}
			if got := stringValue(mutation.body["content"]); got != test.wantContent {
				t.Fatalf("content = %q, want %q; body = %#v", got, test.wantContent, mutation.body)
			}
		})
	}
}

func TestDNSSetUpdateCerosCNAMEUsesDNSOnlyDefault(t *testing.T) {
	application, transport := newDNSSetAttributionTestApp(t, "Added by: Alice Operator <alice@example.com>")
	transport.record["type"] = "CNAME"
	transport.record["name"] = "campaign.example.com"
	transport.record["content"] = "old.example.net"
	transport.record["proxied"] = true

	if err := application.runDNSWrite("set", dnsAddArgs("campaign.example.com", "CNAME", "VIEW.CEROS.COM.")); err != nil {
		t.Fatalf("dns set: %v", err)
	}
	put := dnsSetAttributionPut(t, transport.requests)
	if got, ok := put.body["proxied"].(bool); !ok || got {
		t.Fatalf("proxied = %#v, want false; body = %#v", put.body["proxied"], put.body)
	}
	if got := stringValue(put.body["content"]); got != "view.ceros.com" {
		t.Fatalf("content = %q, want normalized target; body = %#v", got, put.body)
	}
}

func TestDNSImportCerosCNAMEProxyDefaultsAndOverrides(t *testing.T) {
	path := writeDNSImportTestFile(t, strings.Join([]string{
		"exact.example.com. CNAME view.ceros.com.",
		"case.example.com. CNAME VIEW.CEROS.COM.",
		"near.example.com. CNAME preview.ceros.com.",
		"subdomain.example.com. CNAME assets.view.ceros.com.",
		"relative.example.com. CNAME view.ceros.com",
		"forced.example.com. CNAME view.ceros.com. ; --proxy",
	}, "\n")+"\n")
	application, transport, _, _ := newDNSImportTestApp(t, nil, nil)

	if err := application.runDNSImport(dnsImportTestArgs(path, "--yes")); err != nil {
		t.Fatalf("dns import: %v", err)
	}
	posts := dnsImportPostedRecords(t, dnsImportBatchRequest(t, transport.requests))
	want := map[string]bool{
		"exact.example.com":     false,
		"case.example.com":      false,
		"near.example.com":      true,
		"subdomain.example.com": true,
		"relative.example.com":  true,
		"forced.example.com":    true,
	}
	if len(posts) != len(want) {
		t.Fatalf("posts = %#v, want %d records", posts, len(want))
	}
	for _, post := range posts {
		name := stringValue(post["name"])
		wantProxied, ok := want[name]
		if !ok {
			t.Fatalf("unexpected imported record %q in %#v", name, posts)
		}
		if got, ok := post["proxied"].(bool); !ok || got != wantProxied {
			t.Fatalf("%s proxied = %#v, want %v; record = %#v", name, post["proxied"], wantProxied, post)
		}
		if name == "case.example.com" && stringValue(post["content"]) != "view.ceros.com" {
			t.Fatalf("case-normalized content = %q, want view.ceros.com", stringValue(post["content"]))
		}
		if name == "relative.example.com" && stringValue(post["content"]) != "view.ceros.com.example.com" {
			t.Fatalf("relative BIND content = %q, want origin-qualified target", stringValue(post["content"]))
		}
	}
}

func TestDNSImportProxyFlagOverridesCerosTargetDefault(t *testing.T) {
	path := writeDNSImportTestFile(t, "campaign.example.com. CNAME view.ceros.com.\n")
	application, transport, _, _ := newDNSImportTestApp(t, nil, nil)

	if err := application.runDNSImport(dnsImportTestArgs(path, "--proxy", "--yes")); err != nil {
		t.Fatalf("dns import: %v", err)
	}
	posts := dnsImportPostedRecords(t, dnsImportBatchRequest(t, transport.requests))
	if len(posts) != 1 || posts[0]["proxied"] != true {
		t.Fatalf("posts = %#v, want explicitly proxied CNAME", posts)
	}
}
