package app

import (
	"reflect"
	"strings"
	"testing"
)

func TestParseDNSImportResolvesNamesMetadataAndCloudflarePayloads(t *testing.T) {
	input := `$ORIGIN Example.COM.
$TTL 1h
@ IN A 192.0.2.1 ; apex record --no-proxy
www 300 IN CNAME origin ; cf_tags=owner:dns,cf-proxied:true
    IN AAAA 2001:db8::1 ; --no-proxy
@ MX 20 mail
_sip._tcp IN SRV 10 5 443 service
_docs._tcp URI 30 2 "https://docs.example.com/path"
`
	records, err := parseDNSImport(strings.NewReader(input), "")
	if err != nil {
		t.Fatalf("parseDNSImport: %v", err)
	}
	if len(records) != 6 {
		t.Fatalf("records = %#v, want 6", records)
	}

	apex := records[0]
	if apex.Name != "example.com" || apex.RecordType != "A" || apex.Content != "192.0.2.1" {
		t.Fatalf("apex = %#v", apex)
	}
	if apex.TTL != 3600 || !apex.TTLExplicit || apex.Proxied || !apex.ProxiedExplicit || apex.Comment != "apex record" {
		t.Fatalf("apex metadata = %#v", apex)
	}

	cname := records[1]
	if cname.Name != "www.example.com" || cname.Content != "origin.example.com" || cname.TTL != 300 || !cname.TTLExplicit {
		t.Fatalf("CNAME = %#v", cname)
	}
	if !cname.Proxied || !cname.ProxiedExplicit || !reflect.DeepEqual(cname.Tags, []string{"owner:dns"}) {
		t.Fatalf("CNAME Cloudflare metadata = %#v", cname)
	}
	if records[2].Name != "www.example.com" {
		t.Fatalf("omitted owner = %q, want www.example.com", records[2].Name)
	}

	mx := records[3]
	if mx.Content != "mail.example.com" || mx.Priority == nil || *mx.Priority != 20 {
		t.Fatalf("MX = %#v", mx)
	}
	mxPayload := mx.payload()
	if mxPayload["content"] != "mail.example.com" || mxPayload["priority"] != 20 {
		t.Fatalf("MX payload = %#v", mxPayload)
	}

	srv := records[4]
	if srv.Content != "5 443 service.example.com" || srv.Priority == nil || *srv.Priority != 10 {
		t.Fatalf("SRV = %#v", srv)
	}
	srvPayload := srv.payload()
	if _, ok := srvPayload["content"]; ok || srvPayload["priority"] != nil || !reflect.DeepEqual(srvPayload["data"], map[string]any{
		"priority": 10, "weight": 5, "port": 443, "target": "service.example.com",
	}) {
		t.Fatalf("SRV payload = %#v", srvPayload)
	}

	uri := records[5]
	if uri.Content != `2 "https://docs.example.com/path"` || uri.Priority == nil || *uri.Priority != 30 {
		t.Fatalf("URI = %#v", uri)
	}
	uriPayload := uri.payload()
	if _, ok := uriPayload["content"]; ok || uriPayload["priority"] != 30 || !reflect.DeepEqual(uriPayload["data"], map[string]any{
		"weight": 2, "target": "https://docs.example.com/path",
	}) {
		t.Fatalf("URI payload = %#v", uriPayload)
	}
}

func TestParseDNSImportPreservesMultilineTXTChunksAndClassifiesPolicies(t *testing.T) {
	input := `$ORIGIN example.com.
@ TXT (
  "v=spf1 include:"
  "_spf.example.net -all"
) ; mail policy
selector._domainkey TXT "p=abc123"
_dmarc TXT "v=DMARC1; " "p=reject"
_mta-sts TXT "v=STSv1; id=20260809"
_smtp._tls TXT "v=TLSRPTv1; rua=mailto:tls@example.com"
_acme-challenge TXT "token-one"
`
	records, err := parseDNSImport(strings.NewReader(input), "")
	if err != nil {
		t.Fatalf("parseDNSImport: %v", err)
	}
	if len(records) != 6 {
		t.Fatalf("records = %#v, want 6", records)
	}

	spf := records[0]
	if spf.Content != `"v=spf1 include:" "_spf.example.net -all"` {
		t.Fatalf("SPF presentation = %q", spf.Content)
	}
	if spf.TXTValue != "v=spf1 include:_spf.example.net -all" || spf.TXTSingleton != dnsTXTSingletonSPF {
		t.Fatalf("SPF classification = %#v", spf)
	}
	if got := spf.payload()["content"]; got != "v=spf1 include:_spf.example.net -all" {
		t.Fatalf("SPF payload content = %q, want logical concatenated TXT value", got)
	}

	wants := []dnsTXTSingletonKind{
		dnsTXTSingletonDKIM,
		dnsTXTSingletonDMARC,
		dnsTXTSingletonMTASTS,
		dnsTXTSingletonTLSRPT,
		dnsTXTSingletonNone,
	}
	for index, want := range wants {
		if got := records[index+1].TXTSingleton; got != want {
			t.Errorf("record %d singleton = %q, want %q", index+1, got, want)
		}
	}
	if got := records[2].TXTValue; got != "v=DMARC1; p=reject" {
		t.Fatalf("DMARC concatenated TXT = %q", got)
	}

	kind, value := classifyDNSTXTSingleton("example.com", "v=spf1 -all")
	if kind != dnsTXTSingletonSPF || value != "v=spf1 -all" {
		t.Fatalf("unquoted API-style SPF = (%q, %q)", kind, value)
	}
}

func TestParseDNSImportRejectsUnsafeOrAmbiguousInput(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  string
	}{
		{name: "include", input: "$INCLUDE other.zone\n", want: "$INCLUDE is not supported"},
		{name: "relative without origin", input: "www A 192.0.2.1\n", want: "requires an origin"},
		{name: "bad default TTL", input: "$TTL tomorrow\n", want: "invalid $TTL"},
		{name: "conflicting proxy metadata", input: "www.example. A 192.0.2.1 ; --proxy cf_tags=cf-proxied:false\n", want: "conflicts"},
		{name: "unsupported proxy type", input: "example. TXT \"value\" ; --proxy\n", want: "TXT cannot be proxied"},
		{name: "bad MX priority", input: "example. MX 70000 mail.example.\n", want: "MX priority"},
		{name: "unclosed multiline", input: "example. TXT (\n \"value\"\n", want: "unclosed parenthesized record"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, err := parseDNSImport(strings.NewReader(test.input), "")
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("error = %v, want containing %q", err, test.want)
			}
		})
	}
}

func TestParseDNSImportUsesDefaultOriginAndCompositeTTL(t *testing.T) {
	records, err := parseDNSImport(strings.NewReader("@ 1h30m IN NS ns\n"), "Example.COM.")
	if err != nil {
		t.Fatalf("parseDNSImport: %v", err)
	}
	if len(records) != 1 || records[0].Name != "example.com" || records[0].Content != "ns.example.com" || records[0].TTL != 5400 {
		t.Fatalf("records = %#v", records)
	}
}
