package app

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

func TestDNSImportAdversarialRejectsMalformedAddressRData(t *testing.T) {
	tests := []struct {
		name  string
		input string
	}{
		{name: "invalid IPv4", input: "www.example.com. A 999.0.2.1\n"},
		{name: "extra IPv4 field", input: "www.example.com. A 192.0.2.1 unexpected\n"},
		{name: "IPv4 used as IPv6", input: "www.example.com. AAAA 192.0.2.1\n"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			records, err := parseDNSImport(strings.NewReader(test.input), "")
			if err == nil {
				err = validateDNSImportRecords(records)
			}
			if err == nil {
				t.Fatalf("malformed address record was accepted: %#v", records)
			}
		})
	}
}

func TestDNSImportAdversarialRejectsNamesThatCannotBePreserved(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  string
	}{
		{name: "escaped owner dot", input: `www\.example.com. A 192.0.2.1` + "\n", want: "escaped characters"},
		{name: "escaped target dot", input: `alias.example.com. CNAME target\.internal.example.com.` + "\n", want: "escaped characters"},
		{name: "double trailing dot", input: "www.example.com.. A 192.0.2.1\n", want: "empty label"},
		{name: "Unicode needs Punycode", input: "täst.example.com. A 192.0.2.1\n", want: "Punycode"},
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

func TestDNSImportAdversarialRejectsNonUTF8TXTBeforeRequests(t *testing.T) {
	path := writeDNSImportTestFile(t, `example.com. TXT "\255"`+"\n")
	application, transport, _, _ := newDNSImportTestApp(t, nil, nil)

	err := application.runDNSImport(dnsImportTestArgs(path, "--yes"))
	if err == nil || !strings.Contains(err.Error(), "non-UTF-8") || !strings.Contains(err.Error(), "cannot preserve") {
		t.Fatalf("error = %v, want non-UTF-8 preservation error", err)
	}
	if len(transport.requests) != 0 {
		t.Fatalf("invalid TXT import made requests: %#v", transport.requests)
	}
}

func TestDNSImportAdversarialParsesOmittedOwnerTTLClassAndComments(t *testing.T) {
	input := strings.Join([]string{
		"$ORIGIN example.com.",
		"$TTL 10m",
		"www IN A 192.0.2.1 ; primary web --no-proxy",
		"    30m IN AAAA 2001:db8::1 ; v6 web",
		"text TXT (",
		"  \"semi\\;colon\"",
		"  \" and \\\"quotes\\\"\"",
		") ; human comment cf_tags=owner:team",
	}, "\n") + "\n"

	records, err := parseDNSImport(strings.NewReader(input), "")
	if err != nil {
		t.Fatalf("parseDNSImport: %v", err)
	}
	if len(records) != 3 {
		t.Fatalf("records = %#v, want 3", records)
	}
	if records[0].Name != "www.example.com" || records[0].TTL != 600 || records[0].Proxied || !records[0].ProxiedExplicit || records[0].Comment != "primary web" {
		t.Fatalf("first record = %#v", records[0])
	}
	if records[1].Name != "www.example.com" || records[1].TTL != 1800 || records[1].RecordType != "AAAA" {
		t.Fatalf("omitted-owner record = %#v", records[1])
	}
	if records[2].Name != "text.example.com" || records[2].TXTValue != "semi;colon and \"quotes\"" || records[2].Comment != "human comment" {
		t.Fatalf("multiline TXT record = %#v", records[2])
	}
	if len(records[2].Tags) != 1 || records[2].Tags[0] != "owner:team" {
		t.Fatalf("TXT tags = %#v", records[2].Tags)
	}
}

func TestDNSImportAdversarialResolvesNameBearingTargets(t *testing.T) {
	input := strings.Join([]string{
		"$ORIGIN example.com.",
		"alias CNAME origin",
		"@ MX 010 mail",
		"_https._tcp SRV 000 005 0443 target",
		"service HTTPS 1 endpoint alpn=\"h2\"",
		"lookup NAPTR 10 20 \"s\" \"SIP+D2U\" \"\" replacement",
	}, "\n") + "\n"

	records, err := parseDNSImport(strings.NewReader(input), "")
	if err != nil {
		t.Fatalf("parseDNSImport: %v", err)
	}
	wantContent := []string{
		"origin.example.com",
		"mail.example.com",
		"5 443 target.example.com",
		"1 endpoint.example.com alpn=\"h2\"",
		"10 20 \"s\" \"SIP+D2U\" \"\" replacement.example.com",
	}
	if len(records) != len(wantContent) {
		t.Fatalf("records = %#v", records)
	}
	for index, want := range wantContent {
		if records[index].Content != want {
			t.Errorf("record %d content = %q, want %q", index, records[index].Content, want)
		}
	}
	if records[1].Priority == nil || *records[1].Priority != 10 {
		t.Fatalf("MX priority = %#v", records[1].Priority)
	}
	if records[2].Priority == nil || *records[2].Priority != 0 {
		t.Fatalf("SRV priority = %#v", records[2].Priority)
	}
}

func TestDNSImportAdversarialCanonicalIdentities(t *testing.T) {
	input := strings.Join([]string{
		"$ORIGIN example.com.",
		"v6 AAAA 2001:0DB8:0:0:0:0:0:1",
		"text TXT \"hello\" \"world\"",
		"@ MX 010 Mail.Example.COM.",
		"_https._tcp SRV 000 005 0443 Target.Example.COM.",
		"uri URI 010 020 \"https://example.com/a;b\"",
	}, "\n") + "\n"
	records, err := parseDNSImport(strings.NewReader(input), "")
	if err != nil {
		t.Fatalf("parseDNSImport: %v", err)
	}
	existing := []map[string]any{
		{"id": "v6", "type": "AAAA", "name": "v6.example.com", "content": "2001:db8::1"},
		{"id": "txt", "type": "TXT", "name": "text.example.com", "content": "\"helloworld\""},
		{"id": "mx", "type": "MX", "name": "example.com", "content": "mail.example.com", "priority": json.Number("10")},
		{"id": "srv", "type": "SRV", "name": "_https._tcp.example.com", "content": "0 5 443 target.example.com."},
		{"id": "uri", "type": "URI", "name": "uri.example.com", "content": "20 \"https://example.com/a;b\"", "priority": json.Number("10")},
	}
	groups := groupDNSImportRecords(records, existing)
	if len(groups) != len(records) {
		t.Fatalf("groups = %#v", groups)
	}
	for _, group := range groups {
		newRecords, duplicates := dnsImportNewRecords(group)
		if len(newRecords) != 0 || len(duplicates) != 1 {
			t.Errorf("%s %s: new=%#v duplicates=%#v", group.key.recordType, group.key.name, newRecords, duplicates)
		}
	}
}

func TestDNSImportAdversarialForceSkipsOnlyConflictingSpecialTXT(t *testing.T) {
	existing := []map[string]any{
		dnsImportExistingRecord("spf-old", "TXT", "example.com", "v=spf1 -all"),
		dnsImportExistingRecord("verification-old", "TXT", "example.com", "service-verification=old"),
	}
	path := writeDNSImportTestFile(t, strings.Join([]string{
		"example.com. TXT \"v=spf1 include:_spf.example.net -all\"",
		"example.com. TXT \"service-verification=new\"",
	}, "\n")+"\n")
	application, transport, output, errors := newDNSImportTestApp(t, existing, nil)

	if err := application.runDNSImport(dnsImportTestArgs(path, "--force", "--yes")); err != nil {
		t.Fatalf("dns import: %v", err)
	}
	batch := dnsImportBatchRequest(t, transport.requests)
	posts := dnsImportPostedRecords(t, batch)
	if len(posts) != 1 || stringValue(posts[0]["content"]) != "service-verification=new" {
		t.Fatalf("posts = %#v", posts)
	}
	if len(batchItems(batch.body, "deletes")) != 0 {
		t.Fatalf("force import deleted records: %#v", batch.body)
	}
	if !strings.Contains(errors.String(), "conflicting SPF TXT record skipped") || !strings.Contains(output.String(), "1 skipped") {
		t.Fatalf("stdout=%q stderr=%q", output.String(), errors.String())
	}
}

func TestDNSImportAdversarialReplaceSpecialTXTReplacesWholeRRSet(t *testing.T) {
	existing := []map[string]any{
		dnsImportExistingRecord("spf-old", "TXT", "example.com", "v=spf1 -all"),
		dnsImportExistingRecord("verification-old", "TXT", "example.com", "service-verification=old"),
	}
	path := writeDNSImportTestFile(t, strings.Join([]string{
		"example.com. TXT \"v=spf1 include:_spf.example.net -all\"",
		"example.com. TXT \"service-verification=new\"",
	}, "\n")+"\n")
	application, transport, _, _ := newDNSImportTestApp(t, existing, strings.NewReader("r\ny\n"))

	if err := application.runDNSImport(dnsImportTestArgs(path)); err != nil {
		t.Fatalf("dns import: %v", err)
	}
	batch := dnsImportBatchRequest(t, transport.requests)
	if len(batchItems(batch.body, "deletes")) != 2 || len(dnsImportPostedRecords(t, batch)) != 2 {
		t.Fatalf("batch body = %#v", batch.body)
	}
}

func TestDNSImportAdversarialAbortAfterEarlierRRSetChoiceNeverMutates(t *testing.T) {
	existing := []map[string]any{
		dnsImportExistingRecord("one-old", "A", "one.example.com", "192.0.2.1"),
		dnsImportExistingRecord("two-old", "A", "two.example.com", "192.0.2.2"),
	}
	path := writeDNSImportTestFile(t, strings.Join([]string{
		"one.example.com. A 192.0.2.11",
		"two.example.com. A 192.0.2.22",
	}, "\n")+"\n")
	application, transport, _, _ := newDNSImportTestApp(t, existing, strings.NewReader("a\nt\n"))

	err := application.runDNSImport(dnsImportTestArgs(path))
	if err == nil || err.Error() != "Cancelled." {
		t.Fatalf("error = %v, want Cancelled", err)
	}
	if got := dnsImportRequestCount(transport.requests, http.MethodPost); got != 0 {
		t.Fatalf("POST count = %d; requests = %#v", got, transport.requests)
	}
}

func TestDNSImportAdversarialCloudflareTagsDecodeQuotedValuesAndProxy(t *testing.T) {
	input := `www.example.com. A 192.0.2.1 ; this  is the comment cf_tags=tag1:value1,tag3:"value,with,commas",tag4:"value with \"escaped\" quotation marks",path:"a=b\\c",cf-proxied:false
`
	records, err := parseDNSImport(strings.NewReader(input), "")
	if err != nil {
		t.Fatalf("parseDNSImport: %v", err)
	}
	if len(records) != 1 {
		t.Fatalf("records = %#v", records)
	}
	record := records[0]
	if record.Comment != "this  is the comment" {
		t.Fatalf("comment = %q", record.Comment)
	}
	wantTags := []string{
		"tag1:value1",
		"tag3:value,with,commas",
		`tag4:value with "escaped" quotation marks`,
		`path:a=b\c`,
	}
	if len(record.Tags) != len(wantTags) {
		t.Fatalf("tags = %#v, want %#v", record.Tags, wantTags)
	}
	for index, want := range wantTags {
		if record.Tags[index] != want {
			t.Errorf("tag %d = %q, want %q", index, record.Tags[index], want)
		}
	}
	if !record.ProxiedExplicit || record.Proxied {
		t.Fatalf("proxy metadata = explicit:%v proxied:%v", record.ProxiedExplicit, record.Proxied)
	}
	payload := record.payload()
	if payload["comment"] != "this  is the comment" || payload["proxied"] != false {
		t.Fatalf("payload = %#v", payload)
	}
	payloadTags, ok := payload["tags"].([]string)
	if !ok || len(payloadTags) != len(wantTags) {
		t.Fatalf("payload tags = %#v", payload["tags"])
	}
}

func TestDNSImportAdversarialCloudflareTagSentinelPreservesLiteralMarker(t *testing.T) {
	input := "www.example.com. A 192.0.2.1 ; this comment contains cf_tags= as text cf_tags=\n"
	records, err := parseDNSImport(strings.NewReader(input), "")
	if err != nil {
		t.Fatalf("parseDNSImport: %v", err)
	}
	if len(records) != 1 || records[0].Comment != "this comment contains cf_tags= as text" || len(records[0].Tags) != 0 {
		t.Fatalf("records = %#v", records)
	}
}

func TestDNSImportAdversarialCloudflareFlattenCNAMEPayload(t *testing.T) {
	input := "alias.example.com. CNAME target.example.com. ; cf_tags=owner:dns,cf-flatten-cname,cf-proxied:false\n"
	records, err := parseDNSImport(strings.NewReader(input), "")
	if err != nil {
		t.Fatalf("parseDNSImport: %v", err)
	}
	if len(records) != 1 {
		t.Fatalf("records = %#v", records)
	}
	payload := records[0].payload()
	settings, ok := payload["settings"].(map[string]any)
	if !ok || settings["flatten_cname"] != true {
		t.Fatalf("payload settings = %#v", payload["settings"])
	}
	if tags, ok := payload["tags"].([]string); !ok || len(tags) != 1 || tags[0] != "owner:dns" {
		t.Fatalf("payload tags = %#v", payload["tags"])
	}
	if payload["proxied"] != false {
		t.Fatalf("payload proxied = %#v", payload["proxied"])
	}

	proxied, err := parseDNSImport(strings.NewReader(
		"alias.example.com. CNAME target.example.com. ; cf_tags=cf-flatten-cname,cf-proxied:true\n",
	), "")
	if err != nil || len(proxied) != 1 {
		t.Fatalf("parse proxied flattened CNAME: records=%#v err=%v", proxied, err)
	}
	proxiedPayload := proxied[0].payload()
	if proxiedPayload["proxied"] != true {
		t.Fatalf("proxied CNAME payload = %#v", proxiedPayload)
	}
	if _, present := proxiedPayload["settings"]; present {
		t.Fatalf("proxied CNAME must not send unavailable flatten_cname setting: %#v", proxiedPayload)
	}
}

func TestDNSImportAdversarialRejectsUnsafeCloudflareTagMetadata(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  string
	}{
		{
			name:  "unterminated JSON value",
			input: `www.example.com. A 192.0.2.1 ; cf_tags=owner:"DNS team,cf-proxied:false` + "\n",
			want:  "unterminated quoted tag value",
		},
		{
			name:  "invalid JSON escape",
			input: `www.example.com. A 192.0.2.1 ; cf_tags=owner:"DNS\qteam",cf-proxied:false` + "\n",
			want:  "invalid quoted value",
		},
		{
			name:  "unquoted equals",
			input: "www.example.com. A 192.0.2.1 ; cf_tags=owner:a=b,cf-proxied:false\n",
			want:  "must be a JSON string",
		},
		{
			name:  "proxy conflict after quoted custom value",
			input: `www.example.com. A 192.0.2.1 ; --proxy cf_tags=owner:"DNS, Team",cf-proxied:false` + "\n",
			want:  "conflicts with cf-proxied",
		},
		{
			name:  "flatten on address record",
			input: "www.example.com. A 192.0.2.1 ; cf_tags=cf-flatten-cname\n",
			want:  "only valid for CNAME",
		},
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
