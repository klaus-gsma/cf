package app

import (
	"strings"
	"testing"
)

func assertDNSImportIdentityDuplicate(t *testing.T, input string, existing map[string]any) {
	t.Helper()
	records, err := parseDNSImport(strings.NewReader(input), "")
	if err != nil {
		t.Fatalf("parseDNSImport: %v", err)
	}
	if len(records) != 1 {
		t.Fatalf("records = %#v, want one", records)
	}
	if got, want := dnsImportRecordIdentity(records[0]), dnsImportExistingIdentity(existing); got != want {
		t.Fatalf("incoming identity %q != existing identity %q\nincoming=%#v\nexisting=%#v", got, want, records[0], existing)
	}
	group := dnsImportRRSet{
		key:      dnsImportRRSetKey{name: records[0].Name, recordType: records[0].RecordType},
		records:  records,
		existing: []map[string]any{existing},
	}
	newRecords, duplicates := dnsImportNewRecords(group)
	if len(newRecords) != 0 || len(duplicates) != 1 {
		t.Fatalf("new=%#v duplicates=%#v, want one semantic duplicate", newRecords, duplicates)
	}
}

func TestDNSImportIdentityCanonicalizesHexPresentation(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		existing map[string]any
	}{
		{
			name:  "DS digest case and whitespace",
			input: "$ORIGIN example.com.\n@ DS 2371 13 2 AABB CCDD\n",
			existing: map[string]any{
				"id": "ds", "type": "DS", "name": "example.com", "content": "2371 13 2 aabbccdd",
			},
		},
		{
			name:  "TLSA association case and whitespace",
			input: "$ORIGIN example.com.\n_443._tcp TLSA 3 1 1 AABB CCDD\n",
			existing: map[string]any{
				"id": "tlsa", "type": "TLSA", "name": "_443._tcp.example.com", "content": "3 1 1 aabbccdd",
			},
		},
		{
			name:  "SMIMEA association case and whitespace",
			input: "$ORIGIN example.com.\n_smimecert SMIMEA 3 1 1 AABB CCDD\n",
			existing: map[string]any{
				"id": "smimea", "type": "SMIMEA", "name": "_smimecert.example.com", "content": "3 1 1 aabbccdd",
			},
		},
		{
			name:  "SSHFP fingerprint case",
			input: "$ORIGIN example.com.\nssh SSHFP 4 2 AABBCCDD\n",
			existing: map[string]any{
				"id": "sshfp", "type": "SSHFP", "name": "ssh.example.com", "content": "4 2 aabbccdd",
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			assertDNSImportIdentityDuplicate(t, test.input, test.existing)
		})
	}
}

func TestDNSImportIdentityCanonicalizesSVCBAndHTTPSPresentation(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		existing map[string]any
	}{
		{
			name: "SVCB target and reordered quoted parameters",
			input: strings.Join([]string{
				"$ORIGIN example.com.",
				`svc SVCB 1 Target.Example.COM. ipv4hint="192.0.2.1,192.0.2.2" alpn="h2,h3"`,
			}, "\n") + "\n",
			existing: map[string]any{
				"id": "svcb", "type": "SVCB", "name": "svc.example.com",
				"content": "1 target.example.com. alpn=h2,h3 ipv4hint=192.0.2.1,192.0.2.2",
			},
		},
		{
			name: "HTTPS target and reordered quoted parameters",
			input: strings.Join([]string{
				"$ORIGIN example.com.",
				`web HTTPS 1 Endpoint.Example.COM. port="443" alpn="h2"`,
			}, "\n") + "\n",
			existing: map[string]any{
				"id": "https", "type": "HTTPS", "name": "web.example.com",
				"content": "1 endpoint.example.com. alpn=h2 port=443",
			},
		},
		{
			name: "SVCB mandatory key set order",
			input: strings.Join([]string{
				"$ORIGIN example.com.",
				`svc-mandatory SVCB 1 target mandatory="port,alpn" port="443" alpn="h2"`,
			}, "\n") + "\n",
			existing: map[string]any{
				"id": "svcb-mandatory", "type": "SVCB", "name": "svc-mandatory.example.com",
				"content": "1 target.example.com. alpn=h2 mandatory=alpn,port port=443",
			},
		},
		{
			name:  "HTTPS root target",
			input: "$ORIGIN example.com.\n@ HTTPS 1 . alpn=\"h3\"\n",
			existing: map[string]any{
				"id": "https-root", "type": "HTTPS", "name": "example.com", "content": "1 . alpn=h3",
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			assertDNSImportIdentityDuplicate(t, test.input, test.existing)
		})
	}
}

func TestDNSImportIdentityPreservesOrderSensitiveSVCBValues(t *testing.T) {
	records, err := parseDNSImport(strings.NewReader("$ORIGIN example.com.\nsvc SVCB 1 target alpn=h2,h3\n"), "")
	if err != nil || len(records) != 1 {
		t.Fatalf("parseDNSImport: records=%#v err=%v", records, err)
	}
	existing := map[string]any{
		"id": "svcb", "type": "SVCB", "name": "svc.example.com",
		"content": "1 target.example.com. alpn=h3,h2",
	}
	if dnsImportRecordIdentity(records[0]) == dnsImportExistingIdentity(existing) {
		t.Fatalf("different ALPN preference orders were treated as identical")
	}
}
