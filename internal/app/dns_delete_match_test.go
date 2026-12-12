package app

import "testing"

func TestDNSDeletionContentSelector(t *testing.T) {
	zero := uint16(0)
	tests := []struct {
		name       string
		recordType string
		content    string
		priority   *uint16
		record     map[string]any
		want       bool
	}{
		{
			name: "IPv4 address", recordType: "A", content: "192.0.2.1",
			record: map[string]any{"content": "192.0.2.1"}, want: true,
		},
		{
			name: "IPv6 presentation", recordType: "AAAA", content: "2001:db8:0:0:0:0:0:1",
			record: map[string]any{"content": "2001:db8::1"}, want: true,
		},
		{
			name: "TXT split strings", recordType: "TXT", content: "verification=Abc",
			record: map[string]any{"content": `"verification=" "A\098c"`}, want: true,
		},
		{
			name: "TXT preserves case", recordType: "TXT", content: "verification=abc",
			record: map[string]any{"content": `"verification=Abc"`},
		},
		{
			name: "absent TXT content is not empty text", recordType: "TXT", content: "",
			record: map[string]any{},
		},
		{
			name: "normalized name server", recordType: "NS", content: "NS1.Example.ORG.",
			record: map[string]any{"content": "ns1.example.org"}, want: true,
		},
		{
			name: "structured MX route with priority zero", recordType: "MX", content: "Mail.Example.ORG.", priority: &zero,
			record: map[string]any{"priority": 20, "data": map[string]any{"target": "mail.example.org", "priority": 0}}, want: true,
		},
		{
			name: "legacy MX route with priority zero", recordType: "MX", content: "mail.example.org", priority: &zero,
			record: map[string]any{"priority": 0, "content": "MAIL.example.org."}, want: true,
		},
		{
			name: "combined MX presentation from the API", recordType: "MX", content: "mail.example.org", priority: &zero,
			record: map[string]any{"content": "0 MAIL.example.org."}, want: true,
		},
		{
			name: "missing priority is not zero", recordType: "MX", content: "mail.example.org", priority: &zero,
			record: map[string]any{"content": "mail.example.org"},
		},
		{
			name: "a different priority does not match", recordType: "MX", content: "mail.example.org", priority: &zero,
			record: map[string]any{"priority": 0, "content": "mail.example.org", "data": map[string]any{"priority": 20}},
		},
		{
			name: "null MX root label", recordType: "MX", content: ".", priority: &zero,
			record: map[string]any{"data": map[string]any{"target": ".", "priority": 0}}, want: true,
		},
		{
			name: "empty MX content is not null MX", recordType: "MX", content: ".", priority: &zero,
			record: map[string]any{"content": "", "priority": 0},
		},
		{
			name: "structured CAA canonical tuple", recordType: "CAA", content: `0 ISSUE "letsencrypt.org"`,
			record: map[string]any{"data": map[string]any{"flags": 0, "tag": "issue", "value": "letsencrypt.org"}}, want: true,
		},
		{
			name: "CAA different tag", recordType: "CAA", content: `0 issue "letsencrypt.org"`,
			record: map[string]any{"content": `0 issuewild "letsencrypt.org"`},
		},
		{
			name: "SRV structured content", recordType: "SRV", content: `0 12 5060 VoIP.Example.ORG.`,
			record: map[string]any{"data": map[string]any{"priority": 0, "weight": 12, "port": 5060, "target": "voip.example.org"}}, want: true,
		},
		{
			name: "SRV separate legacy priority", recordType: "SRV", content: `0 12 5060 voip.example.org`,
			record: map[string]any{"content": "12 5060 VOIP.example.org.", "priority": 0}, want: true,
		},
		{
			name: "SRV different port", recordType: "SRV", content: `0 12 5060 voip.example.org`,
			record: map[string]any{"content": "0 12 5061 voip.example.org"},
		},
		{
			name: "URI legacy content", recordType: "URI", content: `0 12 "https://example.org/Path"`,
			record: map[string]any{"content": `12 "https://example.org/Path"`, "priority": 0}, want: true,
		},
		{
			name: "URI target preserves case", recordType: "URI", content: `0 12 "https://example.org/Path"`,
			record: map[string]any{"priority": 0, "data": map[string]any{"weight": 12, "target": "https://example.org/path"}},
		},
		{
			name: "full SSHFP content", recordType: "SSHFP", content: "1 1 AAFF",
			record: map[string]any{"content": "1 1 aaff"}, want: true,
		},
		{
			name: "full JSON data without formatted content", recordType: "LOC", content: `{ "size": 1, "altitude": 5 }`,
			record: map[string]any{"data": map[string]any{"altitude": 5, "size": 1}}, want: true,
		},
		{
			name: "JSON data must match completely", recordType: "LOC", content: `{"size": 1}`,
			record: map[string]any{"data": map[string]any{"altitude": 5, "size": 1}},
		},
		{
			name: "JSON data types stay distinct", recordType: "LOC", content: `{"size": "1"}`,
			record: map[string]any{"data": map[string]any{"size": 1}},
		},
		{
			name: "malformed JSON does not match structured data", recordType: "LOC", content: `{"size": 1} {}`,
			record: map[string]any{"data": map[string]any{"size": 1}},
		},
		{
			name: "record type must match", recordType: "A", content: "192.0.2.1",
			record: map[string]any{"type": "TXT", "content": "192.0.2.1"},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if _, ok := test.record["type"]; !ok {
				test.record["type"] = test.recordType
			}
			selector, err := newDNSDeletionContentSelector(test.recordType, test.content, test.priority)
			if err != nil {
				t.Fatalf("new selector: %v", err)
			}
			if got := selector.matches(test.record); got != test.want {
				t.Errorf("matches(%v) = %t, want %t", test.record, got, test.want)
			}
		})
	}
}

func TestDNSDeletionContentSelectorValidatesTypeSpecificContent(t *testing.T) {
	zero := uint16(0)
	for _, test := range []struct {
		recordType string
		content    string
		priority   *uint16
	}{
		{recordType: "A", content: "192.0.2.1", priority: &zero},
		{recordType: "A", content: "2001:db8::1"},
		{recordType: "AAAA", content: "fe80::1%eth0"},
		{recordType: "MX", content: ""},
		{recordType: "MX", content: "0 mail.example.org"},
		{recordType: "CAA", content: "256 issue letsencrypt.org"},
		{recordType: "SRV", content: "5 5060 voip.example.org"},
		{recordType: "URI", content: "12 https://example.org"},
	} {
		if _, err := newDNSDeletionContentSelector(test.recordType, test.content, test.priority); err == nil {
			t.Errorf("accepted invalid %s selector %q", test.recordType, test.content)
		}
	}
}
