package app

import (
	"bytes"
	"context"
	"io"
	"strings"
	"testing"
)

func TestDNSDeletionPickerShowsLongValuesAndEscapesExternalText(t *testing.T) {
	longValue := strings.Repeat("a", 39) + "long-value-tail"
	records := []map[string]any{{
		"type":    "TXT",
		"name":    "example.com",
		"id":      "id\x1b[2J",
		"content": longValue,
	}}
	var output bytes.Buffer
	input := strings.NewReader("\x1b[C \ry\n")
	selected, err := chooseDNSDeletionKeys(context.Background(), input, &output, records, 3, 40)
	if err != nil || len(selected) != 1 || selected[0] != 0 {
		t.Fatalf("selection = %v, err = %v", selected, err)
	}
	if output := output.String(); !strings.Contains(output, "long-value-tail") ||
		!strings.Contains(output, "Text 2/3") || strings.Contains(output, "id\x1b") {
		t.Fatalf("TXT detail did not reveal or safely escape the source text: %q", output)
	}
	if rest, err := io.ReadAll(input); err != nil || string(rest) != "y\n" {
		t.Fatalf("confirmation input = %q, err = %v", rest, err)
	}
	if got := dnsDeletionDisplayValue("plain\r\x1b\u202e\nend"); got != `plain\r\x1b\u202e\nend` {
		t.Fatalf("terminal value = %q", got)
	}
}

func TestDNSDeletionPickerNumberedSelectionUsesOnlySelectedRecords(t *testing.T) {
	records := []map[string]any{
		{"type": "A", "name": "example.com", "content": "192.0.2.1", "id": "one"},
		{"type": "MX", "name": "example.net", "content": "mx.example.net", "priority": 10, "id": "two"},
		{"type": "TXT", "name": "example.com", "content": `"third" " value"`, "id": "three"},
	}
	var output bytes.Buffer
	input := strings.NewReader("3, 1 3\nyes\n")
	selected, err := chooseDNSDeletionNumbers(input, &output, records)
	if err != nil || len(selected) != 2 || selected[0] != 0 || selected[1] != 2 {
		t.Fatalf("selection = %v, err = %v", selected, err)
	}
	if !strings.Contains(output.String(), `3. TXT example.com -> "third value"  id=three`) {
		t.Fatalf("third record's logical TXT value missing: %q", &output)
	}
	if rest, err := io.ReadAll(input); err != nil || string(rest) != "yes\n" {
		t.Fatalf("confirmation input = %q, err = %v", rest, err)
	}
	if selected, err := chooseDNSDeletionNumbers(strings.NewReader("1,9\n"), io.Discard, records); err == nil || len(selected) != 0 {
		t.Fatalf("invalid selection = %v, err = %v", selected, err)
	}
}

func TestDNSDeletionPickerShowsMXPriorityInNarrowView(t *testing.T) {
	records := []map[string]any{
		{"type": "MX", "name": "mail.example.com", "content": "mx-first.example.net", "priority": 0},
		{"type": "MX", "name": "mail.example.com", "content": "mx-other.example.net", "data": map[string]any{"priority": 20}},
	}
	var output bytes.Buffer
	input := strings.NewReader("\x1b[B \r")
	selected, err := chooseDNSDeletionKeys(context.Background(), input, &output, records, 2, 35)
	if err != nil || len(selected) != 1 || selected[0] != 1 {
		t.Fatalf("selection = %v, err = %v", selected, err)
	}
	if result := output.String(); !strings.Contains(result, "Value  priority=0 mx-first") ||
		!strings.Contains(result, "Value  priority=20 mx-other") ||
		!strings.Contains(result, "MX mail.example.com") {
		t.Fatalf("MX labels missing at narrow terminal width: %q", result)
	}
}

func TestDNSDeletionPickerDetailsUseStructuredRecordData(t *testing.T) {
	tests := []struct {
		name   string
		record map[string]any
		want   string
	}{
		{"MX legacy priority zero", map[string]any{
			"type": "MX", "name": "example.com", "content": "mx.example.net", "priority": 0, "id": "mx-id",
		}, "MX example.com -> priority=0 mx.example.net  id=mx-id"},
		{"MX structured priority and fallback target", map[string]any{
			"type": "MX", "name": "example.com", "priority": 100, "id": "mx-id",
			"data": map[string]any{"priority": 0, "target": "mx.example.net"},
		}, "MX example.com -> priority=0 mx.example.net  id=mx-id"},
		{"SRV complete data", map[string]any{
			"type": "SRV", "name": "_sip._tls.example.com", "content": "0 443 sip.example.net", "id": "srv-id",
			"data": map[string]any{"priority": 10, "weight": 0, "port": 443, "target": "sip.example.net"},
		}, "SRV _sip._tls.example.com -> 10 0 443 sip.example.net  id=srv-id"},
		{"CAA content from data with unsafe metadata", map[string]any{
			"type": "CAA", "name": "example.com", "id": "id\x1b[1J",
			"data": map[string]any{"flags": 0, "tag": "issue\x1b[2J", "value": "ca.example.net\x1b[3J"},
		}, `CAA example.com -> 0 issue\x1b[2j "ca.example.net\x1b[3J"  id=id\x1b[1J`},
		{"fallback to available data", map[string]any{
			"type": "DS", "name": "example.com", "id": "ds-id",
			"data": map[string]any{"key_tag": 100},
		}, `DS example.com -> {\"key_tag\":100}  id=ds-id`},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got := dnsDeletionRecordDetails(test.record)
			if !strings.HasPrefix(got, test.want) || strings.ContainsAny(got, "\n\x1b") {
				t.Fatalf("record details = %q, want prefix %q without raw escapes", got, test.want)
			}
		})
	}
}
