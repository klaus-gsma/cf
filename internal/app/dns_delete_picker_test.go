package app

import (
	"bytes"
	"context"
	"io"
	"strings"
	"testing"
)

func TestDNSUpdatePickerChoosesOnlyHighlightedRecord(t *testing.T) {
	records := []map[string]any{
		{"type": "MX", "name": "example.com", "content": "mx.example.com", "priority": 0, "id": "first"},
		{"type": "MX", "name": "example.com", "content": "mx.example.com", "priority": 20, "id": "second",
			"comment": "mail\x1b[2J", "tags": []string{"team:mail"}},
	}
	var output bytes.Buffer
	input := strings.NewReader(" \x1b[B\r")
	selected, err := dnsUpdatePicker.chooseKeys(context.Background(), input, &output, records, 1, 60)
	if err != nil || len(selected) != 1 || selected[0] != 1 {
		t.Fatalf("selection = %v, err = %v", selected, err)
	}
	for _, want := range []string{"Select one DNS record to update", "Enter select", "priority=0", "priority=20", "record second", "comment=mail\\x1b[2J", "tags=team:mail"} {
		if !strings.Contains(output.String(), want) {
			t.Fatalf("missing %q in %q", want, output.String())
		}
	}
	for _, unwanted := range []string{"delete", "Space toggle", "[x]", "mail\x1b"} {
		if strings.Contains(output.String(), unwanted) {
			t.Fatalf("unexpected %q in %q", unwanted, output.String())
		}
	}
	for _, key := range []string{"\x1b", "\x03", "\x04"} {
		if got, err := dnsUpdatePicker.chooseKeys(context.Background(), strings.NewReader(key), io.Discard, records, 2, 60); err == nil || len(got) != 0 {
			t.Fatalf("cancel %q returned %v, %v", key, got, err)
		}
	}
}

func TestDNSUpdatePickerRequiresOneNumberOrExplicitSelector(t *testing.T) {
	records := []map[string]any{
		{"type": "TXT", "name": "example.com", "content": "a", "id": "one"},
		{"type": "TXT", "name": "example.com", "content": "b", "id": "two"},
	}
	var output bytes.Buffer
	got, err := dnsUpdatePicker.chooseNumbers(strings.NewReader("2\n"), &output, records)
	if err != nil || len(got) != 1 || got[0] != 1 || !strings.Contains(output.String(), "Record number (Enter cancels)") {
		t.Fatalf("selection = %v, err = %v, prompt = %q", got, err, output.String())
	}
	for _, input := range []string{"", "\n", "1,2\n", "2 2\n", "1,\n", "0\n", "3\n"} {
		if got, err := dnsUpdatePicker.chooseNumbers(strings.NewReader(input), io.Discard, records); err == nil || len(got) != 0 {
			t.Fatalf("invalid input %q returned %v, %v", input, got, err)
		}
	}
	a := &App{in: strings.NewReader("1\n"), err: io.Discard}
	index, err := a.selectDNSRecordForUpdate(records)
	if index != -1 || err == nil || !strings.Contains(err.Error(), "--id") || !strings.Contains(err.Error(), "--content") ||
		!strings.Contains(err.Error(), "--priority") || strings.Contains(err.Error(), "--yes") {
		t.Fatalf("non-interactive selection = %d, err = %v", index, err)
	}
}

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
	selected, err := dnsDeletePicker.chooseKeys(context.Background(), input, &output, records, 3, 40)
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
	selected, err := dnsDeletePicker.chooseNumbers(input, &output, records)
	if err != nil || len(selected) != 2 || selected[0] != 0 || selected[1] != 2 {
		t.Fatalf("selection = %v, err = %v", selected, err)
	}
	if !strings.Contains(output.String(), `3. TXT example.com -> "third value"  id=three`) {
		t.Fatalf("third record's logical TXT value missing: %q", &output)
	}
	if rest, err := io.ReadAll(input); err != nil || string(rest) != "yes\n" {
		t.Fatalf("confirmation input = %q, err = %v", rest, err)
	}
	if selected, err := dnsDeletePicker.chooseNumbers(strings.NewReader("1,9\n"), io.Discard, records); err == nil || len(selected) != 0 {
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
	selected, err := dnsDeletePicker.chooseKeys(context.Background(), input, &output, records, 2, 35)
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
