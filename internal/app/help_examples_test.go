package app

import (
	"strings"
	"testing"
)

func TestHelpMXExamplesPreviewPriorityZero(t *testing.T) {
	for _, path := range []string{"dns add", "dns set", "dns delete"} {
		t.Run(path, func(t *testing.T) {
			var example string
			for _, candidate := range commandHelpTopics[path].Examples {
				if strings.Contains(candidate, " MX ") && strings.Contains(candidate, "--dry-run") {
					example = candidate
					break
				}
			}
			if !strings.HasPrefix(example, "cf "+path+" ") {
				t.Fatalf("missing MX preview for %s", path)
			}
			var records []map[string]any
			if path == "dns delete" {
				records = []map[string]any{
					{"id": "first", "type": "MX", "name": "example.com", "priority": 0, "content": "mx.example.net"},
					{"id": "second", "type": "MX", "name": "example.com", "priority": 20, "content": "mx.example.net"},
				}
			}
			a, transport, output, _ := newDNSAddTestApp(t, records, dnsPanicReader{})
			a.env.values["CF_ZONE_ID"] = dnsAddTestZoneID
			if err := a.dispatch(strings.Fields(example)[1:]); err != nil {
				t.Fatalf("%s: %v", example, err)
			}
			if dnsAddMutationCount(transport.requests) != 0 || !strings.Contains(output.String(), "priority=0 mx.example.net") || strings.Contains(output.String(), "id=second") {
				t.Errorf("expected only a priority-zero preview for %q, got %q", example, output)
			}
		})
	}
}

func TestAIGSettingErrorsLinkToWritableFields(t *testing.T) {
	for _, action := range []string{"create", "update"} {
		for _, arg := range []string{"unknown=private-value", "collect_logs=private-value"} {
			_, err := parseAIGSettings([]string{arg}, action == "create")
			want := helpCommandName + " aig " + action + " --help=full"
			if err == nil || !strings.Contains(err.Error(), want) || strings.Contains(err.Error(), "private-value") {
				t.Errorf("expected %q without the assigned value, got %v", want, err)
			}
		}
	}
}
