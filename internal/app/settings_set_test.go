package app

import (
	"strings"
	"testing"
)

func TestSettingsSet(t *testing.T) {
	for _, tc := range []struct {
		path, input, want string
	}{
		{"min_tls_version", "1.2", `"1.2"`},
		{"always_use_https", "on", `"on"`},
		{"security_header.enabled", "true", `{"enabled":true,"max_age":0,"include_subdomains":false,"preload":false,"nosniff":false}`},
		{"security_header.max_age", "900", `{"enabled":false,"max_age":900,"include_subdomains":false,"preload":false,"nosniff":false}`},
	} {
		t.Run(tc.path, func(t *testing.T) {
			settings := append(settingsApplyCountsDetails(false, 0, "off"), map[string]any{"id": "min_tls_version", "value": "1.0", "editable": true})
			a, fake, out, _ := newSettingsApplyCountsApp(t, []settingsApplyCountsZone{
				{settingsApplyCountsAlphaID, "alpha.example", settings},
			})
			args := []string{"settings", "set", tc.path, tc.input, "--zone=Alpha.Example.", "--json"}
			if err := a.dispatch(append(args, "-n")); err != nil || !strings.Contains(out.String(), `"action":"planned"`) || len(settingsApplyCountsPatchRequests(fake.requests)) != 0 {
				t.Fatalf("preview %q: %v %v", out, err, fake.requests)
			}
			out.Reset()
			if err := a.dispatch(args); err != nil || !strings.Contains(out.String(), `"action":"updated"`) {
				t.Fatalf("update %q: %v", out, err)
			}
			writes := settingsApplyCountsPatchRequests(fake.requests)
			if len(writes) != 1 || !strings.HasSuffix(writes[0].url, "/"+settingsApplyCountsAlphaID+"/settings/"+settingsRoot(tc.path)) {
				t.Fatalf("unexpected writes: %#v", writes)
			}
			want := settingsParseValue(`{"value":` + tc.want + `}`)
			if !settingsJSONEqual(settingsParseValue(writes[0].body), want) {
				t.Fatalf("patch %v want %v", writes[0], want)
			}
		})
	}
}

func TestSettingsSetScopeAndNoOp(t *testing.T) {
	settings := append(settingsApplyCountsDetails(false, 0, "on"), map[string]any{"id": "restricted", "value": "off", "editable": false})
	a, fake, out, _ := newSettingsApplyCountsApp(t, []settingsApplyCountsZone{
		{settingsApplyCountsAlphaID, "alpha.example", settings},
	})
	for _, args := range [][]string{
		{"always_use_https", "off"}, {"ssl", "strict", "--zone", "*.example"},
		{"ssl", "strict", "--zone", "alpha.example", "--zone-id", settingsApplyCountsAlphaID},
		{"ssl", "strict", "--zone", "alpha.example", "--all-zones"},
		{"../invalid", "on", "--zone", "alpha.example"},
	} {
		if err := a.runSettingsSet(args); err == nil || len(fake.requests) > 0 {
			t.Fatalf("%q requests=%v err=%v", args, fake.requests, err)
		}
	}
	for _, args := range [][]string{
		{"security_header", "{}"}, {"security_header.enabled", "on"}, {"security_header.missing", "true"}, {"restricted", "on"},
	} {
		if err := a.runSettingsSet(append(args, "--zone", settingsApplyCountsAlphaID)); err == nil {
			t.Fatalf("accepted %+v", args)
		}
	}
	if err := a.runSettingsSet([]string{"always_use_https", "on", "--zone", settingsApplyCountsAlphaID}); err != nil || !strings.Contains(out.String(), "unchanged") {
		t.Fatalf("no-op: %s %v", out, err)
	}
	if writes := settingsApplyCountsPatchRequests(fake.requests); len(writes) != 0 {
		t.Fatalf("unexpected writes: %v", writes)
	}
}
