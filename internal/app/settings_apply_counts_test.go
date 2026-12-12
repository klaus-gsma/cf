package app

import (
	"bytes"
	"context"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const (
	settingsApplyCountsAccountID = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	settingsApplyCountsAlphaID   = "11111111111111111111111111111111"
	settingsApplyCountsBetaID    = "22222222222222222222222222222222"
	settingsApplyCountsGammaID   = "33333333333333333333333333333333"
)

type settingsApplyCountsZone struct {
	id       string
	name     string
	settings []any
}

type settingsApplyCountsRequest struct {
	method string
	url    string
	body   string
}

type settingsApplyCountsTransport struct {
	t        *testing.T
	zones    []settingsApplyCountsZone
	requests []settingsApplyCountsRequest
}

func (fake *settingsApplyCountsTransport) Do(_ context.Context, input request) (response, error) {
	fake.t.Helper()
	fake.requests = append(fake.requests, settingsApplyCountsRequest{method: input.Method, url: input.URL, body: string(input.Body)})

	switch {
	case input.Method == http.MethodGet && strings.Contains(input.URL, "/zones?"):
		zones := make([]any, 0, len(fake.zones))
		for _, zone := range fake.zones {
			zones = append(zones, map[string]any{
				"id": zone.id, "name": zone.name, "status": "active",
				"account": map[string]any{"id": settingsApplyCountsAccountID, "name": "Test account"},
			})
		}
		return settingsApplyCountsResponse(zones, map[string]any{"total_pages": 1}), nil
	case input.Method == http.MethodGet:
		for _, zone := range fake.zones {
			prefix := "https://api.example.test/zones/" + zone.id + "/settings/"
			for _, raw := range zone.settings {
				setting := raw.(map[string]any)
				if input.URL == prefix+setting["id"].(string) {
					return settingsApplyCountsResponse(setting, nil), nil
				}
			}
		}
	case input.Method == http.MethodPatch:
		for _, zone := range fake.zones {
			prefix := "https://api.example.test/zones/" + zone.id + "/settings/"
			if !strings.HasPrefix(input.URL, prefix) {
				continue
			}
			payloadValue, err := decodeAny(input.Body)
			if err != nil {
				fake.t.Fatalf("decode settings PATCH body: %v", err)
			}
			payload, ok := payloadValue.(map[string]any)
			if !ok {
				fake.t.Fatalf("settings PATCH body = %#v, want object", payloadValue)
			}
			settingID := strings.TrimPrefix(input.URL, prefix)
			return settingsApplyCountsResponse(map[string]any{
				"id": settingID, "value": payload["value"],
			}, nil), nil
		}
	}

	fake.t.Fatalf("unexpected settings request: %s %s", input.Method, input.URL)
	return response{}, nil
}

func settingsApplyCountsResponse(result any, resultInfo map[string]any) response {
	envelope := map[string]any{"success": true, "result": result}
	if resultInfo != nil {
		envelope["result_info"] = resultInfo
	}
	return response{Status: http.StatusOK, Headers: make(http.Header), Body: compactJSON(envelope)}
}

func settingsApplyCountsDetails(enabled bool, maxAge int, alwaysUseHTTPS string) []any {
	return []any{
		map[string]any{
			"id": "security_header", "editable": true,
			"value": map[string]any{
				"enabled": enabled, "max_age": maxAge, "include_subdomains": false,
				"preload": false, "nosniff": false,
			},
		},
		map[string]any{"id": "always_use_https", "editable": true, "value": alwaysUseHTTPS},
	}
}

func settingsApplyCountsBaseline(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "baseline.json")
	baseline := map[string]any{
		"schema_version": 1,
		"name":           "count reporting test",
		"rules": []any{
			map[string]any{"path": "security_header.enabled", "operator": "eq", "value": true},
			map[string]any{"path": "security_header.max_age", "operator": "eq", "value": 31536000},
			map[string]any{"path": "always_use_https", "operator": "eq", "value": "on"},
		},
	}
	if err := os.WriteFile(path, compactJSON(baseline), 0o600); err != nil {
		t.Fatalf("write test baseline: %v", err)
	}
	return path
}

func newSettingsApplyCountsApp(t *testing.T, zones []settingsApplyCountsZone) (*App, *settingsApplyCountsTransport, *bytes.Buffer, *bytes.Buffer) {
	t.Helper()
	output, errors := &bytes.Buffer{}, &bytes.Buffer{}
	fake := &settingsApplyCountsTransport{t: t, zones: zones}
	application := &App{
		ctx: context.Background(), in: strings.NewReader("yes\n"), out: output, err: errors,
		env: &Environment{values: map[string]string{}},
	}
	application.client = &Client{
		base: "https://api.example.test", transport: fake,
		debug: func(string, ...any) {}, sleep: func(time.Duration) {}, retryWriter: errors,
	}
	return application, fake, output, errors
}

func settingsApplyCountsPatchRequests(requests []settingsApplyCountsRequest) []settingsApplyCountsRequest {
	patches := make([]settingsApplyCountsRequest, 0)
	for _, request := range requests {
		if request.method == http.MethodPatch {
			patches = append(patches, request)
		}
	}
	return patches
}

func TestSettingsBaselineApplyReportsTestedAffectedAndLeafChangeCounts(t *testing.T) {
	zones := []settingsApplyCountsZone{
		{
			id: settingsApplyCountsAlphaID, name: "alpha.example",
			// Three leaf changes split across two top-level Cloudflare settings.
			settings: settingsApplyCountsDetails(false, 0, "off"),
		},
		{
			id: settingsApplyCountsBetaID, name: "beta.example",
			// One leaf change; security_header is already compliant.
			settings: settingsApplyCountsDetails(true, 31536000, "off"),
		},
		{
			id: settingsApplyCountsGammaID, name: "gamma.example",
			// This target is tested but requires no changes.
			settings: settingsApplyCountsDetails(true, 31536000, "on"),
		},
	}
	application, fake, output, errors := newSettingsApplyCountsApp(t, zones)
	err := application.runSettingsBaselineApply([]string{
		settingsApplyCountsBaseline(t), "--all-zones", "--account", settingsApplyCountsAccountID,
	})
	if err != nil {
		t.Fatalf("settings baseline apply: %v", err)
	}

	for _, expected := range []string{
		"Zones tested: 3; zones to update: 2; setting changes: 4\n",
		"Applied 4 Cloudflare setting updates across 2 of 3 targeted zones.\n",
	} {
		if !strings.Contains(output.String(), expected) {
			t.Errorf("stdout missing %q:\n%s", expected, output.String())
		}
	}
	if expected := "Proceed with 4 Cloudflare setting updates across 2 of 3 targeted zones? [y/N] "; !strings.Contains(errors.String(), expected) {
		t.Errorf("stderr missing %q:\n%s", expected, errors.String())
	}

	// Two nested rules share security_header. Read their parent only once,
	// and finish all zone preflights before the first PATCH.
	reads := make(map[string]int)
	for _, r := range fake.requests {
		if r.method == http.MethodPatch {
			break
		}
		reads[r.url]++
	}
	for _, zone := range zones {
		for _, setting := range []string{"always_use_https", "security_header"} {
			url := "https://api.example.test/zones/" + zone.id + "/settings/" + setting
			if reads[url] != 1 {
				t.Errorf("preflight GET %s count = %d, want 1", url, reads[url])
			}
		}
	}

	patches := settingsApplyCountsPatchRequests(fake.requests)
	if len(patches) != 3 {
		t.Fatalf("PATCH count = %d, want 3 top-level setting requests: %#v", len(patches), patches)
	}
	affectedZones := make(map[string]bool)
	for _, patch := range patches {
		for _, zoneID := range []string{settingsApplyCountsAlphaID, settingsApplyCountsBetaID, settingsApplyCountsGammaID} {
			if strings.Contains(patch.url, "/zones/"+zoneID+"/") {
				affectedZones[zoneID] = true
			}
		}
	}
	if len(affectedZones) != 2 || !affectedZones[settingsApplyCountsAlphaID] || !affectedZones[settingsApplyCountsBetaID] {
		t.Fatalf("affected zones = %#v, want alpha and beta", affectedZones)
	}
}

func TestSettingsBaselineApplyCountWordingIsSingular(t *testing.T) {
	zones := []settingsApplyCountsZone{{
		id: settingsApplyCountsBetaID, name: "beta.example",
		settings: settingsApplyCountsDetails(true, 31536000, "off"),
	}}
	application, fake, output, errors := newSettingsApplyCountsApp(t, zones)
	err := application.runSettingsBaselineApply([]string{
		settingsApplyCountsBaseline(t), "--all-zones", "--account", settingsApplyCountsAccountID,
	})
	if err != nil {
		t.Fatalf("settings baseline apply: %v", err)
	}

	if expected := "Zones tested: 1; zone to update: 1; setting change: 1\n"; !strings.Contains(output.String(), expected) {
		t.Errorf("stdout missing %q:\n%s", expected, output.String())
	}
	if expected := "Proceed with 1 Cloudflare setting update across 1 of 1 targeted zone? [y/N] "; !strings.Contains(errors.String(), expected) {
		t.Errorf("stderr missing %q:\n%s", expected, errors.String())
	}
	if expected := "Applied 1 Cloudflare setting update across 1 of 1 targeted zone.\n"; !strings.Contains(output.String(), expected) {
		t.Errorf("stdout missing %q:\n%s", expected, output.String())
	}
	if patches := settingsApplyCountsPatchRequests(fake.requests); len(patches) != 1 {
		t.Fatalf("PATCH count = %d, want 1: %#v", len(patches), patches)
	}
}
