package app

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

type settingsApplyPartialTransport struct {
	base       *settingsApplyCountsTransport
	failAt     int
	patchCount int
	failure    func(request) (response, error)
}

func (fake *settingsApplyPartialTransport) Do(ctx context.Context, input request) (response, error) {
	if input.Method == http.MethodPatch {
		fake.patchCount++
		if fake.patchCount == fake.failAt {
			fake.base.requests = append(fake.base.requests, settingsApplyCountsRequest{method: input.Method, url: input.URL})
			return fake.failure(input)
		}
	}
	return fake.base.Do(ctx, input)
}

func newSettingsApplyPartialApp(t *testing.T, failure func(request) (response, error)) (*App, *settingsApplyPartialTransport, *bytes.Buffer, *bytes.Buffer) {
	t.Helper()
	zones := []settingsApplyCountsZone{{
		id:       settingsApplyCountsAlphaID,
		name:     "alpha.example",
		settings: settingsApplyCountsDetails(false, 0, "off"),
	}}
	application, base, output, errors := newSettingsApplyCountsApp(t, zones)
	fake := &settingsApplyPartialTransport{base: base, failAt: 2, failure: failure}
	application.client.transport = fake
	return application, fake, output, errors
}

func TestSettingsApplyBlocksAllWritesAfterOneIncompleteRead(t *testing.T) {
	baseline := settingsApplyRulesBaseline(t,
		`{"path":"always_use_https","operator":"eq","value":"on"}`,
		`{"path":"security_header.absent","operator":"missing"}`,
	)
	for _, tc := range []struct {
		name string
		read response
	}{
		{"failed request", response{Status: http.StatusServiceUnavailable, Body: []byte(`{"success":false,"errors":[{"message":"read unavailable"}]}`)}},
		{"wrong setting", settingsApplyCountsResponse(map[string]any{"id": "other", "value": "off"}, nil)},
		{"missing value", settingsApplyCountsResponse(map[string]any{"id": "security_header"}, nil)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			app, fake, out, _ := newSettingsApplyCountsApp(t, []settingsApplyCountsZone{
				{id: settingsApplyCountsAlphaID, name: "alpha.example", settings: settingsApplyCountsDetails(true, 0, "off")},
				{id: settingsApplyCountsBetaID, name: "beta.example", settings: settingsApplyCountsDetails(true, 0, "off")},
			})
			app.client.transport = transportFunc(func(ctx context.Context, r request) (response, error) {
				if r.Method == http.MethodGet && strings.HasSuffix(r.URL, "/zones/"+settingsApplyCountsBetaID+"/settings/security_header") {
					return tc.read, nil
				}
				return fake.Do(ctx, r)
			})
			err := app.runSettingsBaselineApply([]string{baseline, "--all-zones", "--account", settingsApplyCountsAccountID, "--yes", "--json"})
			if err == nil || len(settingsApplyCountsPatchRequests(fake.requests)) != 0 {
				t.Fatalf("incomplete read allowed apply: error=%v requests=%v", err, fake.requests)
			}
			var report struct {
				settingsApplyPlan
				Status string `json:"status"`
			}
			if err := json.Unmarshal(out.Bytes(), &report); err != nil {
				t.Fatal(err)
			}
			// Both zones require an update. A failed read is not evidence that
			// the nested key is missing, so even the first zone must stay unchanged.
			if report.Status != "preflight_failed" || len(report.Updates) != 2 || len(report.Errors) != 1 ||
				report.Errors[0].Zone.ID != settingsApplyCountsBetaID || report.Errors[0].Path != "security_header.absent" {
				t.Fatalf("unexpected preflight report: %s", out)
			}
		})
	}
}

func TestSettingsApplyRequiresExplicitlyEditableSetting(t *testing.T) {
	baseline := settingsApplyRulesBaseline(t, `{"path":"always_use_https","operator":"eq","value":"on"}`)
	for _, editable := range []any{false, nil} {
		detail := map[string]any{"id": "always_use_https", "value": "off"}
		if editable != nil {
			detail["editable"] = editable
		}
		app, fake, _, stderr := newSettingsApplyCountsApp(t, []settingsApplyCountsZone{{
			id: settingsApplyCountsAlphaID, name: "alpha.example", settings: []any{detail},
		}})
		err := app.runSettingsBaselineApply([]string{baseline, "--all-zones", "--account", settingsApplyCountsAccountID, "--yes"})
		if err == nil || !strings.Contains(stderr.String(), "not editable") || len(settingsApplyCountsPatchRequests(fake.requests)) != 0 {
			t.Fatalf("editable=%v: error=%v stderr=%s requests=%v", editable, err, stderr, fake.requests)
		}
	}
}

func TestSettingsPatchRejectsInvalidIDBeforeRequest(t *testing.T) {
	app, fake, _, _ := newSettingsApplyCountsApp(t, nil)
	err := app.settingsPatch(settingsApplyCountsAlphaID, "invalid/setting", "on")
	uncertain, _ := settingsPatchFailureDetails(err)
	if err == nil || uncertain || len(fake.requests) != 0 {
		t.Fatalf("invalid PATCH: error=%v uncertain=%t requests=%v", err, uncertain, fake.requests)
	}
}

func TestSettingsBaselineApplyReportsPriorSuccessWhenSecondPatchFails(t *testing.T) {
	application, fake, output, errors := newSettingsApplyPartialApp(t, func(request) (response, error) {
		return response{
			Status:  http.StatusBadRequest,
			Headers: make(http.Header),
			Body:    []byte(`{"success":false,"errors":[{"code":1000,"message":"setting rejected"}]}`),
		}, nil
	})

	err := application.runSettingsBaselineApply([]string{
		settingsApplyCountsBaseline(t), "--all-zones", "--account", settingsApplyCountsAccountID, "--yes",
	})
	if err == nil {
		t.Fatal("settings baseline apply succeeded after the second PATCH failed")
	}
	if code := application.report(err); code != 3 {
		t.Fatalf("exit code = %d, want 3", code)
	}

	for _, expected := range []string{
		"Settings baseline apply stopped: 1 of 2 top-level setting updates definitely succeeded.",
		"Failed update: zone alpha.example (" + settingsApplyCountsAlphaID + "), setting security_header.",
		"setting rejected",
	} {
		if !strings.Contains(errors.String(), expected) {
			t.Errorf("stderr missing %q:\n%s", expected, errors.String())
		}
	}
	if strings.Contains(errors.String(), "outcome is uncertain") {
		t.Errorf("definitive HTTP 400 failure was reported as uncertain:\n%s", errors.String())
	}
	if strings.Contains(output.String(), "Applied 3 Cloudflare") {
		t.Errorf("stdout contains a successful completion message:\n%s", output.String())
	}
	if patches := settingsApplyCountsPatchRequests(fake.base.requests); len(patches) != 2 {
		t.Fatalf("PATCH count = %d, want apply to stop after 2", len(patches))
	}
}

func TestSettingsBaselineApplyJSONReportsAmbiguousSecondPatch(t *testing.T) {
	application, fake, output, errors := newSettingsApplyPartialApp(t, func(request) (response, error) {
		return settingsApplyCountsResponse(map[string]any{
			"id": "security_header",
			// A 2xx response whose value disagrees with the requested mutation cannot
			// establish whether the server applied the requested setting.
			"value": map[string]any{"enabled": false},
		}, nil), nil
	})

	err := application.runSettingsBaselineApply([]string{
		settingsApplyCountsBaseline(t), "--all-zones", "--account", settingsApplyCountsAccountID, "--yes", "--json",
	})
	if err == nil {
		t.Fatal("settings baseline apply succeeded after an invalid second PATCH response")
	}
	if code := application.report(err); code == 0 {
		t.Fatal("JSON partial failure returned a successful exit code")
	}
	if errors.Len() != 0 {
		t.Fatalf("JSON partial failure wrote stderr: %q", errors.String())
	}
	if patches := settingsApplyCountsPatchRequests(fake.base.requests); len(patches) != 2 {
		t.Fatalf("PATCH count = %d, want apply to stop after 2", len(patches))
	}

	raw, decodeErr := decodeAny(output.Bytes())
	if decodeErr != nil {
		t.Fatalf("decode JSON partial status: %v\n%s", decodeErr, output.String())
	}
	result, ok := raw.(map[string]any)
	if !ok {
		t.Fatalf("JSON partial status = %#v, want object", raw)
	}
	for field, expected := range map[string]string{
		"status":                     "partial_failure",
		"applied_updates":            "1",
		"definitely_applied_updates": "1",
		"total_updates":              "2",
	} {
		if actual := stringValue(result[field]); actual != expected {
			t.Errorf("%s = %q, want %q", field, actual, expected)
		}
	}
	if required, _ := result["verification_required"].(bool); !required {
		t.Errorf("verification_required = %#v, want true", result["verification_required"])
	}
	failed, ok := result["failed_update"].(map[string]any)
	if !ok {
		t.Fatalf("failed_update = %#v, want object", result["failed_update"])
	}
	if actual := stringValue(failed["setting_id"]); actual != "security_header" {
		t.Errorf("failed setting_id = %q, want security_header", actual)
	}
	if actual := stringValue(failed["outcome"]); actual != "unknown" {
		t.Errorf("failed outcome = %q, want unknown", actual)
	}
	zone, ok := failed["zone"].(map[string]any)
	if !ok || stringValue(zone["id"]) != settingsApplyCountsAlphaID || stringValue(zone["name"]) != "alpha.example" {
		t.Errorf("failed zone = %#v, want alpha.example (%s)", failed["zone"], settingsApplyCountsAlphaID)
	}
	if message := stringValue(result["error"]); !strings.Contains(message, "invalid update result for setting 'security_header'") {
		t.Errorf("error = %q, want validation failure", message)
	}
	if message := stringValue(result["verification_message"]); !strings.Contains(message, "verify setting security_header on zone alpha.example before retrying") {
		t.Errorf("verification_message = %q, want setting-specific verification guidance", message)
	}
}

func TestSettingsBaselineApplyTreatsMissingPatchEvidenceAsAmbiguous(t *testing.T) {
	application, _, _, errors := newSettingsApplyPartialApp(t, func(request) (response, error) {
		return settingsApplyCountsResponse(map[string]any{}, nil), nil
	})

	err := application.runSettingsBaselineApply([]string{
		settingsApplyCountsBaseline(t), "--all-zones", "--account", settingsApplyCountsAccountID, "--yes",
	})
	if err == nil {
		t.Fatal("settings baseline apply accepted a PATCH response without id/value evidence")
	}
	if code := application.report(err); code == 0 {
		t.Fatal("missing PATCH evidence returned a successful exit code")
	}
	for _, expected := range []string{
		"1 of 2 top-level setting updates definitely succeeded",
		"outcome is uncertain",
		"verify setting security_header on zone alpha.example before retrying",
	} {
		if !strings.Contains(errors.String(), expected) {
			t.Errorf("stderr missing %q:\n%s", expected, errors.String())
		}
	}
}

func TestSettingsBaselineApplyRejectsRoundedNumericPatchEvidence(t *testing.T) {
	application, _, _, errors := newSettingsApplyPartialApp(t, func(request) (response, error) {
		return settingsApplyCountsResponse(map[string]any{
			"id": "security_header",
			"value": map[string]any{
				"enabled":            true,
				"max_age":            json.Number("31536000.0000000001"),
				"include_subdomains": false,
				"preload":            false,
				"nosniff":            false,
			},
		}, nil), nil
	})

	err := application.runSettingsBaselineApply([]string{
		settingsApplyCountsBaseline(t), "--all-zones", "--account", settingsApplyCountsAccountID, "--yes",
	})
	if err == nil {
		t.Fatal("settings baseline apply accepted numerically distinct PATCH evidence")
	}
	if code := application.report(err); code == 0 {
		t.Fatal("numerically distinct PATCH evidence returned a successful exit code")
	}
	for _, expected := range []string{
		"1 of 2 top-level setting updates definitely succeeded",
		"outcome is uncertain",
		"verify setting security_header on zone alpha.example before retrying",
	} {
		if !strings.Contains(errors.String(), expected) {
			t.Errorf("stderr missing %q:\n%s", expected, errors.String())
		}
	}
}
