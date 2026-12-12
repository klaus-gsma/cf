package app

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
)

func accessTestFlagArgs(t *testing.T) []string {
	t.Helper()
	body := accessTestBody(t)
	args := []string{"add", "Portal staging", "--policy-name", "Allow Jamie", "--allow-email", "jamie@example.com"}
	for _, raw := range body["destinations"].([]any) {
		args = append(args, "--hostname", raw.(map[string]any)["uri"].(string))
	}
	return args
}

func TestAccessFlagInputMatchesShippedJSONDefinition(t *testing.T) {
	fromJSON, _, jsonAPI := newAccessTestApp(t)
	if err := fromJSON.runAccess([]string{"add", "--file", "../../examples/access/portal-staging.json"}); err != nil {
		t.Fatal(err)
	}
	fromFlags, _, flagAPI := newAccessTestApp(t)
	if err := fromFlags.runAccess(accessTestFlagArgs(t)); err != nil {
		t.Fatal(err)
	}
	jsonWrites, flagWrites := jsonAPI.writes(), flagAPI.writes()
	if len(jsonWrites) != 2 || len(flagWrites) != 2 {
		t.Fatalf("JSON writes=%#v, flag writes=%#v", jsonWrites, flagWrites)
	}
	for index := range jsonWrites {
		if jsonWrites[index].Method != flagWrites[index].Method || jsonWrites[index].URL != flagWrites[index].URL || !jsonEqual(accessTestRequestBody(t, jsonWrites[index]), accessTestRequestBody(t, flagWrites[index])) {
			t.Fatalf("input forms produced different request %d: JSON=%s flags=%s", index, jsonWrites[index].Body, flagWrites[index].Body)
		}
	}
}

func TestAccessFlagDefaultsDeduplicateEmailsAndKeepSessionDuration(t *testing.T) {
	a, _, api := newAccessTestApp(t)
	if err := a.runAccess([]string{
		"create", "--name", "Staging", "--host", "APP.EXAMPLE.COM", "--allow-email", "jamie@example.com",
		"--allow-email", "jamie@example.com", "--session-duration", "24h",
	}); err != nil {
		t.Fatal(err)
	}
	writes := api.writes()
	if len(writes) != 2 {
		t.Fatalf("writes = %#v", writes)
	}
	policy := accessTestRequestBody(t, writes[0])
	if policy["name"] != "Allow approved emails" || len(policy["include"].([]any)) != 1 {
		t.Fatalf("default policy or duplicate email handling = %s", writes[0].Body)
	}
	application := accessTestRequestBody(t, writes[1])
	if application["domain"] != "app.example.com" || application["session_duration"] != "24h" {
		t.Fatalf("application defaults = %s", writes[1].Body)
	}
}

func TestAccessSessionDurationCheckedAcrossInputForms(t *testing.T) {
	for _, source := range []string{"flags", "wizard", "file", "set"} {
		for _, duration := range []string{"1d", "24h"} {
			t.Run(source+"/"+duration, func(t *testing.T) {
				a, _, api := newAccessTestApp(t)
				var args []string
				switch source {
				case "flags":
					args = append(accessTestFlagArgs(t), "--session-duration", duration)
				case "wizard":
					args = []string{"wizard"}
					a.in = strings.NewReader("App\napp.example.com\nuser@example.com\n\n" + duration + "\nyes\n")
				case "file", "set":
					body := accessTestBody(t)
					body["session_duration"] = duration
					args = []string{"add"}
					if source == "set" {
						args = []string{"set", accessTestAppID}
					}
					args = append(args, "--file", accessTestFile(t, string(compactJSON(body))))
				}
				err := a.runAccess(append(args, "--account", "Example"))
				if duration == "1d" {
					if err == nil || !strings.Contains(err.Error(), "24h") || len(api.requests) != 0 {
						t.Fatalf("invalid session duration: err=%v, requests=%v", err, api.requests)
					}
					return
				}
				writes := api.writes()
				if err != nil || len(writes) != 2 || accessTestRequestBody(t, writes[1])["session_duration"] != duration {
					t.Fatalf("valid session duration: err=%v, writes=%v", err, writes)
				}
			})
		}
	}
}

func TestAccessSessionDurationSyntax(t *testing.T) {
	for _, valid := range []string{"0s", "300ms", "1us", "1µs", "2h45m", "1.5h"} {
		if !accessValidDuration(valid) {
			t.Errorf("rejected duration %q", valid)
		}
	}
	for _, invalid := range []any{nil, 123, "", "-1h", "24", "1w", "1h\n", "1d2h", "999999999999999h"} {
		if accessValidDuration(invalid) {
			t.Errorf("accepted duration %v", invalid)
		}
	}
}

func TestAccessInvalidLaterPolicyDurationStopsBeforeFirstWrite(t *testing.T) {
	a, _, api := newAccessTestApp(t)
	body := accessTestBody(t)
	body["policies"] = append(body["policies"].([]any), map[string]any{
		"name": "Second", "decision": "allow", "session_duration": "1d",
		"include": []any{map[string]any{"email": map[string]any{"email": "user@example.com"}}},
	})
	a.in = strings.NewReader(string(compactJSON(body)))
	err := a.runAccess([]string{"add", "--file", "-"})
	if err == nil || !strings.Contains(err.Error(), "policy 2 session_duration") || len(api.requests) != 0 {
		t.Fatalf("invalid policy duration: err=%v, requests=%v", err, api.requests)
	}
}

func TestAccessFlagInputRejectsNonExactEmailBeforeRequests(t *testing.T) {
	for _, email := range []string{"invalid", "Jamie <jamie@example.com>", "jamie@example.com,other@example.com", "*@example.com", "jamie@example.com\n"} {
		t.Run(email, func(t *testing.T) {
			a, _, api := newAccessTestApp(t)
			err := a.runAccess([]string{"add", "Staging", "--hostname", "app.example.com", "--allow-email", email})
			if err == nil || len(api.requests) != 0 {
				t.Fatalf("invalid email was accepted or made API calls: err=%v requests=%#v", err, api.requests)
			}
		})
	}
}

func TestAccessFlagSetKeepsResolvedApplicationName(t *testing.T) {
	a, _, api := newAccessTestApp(t)
	if err := a.runAccess([]string{"set", accessTestAppID, "--hostname", "new.example.com", "--allow-email", "jamie@example.com"}); err != nil {
		t.Fatal(err)
	}
	writes := api.writes()
	if len(writes) != 2 || writes[1].Method != http.MethodPut {
		t.Fatalf("writes = %#v", writes)
	}
	application := accessTestRequestBody(t, writes[1])
	if application["name"] != "Portal staging" || application["domain"] != "new.example.com" {
		t.Fatalf("flag update changed the application name unexpectedly: %s", writes[1].Body)
	}
}

func TestAccessInputFormsCannotBeMixed(t *testing.T) {
	a, _, api := newAccessTestApp(t)
	args := append(accessTestFlagArgs(t), "--file", accessTestFile(t, accessTestDefinition))
	if err := a.runAccess(args); err == nil || len(api.requests) != 0 {
		t.Fatalf("mixed inputs accepted or made API calls: err=%v requests=%#v", err, api.requests)
	}
}

func TestAccessWizardDryRunCollectsDefinitionWithoutConfirmation(t *testing.T) {
	a, output, api := newAccessTestApp(t)
	a.in = strings.NewReader("Staging\napp.example.com, api.example.com\njamie@example.com, second@example.com\n\n24h\n")
	if err := a.runAccess([]string{"wizard", "--dry-run", "--json"}); err != nil {
		t.Fatal(err)
	}
	if len(api.writes()) != 0 {
		t.Fatalf("wizard preview made writes: %#v", api.writes())
	}
	var plan accessPlan
	if err := decodeJSON(output.Bytes(), &plan); err != nil || len(plan.Requests) != 2 {
		t.Fatalf("wizard plan = %s, err=%v", output, err)
	}
	policy, app := plan.Requests[0].Body, plan.Requests[1].Body
	if policy["name"] != "Allow approved emails" || len(policy["include"].([]any)) != 2 || app["name"] != "Staging" || app["domain"] != "app.example.com" || len(app["destinations"].([]any)) != 2 || app["session_duration"] != "24h" {
		t.Fatalf("wizard did not collect the requested configuration: %s", output)
	}
}

func TestAccessWizardConfirmationKeepsBufferedInput(t *testing.T) {
	for _, confirm := range []bool{false, true} {
		t.Run(fmt.Sprint(confirm), func(t *testing.T) {
			a, output, api := newAccessTestApp(t)
			answer := "n"
			if confirm {
				answer = "yes"
			}
			a.in = strings.NewReader("Staging\napp.example.com\njamie@example.com\n\n\n" + answer + "\n")
			err := a.runAccess([]string{"wizard", "--json"})
			if confirm {
				if err != nil || len(api.writes()) != 2 || !strings.Contains(output.String(), accessTestAppID) {
					t.Fatalf("confirmed wizard failed: err=%v writes=%#v output=%s", err, api.writes(), output)
				}
			} else if err == nil || len(api.writes()) != 0 {
				t.Fatalf("declined wizard did not cancel before writes: err=%v writes=%#v", err, api.writes())
			}
		})
	}
}

func TestAccessWizardUnavailableInputDoesNotCallAPI(t *testing.T) {
	a, _, api := newAccessTestApp(t)
	a.in = strings.NewReader("Staging\n")
	if err := a.runAccess([]string{"wizard"}); err == nil || len(api.requests) != 0 {
		t.Fatalf("incomplete wizard accepted or called API: err=%v requests=%#v", err, api.requests)
	}
}

func TestAccessFullPageWithoutPaginationMetadataFails(t *testing.T) {
	a, _, api := newAccessTestApp(t)
	items := make([]any, 100)
	for index := range items {
		items[index] = map[string]any{"id": fmt.Sprintf("%08x-1111-4111-8111-111111111111", index+100), "name": fmt.Sprintf("Application %d", index), "type": "self_hosted"}
	}
	api.hook = func(r request) (response, error, bool) {
		if r.Method == http.MethodGet && strings.Contains(r.URL, "/access/apps?") {
			return accessTestEnvelope(items), nil, true
		}
		return response{}, nil, false
	}
	if err := a.runAccess([]string{"list", "--json"}); err == nil {
		t.Fatal("a full listing page without pagination metadata was treated as complete")
	}
}
