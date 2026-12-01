package app

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"testing"
)

const (
	userModifyTargetPermission = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	userModifyNewPermission    = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	userModifyZoneID           = "cccccccccccccccccccccccccccccccc"
	userModifyNewResource      = "dddddddddddddddddddddddddddddddd"
)

type userModifyAPI struct {
	t           *testing.T
	members     map[string]map[string]any
	groups      map[string]map[string]any
	memberships map[string]map[string]bool
	permissions map[string]map[string]any
	resources   map[string]map[string]any
	zone        map[string]any
	requests    []request
	hook        func(request) (response, error, bool)
}

func newUserModifyApp(t *testing.T) (*App, *bytes.Buffer, *userModifyAPI) {
	t.Helper()
	resource := map[string]any{"id": userTestResource, "name": "Account resources", "scope": map[string]any{"key": "com.cloudflare.api.account." + testAccountID, "objects": []any{map[string]any{"key": "*"}}}}
	permissions := map[string]map[string]any{}
	for id, name := range map[string]string{userTestPermission: "Source access", userModifyTargetPermission: "Existing access", userModifyNewPermission: "Account Analytics"} {
		permissions[id] = map[string]any{"id": id, "name": name, "meta": map[string]any{"scopes": "com.cloudflare.api.account", "description": name + " description"}}
	}
	policy := func(id, permission string) map[string]any {
		return map[string]any{"id": id, "access": "allow", "permission_groups": []any{permissions[permission]}, "resource_groups": []any{resource}}
	}
	source := userTestMember(userTestSourceID, "source@example.com", "accepted")
	source["policies"] = []any{policy(userTestPolicyID, userTestPermission)}
	target := userTestMember(userTestTargetID, "target@example.com", "accepted")
	target["policies"] = []any{policy("99999999999999999999999999999999", userModifyTargetPermission)}
	api := &userModifyAPI{
		t: t, members: map[string]map[string]any{userTestSourceID: source, userTestTargetID: target},
		groups: map[string]map[string]any{
			userTestGroupID:      {"id": userTestGroupID, "name": "Developers", "policies": []any{}},
			userTestOtherGroupID: {"id": userTestOtherGroupID, "name": "Existing group", "policies": []any{}},
		},
		memberships: map[string]map[string]bool{userTestGroupID: {userTestSourceID: true}, userTestOtherGroupID: {userTestTargetID: true}},
		permissions: permissions, resources: map[string]map[string]any{userTestResource: resource},
		zone: map[string]any{"id": userModifyZoneID, "name": "staging.example.com", "account": map[string]any{"id": testAccountID, "name": "Test account"}},
	}
	a, output := newCompletionTestApp(map[string]string{"CF_ACCOUNT_ID": testAccountID, "CF_API_RETRIES": "20"}, transportFunc(func(_ context.Context, r request) (response, error) {
		return api.respond(r)
	}))
	a.in = strings.NewReader("")
	return a, output, api
}

func userModifyMapValues(values map[string]map[string]any) []any {
	ids := make([]string, 0, len(values))
	for id := range values {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	result := make([]any, 0, len(ids))
	for _, id := range ids {
		result = append(result, values[id])
	}
	return result
}

func userModifyPage(values []any) response {
	return response{Status: http.StatusOK, Body: compactJSON(map[string]any{"success": true, "result": values, "result_info": map[string]any{"page": 1, "per_page": 50, "count": len(values), "total_count": len(values), "total_pages": 1}})}
}

func (api *userModifyAPI) respond(r request) (response, error) {
	api.t.Helper()
	api.requests = append(api.requests, r)
	if api.hook != nil {
		if reply, err, handled := api.hook(r); handled {
			return reply, err
		}
	}
	u, err := url.Parse(r.URL)
	if err != nil {
		api.t.Fatal(err)
	}
	path := strings.TrimPrefix(u.Path, "/client/v4")
	base := "/accounts/" + testAccountID
	if r.Method == http.MethodGet {
		switch path {
		case "/accounts":
			return userModifyPage([]any{map[string]any{"id": testAccountID, "name": "Test account"}}), nil
		case base + "/members":
			return userModifyPage(userModifyMapValues(api.members)), nil
		case base + "/iam/user_groups":
			return userModifyPage(userModifyMapValues(api.groups)), nil
		case base + "/iam/permission_groups":
			return userModifyPage(userModifyMapValues(api.permissions)), nil
		case base + "/iam/resource_groups":
			return userModifyPage(userModifyMapValues(api.resources)), nil
		case "/zones":
			return userModifyPage([]any{api.zone}), nil
		case "/zones/" + userModifyZoneID:
			return userTestEnvelope(api.zone), nil
		}
		for id, member := range api.members {
			if path == base+"/members/"+id {
				return userTestEnvelope(member), nil
			}
		}
		for id, permission := range api.permissions {
			if path == base+"/iam/permission_groups/"+id {
				return userTestEnvelope(permission), nil
			}
		}
		for id, resource := range api.resources {
			if path == base+"/iam/resource_groups/"+id {
				return userTestEnvelope(resource), nil
			}
		}
		for id, group := range api.groups {
			if path == base+"/iam/user_groups/"+id {
				return userTestEnvelope(group), nil
			}
			if path == base+"/iam/user_groups/"+id+"/members" {
				members := map[string]map[string]any{}
				for memberID := range api.memberships[id] {
					members[memberID] = api.members[memberID]
				}
				return userModifyPage(userModifyMapValues(members)), nil
			}
		}
	}
	if r.Method == http.MethodPut && path == base+"/members/"+userTestTargetID {
		var body map[string]any
		if err := decodeJSON(r.Body, &body); err != nil {
			api.t.Fatal(err)
		}
		if raw, exists := body["policies"]; exists {
			policies, err := userObjectArray(raw)
			if err != nil {
				api.t.Fatal(err)
			}
			result := []any{}
			for index, policy := range policies {
				policy["id"] = fmt.Sprintf("%032x", index+100)
				for key, catalog := range map[string]map[string]map[string]any{"permission_groups": api.permissions, "resource_groups": api.resources} {
					refs, err := userObjectArray(policy[key])
					if err != nil {
						api.t.Fatal(err)
					}
					expanded := []any{}
					for _, ref := range refs {
						if full, ok := catalog[stringValue(ref["id"])]; ok {
							expanded = append(expanded, full)
						} else {
							expanded = append(expanded, ref)
						}
					}
					policy[key] = expanded
				}
				result = append(result, policy)
			}
			api.members[userTestTargetID]["policies"] = result
		}
		if roles, ok := body["roles"]; ok {
			api.members[userTestTargetID]["roles"] = roles
		}
		return userTestEnvelope(api.members[userTestTargetID]), nil
	}
	if r.Method == http.MethodPost && path == base+"/iam/resource_groups" {
		var body map[string]any
		if err := decodeJSON(r.Body, &body); err != nil {
			api.t.Fatal(err)
		}
		body["id"] = userModifyNewResource
		api.resources[userModifyNewResource] = body
		return userTestEnvelope(body), nil
	}
	for id := range api.groups {
		groupPath := base + "/iam/user_groups/" + id + "/members"
		if r.Method == http.MethodPost && path == groupPath {
			var members []map[string]any
			if err := decodeJSON(r.Body, &members); err != nil {
				api.t.Fatal(err)
			}
			for _, member := range members {
				api.memberships[id][stringValue(member["id"])] = true
			}
			return userTestEnvelope([]any{api.members[userTestTargetID]}), nil
		}
		if r.Method == http.MethodDelete && path == groupPath+"/"+userTestTargetID {
			delete(api.memberships[id], userTestTargetID)
			return userTestEnvelope(map[string]any{"id": userTestTargetID}), nil
		}
	}
	api.t.Fatalf("unexpected request %s %s body=%s", r.Method, r.URL, r.Body)
	return response{}, nil
}

func (api *userModifyAPI) writes() []request {
	var writes []request
	for _, r := range api.requests {
		if r.Method != http.MethodGet {
			writes = append(writes, r)
		}
	}
	return writes
}

func userModifyCopyArgs(extra ...string) []string {
	return append([]string{"user", "copy-permissions", "source@example.com", "target@example.com"}, extra...)
}

func userModifyAddArgs(extra ...string) []string {
	return append([]string{"user", "permissions", "add", "target@example.com", "--permission", "Account Analytics"}, extra...)
}

func TestUserCopyMergesAndRerunIsNoOp(t *testing.T) {
	a, _, api := newUserModifyApp(t)
	if err := a.dispatch(userModifyCopyArgs()); err != nil {
		t.Fatal(err)
	}
	policies := api.members[userTestTargetID]["policies"].([]any)
	if len(policies) != 2 || !api.memberships[userTestGroupID][userTestTargetID] || !api.memberships[userTestOtherGroupID][userTestTargetID] {
		t.Fatalf("merge lost target access: policies=%s memberships=%v", jsonString(policies), api.memberships)
	}
	api.requests = nil
	if err := a.dispatch(userModifyCopyArgs()); err != nil {
		t.Fatal(err)
	}
	if len(api.writes()) != 0 {
		t.Fatalf("second merge sent writes: %+v", api.writes())
	}
}

func TestUserCopyReplaceMatchesSourcePoliciesAndGroups(t *testing.T) {
	a, _, api := newUserModifyApp(t)
	if err := a.dispatch(userModifyCopyArgs("--replace")); err != nil {
		t.Fatal(err)
	}
	policies := api.members[userTestTargetID]["policies"].([]any)
	if len(policies) != 1 || !api.memberships[userTestGroupID][userTestTargetID] || api.memberships[userTestOtherGroupID][userTestTargetID] {
		t.Fatalf("replace failed: policies=%s memberships=%v", jsonString(policies), api.memberships)
	}
	policy := policies[0].(map[string]any)
	permissions := policy["permission_groups"].([]any)
	if permissions[0].(map[string]any)["id"] != userTestPermission {
		t.Fatalf("source permission missing: %s", jsonString(policy))
	}
}

func TestUserModifyDryRunsNeverWrite(t *testing.T) {
	for _, mode := range []string{"copy", "replace", "add", "new resource"} {
		t.Run(mode, func(t *testing.T) {
			a, output, api := newUserModifyApp(t)
			args := userModifyCopyArgs("--dry-run", "--json")
			switch mode {
			case "replace":
				args = append(args, "--replace")
			case "add", "new resource":
				args = userModifyAddArgs("--scope", "account", "--dry-run", "--json")
				if mode == "new resource" {
					api.resources = map[string]map[string]any{}
				}
			}
			if err := a.dispatch(args); err != nil {
				t.Fatal(err)
			}
			if len(api.writes()) != 0 {
				t.Fatalf("dry-run sent writes: %+v", api.writes())
			}
			if _, err := decodeAny(output.Bytes()); err != nil {
				t.Fatalf("invalid JSON report %s: %v", output, err)
			}
		})
	}
}

func TestUserPermissionAddPreservesExistingAndReusesScope(t *testing.T) {
	a, _, api := newUserModifyApp(t)
	if err := a.dispatch(userModifyAddArgs("--scope", "account")); err != nil {
		t.Fatal(err)
	}
	if len(api.writes()) != 1 || api.writes()[0].Method != http.MethodPut {
		t.Fatalf("existing resource group should be reused: %+v", api.writes())
	}
	if policies := api.members[userTestTargetID]["policies"].([]any); len(policies) != 2 {
		t.Fatalf("existing access lost: %s", jsonString(policies))
	}
	api.requests = nil
	if err := a.dispatch(userModifyAddArgs("--scope", "account")); err != nil {
		t.Fatal(err)
	}
	if len(api.writes()) != 0 {
		t.Fatalf("duplicate permission add sent writes: %+v", api.writes())
	}
}

func TestUserPermissionAddCreatesZoneScopeAndPreservesTarget(t *testing.T) {
	a, _, api := newUserModifyApp(t)
	api.permissions[userModifyNewPermission]["meta"].(map[string]any)["scopes"] = "com.cloudflare.api.account.zone"
	if err := a.dispatch(userModifyAddArgs("--zone", "staging.example.com")); err != nil {
		t.Fatal(err)
	}
	writes := api.writes()
	if len(writes) != 2 || !strings.HasSuffix(writes[0].URL, "/iam/resource_groups") || writes[1].Method != http.MethodPut {
		t.Fatalf("zone scope writes=%+v", writes)
	}
	if !bytes.Contains(writes[0].Body, []byte(userModifyZoneID)) {
		t.Fatalf("zone resource missing selected ID: %s", writes[0].Body)
	}
	if policies := api.members[userTestTargetID]["policies"].([]any); len(policies) != 2 {
		t.Fatalf("existing policies lost: %s", jsonString(policies))
	}
}

func TestUserPermissionAddRejectsIncompatibleScopeAndForeignZone(t *testing.T) {
	for _, mode := range []string{"scope", "foreign zone"} {
		t.Run(mode, func(t *testing.T) {
			a, _, api := newUserModifyApp(t)
			if mode == "foreign zone" {
				api.permissions[userModifyNewPermission]["meta"].(map[string]any)["scopes"] = "com.cloudflare.api.account.zone"
				api.zone["account"].(map[string]any)["id"] = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"
			}
			if err := a.dispatch(userModifyAddArgs("--zone", userModifyZoneID)); err == nil {
				t.Fatal("expected scope validation error")
			}
			if len(api.writes()) != 0 {
				t.Fatalf("invalid scope sent writes %+v", api.writes())
			}
		})
	}
}

func TestUserCopyDetectsConcurrentTargetChange(t *testing.T) {
	a, _, api := newUserModifyApp(t)
	reads := 0
	api.hook = func(r request) (response, error, bool) {
		if r.Method == http.MethodGet && strings.HasSuffix(r.URL, "/members/"+userTestTargetID) {
			reads++
			if reads == 2 {
				api.members[userTestTargetID]["policies"] = []any{}
			}
		}
		return response{}, nil, false
	}
	if err := a.dispatch(userModifyCopyArgs()); err == nil {
		t.Fatal("expected concurrent member change to stop update")
	}
	if len(api.writes()) != 0 {
		t.Fatalf("changed target sent writes %+v", api.writes())
	}
}

func TestUserCopyReportsFailedWriteWithoutRetry(t *testing.T) {
	a, output, api := newUserModifyApp(t)
	api.hook = func(r request) (response, error, bool) {
		if r.Method != http.MethodGet {
			return response{}, errors.New("connection lost after write"), true
		}
		return response{}, nil, false
	}
	err := a.dispatch(userModifyCopyArgs("--json"))
	if err == nil || len(api.writes()) != 1 {
		t.Fatalf("failed write should stop without retry: err=%v writes=%+v", err, api.writes())
	}
	if !strings.Contains(output.String()+err.Error(), userTestTargetID) {
		t.Fatalf("failure lacks target ID: output=%s err=%v", output, err)
	}
}

func TestUserCopyPartialGroupFailureRerunRepairsOnlyGroup(t *testing.T) {
	a, output, api := newUserModifyApp(t)
	failGroup := true
	api.hook = func(r request) (response, error, bool) {
		if failGroup && r.Method == http.MethodPost && strings.Contains(r.URL, "/iam/user_groups/") {
			failGroup = false
			return response{Status: http.StatusForbidden, Body: []byte(`{"success":false,"errors":[{"code":1000,"message":"group assignment failed"}]}`)}, nil, true
		}
		return response{}, nil, false
	}
	if err := a.dispatch(userModifyCopyArgs("--json")); err == nil {
		t.Fatal("expected group assignment failure")
	}
	var report map[string]any
	if err := decodeJSON(output.Bytes(), &report); err != nil {
		t.Fatal(err)
	}
	if report["stage"] != "partial" || report["policy_status"] != "applied" || len(api.writes()) != 2 {
		t.Fatalf("partial report=%s writes=%+v", output, api.writes())
	}
	if policies := api.members[userTestTargetID]["policies"].([]any); len(policies) != 2 {
		t.Fatalf("successful policy update lost: %s", jsonString(policies))
	}
	api.requests = nil
	output.Reset()
	if err := a.dispatch(userModifyCopyArgs("--json")); err != nil {
		t.Fatal(err)
	}
	writes := api.writes()
	if len(writes) != 1 || writes[0].Method != http.MethodPost || !strings.Contains(writes[0].URL, "/iam/user_groups/") {
		t.Fatalf("rerun should only repair missing group: %+v", writes)
	}
}

func TestUserPermissionResourceCreationSurvivesFailedPolicyUpdate(t *testing.T) {
	a, output, api := newUserModifyApp(t)
	// The existing policy uses a different scope, so the account-wide addition
	// needs a resource group while retaining the existing resource reference.
	api.resources[userTestResource]["scope"] = map[string]any{"key": "com.cloudflare.api.account." + testAccountID, "objects": []any{map[string]any{"key": "com.cloudflare.api.account.zone." + userModifyZoneID}}}
	failUpdate := true
	api.hook = func(r request) (response, error, bool) {
		if failUpdate && r.Method == http.MethodPut {
			failUpdate = false
			return response{Status: http.StatusServiceUnavailable, Body: []byte(`{"success":false,"errors":[{"code":1000,"message":"policy update unavailable"}]}`)}, nil, true
		}
		return response{}, nil, false
	}
	if err := a.dispatch(userModifyAddArgs("--scope", "account", "--json")); err == nil {
		t.Fatal("expected policy update failure")
	}
	if len(api.writes()) != 2 || !strings.Contains(output.String(), userModifyNewResource) || !strings.Contains(output.String(), `"created"`) {
		t.Fatalf("created resource must remain visible for recovery: output=%s writes=%+v", output, api.writes())
	}
	api.requests = nil
	output.Reset()
	if err := a.dispatch(userModifyAddArgs("--scope", "account", "--json")); err != nil {
		t.Fatal(err)
	}
	if writes := api.writes(); len(writes) != 1 || writes[0].Method != http.MethodPut {
		t.Fatalf("rerun should reuse the created resource: %+v", writes)
	}
}

func TestUserCopyMergesLegacyRolesAndRejectsMixedRepresentations(t *testing.T) {
	for _, mixed := range []bool{false, true} {
		t.Run(fmt.Sprintf("mixed=%t", mixed), func(t *testing.T) {
			a, _, api := newUserModifyApp(t)
			delete(api.members[userTestSourceID], "policies")
			api.members[userTestSourceID]["roles"] = []any{map[string]any{"id": userTestPermission, "name": "Source legacy role"}}
			if !mixed {
				delete(api.members[userTestTargetID], "policies")
				api.members[userTestTargetID]["roles"] = []any{map[string]any{"id": userModifyTargetPermission, "name": "Target legacy role"}}
			}
			err := a.dispatch(userModifyCopyArgs())
			if mixed {
				if err == nil || len(api.writes()) != 0 {
					t.Fatalf("mixed representations must fail before writes: err=%v writes=%+v", err, api.writes())
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			roles := api.members[userTestTargetID]["roles"].([]any)
			if len(roles) != 2 {
				t.Fatalf("legacy role merge lost access: %s", jsonString(roles))
			}
			api.requests = nil
			if err := a.dispatch(userModifyCopyArgs()); err != nil || len(api.writes()) != 0 {
				t.Fatalf("legacy rerun should be unchanged: err=%v writes=%+v", err, api.writes())
			}
		})
	}
}
