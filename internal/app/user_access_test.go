package app

import (
	"bytes"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

const (
	userAccessTestPermission2 = "abababababababababababababababab"
	userAccessTestResource2   = "bcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbc"
)

func userAccessTestCopy(t *testing.T, value map[string]any) map[string]any {
	t.Helper()
	var result map[string]any
	if err := decodeJSON(compactJSON(value), &result); err != nil {
		t.Fatal(err)
	}
	return result
}

func userAccessTestReport(t *testing.T, output *bytes.Buffer) map[string]any {
	t.Helper()
	var result map[string]any
	if err := decodeJSON(output.Bytes(), &result); err != nil {
		t.Fatalf("invalid JSON report %s: %v", output, err)
	}
	return result
}

func userAccessTestPair(t *testing.T) (*App, *bytes.Buffer, *userTestAPI) {
	t.Helper()
	a, output, api := newUserTestApp(t)
	api.created = userTestMember(userTestTargetID, "target@example.com", "accepted")
	api.created["policies"] = []any{}
	api.members[0] = append(api.members[0], api.created)
	return a, output, api
}

func userAccessTestCatalog(api *userTestAPI, pages [][]any) {
	api.hook = func(r request) (response, error, bool) {
		u, err := url.Parse(r.URL)
		if err != nil {
			api.t.Fatal(err)
		}
		base := "/client/v4/accounts/" + api.accountID + "/iam/permission_groups"
		if r.Method == http.MethodGet && u.Path == base {
			return api.page(u, pages), nil, true
		}
		for _, page := range pages {
			for _, raw := range page {
				permission := raw.(map[string]any)
				if r.Method == http.MethodGet && u.Path == base+"/"+stringValue(permission["id"]) {
					return userTestEnvelope(permission), nil, true
				}
			}
		}
		return response{}, nil, false
	}
}

func TestUserAccessListShowsPaginatedMembersAndLegacyEmail(t *testing.T) {
	a, output, api := newUserTestApp(t)
	delete(api.source, "email")
	api.members = [][]any{{api.source}, {userTestMember(userTestTargetID, "pending@example.com", "pending")}}
	if err := a.dispatch([]string{"user", "list", "--json"}); err != nil {
		t.Fatal(err)
	}
	if _, err := decodeAny(output.Bytes()); err != nil {
		t.Fatalf("invalid list JSON: %s (%v)", output, err)
	}
	for _, expected := range []string{"source@example.com", "pending@example.com", "pending", userTestTargetID} {
		if !strings.Contains(output.String(), expected) {
			t.Errorf("member list lacks %q: %s", expected, output)
		}
	}
	if len(api.writes()) != 0 {
		t.Fatalf("list wrote to Cloudflare: %+v", api.writes())
	}
}

func TestUserAccessListShowsTwoFactorStatus(t *testing.T) {
	for _, tc := range []struct {
		name string
		user any
		want string
	}{
		{"enabled", map[string]any{"two_factor_authentication_enabled": true}, "Enabled"},
		{"disabled", map[string]any{"two_factor_authentication_enabled": false}, "Disabled"},
		{"missing status", map[string]any{}, "Unknown"},
		{"null status", map[string]any{"two_factor_authentication_enabled": nil}, "Unknown"},
		{"invalid status", map[string]any{"two_factor_authentication_enabled": "false"}, "Unknown"},
		{"missing user", nil, "Unknown"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, output, api := newUserTestApp(t)
			api.source["user"] = tc.user
			if tc.user == nil {
				delete(api.source, "user")
			}
			if err := a.dispatch([]string{"user", "list"}); err != nil {
				t.Fatal(err)
			}
			lines := strings.Split(strings.TrimSpace(output.String()), "\n")
			if len(lines) != 2 || !strings.Contains(lines[0], "2FA") {
				t.Fatalf("missing 2FA column: %s", output)
			}
			fields := strings.Fields(lines[1])
			if len(fields) != 4 || fields[2] != tc.want || fields[3] != userTestSourceID {
				t.Fatalf("expected 2FA %s: %s", tc.want, output)
			}
			if len(api.requests) != 1 || api.requests[0].Method != http.MethodGet {
				t.Fatalf("list must use its existing read request: %+v", api.requests)
			}
		})
	}
}

func TestUserAccessGetDescribesDirectAndInheritedPermissions(t *testing.T) {
	for _, jsonOutput := range []bool{false, true} {
		t.Run(map[bool]string{false: "text", true: "json"}[jsonOutput], func(t *testing.T) {
			a, output, api := newUserTestApp(t)
			delete(api.source, "email")
			direct := api.source["policies"].([]any)[0].(map[string]any)
			permission := direct["permission_groups"].([]any)[0].(map[string]any)
			permission["meta"].(map[string]any)["description"] = "Read and edit DNS records for the selected domains."
			inherited := api.groupDetails[userTestGroupID]["policies"].([]any)
			api.source["policies"] = append(api.source["policies"].([]any), inherited...)
			args := []string{"user", "get", "SOURCE@EXAMPLE.COM"}
			if jsonOutput {
				args = append(args, "--json")
			}
			if err := a.dispatch(args); err != nil {
				t.Fatal(err)
			}
			for _, expected := range []string{"Zone DNS", "Read and edit DNS records", "Developers", "com.cloudflare.api.account.zone.88888888888888888888888888888888"} {
				if !strings.Contains(output.String(), expected) {
					t.Errorf("member view lacks %q: %s", expected, output)
				}
			}
			if jsonOutput {
				report := userAccessTestReport(t, output)
				member, _ := report["member"].(map[string]any)
				policies, _ := member["policies"].([]any)
				groups, _ := member["groups"].([]any)
				if len(policies) != 2 || len(groups) != 1 {
					t.Fatalf("direct and inherited policies lost their provenance: %s", output)
				}
			} else if !strings.Contains(strings.ToLower(output.String()), "direct") {
				t.Fatalf("text view lacks direct assignment label: %s", output)
			}
			if len(api.writes()) != 0 {
				t.Fatalf("get wrote to Cloudflare: %+v", api.writes())
			}
		})
	}
}

func TestUserAccessCompareIgnoresPolicyGroupingAndScopeOrdering(t *testing.T) {
	a, output, api := userAccessTestPair(t)
	api.groups = [][]any{{}}
	policy := userTestPolicy("allow")
	permission := userAccessTestCopy(t, policy["permission_groups"].([]any)[0].(map[string]any))
	permission["id"], permission["name"] = userAccessTestPermission2, "Cache Purge"
	policy["permission_groups"] = append(policy["permission_groups"].([]any), permission)
	resource := policy["resource_groups"].([]any)[0].(map[string]any)
	scope := resource["scope"].(map[string]any)
	scope["objects"] = append(scope["objects"].([]any), map[string]any{"key": "com.cloudflare.api.account.zone.aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"})
	resource2 := userAccessTestCopy(t, resource)
	resource2["id"] = userAccessTestResource2
	resource2["scope"].(map[string]any)["objects"] = []any{map[string]any{"key": "com.cloudflare.api.account.zone.bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}}
	policy["resource_groups"] = append(policy["resource_groups"].([]any), resource2)
	api.source["policies"] = []any{policy}
	var split []any
	for _, permissionRaw := range policy["permission_groups"].([]any) {
		for _, resourceRaw := range policy["resource_groups"].([]any) {
			resourceCopy := userAccessTestCopy(t, resourceRaw.(map[string]any))
			if resourceCopy["id"] == userTestResource {
				resourceCopy["id"] = "dddddddddddddddddddddddddddddddd"
			} else {
				resourceCopy["id"] = "cccccccccccccccccccccccccccccccc"
			}
			objects := resourceCopy["scope"].(map[string]any)["objects"].([]any)
			if len(objects) == 2 {
				objects[0], objects[1] = objects[1], objects[0]
			}
			split = append(split, map[string]any{
				"id": "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee", "access": "allow",
				"permission_groups": []any{permissionRaw}, "resource_groups": []any{resourceCopy},
			})
		}
	}
	api.created["policies"] = split
	if err := a.dispatch([]string{"user", "compare", "source@example.com", "target@example.com", "--json"}); err != nil {
		t.Fatal(err)
	}
	report := userAccessTestReport(t, output)
	common, _ := report["common"].([]any)
	left, _ := report["only_left"].([]any)
	right, _ := report["only_right"].([]any)
	if report["same_assignments"] != true || len(common) != 6 || len(left) != 0 || len(right) != 0 {
		t.Fatalf("equivalent permission assignments compared differently: %s", output)
	}
	if len(api.writes()) != 0 {
		t.Fatalf("compare wrote to Cloudflare: %+v", api.writes())
	}
}

func TestUserAccessCompareRetainsScopeAndAllowDenyDifferences(t *testing.T) {
	a, output, api := userAccessTestPair(t)
	api.groups = [][]any{{}}
	other := userTestPolicy("allow")
	other["resource_groups"].([]any)[0].(map[string]any)["scope"] = map[string]any{
		"key":     "com.cloudflare.api.account." + testAccountID,
		"objects": []any{map[string]any{"key": "com.cloudflare.api.account.zone.bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}},
	}
	api.created["policies"] = []any{other}
	if err := a.dispatch([]string{"user", "compare", "source@example.com", "target@example.com", "--json"}); err != nil {
		t.Fatal(err)
	}
	report := userAccessTestReport(t, output)
	common, _ := report["common"].([]any)
	left, _ := report["only_left"].([]any)
	right, _ := report["only_right"].([]any)
	if report["same_assignments"] != false || len(common) != 0 || len(left) != 2 || len(right) != 1 {
		t.Fatalf("scope or access differences were hidden: %s", output)
	}
	if !strings.Contains(jsonString(left), `"deny"`) || !strings.Contains(jsonString(left), `"allow"`) {
		t.Fatalf("allow and deny need distinct assignments: %s", output)
	}
}

func TestUserAccessCompareReportsDifferentGroupsWithSameGrants(t *testing.T) {
	a, output, api := userAccessTestPair(t)
	api.created["policies"] = api.source["policies"]
	if err := a.dispatch([]string{"user", "compare", "source@example.com", "target@example.com", "--json"}); err != nil {
		t.Fatal(err)
	}
	report := userAccessTestReport(t, output)
	common, _ := report["common"].([]any)
	left, _ := report["only_left"].([]any)
	right, _ := report["only_right"].([]any)
	groups, _ := report["groups_only_left"].([]any)
	if len(common) != 2 || len(left) != 0 || len(right) != 0 || len(groups) != 1 || report["same_assignments"] != false {
		t.Fatalf("group membership difference was lost: %s", output)
	}
	if !strings.Contains(jsonString(groups), "Developers") {
		t.Fatalf("missing source group name: %s", output)
	}
}

func TestUserPermissionCatalogSearchesDescriptionsAcrossPages(t *testing.T) {
	a, output, api := newUserTestApp(t)
	userAccessTestCatalog(api, [][]any{
		{map[string]any{"id": userTestPermission, "name": "DNS", "meta": map[string]any{"description": "Manage DNS records.", "scopes": "com.cloudflare.api.account.zone"}}},
		{map[string]any{"id": userAccessTestPermission2, "name": "Cache Purge", "meta": map[string]any{"description": "Clear the edge cache.", "scopes": "com.cloudflare.api.account"}}},
	})
	if err := a.dispatch([]string{"user", "permissions", "list", "EDGE CACHE"}); err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{"Cache Purge", "Clear the edge cache", "com.cloudflare.api.account"} {
		if !strings.Contains(output.String(), expected) {
			t.Errorf("catalog lacks %q: %s", expected, output)
		}
	}
	if strings.Contains(output.String(), "Manage DNS records") {
		t.Fatalf("catalog filter retained unrelated entry: %s", output)
	}
	if len(api.writes()) != 0 {
		t.Fatalf("catalog listing wrote to Cloudflare: %+v", api.writes())
	}
}

func TestUserPermissionGetUsesExactNameOrIDAndExplainsScope(t *testing.T) {
	for _, selector := range []string{"cAcHe PuRgE", userTestPermission} {
		t.Run(selector, func(t *testing.T) {
			a, output, api := newUserTestApp(t)
			userAccessTestCatalog(api, [][]any{{map[string]any{
				"id": userTestPermission, "name": "Cache Purge",
				"meta": map[string]any{"description": "Can purge the edge cache.", "scopes": "com.cloudflare.api.account", "category": "app_performance"},
			}}})
			if err := a.dispatch([]string{"user", "permissions", "get", selector, "--json"}); err != nil {
				t.Fatal(err)
			}
			if _, err := decodeAny(output.Bytes()); err != nil {
				t.Fatalf("invalid permission JSON %s (%v)", output, err)
			}
			for _, expected := range []string{"Can purge the edge cache.", "com.cloudflare.api.account", "app_performance", userTestPermission} {
				if !strings.Contains(output.String(), expected) {
					t.Errorf("permission details lack %q: %s", expected, output)
				}
			}
		})
	}
}

func TestUserPermissionGetRejectsAmbiguousAndPartialNames(t *testing.T) {
	for _, selector := range []string{"DNS", "DN"} {
		t.Run(selector, func(t *testing.T) {
			a, _, api := newUserTestApp(t)
			userAccessTestCatalog(api, [][]any{{
				map[string]any{"id": userTestPermission, "name": "DNS"},
				map[string]any{"id": userAccessTestPermission2, "name": "dns"},
			}})
			if err := a.dispatch([]string{"user", "permissions", "get", selector}); err == nil {
				t.Fatal("expected ambiguous or partial permission selector to fail")
			}
			if len(api.writes()) != 0 {
				t.Fatalf("permission lookup wrote to Cloudflare: %+v", api.writes())
			}
		})
	}
}

func TestUserAccessValidatesCommandOptionsBeforeRequests(t *testing.T) {
	cases := [][]string{
		{"user", "list", "--dry-run"},
		{"user", "get", "source@example.com", "--replace"},
		{"user", "get", "invalid-email"},
		{"user", "compare", "source@example.com"},
		{"user", "compare", "source@example.com", "invalid-email"},
		{"user", "permissions", "get"},
		{"user", "permissions", "list", "--skip-email"},
		{"user", "permissions", "add", "target@example.com", "--permission", "DNS"},
		{"user", "permissions", "add", "target@example.com", "--permission", "DNS", "--scope", "account", "--zone", "example.com"},
		{"user", "copy-permissions", "source@example.com", "SOURCE@example.com"},
	}
	for _, args := range cases {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			a, _, api := newUserTestApp(t)
			if err := a.dispatch(args); err == nil {
				t.Fatal("expected invalid command arguments to fail")
			}
			if len(api.requests) != 0 {
				t.Fatalf("invalid command made requests: %+v", api.requests)
			}
		})
	}
}

func TestUserAccessCompareReportsExtraDirectAssignmentForSharedGroupGrant(t *testing.T) {
	a, output, api := userAccessTestPair(t)
	api.source["policies"] = []any{userTestPolicy("allow")}
	api.created["policies"] = []any{}
	api.groupMembers[userTestGroupID][0] = append(api.groupMembers[userTestGroupID][0], api.created)
	if err := a.dispatch([]string{"user", "compare", "source@example.com", "target@example.com", "--json"}); err != nil {
		t.Fatal(err)
	}
	report := userAccessTestReport(t, output)
	common, _ := report["common"].([]any)
	differences, _ := report["source_differences"].([]any)
	if len(common) != 1 || len(differences) != 1 || report["same_assignments"] != false {
		t.Fatalf("direct assignment difference was hidden by the common group grant: %s", output)
	}
	difference := differences[0].(map[string]any)
	left, _ := difference["left_sources"].([]any)
	right, _ := difference["right_sources"].([]any)
	if len(left) != 2 || len(right) != 1 || !strings.Contains(jsonString(left), `"direct"`) || strings.Contains(jsonString(right), `"direct"`) {
		t.Fatalf("assignment origins are unclear: %s", jsonString(difference))
	}
}

func TestUserAccessCompareIgnoresResourceScopeObjectGrouping(t *testing.T) {
	a, output, api := userAccessTestPair(t)
	api.groups = [][]any{{}}
	policy := userTestPolicy("allow")
	resource := policy["resource_groups"].([]any)[0].(map[string]any)
	scope := resource["scope"].(map[string]any)
	firstObject := scope["objects"].([]any)[0]
	secondObject := map[string]any{"key": "com.cloudflare.api.account.zone.aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}
	scope["objects"] = []any{firstObject, secondObject}
	api.source["policies"] = []any{policy}

	firstResource := userAccessTestCopy(t, resource)
	firstResource["id"] = "cccccccccccccccccccccccccccccccc"
	firstResource["scope"].(map[string]any)["objects"] = []any{firstObject}
	secondResource := userAccessTestCopy(t, resource)
	secondResource["id"] = "dddddddddddddddddddddddddddddddd"
	secondResource["scope"].(map[string]any)["objects"] = []any{secondObject}
	targetPolicy := userAccessTestCopy(t, policy)
	targetPolicy["id"] = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"
	targetPolicy["resource_groups"] = []any{firstResource, secondResource}
	api.created["policies"] = []any{targetPolicy}

	if err := a.dispatch([]string{"user", "compare", "source@example.com", "target@example.com", "--json"}); err != nil {
		t.Fatal(err)
	}
	report := userAccessTestReport(t, output)
	common, _ := report["common"].([]any)
	left, _ := report["only_left"].([]any)
	right, _ := report["only_right"].([]any)
	sources, _ := report["source_differences"].([]any)
	if report["same_assignments"] != true || len(common) != 2 || len(left) != 0 || len(right) != 0 || len(sources) != 0 {
		t.Fatalf("equivalent resource scope objects compared differently: %s", output)
	}
	if len(api.writes()) != 0 {
		t.Fatalf("compare wrote to Cloudflare: %+v", api.writes())
	}
}

func TestUserAccessCompareSharesPaginatedMemberAndGroupReads(t *testing.T) {
	a, output, api := userAccessTestPair(t)
	const rightGroupID = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	const unrelatedGroupID = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	shared := api.groupDetails[userTestGroupID]
	leftPolicy, rightPolicy := userTestPolicy("allow"), userTestPolicy("deny")
	leftPolicy["id"], rightPolicy["id"] = strings.Repeat("c", 32), strings.Repeat("d", 32)
	leftGroup := map[string]any{"id": userTestOtherGroupID, "name": "Left only", "policies": []any{leftPolicy}}
	rightGroup := map[string]any{"id": rightGroupID, "name": "Right only", "policies": []any{rightPolicy}}
	unrelatedGroup := map[string]any{"id": unrelatedGroupID, "name": "Unrelated", "policies": []any{}}
	api.groups = [][]any{{shared, leftGroup}, {rightGroup, unrelatedGroup}}
	api.groupDetails[userTestOtherGroupID], api.groupDetails[rightGroupID], api.groupDetails[unrelatedGroupID] = leftGroup, rightGroup, unrelatedGroup
	api.members = [][]any{{api.source}, {api.created}}
	api.groupMembers[userTestGroupID] = [][]any{{api.source}, {api.created}}
	api.groupMembers[userTestOtherGroupID] = [][]any{{api.source}}
	api.groupMembers[rightGroupID] = [][]any{{api.created}}
	api.groupMembers[unrelatedGroupID] = [][]any{{userTestMember(strings.Repeat("e", 32), "other@example.com", "accepted")}}
	sharedPolicy := shared["policies"].([]any)[0]
	api.source["policies"] = append(api.source["policies"].([]any), sharedPolicy, leftPolicy)
	api.created["policies"] = []any{userTestPolicy("allow"), sharedPolicy, rightPolicy}
	if err := a.dispatch([]string{"user", "compare", "source@example.com", "target@example.com", "--json"}); err != nil {
		t.Fatal(err)
	}
	var report userCompareReport
	if err := decodeJSON(output.Bytes(), &report); err != nil {
		t.Fatal(err)
	}
	if len(report.Left.Policies) != 2 || len(report.Right.Policies) != 1 || len(report.Left.Groups) != 2 || len(report.Right.Groups) != 2 {
		t.Fatalf("comparison lost direct/group provenance: %s", output)
	}
	if len(report.GroupsOnlyLeft) != 1 || report.GroupsOnlyLeft[0].ID != userTestOtherGroupID || len(report.GroupsOnlyRight) != 1 || report.GroupsOnlyRight[0].ID != rightGroupID {
		t.Fatalf("comparison mixed up individual group memberships: %s", output)
	}
	base := "/client/v4/accounts/" + api.accountID
	groupBase := base + "/iam/user_groups"
	wantCounts := map[string]int{
		base + "/members": 2, base + "/members/" + userTestSourceID: 1, base + "/members/" + userTestTargetID: 1,
		groupBase: 2, groupBase + "/" + userTestGroupID + "/members": 2,
		groupBase + "/" + userTestOtherGroupID + "/members": 1,
		groupBase + "/" + rightGroupID + "/members":         1,
		groupBase + "/" + unrelatedGroupID + "/members":     1,
		groupBase + "/" + userTestGroupID:                   1,
		groupBase + "/" + userTestOtherGroupID:              1,
		groupBase + "/" + rightGroupID:                      1,
	}
	counts, seenURLs := map[string]int{}, map[string]bool{}
	for _, r := range api.requests {
		u, err := url.Parse(r.URL)
		if err != nil {
			t.Fatal(err)
		}
		if r.Method != http.MethodGet || seenURLs[r.URL] {
			t.Fatalf("comparison repeated a read or issued a write: %s %s", r.Method, r.URL)
		}
		seenURLs[r.URL] = true
		counts[u.Path]++
	}
	if !jsonEqual(counts, wantCounts) {
		t.Fatalf("request counts = %v, want %v (unrelated group details must not be fetched)", counts, wantCounts)
	}
}

func TestUserAccessCompareRefreshesGroupsBetweenCommands(t *testing.T) {
	a, output, api := userAccessTestPair(t)
	args := []string{"user", "compare", "source@example.com", "target@example.com", "--json"}
	if err := a.dispatch(args); err != nil {
		t.Fatal(err)
	}
	var first userCompareReport
	if err := decodeJSON(output.Bytes(), &first); err != nil {
		t.Fatal(err)
	}
	if len(first.Left.Groups) != 1 || len(first.Right.Groups) != 0 {
		t.Fatalf("unexpected initial memberships: %s", output)
	}
	api.groupMembers[userTestGroupID] = [][]any{{api.created}}
	api.groupDetails[userTestGroupID]["name"] = "Renamed group"
	output.Reset()
	if err := a.dispatch(args); err != nil {
		t.Fatal(err)
	}
	var second userCompareReport
	if err := decodeJSON(output.Bytes(), &second); err != nil {
		t.Fatal(err)
	}
	if len(second.Left.Groups) != 0 || len(second.Right.Groups) != 1 || second.Right.Groups[0].Name != "Renamed group" {
		t.Fatalf("comparison reused stale group data: %s", output)
	}
	if len(api.writes()) != 0 {
		t.Fatalf("comparison wrote to Cloudflare: %+v", api.writes())
	}
}

func TestUserAccessCompareRejectsIncompleteGroupMembership(t *testing.T) {
	a, output, api := userAccessTestPair(t)
	api.groupMembers[userTestGroupID] = [][]any{{api.source}, {api.created}}
	api.hook = func(r request) (response, error, bool) {
		u, err := url.Parse(r.URL)
		if err != nil {
			t.Fatal(err)
		}
		if strings.HasSuffix(u.Path, "/iam/user_groups/"+userTestGroupID+"/members") && u.Query().Get("page") == "2" {
			return userTestEnvelope([]any{api.created}), nil, true
		}
		return response{}, nil, false
	}
	err := a.dispatch([]string{"user", "compare", "source@example.com", "target@example.com", "--json"})
	if err == nil || !strings.Contains(err.Error(), "omitted member/group pagination totals") {
		t.Fatalf("expected incomplete group membership to abort, got %v", err)
	}
	if output.Len() != 0 || len(api.writes()) != 0 {
		t.Fatalf("failed comparison must not emit a result or write: output=%s writes=%+v", output, api.writes())
	}
}
