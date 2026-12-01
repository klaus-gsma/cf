package app

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
)

const (
	userTestSourceID     = "11111111111111111111111111111111"
	userTestTargetID     = "22222222222222222222222222222222"
	userTestGroupID      = "33333333333333333333333333333333"
	userTestOtherGroupID = "44444444444444444444444444444444"
	userTestPermission   = "55555555555555555555555555555555"
	userTestResource     = "66666666666666666666666666666666"
	userTestPolicyID     = "77777777777777777777777777777777"
)

type userTestAPI struct {
	t            *testing.T
	accountID    string
	members      [][]any
	source       map[string]any
	groups       [][]any
	groupDetails map[string]map[string]any
	groupMembers map[string][][]any
	requests     []request
	created      map[string]any
	hook         func(request) (response, error, bool)
}

func userTestMember(id, email, status string) map[string]any {
	return map[string]any{"id": id, "email": email, "status": status, "user": map[string]any{"email": email}}
}

func userTestPolicy(access string) map[string]any {
	policyID := userTestPolicyID
	if access == "deny" {
		policyID = "99999999999999999999999999999999"
	}
	return map[string]any{
		"id": policyID, "access": access,
		"permission_groups": []any{map[string]any{"id": userTestPermission, "name": "Zone DNS", "meta": map[string]any{"label": "dns"}}},
		"resource_groups": []any{map[string]any{
			"id": userTestResource, "name": "staging.example.com",
			"scope": map[string]any{"key": "com.cloudflare.api.account." + testAccountID, "objects": []any{map[string]any{"key": "com.cloudflare.api.account.zone.88888888888888888888888888888888"}}},
		}},
	}
}

func newUserTestApp(t *testing.T) (*App, *bytes.Buffer, *userTestAPI) {
	t.Helper()
	source := userTestMember(userTestSourceID, "source@example.com", "accepted")
	source["policies"] = []any{userTestPolicy("allow"), userTestPolicy("deny")}
	groupPolicy := userTestPolicy("allow")
	groupPolicy["id"] = "00000000000000000000000000000000"
	group := map[string]any{"id": userTestGroupID, "name": "Developers", "policies": []any{groupPolicy}}
	api := &userTestAPI{
		t: t, accountID: testAccountID, members: [][]any{{source}}, source: source,
		groups: [][]any{{group}}, groupDetails: map[string]map[string]any{userTestGroupID: group},
		groupMembers: map[string][][]any{userTestGroupID: {{userTestMember(userTestSourceID, "source@example.com", "accepted")}}},
	}
	a, output := newCompletionTestApp(map[string]string{"CF_ACCOUNT_ID": testAccountID, "CF_API_RETRIES": "20"}, transportFunc(func(_ context.Context, r request) (response, error) {
		return api.respond(r)
	}))
	a.in = strings.NewReader("")
	return a, output, api
}

func userTestEnvelope(result any) response {
	return response{Status: http.StatusOK, Body: compactJSON(map[string]any{"success": true, "result": result})}
}

func (api *userTestAPI) page(u *url.URL, pages [][]any) response {
	api.t.Helper()
	page, _ := strconv.Atoi(u.Query().Get("page"))
	if page == 0 {
		page = 1
	}
	if page < 1 || page > len(pages) {
		api.t.Fatalf("unexpected pagination request %s", u)
	}
	total := 0
	for _, rows := range pages {
		total += len(rows)
	}
	return response{Status: http.StatusOK, Body: compactJSON(map[string]any{
		"success": true, "result": pages[page-1],
		"result_info": map[string]any{"page": page, "per_page": max(1, len(pages[0])), "count": len(pages[page-1]), "total_count": total, "total_pages": len(pages)},
	})}
}

func (api *userTestAPI) respond(r request) (response, error) {
	api.t.Helper()
	api.requests = append(api.requests, r)
	if api.hook != nil {
		if result, err, handled := api.hook(r); handled {
			return result, err
		}
	}
	u, err := url.Parse(r.URL)
	if err != nil {
		api.t.Fatal(err)
	}
	base := "/client/v4/accounts/" + api.accountID
	if r.Method == http.MethodGet {
		switch u.Path {
		case "/client/v4/accounts":
			return userTestEnvelope([]any{map[string]any{"id": api.accountID, "name": "Test account"}}), nil
		case base + "/members":
			return api.page(u, api.members), nil
		case base + "/members/" + userTestSourceID:
			return userTestEnvelope(api.source), nil
		case base + "/members/" + userTestTargetID:
			return userTestEnvelope(api.created), nil
		case base + "/iam/user_groups":
			return api.page(u, api.groups), nil
		}
		for id, group := range api.groupDetails {
			if u.Path == base+"/iam/user_groups/"+id {
				return userTestEnvelope(group), nil
			}
			if u.Path == base+"/iam/user_groups/"+id+"/members" {
				return api.page(u, api.groupMembers[id]), nil
			}
		}
	}
	if r.Method == http.MethodPost && u.Path == base+"/members" {
		var body map[string]any
		if err := decodeJSON(r.Body, &body); err != nil {
			api.t.Fatal(err)
		}
		api.created = userTestMember(userTestTargetID, stringValue(body["email"]), stringValue(body["status"]))
		api.created["policies"] = body["policies"]
		api.members[len(api.members)-1] = append(api.members[len(api.members)-1], api.created)
		return userTestEnvelope(api.created), nil
	}
	for id := range api.groupDetails {
		if r.Method == http.MethodPost && u.Path == base+"/iam/user_groups/"+id+"/members" {
			var body []map[string]any
			if err := decodeJSON(r.Body, &body); err != nil {
				api.t.Fatal(err)
			}
			if len(body) != 1 || body[0]["id"] != userTestTargetID {
				api.t.Fatalf("group add body = %s", r.Body)
			}
			api.groupMembers[id][0] = append(api.groupMembers[id][0], api.created)
			return userTestEnvelope([]any{api.created}), nil
		}
	}
	api.t.Fatalf("unexpected request %s %s body %s", r.Method, r.URL, r.Body)
	return response{}, nil
}

func (api *userTestAPI) writes() []request {
	var writes []request
	for _, r := range api.requests {
		if r.Method != http.MethodGet {
			writes = append(writes, r)
		}
	}
	return writes
}

func userTestArgs(extra ...string) []string {
	return append([]string{"user", "create", "new@example.com", "--copy-permissions", "source@example.com"}, extra...)
}

func TestUserCreateCopiesScopedPoliciesAndGroups(t *testing.T) {
	for _, skipEmail := range []bool{false, true} {
		t.Run(fmt.Sprintf("skip-email=%t", skipEmail), func(t *testing.T) {
			a, output, api := newUserTestApp(t)
			args := userTestArgs("--json")
			status := "pending"
			if skipEmail {
				args = append(args, "--skip-email")
				status = "accepted"
			}
			if err := a.dispatch(args); err != nil {
				t.Fatal(err)
			}
			writes := api.writes()
			if len(writes) != 2 || !strings.HasSuffix(writes[0].URL, "/members") || !strings.Contains(writes[1].URL, "/iam/user_groups/") {
				t.Fatalf("writes = %+v", writes)
			}
			var body map[string]any
			if err := decodeJSON(writes[0].Body, &body); err != nil {
				t.Fatal(err)
			}
			want := map[string]any{"email": "new@example.com", "status": status, "policies": []any{
				map[string]any{"access": "allow", "permission_groups": []any{map[string]any{"id": userTestPermission}}, "resource_groups": []any{map[string]any{"id": userTestResource}}},
				map[string]any{"access": "deny", "permission_groups": []any{map[string]any{"id": userTestPermission}}, "resource_groups": []any{map[string]any{"id": userTestResource}}},
			}}
			if !jsonEqual(body, want) {
				t.Fatalf("create body = %s, want %s", jsonString(body), jsonString(want))
			}
			if _, err := decodeAny(output.Bytes()); err != nil || !strings.Contains(output.String(), userTestTargetID) {
				t.Fatalf("invalid result %s (%v)", output, err)
			}
		})
	}
}

func TestUserCreateDryRunShowsScopesAndGroupsWithoutWrites(t *testing.T) {
	for _, jsonOutput := range []bool{false, true} {
		t.Run(fmt.Sprintf("json=%t", jsonOutput), func(t *testing.T) {
			a, output, api := newUserTestApp(t)
			args := userTestArgs("--dry-run", "--skip-email")
			if jsonOutput {
				args = append(args, "--json")
			}
			if err := a.dispatch(args); err != nil {
				t.Fatal(err)
			}
			if len(api.writes()) != 0 {
				t.Fatalf("dry-run sent writes %+v", api.writes())
			}
			for _, expected := range []string{"new@example.com", "source@example.com", "Developers", "Zone DNS", "staging.example.com"} {
				if !strings.Contains(output.String(), expected) {
					t.Errorf("preview lacks %q: %s", expected, output)
				}
			}
			if jsonOutput {
				if _, err := decodeAny(output.Bytes()); err != nil {
					t.Fatalf("invalid JSON preview: %s (%v)", output, err)
				}
			}
		})
	}
}

func TestUserCreateFindsExactEmailAndGroupsAcrossPages(t *testing.T) {
	a, _, api := newUserTestApp(t)
	api.members = [][]any{{userTestMember("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "source@example.com.invalid", "accepted")}, {api.source}}
	other := map[string]any{"id": userTestOtherGroupID, "name": "Other", "policies": []any{}}
	api.groupDetails[userTestOtherGroupID] = other
	api.groupMembers[userTestOtherGroupID] = [][]any{{}}
	api.groups = [][]any{{other}, {api.groupDetails[userTestGroupID]}}
	api.groupMembers[userTestGroupID] = [][]any{{userTestMember("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "someone@example.com", "accepted")}, {api.source}}
	if err := a.dispatch([]string{"user", "create", "new@example.com", "--copy-permissions=SOURCE@EXAMPLE.COM", "--account-id=" + testAccountID}); err != nil {
		t.Fatal(err)
	}
	if writes := api.writes(); len(writes) != 2 || !strings.Contains(writes[1].URL, userTestGroupID) {
		t.Fatalf("writes = %+v", writes)
	}
}

func TestUserCreateUsesExplicitAccountAndLegacyEmailShape(t *testing.T) {
	a, _, api := newUserTestApp(t)
	api.accountID = "abcdefabcdefabcdefabcdefabcdefab"
	delete(api.source, "email")
	if err := a.dispatch(userTestArgs("--account", api.accountID, "-n")); err != nil {
		t.Fatal(err)
	}
	for _, r := range api.requests {
		if strings.Contains(r.URL, "/accounts/"+testAccountID) {
			t.Fatalf("explicit account lost to saved default: %s", r.URL)
		}
	}
	if len(api.writes()) != 0 {
		t.Fatalf("-n caused writes %+v", api.writes())
	}
}

func TestUserCreateGroupOnlySource(t *testing.T) {
	a, _, api := newUserTestApp(t)
	api.source["policies"] = []any{}
	if err := a.dispatch(userTestArgs()); err != nil {
		t.Fatal(err)
	}
	writes := api.writes()
	if len(writes) != 2 || !bytes.Contains(writes[0].Body, []byte(`"policies":[]`)) {
		t.Fatalf("group-only create writes = %+v", writes)
	}
}

func TestUserCreatePreservesDirectPoliciesWithSameContentAsGroup(t *testing.T) {
	a, _, api := newUserTestApp(t)
	groupPolicies := api.groupDetails[userTestGroupID]["policies"].([]any)
	api.source["policies"] = append(api.source["policies"].([]any), groupPolicies...)
	if err := a.dispatch(userTestArgs()); err != nil {
		t.Fatal(err)
	}
	var body map[string]any
	if err := decodeJSON(api.writes()[0].Body, &body); err != nil {
		t.Fatal(err)
	}
	policies := body["policies"].([]any)
	if len(policies) != 2 {
		t.Fatalf("expected two direct policies after excluding inherited policy ID: %s", api.writes()[0].Body)
	}
}

func TestUserCreateCopiesLegacyRoleAssignments(t *testing.T) {
	for _, emptyPolicies := range []bool{false, true} {
		t.Run(fmt.Sprintf("empty-policies=%t", emptyPolicies), func(t *testing.T) {
			a, _, api := newUserTestApp(t)
			delete(api.source, "policies")
			if emptyPolicies {
				api.source["policies"] = []any{}
			}
			api.source["roles"] = []any{map[string]any{"id": userTestPermission, "name": "Account Administrator"}}
			if err := a.dispatch(userTestArgs()); err != nil {
				t.Fatal(err)
			}
			var body map[string]any
			if err := decodeJSON(api.writes()[0].Body, &body); err != nil {
				t.Fatal(err)
			}
			if !jsonEqual(body["roles"], []any{userTestPermission}) {
				t.Fatalf("legacy role IDs lost: %s", api.writes()[0].Body)
			}
			if _, exists := body["policies"]; exists {
				t.Fatalf("create must select one API request shape: %s", api.writes()[0].Body)
			}
		})
	}
}

func TestUserCreateReadsMemberWhenCreateOmitsStatus(t *testing.T) {
	a, output, api := newUserTestApp(t)
	api.hook = func(r request) (response, error, bool) {
		if r.Method == http.MethodPost && !strings.Contains(r.URL, "/iam/user_groups/") {
			api.created = userTestMember(userTestTargetID, "new@example.com", "accepted")
			return userTestEnvelope(map[string]any{"id": userTestTargetID, "email": "new@example.com"}), nil, true
		}
		return response{}, nil, false
	}
	if err := a.dispatch(userTestArgs("--skip-email", "--json")); err != nil {
		t.Fatal(err)
	}
	readCreated := false
	for _, r := range api.requests {
		readCreated = readCreated || r.Method == http.MethodGet && strings.HasSuffix(r.URL, "/members/"+userTestTargetID)
	}
	if !readCreated || len(api.writes()) != 2 || !strings.Contains(output.String(), `"stage": "complete"`) {
		t.Fatalf("missing-status recovery failed: reads=%t writes=%+v output=%s", readCreated, api.writes(), output)
	}
}

func TestUserCreateSkipEmailUnexpectedPendingReportsActualStatus(t *testing.T) {
	a, output, api := newUserTestApp(t)
	api.hook = func(r request) (response, error, bool) {
		if r.Method == http.MethodPost {
			api.created = userTestMember(userTestTargetID, "new@example.com", "pending")
			return userTestEnvelope(api.created), nil, true
		}
		return response{}, nil, false
	}
	if err := a.dispatch(userTestArgs("--skip-email", "--json")); err == nil {
		t.Fatal("expected skip-email status mismatch")
	}
	var report map[string]any
	if err := decodeJSON(output.Bytes(), &report); err != nil {
		t.Fatal(err)
	}
	if report["status"] != "pending" || report["stage"] != "partial" || report["member_id"] != userTestTargetID || len(api.writes()) != 1 {
		t.Fatalf("status mismatch report=%s writes=%+v", output, api.writes())
	}
}

func TestUserCreateRejectsChangingPaginationBeforeWrites(t *testing.T) {
	for _, field := range []string{"total_count", "total_pages"} {
		t.Run(field, func(t *testing.T) {
			a, _, api := newUserTestApp(t)
			api.members = [][]any{{userTestMember("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "another@example.com", "accepted")}, {api.source}}
			api.hook = func(r request) (response, error, bool) {
				u, _ := url.Parse(r.URL)
				if r.Method == http.MethodGet && strings.HasSuffix(u.Path, "/members") && !strings.Contains(u.Path, "/iam/") && u.Query().Get("page") == "2" {
					result := api.page(u, api.members)
					var envelope map[string]any
					if err := decodeJSON(result.Body, &envelope); err != nil {
						t.Fatal(err)
					}
					envelope["result_info"].(map[string]any)[field] = 3
					result.Body = compactJSON(envelope)
					return result, nil, true
				}
				return response{}, nil, false
			}
			if err := a.dispatch(userTestArgs()); err == nil {
				t.Fatal("expected changing pagination to fail")
			}
			if len(api.writes()) != 0 {
				t.Fatalf("changing list caused writes %+v", api.writes())
			}
		})
	}
}

func TestUserCreateRejectedEmptyPoliciesDoesNotAddDefaultRole(t *testing.T) {
	a, _, api := newUserTestApp(t)
	api.source["policies"] = []any{}
	api.hook = func(r request) (response, error, bool) {
		if r.Method == http.MethodPost {
			return response{Status: 400, Body: []byte(`{"success":false,"errors":[{"code":1000,"message":"empty policies rejected"}]}`)}, nil, true
		}
		return response{}, nil, false
	}
	if err := a.dispatch(userTestArgs()); err == nil {
		t.Fatal("expected empty policies rejection")
	}
	writes := api.writes()
	if len(writes) != 1 || !bytes.Contains(writes[0].Body, []byte(`"policies":[]`)) || bytes.Contains(writes[0].Body, []byte(`"roles"`)) {
		t.Fatalf("group-only rejected create writes=%+v", writes)
	}
}

func TestUserCreateRejectsIncompletePolicyBeforeWrites(t *testing.T) {
	for _, field := range []string{"access", "permission_groups", "resource_groups"} {
		t.Run(field, func(t *testing.T) {
			a, _, api := newUserTestApp(t)
			policy := userTestPolicy("allow")
			delete(policy, field)
			api.source["policies"] = []any{policy}
			if err := a.dispatch(userTestArgs()); err == nil {
				t.Fatal("expected incomplete policy to fail")
			}
			if len(api.writes()) != 0 {
				t.Fatalf("incomplete policy caused writes %+v", api.writes())
			}
		})
	}
}

func TestUserCreateRejectsExistingTargetAndSourceProblems(t *testing.T) {
	for _, mode := range []string{"accepted target", "pending target", "missing source", "no permissions", "duplicate source"} {
		t.Run(mode, func(t *testing.T) {
			a, _, api := newUserTestApp(t)
			switch mode {
			case "accepted target", "pending target":
				status := strings.Fields(mode)[0]
				api.members[0] = append(api.members[0], userTestMember(userTestTargetID, "NEW@EXAMPLE.COM", status))
			case "missing source":
				api.members = [][]any{{}}
			case "no permissions":
				api.source["policies"] = []any{}
				api.groups = [][]any{{}}
			case "duplicate source":
				api.members[0] = append(api.members[0], userTestMember("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "SOURCE@example.com", "accepted"))
			}
			if err := a.dispatch(userTestArgs()); err == nil {
				t.Fatal("expected an error")
			}
			if len(api.writes()) != 0 {
				t.Fatalf("invalid source/target caused writes %+v", api.writes())
			}
		})
	}
}

func TestUserCreateValidatesArgumentsBeforeRequests(t *testing.T) {
	cases := [][]string{
		{"user", "create", "new@example.com"},
		{"user", "create", "invalid", "--copy-permissions", "source@example.com"},
		{"user", "create", "new@example.com", "--copy-permissions", "invalid"},
		{"user", "create", "source@example.com", "--copy-permissions", "SOURCE@example.com"},
		userTestArgs("--account", ""),
		userTestArgs("--copy-permissions", "second@example.com"),
		userTestArgs("--account", testAccountID, "--account-id", testAccountID),
		userTestArgs("--unknown"),
		userTestArgs("extra@example.com"),
	}
	for _, args := range cases {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			a, _, api := newUserTestApp(t)
			if err := a.dispatch(args); err == nil {
				t.Fatal("expected invalid arguments to fail")
			}
			if len(api.requests) != 0 {
				t.Fatalf("invalid arguments caused requests %+v", api.requests)
			}
		})
	}
}

func TestUserCreateDoesNotRetryFailedCreateOrSendFallbackInvitation(t *testing.T) {
	for _, transportFailure := range []bool{false, true} {
		t.Run(fmt.Sprintf("transport=%t", transportFailure), func(t *testing.T) {
			a, _, api := newUserTestApp(t)
			api.hook = func(r request) (response, error, bool) {
				if r.Method == http.MethodPost {
					if transportFailure {
						return response{}, errors.New("connection closed after write"), true
					}
					return response{Status: 503, Body: []byte(`{"success":false,"errors":[{"code":1000,"message":"unavailable"}]}`)}, nil, true
				}
				return response{}, nil, false
			}
			if err := a.dispatch(userTestArgs("--skip-email")); err == nil {
				t.Fatal("expected create failure")
			}
			if len(api.writes()) != 1 {
				t.Fatalf("failed create was retried: %+v", api.writes())
			}
		})
	}
}

func TestUserCreateReportsPartialGroupFailure(t *testing.T) {
	a, output, api := newUserTestApp(t)
	lastGroupID := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	for _, id := range []string{userTestOtherGroupID, lastGroupID} {
		group := map[string]any{"id": id, "name": "Group " + id, "policies": []any{}}
		api.groups[0] = append(api.groups[0], group)
		api.groupDetails[id] = group
		api.groupMembers[id] = [][]any{{api.source}}
	}
	api.hook = func(r request) (response, error, bool) {
		if r.Method == http.MethodPost && strings.Contains(r.URL, "/iam/user_groups/"+userTestOtherGroupID+"/") {
			return response{Status: 403, Body: []byte(`{"success":false,"errors":[{"code":1000,"message":"group access denied"}]}`)}, nil, true
		}
		return response{}, nil, false
	}
	err := a.dispatch(userTestArgs("--json"))
	if err == nil {
		t.Fatal("expected partial failure")
	}
	message := output.String() + err.Error()
	for _, expected := range []string{userTestTargetID, userTestOtherGroupID} {
		if !strings.Contains(message, expected) {
			t.Errorf("partial failure must report %q: %s", expected, message)
		}
	}
	if len(api.writes()) != 3 {
		t.Fatalf("partial failure retried or rolled back: %+v", api.writes())
	}
	var report struct {
		MemberID string `json:"member_id"`
		Stage    string `json:"stage"`
		Groups   []struct {
			ID     string `json:"id"`
			Status string `json:"status"`
		} `json:"groups"`
	}
	if err := decodeJSON(output.Bytes(), &report); err != nil {
		t.Fatalf("partial result is not valid JSON: %s (%v)", output, err)
	}
	if report.MemberID != userTestTargetID || report.Stage != "partial" || len(report.Groups) != 3 {
		t.Fatalf("incomplete partial report: %s", output)
	}
	for i, expected := range []string{"added", "failed", "planned"} {
		if report.Groups[i].Status != expected {
			t.Fatalf("group %d status = %q, want %q: %s", i, report.Groups[i].Status, expected, output)
		}
	}
	api.requests = nil
	if err := a.dispatch(userTestArgs()); err == nil || len(api.writes()) != 0 {
		t.Fatalf("rerun should report existing membership: error=%v writes=%+v", err, api.writes())
	}
}

func TestUserCreateRejectsDisappearingPaginationTotals(t *testing.T) {
	a, _, api := newUserTestApp(t)
	api.members = [][]any{{api.source}, {userTestMember(userTestTargetID, "new@example.com", "pending")}}
	api.hook = func(r request) (response, error, bool) {
		u, err := url.Parse(r.URL)
		if err != nil {
			t.Fatal(err)
		}
		if u.Path == "/client/v4/accounts/"+testAccountID+"/members" && u.Query().Get("page") == "2" {
			return userTestEnvelope([]any{}), nil, true
		}
		return response{}, nil, false
	}
	if err := a.dispatch(userTestArgs()); err == nil || len(api.writes()) != 0 {
		t.Fatalf("incomplete pagination must fail before creating a duplicate membership: error=%v writes=%+v", err, api.writes())
	}
}
