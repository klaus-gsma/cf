package app

import (
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
)

type userGroupChange struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Action string `json:"action"`
	Status string `json:"status"`
}

type userResourcePlan struct {
	Resource map[string]any `json:"resource"`
	Status   string         `json:"status"`
}

type userMutationReport struct {
	AccountID      string             `json:"account_id"`
	SourceEmail    string             `json:"source_email,omitempty"`
	Mode           string             `json:"mode"`
	Stage          string             `json:"stage"`
	DryRun         bool               `json:"dry_run"`
	Member         userAccessMember   `json:"member"`
	PolicyStatus   string             `json:"policy_status"`
	GroupChanges   []userGroupChange  `json:"group_changes"`
	ResourceGroups []userResourcePlan `json:"resource_groups"`
	Error          string             `json:"error,omitempty"`
}

func (a *App) runUserCopy(o userAccessOptions) error {
	account, err := a.resolveAccount(a.ctx, o.account)
	if err != nil {
		return err
	}
	source, err := a.loadUserAccess(account, o.positional[0])
	if err != nil {
		return err
	}
	target, err := a.loadUserAccess(account, o.positional[1])
	if err != nil {
		return err
	}
	if source.ID == target.ID {
		return failf("Source and destination must be different account members.")
	}
	desired := target
	mode := "merge"
	if o.replace {
		mode = "replace"
		desired.Policies, desired.Roles = source.Policies, source.Roles
		desired.Groups = source.Groups
	} else {
		if len(source.Roles) > 0 && len(target.Policies) > 0 || len(source.Policies) > 0 && len(target.Roles) > 0 {
			return failf("Cloudflare updates accept either legacy roles or permission policies. Migrate legacy assignments before merging these users, or preview an explicit --replace.")
		}
		desired.Policies, err = userMergePolicies(target.Policies, source.Policies)
		if err != nil {
			return err
		}
		desired.Roles = userMergeRoles(target.Roles, source.Roles)
		desired.Groups = userMergeGroups(target.Groups, source.Groups)
	}
	report := userMutationReport{
		AccountID: account.ID, SourceEmail: source.Email, Mode: mode, Stage: "planned", DryRun: o.dryRun,
		Member: desired, GroupChanges: userGroupChanges(target.Groups, desired.Groups), ResourceGroups: []userResourcePlan{},
	}
	return a.applyUserMutation(o, account, target, report)
}

func userMergePolicies(current, additions []map[string]any) ([]map[string]any, error) {
	result := append([]map[string]any{}, current...)
	for _, policy := range additions {
		if _, err := userPolicyPayload(policy); err != nil {
			return nil, err
		}
		if !userPolicyCovered(policy, result) {
			result = append(result, policy)
		}
	}
	return result, nil
}

// Policy grouping and policy IDs do not change the permission/resource pairs.
// Match each pair so repeated additions remain idempotent after server regrouping.
func userPolicyCovered(candidate map[string]any, existing []map[string]any) bool {
	wanted, err := userMemberGrants(userAccessMember{Policies: []map[string]any{candidate}})
	if err != nil || len(wanted) == 0 {
		return false
	}
	current, err := userMemberGrants(userAccessMember{Policies: existing})
	if err != nil {
		return false
	}
	for key := range wanted {
		if _, exists := current[key]; !exists {
			return false
		}
	}
	return true
}

func userMergeRoles(current, additions []map[string]any) []map[string]any {
	result := append([]map[string]any{}, current...)
	seen := map[string]bool{}
	for _, role := range current {
		seen[stringValue(role["id"])] = true
	}
	for _, role := range additions {
		if id := stringValue(role["id"]); !seen[id] {
			result = append(result, role)
			seen[id] = true
		}
	}
	return result
}

func userMergeGroups(current, additions []userGroupPlan) []userGroupPlan {
	result := append([]userGroupPlan{}, current...)
	seen := map[string]bool{}
	for _, group := range current {
		seen[group.ID] = true
	}
	for _, group := range additions {
		if !seen[group.ID] {
			result = append(result, group)
			seen[group.ID] = true
		}
	}
	return result
}

func userGroupChanges(current, desired []userGroupPlan) []userGroupChange {
	result := []userGroupChange{}
	currentIDs, desiredIDs := map[string]bool{}, map[string]bool{}
	for _, group := range current {
		currentIDs[group.ID] = true
	}
	for _, group := range desired {
		desiredIDs[group.ID] = true
		if !currentIDs[group.ID] {
			result = append(result, userGroupChange{ID: group.ID, Name: group.Name, Action: "add", Status: "planned"})
		}
	}
	for _, group := range current {
		if !desiredIDs[group.ID] {
			result = append(result, userGroupChange{ID: group.ID, Name: group.Name, Action: "remove", Status: "planned"})
		}
	}
	return result
}

func (a *App) runUserPermissionAdd(o userAccessOptions) error {
	account, err := a.resolveAccount(a.ctx, o.account)
	if err != nil {
		return err
	}
	target, err := a.loadUserAccess(account, o.positional[0])
	if err != nil {
		return err
	}
	if len(target.Roles) > 0 {
		return failf("This member has legacy role assignments. Migrate them to permission policies before adding scoped permissions so existing access can be preserved.")
	}
	catalog, err := a.userPermissionCatalog(account.ID)
	if err != nil {
		return err
	}
	permissions := []map[string]any{}
	seenPermissions := map[string]bool{}
	for _, hint := range o.permissions {
		permission, err := userFindPermission(catalog, hint)
		if err != nil {
			return err
		}
		id := stringValue(permission["id"])
		if !seenPermissions[id] {
			permissions = append(permissions, permission)
			seenPermissions[id] = true
		}
	}
	resources, err := a.planUserResources(account, o)
	if err != nil {
		return err
	}
	desired := target
	desired.Policies = append([]map[string]any{}, target.Policies...)
	usedResources := []userResourcePlan{}
	for _, resource := range resources {
		used := false
		for _, permission := range permissions {
			if err := userValidatePermissionScope(permission, resource.Resource); err != nil {
				return err
			}
			policy := map[string]any{"access": "allow", "permission_groups": []any{permission}, "resource_groups": []any{resource.Resource}}
			if !userPolicyCovered(policy, desired.Policies) {
				desired.Policies = append(desired.Policies, policy)
				used = true
			}
		}
		if used {
			usedResources = append(usedResources, resource)
		}
	}
	report := userMutationReport{
		AccountID: account.ID, Mode: "add", Stage: "planned", DryRun: o.dryRun, Member: desired,
		GroupChanges: []userGroupChange{}, ResourceGroups: usedResources,
	}
	return a.applyUserMutation(o, account, target, report)
}

func (a *App) planUserResources(account accountRef, o userAccessOptions) ([]userResourcePlan, error) {
	base := a.client.base + "/accounts/" + account.ID + "/iam/resource_groups"
	resources := []map[string]any{}
	if len(o.resourceGroups) > 0 {
		seen := map[string]bool{}
		for _, id := range o.resourceGroups {
			if !isHexID(id) {
				return nil, failf("--resource-group requires a resource group ID.")
			}
			if seen[id] {
				continue
			}
			seen[id] = true
			envelope, err := a.client.requestJSON(a.ctx, http.MethodGet, base+"/"+id, nil)
			if err != nil {
				return nil, err
			}
			resource, err := envelopeResultMap(envelope)
			if err != nil {
				return nil, err
			}
			if stringValue(resource["id"]) != id {
				return nil, failf("Cloudflare returned mismatched resource group details for %s.", id)
			}
			resources = append(resources, resource)
		}
		result := []userResourcePlan{}
		for _, resource := range resources {
			result = append(result, userResourcePlan{Resource: resource, Status: "existing"})
		}
		return result, nil
	}
	if o.scope == "account" {
		resources = append(resources, map[string]any{
			"name":  "Account " + account.ID,
			"scope": map[string]any{"key": "com.cloudflare.api.account." + account.ID, "objects": []any{map[string]any{"key": "*"}}},
		})
	} else {
		zones, err := a.fetchZonesStrictPagination(a.ctx, account.ID, "")
		if err != nil {
			return nil, err
		}
		seen := map[string]bool{}
		for _, hint := range o.zones {
			var matches []zoneRef
			for _, zone := range zones {
				if strings.EqualFold(zone.ID, hint) || strings.EqualFold(zone.Name, strings.TrimSuffix(hint, ".")) {
					matches = append(matches, zone)
				}
			}
			if len(matches) != 1 || matches[0].AccountID != account.ID || !isHexID(matches[0].ID) {
				return nil, failf("Zone %q must identify exactly one zone in account %s.", hint, account.Name)
			}
			zone := matches[0]
			if seen[zone.ID] {
				continue
			}
			seen[zone.ID] = true
			resources = append(resources, map[string]any{
				"name":  "Zone " + zone.Name,
				"scope": map[string]any{"key": "com.cloudflare.api.account." + account.ID, "objects": []any{map[string]any{"key": "com.cloudflare.api.account.zone." + zone.ID}}},
			})
		}
	}
	available, err := a.userList(base)
	if err != nil {
		return nil, err
	}
	result := []userResourcePlan{}
	for _, requested := range resources {
		plan := userResourcePlan{Resource: requested, Status: "create"}
		for _, resource := range available {
			if userResourceKey(resource) == userResourceKey(requested) {
				plan.Resource, plan.Status = resource, "existing"
				break
			}
		}
		result = append(result, plan)
	}
	return result, nil
}

func userValidatePermissionScope(permission, resource map[string]any) error {
	meta, _ := permission["meta"].(map[string]any)
	scopes := strings.FieldsFunc(stringValue(meta["scopes"]), func(r rune) bool { return r == ',' || r == ' ' })
	scope, _ := resource["scope"].(map[string]any)
	objects, err := userObjectArray(scope["objects"])
	if err != nil || len(objects) == 0 || len(scopes) == 0 {
		return failf("Permission %s or its resource group has incomplete scope metadata.", stringValue(permission["name"]))
	}
	for _, object := range objects {
		key := stringValue(object["key"])
		if key == "*" {
			key = stringValue(scope["key"])
		}
		matched := false
		for _, allowed := range scopes {
			if !strings.HasPrefix(key, allowed+".") {
				continue
			}
			suffix := strings.TrimPrefix(key, allowed+".")
			switch allowed {
			case "com.cloudflare.api.account", "com.cloudflare.api.account.zone":
				matched = matched || isHexID(suffix) || suffix == "*"
			default:
				matched = matched || suffix != ""
			}
		}
		if !matched {
			return failf("Permission %s supports scope %s, which does not match resource %s.", stringValue(permission["name"]), strings.Join(scopes, ", "), key)
		}
	}
	return nil
}

func userDirectAccessKey(member userAccessMember) (string, error) {
	grants, err := userMemberGrants(userAccessMember{Policies: member.Policies, Roles: member.Roles})
	if err != nil {
		return "", err
	}
	return jsonString(userGrantKeys(grants)), nil
}

func userMemberAccessKey(member userAccessMember) (string, error) {
	direct, err := userDirectAccessKey(member)
	if err != nil {
		return "", err
	}
	groups := []string{}
	for _, group := range member.Groups {
		groups = append(groups, group.ID)
	}
	sort.Strings(groups)
	return jsonString([]any{member.ID, member.Status, direct, groups}), nil
}

func (a *App) applyUserMutation(o userAccessOptions, account accountRef, original userAccessMember, report userMutationReport) error {
	before, err := userDirectAccessKey(original)
	if err != nil {
		return err
	}
	after, err := userDirectAccessKey(report.Member)
	if err != nil {
		return err
	}
	report.PolicyStatus = "unchanged"
	if before != after {
		report.PolicyStatus = "planned"
	}
	if report.PolicyStatus == "unchanged" && len(report.GroupChanges) == 0 {
		report.Stage = "unchanged"
	}
	if o.dryRun || report.Stage == "unchanged" {
		return a.writeUserMutationReport(a.out, report, o.jsonOutput)
	}
	if err := a.writeUserMutationReport(a.err, report, false); err != nil {
		return err
	}
	if err := a.userCheckSnapshot(account, original); err != nil {
		return err
	}
	base := a.client.base + "/accounts/" + account.ID
	createdResources := false
	for i := range report.ResourceGroups {
		plan := &report.ResourceGroups[i]
		if plan.Status != "create" {
			continue
		}
		envelope, err := a.client.requestJSON(a.ctx, http.MethodPost, base+"/iam/resource_groups", plan.Resource)
		if err != nil {
			plan.Status = "unknown"
			return a.userMutationFailure(o, report, failf("Resource group creation failed for member %s; inspect resource groups before retrying: %v", original.ID, err))
		}
		created, err := envelopeResultMap(envelope)
		if err != nil || !isHexID(stringValue(created["id"])) || userResourceKey(created) != userResourceKey(plan.Resource) {
			plan.Status = "unknown"
			return a.userMutationFailure(o, report, failf("Cloudflare returned an invalid new resource group for member %s; inspect resource groups before retrying.", original.ID))
		}
		// Policy entries share the resource object so the new ID is reflected in
		// the pending payload and report without replacing any existing scope.
		plan.Resource["id"] = stringValue(created["id"])
		plan.Status = "created"
		createdResources = true
	}
	if report.PolicyStatus == "planned" {
		// Resource creation may take time. Recheck once more immediately before
		// replacing the member's policies, while preserving current membership.
		if createdResources {
			if err := a.userCheckSnapshot(account, original); err != nil {
				return a.userMutationFailure(o, report, err)
			}
		}
		body, err := userUpdateBody(report.Member)
		if err != nil {
			return a.userMutationFailure(o, report, err)
		}
		_, err = a.client.requestJSON(a.ctx, http.MethodPut, base+"/members/"+original.ID, body)
		if err != nil {
			report.PolicyStatus = "unknown"
			return a.userMutationFailure(o, report, failf("Permission update for member %s failed; inspect current access before retrying: %v", original.ID, err))
		}
		report.PolicyStatus = "applied"
	}
	for i := range report.GroupChanges {
		change := &report.GroupChanges[i]
		endpoint := base + "/iam/user_groups/" + change.ID + "/members"
		method := http.MethodPost
		var body any = []map[string]string{{"id": original.ID}}
		if change.Action == "remove" {
			method, body = http.MethodDelete, nil
			endpoint += "/" + original.ID
		}
		_, err := a.client.requestJSON(a.ctx, method, endpoint, body)
		if err != nil {
			change.Status = "unknown"
			return a.userMutationFailure(o, report, failf("Member %s group %s %s failed; inspect current membership before retrying: %v", original.ID, change.ID, change.Action, err))
		}
		change.Status = "applied"
	}
	actual, err := a.loadUserAccess(account, original.Email)
	if err != nil {
		return a.userMutationFailure(o, report, failf("Updates for member %s were submitted but verification failed: %v", original.ID, err))
	}
	wanted, err := userMemberAccessKey(report.Member)
	if err != nil {
		return a.userMutationFailure(o, report, err)
	}
	got, err := userMemberAccessKey(actual)
	if err != nil || got != wanted {
		return a.userMutationFailure(o, report, failf("Member %s access differs from the requested result; inspect current permissions before retrying.", original.ID))
	}
	report.Member = actual
	report.Stage = "complete"
	return a.writeUserMutationReport(a.out, report, o.jsonOutput)
}

func (a *App) userCheckSnapshot(account accountRef, original userAccessMember) error {
	latest, err := a.loadUserAccess(account, original.Email)
	if err != nil {
		return err
	}
	before, err := userMemberAccessKey(original)
	if err != nil {
		return err
	}
	after, err := userMemberAccessKey(latest)
	if err != nil {
		return err
	}
	if before != after {
		return failf("Member %s access changed while planning; rerun to review current permissions.", original.ID)
	}
	return nil
}

func userUpdateBody(member userAccessMember) (map[string]any, error) {
	if len(member.Roles) > 0 {
		if len(member.Policies) > 0 {
			return nil, failf("Cloudflare cannot update legacy roles and permission policies in the same request.")
		}
		roles, err := userReferenceIDs(member.Roles)
		if err != nil {
			return nil, err
		}
		return map[string]any{"roles": roles}, nil
	}
	policies := []map[string]any{}
	for _, policy := range member.Policies {
		payload, err := userPolicyPayload(policy)
		if err != nil {
			return nil, err
		}
		policies = append(policies, payload)
	}
	return map[string]any{"policies": policies}, nil
}

func (a *App) userMutationFailure(o userAccessOptions, report userMutationReport, err error) error {
	report.Stage, report.Error = "partial", err.Error()
	if writeErr := a.writeUserMutationReport(a.out, report, o.jsonOutput); writeErr != nil {
		return fmt.Errorf("%v; writing report failed: %w", err, writeErr)
	}
	return err
}

func (a *App) writeUserMutationReport(w io.Writer, report userMutationReport, jsonOutput bool) error {
	if jsonOutput {
		return writeJSON(w, report, true)
	}
	if _, err := fmt.Fprintf(w, "Account %s\nMode %s\nStage %s\nDirect permission update %s\n", report.AccountID, report.Mode, report.Stage, report.PolicyStatus); err != nil {
		return err
	}
	if report.SourceEmail != "" {
		fmt.Fprintf(w, "Copy from %s\n", report.SourceEmail)
	}
	if report.DryRun {
		fmt.Fprintln(w, "Dry run")
	}
	if err := a.writeUserAccessMember(w, report.Member); err != nil {
		return err
	}
	for _, resource := range report.ResourceGroups {
		fmt.Fprintf(w, "Resource group %s (%s) — %s\n", stringValue(resource.Resource["name"]), stringValue(resource.Resource["id"]), resource.Status)
	}
	for _, change := range report.GroupChanges {
		fmt.Fprintf(w, "Group %s (%s) — %s, %s\n", change.Name, change.ID, change.Action, change.Status)
	}
	if report.Error != "" {
		_, err := fmt.Fprintln(w, report.Error)
		return err
	}
	return nil
}
