package app

import (
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/mail"
	"sort"
	"strings"
	"text/tabwriter"
)

type userAccessOptions struct {
	command                            string
	positional                         []string
	account, scope                     string
	permissions, zones, resourceGroups []string
	dryRun, jsonOutput, replace        bool
}

type userAccessMember struct {
	ID       string           `json:"id"`
	Email    string           `json:"email"`
	Status   string           `json:"status"`
	Policies []map[string]any `json:"policies"`
	Roles    []map[string]any `json:"roles,omitempty"`
	Groups   []userGroupPlan  `json:"groups"`
	raw      map[string]any
}

func parseUserAccessOptions(args []string) (userAccessOptions, error) {
	o := userAccessOptions{command: args[0]}
	start := 1
	if args[0] == "permissions" {
		if len(args) < 2 {
			return o, failf("Use cf user permissions list, get, or add. See cf user permissions --help.")
		}
		o.command += " " + args[1]
		start++
	}
	counts := map[string]int{"list": 0, "get": 1, "compare": 2, "copy-permissions": 2, "permissions list": 0, "permissions get": 1, "permissions add": 1}
	expected, supported := counts[o.command]
	if !supported {
		return o, failf("Unknown user command %q; use cf user --help.", o.command)
	}
	seen := map[string]bool{}
	for i := start; i < len(args); i++ {
		arg := args[i]
		switch arg {
		case "--":
			o.positional = append(o.positional, args[i+1:]...)
			i = len(args)
			continue
		case "--json":
			o.jsonOutput = true
			continue
		case "--dry-run", "-n":
			o.dryRun = true
			continue
		case "--replace":
			o.replace = true
			continue
		}
		if !strings.HasPrefix(arg, "-") {
			o.positional = append(o.positional, strings.TrimSpace(arg))
			continue
		}
		name, value, inline := strings.Cut(arg, "=")
		if name == "--account-id" {
			name = "--account"
		}
		switch name {
		case "--account", "--scope", "--permission", "--zone", "--resource-group":
		default:
			return o, failf("Unknown user option %q.", arg)
		}
		if !inline {
			if i+1 >= len(args) || strings.HasPrefix(args[i+1], "-") {
				return o, failf("%s requires a value.", name)
			}
			i++
			value = args[i]
		}
		value = strings.TrimSpace(value)
		if value == "" {
			return o, failf("%s requires a non-empty value.", name)
		}
		if (name == "--account" || name == "--scope") && seen[name] {
			return o, failf("%s was specified more than once.", name)
		}
		seen[name] = true
		switch name {
		case "--account":
			o.account = value
		case "--scope":
			o.scope = value
		case "--permission":
			o.permissions = append(o.permissions, value)
		case "--zone":
			o.zones = append(o.zones, value)
		case "--resource-group":
			o.resourceGroups = append(o.resourceGroups, value)
		}
	}
	if len(o.positional) != expected && !(o.command == "permissions list" && len(o.positional) == 1) {
		return o, failf("Incorrect arguments for cf user %s; see --help.", o.command)
	}
	if o.dryRun && o.command != "copy-permissions" && o.command != "permissions add" {
		return o, failf("--dry-run applies to copy-permissions and permissions add.")
	}
	if o.replace && o.command != "copy-permissions" {
		return o, failf("--replace applies to copy-permissions.")
	}
	if o.command != "permissions add" && (o.scope != "" || len(o.permissions)+len(o.zones)+len(o.resourceGroups) > 0) {
		return o, failf("Permission and scope options apply to permissions add.")
	}
	if o.command == "permissions add" {
		scopes := 0
		for _, present := range []bool{o.scope != "", len(o.zones) > 0, len(o.resourceGroups) > 0} {
			if present {
				scopes++
			}
		}
		if len(o.permissions) == 0 || scopes != 1 || o.scope != "" && o.scope != "account" {
			return o, failf("Use --permission <name|id> and exactly one scope form: --scope account, --zone <name|id>, or --resource-group <id>.")
		}
		for _, id := range o.resourceGroups {
			if !isHexID(id) {
				return o, failf("Invalid resource-group ID %q.", id)
			}
		}
	}
	if o.command == "get" || o.command == "compare" || o.command == "copy-permissions" || o.command == "permissions add" {
		for _, email := range o.positional {
			address, err := mail.ParseAddress(email)
			if err != nil || address.Address != email || len(email) > 90 {
				return o, failf("Invalid email address %q.", email)
			}
		}
	}
	if o.command == "copy-permissions" && strings.EqualFold(o.positional[0], o.positional[1]) {
		return o, failf("Source and destination must have different email addresses.")
	}
	return o, nil
}

func (a *App) runUserAccess(args []string) error {
	o, err := parseUserAccessOptions(args)
	if err != nil {
		return err
	}
	if o.command == "copy-permissions" {
		return a.runUserCopy(o)
	}
	if o.command == "permissions add" {
		return a.runUserPermissionAdd(o)
	}
	account, err := a.resolveAccount(a.ctx, o.account)
	if err != nil {
		return err
	}
	switch o.command {
	case "list":
		members, err := a.userList(a.client.base + "/accounts/" + account.ID + "/members")
		if err != nil {
			return err
		}
		if o.jsonOutput {
			return writeJSON(a.out, map[string]any{"account_id": account.ID, "members": members}, true)
		}
		w := tabwriter.NewWriter(a.out, 0, 4, 2, ' ', 0)
		fmt.Fprintln(w, "EMAIL\tSTATUS\t2FA\tMEMBER ID")
		for _, member := range members {
			twoFactorStatus := "Unknown"
			user, _ := member["user"].(map[string]any)
			if enabled, known := user["two_factor_authentication_enabled"].(bool); known {
				twoFactorStatus = "Disabled"
				if enabled {
					twoFactorStatus = "Enabled"
				}
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", userMemberEmail(member), stringValue(member["status"]), twoFactorStatus, stringValue(member["id"]))
		}
		return w.Flush()
	case "get":
		member, err := a.loadUserAccess(account, o.positional[0])
		if err != nil {
			return err
		}
		if o.jsonOutput {
			return writeJSON(a.out, map[string]any{"account_id": account.ID, "member": member}, true)
		}
		return a.writeUserAccessMember(a.out, member)
	case "compare":
		return a.compareUserAccess(account, o)
	default:
		return a.showUserPermissions(account, o)
	}
}

func (a *App) loadUserAccess(account accountRef, email string) (userAccessMember, error) {
	members, err := a.loadUsersAccess(account, []string{email})
	if err != nil {
		return userAccessMember{}, err
	}
	return members[0], nil
}

// Share account and group reads only within this invocation. In particular,
// mutation snapshot checks and final verification always perform fresh reads.
func (a *App) loadUsersAccess(account accountRef, emails []string) ([]userAccessMember, error) {
	base := a.client.base + "/accounts/" + account.ID
	members, err := a.userList(base + "/members")
	if err != nil {
		return nil, err
	}
	result := make([]userAccessMember, len(emails))
	memberIDs := make([]string, len(emails))
	details := map[string]map[string]any{}
	for i, email := range emails {
		m := &result[i]
		*m = userAccessMember{Email: email, Policies: []map[string]any{}, Roles: []map[string]any{}, Groups: []userGroupPlan{}}
		for _, member := range members {
			if strings.EqualFold(userMemberEmail(member), email) {
				if m.ID != "" {
					return nil, failf("Multiple members match email %s.", email)
				}
				m.ID = stringValue(member["id"])
			}
		}
		if m.ID == "" {
			return nil, failf("User %s was not found in account %s.", email, account.Name)
		}
		m.raw = details[m.ID]
		if m.raw == nil {
			envelope, err := a.client.requestJSON(a.ctx, http.MethodGet, base+"/members/"+m.ID, nil)
			if err != nil {
				return nil, err
			}
			m.raw, err = envelopeResultMap(envelope)
			if err != nil {
				return nil, err
			}
			details[m.ID] = m.raw
		}
		if stringValue(m.raw["id"]) != m.ID || !strings.EqualFold(userMemberEmail(m.raw), email) {
			return nil, failf("Member details did not match %s.", email)
		}
		m.Email, m.Status = userMemberEmail(m.raw), stringValue(m.raw["status"])
		memberIDs[i] = m.ID
	}
	groups, err := a.userGroupsForMembers(base, memberIDs)
	if err != nil {
		return nil, err
	}
	for i := range result {
		m := &result[i]
		m.Groups = groups[m.ID]
		policies, err := userObjectArray(m.raw["policies"])
		if err != nil {
			return nil, err
		}
		m.Policies = userDirectPolicies(policies, m.Groups)
		for _, policy := range m.Policies {
			if _, err := userPolicyPayload(policy); err != nil {
				return nil, err
			}
		}
		if len(policies) == 0 {
			m.Roles, err = userObjectArray(m.raw["roles"])
			if err != nil {
				return nil, err
			}
		}
	}
	return result, nil
}

func (a *App) userPermissionCatalog(accountID string) ([]map[string]any, error) {
	return a.userList(a.client.base + "/accounts/" + accountID + "/iam/permission_groups")
}

func userFindPermission(catalog []map[string]any, hint string) (map[string]any, error) {
	var found map[string]any
	for _, permission := range catalog {
		if strings.EqualFold(stringValue(permission["id"]), hint) {
			return permission, nil
		}
		if strings.EqualFold(stringValue(permission["name"]), hint) {
			if found != nil {
				return nil, failf("Permission name %q is ambiguous; use its ID from cf user permissions list.", hint)
			}
			found = permission
		}
	}
	if found == nil {
		return nil, failf("Permission %q was not found; use cf user permissions list to search available permissions.", hint)
	}
	return found, nil
}

func (a *App) showUserPermissions(account accountRef, o userAccessOptions) error {
	catalog, err := a.userPermissionCatalog(account.ID)
	if err != nil {
		return err
	}
	if o.command == "permissions get" {
		permission, err := userFindPermission(catalog, o.positional[0])
		if err != nil {
			return err
		}
		envelope, err := a.client.requestJSON(a.ctx, http.MethodGet, a.client.base+"/accounts/"+account.ID+"/iam/permission_groups/"+stringValue(permission["id"]), nil)
		if err != nil {
			return err
		}
		details, err := envelopeResultMap(envelope)
		if err != nil {
			return err
		}
		if stringValue(details["id"]) != stringValue(permission["id"]) {
			return failf("Cloudflare returned mismatched permission details.")
		}
		catalog = []map[string]any{details}
	} else if len(o.positional) > 0 {
		filtered := []map[string]any{}
		query := strings.ToLower(o.positional[0])
		for _, permission := range catalog {
			meta, _ := permission["meta"].(map[string]any)
			text := stringValue(permission["id"]) + " " + stringValue(permission["name"]) + " " + stringValue(meta["description"])
			if strings.Contains(strings.ToLower(text), query) {
				filtered = append(filtered, permission)
			}
		}
		catalog = filtered
	}
	if o.jsonOutput {
		return writeJSON(a.out, map[string]any{"account_id": account.ID, "permissions": catalog}, true)
	}
	var b strings.Builder
	for _, permission := range catalog {
		meta, _ := permission["meta"].(map[string]any)
		fmt.Fprintf(&b, "%s (%s)\n  %s\n  Scopes: %s\n", stringValue(permission["name"]), stringValue(permission["id"]), userPermissionDescription(permission), stringValue(meta["scopes"]))
		if deprecated := stringValue(meta["deprecated"]); deprecated != "" && deprecated != "false" {
			fmt.Fprintf(&b, "  Deprecated: %s\n", deprecated)
		}
	}
	if len(catalog) == 0 {
		b.WriteString("No matching permissions.\n")
	}
	_, err = io.WriteString(a.out, b.String())
	return err
}

func userPermissionDescription(permission map[string]any) string {
	meta, _ := permission["meta"].(map[string]any)
	description := stringValue(meta["description"])
	if description == "" {
		description = stringValue(permission["description"])
	}
	if strings.TrimSpace(description) == "" {
		return "Cloudflare supplied no description."
	}
	return strings.Join(strings.Fields(description), " ")
}

// Treat scope object order as irrelevant. Permission comparisons use scope
// contents, since separate resource groups may describe the same resources.
func userCanonicalValue(value any) any {
	switch v := value.(type) {
	case []any:
		items := make([]any, len(v))
		for i, item := range v {
			items[i] = userCanonicalValue(item)
		}
		sort.Slice(items, func(i, j int) bool { return jsonString(items[i]) < jsonString(items[j]) })
		return items
	case map[string]any:
		result := map[string]any{}
		for key, item := range v {
			result[key] = userCanonicalValue(item)
		}
		return result
	default:
		return value
	}
}

func userResourceKey(resource map[string]any) string {
	if scope, ok := resource["scope"].(map[string]any); ok && len(scope) > 0 {
		return jsonString(userCanonicalValue(scope))
	}
	return "id:" + stringValue(resource["id"])
}

// Each scope object is an assigned resource. Comparing the individual objects
// keeps equivalent assignments equal when Cloudflare groups them differently.
func userResourceGrantParts(resource map[string]any) []map[string]any {
	scope, _ := resource["scope"].(map[string]any)
	objects, _ := scope["objects"].([]any)
	if len(objects) < 2 {
		return []map[string]any{resource}
	}
	parts := make([]map[string]any, 0, len(objects))
	for _, object := range objects {
		part := maps.Clone(resource)
		partScope := maps.Clone(scope)
		partScope["objects"] = []any{object}
		part["scope"] = partScope
		parts = append(parts, part)
	}
	return parts
}

type userGrant struct {
	Access          string   `json:"access"`
	PermissionID    string   `json:"permission_id"`
	Name            string   `json:"name"`
	Description     string   `json:"description"`
	Scope           any      `json:"scope"`
	ResourceGroupID string   `json:"resource_group_id"`
	Sources         []string `json:"sources"`
}

func userMemberGrants(m userAccessMember) (map[string]userGrant, error) {
	grants := map[string]userGrant{}
	addPolicies := func(policies []map[string]any, source string) error {
		for _, policy := range policies {
			access := stringValue(policy["access"])
			permissions, err := userObjectArray(policy["permission_groups"])
			if err != nil || len(permissions) == 0 || access != "allow" && access != "deny" {
				return failf("Cloudflare returned an invalid permission policy.")
			}
			if _, err := userReferenceIDs(permissions); err != nil {
				return err
			}
			resources, err := userObjectArray(policy["resource_groups"])
			if err != nil || len(resources) == 0 {
				return failf("Cloudflare returned an invalid policy resource list.")
			}
			for _, resource := range resources {
				if id := stringValue(resource["id"]); id != "" {
					if !isHexID(id) {
						return failf("Cloudflare returned an invalid resource group ID.")
					}
					continue
				}
				// A preview can contain a resource group that will be created.
				// Actual member updates still require IDs in userPolicyPayload.
				scope, _ := resource["scope"].(map[string]any)
				objects, err := userObjectArray(scope["objects"])
				if err != nil || len(objects) == 0 || stringValue(scope["key"]) == "" {
					return failf("A planned resource group requires a complete scope.")
				}
				for _, object := range objects {
					if stringValue(object["key"]) == "" {
						return failf("A planned resource group contains an empty scope object.")
					}
				}
			}
			for _, permission := range permissions {
				for _, resource := range resources {
					for _, resource := range userResourceGrantParts(resource) {
						key := jsonString([]any{policy["access"], permission["id"], userResourceKey(resource)})
						grant, exists := grants[key]
						if !exists {
							grant = userGrant{Access: stringValue(policy["access"]), PermissionID: stringValue(permission["id"]), Name: stringValue(permission["name"]), Description: userPermissionDescription(permission), Scope: resource["scope"], ResourceGroupID: stringValue(resource["id"]), Sources: []string{}}
						}
						if !containsString(grant.Sources, source) {
							grant.Sources = append(grant.Sources, source)
						}
						grants[key] = grant
					}
				}
			}
		}
		return nil
	}
	if err := addPolicies(m.Policies, "direct"); err != nil {
		return nil, err
	}
	for _, group := range m.Groups {
		if err := addPolicies(group.Policies, "group "+group.Name+" ("+group.ID+")"); err != nil {
			return nil, err
		}
	}
	for _, role := range m.Roles {
		id := stringValue(role["id"])
		if !isHexID(id) {
			return nil, failf("Cloudflare returned an invalid legacy role ID.")
		}
		grants["legacy:"+id] = userGrant{Access: "allow", PermissionID: id, Name: stringValue(role["name"]), Description: userPermissionDescription(role), Scope: "Legacy account role", Sources: []string{"direct legacy role"}}
	}
	return grants, nil
}

func (a *App) writeUserAccessMember(w io.Writer, m userAccessMember) error {
	grants, err := userMemberGrants(m)
	if err != nil {
		return err
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s (%s) [%s]\n", m.Email, m.ID, m.Status)
	fmt.Fprintf(&b, "Direct policies: %d\nGroups: %d\n", len(m.Policies), len(m.Groups))
	for _, group := range m.Groups {
		fmt.Fprintf(&b, "  Group %s (%s)\n", group.Name, group.ID)
	}
	for _, key := range userGrantKeys(grants) {
		writeUserGrant(&b, grants[key])
	}
	_, err = io.WriteString(w, b.String())
	return err
}

func userGrantKeys(grants map[string]userGrant) []string {
	keys := make([]string, 0, len(grants))
	for key := range grants {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

func writeUserGrant(w io.Writer, grant userGrant) {
	fmt.Fprintf(w, "  %s %s (%s)\n    %s\n    Scope: %s\n    Via: %s\n", grant.Access, grant.Name, grant.PermissionID, grant.Description, jsonString(grant.Scope), strings.Join(grant.Sources, ", "))
	if grant.Scope == nil {
		fmt.Fprintf(w, "    Resource group: %s\n", grant.ResourceGroupID)
	}
}

type userCompareReport struct {
	AccountID         string                      `json:"account_id"`
	Left              userAccessMember            `json:"left"`
	Right             userAccessMember            `json:"right"`
	Common            []userGrant                 `json:"common"`
	OnlyLeft          []userGrant                 `json:"only_left"`
	OnlyRight         []userGrant                 `json:"only_right"`
	GroupsOnlyLeft    []userGroupPlan             `json:"groups_only_left"`
	GroupsOnlyRight   []userGroupPlan             `json:"groups_only_right"`
	SameAssignments   bool                        `json:"same_assignments"`
	SourceDifferences []userGrantSourceDifference `json:"source_differences"`
}

type userGrantSourceDifference struct {
	Grant        userGrant `json:"grant"`
	LeftSources  []string  `json:"left_sources"`
	RightSources []string  `json:"right_sources"`
}

func (a *App) compareUserAccess(account accountRef, o userAccessOptions) error {
	report := userCompareReport{AccountID: account.ID, Common: []userGrant{}, OnlyLeft: []userGrant{}, OnlyRight: []userGrant{}, GroupsOnlyLeft: []userGroupPlan{}, GroupsOnlyRight: []userGroupPlan{}, SourceDifferences: []userGrantSourceDifference{}}
	members, err := a.loadUsersAccess(account, o.positional)
	if err != nil {
		return err
	}
	report.Left, report.Right = members[0], members[1]
	left, err := userMemberGrants(report.Left)
	if err != nil {
		return err
	}
	right, err := userMemberGrants(report.Right)
	if err != nil {
		return err
	}
	for _, key := range userGrantKeys(left) {
		if other, exists := right[key]; exists {
			report.Common = append(report.Common, left[key])
			leftSources := append([]string{}, left[key].Sources...)
			rightSources := append([]string{}, other.Sources...)
			sort.Strings(leftSources)
			sort.Strings(rightSources)
			if !jsonEqual(leftSources, rightSources) {
				report.SourceDifferences = append(report.SourceDifferences, userGrantSourceDifference{Grant: left[key], LeftSources: leftSources, RightSources: rightSources})
			}
		} else {
			report.OnlyLeft = append(report.OnlyLeft, left[key])
		}
	}
	for _, key := range userGrantKeys(right) {
		if _, exists := left[key]; !exists {
			report.OnlyRight = append(report.OnlyRight, right[key])
		}
	}
	leftIDs, rightIDs := map[string]bool{}, map[string]bool{}
	for _, group := range report.Left.Groups {
		leftIDs[group.ID] = true
	}
	for _, group := range report.Right.Groups {
		rightIDs[group.ID] = true
		if !leftIDs[group.ID] {
			report.GroupsOnlyRight = append(report.GroupsOnlyRight, group)
		}
	}
	for _, group := range report.Left.Groups {
		if !rightIDs[group.ID] {
			report.GroupsOnlyLeft = append(report.GroupsOnlyLeft, group)
		}
	}
	report.SameAssignments = len(report.OnlyLeft)+len(report.OnlyRight)+len(report.GroupsOnlyLeft)+len(report.GroupsOnlyRight)+len(report.SourceDifferences) == 0
	if o.jsonOutput {
		return writeJSON(a.out, report, true)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Compare %s and %s\nShared permission/scope assignments: %d\n", report.Left.Email, report.Right.Email, len(report.Common))
	for i, side := range []userAccessMember{report.Left, report.Right} {
		grants := report.OnlyLeft
		groups := report.GroupsOnlyLeft
		if i == 1 {
			grants, groups = report.OnlyRight, report.GroupsOnlyRight
		}
		fmt.Fprintf(&b, "Only %s (%d assignments)\n", side.Email, len(grants))
		for _, grant := range grants {
			writeUserGrant(&b, grant)
		}
		for _, group := range groups {
			fmt.Fprintf(&b, "  Group %s (%s)\n", group.Name, group.ID)
		}
	}
	if len(report.SourceDifferences) > 0 {
		b.WriteString("Different assignment sources\n")
		for _, difference := range report.SourceDifferences {
			writeUserGrant(&b, difference.Grant)
			fmt.Fprintf(&b, "    %s via %s\n    %s via %s\n", report.Left.Email, strings.Join(difference.LeftSources, ", "), report.Right.Email, strings.Join(difference.RightSources, ", "))
		}
	}
	b.WriteString("Comparison uses assigned permissions and scopes. Cloudflare evaluates wildcard containment and deny precedence.\n")
	_, err = io.WriteString(a.out, b.String())
	return err
}
