package app

import (
	"fmt"
	"io"
	"math"
	"net/http"
	"net/mail"
	"net/url"
	"strings"
)

type userCreateOptions struct {
	email, source, account        string
	dryRun, skipEmail, jsonOutput bool
}

type userGroupPlan struct {
	ID       string           `json:"id"`
	Name     string           `json:"name"`
	Policies []map[string]any `json:"policies"`
	Status   string           `json:"status"`
}

type userCreateReport struct {
	AccountID   string           `json:"account_id"`
	AccountName string           `json:"account_name"`
	Email       string           `json:"email"`
	SourceEmail string           `json:"source_email"`
	SourceID    string           `json:"source_member_id"`
	MemberID    string           `json:"member_id,omitempty"`
	DryRun      bool             `json:"dry_run"`
	SkipEmail   bool             `json:"skip_email"`
	Status      string           `json:"status"`
	Stage       string           `json:"stage"`
	Policies    []map[string]any `json:"policies"`
	Roles       []map[string]any `json:"roles,omitempty"`
	Groups      []userGroupPlan  `json:"groups"`
	Error       string           `json:"error,omitempty"`
}

func parseUserCreateOptions(args []string) (userCreateOptions, error) {
	var o userCreateOptions
	var positional []string
	seen := map[string]bool{}
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch arg {
		case "--":
			positional = append(positional, args[i+1:]...)
			i = len(args)
			continue
		case "--dry-run", "-n":
			o.dryRun = true
			continue
		case "--skip-email":
			o.skipEmail = true
			continue
		case "--json":
			o.jsonOutput = true
			continue
		}
		if !strings.HasPrefix(arg, "-") {
			positional = append(positional, arg)
			continue
		}
		name, value, inline := strings.Cut(arg, "=")
		if name == "--account-id" {
			name = "--account"
		}
		if name != "--account" && name != "--copy-permissions" {
			return o, failf("Unknown user create option: %s", arg)
		}
		if seen[name] {
			return o, failf("%s was specified more than once.", name)
		}
		seen[name] = true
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
		if name == "--account" {
			o.account = value
		} else {
			o.source = value
		}
	}
	if len(positional) != 1 || o.source == "" {
		return o, failf("Usage: cf user create <email> --copy-permissions <src-email> [--account <id|name>] [--dry-run] [--skip-email] [--json]")
	}
	o.email = strings.TrimSpace(positional[0])
	for _, email := range []string{o.email, o.source} {
		parsed, err := mail.ParseAddress(email)
		if err != nil || parsed.Address != email || len(email) > 90 {
			return o, failf("Invalid email address %q; supply a single email address.", email)
		}
	}
	if strings.EqualFold(o.email, o.source) {
		return o, failf("The new user and source user must have different email addresses.")
	}
	return o, nil
}

func (a *App) runUser(args []string) error {
	if len(args) == 0 {
		_, err := io.WriteString(a.out, userUsageText)
		return err
	}
	if args[0] != "create" {
		if len(args) == 1 && args[0] == "permissions" {
			_, err := io.WriteString(a.out, renderCommandHelp("user permissions", helpCommandName))
			return err
		}
		return a.runUserAccess(args)
	}
	o, err := parseUserCreateOptions(args[1:])
	if err != nil {
		return err
	}
	report, body, err := a.planUserCreate(o)
	if err != nil {
		return err
	}
	if o.dryRun {
		return a.writeUserCreateReport(a.out, report, o.jsonOutput)
	}
	if err := a.writeUserCreateReport(a.err, report, false); err != nil {
		return err
	}
	base := a.client.base + "/accounts/" + report.AccountID
	// POSTs deliberately use the client's zero-retry path. A lost response may
	// still have created a membership or sent an invitation.
	envelope, err := a.client.requestJSON(a.ctx, http.MethodPost, base+"/members", body)
	if err != nil {
		report.Stage = "unknown"
		report.Status = "unknown"
		return a.userCreateFailure(o, report, failf("Member creation failed; inspect membership for %s before retrying: %v", o.email, err))
	}
	member, err := envelopeResultMap(envelope)
	if err != nil || !isHexID(stringValue(member["id"])) {
		report.Stage = "unknown"
		report.Status = "unknown"
		return a.userCreateFailure(o, report, failf("Creation returned an invalid membership; inspect %s before retrying.", o.email))
	}
	report.MemberID = stringValue(member["id"])
	report.Stage = "partial"
	// Cloudflare may omit optional fields from the create response. Resolve
	// the new membership before reporting its status or assigning groups.
	if stringValue(member["status"]) == "" {
		envelope, err = a.client.requestJSON(a.ctx, http.MethodGet, base+"/members/"+report.MemberID, nil)
		if err == nil {
			member, err = envelopeResultMap(envelope)
		}
		if err != nil {
			report.Status = "unknown"
			return a.userCreateFailure(o, report, failf("Member %s was created but its details could not be verified: %v", report.MemberID, err))
		}
		if stringValue(member["id"]) != report.MemberID {
			report.Status = "unknown"
			return a.userCreateFailure(o, report, failf("Member %s was created but Cloudflare returned mismatched details.", report.MemberID))
		}
	}
	if email := userMemberEmail(member); email != "" && !strings.EqualFold(email, o.email) {
		return a.userCreateFailure(o, report, failf("Creation returned member %s with unexpected email %q; inspect the membership.", report.MemberID, email))
	}
	expectedStatus := report.Status
	report.Status = stringValue(member["status"])
	if report.Status != expectedStatus {
		return a.userCreateFailure(o, report, failf("Member %s returned status %q, expected %q; inspect the membership before assigning groups.", report.MemberID, report.Status, expectedStatus))
	}
	for i := range report.Groups {
		group := &report.Groups[i]
		endpoint := base + "/iam/user_groups/" + group.ID + "/members"
		envelope, err := a.client.requestJSON(a.ctx, http.MethodPost, endpoint, []map[string]string{{"id": report.MemberID}})
		if err == nil {
			var members []any
			members, err = envelopeResultArray(envelope)
			found := false
			for _, raw := range members {
				member, _ := raw.(map[string]any)
				found = found || stringValue(member["id"]) == report.MemberID
			}
			if err == nil && !found {
				err = failf("Cloudflare did not confirm the group membership.")
			}
		}
		if err != nil {
			group.Status = "failed"
			return a.userCreateFailure(o, report, failf("Member %s was created, but adding group %s (%s) failed: %v. Inspect that group before retrying its assignment; remaining groups are listed in the report.", report.MemberID, group.Name, group.ID, err))
		}
		group.Status = "added"
	}
	report.Stage = "complete"
	return a.writeUserCreateReport(a.out, report, o.jsonOutput)
}

func (a *App) userCreateFailure(o userCreateOptions, report userCreateReport, err error) error {
	report.Error = err.Error()
	if writeErr := a.writeUserCreateReport(a.out, report, o.jsonOutput); writeErr != nil {
		return fmt.Errorf("%v; writing the report failed: %w", err, writeErr)
	}
	return err
}

func (a *App) planUserCreate(o userCreateOptions) (userCreateReport, map[string]any, error) {
	report := userCreateReport{
		Email: o.email, SourceEmail: o.source, DryRun: o.dryRun, SkipEmail: o.skipEmail,
		Stage: "planned", Status: "pending", Policies: []map[string]any{}, Groups: []userGroupPlan{},
	}
	if o.skipEmail {
		report.Status = "accepted"
	}
	account, err := a.resolveAccount(a.ctx, o.account)
	if err != nil {
		return report, nil, err
	}
	report.AccountID, report.AccountName = account.ID, account.Name
	base := a.client.base + "/accounts/" + account.ID
	members, err := a.userList(base + "/members")
	if err != nil {
		return report, nil, err
	}
	for _, member := range members {
		email := userMemberEmail(member)
		if email == "" {
			return report, nil, failf("Cloudflare returned a member without an email; cannot check existing membership.")
		}
		if strings.EqualFold(email, o.email) {
			return report, nil, failf("User %s already has an account membership (%s, %s).", o.email, stringValue(member["id"]), stringValue(member["status"]))
		}
		if strings.EqualFold(email, o.source) {
			if report.SourceID != "" {
				return report, nil, failf("Multiple members match source email %s.", o.source)
			}
			report.SourceID = stringValue(member["id"])
		}
	}
	if report.SourceID == "" {
		return report, nil, failf("Source user %s was not found in account %s.", o.source, account.Name)
	}
	envelope, err := a.client.requestJSON(a.ctx, http.MethodGet, base+"/members/"+report.SourceID, nil)
	if err != nil {
		return report, nil, err
	}
	source, err := envelopeResultMap(envelope)
	if err != nil {
		return report, nil, err
	}
	if stringValue(source["id"]) != report.SourceID || !strings.EqualFold(userMemberEmail(source), o.source) {
		return report, nil, failf("Source member details did not match %s.", o.source)
	}
	report.Groups, err = a.userSourceGroups(base, report.SourceID)
	if err != nil {
		return report, nil, err
	}
	policies, err := userObjectArray(source["policies"])
	if err != nil {
		return report, nil, err
	}
	payloadPolicies := []map[string]any{}
	for _, policy := range userDirectPolicies(policies, report.Groups) {
		payload, err := userPolicyPayload(policy)
		if err != nil {
			return report, nil, err
		}
		report.Policies = append(report.Policies, policy)
		payloadPolicies = append(payloadPolicies, payload)
	}
	body := map[string]any{"email": o.email, "status": report.Status, "policies": payloadPolicies}
	// Older memberships can expose only legacy roles. The create endpoint
	// still accepts these IDs in its distinct roles request shape.
	if len(policies) == 0 {
		report.Roles, err = userObjectArray(source["roles"])
		if err != nil {
			return report, nil, err
		}
		if len(report.Roles) > 0 {
			ids, err := userReferenceIDs(report.Roles)
			if err != nil {
				return report, nil, err
			}
			roles := make([]string, len(ids))
			for i, id := range ids {
				roles[i] = id["id"]
			}
			delete(body, "policies")
			body["roles"] = roles
		}
	}
	if len(report.Policies) == 0 && len(report.Roles) == 0 && len(report.Groups) == 0 {
		return report, nil, failf("Source user %s has no permission policies, roles, or groups to copy.", o.source)
	}
	return report, body, nil
}

// Some member views include inherited policies. Match by policy identity,
// preserving independent direct assignments with the same permissions.
func userDirectPolicies(policies []map[string]any, groups []userGroupPlan) []map[string]any {
	inherited := map[string]bool{}
	for _, group := range groups {
		for _, policy := range group.Policies {
			if id := stringValue(policy["id"]); id != "" {
				inherited[id] = true
			}
		}
	}
	direct := []map[string]any{}
	for _, policy := range policies {
		if !inherited[stringValue(policy["id"])] {
			direct = append(direct, policy)
		}
	}
	return direct
}

func (a *App) userSourceGroups(base, memberID string) ([]userGroupPlan, error) {
	groups, err := a.userGroupsForMembers(base, []string{memberID})
	if err != nil {
		return nil, err
	}
	return groups[memberID], nil
}

// Read each group's membership and policies once for this set of members.
// The caller owns this snapshot; no data is retained across reads or writes.
func (a *App) userGroupsForMembers(base string, memberIDs []string) (map[string][]userGroupPlan, error) {
	result := make(map[string][]userGroupPlan, len(memberIDs))
	for _, id := range memberIDs {
		result[id] = []userGroupPlan{}
	}
	groups, err := a.userList(base + "/iam/user_groups")
	if err != nil {
		return nil, err
	}
	for _, group := range groups {
		id := stringValue(group["id"])
		endpoint := base + "/iam/user_groups/" + id
		members, err := a.userList(endpoint + "/members")
		if err != nil {
			return nil, err
		}
		matches := []string{}
		for _, member := range members {
			memberID := stringValue(member["id"])
			if _, wanted := result[memberID]; wanted {
				matches = append(matches, memberID)
			}
		}
		if len(matches) == 0 {
			continue
		}
		envelope, err := a.client.requestJSON(a.ctx, http.MethodGet, endpoint, nil)
		if err != nil {
			return nil, err
		}
		details, err := envelopeResultMap(envelope)
		if err != nil {
			return nil, err
		}
		if stringValue(details["id"]) != id {
			return nil, failf("Cloudflare returned mismatched user group details for %s.", id)
		}
		policies, err := userObjectArray(details["policies"])
		if err != nil {
			return nil, err
		}
		plan := userGroupPlan{ID: id, Name: stringValue(details["name"]), Policies: policies, Status: "planned"}
		for _, memberID := range matches {
			result[memberID] = append(result[memberID], plan)
		}
	}
	return result, nil
}

func userMemberEmail(member map[string]any) string {
	if email, ok := member["email"].(string); ok && email != "" {
		return email
	}
	user, _ := member["user"].(map[string]any)
	email, _ := user["email"].(string)
	return email
}

func userObjectArray(raw any) ([]map[string]any, error) {
	result := []map[string]any{}
	if raw == nil {
		return result, nil
	}
	items, ok := raw.([]any)
	if !ok {
		return nil, failf("Cloudflare returned an invalid permission array.")
	}
	for _, raw := range items {
		item, ok := raw.(map[string]any)
		if !ok {
			return nil, failf("Cloudflare returned an invalid permission entry.")
		}
		result = append(result, item)
	}
	return result, nil
}

func userReferenceIDs(items []map[string]any) ([]map[string]string, error) {
	ids := make([]map[string]string, 0, len(items))
	for _, item := range items {
		id, ok := item["id"].(string)
		if !ok || !isHexID(id) {
			return nil, failf("Cloudflare returned an invalid permission reference ID.")
		}
		ids = append(ids, map[string]string{"id": id})
	}
	return ids, nil
}

func userPolicyPayload(policy map[string]any) (map[string]any, error) {
	access, _ := policy["access"].(string)
	if access != "allow" && access != "deny" {
		return nil, failf("Cloudflare returned a policy with invalid access %q.", access)
	}
	payload := map[string]any{"access": access}
	for _, key := range []string{"permission_groups", "resource_groups"} {
		items, err := userObjectArray(policy[key])
		if err != nil {
			return nil, err
		}
		if len(items) == 0 {
			return nil, failf("Cloudflare returned a policy with empty %s.", key)
		}
		ids, err := userReferenceIDs(items)
		if err != nil {
			return nil, err
		}
		payload[key] = ids
	}
	return payload, nil
}

// Member and group endpoints use page pagination, sometimes with total_count
// and sometimes total_pages. If totals are absent, fetch through the last short
// page. Duplicate IDs and inconsistent metadata stop planning before any writes.
func (a *App) userList(endpoint string) ([]map[string]any, error) {
	items := []map[string]any{}
	seen := map[string]bool{}
	previousTotals := map[string]float64{}
	for page := 1; ; page++ {
		query := url.Values{"page": {fmt.Sprint(page)}, "per_page": {"50"}}
		envelope, err := a.client.requestJSON(a.ctx, http.MethodGet, endpoint+"?"+query.Encode(), nil)
		if err != nil {
			return nil, err
		}
		raw, err := envelopeResultArray(envelope)
		if err != nil {
			return nil, err
		}
		for _, value := range raw {
			item, ok := value.(map[string]any)
			id, idOK := item["id"].(string)
			if !ok || !idOK || !isHexID(id) || seen[id] {
				return nil, failf("Cloudflare returned an invalid or repeated member/group ID from %s.", endpoint)
			}
			seen[id] = true
			items = append(items, item)
		}
		info, ok := envelope["result_info"].(map[string]any)
		if envelope["result_info"] != nil && !ok {
			return nil, failf("Cloudflare returned invalid member/group pagination metadata.")
		}
		for key := range previousTotals {
			if info[key] == nil {
				return nil, failf("Cloudflare omitted member/group pagination totals on a later page.")
			}
		}
		for _, key := range []string{"page", "per_page", "total_count", "total_pages"} {
			if value := info[key]; value != nil {
				n, valid := parseJSONNumber(value)
				if !valid || n < 0 || math.IsInf(n, 0) || math.IsNaN(n) || math.Trunc(n) != n || key == "page" && n != float64(page) || key == "per_page" && n == 0 {
					return nil, failf("Cloudflare returned invalid member/group pagination %s.", key)
				}
				if key == "total_count" || key == "total_pages" {
					if previous, exists := previousTotals[key]; exists && previous != n {
						return nil, failf("Cloudflare member/group pagination changed while reading; rerun to obtain a complete list.")
					}
					previousTotals[key] = n
				}
			}
		}
		total, hasTotal := parseJSONNumber(info["total_count"])
		pages, hasPages := parseJSONNumber(info["total_pages"])
		if hasPages && (pages == 0 && len(items) != 0 || pages > 0 && float64(page) > pages) {
			return nil, failf("Cloudflare returned inconsistent member/group page counts.")
		}
		if hasTotal {
			if float64(len(items)) > total || len(raw) == 0 && float64(len(items)) < total {
				return nil, failf("Cloudflare returned an incomplete member/group list.")
			}
			if float64(len(items)) == total {
				if hasPages && float64(page) < pages {
					return nil, failf("Cloudflare returned inconsistent member/group totals.")
				}
				return items, nil
			}
			if hasPages && float64(page) >= pages {
				return nil, failf("Cloudflare returned an incomplete member/group list.")
			}
		} else if hasPages {
			if float64(page) >= pages {
				return items, nil
			}
			if len(raw) == 0 {
				return nil, failf("Cloudflare returned an incomplete member/group page.")
			}
		} else {
			pageSize := 50.0
			if size, ok := parseJSONNumber(info["per_page"]); ok {
				pageSize = size
			}
			if float64(len(raw)) < pageSize {
				return items, nil
			}
		}
	}
}

func (a *App) writeUserCreateReport(w io.Writer, report userCreateReport, jsonOutput bool) error {
	if jsonOutput {
		return writeJSON(w, report, true)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Account: %s (%s)\nUser: %s\nCopy permissions from: %s (%s)\nStage: %s\nMembership status: %s\n", report.AccountName, report.AccountID, report.Email, report.SourceEmail, report.SourceID, report.Stage, report.Status)
	if report.DryRun {
		b.WriteString("Dry run: preview only\n")
	}
	if report.SkipEmail {
		b.WriteString("Skip email: direct add requires an Enterprise account and an existing Cloudflare login.\n")
	}
	if report.MemberID != "" {
		fmt.Fprintf(&b, "Member ID: %s\n", report.MemberID)
	}
	fmt.Fprintf(&b, "Direct policies (%d):\n%s", len(report.Policies), indentedJSON(report.Policies))
	if len(report.Roles) > 0 {
		fmt.Fprintf(&b, "Legacy roles:\n%s", indentedJSON(report.Roles))
	}
	fmt.Fprintf(&b, "Groups (%d):\n", len(report.Groups))
	for _, group := range report.Groups {
		fmt.Fprintf(&b, "  %s (%s) [%s]\n%s", group.Name, group.ID, group.Status, indentedJSON(group.Policies))
	}
	if report.Error != "" {
		fmt.Fprintf(&b, "Error: %s\n", report.Error)
	}
	_, err := io.WriteString(w, b.String())
	return err
}
