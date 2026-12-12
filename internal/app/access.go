package app

import (
	"bufio"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"text/tabwriter"
)

var accessIDPattern = regexp.MustCompile(`(?i)^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$`)

func accessValidID(value string) bool { return accessIDPattern.MatchString(value) || isHexID(value) }

type accessOptions struct {
	action, ref, account, file        string
	name, policyName, sessionDuration string
	hostnames, allowEmails            []string
	dryRun, json, yes                 bool
	wizard                            bool
}

func parseAccessOptions(args []string) (accessOptions, error) {
	var o accessOptions
	if len(args) == 0 {
		return o, failf("Use cf access --help for available commands.")
	}
	o.action = args[0]
	switch o.action {
	case "create":
		o.action = "add"
	case "ls":
		o.action = "list"
	case "show":
		o.action = "get"
	case "update":
		o.action = "set"
	case "del", "rm", "remove":
		o.action = "delete"
	}
	switch o.action {
	case "add", "list", "get", "set", "delete", "wizard":
	default:
		return o, failf("Unknown Access command %q; see cf access --help.", o.action)
	}
	var positional []string
	seen := map[string]bool{}
	for index := 1; index < len(args); index++ {
		arg := args[index]
		if arg == "--" {
			positional = append(positional, args[index+1:]...)
			break
		}
		if !strings.HasPrefix(arg, "-") {
			positional = append(positional, arg)
			continue
		}
		name, value, inline := strings.Cut(arg, "=")
		switch name {
		case "--account-id":
			name = "--account"
		case "-y":
			name = "--yes"
		case "-n":
			name = "--dry-run"
		case "--host":
			name = "--hostname"
		}
		if seen[name] && name != "--hostname" && name != "--allow-email" {
			return o, failf("%s was specified more than once.", name)
		}
		seen[name] = true
		switch name {
		case "--json", "--dry-run", "--yes":
			if inline {
				return o, failf("%s does not take a value.", name)
			}
			switch name {
			case "--json":
				o.json = true
			case "--dry-run":
				o.dryRun = true
			case "--yes":
				o.yes = true
			}
			continue
		case "--account", "--file", "--name", "--hostname", "--allow-email", "--policy-name", "--session-duration":
		default:
			return o, failf("Unknown Access option %q.", arg)
		}
		if !inline {
			index++
			if index >= len(args) || strings.HasPrefix(args[index], "-") && args[index] != "-" {
				return o, failf("%s requires a value.", name)
			}
			value = args[index]
		}
		if !accessValidText(value) {
			return o, failf("%s requires a non-empty, single-line value.", name)
		}
		switch name {
		case "--account":
			o.account = value
		case "--file":
			o.file = value
		case "--name":
			o.name = value
		case "--hostname":
			o.hostnames = append(o.hostnames, value)
		case "--allow-email":
			o.allowEmails = append(o.allowEmails, value)
		case "--policy-name":
			o.policyName = value
		case "--session-duration":
			o.sessionDuration = value
		}
	}
	if o.action == "add" && len(positional) == 1 {
		if o.name != "" {
			return o, failf("Specify the Access application name either as an argument or with --name, not both.")
		}
		o.name, positional = positional[0], nil
	}
	want := 0
	if o.action == "get" || o.action == "set" || o.action == "delete" {
		want = 1
	}
	if len(positional) != want || want == 1 && !accessValidText(positional[0]) {
		return o, failf("Incorrect arguments for cf access %s; see --help.", o.action)
	}
	if want == 1 {
		o.ref = positional[0]
	}
	writeDefinition := o.action == "add" || o.action == "set"
	hasFlags := o.name != "" || len(o.hostnames) > 0 || len(o.allowEmails) > 0 || o.policyName != "" || o.sessionDuration != ""
	if o.file != "" && hasFlags {
		return o, failf("Use either --file or application definition flags, not both.")
	}
	if writeDefinition && o.file == "" && (len(o.hostnames) == 0 || len(o.allowEmails) == 0 || o.action == "add" && !accessValidText(o.name)) {
		return o, failf("cf access %s requires --file <path|-> or a name, --hostname, and --allow-email; see --help.", o.action)
	}
	if !writeDefinition && o.file != "" {
		return o, failf("--file applies only to cf access add and set.")
	}
	if !writeDefinition && hasFlags {
		return o, failf("Application definition flags apply only to cf access add and set.")
	}
	if o.dryRun && (o.action == "list" || o.action == "get") {
		return o, failf("--dry-run applies only to cf access add, set, and delete.")
	}
	if o.yes && o.action != "delete" {
		return o, failf("--yes applies only to cf access delete.")
	}
	return o, nil
}

func (a *App) runAccess(args []string) error {
	if len(args) == 0 {
		_, err := io.WriteString(a.out, renderCommandHelp("access", helpCommandName))
		return err
	}
	o, err := parseAccessOptions(args)
	if err != nil {
		return err
	}
	if o.action == "wizard" {
		o, err = a.readAccessWizard(o)
		if err != nil {
			return err
		}
	}
	var definition accessDefinition
	if o.action == "add" || o.action == "set" {
		if o.file != "" {
			definition, err = readAccessDefinition(o.file, a.in)
		} else {
			input := o
			if input.name == "" {
				input.name = input.ref
			}
			definition, err = buildAccessFlagDefinition(input)
		}
		if err != nil {
			return err
		}
	}
	account, err := a.resolveAccount(a.ctx, o.account)
	if err != nil {
		return err
	}
	base := fmt.Sprintf("%s/accounts/%s/access", a.client.base, account.ID)
	if o.action == "list" {
		items, err := a.fetchAccessApplications(base, false)
		if err != nil {
			return err
		}
		if o.json {
			return writeJSON(a.out, items, true)
		}
		writer := tabwriter.NewWriter(a.out, 0, 4, 2, ' ', 0)
		fmt.Fprintln(writer, "ID\tNAME\tDOMAIN")
		for _, item := range items {
			fmt.Fprintf(writer, "%s\t%s\t%s\n", item["id"], accessDisplayName(item), stringValue(item["domain"]))
		}
		return writer.Flush()
	}
	var existing map[string]any
	if o.action == "add" {
		items, err := a.fetchAccessApplications(base, true)
		if err != nil {
			return err
		}
		for _, item := range items {
			if item["name"] == definition.body["name"] {
				return failf("An Access application named %q already exists (id=%s); use cf access set with its ID.", item["name"], item["id"])
			}
		}
	} else {
		existing, err = a.resolveAccessApplication(base, o.ref)
		if err != nil {
			return err
		}
	}
	if o.action == "get" {
		return writeJSON(a.out, existing, true)
	}
	if existing != nil && !accessPublicApplication(existing) {
		return failf("cf access %s supports only self_hosted applications with public destinations.", o.action)
	}
	if o.action == "delete" {
		return a.deleteAccessApplication(base, existing, account.ID, o)
	}
	if o.action == "set" && o.file == "" && o.name == "" {
		if !accessValidText(existing["name"]) {
			return failf("This Access application has no usable name. Supply --name to set one.")
		}
		definition.body["name"] = existing["name"]
	}
	return a.writeAccessApplication(base, account.ID, existing, definition, o)
}

func accessDisplayName(item map[string]any) string {
	if !accessValidText(item["name"]) {
		return "(unnamed)"
	}
	return item["name"].(string)
}

func accessPublicApplication(item map[string]any) bool {
	if item["type"] != "self_hosted" {
		return false
	}
	// Private networks and Worker applications can also be self_hosted.
	// An explicit destination list takes precedence over legacy public domains.
	destinations, ok := item["destinations"].([]any)
	if !ok && item["destinations"] != nil {
		return false
	}
	if len(destinations) == 0 {
		legacy, _ := item["self_hosted_domains"].([]any)
		return accessValidText(item["domain"]) || len(legacy) > 0 && accessValidText(legacy[0])
	}
	for _, raw := range destinations {
		destination, ok := raw.(map[string]any)
		if !ok || destination["type"] != "public" || !accessValidText(destination["uri"]) {
			return false
		}
	}
	return true
}

func (a *App) fetchAccessApplications(base string, requireTotals bool) ([]map[string]any, error) {
	const pageSize = 100
	items := []map[string]any{}
	seen := map[string]bool{}
	var previous map[string]any
	effectiveSize := pageSize
	totalPages := 0
	for page := 1; ; page++ {
		endpoint := fmt.Sprintf("%s/apps?per_page=%d&page=%d", base, pageSize, page)
		envelope, err := a.client.requestJSON(a.ctx, http.MethodGet, endpoint, nil)
		if err != nil {
			return nil, err
		}
		rows, err := envelopeResultArray(envelope)
		if err != nil {
			return nil, err
		}
		info, _ := envelope["result_info"].(map[string]any)
		// When only the total count is supplied, a server-side page cap
		// can make even the first page shorter than requested.
		if page == 1 && info["total_count"] != nil && info["total_pages"] == nil && info["per_page"] == nil && len(rows) > 0 {
			effectiveSize = min(pageSize, len(rows))
		}
		totalPages, err = lookupPages(envelope, page, totalPages, len(items)+len(rows), len(rows), effectiveSize)
		if err != nil {
			return nil, failf("Invalid Access application pagination. %v", err)
		}
		if requireTotals && info["total_count"] == nil && info["total_pages"] == nil {
			return nil, failf("Cloudflare omitted Access application totals. Cannot verify whether the name is unique.")
		}
		if totalPages > 10000 {
			return nil, failf("Cloudflare returned an incomplete Access application listing.")
		}
		if raw, present := info["count"]; present {
			if count, ok := parseJSONNumber(raw); !ok || count != float64(len(rows)) {
				return nil, failf("Cloudflare returned an inconsistent Access application count.")
			}
		}
		for _, key := range []string{"page", "per_page", "total_count", "total_pages"} {
			if raw, present := info[key]; present && raw == nil {
				return nil, failf("Cloudflare returned invalid Access pagination metadata.")
			}
			if key != "page" && page > 1 && !jsonEqual(previous[key], info[key]) {
				return nil, failf("Cloudflare changed Access pagination metadata during the request.")
			}
		}
		previous = info
		for _, raw := range rows {
			item, _ := raw.(map[string]any)
			id, _ := item["id"].(string)
			if !accessValidID(id) {
				return nil, failf("Cloudflare returned an incomplete Access application.")
			}
			key := strings.ToLower(id)
			if seen[key] {
				return nil, failf("Cloudflare repeated an Access application ID across listing pages.")
			}
			seen[key] = true
			items = append(items, item)
		}
		if page == totalPages {
			return items, nil
		}
	}
}

func (a *App) resolveAccessApplication(base, ref string) (map[string]any, error) {
	id := ref
	if !accessValidID(id) {
		items, err := a.fetchAccessApplications(base, true)
		if err != nil {
			return nil, err
		}
		var matches []string
		for _, item := range items {
			if item["name"] == ref {
				matches = append(matches, stringValue(item["id"]))
			}
		}
		if len(matches) != 1 {
			return nil, failf("Expected one Access application named %q, found %d; use an application ID.", ref, len(matches))
		}
		id = matches[0]
	}
	envelope, err := a.client.requestJSON(a.ctx, http.MethodGet, base+"/apps/"+id, nil)
	if err != nil {
		return nil, err
	}
	item, err := envelopeResultMap(envelope)
	if err != nil || item["id"] != id || ref != id && item["name"] != ref {
		return nil, failf("Cloudflare returned an unexpected Access application.")
	}
	return item, nil
}

type accessPlanRequest struct {
	Method string         `json:"method"`
	URL    string         `json:"url"`
	Body   map[string]any `json:"body,omitempty"`
}

type accessPlan struct {
	AccountID string              `json:"account_id"`
	Requests  []accessPlanRequest `json:"requests"`
}

func (a *App) writeAccessApplication(base, accountID string, existing map[string]any, definition accessDefinition, o accessOptions) error {
	plan := accessPlan{AccountID: accountID}
	refs := make([]map[string]any, 0, len(definition.policies))
	for _, policy := range definition.policies {
		id := policy.id
		if id != "" {
			envelope, err := a.client.requestJSON(a.ctx, http.MethodGet, base+"/policies/"+id, nil)
			if err != nil {
				return err
			}
			item, err := envelopeResultMap(envelope)
			if err != nil || stringValue(item["id"]) != id || item["reusable"] == false {
				return failf("Cloudflare returned an unexpected reusable Access policy for %s.", id)
			}
		} else {
			plan.Requests = append(plan.Requests, accessPlanRequest{Method: http.MethodPost, URL: base + "/policies", Body: policy.body})
			id = fmt.Sprintf("$new-policy-%d", len(plan.Requests))
		}
		refs = append(refs, map[string]any{"id": id, "precedence": policy.precedence})
	}
	definition.body["policies"] = refs
	method, endpoint, prefix := http.MethodPost, base+"/apps", "created"
	if existing != nil {
		method, endpoint, prefix = http.MethodPut, endpoint+"/"+stringValue(existing["id"]), "updated"
	}
	plan.Requests = append(plan.Requests, accessPlanRequest{Method: method, URL: endpoint, Body: definition.body})
	if o.dryRun {
		return writeJSON(a.out, plan, true)
	}
	if o.wizard {
		duration := o.sessionDuration
		if duration == "" {
			duration = "Cloudflare default"
		}
		fmt.Fprintf(a.err, "\nApplication: %s\nAccount: %s\nPublic hostnames: %s\nAllowed emails: %s\nPolicy: %s\nSession duration: %s\nCreate this Access application and its reusable policy? [y/N] ", definition.body["name"], accountID, strings.Join(o.hostnames, ", "), strings.Join(o.allowEmails, ", "), o.policyName, duration)
		answer, err := bufio.NewReader(a.in).ReadString('\n')
		if err != nil {
			return failf("Confirmation input is unavailable; no Access changes were made.")
		}
		if answer = strings.ToLower(strings.TrimSpace(answer)); answer != "y" && answer != "yes" {
			return plainExitf(1, "Cancelled.")
		}
	}
	var created []string
	for index, operation := range plan.Requests[:len(plan.Requests)-1] {
		envelope, err := a.client.requestJSON(a.ctx, operation.Method, operation.URL, operation.Body)
		if err != nil {
			return accessWriteFailure(err, created)
		}
		policy, err := envelopeResultMap(envelope)
		id := stringValue(policy["id"])
		if accessValidID(id) {
			created = append(created, id)
		}
		if err != nil || !accessValidID(id) || policy["reusable"] == false {
			return accessWriteFailure(failf("Cloudflare returned an unexpected policy result; the write outcome is uncertain."), created)
		}
		placeholder := fmt.Sprintf("$new-policy-%d", index+1)
		for _, ref := range refs {
			if ref["id"] == placeholder {
				ref["id"] = id
			}
		}
	}
	envelope, err := a.client.requestJSON(a.ctx, method, endpoint, definition.body)
	if err != nil {
		return accessWriteFailure(err, created)
	}
	application, err := envelopeResultMap(envelope)
	if err != nil || !accessValidID(stringValue(application["id"])) || application["name"] != definition.body["name"] || application["type"] != "self_hosted" || existing != nil && application["id"] != existing["id"] {
		return accessWriteFailure(failf("Cloudflare returned an unexpected application result; the write outcome is uncertain."), created)
	}
	if o.json {
		return writeJSON(a.out, application, true)
	}
	a.println("%s Access application %s  id=%s  account=%s", prefix, application["name"], application["id"], accountID)
	return nil
}

func accessWriteFailure(err error, created []string) error {
	note := "Access writes are not automatically retried; inspect the account's applications and policies before retrying."
	if len(created) > 0 {
		note += " Reusable policies created by this operation: " + strings.Join(created, ", ") + ". They were not deleted because an application may reference them."
	}
	return fmt.Errorf("%w\n%s", err, note)
}

func (a *App) deleteAccessApplication(base string, application map[string]any, accountID string, o accessOptions) error {
	endpoint := base + "/apps/" + stringValue(application["id"])
	if o.dryRun {
		return writeJSON(a.out, accessPlan{AccountID: accountID, Requests: []accessPlanRequest{{Method: http.MethodDelete, URL: endpoint}}}, true)
	}
	if !o.yes {
		fmt.Fprintf(a.err, "Delete Access application %q (id=%s)? This removes its Access protection. [y/N] ", accessDisplayName(application), application["id"])
		answer, err := bufio.NewReader(a.in).ReadString('\n')
		if err != nil {
			return failf("Confirmation input is unavailable; rerun with --yes for non-interactive deletion.")
		}
		if answer = strings.ToLower(strings.TrimSpace(answer)); answer != "y" && answer != "yes" {
			return plainExitf(1, "Cancelled.")
		}
	}
	if _, err := a.client.requestJSON(a.ctx, http.MethodDelete, endpoint, nil); err != nil {
		return accessWriteFailure(err, nil)
	}
	if o.json {
		return writeJSON(a.out, map[string]any{"deleted": application["id"], "account_id": accountID}, true)
	}
	a.println("deleted Access application %s  id=%s", accessDisplayName(application), application["id"])
	return nil
}
