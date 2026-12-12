package app

import (
	"bufio"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
)

const (
	wafManagedPhase = "http_request_firewall_managed"
	wafCloudflareID = "efb7b8c949ac4650a09736fc376e9aee"
	wafOWASPID      = "4814384a9e5d4991b9815dcfc25d2f1f"
)

type wafOptions struct {
	account, rulesetID      string
	ruleIDs, excludes       []string
	dryRun, yes, jsonOutput bool
}

type wafRequest struct {
	Method string         `json:"method"`
	Path   string         `json:"path"`
	Body   map[string]any `json:"body"`
}

type wafZonePlan struct {
	ID         string         `json:"id"`
	Name       string         `json:"name"`
	Status     string         `json:"status"`
	Change     string         `json:"change,omitempty"`
	Note       string         `json:"note,omitempty"`
	Error      string         `json:"error,omitempty"`
	Request    *wafRequest    `json:"request,omitempty"`
	Deployment map[string]any `json:"deployment,omitempty"`

	snapshot map[string]any
	desired  map[string]any
}

type wafReport struct {
	AccountID   string        `json:"account_id"`
	AccountName string        `json:"account_name"`
	RulesetID   string        `json:"ruleset_id"`
	RuleIDs     []string      `json:"rule_ids,omitempty"`
	DryRun      bool          `json:"dry_run"`
	Stage       string        `json:"stage"`
	Scope       string        `json:"scope,omitempty"`
	Zones       []wafZonePlan `json:"zones"`
}

func parseWAFOptions(args []string) (wafOptions, error) {
	var o wafOptions
	var positional []string
	accountSeen := false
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
		case "--yes", "-y":
			o.yes = true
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
		if name != "--account" && name != "--exclude" && name != "--rule" {
			return o, failf("Unknown waf option: %s", arg)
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
		switch name {
		case "--account":
			if accountSeen {
				return o, failf("--account was specified more than once.")
			}
			accountSeen, o.account = true, value
		case "--exclude":
			o.excludes = append(o.excludes, normalizeDNSName(value))
		case "--rule":
			if !isHexID(value) {
				return o, failf("Invalid managed rule ID %q; expected 32 hexadecimal characters.", value)
			}
			value = strings.ToLower(value)
			if !wafContains(o.ruleIDs, value) {
				o.ruleIDs = append(o.ruleIDs, value)
			}
		}
	}
	if len(positional) != 1 {
		return o, failf("waf managed requires one ruleset ID or alias (cloudflare or owasp). See %s waf --help.", helpCommandName)
	}
	o.rulesetID = strings.ToLower(positional[0])
	switch o.rulesetID {
	case "cloudflare":
		o.rulesetID = wafCloudflareID
	case "owasp":
		o.rulesetID = wafOWASPID
	}
	if !isHexID(o.rulesetID) {
		return o, failf("Invalid managed ruleset %q; use cloudflare, owasp, or a 32-character hexadecimal ID.", positional[0])
	}
	return o, nil
}

func wafContains(values []string, value string) bool {
	for _, candidate := range values {
		if candidate == value {
			return true
		}
	}
	return false
}

func (a *App) runWAF(args []string) error {
	if len(args) == 0 || len(args) == 1 && args[0] == "managed" {
		path := "waf"
		if len(args) == 1 {
			path = "waf managed"
		}
		_, err := io.WriteString(a.out, helpText(a.out, path))
		return err
	}
	if len(args) < 2 || args[0] != "managed" || args[1] != "add" && args[1] != "get" {
		return failf("Unknown waf command; see %s waf --help.", helpCommandName)
	}
	o, err := parseWAFOptions(args[2:])
	if err != nil {
		return err
	}
	if args[1] == "get" && (o.yes || o.dryRun || len(o.ruleIDs) > 0) {
		return failf("waf managed get is read-only; --yes, --dry-run, and --rule apply only to add.")
	}
	account, err := a.resolveAccount(a.ctx, o.account)
	if err != nil {
		return err
	}
	if !isHexID(account.ID) {
		return failf("Cloudflare returned an invalid account ID.")
	}
	account.ID = strings.ToLower(account.ID)
	zones, err := a.wafFetchZones(account.ID)
	if err != nil {
		return err
	}
	report := wafReport{AccountID: account.ID, AccountName: account.Name, RulesetID: o.rulesetID, RuleIDs: o.ruleIDs, DryRun: o.dryRun, Stage: "plan", Zones: []wafZonePlan{}}
	seen := make(map[string]string)
	matchedExclusions := make(map[string]bool)
	selected := 0
	for _, zone := range zones {
		if !isHexID(zone.ID) || zone.Name == "" || !strings.EqualFold(zone.AccountID, account.ID) {
			return failf("Cloudflare returned an invalid zone or a zone outside the selected account; no changes made.")
		}
		id, name := strings.ToLower(zone.ID), normalizeDNSName(zone.Name)
		if previous, exists := seen[id]; exists {
			if previous != name {
				return failf("Cloudflare returned conflicting names for zone %s; no changes made.", id)
			}
			continue
		}
		seen[id] = name
		plan := wafZonePlan{ID: id, Name: zone.Name, Status: "planned"}
		for _, exclude := range o.excludes {
			if exclude == id || exclude == name {
				matchedExclusions[exclude] = true
				plan.Status = "excluded"
			}
		}
		if plan.Status != "excluded" {
			selected++
		}
		report.Zones = append(report.Zones, plan)
	}
	for _, exclude := range o.excludes {
		if !matchedExclusions[exclude] {
			return failf("Excluded zone %q was not found in the selected account; no changes made.", exclude)
		}
	}
	if len(report.Zones) == 0 {
		return failf("No zones found in the selected account (or token lacks Zone:Read).")
	}
	if args[1] == "get" {
		return a.wafGetStatus(report, o.jsonOutput)
	}
	managedVersion := ""
	if selected > 0 && len(o.ruleIDs) > 0 {
		managedVersion, err = a.wafValidateRuleIDs(account.ID, o)
		if err != nil {
			return err
		}
	}
	failed, planned := false, 0
	for i := range report.Zones {
		zone := &report.Zones[i]
		if zone.Status == "excluded" {
			continue
		}
		if err := a.wafPlanZone(zone, o, managedVersion); err != nil {
			zone.Status, zone.Error = "failed", err.Error()
			failed = true
		} else if zone.Status == "planned" {
			planned++
		}
	}
	if failed {
		report.Stage = "preflight_failed"
		if err := a.wafWriteReport(a.out, report, o.jsonOutput); err != nil {
			return err
		}
		return failf("WAF preflight failed; no changes made.")
	}
	if o.dryRun || planned == 0 {
		return a.wafWriteReport(a.out, report, o.jsonOutput)
	}
	if err := a.wafWriteReport(a.err, report, false); err != nil {
		return err
	}
	if !o.yes {
		if _, err := fmt.Fprint(a.err, "Are you sure? [y/N] "); err != nil {
			return err
		}
		answer, err := bufio.NewReader(a.in).ReadString('\n')
		if err != nil && err != io.EOF {
			return failf("Could not read confirmation: %v", err)
		}
		if err == io.EOF {
			answer = ""
		}
		answer = strings.ToLower(strings.TrimSpace(answer))
		if answer != "y" && answer != "yes" {
			report.Stage = "cancelled"
			for i := range report.Zones {
				if report.Zones[i].Status == "planned" {
					report.Zones[i].Status = "not_applied"
				}
			}
			if err := a.wafWriteReport(a.out, report, o.jsonOutput); err != nil {
				return err
			}
			return failf("Cancelled; no changes made. Use --yes to skip confirmation.")
		}
	}
	report.Stage = "applied"
	for i := range report.Zones {
		zone := &report.Zones[i]
		if zone.Status != "planned" {
			continue
		}
		if failed {
			zone.Status = "not_applied"
			continue
		}
		if err := a.wafApplyZone(zone, o.rulesetID); err != nil {
			zone.Status, zone.Error = "failed", err.Error()
			report.Stage, failed = "apply_failed", true
		} else {
			zone.Status = "applied"
		}
	}
	if err := a.wafWriteReport(a.out, report, o.jsonOutput); err != nil {
		return err
	}
	if failed {
		return failf("WAF apply stopped after a failure. Earlier successful changes remain; inspect the report before retrying.")
	}
	return nil
}

func (a *App) wafGetStatus(report wafReport, jsonOutput bool) error {
	report.Stage, report.Scope = "checked", "zone"
	failed := false
	for i := range report.Zones {
		zone := &report.Zones[i]
		if zone.Status == "excluded" {
			continue
		}
		if err := a.wafInspectZone(zone, report.RulesetID); err != nil {
			zone.Status, zone.Error = "error", err.Error()
			failed = true
		}
	}
	if failed {
		report.Stage = "partial_failure"
	}
	if err := a.wafWriteReport(a.out, report, jsonOutput); err != nil {
		return err
	}
	if failed {
		return failf("Could not read managed ruleset status for every selected zone; see per-zone errors.")
	}
	return nil
}

func (a *App) wafInspectZone(zone *wafZonePlan, rulesetID string) error {
	entry, err := a.wafReadEntrypoint(zone.ID)
	if err != nil {
		return err
	}
	deployment, err := wafFindDeployment(entry, rulesetID)
	if err != nil {
		return err
	}
	if deployment == nil {
		zone.Status = "not_deployed"
		return nil
	}
	expression, ok := deployment["expression"].(string)
	if !ok || strings.TrimSpace(expression) == "" {
		return failf("Managed ruleset deployment has an invalid scope expression.")
	}
	enabled := true
	if raw, exists := deployment["enabled"]; exists {
		enabled, ok = raw.(bool)
		if !ok {
			return failf("Managed ruleset deployment has an invalid enabled value.")
		}
	}
	parameters := deployment["action_parameters"].(map[string]any)
	overrideSummary, err := wafOverrideSummary(parameters)
	if err != nil {
		return err
	}
	zone.Status = "enabled"
	if !enabled {
		zone.Status = "disabled"
	}
	zone.Deployment = deployment
	zone.Note = "Scope: " + safeProfileText(expression)
	if overrideSummary != "" {
		zone.Note += "; " + overrideSummary
	}
	return nil
}

func wafOverrideSummary(parameters map[string]any) (string, error) {
	raw, exists := parameters["overrides"]
	if !exists {
		return "", nil
	}
	overrides, ok := raw.(map[string]any)
	if !ok {
		return "", failf("Managed ruleset deployment has invalid overrides.")
	}
	var parts []string
	if raw, exists := overrides["enabled"]; exists {
		enabled, ok := raw.(bool)
		if !ok {
			return "", failf("Managed ruleset has an invalid enabled override.")
		}
		parts = append(parts, fmt.Sprintf("ruleset enabled=%t", enabled))
	}
	if raw, exists := overrides["action"]; exists {
		action, ok := raw.(string)
		if !ok {
			return "", failf("Managed ruleset has an invalid action override.")
		}
		parts = append(parts, "action="+safeProfileText(action))
	}
	for _, field := range []string{"categories", "rules"} {
		if raw, exists := overrides[field]; exists {
			items, ok := raw.([]any)
			if !ok {
				return "", failf("Managed ruleset has invalid %s overrides.", field)
			}
			enabledCount, disabledCount := 0, 0
			for _, raw := range items {
				item, ok := raw.(map[string]any)
				if !ok {
					return "", failf("Managed ruleset has an invalid %s override.", field)
				}
				if raw, exists := item["enabled"]; exists {
					enabled, ok := raw.(bool)
					if !ok {
						return "", failf("Managed ruleset has an invalid enabled value in %s overrides.", field)
					}
					if enabled {
						enabledCount++
					} else {
						disabledCount++
					}
				}
			}
			parts = append(parts, fmt.Sprintf("%s overrides=%d (%d enabled, %d disabled)", field, len(items), enabledCount, disabledCount))
		}
	}
	if len(parts) == 0 && len(overrides) > 0 {
		return "Overrides configured (see --json for details)", nil
	}
	if len(parts) == 0 {
		return "", nil
	}
	return "Overrides: " + strings.Join(parts, "; "), nil
}

// Bulk mutation must not silently skip malformed rows or an incomplete list.
func (a *App) wafFetchZones(accountID string) ([]zoneRef, error) {
	var zones []zoneRef
	totalPages := 1
	for page := 1; page <= totalPages; page++ {
		endpoint := fmt.Sprintf("%s/zones?per_page=50&page=%d&account.id=%s", a.client.base, page, accountID)
		envelope, err := a.client.requestJSON(a.ctx, http.MethodGet, endpoint, nil)
		if err != nil {
			return nil, err
		}
		info, ok := envelope["result_info"].(map[string]any)
		if !ok || info["total_pages"] == nil {
			return nil, failf("Cloudflare omitted zone pagination metadata; cannot confirm the complete zone list.")
		}
		pages, err := strictResultTotalPages(envelope)
		if err != nil {
			return nil, err
		}
		currentPage, valid := parseJSONNumber(info["page"])
		if !valid || currentPage != float64(page) || page > 1 && pages != totalPages {
			return nil, failf("Cloudflare returned inconsistent zone pagination; rerun to fetch a complete list.")
		}
		totalPages = pages
		items, err := envelopeResultArray(envelope)
		if err != nil {
			return nil, err
		}
		for _, raw := range items {
			item, ok := raw.(map[string]any)
			if !ok {
				return nil, failf("Cloudflare returned an invalid zone listing.")
			}
			id, idOK := item["id"].(string)
			name, nameOK := item["name"].(string)
			account, _ := item["account"].(map[string]any)
			if !idOK || !nameOK || strings.TrimSpace(normalizeDNSName(name)) == "" {
				return nil, failf("Cloudflare returned an invalid zone listing.")
			}
			zones = append(zones, zoneRef{ID: id, Name: name, AccountID: stringValue(account["id"])})
		}
	}
	return zones, nil
}

func (a *App) wafValidateRuleIDs(accountID string, o wafOptions) (string, error) {
	envelope, err := a.client.requestJSON(a.ctx, http.MethodGet, a.client.base+"/accounts/"+accountID+"/rulesets/"+o.rulesetID, nil)
	if err != nil {
		return "", failf("Could not read managed rule definitions: %v. --rule requires Account WAF Read or Account Rulesets Read access.", err)
	}
	definition, err := envelopeResultMap(envelope)
	if err != nil || definition["id"] != o.rulesetID || definition["kind"] != "managed" || definition["phase"] != wafManagedPhase {
		return "", failf("Cloudflare returned an unexpected managed ruleset definition.")
	}
	rules, ok := definition["rules"].([]any)
	if !ok {
		return "", failf("Cloudflare returned no managed rule definitions.")
	}
	available := make(map[string]bool)
	for _, raw := range rules {
		rule, ok := raw.(map[string]any)
		if !ok || !isHexID(stringValue(rule["id"])) {
			return "", failf("Cloudflare returned an invalid managed rule definition.")
		}
		available[stringValue(rule["id"])] = true
	}
	for _, id := range o.ruleIDs {
		if !available[id] {
			return "", failf("Managed rule %s was not found in ruleset %s; no changes made.", id, o.rulesetID)
		}
	}
	return stringValue(definition["version"]), nil
}

func (a *App) wafReadEntrypoint(zoneID string) (map[string]any, error) {
	envelope, missing, err := a.client.getJSONOr404(a.ctx, a.client.base+"/zones/"+zoneID+"/rulesets/phases/"+wafManagedPhase+"/entrypoint")
	if err != nil || missing {
		return nil, err
	}
	entry, err := envelopeResultMap(envelope)
	if err != nil {
		return nil, err
	}
	if err := wafValidateEntrypoint(entry); err != nil {
		return nil, err
	}
	return entry, nil
}

func wafValidateEntrypoint(entry map[string]any) error {
	if !isHexID(stringValue(entry["id"])) || entry["kind"] != "zone" || entry["phase"] != wafManagedPhase {
		return failf("Cloudflare returned an unexpected WAF phase entry point.")
	}
	if _, ok := entry["rules"].([]any); !ok {
		return failf("Cloudflare returned an entry point without a rules array.")
	}
	return nil
}

func wafFindDeployment(entry map[string]any, rulesetID string) (map[string]any, error) {
	if entry == nil {
		return nil, nil
	}
	var found map[string]any
	for _, raw := range entry["rules"].([]any) {
		rule, ok := raw.(map[string]any)
		if !ok || !isHexID(stringValue(rule["id"])) {
			return nil, failf("Cloudflare returned an invalid entry point rule.")
		}
		parameters, _ := rule["action_parameters"].(map[string]any)
		if rule["action"] != "execute" || parameters["id"] != rulesetID {
			continue
		}
		if found != nil {
			return nil, failf("Multiple deployments of managed ruleset %s found; resolve them before bulk updates.", rulesetID)
		}
		found = rule
	}
	return found, nil
}

func (a *App) wafPlanZone(zone *wafZonePlan, o wafOptions, managedVersion string) error {
	base := "/zones/" + zone.ID + "/rulesets"
	if err := a.wafCheckAvailability(base, o.rulesetID); err != nil {
		return err
	}
	entry, err := a.wafReadEntrypoint(zone.ID)
	if err != nil {
		return err
	}
	zone.snapshot = entry
	existing, err := wafFindDeployment(entry, o.rulesetID)
	if err != nil {
		return err
	}
	desired := map[string]any{"action": "execute", "expression": "true", "enabled": true, "action_parameters": map[string]any{"id": o.rulesetID}}
	if existing != nil {
		desired = wafWritableRule(existing)
		if expression, ok := desired["expression"].(string); !ok || expression == "" {
			return failf("Existing managed ruleset deployment has an invalid expression.")
		}
		if value, exists := desired["enabled"]; exists {
			if _, ok := value.(bool); !ok {
				return failf("Existing managed ruleset deployment has an invalid enabled value.")
			}
		}
		zone.Note = "Existing scope, actions, overrides, and exceptions are preserved."
		if desired["enabled"] == false {
			zone.Note += " Reactivates all previously configured rules in this deployment."
		}
		desired["enabled"] = true
	} else if len(o.ruleIDs) > 0 && o.rulesetID == wafOWASPID {
		return failf("A new OWASP deployment needs its scoring and threshold rules; deploy owasp without --rule first.")
	}
	parameters := desired["action_parameters"].(map[string]any)
	if len(o.ruleIDs) > 0 {
		if version := stringValue(parameters["version"]); version != "" && version != "latest" && version != managedVersion {
			return failf("Cannot validate selected rules against pinned managed ruleset version %s; only the latest managed definition is available.", version)
		}
		if err := wafMergeRuleOverrides(parameters, o.ruleIDs, existing == nil); err != nil {
			return err
		}
	}
	zone.desired = desired
	if existing != nil {
		original := wafWritableRule(existing)
		if _, exists := original["enabled"]; !exists {
			original["enabled"] = true
		}
		if jsonEqual(original, desired) {
			zone.Status, zone.Change = "unchanged", "already enabled"
			return nil
		}
		zone.Change = "update existing deployment"
		zone.Request = &wafRequest{http.MethodPatch, base + "/" + stringValue(entry["id"]) + "/rules/" + stringValue(existing["id"]), desired}
	} else if entry != nil {
		zone.Change = "add deployment to existing entry point"
		zone.Request = &wafRequest{http.MethodPost, base + "/" + stringValue(entry["id"]) + "/rules", desired}
	} else {
		zone.Change = "create managed entry point and deployment"
		zone.Request = &wafRequest{http.MethodPost, base, map[string]any{"name": "WAF managed rules", "kind": "zone", "phase": wafManagedPhase, "rules": []any{desired}}}
	}
	return nil
}

func (a *App) wafCheckAvailability(path, rulesetID string) error {
	endpoint := a.client.base + path
	seen := make(map[string]bool)
	for {
		envelope, err := a.client.requestJSON(a.ctx, http.MethodGet, endpoint, nil)
		if err != nil {
			return err
		}
		available, err := envelopeResultArray(envelope)
		if err != nil {
			return err
		}
		for _, raw := range available {
			ruleset, ok := raw.(map[string]any)
			if !ok {
				return failf("Cloudflare returned an invalid available ruleset.")
			}
			if ruleset["id"] == rulesetID && ruleset["kind"] == "managed" && ruleset["phase"] == wafManagedPhase {
				return nil
			}
		}
		info, ok := envelope["result_info"].(map[string]any)
		if envelope["result_info"] != nil && !ok {
			return failf("Cloudflare returned invalid ruleset pagination.")
		}
		cursors, ok := info["cursors"].(map[string]any)
		if info["cursors"] != nil && !ok {
			return failf("Cloudflare returned invalid ruleset cursors.")
		}
		cursor, ok := cursors["after"].(string)
		if cursors["after"] != nil && !ok {
			return failf("Cloudflare returned an invalid ruleset cursor.")
		}
		if cursor == "" {
			return failf("Managed ruleset %s is unavailable on this zone; check its plan and token permissions.", rulesetID)
		}
		if seen[cursor] {
			return failf("Cloudflare repeated a ruleset pagination cursor.")
		}
		seen[cursor] = true
		endpoint = a.client.base + path + "?cursor=" + url.QueryEscape(cursor)
	}
}

func wafWritableRule(rule map[string]any) map[string]any {
	copy := make(map[string]any)
	// Response metadata (id, version, last_updated) is not writable. Omitting
	// position keeps the rule in its current order, after any existing skips.
	for _, key := range []string{"action", "action_parameters", "expression", "description", "enabled", "ref", "logging"} {
		if value, exists := rule[key]; exists {
			copy[key] = wafClone(value)
		}
	}
	return copy
}

func wafClone(value any) any {
	switch value := value.(type) {
	case map[string]any:
		result := make(map[string]any, len(value))
		for key, child := range value {
			result[key] = wafClone(child)
		}
		return result
	case []any:
		result := make([]any, len(value))
		for i, child := range value {
			result[i] = wafClone(child)
		}
		return result
	default:
		return value
	}
}

func wafMergeRuleOverrides(parameters map[string]any, ids []string, newDeployment bool) error {
	overrides := make(map[string]any)
	if raw, exists := parameters["overrides"]; exists {
		var ok bool
		overrides, ok = raw.(map[string]any)
		if !ok {
			return failf("Existing deployment has invalid overrides.")
		}
	}
	if newDeployment {
		overrides["enabled"] = false
	}
	rules := []any{}
	if raw, exists := overrides["rules"]; exists {
		var ok bool
		rules, ok = raw.([]any)
		if !ok {
			return failf("Existing deployment has invalid rule overrides.")
		}
	}
	byID := make(map[string]map[string]any)
	for _, raw := range rules {
		rule, ok := raw.(map[string]any)
		id := stringValue(rule["id"])
		if !ok || !isHexID(id) || byID[id] != nil {
			return failf("Existing deployment has invalid or duplicate rule overrides.")
		}
		byID[id] = rule
	}
	for _, id := range ids {
		if rule := byID[id]; rule != nil {
			rule["enabled"] = true
		} else {
			rules = append(rules, map[string]any{"id": id, "enabled": true})
		}
	}
	overrides["rules"], parameters["overrides"] = rules, overrides
	return nil
}

func (a *App) wafApplyZone(zone *wafZonePlan, rulesetID string) error {
	current, err := a.wafReadEntrypoint(zone.ID)
	if err != nil {
		return err
	}
	if !jsonEqual(current, zone.snapshot) {
		return failf("WAF configuration changed since preflight; rerun to review the new plan.")
	}
	request := zone.Request
	envelope, err := a.client.requestJSON(a.ctx, request.Method, a.client.base+request.Path, request.Body)
	if err != nil {
		return failf("Write failed; its outcome may be uncertain. Inspect this zone before retrying: %v", err)
	}
	entry, err := envelopeResultMap(envelope)
	if err != nil {
		return failf("Write returned an unexpected response; inspect this zone before retrying: %v", err)
	}
	if err := wafValidateEntrypoint(entry); err != nil {
		return err
	}
	if zone.snapshot != nil && entry["id"] != zone.snapshot["id"] {
		return failf("Write returned a different entry point; inspect this zone before retrying.")
	}
	deployment, err := wafFindDeployment(entry, rulesetID)
	if err != nil {
		return err
	}
	if deployment == nil || !wafIncludes(deployment, zone.desired) {
		return failf("Write response did not confirm the requested deployment; inspect this zone before retrying.")
	}
	return nil
}

// Cloudflare may add defaults and metadata to the requested rule definition.
func wafIncludes(actual, desired any) bool {
	if wanted, ok := desired.(map[string]any); ok {
		got, ok := actual.(map[string]any)
		if !ok {
			return false
		}
		for key, value := range wanted {
			if !wafIncludes(got[key], value) {
				return false
			}
		}
		return true
	}
	return jsonEqual(actual, desired)
}

func (a *App) wafWriteReport(out io.Writer, report wafReport, jsonOutput bool) error {
	if jsonOutput {
		return writeJSON(out, report, a.terminal)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Account: %s (%s)\nManaged ruleset: %s\n", safeProfileText(report.AccountName), report.AccountID, report.RulesetID)
	if report.Scope == "zone" {
		b.WriteString("Zone-level deployment status. Scope, overrides, and skip rules affect which requests and rules apply.\n")
		b.WriteString("Account-level deployments are not evaluated.\n")
	}
	if len(report.RuleIDs) > 0 {
		fmt.Fprintf(&b, "Selected rules: %s\n", strings.Join(report.RuleIDs, ", "))
	}
	fmt.Fprintf(&b, "Status: %s", report.Stage)
	if report.DryRun {
		b.WriteString(" (dry run; no changes)")
	}
	b.WriteByte('\n')
	counts := make(map[string]int)
	for _, zone := range report.Zones {
		counts[zone.Status]++
		fmt.Fprintf(&b, "  %s (%s): %s", safeProfileText(zone.Name), zone.ID, zone.Status)
		if zone.Change != "" {
			fmt.Fprintf(&b, " — %s", zone.Change)
		}
		b.WriteByte('\n')
		if zone.Note != "" {
			fmt.Fprintf(&b, "    %s\n", zone.Note)
		}
		if zone.Error != "" {
			fmt.Fprintf(&b, "    %s\n", safeProfileText(zone.Error))
		}
	}
	for _, status := range []string{"enabled", "disabled", "not_deployed", "planned", "unchanged", "excluded", "applied", "failed", "error", "not_applied"} {
		if count := counts[status]; count > 0 {
			fmt.Fprintf(&b, "%s: %d  ", status, count)
		}
	}
	b.WriteByte('\n')
	_, err := io.WriteString(out, b.String())
	return err
}
