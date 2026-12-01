package app

import (
	"bytes"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
)

type settingsChange struct {
	Path     string `json:"path"`
	Operator string `json:"operator"`
	Expected any    `json:"expected"`
	Before   any    `json:"before"`
	After    any    `json:"after"`
}

type settingsUpdate struct {
	Account   settingsAccount  `json:"account"`
	Zone      settingsZone     `json:"zone"`
	SettingID string           `json:"setting_id"`
	Editable  bool             `json:"editable"`
	Before    any              `json:"before"`
	After     any              `json:"after"`
	Changes   []settingsChange `json:"changes"`
}

type settingsPlanError struct {
	Zone   settingsZone `json:"zone"`
	Path   string       `json:"path"`
	Reason string       `json:"reason"`
}

type settingsApplyPlan struct {
	Zones   []settingsZone      `json:"zones"`
	Updates []settingsUpdate    `json:"updates"`
	Errors  []settingsPlanError `json:"errors"`
}

type settingsPlanCounts struct {
	TargetedZones int
	AffectedZones int
	Changes       int
}

func settingsValidateApplyTarget(target string) error {
	if strings.HasPrefix(target, "$") {
		listName := strings.TrimPrefix(target, "$")
		if !settingsListNamePattern.MatchString(listName) {
			return failf("Invalid Rules List target '%s'. Use an exact list name without wildcards.", target)
		}
		return nil
	}
	if !settingsValidZoneSelector(target) {
		return failf("Invalid zone selector '%s'.", target)
	}
	return nil
}

func settingsMatchZones(zones []settingsZoneWithAccount, selector string) []settingsZoneWithAccount {
	pattern := strings.ToLower(selector)
	matches := make([]settingsZoneWithAccount, 0)
	for _, zone := range zones {
		matched := false
		if isHexID(selector) {
			matched = strings.EqualFold(zone.Zone.ID, pattern)
		} else {
			matched = shellGlobMatch(pattern, strings.ToLower(zone.Zone.Name))
		}
		if matched {
			matches = append(matches, zone)
		}
	}
	return settingsUniqueZones(matches)
}

func settingsUniqueZones(zones []settingsZoneWithAccount) []settingsZoneWithAccount {
	byID := make(map[string]settingsZoneWithAccount)
	for _, zone := range zones {
		byID[zone.Zone.ID] = zone
	}
	result := make([]settingsZoneWithAccount, 0, len(byID))
	for _, zone := range byID {
		result = append(result, zone)
	}
	sort.SliceStable(result, func(i, j int) bool {
		return settingsSortKey(result[i].Account, result[i].Zone, "") < settingsSortKey(result[j].Account, result[j].Zone, "")
	})
	return result
}

func (a *App) settingsResolveRulesList(accountID, listRef string) (map[string]any, error) {
	if isHexID(listRef) {
		endpoint := fmt.Sprintf("%s/accounts/%s/rules/lists/%s", a.client.base, accountID, listRef)
		envelope, err := a.client.requestJSON(a.ctx, http.MethodGet, endpoint, nil)
		if err != nil {
			return nil, err
		}
		result, ok := envelopeResult(envelope).(map[string]any)
		if !ok {
			return nil, failf("Cloudflare returned an invalid Rules List.")
		}
		return result, nil
	}
	endpoint := fmt.Sprintf("%s/accounts/%s/rules/lists", a.client.base, accountID)
	envelope, err := a.client.requestJSON(a.ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	items, err := envelopeResultArray(envelope)
	if err != nil {
		return nil, err
	}
	matches := make([]map[string]any, 0)
	for _, raw := range items {
		item, ok := raw.(map[string]any)
		if ok && stringValue(item["name"]) == listRef {
			matches = append(matches, item)
		}
	}
	switch len(matches) {
	case 1:
		return matches[0], nil
	case 0:
		return nil, failf("Could not find Rules List '%s' in the selected account.", listRef)
	default:
		return nil, failf("More than one Rules List is named '%s'; pass its ID.", listRef)
	}
}

func (a *App) settingsFetchRulesListItems(accountID, listID string) ([]any, error) {
	items := make([]any, 0)
	cursor, previous := "", ""
	for page := 1; page <= 1000; page++ {
		endpoint := fmt.Sprintf("%s/accounts/%s/rules/lists/%s/items?per_page=500", a.client.base, accountID, listID)
		if cursor != "" {
			endpoint += "&cursor=" + url.QueryEscape(cursor)
		}
		envelope, err := a.client.requestJSON(a.ctx, http.MethodGet, endpoint, nil)
		if err != nil {
			return nil, err
		}
		pageItems, err := envelopeResultArray(envelope)
		if err != nil {
			return nil, err
		}
		items = append(items, pageItems...)
		previous = cursor
		cursor = ""
		if info, ok := envelope["result_info"].(map[string]any); ok {
			if cursors, ok := info["cursors"].(map[string]any); ok {
				cursor = stringValue(cursors["after"])
			}
		}
		if cursor == "" || cursor == "null" || cursor == previous {
			return items, nil
		}
	}
	return nil, failf("Rules List item pagination exceeded 1000 pages.")
}

func (a *App) settingsZonesForHostnameList(accountID string, zones []settingsZoneWithAccount, listRef string) ([]settingsZoneWithAccount, error) {
	list, err := a.settingsResolveRulesList(accountID, listRef)
	if err != nil {
		return nil, err
	}
	kind := stringValue(list["kind"])
	if kind != "hostname" {
		if kind == "" {
			kind = "unknown"
		}
		return nil, failf("Rules List '%s' has kind '%s'; settings scopes require a hostname list.", listRef, kind)
	}
	listID := stringValue(list["id"])
	items, err := a.settingsFetchRulesListItems(accountID, listID)
	if err != nil {
		return nil, err
	}
	matches := make([]settingsZoneWithAccount, 0)
	unmatched := make([]string, 0)
	for _, raw := range items {
		item, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		hostnameObject, ok := item["hostname"].(map[string]any)
		if !ok {
			continue
		}
		original, ok := hostnameObject["url_hostname"].(string)
		if !ok || original == "" {
			continue
		}
		hostname := strings.TrimSuffix(strings.ToLower(original), ".")
		for strings.HasPrefix(hostname, "*.") {
			hostname = strings.TrimPrefix(hostname, "*.")
		}
		if hostname == "" || strings.Contains(hostname, "*") {
			unmatched = append(unmatched, original)
			continue
		}
		bestIndex, bestLength := -1, -1
		for index, zone := range zones {
			zoneName := strings.ToLower(zone.Zone.Name)
			if (hostname == zoneName || strings.HasSuffix(hostname, "."+zoneName)) && len(zoneName) > bestLength {
				bestIndex, bestLength = index, len(zoneName)
			}
		}
		if bestIndex < 0 {
			unmatched = append(unmatched, original)
		} else {
			matches = append(matches, zones[bestIndex])
		}
	}
	if len(unmatched) > 0 {
		summary := unmatched
		if len(summary) > 10 {
			summary = summary[:10]
		}
		text := strings.Join(summary, ", ")
		if len(unmatched) > 10 {
			text += ", ..."
		}
		return nil, failf("Hostname Rules List '%s' contains %d hostname(s) that do not map to accessible zones in this account: %s", listRef, len(unmatched), text)
	}
	matches = settingsUniqueZones(matches)
	if len(matches) == 0 {
		return nil, failf("Hostname Rules List '%s' does not contain any hostnames in accessible zones for this account.", listRef)
	}
	return matches, nil
}

func (a *App) settingsResolveTargets(accountID string, zones []settingsZoneWithAccount, targets []string) ([]settingsZoneWithAccount, error) {
	selected := make([]settingsZoneWithAccount, 0)
	for _, target := range targets {
		if err := settingsValidateApplyTarget(target); err != nil {
			return nil, err
		}
		var matches []settingsZoneWithAccount
		var err error
		if strings.HasPrefix(target, "$") {
			matches, err = a.settingsZonesForHostnameList(accountID, zones, strings.TrimPrefix(target, "$"))
		} else {
			matches = settingsMatchZones(zones, target)
			if len(matches) == 0 {
				err = failf("Zone selector '%s' did not match an accessible zone in the selected account.", target)
			}
		}
		if err != nil {
			return nil, err
		}
		selected = append(selected, matches...)
	}
	return settingsUniqueZones(selected), nil
}

func settingsScopeTargets(baseline *settingsBaseline) []string {
	if baseline.Scope == nil {
		return nil
	}
	result := append([]string(nil), baseline.Scope.Zones...)
	for _, list := range baseline.Scope.Lists {
		result = append(result, "$"+list)
	}
	return result
}

func (a *App) settingsApplyAccount(options *settingsOptions, baseline *settingsBaseline) (accountRef, error) {
	if baseline.Scope != nil && baseline.Scope.AccountID != "" {
		if options.allAccounts {
			return accountRef{}, failf("A scoped baseline cannot be applied with --all-accounts.")
		}
		if options.accountOptionSeen {
			account, err := a.resolveAccount(a.ctx, options.accountRef)
			if err != nil {
				return accountRef{}, err
			}
			if !strings.EqualFold(account.ID, baseline.Scope.AccountID) {
				return accountRef{}, failf("The selected account does not match baseline scope account %s.", baseline.Scope.AccountID)
			}
			return account, nil
		}
		name := baseline.Scope.AccountName
		if name == "" {
			name = baseline.Scope.AccountID
		}
		return accountRef{ID: strings.ToLower(baseline.Scope.AccountID), Name: name}, nil
	}
	if options.allAccounts {
		return accountRef{}, failf("settings baseline apply supports one account at a time.")
	}
	account, err := a.resolveAccount(a.ctx, options.accountRef)
	if err != nil {
		return accountRef{}, err
	}
	account.ID = strings.ToLower(account.ID)
	return account, nil
}

func settingsCanRemediate(rule settingsRule) bool {
	return rule.RemediationSet || rule.Operator == "eq"
}

func settingsRemediation(rule settingsRule) any {
	if rule.RemediationSet {
		return rule.Remediation
	}
	return rule.Value
}

func settingsDesiredInventory(inventory []settingsInventoryEntry, results []settingsEvaluation, baseline *settingsBaseline) []settingsInventoryEntry {
	desired := make([]settingsInventoryEntry, len(inventory))
	for index, entry := range inventory {
		desired[index] = entry
		desired[index].Settings, _ = settingsClone(entry.Settings).(map[string]any)
		if desired[index].Settings == nil {
			desired[index].Settings = make(map[string]any)
		}
		for _, finding := range results {
			if finding.Zone.ID != entry.Zone.ID || finding.Status != "FAIL" {
				continue
			}
			var rule settingsRule
			for _, candidate := range baseline.Rules {
				if candidate.Path == stringValue(finding.Rule["path"]) {
					rule = candidate
					break
				}
			}
			if settingsCanRemediate(rule) {
				settingsSetPath(desired[index].Settings, rule.Path, settingsRemediation(rule))
			}
		}
	}
	return desired
}

func settingsBuildPlan(inventory, desired []settingsInventoryEntry, findings, desiredFindings []settingsEvaluation, baseline *settingsBaseline) settingsApplyPlan {
	plan := settingsApplyPlan{Zones: make([]settingsZone, 0), Updates: make([]settingsUpdate, 0), Errors: make([]settingsPlanError, 0)}
	for index, entry := range inventory {
		plan.Zones = append(plan.Zones, entry.Zone)
		keys := make(map[string]bool)
		for key := range entry.Settings {
			keys[key] = true
		}
		for key := range desired[index].Settings {
			keys[key] = true
		}
		settingIDs := make([]string, 0, len(keys))
		for key := range keys {
			settingIDs = append(settingIDs, key)
		}
		sort.Strings(settingIDs)
		for _, settingID := range settingIDs {
			before, after := entry.Settings[settingID], desired[index].Settings[settingID]
			if settingsJSONEqual(before, after) {
				continue
			}
			editable := false
			if detail := entry.SettingDetails[settingID]; detail != nil {
				editable, _ = detail["editable"].(bool)
			}
			update := settingsUpdate{Account: entry.Account, Zone: entry.Zone, SettingID: settingID, Editable: editable, Before: before, After: after, Changes: make([]settingsChange, 0)}
			for _, finding := range findings {
				if finding.Zone.ID != entry.Zone.ID || finding.Status != "FAIL" {
					continue
				}
				path := stringValue(finding.Rule["path"])
				if strings.Split(path, ".")[0] != settingID {
					continue
				}
				for _, rule := range baseline.Rules {
					if rule.Path == path && settingsCanRemediate(rule) {
						update.Changes = append(update.Changes, settingsChange{Path: path, Operator: rule.Operator, Expected: rule.Value, Before: finding.Actual, After: settingsRemediation(rule)})
						break
					}
				}
			}
			plan.Updates = append(plan.Updates, update)
		}
	}
	for _, finding := range findings {
		if finding.Status == "UNKNOWN" {
			plan.Errors = append(plan.Errors, settingsPlanError{Zone: finding.Zone, Path: stringValue(finding.Rule["path"]), Reason: finding.Reason})
			continue
		}
		if finding.Status == "FAIL" {
			for _, rule := range baseline.Rules {
				if rule.Path == stringValue(finding.Rule["path"]) && !settingsCanRemediate(rule) {
					plan.Errors = append(plan.Errors, settingsPlanError{Zone: finding.Zone, Path: rule.Path, Reason: "failing rule has no remediation value"})
				}
			}
		}
	}
	for _, desiredFinding := range desiredFindings {
		if desiredFinding.Status == "PASS" {
			continue
		}
		matched := false
		for _, finding := range findings {
			if finding.Zone.ID != desiredFinding.Zone.ID || stringValue(finding.Rule["path"]) != stringValue(desiredFinding.Rule["path"]) || finding.Status != "FAIL" {
				continue
			}
			for _, rule := range baseline.Rules {
				if rule.Path == stringValue(finding.Rule["path"]) && settingsCanRemediate(rule) {
					matched = true
				}
			}
		}
		if matched {
			reason := "remediation does not satisfy the rule"
			if desiredFinding.Status == "UNKNOWN" {
				reason = desiredFinding.Reason
			}
			plan.Errors = append(plan.Errors, settingsPlanError{Zone: desiredFinding.Zone, Path: stringValue(desiredFinding.Rule["path"]), Reason: reason})
		}
	}
	for _, update := range plan.Updates {
		if !update.Editable {
			plan.Errors = append(plan.Errors, settingsPlanError{Zone: update.Zone, Path: update.SettingID, Reason: "top-level Cloudflare setting is not editable"})
		}
	}
	plan.Errors = settingsUniquePlanErrors(plan.Errors)
	sort.SliceStable(plan.Updates, func(i, j int) bool {
		return settingsSortKey(plan.Updates[i].Account, plan.Updates[i].Zone, plan.Updates[i].SettingID) < settingsSortKey(plan.Updates[j].Account, plan.Updates[j].Zone, plan.Updates[j].SettingID)
	})
	sort.SliceStable(plan.Zones, func(i, j int) bool {
		return plan.Zones[i].Name+"\x00"+plan.Zones[i].ID < plan.Zones[j].Name+"\x00"+plan.Zones[j].ID
	})
	return plan
}

func settingsUniquePlanErrors(values []settingsPlanError) []settingsPlanError {
	seen := make(map[string]bool)
	result := make([]settingsPlanError, 0, len(values))
	for _, value := range values {
		key := value.Zone.ID + "\x00" + value.Path + "\x00" + value.Reason
		if !seen[key] {
			seen[key] = true
			result = append(result, value)
		}
	}
	sort.SliceStable(result, func(i, j int) bool {
		return result[i].Zone.Name+"\x00"+result[i].Path+"\x00"+result[i].Reason < result[j].Zone.Name+"\x00"+result[j].Path+"\x00"+result[j].Reason
	})
	return result
}

func settingsPlanMap(plan settingsApplyPlan, status string, applied int) map[string]any {
	value, _ := decodeAny(compactJSON(plan))
	result := value.(map[string]any)
	result["status"], result["applied_updates"] = status, applied
	return result
}

func settingsCountPlan(plan settingsApplyPlan) settingsPlanCounts {
	affected := make(map[string]bool)
	changes := 0
	for _, update := range plan.Updates {
		zoneKey := update.Zone.ID
		if zoneKey == "" {
			zoneKey = update.Zone.Name
		}
		affected[zoneKey] = true
		changes += len(update.Changes)
	}
	return settingsPlanCounts{
		TargetedZones: len(plan.Zones),
		AffectedZones: len(affected),
		Changes:       changes,
	}
}

func settingsPlural(count int, singular, plural string) string {
	if count == 1 {
		return singular
	}
	return plural
}

func settingsPrintPlan(a *App, plan settingsApplyPlan) {
	for _, update := range plan.Updates {
		for _, change := range update.Changes {
			a.println("%s  %s  %s -> %s", update.Zone.Name, change.Path, jsonString(change.Before), jsonString(change.After))
		}
	}
}

func settingsMarshalOrdered(value any) []byte {
	var buffer bytes.Buffer
	settingsWriteOrderedJSON(&buffer, value)
	return buffer.Bytes()
}

func settingsWriteOrderedJSON(buffer *bytes.Buffer, value any) {
	switch value := value.(type) {
	case map[string]any:
		keys := make([]string, 0, len(value))
		for key := range value {
			keys = append(keys, key)
		}
		priority := map[string]int{"enabled": 0, "max_age": 1, "include_subdomains": 2, "preload": 3, "nosniff": 4}
		sort.SliceStable(keys, func(i, j int) bool {
			left, leftKnown := priority[keys[i]]
			right, rightKnown := priority[keys[j]]
			if leftKnown != rightKnown {
				return leftKnown
			}
			if leftKnown {
				return left < right
			}
			return keys[i] < keys[j]
		})
		buffer.WriteByte('{')
		for index, key := range keys {
			if index > 0 {
				buffer.WriteByte(',')
			}
			buffer.Write(compactJSON(key))
			buffer.WriteByte(':')
			settingsWriteOrderedJSON(buffer, value[key])
		}
		buffer.WriteByte('}')
	case []any:
		buffer.WriteByte('[')
		for index, child := range value {
			if index > 0 {
				buffer.WriteByte(',')
			}
			settingsWriteOrderedJSON(buffer, child)
		}
		buffer.WriteByte(']')
	default:
		buffer.Write(compactJSON(value))
	}
}

type settingsPatchError struct {
	cause            error
	outcomeUncertain bool
}

func (err *settingsPatchError) Error() string { return err.cause.Error() }
func (err *settingsPatchError) Unwrap() error { return err.cause }

func settingsPatchFailure(err error, outcomeUncertain bool) error {
	return &settingsPatchError{cause: err, outcomeUncertain: outcomeUncertain}
}

func settingsPatchFailureDetails(err error) (outcomeUncertain bool, cause error) {
	if patchErr, ok := err.(*settingsPatchError); ok {
		return patchErr.outcomeUncertain, patchErr.cause
	}
	return true, err
}

func (a *App) settingsPatch(zoneID, settingID string, value any) error {
	payload := append([]byte(`{"value":`), settingsMarshalOrdered(value)...)
	payload = append(payload, '}')
	endpoint := fmt.Sprintf("%s/zones/%s/settings/%s", a.client.base, zoneID, settingID)
	response, err := a.client.request(a.ctx, http.MethodPatch, endpoint, payload, []header{{Name: "Content-Type", Value: "application/json"}}, nil, 0)
	if err != nil {
		return settingsPatchFailure(err, true)
	}
	if response.Status < 200 || response.Status >= 300 {
		return settingsPatchFailure(
			cloudflareResponseError(response.Status, http.MethodPatch, endpoint, response.Body, false, a.client.auth.headers),
			response.Status >= 500,
		)
	}
	envelope, err := decodeEnvelope(response.Body)
	if err != nil {
		return settingsPatchFailure(diagnosticRequestError(err, endpoint, a.client.auth.headers), true)
	}
	result, ok := envelopeResult(envelope).(map[string]any)
	if !ok {
		return settingsPatchFailure(failf("Cloudflare returned an invalid update result for setting '%s'.", settingID), true)
	}
	if id, present := result["id"]; !present || stringValue(id) != settingID {
		return settingsPatchFailure(failf("Cloudflare returned an invalid update result for setting '%s'.", settingID), true)
	}
	if returned, present := result["value"]; !present || !settingsJSONEqual(returned, value) {
		return settingsPatchFailure(failf("Cloudflare returned an invalid update result for setting '%s'.", settingID), true)
	}
	return nil
}

func settingsApplyFailureCode(err error) int {
	if controlled, ok := err.(*exitError); ok && controlled.code != 0 {
		return controlled.code
	}
	return 1
}

func settingsApplyFailureMap(plan settingsApplyPlan, update settingsUpdate, applied int, outcomeUncertain bool, err error) map[string]any {
	status := "apply_failed"
	if applied > 0 || outcomeUncertain {
		status = "partial_failure"
	}
	outcome := "failed"
	if outcomeUncertain {
		outcome = "unknown"
	}
	result := settingsPlanMap(plan, status, applied)
	result["definitely_applied_updates"] = applied
	result["total_updates"] = len(plan.Updates)
	result["failed_update"] = map[string]any{
		"account":    update.Account,
		"zone":       update.Zone,
		"setting_id": update.SettingID,
		"outcome":    outcome,
	}
	result["verification_required"] = outcomeUncertain
	if outcomeUncertain {
		result["verification_message"] = settingsApplyVerificationMessage(update)
	}
	result["error"] = err.Error()
	return result
}

func settingsApplyVerificationMessage(update settingsUpdate) string {
	return fmt.Sprintf("The failed update's outcome is uncertain; verify setting %s on zone %s before retrying.", update.SettingID, update.Zone.Name)
}

func settingsApplyFailureError(update settingsUpdate, applied, total int, outcomeUncertain bool, err error) error {
	message := fmt.Sprintf(
		"Settings baseline apply stopped: %d of %d top-level setting %s definitely succeeded.\nFailed update: zone %s (%s), setting %s.\n%s",
		applied,
		total,
		settingsPlural(total, "update", "updates"),
		update.Zone.Name,
		update.Zone.ID,
		update.SettingID,
		err,
	)
	if outcomeUncertain {
		message += "\n" + settingsApplyVerificationMessage(update)
	}
	return plainExitf(settingsApplyFailureCode(err), "%s", message)
}

func (a *App) runSettingsBaselineApply(args []string) error {
	options, err := a.parseSettingsOptions(args)
	if err != nil {
		return err
	}
	if options.auditOptionSeen || options.wizardOptionSeen {
		return failf("Audit and baseline creation options are not supported by settings baseline apply.")
	}
	if len(options.rest) < 1 {
		return failf("Usage: cf settings baseline apply <baseline.json> [ZONE|PATTERN|'$LIST' ...] [options]")
	}
	if options.dryRun && options.force {
		return failf("Use either --dry-run or --yes/--force, not both.")
	}
	if options.jsonOutput && !options.dryRun && !options.force {
		return failf("--json requires --dry-run or --yes for settings baseline apply.")
	}
	baseline, err := loadSettingsBaseline(options.rest[0])
	if err != nil {
		return err
	}
	cliTargets := append([]string(nil), options.rest[1:]...)
	for _, target := range cliTargets {
		if err := settingsValidateApplyTarget(target); err != nil {
			return err
		}
	}
	if options.zoneRef != "" {
		if err := settingsValidateApplyTarget(options.zoneRef); err != nil {
			return err
		}
		cliTargets = append(cliTargets, options.zoneRef)
		options.zoneRef = ""
	}
	baselineTargets := settingsScopeTargets(baseline)
	if options.allZones && len(cliTargets) > 0 {
		return failf("Use either explicit targets or --all-zones, not both.")
	}
	if options.allZones && len(baselineTargets) > 0 {
		return failf("--all-zones cannot override an embedded baseline scope.")
	}
	if !options.allZones && len(cliTargets) == 0 && len(baselineTargets) == 0 {
		return failf("Pass at least one zone, wildcard, or '$LIST'; embed a baseline scope; or use --all-zones.")
	}
	account, err := a.settingsApplyAccount(options, baseline)
	if err != nil {
		return err
	}
	zoneOptions := *options
	zoneOptions.accountRef, zoneOptions.allAccounts, zoneOptions.zoneRef = account.ID, false, ""
	allZones, err := a.fetchSettingsZones(&zoneOptions)
	if err != nil {
		return err
	}
	if len(allZones) == 0 {
		return failf("No accessible zones were found in account %s.", account.ID)
	}
	var scopedZones, cliZones []settingsZoneWithAccount
	if len(baselineTargets) > 0 {
		scopedZones, err = a.settingsResolveTargets(account.ID, allZones, baselineTargets)
		if err != nil {
			return err
		}
	}
	if len(cliTargets) > 0 {
		cliZones, err = a.settingsResolveTargets(account.ID, allZones, cliTargets)
		if err != nil {
			return err
		}
	}
	selected := allZones
	if len(baselineTargets) > 0 && len(cliTargets) > 0 {
		allowed := make(map[string]bool)
		for _, zone := range scopedZones {
			allowed[zone.Zone.ID] = true
		}
		outside := make([]string, 0)
		for _, zone := range cliZones {
			if !allowed[zone.Zone.ID] {
				outside = append(outside, zone.Zone.Name)
			}
		}
		if len(outside) > 0 {
			return failf("Command-line targets cannot select zones outside the embedded baseline scope: %s", strings.Join(outside, ", "))
		}
		selected = cliZones
	} else if len(cliTargets) > 0 {
		selected = cliZones
	} else if len(baselineTargets) > 0 {
		selected = scopedZones
	}

	inventory := a.settingsInventoryForZones(selected)
	findings := settingsEvaluate(inventory, baseline)
	desired := settingsDesiredInventory(inventory, findings, baseline)
	desiredFindings := settingsEvaluate(desired, baseline)
	plan := settingsBuildPlan(inventory, desired, findings, desiredFindings, baseline)
	counts := settingsCountPlan(plan)
	if len(plan.Errors) > 0 {
		if options.jsonOutput {
			if err := writeJSON(a.out, settingsPlanMap(plan, "preflight_failed", 0), a.terminal); err != nil {
				return err
			}
			return silentExit(1)
		}
		for _, item := range plan.Errors {
			fmt.Fprintf(a.err, "  - %s  %s: %s\n", item.Zone.Name, item.Path, item.Reason)
		}
		return failf("Baseline apply preflight failed with %d error(s); Cloudflare was not changed.", len(plan.Errors))
	}
	if !options.jsonOutput {
		a.println(
			"Zones tested: %d; %s to update: %d; setting %s: %d",
			counts.TargetedZones,
			settingsPlural(counts.AffectedZones, "zone", "zones"),
			counts.AffectedZones,
			settingsPlural(counts.Changes, "change", "changes"),
			counts.Changes,
		)
		settingsPrintPlan(a, plan)
	}
	if len(plan.Updates) == 0 {
		if options.jsonOutput {
			return writeJSON(a.out, settingsPlanMap(plan, "unchanged", 0), a.terminal)
		}
		a.println("No changes required.")
		return nil
	}
	if options.dryRun {
		if options.jsonOutput {
			return writeJSON(a.out, settingsPlanMap(plan, "dry_run", 0), a.terminal)
		}
		a.println("Dry run; Cloudflare was not changed.")
		return nil
	}
	if !options.force {
		confirmed, err := settingsConfirm(a, fmt.Sprintf(
			"Proceed with %d Cloudflare setting %s across %d of %d targeted %s?",
			counts.Changes,
			settingsPlural(counts.Changes, "update", "updates"),
			counts.AffectedZones,
			counts.TargetedZones,
			settingsPlural(counts.TargetedZones, "zone", "zones"),
		))
		if err != nil {
			return err
		}
		if !confirmed {
			return plainExitf(1, "Cancelled.")
		}
	}
	applied := 0
	for _, update := range plan.Updates {
		if err := a.settingsPatch(update.Zone.ID, update.SettingID, update.After); err != nil {
			outcomeUncertain, cause := settingsPatchFailureDetails(err)
			if options.jsonOutput {
				if writeErr := writeJSON(a.out, settingsApplyFailureMap(plan, update, applied, outcomeUncertain, cause), a.terminal); writeErr != nil {
					return writeErr
				}
				return silentExit(settingsApplyFailureCode(cause))
			}
			return settingsApplyFailureError(update, applied, len(plan.Updates), outcomeUncertain, cause)
		}
		applied++
	}
	if options.jsonOutput {
		return writeJSON(a.out, settingsPlanMap(plan, "applied", applied), a.terminal)
	}
	a.println(
		"Applied %d Cloudflare setting %s across %d of %d targeted %s.",
		counts.Changes,
		settingsPlural(counts.Changes, "update", "updates"),
		counts.AffectedZones,
		counts.TargetedZones,
		settingsPlural(counts.TargetedZones, "zone", "zones"),
	)
	return nil
}
