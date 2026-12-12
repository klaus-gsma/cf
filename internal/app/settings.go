package app

import (
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
)

const settingsBaselineMaxBytes = 1024 * 1024

type settingsAccount struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type settingsZone struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Status string `json:"status"`
}

type settingsMessage struct {
	Message string `json:"message"`
}

type settingsInventoryEntry struct {
	Account        settingsAccount             `json:"account"`
	Zone           settingsZone                `json:"zone"`
	Settings       map[string]any              `json:"settings"`
	SettingDetails map[string]map[string]any   `json:"setting_details"`
	SettingErrors  map[string]*settingsMessage `json:"setting_errors,omitempty"`
	Error          *settingsMessage            `json:"error,omitempty"`
}

type settingsLeaf struct {
	Path  string
	Value any
}

type settingsOptions struct {
	accountRef        string
	accountOptionSeen bool
	allAccounts       bool
	includeInactive   bool
	zoneRef           string
	jsonOutput        bool
	showAll           bool
	failOnFindings    bool
	force             bool
	forceOptionSeen   bool
	dryRun            bool
	allZones          bool
	sourceZone        string
	sourceConsensus   bool
	sourceEmpty       bool
	baselineName      string
	scopeTargets      []string
	rest              []string
	scopeOptionSeen   bool
	auditOptionSeen   bool
	wizardOptionSeen  bool
	applyOptionSeen   bool
}

func (a *App) runSettings(args []string) error {
	if len(args) == 0 {
		return a.runSettingsList(nil)
	}
	subcommand := args[0]
	rest := args[1:]
	switch subcommand {
	case "list", "ls":
		return a.runSettingsList(rest)
	case "get", "show":
		return a.runSettingsGet(rest)
	case "set":
		return a.runSettingsSet(rest)
	case "find":
		return a.runSettingsFind(rest)
	case "export":
		return a.runSettingsExport(rest)
	case "audit":
		return a.runSettingsAudit(rest)
	case "baseline":
		if len(rest) == 0 {
			io.WriteString(a.err, helpText(a.err, "settings baseline"))
			return silentExit(1)
		}
		action := rest[0]
		rest = rest[1:]
		switch action {
		case "validate":
			return a.runSettingsBaselineValidate(rest)
		case "show":
			return a.runSettingsBaselineShow(rest)
		case "apply":
			return a.runSettingsBaselineApply(rest)
		case "create":
			return a.runSettingsBaselineCreate(rest)
		default:
			io.WriteString(a.err, helpText(a.err, "settings baseline"))
			return failf("Unknown settings baseline command '%s'.", action)
		}
	default:
		io.WriteString(a.err, helpText(a.err, "settings"))
		return failf("Unknown settings command '%s'.", subcommand)
	}
}

func (a *App) parseSettingsOptions(args []string) (*settingsOptions, error) {
	options := &settingsOptions{accountRef: a.env.Get("CF_ACCOUNT_ID")}
	for index := 0; index < len(args); index++ {
		argument := args[index]
		flag, _, _ := strings.Cut(argument, "=")
		switch flag {
		case "--account", "--account-id", "--zone", "--zone-id", "--scope", "--target", "--from-zone", "--name":
			value, err := requiredOptionValue(args, &index)
			if err != nil {
				return nil, err
			}
			switch flag {
			case "--account", "--account-id":
				options.accountRef, options.accountOptionSeen, options.scopeOptionSeen = value, true, true
			case "--zone", "--zone-id":
				options.zoneRef, options.scopeOptionSeen = value, true
			case "--scope", "--target":
				options.scopeTargets = append(options.scopeTargets, value)
				options.wizardOptionSeen = true
			case "--from-zone":
				options.sourceZone, options.wizardOptionSeen = value, true
			case "--name":
				options.baselineName, options.wizardOptionSeen = value, true
			}
			continue
		}
		switch {
		case argument == "--all-accounts":
			options.allAccounts, options.accountRef, options.scopeOptionSeen = true, "", true
		case argument == "--include-inactive":
			options.includeInactive, options.scopeOptionSeen = true, true
		case argument == "--json":
			options.jsonOutput = true
		case argument == "--all":
			options.showAll, options.auditOptionSeen = true, true
		case argument == "--fail-on-findings":
			options.failOnFindings, options.auditOptionSeen = true, true
		case argument == "--force" || argument == "-f" || argument == "--yes" || argument == "-y":
			options.force, options.forceOptionSeen = true, true
		case isDryRunFlag(argument):
			options.dryRun, options.applyOptionSeen = true, true
		case argument == "--all-zones":
			options.allZones, options.applyOptionSeen = true, true
		case argument == "--from-consensus":
			options.sourceConsensus, options.wizardOptionSeen = true, true
		case argument == "--empty":
			options.sourceEmpty, options.wizardOptionSeen = true, true
		case argument == "--":
			options.rest = append(options.rest, args[index+1:]...)
			index = len(args)
		case strings.HasPrefix(argument, "--"):
			return nil, failf("Unknown settings argument: %s", argument)
		default:
			options.rest = append(options.rest, argument)
		}
	}
	if options.allAccounts && options.accountOptionSeen {
		return nil, failf("Use either --account or --all-accounts, not both.")
	}
	return options, nil
}

func settingsRequireCommon(options *settingsOptions, context string) error {
	if options.auditOptionSeen {
		return failf("--all and --fail-on-findings are only supported by settings audit, not %s.", context)
	}
	if options.applyOptionSeen || options.forceOptionSeen {
		return failf("Apply options are not supported by %s.", context)
	}
	if options.wizardOptionSeen {
		return failf("Baseline creation options are not supported by %s.", context)
	}
	return nil
}

func settingsRequireAudit(options *settingsOptions) error {
	if options.wizardOptionSeen {
		return failf("Baseline creation options are not supported by settings audit.")
	}
	if options.applyOptionSeen || options.forceOptionSeen {
		return failf("Apply options are not supported by settings audit.")
	}
	return nil
}

func settingsRequireOffline(options *settingsOptions, context string) error {
	if options.scopeOptionSeen {
		return failf("Cloudflare scope options are not supported by %s.", context)
	}
	if options.auditOptionSeen || options.wizardOptionSeen || options.applyOptionSeen || options.forceOptionSeen {
		return failf("Audit and creation options are not supported by %s.", context)
	}
	return nil
}

func (a *App) fetchSettingsZones(options *settingsOptions) ([]settingsZoneWithAccount, error) {
	accountID, accountName := "", ""
	if !options.allAccounts {
		account, err := a.resolveAccount(a.ctx, options.accountRef)
		if err != nil {
			return nil, err
		}
		accountID, accountName = account.ID, account.Name
		if accountName == accountID {
			accountName = ""
		}
	}
	status := "active"
	if options.includeInactive {
		status = ""
	}
	zones, err := a.fetchZonesStrictPagination(a.ctx, accountID, status)
	if err != nil {
		return nil, err
	}
	result := make([]settingsZoneWithAccount, 0, len(zones))
	for _, zone := range zones {
		if options.zoneRef != "" && zone.ID != options.zoneRef && !strings.EqualFold(zone.Name, options.zoneRef) {
			continue
		}
		zoneAccountID, zoneAccountName := zone.AccountID, zone.AccountName
		if zoneAccountID == "" {
			zoneAccountID = accountID
		}
		if zoneAccountName == "" {
			zoneAccountName = accountName
		}
		result = append(result, settingsZoneWithAccount{
			Account: settingsAccount{ID: zoneAccountID, Name: zoneAccountName},
			Zone:    settingsZone{ID: zone.ID, Name: zone.Name, Status: defaultString(zone.Status, "unknown")},
		})
	}
	if options.zoneRef != "" && len(result) == 0 {
		return nil, failf("Could not find zone '%s' in the selected scope.", options.zoneRef)
	}
	sort.SliceStable(result, func(i, j int) bool {
		return settingsSortKey(result[i].Account, result[i].Zone, "") < settingsSortKey(result[j].Account, result[j].Zone, "")
	})
	return result, nil
}

type settingsZoneWithAccount struct {
	Account settingsAccount
	Zone    settingsZone
}

func defaultString(value, fallback string) string {
	if value == "" {
		return fallback
	}
	return value
}

func settingsSortKey(account settingsAccount, zone settingsZone, suffix string) string {
	return account.Name + "\x00" + account.ID + "\x00" + zone.Name + "\x00" + zone.ID + "\x00" + suffix
}

func settingsNormalizeError(err error) string {
	message := strings.Join(strings.Fields(strings.NewReplacer("\r", " ", "\n", " ", "\t", " ").Replace(err.Error())), " ")
	if message == "" {
		return "Unable to read zone settings."
	}
	return message
}

func (a *App) settingsInventory(options *settingsOptions, ids []string) ([]settingsInventoryEntry, error) {
	zones, err := a.fetchSettingsZones(options)
	if err != nil {
		return nil, err
	}
	scan := settingsScan{app: a}
	return scan.read(zones, ids)
}

func settingsFlattenInventory(inventory []settingsInventoryEntry) []map[string]any {
	rows := make([]map[string]any, 0)
	for _, entry := range inventory {
		if entry.Error != nil {
			rows = append(rows, map[string]any{"account": entry.Account, "zone": entry.Zone, "status": "UNKNOWN", "error": entry.Error})
			continue
		}
		for id, failure := range entry.SettingErrors {
			rows = append(rows, map[string]any{"account": entry.Account, "zone": entry.Zone, "path": id, "status": "UNKNOWN", "error": failure})
		}
		leaves := make([]settingsLeaf, 0)
		settingsFlattenLeaves(entry.Settings, nil, &leaves)
		for _, leaf := range leaves {
			rows = append(rows, map[string]any{"account": entry.Account, "zone": entry.Zone, "path": leaf.Path, "value": leaf.Value, "status": "OK"})
		}
	}
	sort.SliceStable(rows, func(i, j int) bool {
		return settingsRowSortKey(rows[i]) < settingsRowSortKey(rows[j])
	})
	return rows
}

func settingsRowSortKey(row map[string]any) string {
	account, _ := row["account"].(settingsAccount)
	zone, _ := row["zone"].(settingsZone)
	path, _ := row["path"].(string)
	return settingsSortKey(account, zone, path)
}

func settingsLookupRows(inventory []settingsInventoryEntry, selector string) []map[string]any {
	descendants := strings.HasSuffix(selector, ".*")
	prefix := selector
	if descendants {
		prefix = strings.TrimSuffix(selector, ".*")
	}
	rows := make([]map[string]any, 0)
	for _, entry := range inventory {
		base := map[string]any{"account": entry.Account, "zone": entry.Zone, "path": selector, "found": false}
		if failure := entry.readError(selector); failure != nil {
			base["error"] = failure
			rows = append(rows, base)
			continue
		}
		value, found := settingsLookup(entry.Settings, prefix)
		if !descendants {
			base["found"], base["value"] = found, value
			rows = append(rows, base)
			continue
		}
		if !found {
			base["value"], base["reason"] = nil, "missing"
			rows = append(rows, base)
			continue
		}
		object, ok := value.(map[string]any)
		if !ok {
			base["value"], base["reason"] = nil, "no_subkeys"
			rows = append(rows, base)
			continue
		}
		leaves := make([]settingsLeaf, 0)
		settingsFlattenLeaves(object, strings.Split(prefix, "."), &leaves)
		if len(leaves) == 0 {
			base["value"], base["reason"] = nil, "no_subkeys"
			rows = append(rows, base)
			continue
		}
		for _, leaf := range leaves {
			rows = append(rows, map[string]any{"account": entry.Account, "zone": entry.Zone, "path": leaf.Path, "found": true, "value": leaf.Value})
		}
	}
	sort.SliceStable(rows, func(i, j int) bool { return settingsRowSortKey(rows[i]) < settingsRowSortKey(rows[j]) })
	return rows
}

func (a *App) runSettingsList(args []string) error {
	options, err := a.parseSettingsOptions(args)
	if err != nil {
		return err
	}
	if err := settingsRequireCommon(options, "settings list"); err != nil {
		return err
	}
	if len(options.rest) != 0 {
		return failf("settings list does not accept positional arguments.")
	}
	inventory, err := a.settingsInventory(options, settingsCatalog)
	if err != nil {
		return err
	}
	rows := settingsFlattenInventory(inventory)
	if options.jsonOutput {
		return writeJSON(a.out, rows, a.terminal)
	}
	for _, row := range rows {
		zone := row["zone"].(settingsZone)
		if row["status"] == "UNKNOWN" {
			message := row["error"].(*settingsMessage).Message
			if path, ok := row["path"].(string); ok {
				message = path + "  " + message
			}
			a.println("%s  UNKNOWN  %s", zone.Name, message)
		} else {
			a.println("%s  %s=%s", zone.Name, row["path"], jsonString(row["value"]))
		}
	}
	return nil
}

func (a *App) runSettingsGet(args []string) error {
	options, err := a.parseSettingsOptions(args)
	if err != nil {
		return err
	}
	if err := settingsRequireCommon(options, "settings get"); err != nil {
		return err
	}
	if len(options.rest) != 1 {
		return failf("Usage: cf settings get <setting.path|setting.prefix.*> [options]")
	}
	selector := options.rest[0]
	if err := settingsValidateSelector(selector); err != nil {
		return err
	}
	inventory, err := a.settingsInventory(options, []string{settingsRoot(selector)})
	if err != nil {
		return err
	}
	rows := settingsLookupRows(inventory, selector)
	if options.jsonOutput {
		return writeJSON(a.out, rows, a.terminal)
	}
	for _, row := range rows {
		zone := row["zone"].(settingsZone)
		if rawError, ok := row["error"]; ok {
			a.println("%s  UNKNOWN  %s", zone.Name, rawError.(*settingsMessage).Message)
		} else if row["found"].(bool) {
			a.println("%s  %s=%s", zone.Name, row["path"], jsonString(row["value"]))
		} else if row["reason"] == "no_subkeys" {
			a.println("%s  %s=<no sub-keys>", zone.Name, row["path"])
		} else {
			a.println("%s  %s=<missing>", zone.Name, row["path"])
		}
	}
	return nil
}

func (a *App) runSettingsFind(args []string) error {
	options, err := a.parseSettingsOptions(args)
	if err != nil {
		return err
	}
	if err := settingsRequireCommon(options, "settings find"); err != nil {
		return err
	}
	if len(options.rest) < 2 || len(options.rest) > 3 {
		return failf("Usage: cf settings find <setting.path> <operator> [value] [options]")
	}
	path := options.rest[0]
	operator, err := settingsNormalizeOperator(options.rest[1])
	if err != nil {
		return err
	}
	if err := settingsValidatePath(path); err != nil {
		return err
	}
	ruleObject := map[string]any{"path": path, "operator": operator}
	if operator == "exists" || operator == "missing" {
		if len(options.rest) != 2 {
			return failf("%s does not accept a value.", operator)
		}
	} else {
		if len(options.rest) != 3 {
			return failf("%s requires a value.", operator)
		}
		ruleObject["value"] = settingsParseExpected(operator, options.rest[2])
	}
	baselineRaw := map[string]any{"schema_version": jsonNumber("1"), "name": "Ad-hoc settings query", "rules": []any{ruleObject}}
	baseline, validationErrors := settingsValidateBaselineObject(baselineRaw)
	if len(validationErrors) > 0 {
		return plainExitf(1, "Invalid baseline for settings query:\n  - %s", strings.Join(validationErrors, "\n  - "))
	}
	inventory, err := a.settingsInventory(options, settingsRuleIDs(baseline))
	if err != nil {
		return err
	}
	results := settingsEvaluate(inventory, baseline)
	filtered := make([]settingsEvaluation, 0)
	for _, result := range results {
		if result.Status == "PASS" || result.Status == "UNKNOWN" {
			filtered = append(filtered, result)
		}
	}
	if options.jsonOutput {
		return writeJSON(a.out, filtered, a.terminal)
	}
	for _, result := range filtered {
		if result.Status == "UNKNOWN" {
			a.println("%s  UNKNOWN  %s", result.Zone.Name, result.Reason)
		} else if result.ActualFound {
			a.println("%s  %s=%s", result.Zone.Name, result.Rule["path"], jsonString(result.Actual))
		} else {
			a.println("%s  %s=<missing>", result.Zone.Name, result.Rule["path"])
		}
	}
	return nil
}

func jsonNumber(value string) any {
	parsed, _ := decodeAny([]byte(value))
	return parsed
}

func (a *App) runSettingsExport(args []string) error {
	options, err := a.parseSettingsOptions(args)
	if err != nil {
		return err
	}
	if err := settingsRequireCommon(options, "settings export"); err != nil {
		return err
	}
	if len(options.rest) != 0 {
		return failf("settings export does not accept positional arguments.")
	}
	inventory, err := a.settingsInventory(options, settingsCatalog)
	if err != nil {
		return err
	}
	if err := writeJSON(a.out, inventory, a.terminal); err != nil {
		return err
	}
	if len(inventory) == 0 {
		return plainExitf(3, "Incomplete export: no zones were found in the selected scope.")
	}
	unread := 0
	for _, entry := range inventory {
		unread += len(entry.SettingErrors)
	}
	if unread > 0 {
		return plainExitf(3, "Incomplete export: %d setting reads failed or were skipped. See setting_errors in the JSON output.", unread)
	}
	return nil
}

func (a *App) runSettingsAudit(args []string) error {
	options, err := a.parseSettingsOptions(args)
	if err != nil {
		return err
	}
	if err := settingsRequireAudit(options); err != nil {
		return err
	}
	if len(options.rest) != 1 {
		return failf("Usage: cf settings audit <baseline.json> [options]")
	}
	baseline, err := loadSettingsBaseline(options.rest[0])
	if err != nil {
		return err
	}
	inventory, err := a.settingsInventory(options, settingsRuleIDs(baseline))
	if err != nil {
		return err
	}
	results := settingsEvaluate(inventory, baseline)
	filtered := make([]settingsEvaluation, 0, len(results))
	failures, unknown := 0, 0
	for _, result := range results {
		switch result.Status {
		case "FAIL":
			failures++
		case "UNKNOWN":
			unknown++
		}
		if options.showAll || result.Status != "PASS" {
			filtered = append(filtered, result)
		}
	}
	if options.jsonOutput {
		if err := writeJSON(a.out, filtered, a.terminal); err != nil {
			return err
		}
	} else {
		settingsPrintEvaluations(a, results, options.showAll)
	}
	incomplete := unknown > 0 || len(results) == 0
	if len(results) == 0 {
		fmt.Fprintln(a.err, "Incomplete audit: no settings were evaluated in the selected scope.")
	} else if unknown > 0 {
		fmt.Fprintf(a.err, "Incomplete audit: %d of %d evaluations returned UNKNOWN.\n", unknown, len(results))
	}
	if options.failOnFindings {
		if failures > 0 {
			return silentExit(2)
		}
		if incomplete {
			return silentExit(3)
		}
	}
	return nil
}

func settingsPrintEvaluations(a *App, results []settingsEvaluation, showAll bool) {
	for _, result := range results {
		if !showAll && result.Status == "PASS" {
			continue
		}
		actual := "<missing>"
		if result.ActualFound {
			actual = jsonString(result.Actual)
		}
		expected := result.Rule["operator"].(string)
		if value, ok := result.Rule["value"]; ok {
			expected += " " + jsonString(value)
		}
		line := fmt.Sprintf("%s  %s  %s=%s  expected %s", result.Zone.Name, result.Status, result.Rule["path"], actual, expected)
		if result.Status == "UNKNOWN" {
			line += "  " + result.Reason
		}
		a.println("%s", line)
	}
}

func (a *App) runSettingsBaselineValidate(args []string) error {
	options, err := a.parseSettingsOptions(args)
	if err != nil {
		return err
	}
	if err := settingsRequireOffline(options, "settings baseline validate"); err != nil {
		return err
	}
	if len(options.rest) != 1 {
		return failf("Usage: cf settings baseline validate <baseline.json> [--json]")
	}
	if _, err := loadSettingsBaseline(options.rest[0]); err != nil {
		return err
	}
	if options.jsonOutput {
		return writeJSON(a.out, map[string]any{"valid": true, "file": options.rest[0]}, a.terminal)
	}
	a.println("Valid baseline: %s", options.rest[0])
	return nil
}

func (a *App) runSettingsBaselineShow(args []string) error {
	options, err := a.parseSettingsOptions(args)
	if err != nil {
		return err
	}
	if err := settingsRequireOffline(options, "settings baseline show"); err != nil {
		return err
	}
	if len(options.rest) != 1 {
		return failf("Usage: cf settings baseline show <baseline.json>")
	}
	baseline, err := loadSettingsBaseline(options.rest[0])
	if err != nil {
		return err
	}
	return writeJSON(a.out, baseline.Raw, true)
}

func loadSettingsBaseline(path string) (*settingsBaseline, error) {
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() {
		return nil, plainExitf(1, "Baseline file is not readable: %s", path)
	}
	if info.Size() > settingsBaselineMaxBytes {
		return nil, plainExitf(1, "Baseline file exceeds the 1 MiB limit: %s", path)
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, plainExitf(1, "Baseline file is not readable: %s", path)
	}
	data, readErr := io.ReadAll(io.LimitReader(file, settingsBaselineMaxBytes+1))
	closeErr := file.Close()
	if readErr != nil || closeErr != nil {
		return nil, plainExitf(1, "Baseline file is not readable: %s", path)
	}
	if len(data) > settingsBaselineMaxBytes {
		return nil, plainExitf(1, "Baseline file exceeds the 1 MiB limit: %s", path)
	}
	root, err := decodeAny(data)
	if err != nil {
		return nil, plainExitf(1, "Baseline file is not valid JSON: %s", path)
	}
	baseline, validationErrors := settingsValidateBaselineObject(root)
	if len(validationErrors) > 0 {
		return nil, plainExitf(1, "Invalid baseline %s:\n  - %s", path, strings.Join(validationErrors, "\n  - "))
	}
	return baseline, nil
}
