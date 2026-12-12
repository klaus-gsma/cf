package app

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

type settingsPrompter struct {
	app    *App
	reader *bufio.Reader
}

func newSettingsPrompter(a *App) *settingsPrompter {
	return &settingsPrompter{app: a, reader: bufio.NewReader(a.in)}
}

func (p *settingsPrompter) prompt(label string) (string, error) {
	fmt.Fprint(p.app.err, label)
	answer, err := p.reader.ReadString('\n')
	if err != nil && answer == "" {
		fmt.Fprintln(p.app.err)
		return "", failf("Interactive input is unavailable.")
	}
	return strings.TrimSuffix(strings.TrimSuffix(answer, "\n"), "\r"), nil
}

func (p *settingsPrompter) confirm(label string) (bool, error) {
	answer, err := p.prompt(label + " [y/N] ")
	if err != nil {
		return false, err
	}
	switch answer {
	case "y", "Y", "yes", "Yes", "YES":
		return true, nil
	default:
		return false, nil
	}
}

func settingsConfirm(a *App, label string) (bool, error) {
	return newSettingsPrompter(a).confirm(label)
}

type settingsCandidate struct {
	Path        string
	Value       any
	Suggested   bool
	Occurrences int
	Observed    int
}

type settingsObservation struct {
	Path     string
	Value    any
	ZoneID   string
	ZoneName string
}

func settingsWizardMode(options *settingsOptions, prompt *settingsPrompter) (string, string, error) {
	count := 0
	if options.sourceZone != "" {
		count++
	}
	if options.sourceConsensus {
		count++
	}
	if options.sourceEmpty {
		count++
	}
	if count > 1 {
		return "", "", failf("Use only one of --from-zone, --from-consensus, or --empty.")
	}
	if options.sourceZone != "" {
		return "zone", options.sourceZone, nil
	}
	if options.sourceConsensus {
		return "consensus", "", nil
	}
	if options.sourceEmpty {
		return "empty", "", nil
	}
	fmt.Fprintln(prompt.app.err, "Baseline source:")
	fmt.Fprintln(prompt.app.err, "  1. Reference zone")
	fmt.Fprintln(prompt.app.err, "  2. Most common value across zones")
	fmt.Fprintln(prompt.app.err, "  3. Empty policy")
	choice, err := prompt.prompt("Choose 1-3 [1]: ")
	if err != nil {
		return "", "", err
	}
	if choice == "" {
		choice = "1"
	}
	switch choice {
	case "1":
		zone, err := prompt.prompt("Reference zone name or ID: ")
		if err != nil {
			return "", "", err
		}
		if zone == "" {
			return "", "", failf("A reference zone is required.")
		}
		return "zone", zone, nil
	case "2":
		return "consensus", "", nil
	case "3":
		return "empty", "", nil
	default:
		return "", "", failf("Expected 1, 2, or 3.")
	}
}

func settingsWizardCandidates(inventory []settingsInventoryEntry, mode, sourceZone string) []settingsCandidate {
	observations := make([]settingsObservation, 0)
	for _, entry := range inventory {
		if entry.Error != nil {
			continue
		}
		leaves := make([]settingsLeaf, 0)
		settingsFlattenLeaves(entry.Settings, nil, &leaves)
		for _, leaf := range leaves {
			observations = append(observations, settingsObservation{Path: leaf.Path, Value: leaf.Value, ZoneID: entry.Zone.ID, ZoneName: entry.Zone.Name})
		}
	}
	candidates := make([]settingsCandidate, 0)
	switch mode {
	case "zone":
		for _, observation := range observations {
			if observation.ZoneID == sourceZone || strings.EqualFold(observation.ZoneName, sourceZone) {
				candidates = append(candidates, settingsCandidate{Path: observation.Path, Value: observation.Value, Suggested: true, Occurrences: 1, Observed: 1})
			}
		}
	case "consensus":
		byPath := make(map[string][]settingsObservation)
		for _, observation := range observations {
			byPath[observation.Path] = append(byPath[observation.Path], observation)
		}
		for path, values := range byPath {
			type group struct {
				value any
				count int
				key   string
			}
			groups := make(map[string]*group)
			for _, observation := range values {
				key := jsonString(observation.Value)
				if groups[key] == nil {
					groups[key] = &group{value: observation.Value, key: key}
				}
				groups[key].count++
			}
			var best *group
			for _, candidate := range groups {
				if best == nil || candidate.count > best.count || (candidate.count == best.count && candidate.key > best.key) {
					best = candidate
				}
			}
			candidates = append(candidates, settingsCandidate{Path: path, Value: best.value, Suggested: true, Occurrences: best.count, Observed: len(values)})
		}
	case "empty":
		byPath := make(map[string]settingsObservation)
		sort.SliceStable(observations, func(i, j int) bool {
			return observations[i].ZoneName+"\x00"+observations[i].ZoneID < observations[j].ZoneName+"\x00"+observations[j].ZoneID
		})
		for _, observation := range observations {
			if _, present := byPath[observation.Path]; !present {
				byPath[observation.Path] = observation
			}
		}
		for path, observation := range byPath {
			candidates = append(candidates, settingsCandidate{Path: path, Value: observation.Value, Suggested: false, Observed: 1})
		}
	}
	sort.SliceStable(candidates, func(i, j int) bool { return candidates[i].Path < candidates[j].Path })
	return candidates
}

func settingsSelectCandidates(candidates []settingsCandidate, prompt *settingsPrompter) ([]settingsCandidate, error) {
	for index, candidate := range candidates {
		line := fmt.Sprintf("  %d. %s = %s", index+1, candidate.Path, jsonString(candidate.Value))
		if candidate.Suggested && candidate.Observed > 1 {
			line += fmt.Sprintf("  (%d/%d zones)", candidate.Occurrences, candidate.Observed)
		}
		fmt.Fprintln(prompt.app.err, line)
	}
	selection, err := prompt.prompt("Select settings by number or path (comma-separated, or all): ")
	if err != nil {
		return nil, err
	}
	if selection == "" {
		return nil, failf("Select at least one setting.")
	}
	if selection == "all" {
		return append([]settingsCandidate(nil), candidates...), nil
	}
	byPath := make(map[string]settingsCandidate)
	for _, token := range strings.Split(selection, ",") {
		token = strings.TrimSpace(token)
		if token == "" {
			continue
		}
		if number, numberErr := strconv.Atoi(token); numberErr == nil && number >= 0 {
			index := number - 1
			if index < 0 || index >= len(candidates) {
				return nil, failf("Setting number %s is out of range.", token)
			}
			byPath[candidates[index].Path] = candidates[index]
			continue
		}
		if err := settingsValidatePath(token); err != nil {
			return nil, err
		}
		found := false
		for _, candidate := range candidates {
			if candidate.Path == token {
				byPath[token], found = candidate, true
				break
			}
		}
		if !found {
			return nil, failf("Unknown setting path '%s'.", token)
		}
	}
	if len(byPath) == 0 {
		return nil, failf("Select at least one setting.")
	}
	selected := make([]settingsCandidate, 0, len(byPath))
	for _, candidate := range byPath {
		selected = append(selected, candidate)
	}
	sort.SliceStable(selected, func(i, j int) bool { return selected[i].Path < selected[j].Path })
	return selected, nil
}

func settingsOperatorChoices(value any) []string {
	switch settingsValueType(value) {
	case "boolean":
		return []string{"eq", "ne"}
	case "number":
		return []string{"eq", "ne", "min", "max", "in", "not_in"}
	case "string":
		return []string{"eq", "ne", "in", "not_in", "contains", "not_contains"}
	case "array":
		return []string{"eq", "ne", "contains", "not_contains", "contains_all", "not_contains_any"}
	case "null":
		return []string{"eq", "ne", "exists", "missing"}
	default:
		return []string{"eq", "ne", "exists", "missing"}
	}
}

func settingsBuildWizardRules(selected []settingsCandidate, mode string, prompt *settingsPrompter) ([]map[string]any, error) {
	rules := make([]map[string]any, 0, len(selected))
	for _, candidate := range selected {
		choices := settingsOperatorChoices(candidate.Value)
		operatorInput, err := prompt.prompt(fmt.Sprintf("%s operator [%s] (default eq): ", candidate.Path, strings.Join(choices, " ")))
		if err != nil {
			return nil, err
		}
		if operatorInput == "" {
			operatorInput = "eq"
		}
		operator, err := settingsNormalizeOperator(operatorInput)
		if err != nil {
			return nil, err
		}
		valid := false
		for _, choice := range choices {
			if choice == operator {
				valid = true
				break
			}
		}
		if !valid {
			return nil, failf("Operator '%s' is not valid for the observed %s value at %s.", operator, settingsValueType(candidate.Value), candidate.Path)
		}
		if operator == "exists" {
			rules = append(rules, map[string]any{"path": candidate.Path, "operator": operator, "remediation": candidate.Value})
			continue
		}
		if operator == "missing" {
			rules = append(rules, map[string]any{"path": candidate.Path, "operator": operator})
			continue
		}
		var expectedInput string
		if mode == "empty" {
			expectedInput, err = prompt.prompt(fmt.Sprintf("%s expected value (JSON or text): ", candidate.Path))
			if err != nil {
				return nil, err
			}
			if expectedInput == "" {
				return nil, failf("An expected value is required for %s.", candidate.Path)
			}
		} else {
			expectedInput, err = prompt.prompt(fmt.Sprintf("%s expected value [%s]: ", candidate.Path, jsonString(candidate.Value)))
			if err != nil {
				return nil, err
			}
			if expectedInput == "" {
				expectedInput = jsonString(candidate.Value)
			}
		}
		expected := settingsParseExpected(operator, expectedInput)
		remediation := expected
		if operator != "eq" {
			remediationInput, err := prompt.prompt(fmt.Sprintf("%s remediation value [%s]: ", candidate.Path, jsonString(candidate.Value)))
			if err != nil {
				return nil, err
			}
			if remediationInput == "" {
				remediationInput = jsonString(candidate.Value)
			}
			remediation = settingsParseValue(remediationInput)
		}
		rules = append(rules, map[string]any{"path": candidate.Path, "operator": operator, "value": expected, "remediation": remediation})
	}
	return rules, nil
}

func settingsBuildScope(account accountRef, targets []string) (map[string]any, error) {
	zones, lists := make(map[string]bool), make(map[string]bool)
	for _, target := range targets {
		if target == "" {
			return nil, failf("Baseline scope targets cannot be empty.")
		}
		if strings.HasPrefix(target, "$") {
			list := strings.TrimPrefix(target, "$")
			if !settingsListNamePattern.MatchString(list) {
				return nil, failf("Invalid Rules List scope '%s'. Use an exact list name without wildcards.", target)
			}
			lists[list] = true
		} else {
			if !settingsValidZoneSelector(target) {
				return nil, failf("Invalid zone selector '%s'. Use an exact zone or a * wildcard within a domain label.", target)
			}
			zones[strings.ToLower(target)] = true
		}
	}
	zoneValues, listValues := make([]string, 0, len(zones)), make([]string, 0, len(lists))
	for value := range zones {
		zoneValues = append(zoneValues, value)
	}
	for value := range lists {
		listValues = append(listValues, value)
	}
	sort.Strings(zoneValues)
	sort.Strings(listValues)
	accountValue := map[string]any{"id": strings.ToLower(account.ID)}
	if account.Name != "" && account.Name != account.ID {
		accountValue["name"] = account.Name
	}
	return map[string]any{"account": accountValue, "zones": stringSliceToAny(zoneValues), "lists": stringSliceToAny(listValues)}, nil
}

func stringSliceToAny(values []string) []any {
	result := make([]any, len(values))
	for index, value := range values {
		result[index] = value
	}
	return result
}

func settingsWriteBaseline(path string, baseline map[string]any) error {
	if info, err := os.Lstat(path); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return failf("Refusing to replace symlinked baseline file: %s", path)
		}
		if !info.Mode().IsRegular() {
			return failf("Baseline path is not a regular file: %s", path)
		}
	} else if !os.IsNotExist(err) {
		return failf("Unable to inspect baseline path: %s", path)
	}
	directory := filepath.Dir(path)
	info, err := os.Stat(directory)
	if err != nil || !info.IsDir() {
		return failf("Baseline directory does not exist: %s", directory)
	}
	data := indentedJSON(baseline)
	if err := writeAtomicFile(path, 0o600, func(writer io.Writer) error {
		_, err := writer.Write(data)
		return err
	}); err != nil {
		return failf("Unable to install baseline: %s", path)
	}
	return nil
}

func (a *App) runSettingsBaselineCreate(args []string) error {
	options, err := a.parseSettingsOptions(args)
	if err != nil {
		return err
	}
	if options.auditOptionSeen {
		return failf("Audit-only options are not supported by settings baseline create.")
	}
	if options.applyOptionSeen {
		return failf("Apply-only options are not supported by settings baseline create.")
	}
	if options.jsonOutput {
		return failf("--json is not supported by the interactive baseline creator.")
	}
	if len(options.rest) != 1 {
		return failf("Usage: cf settings baseline create <file> [--from-zone <zone>|--from-consensus|--empty] [options]")
	}
	target := options.rest[0]
	var scope map[string]any
	if len(options.scopeTargets) > 0 {
		if !options.accountOptionSeen || options.allAccounts {
			return failf("A scoped baseline requires an explicit --account <id|name>.")
		}
		account, err := a.resolveAccount(a.ctx, options.accountRef)
		if err != nil {
			return err
		}
		options.accountRef = account.ID
		scope, err = settingsBuildScope(account, options.scopeTargets)
		if err != nil {
			return err
		}
	}
	prompt := newSettingsPrompter(a)
	mode, sourceZone, err := settingsWizardMode(options, prompt)
	if err != nil {
		return err
	}
	options.sourceZone = sourceZone
	zones, err := a.fetchSettingsZones(options)
	if err != nil {
		return err
	}
	// Only the reference zone needs the full catalogue. Read the chosen
	// settings in the other zones once the preview rules are known.
	var previewZones []settingsZoneWithAccount
	if mode == "zone" {
		var matches []settingsZoneWithAccount
		for _, entry := range zones {
			if entry.Zone.ID == sourceZone || strings.EqualFold(entry.Zone.Name, sourceZone) {
				matches = append(matches, entry)
			} else {
				previewZones = append(previewZones, entry)
			}
		}
		if len(matches) != 1 {
			return failf("Reference zone '%s' must match exactly one zone in the selected scope.", sourceZone)
		}
		zones = matches
	}
	scan := settingsScan{app: a}
	inventory, err := scan.read(zones, settingsCatalog)
	if err != nil {
		return err
	}
	if scan.stopped != nil {
		return failf("Cannot create a baseline from an interrupted scan. %s", scan.stopped.Message)
	}
	partial := false
	for _, entry := range inventory {
		if n := len(entry.SettingErrors); n > 0 {
			partial = true
			fmt.Fprintf(a.err, "%s  %d settings unavailable. Suggestions use readable values only.\n", entry.Zone.Name, n)
		}
	}
	candidates := settingsWizardCandidates(inventory, mode, sourceZone)
	if len(candidates) == 0 {
		return failf("No readable zone settings were found in the selected scope.")
	}
	if partial {
		confirmed, err := prompt.confirm("Use this incomplete inventory to build the baseline?")
		if err != nil {
			return err
		}
		if !confirmed {
			return plainExitf(1, "Cancelled.")
		}
	}
	selected, err := settingsSelectCandidates(candidates, prompt)
	if err != nil {
		return err
	}
	rules, err := settingsBuildWizardRules(selected, mode, prompt)
	if err != nil {
		return err
	}
	name := options.baselineName
	if name == "" {
		answer, err := prompt.prompt("Baseline name [Cloudflare zone settings baseline]: ")
		if err != nil {
			return err
		}
		name = answer
		if name == "" {
			name = "Cloudflare zone settings baseline"
		}
	}
	if name == "" {
		return failf("Baseline name cannot be empty.")
	}
	rawRules := make([]any, len(rules))
	for index, rule := range rules {
		rawRules[index] = rule
	}
	source := map[string]any{"mode": mode}
	if mode == "zone" {
		source["zone"] = sourceZone
	}
	baselineRaw := map[string]any{"schema_version": jsonNumber("1"), "name": name, "rules": rawRules, "source": source}
	if scope != nil {
		baselineRaw["scope"] = scope
	}
	baseline, validationErrors := settingsValidateBaselineObject(baselineRaw)
	if len(validationErrors) > 0 {
		fmt.Fprintf(a.err, "Invalid generated baseline:\n  - %s\n", strings.Join(validationErrors, "\n  - "))
		return failf("The generated baseline is invalid.")
	}
	if len(previewZones) > 0 {
		preview, err := scan.read(previewZones, settingsRuleIDs(baseline))
		if err != nil {
			return err
		}
		if scan.stopped != nil {
			return failf("Cannot create a baseline from an interrupted preview. %s", scan.stopped.Message)
		}
		inventory = append(inventory, preview...)
	}
	results := settingsEvaluate(inventory, baseline)
	fmt.Fprintln(a.err, "Preview:")
	for index, rule := range baseline.Rules {
		pass, fail, unknown := 0, 0, 0
		for _, result := range results {
			if result.ruleIndex != index {
				continue
			}
			switch result.Status {
			case "PASS":
				pass++
			case "FAIL":
				fail++
			case "UNKNOWN":
				unknown++
			}
		}
		fmt.Fprintf(a.err, "  %s: PASS=%d FAIL=%d UNKNOWN=%d\n", rule.Path, pass, fail, unknown)
	}
	if !options.force {
		label := fmt.Sprintf("Write baseline '%s'?", target)
		if _, err := os.Lstat(target); err == nil {
			label = fmt.Sprintf("Replace existing baseline '%s'?", target)
		}
		confirmed, err := prompt.confirm(label)
		if err != nil {
			return err
		}
		if !confirmed {
			return plainExitf(1, "Cancelled.")
		}
	}
	if err := settingsWriteBaseline(target, baselineRaw); err != nil {
		return err
	}
	a.println("Created baseline: %s", target)
	return nil
}
