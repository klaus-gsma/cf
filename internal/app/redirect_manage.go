package app

import (
	"fmt"
	"io"
	"maps"
	"net/http"
	"slices"
	"strings"
)

type redirectCommand struct {
	action, zone, selector, newName string
	edit                            redirectEdit
	move                            redirectMove
	testURLs                        redirectPreviewURLs
	dryRun, json, yes               bool
}

func parseRedirectCommand(args []string, defaultZone string) (redirectCommand, error) {
	o := redirectCommand{action: args[0]}
	switch o.action {
	case "ls":
		o.action = "list"
	case "show":
		o.action = "get"
	case "rm", "del", "remove":
		o.action = "delete"
	case "list", "get", "enable", "disable", "rename", "update", "move", "delete":
	default:
		return o, unknownHelp("command", "redirect", o.action)
	}

	var positional []string
	for i := 1; i < len(args); i++ {
		arg := args[i]
		flag, _, _ := strings.Cut(arg, "=")
		switch {
		case arg == "--":
			positional = append(positional, args[i+1:]...)
			i = len(args)
		case arg == "--json":
			o.json = true
		case isDryRunFlag(arg) && o.action != "list" && o.action != "get":
			o.dryRun = true
		case flag == "--test-url" && (o.action == "update" || o.action == "move" || o.action == "enable" || o.action == "disable"):
			if err := o.testURLs.add(args, &i); err != nil {
				return o, err
			}
		case (arg == "--yes" || arg == "--force" || arg == "-f") && o.action == "delete":
			o.yes = true
		case flag == "--zone":
			if o.zone != "" {
				return o, failf("Specify --zone only once.")
			}
			value, err := requiredOptionValue(args, &i)
			if err != nil {
				return o, err
			}
			o.zone = strings.TrimSpace(value)
		case o.action == "update" && strings.HasPrefix(arg, "-"):
			if err := o.edit.parseFlag(args, &i); err != nil {
				return o, err
			}
		case o.action == "move" && strings.HasPrefix(arg, "-"):
			if err := o.move.parseFlag(args, &i); err != nil {
				return o, err
			}
		case strings.HasPrefix(arg, "-"):
			return o, failf("Unknown redirect %s option %q.", o.action, arg)
		default:
			positional = append(positional, arg)
		}
	}

	// A positional zone and --zone are alternatives. Neither may silently
	// change the interpretation of a selector or the new rule name.
	count := 1
	switch o.action {
	case "list":
		count = 0
	case "rename":
		count = 2
	}
	if o.zone == "" {
		if len(positional) == count+1 {
			o.zone, positional = strings.TrimSpace(positional[0]), positional[1:]
		} else {
			o.zone = strings.TrimSpace(defaultZone)
		}
	}
	if len(positional) != count || count > 0 && strings.TrimSpace(positional[0]) == "" {
		return o, failf("Invalid arguments. Try %s redirect %s --help.", helpCommandName, o.action)
	}
	if o.zone == "" {
		return o, failf("Specify a zone name or ID after %s, with --zone, or via CF_ZONE_ID.", o.action)
	}
	if err := o.testURLs.validate(o.dryRun, o.zone); err != nil {
		return o, err
	}
	if count > 0 {
		o.selector = positional[0]
	}
	if o.action == "rename" {
		o.newName = positional[1]
		if err := validateRedirectName(o.newName); err != nil {
			return o, err
		}
	}
	if o.action == "update" {
		if !o.edit.specified() {
			return o, failf("Specify a destination, status code, query setting or subdomain change.")
		}
		if !isHexID(o.zone) {
			if err := o.edit.resolve(normalizeDNSName(o.zone)); err != nil {
				return o, err
			}
		}
	}
	if o.action == "move" && (o.move.side == "" || o.move.anchor == o.selector) {
		return o, failf("Choose --first, --last, --before <other-rule> or --after <other-rule>.")
	}
	return o, nil
}

// Validate the identity and match fields before using a ruleset for lookup,
// loop detection, or constructing a single-rule API endpoint.
func redirectRuleset(envelope map[string]any) (string, []any, error) {
	entry, err := envelopeResultMap(envelope)
	if err != nil {
		return "", nil, err
	}
	id, _ := entry["id"].(string)
	rules, ok := arrayValue(entry["rules"])
	if !isHexID(id) || entry["kind"] != "zone" || entry["phase"] != redirectPhase || !ok {
		return "", nil, failf("Cloudflare returned an invalid zone redirect ruleset.")
	}
	seen := make(map[string]bool)
	for _, raw := range rules {
		rule, _ := mapValue(raw)
		ruleID, _ := rule["id"].(string)
		key := strings.ToLower(ruleID)
		expression, _ := rule["expression"].(string)
		if !isHexID(ruleID) || seen[key] || strings.TrimSpace(expression) == "" || rule["action"] != "redirect" {
			return "", nil, failf("Cloudflare returned incomplete or duplicate rule data for redirect ruleset %s.", id)
		}
		seen[key] = true
		if v, exists := rule["enabled"]; exists && v != true && v != false {
			return "", nil, failf("Cloudflare returned an invalid enabled state for redirect %s.", ruleID)
		}
		for _, field := range []string{"ref", "description"} {
			if value, set := rule[field]; set {
				if _, ok := value.(string); !ok {
					return "", nil, failf("Cloudflare returned an invalid %s for redirect %s.", field, ruleID)
				}
			}
		}
		if err := validateRedirectTarget(rule); err != nil {
			return "", nil, err
		}
	}
	return id, rules, nil
}

func redirectSelected(rule map[string]any, selector string) bool {
	return strings.EqualFold(stringValue(rule["id"]), selector) || rule["ref"] == selector || rule["description"] == selector
}

func redirectRuleIndex(rules []any, selector, zoneName string) (int, error) {
	index := -1
	for i, raw := range rules {
		if redirectSelected(raw.(map[string]any), selector) {
			if index != -1 {
				return -1, failf("More than one redirect matches %q. Use a unique rule ID.", selector)
			}
			index = i
		}
	}
	if index == -1 {
		return -1, failf("No redirect matches %q. Try %s redirect list %s.", selector, helpCommandName, zoneName)
	}
	return index, nil
}

func (a *App) manageRedirect(args []string) error {
	o, err := parseRedirectCommand(args, a.env.Get("CF_ZONE_ID"))
	if err != nil {
		return err
	}
	zone, err := a.resolveRedirectScope(o.zone)
	if err != nil {
		return err
	}
	if o.action == "update" && isHexID(o.zone) {
		if err := o.edit.resolve(zone.Name); err != nil {
			return err
		}
	}
	if err := o.testURLs.checkZone(zone.Name); err != nil {
		return err
	}
	envelope, missing, err := a.readRedirectRules(zone)
	if err != nil {
		return err
	}
	var rulesetID string
	rules := []any{}
	if !missing {
		rulesetID, rules, err = redirectRuleset(envelope)
		if err != nil {
			return err
		}
	}

	if o.action == "list" {
		if o.json {
			return writeJSON(a.out, rules, a.terminal)
		}
		if len(rules) == 0 {
			a.println("No redirects found in %s.", zone.Name)
		}
		for i, raw := range rules {
			if err := printRedirectRule(a.out, i, raw.(map[string]any)); err != nil {
				return err
			}
		}
		return nil
	}

	index, err := redirectRuleIndex(rules, o.selector, zone.Name)
	if err != nil {
		return err
	}
	rule := rules[index].(map[string]any)
	if o.action == "get" {
		if o.json {
			return writeJSON(a.out, rule, a.terminal)
		}
		return printRedirectRule(a.out, index, rule)
	}
	if o.action == "delete" && !o.dryRun && !o.yes {
		fmt.Fprintf(a.err, "Deleting this redirect from %s requires --yes. Preview with --dry-run.\n", zone.Name)
		printRedirectRule(a.err, index, rule)
		return silentExit(2)
	}
	return a.changeRedirectRule(zone, rulesetID, rules, index, o)
}

func validateRedirectTarget(rule map[string]any) error {
	from, _, _ := redirectAction(rule)
	target, _ := mapValue(from["target_url"])
	literal, _ := target["value"].(string)
	expression, _ := target["expression"].(string)
	if (target["expression"] == nil) == (target["value"] == nil) || strings.TrimSpace(literal+expression) == "" {
		return failf("Cloudflare returned a missing or ambiguous target for redirect %s.", rule["id"])
	}
	if code, exists := from["status_code"]; exists {
		switch n, _ := parseJSONNumber(code); n {
		case 301, 302, 307, 308:
		default:
			return failf("Cloudflare returned an invalid HTTP status for redirect %s.", rule["id"])
		}
	}
	if v, exists := from["preserve_query_string"]; exists && v != true && v != false {
		return failf("Cloudflare returned an invalid query setting for redirect %s.", rule["id"])
	}
	return nil
}

func printRedirectRule(out io.Writer, index int, rule map[string]any) error {
	name, state, query := stringValue(rule["description"]), "enabled", "drop query"
	if name == "" {
		name = "(unnamed)"
	}
	if rule["enabled"] == false {
		state = "disabled"
	}
	from, _, preserve := redirectAction(rule)
	if preserve {
		query = "keep query"
	}
	code := stringValue(from["status_code"])
	if code == "" {
		code = "301"
	}
	ref := ""
	if value := stringValue(rule["ref"]); value != "" && value != rule["id"] {
		ref = "  ref=" + value
	}
	source, destination := redirectSummaryURLs(rule)
	route := source + " -> " + destination
	details := ""
	if name != code+": "+route {
		state += ", HTTP " + code
		details = "\n   " + safeProfileText(route)
	}
	_, err := fmt.Fprintf(out, "%d. %s  [%s, %s]%s\n   id=%s%s\n",
		index+1, safeProfileText(name), state, query, details, rule["id"], safeProfileText(ref))
	return err
}

// The Rulesets API expects the full desired definition even on PATCH. Copy
// the original (including dashboard expressions) without read-only metadata.
func redirectPatch(rule map[string]any) map[string]any {
	body := make(map[string]any)
	for _, field := range []string{"action", "action_parameters", "expression", "description", "enabled", "ref"} {
		if value, ok := rule[field]; ok {
			body[field] = value
		}
	}
	return body
}

func (a *App) changeRedirectRule(zone zoneRef, rulesetID string, rules []any, index int, o redirectCommand) error {
	rule := rules[index].(map[string]any)
	id := stringValue(rule["id"])
	name := stringValue(rule["description"])
	path := "/zones/" + zone.ID + "/rulesets/" + rulesetID + "/rules/" + id
	method, body := http.MethodPatch, redirectPatch(rule)
	changed := true
	expected, position := rules, index
	switch o.action {
	case "delete":
		method, body = http.MethodDelete, nil
	case "rename":
		changed = name != o.newName
		body["description"] = o.newName
	case "update":
		if err := o.edit.apply(zone.Name, body); err != nil {
			return err
		}
		changed = !sameRedirectDefinition(rule, body)
	case "move":
		var err error
		body, expected, position, err = o.move.plan(zone.Name, rules, index)
		if err != nil {
			return err
		}
		changed = position != index
		if changed {
			if err := a.checkRedirectMove(rules, expected, index, position); err != nil {
				return err
			}
		}
	case "enable", "disable":
		enable := o.action == "enable"
		changed = (rule["enabled"] != false) != enable
		body["enabled"] = enable
	}
	after := expected
	if changed && (o.action == "update" || o.action == "enable" || o.action == "disable") {
		// The PATCH payload omits read-only IDs. Retain the original identity
		// in the proposed ruleset without modifying the request or saved rule.
		proposed := maps.Clone(body)
		proposed["id"] = id
		after = slices.Clone(rules)
		after[index] = proposed
	}
	if changed && (o.action == "move" || o.action == "update" || o.action == "enable") {
		if o.action != "move" {
			if err := a.checkRedirectChange(rules, index, body); err != nil {
				return err
			}
		}
		if err := checkRedirectTraceLoops(zone.Name, rules, after); err != nil {
			return err
		}
	}
	report := map[string]any{
		"zone_id": zone.ID, "zone_name": zone.Name, "ruleset_id": rulesetID, "rule_id": id,
		"name": name, "action": "unchanged", "dry_run": o.dryRun,
	}
	if o.action == "update" {
		reportRedirectEdit(report, rule, body)
		_, target, preserve := redirectAction(body)
		if target == "" {
			target = redirectRuleHop(parseRedirectMatch(stringValue(body["expression"])), body).replacement
		}
		target, _, _ = strings.Cut(target, "#")
		if (o.edit.destination != "" || o.edit.preserveQuery != nil) && preserve && strings.Contains(target, "?") {
			const warning = "Cloudflare replaces the destination query with the incoming query, even when empty. Use --no-preserve-query-string to keep the destination query."
			report["warning"] = warning
			fmt.Fprintln(a.err, "Warning: "+warning)
		}
	}
	if o.action == "move" {
		report["position"], report["new_position"] = index+1, position+1
	}
	if body != nil && o.action != "move" && body["description"] != rule["description"] {
		name = stringValue(body["description"])
		for i, raw := range rules {
			if i != index && redirectSelected(raw.(map[string]any), name) {
				return failf("The name %q would also identify another redirect. Choose a unique name.", name)
			}
		}
	}
	if o.action == "rename" || report["name"] != name {
		report["new_name"] = name
	}
	if changed {
		request := map[string]any{"method": method, "path": path}
		// A typed nil map would be sent as a JSON null body on DELETE.
		if body != nil {
			request["body"] = body
		}
		report["request"], report["action"] = request, "planned"
		if !o.dryRun {
			response, err := a.client.requestJSON(a.ctx, method, a.client.base+path, request["body"])
			if err != nil {
				return err
			}
			definition := body
			if o.action == "move" {
				definition = rule
			}
			if !confirmedRedirectChange(response, rulesetID, expected, position, definition) {
				return failf("Cloudflare accepted the write but its response did not confirm the change to redirect %s. Check %s redirect list %s.", id, helpCommandName, zone.Name)
			}
			report["action"] = o.action + "d"
		}
	}
	var previews []redirectURLPreview
	if len(o.testURLs) != 0 {
		previews = o.testURLs.simulate(zone.Name, rules, after)
		report["previews"] = previews
	}
	if o.json {
		return writeJSON(a.out, report, a.terminal)
	}
	if o.action == "move" {
		fmt.Fprintf(a.out, "Position: %d -> %d\n", index+1, position+1)
	}
	if changed && o.dryRun {
		fmt.Fprintf(a.out, "Would %s redirect in %s\n", o.action, zone.Name)
		printRedirectRule(a.out, index, rule)
		if o.action == "update" {
			printRedirectEdit(a.out, body, "New source")
		}
		if len(previews) != 0 {
			a.printRedirectPreviews(previews)
			return nil
		}
		fmt.Fprintf(a.out, "%s %s\n", method, path)
		if body != nil {
			_, err := a.out.Write(indentedJSON(body))
			return err
		}
		return nil
	}
	_, err := fmt.Fprintf(a.out, "Redirect %s in %s: %q (rule %s)\n", report["action"], zone.Name, name, id)
	if err == nil && o.action == "update" {
		err = printRedirectEdit(a.out, body, "Source")
	}
	if err == nil {
		a.printRedirectPreviews(previews)
	}
	return err
}

// Both PATCH and DELETE return the complete ruleset. Confirm the target and
// the original evaluation order, not just a successful HTTP status.
func confirmedRedirectChange(response map[string]any, rulesetID string, before []any, index int, body map[string]any) bool {
	id, after, err := redirectRuleset(response)
	if err != nil || id != rulesetID {
		return false
	}
	j := 0
	for i, raw := range before {
		if i == index && body == nil {
			continue
		}
		if j >= len(after) {
			return false
		}
		saved := after[j].(map[string]any)
		if saved["id"] != raw.(map[string]any)["id"] || i == index && !sameRedirectDefinition(saved, body) {
			return false
		}
		j++
	}
	return j == len(after)
}

// Compare the effective values, since Cloudflare can omit defaults in its
// response even if the request included them explicitly.
func sameRedirectDefinition(saved, body map[string]any) bool {
	from, destination, preserve := redirectAction(body)
	target, _ := mapValue(from["target_url"])
	expression, _ := target["expression"].(string)
	want := redirectSpec{destination: destination, targetExpression: expression, preserveQuery: preserve, status: redirectStatus(from)}
	return (saved["enabled"] != false) == (body["enabled"] != false) &&
		saved["expression"] == body["expression"] && saved["ref"] == body["ref"] &&
		stringValue(saved["description"]) == stringValue(body["description"]) && want.sameAction(saved)
}
