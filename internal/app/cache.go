package app

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"unicode"
)

const cacheRulesPhase = "http_request_cache_settings"

type cacheOptions struct {
	zone           string
	jsonOutput     bool
	yes            bool
	expression     string
	description    string
	descriptionSet bool
	params         string
	cache          string
	ref            string
	refSet         bool
	enabled        string
	positionType   string
	positionValue  string
	rest           []string
}

func (a *App) runCache(args []string) error {
	if len(args) == 0 {
		io.WriteString(a.out, helpText(a.out, "cache"))
		return silentExit(1)
	}
	switch args[0] {
	case "rules", "rule":
		return a.runCacheRules(args[1:])
	case "purge":
		return a.runCachePurge(args[1:])
	case "wordpress", "wp":
		return a.runWordPress(args[1:])
	default:
		io.WriteString(a.out, helpText(a.out, "cache"))
		return silentExit(1)
	}
}

var cacheHostLabelPattern = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$`)

func normalizeCacheHost(value string) (string, error) {
	host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(value), "."))
	if host == "" {
		return "", failf("cache host cannot be empty.")
	}
	if len(host) > 253 {
		return "", failf("Invalid cache host '%s': hostname is too long.", host)
	}
	if !strings.Contains(host, ".") {
		return "", failf("Invalid cache host '%s': pass a fully-qualified hostname.", host)
	}
	if strings.ContainsAny(host, "/:* \t\r\n") {
		return "", failf("Invalid cache host '%s': paths, ports, wildcards, and whitespace are not allowed.", host)
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) < 1 || len(label) > 63 || !cacheHostLabelPattern.MatchString(label) {
			return "", failf("Invalid cache host '%s'. Use ASCII/punycode DNS labels.", host)
		}
	}
	return host, nil
}

func (a *App) runCacheRules(args []string) error {
	if len(args) == 0 {
		io.WriteString(a.out, helpText(a.out, "cache rules"))
		return silentExit(1)
	}
	action := args[0]
	rest := args[1:]
	switch action {
	case "list", "ls":
		return a.runCacheRulesList(rest)
	case "get", "show":
		return a.runCacheRulesGet(rest)
	case "add", "create":
		return a.runCacheRulesAdd(rest)
	case "update", "set":
		return a.runCacheRulesUpdate(rest)
	case "enable":
		return a.runCacheRulesEnabled(true, rest)
	case "disable":
		return a.runCacheRulesEnabled(false, rest)
	case "delete", "del", "rm":
		return a.runCacheRulesDelete(rest)
	default:
		io.WriteString(a.out, helpText(a.out, "cache rules"))
		return silentExit(1)
	}
}

func parseCacheOptions(args []string, defaultZone string) (cacheOptions, error) {
	options := cacheOptions{zone: defaultZone}
	setPosition := func(kind, value string) error {
		if options.positionType != "" {
			return failf("Use only one position flag: --before, --after, --first, --last, or --index.")
		}
		options.positionType = kind
		options.positionValue = value
		return nil
	}
	next := func(option string) (string, error) {
		if len(args) == 0 {
			return "", failf("%s requires a value.", option)
		}
		value := args[0]
		args = args[1:]
		return value, nil
	}
	nonempty := func(option string) (string, error) {
		value, err := next(option)
		if err != nil {
			return "", err
		}
		if value == "" {
			return "", failf("%s requires a non-empty value.", option)
		}
		return value, nil
	}

	for len(args) > 0 {
		arg := args[0]
		args = args[1:]
		switch {
		case arg == "--zone":
			value, err := nonempty(arg)
			if err != nil {
				return options, err
			}
			options.zone = value
		case strings.HasPrefix(arg, "--zone="):
			options.zone = strings.TrimPrefix(arg, "--zone=")
		case arg == "--json":
			options.jsonOutput = true
		case arg == "--yes" || arg == "-y":
			options.yes = true
		case arg == "--expression" || arg == "--expr":
			value, err := nonempty(arg)
			if err != nil {
				return options, err
			}
			options.expression = value
		case strings.HasPrefix(arg, "--expression=") || strings.HasPrefix(arg, "--expr="):
			options.expression = strings.SplitN(arg, "=", 2)[1]
		case arg == "--description" || arg == "--desc":
			value, err := next(arg)
			if err != nil {
				return options, err
			}
			options.description, options.descriptionSet = value, true
		case strings.HasPrefix(arg, "--description=") || strings.HasPrefix(arg, "--desc="):
			options.description, options.descriptionSet = strings.SplitN(arg, "=", 2)[1], true
		case arg == "--params" || arg == "--parameters" || arg == "--action-parameters":
			value, err := nonempty(arg)
			if err != nil {
				return options, err
			}
			options.params = value
		case strings.HasPrefix(arg, "--params=") || strings.HasPrefix(arg, "--parameters=") || strings.HasPrefix(arg, "--action-parameters="):
			options.params = strings.SplitN(arg, "=", 2)[1]
		case arg == "--cache":
			value, err := nonempty(arg)
			if err != nil {
				return options, err
			}
			options.cache = value
		case strings.HasPrefix(arg, "--cache="):
			options.cache = strings.TrimPrefix(arg, "--cache=")
		case arg == "--ref":
			value, err := nonempty(arg)
			if err != nil {
				return options, err
			}
			options.ref, options.refSet = value, true
		case strings.HasPrefix(arg, "--ref="):
			options.ref, options.refSet = strings.TrimPrefix(arg, "--ref="), true
		case arg == "--enabled":
			value, err := nonempty(arg)
			if err != nil {
				return options, err
			}
			options.enabled = value
		case strings.HasPrefix(arg, "--enabled="):
			options.enabled = strings.TrimPrefix(arg, "--enabled=")
		case arg == "--before" || arg == "--after":
			value, err := nonempty(arg)
			if err != nil {
				return options, err
			}
			if err := setPosition(strings.TrimPrefix(arg, "--"), value); err != nil {
				return options, err
			}
		case strings.HasPrefix(arg, "--before=") || strings.HasPrefix(arg, "--after="):
			kind, value, _ := strings.Cut(strings.TrimPrefix(arg, "--"), "=")
			if err := setPosition(kind, value); err != nil {
				return options, err
			}
		case arg == "--first":
			if err := setPosition("before", ""); err != nil {
				return options, err
			}
		case arg == "--last":
			if err := setPosition("after", ""); err != nil {
				return options, err
			}
		case arg == "--index":
			value, err := nonempty(arg)
			if err != nil {
				return options, err
			}
			if err := setPosition("index", value); err != nil {
				return options, err
			}
		case strings.HasPrefix(arg, "--index="):
			value := strings.TrimPrefix(arg, "--index=")
			if value == "" {
				return options, failf("--index requires a non-empty value.")
			}
			if err := setPosition("index", value); err != nil {
				return options, err
			}
		case arg == "--":
			options.rest = append(options.rest, args...)
			args = nil
		case strings.HasPrefix(arg, "--"):
			return options, failf("Unknown argument: %s", arg)
		default:
			options.rest = append(options.rest, arg)
		}
	}
	return options, nil
}

func (options cacheOptions) hasRuleChanges() bool {
	return options.expression != "" || options.descriptionSet || options.params != "" ||
		options.cache != "" || options.refSet || options.enabled != "" || options.positionType != ""
}

func (options cacheOptions) hasUnsupportedReadFlags() bool {
	return options.yes || options.hasRuleChanges()
}

func strictBool(raw string) (bool, error) {
	switch raw {
	case "true", "TRUE", "yes", "YES", "1":
		return true, nil
	case "false", "FALSE", "no", "NO", "0":
		return false, nil
	default:
		return false, failf("Expected boolean true or false (got: %s)", raw)
	}
}

func (a *App) resolveCacheZone(options cacheOptions) (zoneRef, error) {
	if options.zone == "" {
		return zoneRef{}, failf("cache rules commands require --zone <zone-name|zone-id>.")
	}
	zone, err := a.resolveZone(a.ctx, options.zone, options.zone)
	if err != nil {
		return zoneRef{}, err
	}
	if zone.Name == "" {
		zone.Name = zone.ID
	}
	return zone, nil
}

func (a *App) fetchCacheRuleset(zoneID string) (map[string]any, bool, error) {
	endpoint := fmt.Sprintf("%s/zones/%s/rulesets/phases/%s/entrypoint", a.client.base, zoneID, cacheRulesPhase)
	envelope, missing, err := a.client.getJSONOr404(a.ctx, endpoint)
	if err != nil || missing {
		return nil, missing, err
	}
	ruleset, err := envelopeResultMap(envelope)
	return ruleset, false, err
}

func cacheRules(ruleset map[string]any) []any {
	if rules, ok := ruleset["rules"].([]any); ok {
		return rules
	}
	return []any{}
}

func findCacheRule(ruleset map[string]any, ref string) (map[string]any, error) {
	var matches []map[string]any
	for _, raw := range cacheRules(ruleset) {
		rule, ok := raw.(map[string]any)
		if ok && (stringValue(rule["id"]) == ref || stringValue(rule["ref"]) == ref) {
			matches = append(matches, rule)
		}
	}
	switch len(matches) {
	case 0:
		return nil, failf("Could not find cache rule '%s'. Use 'cf cache rules list --zone <zone>' to see rule IDs and refs.", ref)
	case 1:
		return matches[0], nil
	default:
		return nil, failf("More than one cache rule matches '%s'; pass the rule id.", ref)
	}
}

func cachePosition(ruleset map[string]any, options cacheOptions) (map[string]any, error) {
	switch options.positionType {
	case "":
		return nil, nil
	case "before", "after":
		var ruleID string
		if options.positionValue != "" {
			rule, err := findCacheRule(ruleset, options.positionValue)
			if err != nil {
				return nil, err
			}
			ruleID = stringValue(rule["id"])
		} else {
			rules := cacheRules(ruleset)
			if len(rules) > 0 {
				index := 0
				if options.positionType == "after" {
					index = len(rules) - 1
				}
				if rule, ok := rules[index].(map[string]any); ok {
					ruleID = stringValue(rule["id"])
				}
			}
		}
		if ruleID == "" {
			return nil, nil
		}
		return map[string]any{options.positionType: ruleID}, nil
	case "index":
		if !allDigits(options.positionValue) {
			return nil, failf("--index must be a positive integer.")
		}
		index, err := strconv.Atoi(options.positionValue)
		if err != nil || index < 1 {
			return nil, failf("--index must be a positive integer.")
		}
		return map[string]any{"index": index}, nil
	default:
		return nil, failf("Unsupported cache rule position: %s", options.positionType)
	}
}

func cacheParams(options cacheOptions) (map[string]any, error) {
	params := map[string]any{}
	if options.params != "" {
		var data []byte
		if strings.HasPrefix(options.params, "@") {
			path := strings.TrimPrefix(options.params, "@")
			info, err := os.Stat(path)
			if err != nil || !info.Mode().IsRegular() {
				return nil, failf("Cache rule params file not found: %s", path)
			}
			data, err = os.ReadFile(path)
			if err != nil {
				return nil, failf("Cache rule params file not found: %s", path)
			}
		} else {
			data = []byte(options.params)
		}
		if err := decodeJSON(data, &params); err != nil || params == nil {
			return nil, failf("--params must be a JSON object (example: '{\"cache\":true}').")
		}
	}
	if options.cache != "" {
		value, err := strictBool(options.cache)
		if err != nil {
			return nil, err
		}
		params["cache"] = value
	}
	if len(params) == 0 {
		params["cache"] = true
	}
	return params, nil
}

func newCacheRule(options cacheOptions, params, position map[string]any) (map[string]any, error) {
	enabled := true
	var err error
	if options.enabled != "" {
		enabled, err = strictBool(options.enabled)
		if err != nil {
			return nil, err
		}
	}
	rule := map[string]any{
		"action": "set_cache_settings", "expression": options.expression,
		"action_parameters": params, "enabled": enabled,
	}
	if options.descriptionSet {
		rule["description"] = options.description
	}
	if options.refSet {
		rule["ref"] = options.ref
	}
	if len(position) > 0 {
		rule["position"] = position
	}
	return rule, nil
}

func updatedCacheRule(existing map[string]any, options cacheOptions, position map[string]any) (map[string]any, error) {
	params := existing["action_parameters"]
	if params == nil {
		params = map[string]any{"cache": true}
	}
	rule := map[string]any{
		"action": "set_cache_settings", "expression": existing["expression"],
		"action_parameters": params,
	}
	for _, key := range []string{"description", "enabled", "ref"} {
		if value, ok := existing[key]; ok {
			rule[key] = value
		}
	}
	if options.expression != "" {
		rule["expression"] = options.expression
	}
	if options.descriptionSet {
		rule["description"] = options.description
	}
	if options.params != "" || options.cache != "" {
		value, err := cacheParams(options)
		if err != nil {
			return nil, err
		}
		rule["action_parameters"] = value
	}
	if options.enabled != "" {
		value, err := strictBool(options.enabled)
		if err != nil {
			return nil, err
		}
		rule["enabled"] = value
	}
	if options.refSet {
		rule["ref"] = options.ref
	}
	if len(position) > 0 {
		rule["position"] = position
	}
	return rule, nil
}

func (a *App) runCacheRulesList(args []string) error {
	options, err := parseCacheOptions(args, a.env.Get("CF_ZONE_ID"))
	if err != nil {
		return err
	}
	if len(options.rest) != 0 {
		return failf("Unknown argument: %s", strings.Join(options.rest, " "))
	}
	if options.hasUnsupportedReadFlags() {
		return failf("Unsupported flag(s) for cache rules list.")
	}
	zone, err := a.resolveCacheZone(options)
	if err != nil {
		return err
	}
	ruleset, missing, err := a.fetchCacheRuleset(zone.ID)
	if err != nil {
		return err
	}
	if missing {
		if options.jsonOutput {
			return writeJSON(a.out, []any{}, a.terminal)
		}
		a.println("no cache rules found")
		return nil
	}
	rules := cacheRules(ruleset)
	if options.jsonOutput {
		return writeJSON(a.out, rules, a.terminal)
	}
	return a.printCacheRules(rules)
}

func (a *App) runCacheRulesGet(args []string) error {
	options, err := parseCacheOptions(args, a.env.Get("CF_ZONE_ID"))
	if err != nil {
		return err
	}
	if len(options.rest) != 1 {
		io.WriteString(a.out, helpText(a.out, "cache rules"))
		return silentExit(1)
	}
	if options.hasUnsupportedReadFlags() {
		return failf("Unsupported flag(s) for cache rules get.")
	}
	zone, err := a.resolveCacheZone(options)
	if err != nil {
		return err
	}
	ruleset, missing, err := a.fetchCacheRuleset(zone.ID)
	if err != nil {
		return err
	}
	if missing {
		return failf("No cache rules entry point exists for zone '%s'.", zone.Name)
	}
	rule, err := findCacheRule(ruleset, options.rest[0])
	if err != nil {
		return err
	}
	return writeJSON(a.out, rule, options.jsonOutput && a.terminal || !options.jsonOutput)
}

func (a *App) runCacheRulesAdd(args []string) error {
	options, err := parseCacheOptions(args, a.env.Get("CF_ZONE_ID"))
	if err != nil {
		return err
	}
	if len(options.rest) != 0 {
		return failf("Unknown argument: %s", strings.Join(options.rest, " "))
	}
	if options.expression == "" {
		return failf("cache rules add requires --expression <expr>.")
	}
	if options.yes {
		return failf("--yes is not supported for cache rules add.")
	}
	zone, err := a.resolveCacheZone(options)
	if err != nil {
		return err
	}
	params, err := cacheParams(options)
	if err != nil {
		return err
	}
	ruleset, missing, err := a.fetchCacheRuleset(zone.ID)
	if err != nil {
		return err
	}
	previousCount := 0
	var envelope map[string]any
	if !missing {
		previousCount = len(cacheRules(ruleset))
		position, err := cachePosition(ruleset, options)
		if err != nil {
			return err
		}
		rule, err := newCacheRule(options, params, position)
		if err != nil {
			return err
		}
		rulesetID := stringValue(ruleset["id"])
		envelope, err = a.client.requestJSON(a.ctx, http.MethodPost,
			fmt.Sprintf("%s/zones/%s/rulesets/%s/rules", a.client.base, zone.ID, rulesetID), rule)
		if err != nil {
			return err
		}
	} else {
		if (options.positionType == "before" || options.positionType == "after") && options.positionValue != "" || options.positionType == "index" {
			return failf("Cannot position a cache rule relative to another rule before the cache rules entry point exists.")
		}
		rule, err := newCacheRule(options, params, nil)
		if err != nil {
			return err
		}
		payload := map[string]any{
			"name": "Cache Rules", "description": "Set cache settings for incoming requests",
			"kind": "zone", "phase": cacheRulesPhase, "rules": []any{rule},
		}
		envelope, err = a.client.requestJSON(a.ctx, http.MethodPost,
			fmt.Sprintf("%s/zones/%s/rulesets", a.client.base, zone.ID), payload)
		if err != nil {
			return err
		}
	}
	result := envelopeResult(envelope)
	if options.jsonOutput {
		return writeJSON(a.out, result, a.terminal)
	}
	created, err := cacheRuleAfterMutation(result, previousCount, options.ref)
	if err != nil {
		return err
	}
	printCacheRuleSummary(a.out, "created cache rule", created)
	return nil
}

func (a *App) runCacheRulesUpdate(args []string) error {
	options, err := parseCacheOptions(args, a.env.Get("CF_ZONE_ID"))
	if err != nil {
		return err
	}
	if len(options.rest) != 1 {
		io.WriteString(a.out, helpText(a.out, "cache rules"))
		return silentExit(1)
	}
	if options.yes {
		return failf("--yes is not supported for cache rules update.")
	}
	if !options.hasRuleChanges() {
		return failf("cache rules update needs at least one change flag.")
	}
	zone, err := a.resolveCacheZone(options)
	if err != nil {
		return err
	}
	ruleset, missing, err := a.fetchCacheRuleset(zone.ID)
	if err != nil {
		return err
	}
	if missing {
		return failf("No cache rules entry point exists for zone '%s'.", zone.Name)
	}
	existing, err := findCacheRule(ruleset, options.rest[0])
	if err != nil {
		return err
	}
	position, err := cachePosition(ruleset, options)
	if err != nil {
		return err
	}
	payload, err := updatedCacheRule(existing, options, position)
	if err != nil {
		return err
	}
	rulesetID, ruleID := stringValue(ruleset["id"]), stringValue(existing["id"])
	envelope, err := a.client.requestJSON(a.ctx, http.MethodPatch,
		fmt.Sprintf("%s/zones/%s/rulesets/%s/rules/%s", a.client.base, zone.ID, rulesetID, ruleID), payload)
	if err != nil {
		return err
	}
	result := envelopeResult(envelope)
	if options.jsonOutput {
		return writeJSON(a.out, result, a.terminal)
	}
	lookup := ruleID
	if options.ref != "" {
		lookup = options.ref
	}
	updated, err := cacheRuleAfterUpdate(result, lookup)
	if err != nil {
		return err
	}
	printCacheRuleSummary(a.out, "updated cache rule", updated)
	return nil
}

func (a *App) runCacheRulesEnabled(enabled bool, args []string) error {
	if len(args) == 0 || args[0] == "" {
		io.WriteString(a.out, helpText(a.out, "cache rules"))
		return silentExit(1)
	}
	rewritten := append([]string{args[0], "--enabled", strconv.FormatBool(enabled)}, args[1:]...)
	return a.runCacheRulesUpdate(rewritten)
}

func (a *App) runCacheRulesDelete(args []string) error {
	options, err := parseCacheOptions(args, a.env.Get("CF_ZONE_ID"))
	if err != nil {
		return err
	}
	if len(options.rest) != 1 {
		io.WriteString(a.out, helpText(a.out, "cache rules"))
		return silentExit(1)
	}
	if options.hasRuleChanges() {
		return failf("Unsupported flag(s) for cache rules delete.")
	}
	zone, err := a.resolveCacheZone(options)
	if err != nil {
		return err
	}
	ruleset, missing, err := a.fetchCacheRuleset(zone.ID)
	if err != nil {
		return err
	}
	if missing {
		return failf("No cache rules entry point exists for zone '%s'.", zone.Name)
	}
	existing, err := findCacheRule(ruleset, options.rest[0])
	if err != nil {
		return err
	}
	if !options.yes {
		printCacheRuleSummary(a.err, "refusing to delete cache rule without --yes:", existing)
		return silentExit(2)
	}
	rulesetID, ruleID := stringValue(ruleset["id"]), stringValue(existing["id"])
	envelope, err := a.client.requestJSON(a.ctx, http.MethodDelete,
		fmt.Sprintf("%s/zones/%s/rulesets/%s/rules/%s", a.client.base, zone.ID, rulesetID, ruleID), nil)
	if err != nil {
		return err
	}
	if options.jsonOutput {
		return writeJSON(a.out, envelopeResult(envelope), a.terminal)
	}
	a.println("deleted cache rule id=%s", ruleID)
	return nil
}

func cacheRuleAfterMutation(result any, previousCount int, ref string) (map[string]any, error) {
	if ruleset, ok := result.(map[string]any); ok {
		if _, hasRules := ruleset["rules"].([]any); hasRules {
			if ref != "" {
				if rule, err := findCacheRule(ruleset, ref); err == nil {
					return rule, nil
				}
			}
			rules := cacheRules(ruleset)
			if previousCount >= 0 && previousCount < len(rules) {
				if rule, ok := rules[previousCount].(map[string]any); ok {
					return rule, nil
				}
			}
			if len(rules) > 0 {
				if rule, ok := rules[len(rules)-1].(map[string]any); ok {
					return rule, nil
				}
			}
			return nil, failf("Cloudflare returned an invalid cache rules result.")
		}
		return ruleset, nil
	}
	return nil, failf("Cloudflare returned an invalid cache rule result.")
}

func cacheRuleAfterUpdate(result any, ref string) (map[string]any, error) {
	ruleset, ok := result.(map[string]any)
	if !ok {
		return nil, failf("Cloudflare returned an invalid cache rule result.")
	}
	if _, hasRules := ruleset["rules"].([]any); hasRules {
		return findCacheRule(ruleset, ref)
	}
	return ruleset, nil
}

func (a *App) printCacheRules(rules []any) error {
	if len(rules) == 0 {
		a.println("no cache rules found")
		return nil
	}
	for index, raw := range rules {
		rule, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		enabled := true
		if value, exists := rule["enabled"]; exists {
			if boolean, ok := value.(bool); ok {
				enabled = boolean
			}
		}
		ref := stringValue(rule["ref"])
		if ref == "" {
			ref = "-"
		}
		fmt.Fprintf(a.out, "%d. enabled=%t id=%s ref=%s", index+1, enabled, stringValue(rule["id"]), ref)
		if description := stringValue(rule["description"]); description != "" {
			fmt.Fprintf(a.out, " description=%s", bashQuote(description))
		}
		params := rule["action_parameters"]
		if params == nil {
			params = map[string]any{}
		}
		fmt.Fprintf(a.out, " expression=%s params=%s\n", bashQuote(stringValue(rule["expression"])), jsonString(params))
	}
	return nil
}

func printCacheRuleSummary(writer io.Writer, prefix string, rule map[string]any) {
	enabled := true
	if value, exists := rule["enabled"]; exists {
		if boolean, ok := value.(bool); ok {
			enabled = boolean
		}
	}
	fmt.Fprintf(writer, "%s id=%s", prefix, stringValue(rule["id"]))
	if ref := stringValue(rule["ref"]); ref != "" {
		fmt.Fprintf(writer, " ref=%s", ref)
	}
	fmt.Fprintf(writer, " enabled=%t", enabled)
	if description := stringValue(rule["description"]); description != "" {
		fmt.Fprintf(writer, " description=%s", description)
	}
	fmt.Fprintln(writer)
}

func bashQuote(value string) string {
	if value == "" {
		return "''"
	}
	if strings.IndexFunc(value, func(current rune) bool {
		return unicode.IsControl(current) || current == '\u2028' || current == '\u2029'
	}) >= 0 {
		var result strings.Builder
		result.WriteString("$'")
		for _, current := range value {
			switch current {
			case '\a':
				result.WriteString(`\a`)
			case '\b':
				result.WriteString(`\b`)
			case '\x1b':
				result.WriteString(`\E`)
			case '\f':
				result.WriteString(`\f`)
			case '\n':
				result.WriteString(`\n`)
			case '\r':
				result.WriteString(`\r`)
			case '\t':
				result.WriteString(`\t`)
			case '\v':
				result.WriteString(`\v`)
			case '\\':
				result.WriteString(`\\`)
			case '\'':
				result.WriteString(`\'`)
			default:
				switch {
				case unicode.IsControl(current) && current < 0x100:
					fmt.Fprintf(&result, `\x%02x`, current)
				case (unicode.IsControl(current) || current == '\u2028' || current == '\u2029') && current <= 0xffff:
					fmt.Fprintf(&result, `\u%04x`, current)
				case unicode.IsControl(current) || current == '\u2028' || current == '\u2029':
					fmt.Fprintf(&result, `\U%08x`, current)
				default:
					result.WriteRune(current)
				}
			}
		}
		result.WriteByte('\'')
		return result.String()
	}
	var result strings.Builder
	for _, current := range value {
		if unicode.IsLetter(current) || unicode.IsDigit(current) || strings.ContainsRune("_@%+=:,./-", current) {
			result.WriteRune(current)
		} else {
			result.WriteByte('\\')
			result.WriteRune(current)
		}
	}
	return result.String()
}

// Keep encoding/json referenced here because cache parameter values intentionally
// retain json.Number values decoded by the shared JSON decoder.
var _ json.Number
