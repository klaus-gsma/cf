package app

import (
	"crypto/sha256"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

const redirectPhase = "http_request_dynamic_redirect"

type redirectSpec struct {
	source, destination    string
	name, targetExpression string
	disabled               bool
	status                 int
	preserveQuery          bool
	match                  redirectSourceMatch
}

func validateRedirectName(name string) error {
	if strings.TrimSpace(name) == "" || !utf8.ValidString(name) || strings.IndexFunc(name, unicode.IsControl) >= 0 {
		return failf("Use a non-empty, single-line redirect name.")
	}
	return nil
}

func (r redirectSpec) description() string {
	if r.name != "" {
		return r.name
	}
	source := r.source
	if len(r.match.prefixes) > 0 {
		source = strings.TrimSuffix(source, "/") + "/*"
		if strings.HasSuffix(r.match.prefixes[0], "?") {
			source = r.source + "?*"
		}
	}
	// Keep the two endpoints visible in the dashboard, even for long URLs.
	short := func(s string) string {
		if runes := []rune(s); len(runes) > 90 {
			return string(runes[:65]) + "…" + string(runes[len(runes)-24:])
		}
		return s
	}
	return fmt.Sprintf("%d: %s -> %s", r.status, short(source), short(r.destination))
}

func (r redirectSpec) ref() string {
	// Preserve the references used by existing exact redirects. For a broader
	// match, equivalent flag combinations and slash spellings share a ref.
	key := r.source
	if !r.match.isExact() {
		key = "match\x00" + r.match.expression()
	}
	sum := sha256.Sum256([]byte(key))
	return fmt.Sprintf("cf_redirect_%x", sum[:16])
}

// Only quotes and backslashes need escaping in a Rules language string literal.
// Sources have already been checked for control characters by the URL parser.
var redirectStringEscaper = strings.NewReplacer(`\`, `\\`, `"`, `\"`)

func redirectLiteral(value string) string { return `"` + redirectStringEscaper.Replace(value) + `"` }

func (r redirectSpec) rule() map[string]any {
	target := map[string]any{"value": r.destination}
	if r.targetExpression != "" {
		target = map[string]any{"expression": r.targetExpression}
	}
	return map[string]any{
		"ref":         r.ref(),
		"expression":  r.match.expression(),
		"action":      "redirect",
		"description": r.description(),
		"enabled":     !r.disabled,
		"action_parameters": map[string]any{
			"from_value": map[string]any{
				"target_url":            target,
				"status_code":           r.status,
				"preserve_query_string": r.preserveQuery,
			},
		},
	}
}

// Cloudflare omits preserve_query_string when it defaults to false.
func redirectAction(rule map[string]any) (from map[string]any, destination string, preserve bool) {
	params, _ := mapValue(rule["action_parameters"])
	from, _ = mapValue(params["from_value"])
	target, _ := mapValue(from["target_url"])
	if target["expression"] == nil {
		destination, _ = target["value"].(string)
	}
	if value, set := from["preserve_query_string"]; set {
		var ok bool
		if preserve, ok = value.(bool); !ok {
			destination = ""
		}
	}
	return from, destination, preserve
}

// Validated rules may omit Cloudflare's default status.
func redirectStatus(from map[string]any) int {
	if n, ok := parseJSONNumber(from["status_code"]); ok {
		return int(n)
	}
	return http.StatusMovedPermanently
}

func (r redirectSpec) sameAction(rule map[string]any) bool {
	from, destination, preserve := redirectAction(rule)
	if validateRedirectTarget(rule) != nil || preserve != r.preserveQuery {
		return false
	}
	target, _ := mapValue(from["target_url"])
	if r.targetExpression != "" {
		if target["expression"] != r.targetExpression {
			return false
		}
	} else if destination != r.destination {
		return false
	}
	return r.status == redirectStatus(from)
}

type redirectInspection struct {
	rulesetID, ruleID, shadowedBy, name, ref string
	rules                                    []any
}

// Compare behavior separately from the dashboard description. An add without
// --name also recognizes older rules and rules renamed in the dashboard.
func (r redirectSpec) inspect(envelope map[string]any) (redirectInspection, error) {
	id, rules, err := redirectRuleset(envelope)
	if err != nil {
		return redirectInspection{}, err
	}
	result := redirectInspection{rulesetID: id, rules: rules}
	ref, expectedExpression := r.ref(), r.match.expression()
	usedRefs := make(map[string]bool)
	var conflictID string
	var redirects []redirectHop
	for _, raw := range rules {
		rule, _ := mapValue(raw)
		usedRefs[stringValue(rule["ref"])] = true
		expression, _ := rule["expression"].(string)
		existingID, _ := rule["id"].(string)
		match := parseRedirectMatch(expression)
		active := rule["enabled"] != false
		if match.expression() != expectedExpression {
			// A host edit retains its ref. Only reuse a released source if
			// the old selection can be understood and no longer covers it.
			if rule["ref"] == ref && (match.pattern == nil || r.match.pattern == nil ||
				match.covers(r.match) || r.match.covers(match)) {
				conflictID = existingID
			}
			if r.name != "" && redirectSelected(rule, r.name) {
				return redirectInspection{}, failf("The name %q already identifies another redirect. Choose a unique name.", r.name)
			}
			if active && match.expression() != "" {
				// A redirect terminates evaluation even with a dynamic target.
				// Only rules before an existing identical rule can hide it.
				if result.ruleID == "" && result.shadowedBy == "" && match.covers(r.match) {
					result.shadowedBy = existingID
				}
				redirects = append(redirects, redirectRuleHop(match, rule))
			}
			continue
		}
		if !r.sameAction(rule) || result.ruleID != "" {
			return redirectInspection{}, failf("Existing redirect rule %s conflicts with the requested redirect. Inspect it before adding this source.", existingID)
		}
		if active == r.disabled {
			action := "enable"
			if active {
				action = "disable"
			}
			return redirectInspection{}, failf("Redirect %s already exists with a different enabled state. Use cf redirect %s to change it.", existingID, action)
		}
		if r.name != "" && rule["description"] != r.name {
			return redirectInspection{}, failf("Redirect %s already has this behavior. Use cf redirect rename to change its name.", existingID)
		}
		result.name, result.ref = stringValue(rule["description"]), stringValue(rule["ref"])
		result.ruleID = existingID
	}
	if result.ruleID == "" {
		if conflictID != "" {
			return redirectInspection{}, failf("Existing redirect rule %s conflicts with the requested redirect. Inspect it before adding this source.", conflictID)
		}
		if !r.disabled && r.wouldLoop(redirects) {
			return redirectInspection{}, failf("This redirect would cause a loop with existing redirects in ruleset %s.", id)
		}
		result.ref = ref
		for n := 2; usedRefs[result.ref]; n++ {
			result.ref = fmt.Sprintf("%s_%d", ref, n)
		}
	}
	return result, nil
}

func (a *App) readRedirectRules(zone zoneRef) (map[string]any, bool, error) {
	return a.client.getJSONOr404(a.ctx, a.client.base+"/zones/"+zone.ID+"/rulesets/phases/"+redirectPhase+"/entrypoint")
}

func (a *App) warnRedirectShadow(id string) {
	if id != "" {
		fmt.Fprintf(a.err, "Warning: earlier rule %s covers every URL this redirect matches. Cloudflare uses the first match, so this redirect will never run in the current order.\n", id)
	}
}

func (a *App) addRedirectRule(zone zoneRef, redirect redirectOptions) error {
	path := "/zones/" + zone.ID + "/rulesets"
	envelope, missing, err := a.readRedirectRules(zone)
	if err != nil {
		return err
	}
	var current redirectInspection
	rule := redirect.rule()
	body := rule
	if missing {
		body = map[string]any{"kind": "zone", "phase": redirectPhase, "name": "Redirect rules", "rules": []any{rule}}
	} else {
		current, err = redirect.inspect(envelope)
		if err != nil {
			return err
		}
		a.warnRedirectShadow(current.shadowedBy)
		rule["ref"] = current.ref
		path += "/" + current.rulesetID + "/rules"
	}

	action := "unchanged"
	report := map[string]any{
		"zone_id": zone.ID, "zone_name": zone.Name, "source": redirect.source,
		"destination": redirect.destination, "status_code": redirect.status, "dry_run": redirect.dryRun,
		"preserve_query_string": redirect.preserveQuery,
	}
	if !redirect.match.isExact() {
		report["match_expression"] = rule["expression"]
	}
	if current.ruleID == "" {
		action = "planned"
		report["request"] = map[string]any{"method": http.MethodPost, "path": path, "body": body}
		if !redirect.dryRun {
			response, err := a.client.requestJSON(a.ctx, http.MethodPost, a.client.base+path, body)
			if err != nil {
				return err
			}
			created, err := redirect.inspect(response)
			if err != nil {
				return failf("Cloudflare accepted the write but the redirect could not be confirmed: %v", err)
			}
			if created.ruleID == "" || created.name != redirect.description() || created.ref != rule["ref"] || current.rulesetID != "" && created.rulesetID != current.rulesetID {
				return failf("Cloudflare accepted the write but its response did not confirm this rule in the selected redirect ruleset.")
			}
			current, action = created, "created"
		}
	}
	name, ref := redirect.description(), stringValue(rule["ref"])
	if current.ruleID != "" {
		name, ref = current.name, current.ref
	}
	report["name"], report["ref"], report["enabled"] = name, ref, !redirect.disabled
	if redirect.targetExpression != "" {
		report["target_expression"] = redirect.targetExpression
	}
	report["action"] = action
	if current.rulesetID != "" {
		report["ruleset_id"] = current.rulesetID
	}
	if current.ruleID != "" {
		report["rule_id"] = current.ruleID
	}
	var previews []redirectURLPreview
	if len(redirect.testURLs) != 0 {
		after := current.rules
		if action == "planned" {
			after = append(slices.Clone(current.rules), rule)
		}
		previews = redirect.testURLs.simulate(zone.Name, current.rules, after)
		report["previews"] = previews
	}
	if redirect.json {
		return writeJSON(a.out, report, a.terminal)
	}
	queryNote := ""
	if redirect.preserveQuery {
		queryNote = ", preserving incoming query"
	}
	if redirect.disabled {
		queryNote += ", disabled"
	}
	summary := fmt.Sprintf("%d: %s -> %s", redirect.status, redirect.source, redirect.destination)
	if name != "" && name != summary {
		summary = fmt.Sprintf("%q (%s)", name, summary)
	}
	if redirect.dryRun && action == "planned" {
		_, err = fmt.Fprintf(a.out, "Would add redirect in %s: %s%s\n", zone.Name, summary, queryNote)
		if err == nil && len(previews) == 0 {
			_, err = fmt.Fprintf(a.out, "POST %s\n%s", path, indentedJSON(body))
		}
	} else {
		_, err = fmt.Fprintf(a.out, "Redirect %s in %s: %s%s\nRule ID: %s\n", action, zone.Name, summary, queryNote, current.ruleID)
	}
	if err == nil {
		a.printRedirectPreviews(previews)
	}
	return err
}
