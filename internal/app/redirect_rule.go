package app

import (
	"crypto/sha256"
	"fmt"
	"net/http"
	"strings"
)

const redirectPhase = "http_request_dynamic_redirect"

type staticRedirect struct {
	source, destination string
	status              int
	preserveQuery       bool
	match               redirectSourceMatch
}

func (r staticRedirect) ref() string {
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

func (r staticRedirect) rule() map[string]any {
	return map[string]any{
		"ref":        r.ref(),
		"expression": r.match.expression(),
		"action":     "redirect",
		"enabled":    true,
		"action_parameters": map[string]any{
			"from_value": map[string]any{
				"target_url":            map[string]any{"value": r.destination},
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

func (r staticRedirect) sameAction(rule map[string]any) bool {
	from, destination, preserve := redirectAction(rule)
	if destination != r.destination || preserve != r.preserveQuery {
		return false
	}
	if code, set := from["status_code"]; set {
		n, ok := parseJSONNumber(code)
		return ok && n == float64(r.status)
	}
	return r.status == http.StatusMovedPermanently // Cloudflare's default is 301.
}

type redirectInspection struct {
	rulesetID, ruleID, shadowedBy string
}

// Return the existing rule ID when its static redirect already has the desired
// behavior. A stable ref also detects manually edited or disabled CLI rules.
func (r staticRedirect) inspect(envelope map[string]any) (redirectInspection, error) {
	entry, err := envelopeResultMap(envelope)
	if err != nil {
		return redirectInspection{}, err
	}
	id, _ := entry["id"].(string)
	rules, ok := arrayValue(entry["rules"])
	if !isHexID(id) || entry["kind"] != "zone" || entry["phase"] != redirectPhase || !ok {
		return redirectInspection{}, failf("Cloudflare returned an invalid zone redirect ruleset.")
	}
	result := redirectInspection{rulesetID: id}
	ref, expectedExpression := r.ref(), r.match.expression()
	var redirects []redirectHop
	for _, raw := range rules {
		rule, _ := mapValue(raw)
		expression, _ := rule["expression"].(string)
		existingID, _ := rule["id"].(string)
		if expression == "" || !isHexID(existingID) {
			return redirectInspection{}, failf("Cloudflare returned incomplete rule data for redirect ruleset %s.", id)
		}
		match := parseRedirectMatch(expression)
		enabled, set := rule["enabled"]
		active := rule["action"] == "redirect" && (!set || enabled == true)
		sameSource := match.expression() == expectedExpression
		if !sameSource && rule["ref"] != ref {
			if active && (len(match.exact) != 0 || len(match.prefixes) != 0) {
				// A redirect terminates evaluation even with a dynamic target.
				// Only rules before an existing identical rule can hide it.
				if result.ruleID == "" && result.shadowedBy == "" && match.covers(r.match) {
					result.shadowedBy = existingID
				}
				_, target, preserve := redirectAction(rule)
				redirects = append(redirects, newRedirectHop(match, target, preserve))
			}
			continue
		}
		if !active || !sameSource || !r.sameAction(rule) {
			return redirectInspection{}, failf("Existing redirect rule %s conflicts with the requested redirect. Inspect it before adding this source.", existingID)
		}
		result.ruleID = existingID
	}
	if result.ruleID == "" && r.wouldLoop(redirects) {
		return redirectInspection{}, failf("This redirect would cause a loop with existing redirects in ruleset %s.", id)
	}
	return result, nil
}

func (a *App) addRedirectRule(zone zoneRef, redirect staticRedirect, dryRun, jsonOutput bool) error {
	path := "/zones/" + zone.ID + "/rulesets"
	envelope, missing, err := a.client.getJSONOr404(a.ctx, a.client.base+path+"/phases/"+redirectPhase+"/entrypoint")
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
		if current.shadowedBy != "" {
			fmt.Fprintf(a.err, "Warning: earlier rule %s covers every URL this redirect matches. Cloudflare uses the first match, so this redirect will never run in the current order.\n", current.shadowedBy)
		}
		path += "/" + current.rulesetID + "/rules"
	}

	action := "unchanged"
	report := map[string]any{
		"zone_id": zone.ID, "zone_name": zone.Name, "source": redirect.source,
		"destination": redirect.destination, "status_code": redirect.status, "dry_run": dryRun,
		"preserve_query_string": redirect.preserveQuery,
	}
	if !redirect.match.isExact() {
		report["match_expression"] = rule["expression"]
	}
	if current.ruleID == "" {
		action = "planned"
		report["request"] = map[string]any{"method": http.MethodPost, "path": path, "body": body}
		if !dryRun {
			response, err := a.client.requestJSON(a.ctx, http.MethodPost, a.client.base+path, body)
			if err != nil {
				return err
			}
			created, err := redirect.inspect(response)
			if err != nil {
				return failf("Cloudflare accepted the write but the redirect could not be confirmed: %v", err)
			}
			if created.ruleID == "" || current.rulesetID != "" && created.rulesetID != current.rulesetID {
				return failf("Cloudflare accepted the write but its response did not confirm this rule in the selected redirect ruleset.")
			}
			current, action = created, "created"
		}
	}
	report["action"] = action
	if current.rulesetID != "" {
		report["ruleset_id"] = current.rulesetID
	}
	if current.ruleID != "" {
		report["rule_id"] = current.ruleID
	}
	if jsonOutput {
		return writeJSON(a.out, report, a.terminal)
	}
	queryNote := ""
	if redirect.preserveQuery {
		queryNote = ", preserving incoming query"
	}
	if dryRun && action == "planned" {
		_, err = fmt.Fprintf(a.out, "Would add redirect in %s (%s): %s -> %s (HTTP %d%s)\nPOST %s\n%s", zone.Name, zone.ID, redirect.source, redirect.destination, redirect.status, queryNote, path, indentedJSON(body))
	} else {
		_, err = fmt.Fprintf(a.out, "Redirect %s in %s (%s): %s -> %s (HTTP %d%s, rule %s)\n", action, zone.Name, zone.ID, redirect.source, redirect.destination, redirect.status, queryNote, current.ruleID)
	}
	return err
}
