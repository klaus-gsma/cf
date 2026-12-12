package app

import (
	"fmt"
	"maps"
	"net/http"
	"strings"
)

type redirectTransferStep struct {
	Action     string         `json:"action"`
	Rule       map[string]any `json:"rule"`
	ShadowedBy int            `json:"shadowed_by_position,omitempty"`
}

func samePortableRedirect(saved, body map[string]any) bool {
	if _, explicit := body["ref"]; !explicit {
		body = maps.Clone(body)
		body["ref"] = saved["ref"]
	}
	return sameRedirectDefinition(saved, body)
}

// Preflight all additions together. A conflict, unsupported translation or
// detectable loop in the last rule must stop the first write too.
func (a *App) planRedirectArchive(zone zoneRef, archive redirectArchive, existing []any) ([]redirectTransferStep, error) {
	rewrite := redirectZoneChange{archive.Zone, zone.Name}
	steps := make([]redirectTransferStep, 0, len(archive.Rules))
	// Positions are one-based, with -1 for an ambiguous source. Appending
	// cannot put a new rule ahead of one already present in the target.
	known := make(map[string]int)
	last := 0
	var chain []redirectHop
	var active []int
	for i, raw := range existing {
		rule := raw.(map[string]any)
		expr := stringValue(rule["expression"])
		match := parseRedirectMatch(expr)
		if m := match.expression(); m != "" {
			expr = m
		}
		if _, duplicate := known[expr]; duplicate {
			known[expr] = -1
		} else {
			known[expr] = i + 1
		}
		if rule["enabled"] != false {
			chain = append(chain, redirectRuleHop(match, rule))
			active = append(active, i+1)
		}
	}
	for i, raw := range archive.Rules {
		rule := raw.(map[string]any)
		if err := rewrite.rebase(rule); err != nil {
			return nil, failf("Redirect %d from %s: %v", i+1, archive.Zone, err)
		}
		if err := validatePortableRedirect(rule); err != nil {
			return nil, failf("Invalid redirect %d: %v", i+1, err)
		}
		expr := stringValue(rule["expression"])
		match := parseRedirectMatch(expr)
		if m := match.expression(); m != "" {
			expr = m
		}
		if position, exists := known[expr]; exists {
			if position < 0 || !samePortableRedirect(existing[position-1].(map[string]any), rule) {
				return nil, failf("Redirect %d conflicts with another rule for the same source. Inspect the destination with cf redirect list %s.", i+1, zone.Name)
			}
			if position < last {
				return nil, failf("Redirect %d already exists at position %d in %s. Appending would change source order. Use cf redirect move to reorder rules or transfer them individually with --rule.", i+1, position, zone.Name)
			}
			last = position
			steps = append(steps, redirectTransferStep{Action: "unchanged", Rule: rule})
			continue
		}
		for _, key := range []string{"ref", "description"} {
			if label := stringValue(rule[key]); label != "" {
				for _, other := range existing {
					if redirectSelected(other.(map[string]any), label) {
						return nil, failf("Redirect %d uses %q, which already identifies another rule.", i+1, label)
					}
				}
			}
		}
		last = len(existing) + 1
		step := redirectTransferStep{Action: "planned", Rule: rule}
		if rule["enabled"] != false {
			hop := redirectRuleHop(match, rule)
			for j, prior := range chain {
				if prior.match.covers(match) || strings.TrimSpace(stringValue(existing[active[j]-1].(map[string]any)["expression"])) == "true" {
					step.ShadowedBy = active[j]
					fmt.Fprintf(a.err, "Warning: redirect %d is fully covered by the earlier rule at position %d in %s. Use cf redirect move to change evaluation order.\n", i+1, active[j], zone.Name)
					break
				}
			}
			chain = append(chain, hop)
			active = append(active, last)
			if hop.loops(chain) {
				return nil, failf("Redirect %d would cause a loop in %s.", i+1, zone.Name)
			}
			if match.expression() == "" || hop.requests[0] == "" && hop.origin == "" && hop.replacement == "" {
				fmt.Fprintf(a.err, "Warning: redirect %d has a custom expression or relative target. Local loop checks are incomplete.\n", i+1)
			}
		}
		known[expr] = last
		existing = append(existing, rule)
		steps = append(steps, step)
	}
	return steps, nil
}

// Add one rule at the end, never replace a ruleset. The response contains
// the complete ruleset, so check the new rule and all prior IDs in order.
func (a *App) appendPortableRedirect(zone zoneRef, id string, before []any, rule map[string]any) (string, []any, error) {
	path := a.client.base + "/zones/" + zone.ID + "/rulesets"
	payload := rule
	if id == "" {
		payload = map[string]any{"kind": "zone", "phase": redirectPhase, "name": "Redirect rules", "rules": []any{rule}}
	} else {
		path += "/" + id + "/rules"
	}
	response, err := a.client.requestJSON(a.ctx, http.MethodPost, path, payload)
	if err != nil {
		return "", nil, err
	}
	savedID, after, err := redirectRuleset(response)
	if err != nil {
		return "", nil, err
	}
	if id != "" && savedID != id || len(after) != len(before)+1 || !samePortableRedirect(after[len(before)].(map[string]any), rule) {
		return "", nil, failf("Cloudflare did not confirm the appended rule.")
	}
	for i, previous := range before {
		current := after[i].(map[string]any)
		prior := previous.(map[string]any)
		if current["id"] != prior["id"] || !sameRedirectDefinition(current, prior) {
			return "", nil, failf("The destination ruleset changed during the transfer.")
		}
	}
	return savedID, after, nil
}

func (a *App) applyRedirectArchive(zone zoneRef, archive redirectArchive, o redirectTransfer) error {
	id, rules, err := a.redirectTransferRules(zone)
	if err != nil {
		return err
	}
	steps, err := a.planRedirectArchive(zone, archive, rules)
	if err != nil {
		return err
	}
	created := 0
	for i, step := range steps {
		if step.Action == "unchanged" || o.dryRun {
			continue
		}
		id, rules, err = a.appendPortableRedirect(zone, id, rules, step.Rule)
		if err != nil {
			return failf("Stopped at redirect %d after %d confirmed additions. Check cf redirect list %s before retrying. %v", i+1, created, zone.Name, err)
		}
		steps[i].Action = "created"
		created++
	}
	if o.json {
		return writeJSON(a.out, map[string]any{
			"source_zone": archive.Zone, "zone_name": zone.Name, "zone_id": zone.ID,
			"dry_run": o.dryRun, "rules": steps,
		}, a.terminal)
	}
	a.println("Redirect %s from %s to %s", o.action, archive.Zone, zone.Name)
	if len(steps) == 0 {
		a.println("No redirects to transfer.")
	}
	for _, step := range steps {
		source, destination := redirectSummaryURLs(step.Rule)
		from, _, preserve := redirectAction(step.Rule)
		state := []string{fmt.Sprintf("HTTP %d", redirectStatus(from))}
		if step.Rule["enabled"] == false {
			state = append(state, "disabled")
		}
		if preserve {
			state = append(state, "keep query")
		}
		a.println("  %-9s %s -> %s [%s]", step.Action, safeProfileText(source), safeProfileText(destination), strings.Join(state, ", "))
	}
	return nil
}
