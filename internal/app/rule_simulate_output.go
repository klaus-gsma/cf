package app

import (
	"fmt"
	"net/http"
	"strings"
)

// These options only affect the displayed trace. The simulation is always
// performed for the complete request across applicable products.
type ruleTraceView struct {
	only         string
	all, explain bool
}

type ruleTraceRow struct {
	step  map[string]any
	depth int
}

func (a *App) printRuleTrace(result map[string]any, view ruleTraceView) error {
	rows, err := view.appendRows(nil, result["trace"], 0, "")
	if err != nil {
		return err
	}
	// A trace can have no HTTP status, including a zero in the API example.
	if code, ok := parseJSONNumber(result["status_code"]); ok && code >= 100 && code <= 599 && code == float64(int(code)) {
		a.println("  Simulated status  %s", strings.TrimSpace(fmt.Sprintf("%d %s", int(code), http.StatusText(int(code)))))
	}
	if view.only != "" {
		a.println("  Showing %s only. The simulation covers all applicable products.", view.only)
	}
	steps, _ := arrayValue(result["trace"])
	switch {
	case len(steps) == 0:
		a.println("Cloudflare returned no simulation steps.")
	case len(rows) == 0 && view.only != "" && view.all:
		a.println("No steps for --only %s. Remove --only to see other products.", view.only)
	case len(rows) == 0 && view.only != "":
		a.println("No matching steps for --only %s. Use --all to include misses or remove --only to see other products.", view.only)
	case len(rows) == 0:
		a.println("Cloudflare reported no matching steps. Use --all to see every evaluated step.")
	case view.explain:
		a.println("  Steps appear in evaluation order. Indented rules belong to the group above them.")
	}
	for _, row := range rows {
		a.printRuleTraceRow(row, view)
	}
	return nil
}

// Record parents before their children, then drop any branch with no match.
// Cloudflare can omit matched on a container even when a nested rule matched.
func (view ruleTraceView) appendRows(rows []ruleTraceRow, trace any, depth int, parentProduct string) ([]ruleTraceRow, error) {
	if trace == nil {
		return rows, nil
	}
	steps, ok := arrayValue(trace)
	if !ok || depth > 64 {
		return nil, failf("Cloudflare returned an invalid simulation result. Use --json to inspect it.")
	}
	for _, raw := range steps {
		step, ok := mapValue(raw)
		if !ok || step == nil {
			return nil, failf("Cloudflare returned an invalid simulation step. Use --json to inspect the result.")
		}
		start := len(rows)
		rows = append(rows, ruleTraceRow{step, depth})
		product := ruleTraceProduct(step, parentProduct)
		var err error
		rows, err = view.appendRows(rows, step["trace"], depth+1, product)
		if err != nil {
			return nil, err
		}
		visible := (view.all || step["matched"] == true) && (view.only == "" || product == view.only)
		if !visible && len(rows) == start+1 {
			rows = rows[:start]
		}
	}
	return rows, nil
}

// A phase can supply the product for an entire subtree. Standalone rules
// may expose only their action. Never guess from a user-controlled label.
func ruleTraceProduct(step map[string]any, parent string) string {
	switch step["action"] {
	case "redirect":
		return "redirects"
	case "set_cache_settings":
		return "cache"
	}
	phase := stringValue(step["phase"])
	if step["type"] == "phase" {
		phase = defaultString(phase, stringValue(step["step_name"]))
	} else if phase == "" {
		return parent
	}
	switch phase {
	case redirectPhase, "http_request_redirect":
		return "redirects"
	case cacheRulesPhase:
		return "cache"
	}
	return ""
}

func (a *App) printRuleTraceRow(row ruleTraceRow, view ruleTraceView) {
	step := row.step
	indent := strings.Repeat("  ", row.depth+1)
	state := ""
	switch step["matched"] {
	case true:
		state = "MATCH  "
	case false:
		state = "MISS   "
	default:
		// A phase or ruleset often just groups its child steps.
		if children, _ := arrayValue(step["trace"]); view.all && len(children) == 0 {
			state = "—      "
		}
	}
	kind := defaultString(stringValue(step["type"]), "step")
	if scope := stringValue(step["kind"]); scope != "" {
		kind = scope + " " + kind
	}
	id := stringValue(step["step_name"])
	label := defaultString(stringValue(step["description"]), stringValue(step["name"]))
	if label == "" {
		label = defaultString(id, "(unnamed)")
	} else if view.all && id != "" && id != label {
		label += "  ·  " + id
	}
	action := stringValue(step["action"])
	if action != "" {
		label += "  ·  " + action
	}
	a.println("%s%s%s  %s", indent, state, safeProfileText(kind), safeProfileText(label))
	if expr := stringValue(step["expression"]); expr != "" {
		a.println("%s  Condition  %s", indent, safeProfileText(expr))
	}
	if action == "redirect" {
		a.printRuleTraceRedirect(indent, step)
	}
	if view.explain && (action != "" || step["type"] == "rule") {
		a.println("%s  %s", indent, explainRuleTraceStep(step))
	}
}

// Explain the configured action without claiming that Cloudflare fetched a
// destination, served a cached response or evaluated individual subexpressions.
func explainRuleTraceStep(step map[string]any) string {
	switch step["matched"] {
	case false:
		return "This request did not match the rule, so its action was skipped."
	case true:
	default:
		return "Cloudflare did not report whether this rule matched."
	}
	params, _ := mapValue(step["action_parameters"])
	switch step["action"] {
	case "redirect":
		return "This rule would redirect the visitor. The simulator stops before following the destination."
	case "set_cache_settings":
		switch params["cache"] {
		case true:
			return "This rule makes the request eligible for caching. A cache hit is not guaranteed."
		case false:
			return "This rule bypasses the cache. A later matching Cache Rule can override it."
		}
		return "This rule adjusts cache settings. Later matching Cache Rules can override individual settings."
	case "block":
		return "This rule would block the request."
	case "challenge", "js_challenge", "managed_challenge":
		return "This rule would challenge the visitor before allowing the request to proceed."
	case "log":
		return "This rule logs a match and lets evaluation continue."
	case "execute":
		return "This rule invokes another ruleset."
	case "skip":
		return "This rule skips the checks selected in its configuration."
	case "rewrite":
		return "This rule modifies the URL or headers without redirecting the visitor."
	}
	return "Cloudflare reported a match for this request."
}

// The API supplies rule configuration, which may be a template or list.
// A matching action alone does not give us a resolved Location header.
func (a *App) printRuleTraceRedirect(indent string, step map[string]any) {
	params, _ := mapValue(step["action_parameters"])
	list, _ := mapValue(params["from_list"])
	from, _ := mapValue(params["from_value"])
	target, _ := mapValue(from["target_url"])
	label, value := "target", stringValue(target["value"])
	if expr := stringValue(target["expression"]); expr != "" {
		label, value = "target expression", expr
	} else if name := stringValue(list["name"]); name != "" {
		label, value = "redirect list", name
	}
	if value != "" {
		if code, ok := parseJSONNumber(from["status_code"]); ok && code >= 300 && code < 400 {
			label += fmt.Sprintf(" (%d)", int(code))
		}
		a.println("%s  Configured %s  %s", indent, label, safeProfileText(value))
	}
}
