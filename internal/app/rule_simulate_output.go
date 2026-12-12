package app

import (
	"fmt"
	"net/http"
	"strings"
)

type ruleTraceRow struct {
	step  map[string]any
	depth int
}

func (a *App) printRuleTrace(result map[string]any, all bool) error {
	rows, err := appendRuleTraceRows(nil, result["trace"], 0, all)
	if err != nil {
		return err
	}
	// A trace can have no HTTP status, including a zero in the API example.
	if code, ok := parseJSONNumber(result["status_code"]); ok && code >= 100 && code <= 599 && code == float64(int(code)) {
		a.println("  Simulated status  %s", strings.TrimSpace(fmt.Sprintf("%d %s", int(code), http.StatusText(int(code)))))
	}
	steps, _ := arrayValue(result["trace"])
	switch {
	case len(steps) == 0:
		a.println("Cloudflare returned no simulation steps.")
	case len(rows) == 0:
		a.println("Cloudflare reported no matching steps. Use --all to see every evaluated step.")
	}
	for _, row := range rows {
		a.printRuleTraceRow(row, all)
	}
	return nil
}

// Record parents before their children, then drop any branch with no match.
// Cloudflare can omit matched on a container even when a nested rule matched.
func appendRuleTraceRows(rows []ruleTraceRow, trace any, depth int, all bool) ([]ruleTraceRow, error) {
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
		var err error
		rows, err = appendRuleTraceRows(rows, step["trace"], depth+1, all)
		if err != nil {
			return nil, err
		}
		if !all && step["matched"] != true && len(rows) == start+1 {
			rows = rows[:start]
		}
	}
	return rows, nil
}

func (a *App) printRuleTraceRow(row ruleTraceRow, all bool) {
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
		if children, _ := arrayValue(step["trace"]); all && len(children) == 0 {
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
	} else if all && id != "" && id != label {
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
