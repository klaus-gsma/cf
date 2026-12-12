package app

import (
	"slices"
	"strings"
)

// Empty anchors are the Rulesets API's explicit first/last positions.
type redirectMove struct {
	side, anchor string
}

func (m *redirectMove) parseFlag(args []string, i *int) error {
	if m.side != "" {
		return failf("Specify exactly one of --first, --last, --before or --after.")
	}
	arg := args[*i]
	flag, _, _ := strings.Cut(arg, "=")
	switch {
	case arg == "--first":
		m.side = "before"
	case arg == "--last":
		m.side = "after"
	case flag == "--before" || flag == "--after":
		anchor, err := requiredOptionValue(args, i)
		if err != nil {
			return err
		}
		m.side, m.anchor = strings.TrimPrefix(flag, "--"), anchor
	default:
		return failf("Unknown redirect move option %q.", arg)
	}
	return nil
}

func (m redirectMove) plan(zone string, rules []any, index int) (map[string]any, []any, int, error) {
	position := 0
	anchorID := ""
	if m.anchor != "" {
		anchor, err := redirectRuleIndex(rules, m.anchor, zone)
		if err != nil {
			return nil, nil, 0, err
		}
		if anchor == index {
			return nil, nil, 0, failf("Cannot move a rule relative to itself.")
		}
		anchorID = stringValue(rules[anchor].(map[string]any)["id"])
		position = anchor
		if anchor > index {
			position-- // Removing the selected rule shifts a later anchor left.
		}
		if m.side == "after" {
			position++
		}
	} else if m.side == "after" {
		position = len(rules) - 1
	}
	order := slices.Delete(slices.Clone(rules), index, index+1)
	order = slices.Insert(order, position, rules[index])
	body := map[string]any{"position": map[string]any{m.side: anchorID}}
	return body, order, position, nil
}

// Moving a rule can give it precedence or expose a previously hidden rule.
// Compare the same requests in both orders so unrelated loops don't block a fix.
func (a *App) checkRedirectMove(before, after []any, from, to int) error {
	moved := before[from].(map[string]any)
	if moved["enabled"] == false {
		return nil
	}
	chain := func(rules []any) []redirectHop {
		var hops []redirectHop
		for _, raw := range rules {
			rule := raw.(map[string]any)
			if rule["enabled"] != false {
				hops = append(hops, redirectRuleHop(parseRedirectMatch(stringValue(rule["expression"])), rule))
			}
		}
		return hops
	}
	old, next := chain(before), chain(after)
	match := parseRedirectMatch(stringValue(moved["expression"]))
	for _, raw := range after[:to] {
		earlier := raw.(map[string]any)
		if earlier["enabled"] != false && parseRedirectMatch(stringValue(earlier["expression"])).covers(match) {
			a.warnRedirectShadow(stringValue(earlier["id"]))
			break
		}
	}
	seen := map[string]bool{}
	for _, raw := range after[min(from, to) : max(from, to)+1] {
		rule := raw.(map[string]any)
		if rule["enabled"] == false {
			continue
		}
		hop := redirectRuleHop(parseRedirectMatch(stringValue(rule["expression"])), rule)
		for _, input := range hop.inputs(next) {
			if seen[input] || !match.matches(input) {
				continue
			}
			seen[input] = true
			for mode := range hop.requests {
				if redirectChainLoops(input, mode, next) && !redirectChainLoops(input, mode, old) {
					return failf("Moving redirect %s would cause a loop for %s.", moved["id"], input)
				}
			}
		}
	}
	return nil
}
