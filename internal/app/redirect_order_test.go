package app

import (
	"bytes"
	"strings"
	"testing"
)

func TestRedirectWarnsAboutEarlierRuleWithoutReordering(t *testing.T) {
	const origin = "https://www.example.com"
	a, out, f := newRedirectFixture(t, zoneRateTestZoneID)
	stderr := a.err.(*bytes.Buffer)
	var rules []any
	for i, path := range []string{"/coverage", "/"} {
		old, err := parseRedirectAdd([]string{origin + path, redirectTestDestination, "301", "--prefix"})
		if err != nil {
			t.Fatal(err)
		}
		rule := old.rule()
		rule["id"] = []string{cacheTestAlphaID, cacheTestBetaID}[i]
		delete(rule, "enabled") // Enabled by default.
		rules = append(rules, rule)
	}
	f.ruleset["rules"] = rules
	args := []string{"redirect", "add", origin + "/coverage/map", "https://www.example.net/map", "308", "--json"}
	for _, action := range []string{"planned", "created", "unchanged"} {
		out.Reset()
		stderr.Reset()
		cmd, writes := args, 1
		if action == "planned" {
			cmd, writes = append(args, "--dry-run"), 0
		}
		if err := a.dispatch(cmd); err != nil {
			t.Fatal(err)
		}
		var report map[string]any
		if err := decodeJSON(out.Bytes(), &report); err != nil || report["action"] != action {
			t.Fatalf("expected %s JSON, got %s (%v)", action, out, err)
		}
		if warning := stderr.String(); strings.Count(warning, cacheTestAlphaID) != 1 || strings.Contains(warning, cacheTestBetaID) || !strings.Contains(warning, "first match") {
			t.Fatalf("%s should identify the first covering rule once, got %q", action, warning)
		}
		rules := cacheRules(f.ruleset)
		if len(f.zoneAPI.writes()) != writes || len(rules) != 2+writes || cacheTestBodyMap(t, rules[0])["id"] != cacheTestAlphaID || cacheTestBodyMap(t, rules[1])["id"] != cacheTestBetaID {
			t.Fatalf("%s changed the order or write count: %v", action, rules)
		}
	}

	// A repeat must ignore broader rules after the identical rule.
	current := cacheRules(f.ruleset)
	f.ruleset["rules"] = []any{current[2], current[0], current[1]}
	stderr.Reset()
	if err := a.dispatch(args); err != nil || stderr.Len() != 0 || len(f.zoneAPI.writes()) != 1 {
		t.Fatalf("unexpected warning or write for the first rule: %s, %v", stderr, err)
	}
}

func TestRedirectOrderRequiresCompleteCoverage(t *testing.T) {
	const base = "https://www.example.com/coverage"
	for _, tc := range []struct {
		name, earlier, requested string
		flags                    []string
		warn                     bool
	}{
		{"descendant prefix", base, base + "/map", []string{"--prefix"}, true},
		{"descendant query", base, base + "/map?lang=en", nil, true},
		{"path variants", base, base + "/", []string{"--ignore-query", "--ignore-trailing-slash"}, true},
		{"sibling", base, base + "-old", nil, false},
		{"different scheme", "http://www.example.com/coverage", base + "/map", nil, false},
		{"different host", "https://example.com/coverage", base + "/map", nil, false},
		{"different port", "https://www.example.com:8443/coverage", base + "/map", nil, false},
		{"partial overlap", base + "/map", base, []string{"--prefix"}, false},
		{"disabled", base, base + "/map", nil, false},
		{"custom condition", base, base + "/map", nil, false},
		{"exact only", base, base, []string{"--ignore-query"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, _, f := newRedirectFixture(t, zoneRateTestZoneID)
			earlier, err := parseRedirectAdd([]string{tc.earlier, redirectTestDestination, "301", "--prefix"})
			if err != nil {
				t.Fatal(err)
			}
			rule := earlier.rule()
			rule["id"] = cacheTestAlphaID
			switch tc.name {
			case "disabled":
				rule["enabled"] = false
			case "custom condition":
				rule["expression"] = "(" + earlier.match.expression() + ") and http.request.method eq \"GET\""
			case "exact only":
				rule["expression"] = "http.request.full_uri eq " + redirectLiteral(base)
			}
			f.ruleset["rules"] = []any{rule}
			args := append([]string{"redirect", "add", tc.requested, redirectTestDestination, "308", "--dry-run"}, tc.flags...)
			if err := a.dispatch(args); err != nil {
				t.Fatal(err)
			}
			if warning := a.err.(*bytes.Buffer).String(); strings.Contains(warning, cacheTestAlphaID) != tc.warn || len(f.zoneAPI.writes()) != 0 {
				t.Fatalf("preview: want warning=%v and no writes, got %q %v", tc.warn, warning, f.zoneAPI.writes())
			}
		})
	}
}
