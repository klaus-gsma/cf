package app

import (
	"maps"
	"net/http"
	"strings"
	"testing"
)

func TestRedirectMovePreviewApplyRepeat(t *testing.T) {
	for _, tc := range []struct {
		selector     string
		flags        []string
		side, anchor string
		order        [3]int
	}{
		{"apex", []string{"--first"}, "before", "", [3]int{1, 0, 2}},
		{"apex", []string{"--last"}, "after", "", [3]int{0, 2, 1}},
		{"old_page", []string{"--after", "Apex to www"}, "after", cacheTestBetaID, [3]int{1, 0, 2}},
		{"old_page", []string{"--before=third"}, "before", cacheTestNewID, [3]int{1, 0, 2}},
		{"third", []string{"--before", cacheTestAlphaID}, "before", cacheTestAlphaID, [3]int{2, 0, 1}},
		{"third", []string{"--after=old_page"}, "after", cacheTestAlphaID, [3]int{0, 2, 1}},
	} {
		t.Run(tc.selector+tc.flags[0], func(t *testing.T) {
			a, out, f := managedRedirectFixture(t)
			rules := cacheRules(f.ruleset)
			third := maps.Clone(cacheTestBodyMap(t, rules[0]))
			third["id"], third["ref"], third["expression"] = cacheTestNewID, "third", "false"
			rules = append(rules, third)
			f.ruleset["rules"] = rules
			var picked map[string]any
			var from, to int
			var reordered []any
			for i, index := range tc.order {
				rule := cacheTestBodyMap(t, rules[index])
				if rule["ref"] == tc.selector {
					picked, from, to = rule, index+1, i+1
				}
				reordered = append(reordered, rule)
			}
			read := f.zoneAPI.hook
			path := "/zones/" + zoneRateTestZoneID + "/rulesets/" + cacheTestRulesetID + "/rules/" + stringValue(picked["id"])
			want := map[string]any{"position": map[string]any{tc.side: tc.anchor}}
			f.zoneAPI.hook = func(r request) (response, error, bool) {
				if r.Method == http.MethodGet {
					return read(r)
				}
				if body, err := decodeAny(r.Body); err != nil || r.Method != http.MethodPatch || r.URL != cloudflareAPIBase+path || !jsonEqual(body, want) {
					t.Fatalf("unexpected request %s %s %s", r.Method, r.URL, r.Body)
				}
				f.ruleset["rules"] = reordered
				return zoneRateTestEnvelope(f.ruleset), nil, true
			}
			cmd := append([]string{"redirect", "move", "example.com", tc.selector, "--json"}, tc.flags...)
			for _, action := range []string{"planned", "moved", "unchanged"} {
				out.Reset()
				args := cmd
				if action == "planned" {
					args = append(cmd, "-n")
				}
				if err := a.dispatch(args); err != nil {
					t.Fatal(err)
				}
				var result struct {
					Action      string
					Position    int
					NewPosition int `json:"new_position"`
					Request     struct{ Body any }
				}
				if err := decodeJSON(out.Bytes(), &result); err != nil || result.Action != action || result.NewPosition != to {
					t.Fatalf("expected %s and position %d: %v %s", action, to, err, out)
				}
				if action == "planned" && (len(f.zoneAPI.writes()) != 0 || !jsonEqual(result.Request.Body, want) || result.Position != from) {
					t.Fatalf("incorrect preview %s", out)
				}
				if action == "unchanged" && (result.Request.Body != nil || result.Position != to || len(f.zoneAPI.writes()) != 1) {
					t.Fatalf("unexpected repeat request %s %v", out, f.zoneAPI.writes())
				}
			}
		})
	}
}

func TestRedirectMoveInvalidSelectionAndConfirmation(t *testing.T) {
	for _, flags := range [][]string{nil, {"--first", "--last"}, {"--first", "--before=x"}, {"--after", "--dry-run"}, {"--before="}, {"--first=true"}, {"--after=apex"}, {"--status-code", "301"}} {
		a, _, f := managedRedirectFixture(t)
		err := a.dispatch(append([]string{"redirect", "move", "example.com", "apex"}, flags...))
		if err == nil || len(f.zoneAPI.requests) != 0 {
			t.Errorf("expected local rejection for %v, got %v", flags, err)
		}
	}
	a, _, f := managedRedirectFixture(t)
	cmd := []string{"redirect", "move", "apex", "--zone", "example.com"}
	for _, target := range []string{"missing", cacheTestBetaID, "Apex to www"} {
		if err := a.dispatch(append(cmd, "--after", target)); err == nil || len(f.zoneAPI.writes()) != 0 {
			t.Errorf("expected rejection for %s", target)
		}
	}
	read := f.zoneAPI.hook
	f.zoneAPI.hook = func(r request) (response, error, bool) {
		if r.Method == http.MethodGet {
			return read(r)
		}
		return zoneRateTestEnvelope(f.ruleset), nil, true
	}
	if err := a.dispatch(append(cmd, "--first")); err == nil || !strings.Contains(err.Error(), "did not confirm") || len(f.zoneAPI.writes()) != 1 {
		t.Fatalf("unconfirmed move: %v", err)
	}
}

func TestRedirectMoveDoesNotExposeLoop(t *testing.T) {
	a, _, f := managedRedirectFixture(t)
	var rules []any
	for i, pair := range [][2]string{{"blog", "home"}, {"blog", "shop"}, {"shop", "blog"}} {
		r := redirectSpec{destination: "https://" + pair[1] + ".example.com/", status: 301,
			match: redirectSourceMatch{pattern: &redirectPattern{hosts: []string{pair[0] + ".example.com"}, path: "/*"}}}.rule()
		r["id"] = []string{cacheTestAlphaID, cacheTestBetaID, cacheTestNewID}[i]
		rules = append(rules, r)
	}
	f.ruleset["rules"] = rules
	for _, flags := range [][]string{{cacheTestAlphaID, "--last"}, {cacheTestBetaID, "--first", "--dry-run"}} {
		err := a.dispatch(append([]string{"redirect", "move", "example.com"}, flags...))
		if err == nil || !strings.Contains(err.Error(), "loop") || len(f.zoneAPI.writes()) != 0 {
			t.Errorf("expected loop detection for %v, got %v", flags, err)
		}
	}
}
