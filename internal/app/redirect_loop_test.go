package app

import (
	"fmt"
	"strings"
	"testing"
)

func TestRedirectRequiresCanonicalSourcePaths(t *testing.T) {
	const origin = "https://www.example.com"
	for _, tc := range []struct{ path, canonical string }{
		{"/co%76erage", "/coverage"},
		{"//coverage///map/", "/coverage/map/"},
		{"/old/%2e%2e/coverage", "/coverage"},
		{"/old/../coverage", "/coverage"},
		{"/a%2fb", "/a%2Fb"},
	} {
		for _, flag := range []string{"--dry-run", "--prefix", "--ignore-query", "--ignore-trailing-slash"} {
			a, _, f := newRedirectFixture(t, zoneRateTestZoneID)
			err := a.dispatch([]string{"redirect", "add", origin + tc.path, redirectTestDestination, "308", flag})
			if err == nil || !strings.Contains(err.Error(), fmt.Sprintf("Use %q", tc.canonical)) || len(f.zoneAPI.requests) != 0 {
				t.Errorf("path %s %s: want canonical spelling before lookup, got %v, requests %v", tc.path, flag, err, f.zoneAPI.requests)
			}
		}
	}

	a, out, f := newRedirectFixture(t, zoneRateTestZoneID)
	const source = origin + "/a%2Fb?next=//co%76erage"
	const target = origin + "/a/b?x=%2f#section"
	args := []string{"redirect", "add", source, target, "308"}
	for i := 0; i < 2; i++ {
		if err := a.dispatch(args); err != nil {
			t.Fatal(err)
		}
	}
	rules := cacheRules(f.ruleset)
	rule := cacheTestBodyMap(t, rules[len(rules)-1])
	_, dst, _ := redirectAction(rule)
	if rule["expression"] != `http.request.full_uri eq "`+source+`"` || dst != target || len(f.zoneAPI.writes()) != 1 || !strings.Contains(out.String(), "unchanged") {
		t.Fatalf("rule or identity changed: %v, output %s", rule, out)
	}
}

func TestRedirectFollowsKnownStaticRules(t *testing.T) {
	const origin = "https://www.example.com"
	type existing struct {
		source, destination string
		flags               []string
		expression          string
		disabled, dynamic   bool
	}
	back := existing{source: "/b", destination: "/a"}
	for _, tc := range []struct {
		name, source, destination string
		flags                     []string
		rules                     []existing
		loop                      bool
	}{
		{"reciprocal", "/a", "/b", nil, []existing{back}, true},
		{"longer cycle", "/a", "/b", nil, []existing{{source: "/c", destination: "/a"}, {source: "/b", destination: "/c"}}, true},
		{"destination already loops", "/a", "/b", nil, []existing{{source: "/b", destination: "/c"}, {source: "/c", destination: "/b"}}, true},
		{"normalized and raw literal", "/a", "/%62#ignored", nil, []existing{{source: "/b", destination: "//a#ignored", expression: `((http.request.full_uri == r#"https://www.example.com/b"#))`}}, true},
		{"existing prefix", "/a", "/b/child", nil, []existing{{source: "/b", destination: "/a", flags: []string{"--prefix"}}}, true},
		{"new prefix", "/a", "/b", []string{"--prefix"}, []existing{{source: "/b", destination: "/a/other"}}, true},
		{"query forwarded at both hops", "/a?src=1", "/b?other", []string{"--preserve-query-string"}, []existing{{source: "/b?src=1", destination: "/a", flags: []string{"--preserve-query-string"}}}, true},
		{"optional preserved query", "/a", "/b", []string{"--ignore-query", "--preserve-query-string"}, []existing{{source: "/b?src=1", destination: "/a?src=1"}}, true},
		{"queryless branch only is safe", "/a", "/b", []string{"--ignore-query", "--preserve-query-string"}, []existing{
			{source: "/b", destination: "/stop"},
			{source: "/b", destination: "/a", flags: []string{"--ignore-query", "--preserve-query-string"}},
		}, true},
		{"only a single return to source", "/a", "/b", []string{"--ignore-query", "--preserve-query-string"}, []existing{{source: "/b?src=1", destination: "/a?src=2"}}, false},
		{"query differs", "/a?edition=1", "/b", nil, []existing{back}, false},
		{"disabled", "/a", "/b", nil, []existing{{source: "/b", destination: "/a", disabled: true}}, false},
		{"first matching rule wins", "/a", "/b", nil, []existing{{source: "/b", destination: "/stop", flags: []string{"--prefix"}}, back}, false},
		{"dynamic target", "/a", "/b", nil, []existing{{source: "/b", destination: "/a", dynamic: true}, back}, false},
		{"unsupported condition", "/a", "/b", nil, []existing{{source: "/b", destination: "/a", expression: `http.request.full_uri eq "https://www.example.com/b" and http.request.method eq "POST"`}}, false},
		{"unrelated cycle", "/a", "/b", nil, []existing{{source: "/c", destination: "/d"}, {source: "/d", destination: "/c"}}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, out, f := newRedirectFixture(t, zoneRateTestZoneID)
			var rules []any
			for i, old := range tc.rules {
				o, err := parseRedirectAdd(append([]string{origin + old.source, origin + old.destination, "301"}, old.flags...))
				if err != nil {
					t.Fatal(err)
				}
				rule := o.rule()
				rule["id"] = fmt.Sprintf("%032x", i+1)
				delete(rule, "enabled") // Enabled by default.
				if old.disabled {
					rule["enabled"] = false
				}
				if old.expression != "" {
					rule["expression"] = old.expression
				}
				if old.dynamic {
					from, _, _ := redirectAction(rule)
					from["target_url"] = map[string]any{"expression": "http.request.full_uri"}
				}
				rules = append(rules, rule)
			}
			f.ruleset["rules"] = rules
			args := append([]string{"redirect", "add", origin + tc.source, origin + tc.destination, "302"}, tc.flags...)
			for _, preview := range []bool{true, false} {
				command := args
				if preview {
					command = append(command, "--dry-run")
				}
				err := a.dispatch(command)
				loop := err != nil && strings.Contains(err.Error(), "loop")
				wantWrites := 0
				if !preview && !tc.loop {
					wantWrites = 1
				}
				if loop != tc.loop || err != nil && !loop || len(f.zoneAPI.writes()) != wantWrites {
					t.Fatalf("preview=%v, want loop=%v and %d writes, got err=%v writes=%v output=%v", preview, tc.loop, wantWrites, err, f.zoneAPI.writes(), out)
				}
			}
		})
	}
}
