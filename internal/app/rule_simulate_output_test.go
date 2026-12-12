package app

import (
	"bytes"
	"strings"
	"testing"
)

func TestRuleTraceNestedOutput(t *testing.T) {
	var result map[string]any
	if err := decodeJSON([]byte(`{
		"status_code": 301,
		"trace": [
			{"type":"phase","step_name":"http_request_dynamic_redirect","trace":[
				{"type":"ruleset","kind":"zone","name":"Redirects","trace":[
					{"type":"rule","description":"Other country","matched":false,"action":"redirect"},
					{"type":"rule","step_name":"rule_id01","description":"Apex to www",
					 "matched":true,"expression":"ssl","action":"redirect","action_parameters":{
						"from_value":{"status_code":301,"target_url":{"expression":"concat(...)"}}}}
				]}
			]},
			{"type":"rule","description":"No match information"},
			{"type":"rule","step_name":"another","matched":true,"action":"log"}
		]
	}`), &result); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	a := &App{out: &out}
	if err := a.printRuleTrace(result, ruleTraceView{}); err != nil {
		t.Fatal(err)
	}
	want := `  Simulated status  301 Moved Permanently
  phase  http_request_dynamic_redirect
    zone ruleset  Redirects
      MATCH  rule  Apex to www  ·  redirect
        Condition  ssl
        Configured target expression (301)  concat(...)
  MATCH  rule  another  ·  log
`
	if out.String() != want {
		t.Fatalf("trace output:\n%s\nwant:\n%s", &out, want)
	}
	out.Reset()
	if err := a.printRuleTrace(result, ruleTraceView{all: true}); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"\n  phase  http_request_dynamic_redirect\n    zone ruleset  Redirects", "MISS   rule  Other country", "Apex to www  ·  rule_id01", "—      rule  No match information"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("expected %q in full trace:\n%s", want, &out)
		}
	}
}

func TestRuleTraceNoReportedMatch(t *testing.T) {
	for _, tc := range []struct {
		steps any
		want  string
	}{
		{nil, "no simulation steps"},
		{[]any{}, "no simulation steps"},
		{[]any{map[string]any{"trace": []any{map[string]any{"matched": false}}}}, "--all"},
		{[]any{map[string]any{"step_name": "unknown"}}, "--all"},
	} {
		var out bytes.Buffer
		a := &App{out: &out}
		err := a.printRuleTrace(map[string]any{"status_code": 0, "trace": tc.steps}, ruleTraceView{})
		if err != nil || !strings.Contains(out.String(), tc.want) || strings.Contains(out.String(), "status") {
			t.Errorf("trace %v: %v %s", tc.steps, err, &out)
		}
	}
}

func TestRuleTraceProductContextAndExplanation(t *testing.T) {
	var result map[string]any
	if err := decodeJSON([]byte(`{
		"status_code": 302, "trace": [
			{"type":"phase","step_name":"http_request_redirect","trace":[
				{"type":"rule","description":"Bulk links","matched":true}
			]},
			{"type":"phase","step_name":"http_request_cache_settings","trace":[
				{"type":"ruleset","name":"Site settings","trace":[
					{"type":"rule","matched":false,"description":"Images"},
					{"type":"rule","matched":true,"description":"Assets","action":"set_cache_settings","action_parameters":{"cache":true}},
					{"type":"rule","matched":true,"description":"Private","action":"set_cache_settings","action_parameters":{"cache":false}},
					{"type":"rule","description":"Unknown status","action":"set_cache_settings"}
				]}
			]},
			{"type":"ruleset","name":"Mixed group","trace":[
				{"type":"rule","description":"Cache redirect log","action":"log","matched":true},
				{"type":"rule","description":"Apex","action":"redirect","matched":true},
				{"type":"rule","description":"Cache key","action":"set_cache_settings","matched":true}
			]}
		]
	}`), &result); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		view       ruleTraceView
		want, omit []string
	}{
		{ruleTraceView{only: "redirects"}, []string{"Bulk links", "Apex", "Mixed group"}, []string{"Cache key", "Site settings", "would redirect"}},
		{ruleTraceView{only: "cache", explain: true}, []string{"Site settings", "Mixed group", "Cache key", "eligible for caching", "bypasses the cache"}, []string{"Images", "Unknown status", "Apex", "Bulk links"}},
		{ruleTraceView{only: "cache", explain: true, all: true}, []string{"Images", "action was skipped", "Unknown status", "did not report whether"}, []string{"Apex", "Bulk links"}},
	} {
		var out bytes.Buffer
		a := &App{out: &out}
		if err := a.printRuleTrace(result, tc.view); err != nil {
			t.Fatal(err)
		}
		for _, want := range append(tc.want, "302 Found") {
			if !strings.Contains(out.String(), want) {
				t.Errorf("expected %q in %s", want, out.String())
			}
		}
		for _, omit := range append(tc.omit, "Cache redirect log") {
			if strings.Contains(out.String(), omit) {
				t.Errorf("unexpected %q in %s", omit, out.String())
			}
		}
	}
}

func TestRuleTraceRedirectOutput(t *testing.T) {
	var out bytes.Buffer
	a := &App{out: &out}
	steps := []any{
		map[string]any{"matched": true, "action": "redirect", "description": "Old\npage", "action_parameters": map[string]any{
			"from_value": map[string]any{"target_url": map[string]any{"value": "/new\x1b[0m"}},
		}},
		map[string]any{"matched": true, "action": "redirect", "action_parameters": map[string]any{
			"from_list": map[string]any{"name": "My list"},
		}},
	}
	if err := a.printRuleTrace(map[string]any{"trace": steps}, ruleTraceView{}); err != nil {
		t.Fatal(err)
	}
	got := out.String()
	if !strings.Contains(got, "Configured target  /new") || !strings.Contains(got, "Configured redirect list  My list") ||
		strings.Contains(got, "301") || strings.Contains(got, "Old\npage") || strings.Contains(got, "\x1b") {
		t.Fatalf("unexpected trace details: %q", got)
	}
}

func TestRuleTraceRejectsMalformedSteps(t *testing.T) {
	for _, steps := range []any{"invalid", []any{nil}, []any{map[string]any{"matched": true, "trace": 1}}} {
		var out bytes.Buffer
		a := &App{out: &out}
		if err := a.printRuleTrace(map[string]any{"trace": steps}, ruleTraceView{}); err == nil || out.Len() != 0 {
			t.Errorf("malformed trace %v: %v %s", steps, err, &out)
		}
	}
}
