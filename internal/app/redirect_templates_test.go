package app

import (
	"bytes"
	"context"
	"strings"
	"testing"
)

func TestRedirectTemplatesAreLocal(t *testing.T) {
	t.Setenv("CF_CONFIG_FILE", t.TempDir()) // A config load would fail.
	index := runOfflineHelp(t, "redirect", "templates")
	if strings.Contains(index, "apex-https") || strings.Contains(index, "www-https") {
		t.Errorf("unexpected HTTPS upgrade template: %s", index)
	}
	var items []redirectTemplate
	if err := decodeJSON([]byte(runOfflineHelp(t, "redirect", "templates", "--json")), &items); err != nil || len(items) != len(redirectTemplates) {
		t.Fatalf("catalogue: %v, %v", err, items)
	}
	for _, item := range items {
		if !strings.Contains(index, item.Name) {
			t.Errorf("catalogue missing %s", item.Name)
		}
		guide := runOfflineHelp(t, "redirect", "template", item.Name)
		if !strings.Contains(guide, "cf redirect add example.com --template "+item.Name+" --dry-run") || !strings.Contains(guide, " -> https://") {
			t.Errorf("missing example: %s", guide)
		}
		var detail redirectTemplate
		if err := decodeJSON([]byte(runOfflineHelp(t, "redirect", "templates", item.Name, "--json")), &detail); err != nil || detail != item {
			t.Errorf("template detail differs from listing: %+v, %v", detail, err)
		}
	}
	for _, args := range [][]string{{"unknown"}, {"apex-https"}, {"www-https"}, {"--zone", "example.com"}, {"apex-to-www", "www-to-apex"}} {
		var out, stderr bytes.Buffer
		code := Run(context.Background(), append([]string{"redirect", "templates"}, args...), dnsPanicReader{}, &out, &stderr)
		if code == 0 || out.Len() != 0 || !strings.Contains(stderr.String(), "redirect templates") {
			t.Errorf("bad catalogue request %v: code=%d out=%s err=%s", args, code, &out, &stderr)
		}
	}
	if got := searchHelp("redirect templates"); len(got) == 0 || got[0] != "redirect templates" {
		t.Errorf("unexpected search: %v", got)
	}
	if guide := runOfflineHelp(t, "redirect", "templates", "@ to www"); !strings.Contains(guide, "http://example.com/foo?bar=two\n  -> https://www.example.com/foo?bar=two") {
		t.Errorf("missing example request and destination: %s", guide)
	}
	if guide := runOfflineHelp(t, "help", "redirect", "add", "--template"); !strings.Contains(guide, "--template apex-to-www") {
		t.Errorf("missing flag help: %s", guide)
	}
}

func TestRedirectTemplatesMatchManualRules(t *testing.T) {
	for _, tc := range []struct {
		name, source, destination, incoming, outgoing, excluded string
	}{
		{"apex-to-www", "@", "www", "http://example.com", "https://www.example.com", "https://www.example.com"},
		{"www-to-apex", "www", "@", "https://www.example.com", "https://example.com", "https://example.com"},
		{"subdomains-to-apex", "*", "@", "https://blog.example.com", "https://example.com", "https://example.com"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, out, f := newRedirectFixture(t, zoneRateTestZoneID)
			args := []string{"redirect", "add", "example.com", "--template", tc.name}
			if err := a.dispatch(append(args, "-n")); err != nil || len(f.zoneAPI.writes()) != 0 || !strings.Contains(out.String(), "Would add") {
				t.Fatalf("preview: %v, %s", err, out)
			}
			if err := a.dispatch(args); err != nil {
				t.Fatal(err)
			}
			rule := cacheTestBodyMap(t, cacheRules(f.ruleset)[1])
			from, _, preserve := redirectAction(rule)
			if !preserve || stringValue(from["status_code"]) != "301" || rule["enabled"] != true || !strings.HasPrefix(stringValue(rule["description"]), "301: ") {
				t.Fatalf("defaults: %v", rule)
			}
			hop := redirectRuleHop(parseRedirectMatch(stringValue(rule["expression"])), rule)
			const path = "/foo?bar=two"
			if !hop.match.matches(tc.incoming+path) || hop.next(tc.incoming+path, 0) != tc.outgoing+path ||
				hop.match.matches(tc.excluded+path) || hop.match.matches(tc.outgoing+path) {
				t.Fatalf("bad scope or destination: %v", rule)
			}
			manual := []string{"redirect", "add", tc.source, tc.destination, "301", "--zone", "example.com"}
			out.Reset()
			if err := a.dispatch(manual); err != nil || len(f.zoneAPI.writes()) != 1 || !strings.Contains(out.String(), "unchanged") {
				t.Fatalf("expected existing rule: %v, %s", err, out)
			}
		})
	}
}

func TestRedirectTemplatePhrasesAndOverrides(t *testing.T) {
	a, out, f := newRedirectFixture(t, zoneRateTestZoneID)
	a.env.values["CF_ZONE_ID"] = zoneRateTestZoneID
	for i, parts := range [][]string{
		{"example.com", "@", "to", "www", "308"},
		{"--template", "@ to www", "308"},
		{"--template=apex-to-www", "--zone", zoneRateTestZoneID, "308"},
		{"example.com", "@ to www", "308"},
		{"@", "www", "308"},
	} {
		cmd := append([]string{"redirect", "add", "--name", "Preferred host", "--disabled", "--no-preserve-query-string", "--json"}, parts...)
		out.Reset()
		if err := a.dispatch(cmd); err != nil {
			t.Fatalf("%v: %v", parts, err)
		}
		var result map[string]any
		if err := decodeJSON(out.Bytes(), &result); err != nil || result["name"] != "Preferred host" || result["enabled"] != false ||
			result["preserve_query_string"] != false || stringValue(result["status_code"]) != "308" ||
			len(f.zoneAPI.writes()) != 1 || i > 0 && result["action"] != "unchanged" {
			t.Fatalf("%v: %s", parts, out)
		}
	}
}

func TestRedirectTemplateRejectsConflicts(t *testing.T) {
	for _, parts := range [][]string{
		{"--template", "bogus", "example.com"}, {"example.com", "--template", "--dry-run"},
		{"--template=apex-to-www", "--template=www-to-apex", "example.com"},
		{"example.com", "--template", "apex-to-www", "@", "www"},
		{"--template=www-to-apex", "example.com", "--zone=example.com"},
		{"--template=www-to-apex", "example.com", "--prefix"},
		{"--template=www-to-apex", "example.com", "--wildcard"},
		{"--template=www-to-apex", "example.com", "303"},
		{"--template=apex-to-www"},
	} {
		a, _, f := newRedirectFixture(t, zoneRateTestZoneID)
		if err := a.dispatch(append([]string{"redirect", "add"}, parts...)); err == nil || len(f.zoneAPI.requests) != 0 {
			t.Errorf("expected local error %v, got %v, requests=%v", parts, err, f.zoneAPI.requests)
		}
	}
	a, _, f := newRedirectFixture(t, zoneRateTestZoneID)
	if err := a.dispatch([]string{"redirect", "add", "example.com", "@", "www"}); err != nil {
		t.Fatal(err)
	}
	if err := a.dispatch([]string{"redirect", "add", "example.com", "www", "to", "@"}); err == nil || !strings.Contains(err.Error(), "loop") || len(f.zoneAPI.writes()) != 1 {
		t.Fatalf("expected reverse redirect rejection: %v, %v", err, f.zoneAPI.writes())
	}
}
