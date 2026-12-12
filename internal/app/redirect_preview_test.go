package app

import (
	"bytes"
	"net/http"
	"reflect"
	"strings"
	"testing"
)

type redirectPreviewReport struct {
	Action   string
	DryRun   bool `json:"dry_run"`
	Request  struct{ Body map[string]any }
	Previews []redirectURLPreview
}

func runRedirectPreview(t *testing.T, a *App, out *bytes.Buffer, f *redirectFixture, args ...string) redirectPreviewReport {
	t.Helper()
	out.Reset()
	start := len(f.zoneAPI.requests)
	before := jsonString(f.ruleset)
	cmd := append([]string{"redirect"}, args...)
	if err := a.dispatch(append(cmd, "-n", "--json")); err != nil {
		t.Fatal(err)
	}
	var report redirectPreviewReport
	if err := decodeJSON(out.Bytes(), &report); err != nil || !report.DryRun || len(report.Previews) == 0 {
		t.Fatalf("invalid preview: %v %s", err, out)
	}
	var reads int
	for _, req := range f.zoneAPI.requests[start:] {
		if req.Method != http.MethodGet || !strings.HasPrefix(req.URL, cloudflareAPIBase+"/zones") {
			t.Fatalf("unexpected preview request: %v", req)
		}
		if strings.HasSuffix(req.URL, "/entrypoint") {
			reads++
		}
	}
	if reads != 1 || before != jsonString(f.ruleset) {
		t.Fatalf("expected one ruleset read and no changes, got %d reads and %v", reads, f.ruleset)
	}
	if _, ok := report.Request.Body["id"]; ok {
		t.Fatalf("read-only rule ID leaked into request: %s", out)
	}
	return report
}

func TestRedirectPreviewAddAndRepeat(t *testing.T) {
	a, out, f := newRedirectFixture(t, zoneRateTestZoneID)
	f.lookupStatus = http.StatusNotFound
	const source = "https://example.com/foo%2Fbar?x=1&x=2"
	args := []string{"add", "example.com", "@", "to", "www", "--name", "Home", "--test-url", source, "--test-url=https://www.example.com"}
	report := runRedirectPreview(t, a, out, f, args...)
	if report.Action != "planned" || report.Request.Body["phase"] != redirectPhase || len(report.Previews) != 2 {
		t.Fatalf("invalid initial preview: %s", out)
	}
	first, second := report.Previews[0], report.Previews[1]
	if first.URL != source || first.Before.Stop != "no_match" || len(first.Before.Hops) != 0 || len(first.After.Hops) != 1 ||
		second.URL != "https://www.example.com/" || len(second.After.Hops) != 0 || second.After.Stop != "no_match" {
		t.Fatalf("incorrect ordered previews: %s", out)
	}
	hop := first.After.Hops[0]
	if hop.Position != 1 || hop.Name != "Home" || hop.Status != 301 || !hop.PathPreserved || !hop.QueryPreserved ||
		hop.Destination != "https://www.example.com/foo%2Fbar?x=1&x=2" {
		t.Fatalf("incorrect proposed redirect: %s", out)
	}
	out.Reset()
	if err := a.dispatch(append([]string{"redirect", "add", "--dry-run"}, args[1:]...)); err != nil {
		t.Fatal(err)
	}
	for _, part := range []string{"Before  No redirect", "After   301", hop.Destination, "Rule 1  Home", "path preserved, query preserved", "No loop or competing match"} {
		if !strings.Contains(out.String(), part) {
			t.Errorf("missing %q in %s", part, out)
		}
	}
	report = runRedirectPreview(t, a, out, f, append(args, "--disabled")...)
	if len(report.Previews[0].After.Hops) != 0 {
		t.Fatalf("disabled rule matched: %s", out)
	}
	f.lookupStatus = 0
	f.ruleset["rules"] = []any{diagnosticRule(t, 1, "example.com", "@", "to", "www", "--name", "Home")}
	report = runRedirectPreview(t, a, out, f, args...)
	p := report.Previews[0]
	if report.Action != "unchanged" || report.Request.Body != nil || !reflect.DeepEqual(p.Before, p.After) || len(p.After.Hops) != 1 || len(p.After.Hops[0].Shadowed) != 0 {
		t.Fatalf("duplicate rule in repeat preview: %s", out)
	}
}

func TestRedirectPreviewChanges(t *testing.T) {
	a, out, f := newRedirectFixture(t, zoneRateTestZoneID)
	const source = "https://example.com/foo?x=1"
	home := diagnosticRule(t, 1, "example.com", "@", "www", "--name", "Home")
	shop := diagnosticRule(t, 2, source, "https://shop.test/sale", "302", "--name", "Shop")
	extra := diagnosticRule(t, 3, "www.example.com", "docs.example.com", "308", "--name", "Docs")
	f.ruleset["rules"] = []any{home, shop, extra}
	preview := func(action, selector string, options ...string) redirectURLPreview {
		t.Helper()
		args := append([]string{action, "example.com", selector, "--test-url=" + source}, options...)
		return runRedirectPreview(t, a, out, f, args...).Previews[0]
	}
	p := preview("update", "Home", "--status-code", "307", "--no-preserve-query-string")
	if len(p.Before.Hops) != 2 || len(p.After.Hops) != 2 || p.Before.Hops[0].Status != 301 || p.After.Hops[0].Status != 307 ||
		p.Before.Hops[1].Destination != "https://docs.example.com/foo?x=1" || p.After.Hops[1].Destination != "https://docs.example.com/foo" ||
		p.After.Hops[0].RuleID != home["id"] || p.After.Hops[0].QueryPreserved {
		t.Fatalf("update preview lost identity or mutated the original: %s", out)
	}
	p = preview("move", "Shop", "--first")
	if len(p.After.Hops) != 1 || p.After.Stop != "outside_zone" || p.After.Hops[0].RuleID != shop["id"] ||
		p.Before.Hops[0].Name != "Home" || len(p.Before.Hops[0].Shadowed) != 1 || p.Before.Hops[0].Shadowed[0].Name != "Shop" ||
		len(p.After.Hops[0].Shadowed) != 1 || p.After.Hops[0].Shadowed[0].Name != "Home" || p.After.Hops[0].Shadowed[0].Position != 2 {
		t.Fatalf("incorrect move order or overlap: %s", out)
	}
	p = preview("disable", "Home")
	if len(p.After.Hops) != 1 || p.After.Hops[0].Position != 2 || p.After.Hops[0].Name != "Shop" {
		t.Fatalf("incorrect disabled preview: %s", out)
	}
	home["enabled"] = false
	p = preview("enable", "Home")
	if len(p.Before.Hops) != 1 || p.Before.Hops[0].Position != 2 || len(p.After.Hops) != 2 || p.After.Hops[0].RuleID != home["id"] {
		t.Fatalf("incorrect enabled preview: %s", out)
	}
}

func TestRedirectPreviewUnknownAndLoop(t *testing.T) {
	a, out, f := newRedirectFixture(t, zoneRateTestZoneID)
	first := diagnosticRule(t, 1, "example.com", "@", "https://outside.test/", "--name", "First")
	home := diagnosticRule(t, 2, "example.com", "@", "www", "--name", "Home")
	back := diagnosticRule(t, 3, "example.com", "www", "@", "--name", "Back")
	f.ruleset["rules"] = []any{first, home, back}
	args := []string{"disable", "example.com", "First", "--test-url", "https://example.com/"}
	p := runRedirectPreview(t, a, out, f, args...).Previews[0]
	if p.Before.Stop != "outside_zone" || p.After.Stop != "loop" || len(p.After.Hops) != 2 {
		t.Fatalf("missed exposed loop: %s", out)
	}
	home["expression"] = `ip.src.country eq "GB"`
	p = runRedirectPreview(t, a, out, f, args...).Previews[0]
	if p.Before.Stop != "outside_zone" || len(p.Before.Hops[0].UnknownMatches) != 1 || p.After.Stop != "unknown" ||
		p.After.UnknownRule == nil || p.After.UnknownRule.Position != 2 {
		t.Fatalf("misleading preview for unresolved condition: %s", out)
	}
	out.Reset()
	if err := a.dispatch(append([]string{"redirect", "disable", "-n"}, args[1:]...)); err != nil ||
		!strings.Contains(out.String(), "Unknown condition on rule 2") || !strings.Contains(out.String(), "Could not check overlap") || strings.Contains(out.String(), "No loop") {
		t.Fatalf("incorrect unknown text: %v %s", err, out)
	}
}

func TestRedirectPreviewValidation(t *testing.T) {
	for _, args := range [][]string{
		{"add", "example.com", "@", "www", "--test-url", "https://example.com/"},
		{"update", "example.com", "Home", "--status-code", "308", "--test-url=https://example.com/"},
		{"move", "example.com", "Home", "--first", "--test-url=https://example.com/"},
		{"disable", "example.com", "Home", "--test-url", "--dry-run"},
		{"enable", "example.com", "Home", "--test-url=", "-n"},
		{"add", "example.com", "@", "www", "--test-url", "https://example.com/#frag", "-n"},
		{"add", "example.com", "@", "www", "--test-url", "https://user@example.com/", "-n"},
		{"delete", "example.com", "Home", "--test-url=https://example.com/", "-n"},
		{"rename", "example.com", "Home", "First", "--test-url=https://example.com/", "-n"},
	} {
		a, _, f := newRedirectFixture(t, zoneRateTestZoneID)
		if err := a.runRedirect(args); err == nil || !strings.Contains(err.Error(), "--test-url") || len(f.zoneAPI.requests) != 0 {
			t.Errorf("expected local rejection of %v, got %v and %d requests", args, err, len(f.zoneAPI.requests))
		}
	}
	for _, args := range [][]string{{"add", "example.com", "@", "www"}, {"disable", "example.com", "Home"}} {
		a, _, f := newRedirectFixture(t, zoneRateTestZoneID)
		err := a.runRedirect(append(args, "-n", "--test-url", "https://other.test/"))
		if err == nil || !strings.Contains(err.Error(), "outside zone") || len(f.zoneAPI.requests) != 0 {
			t.Errorf("expected out-of-zone rejection for %v, got %v", args, err)
		}
	}
	a, _, f := newRedirectFixture(t, zoneRateTestZoneID)
	err := a.runRedirect([]string{"add", zoneRateTestZoneID, "@", "www", "-n", "--test-url", "https://other.test/"})
	if err == nil || !strings.Contains(err.Error(), "outside zone") || len(f.zoneAPI.writes()) != 0 {
		t.Errorf("expected rejection after resolving zone ID, got %v", err)
	}
}
