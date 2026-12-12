package app

import (
	"bytes"
	"fmt"
	"net/http"
	"strings"
	"testing"
)

func TestRedirectEditQueryWarningAndSimulation(t *testing.T) {
	a, out, f := redirectUpdateFixture(t, redirectHostTerm("blog.example.com"))
	var warnings bytes.Buffer
	a.err = &warnings
	const fixed = "https://shop.example.net/new?x=1#section"
	cmd := []string{"redirect", "update", "example.com", "Aliases", "--destination", fixed, "--json"}
	for _, preview := range []bool{true, false} {
		args := cmd
		if preview {
			args = append(cmd, "-n")
		}
		if err := a.dispatch(args); err != nil {
			t.Fatal(err)
		}
		var result map[string]any
		if err := decodeJSON(out.Bytes(), &result); err != nil || result["new_preserve_query_string"] != true ||
			!strings.Contains(stringValue(result["warning"]), "--no-preserve-query-string") || !strings.Contains(warnings.String(), "--no-preserve-query-string") {
			t.Fatalf("missing warning: %v, %s, %s", err, out, &warnings)
		}
		out.Reset()
		warnings.Reset()
	}
	check := func(query, want string) {
		t.Helper()
		out.Reset()
		if err := a.runRedirectTest([]string{"https://blog.example.com/page" + query, "--json"}); err != nil {
			t.Fatal(err)
		}
		var result redirectTrace
		if err := decodeJSON(out.Bytes(), &result); err != nil || len(result.Hops) != 1 || result.Hops[0].Destination != want {
			t.Fatalf("expected %s: %v %s", want, err, out)
		}
	}
	check("?customer=2", "https://shop.example.net/new?customer=2#section")
	check("", "https://shop.example.net/new#section")
	if err := a.dispatch(append(cmd, "--no-preserve-query-string")); err != nil || warnings.Len() != 0 || len(f.zoneAPI.writes()) != 2 {
		t.Fatalf("unexpected error or warning: %v %s", err, &warnings)
	}
	check("?customer=2", fixed)
}

func TestRedirectMoveAndEditCatchAllAndRelativeLoops(t *testing.T) {
	a, _, f := managedRedirectFixture(t)
	rules := cacheRules(f.ruleset)
	// The original rule redirects /old to /new on this same hostname.
	rule := cacheTestBodyMap(t, rules[1])
	rule["enabled"] = true
	from, _, _ := redirectAction(rule)
	from["target_url"] = map[string]any{"value": "https://outside.test/"}
	for _, expr := range []string{"true", `http.request.full_uri eq "https://example.com/new"`} {
		rule["expression"] = expr
		err := a.dispatch([]string{"redirect", "update", "example.com", "apex", "--destination", "https://example.com/old", "-n"})
		if err == nil || !strings.Contains(err.Error(), "loop") || len(f.zoneAPI.writes()) != 0 {
			t.Fatalf("missed %s loop on update: %v", expr, err)
		}
	}
	rule["expression"] = "true"
	from["target_url"] = map[string]any{"value": "/old"}
	first, _, _ := redirectAction(cacheTestBodyMap(t, rules[0]))
	first["target_url"] = map[string]any{"value": "https://outside.test/"}
	err := a.dispatch([]string{"redirect", "move", "example.com", "apex", "--first"})
	if err == nil || !strings.Contains(err.Error(), "loop") || len(f.zoneAPI.writes()) != 0 {
		t.Fatalf("missed loop on move: %v", err)
	}
}

func diagnosticRule(t *testing.T, id int, args ...string) map[string]any {
	t.Helper()
	o, err := parseRedirectAdd(args)
	if err != nil {
		t.Fatal(err)
	}
	if o.pattern {
		if err := o.buildPattern("example.com"); err != nil {
			t.Fatal(err)
		}
	}
	rule := o.rule()
	rule["id"] = fmt.Sprintf("%032x", id)
	return rule
}

func TestRedirectDiagnosticsTemplateWildcardChain(t *testing.T) {
	a, out, f := newRedirectFixture(t, zoneRateTestZoneID)
	f.ruleset["rules"] = []any{
		diagnosticRule(t, 1, "example.com", "@", "to", "www", "--disabled"),
		diagnosticRule(t, 2, "example.com", "@", "to", "www", "--name", "Home"),
		diagnosticRule(t, 3, "www.example.com/old/*", "docs.example.com/new/${1}", "308"),
		diagnosticRule(t, 4, "docs.example.com", "https://outside.test/end?done=1#more", "302"),
	}
	const start = "https://example.com/old/A%2FB?lang=en&lang=es"
	if err := a.runRedirectTest([]string{start, "--json"}); err != nil {
		t.Fatal(err)
	}
	var trace redirectTrace
	if err := decodeJSON(out.Bytes(), &trace); err != nil || len(trace.Hops) != 3 || trace.Stop != "outside_zone" || trace.Live != nil {
		t.Fatalf("trace %v %s", err, out)
	}
	first, second, last := trace.Hops[0], trace.Hops[1], trace.Hops[2]
	if first.Name != "Home" || first.Position != 2 || first.Status != 301 || !first.PathPreserved || !first.QueryPreserved ||
		first.Destination != "https://www.example.com/old/A%2FB?lang=en&lang=es" ||
		second.Destination != "https://docs.example.com/new/A%2FB?lang=en&lang=es" || second.PathPreserved || !second.QueryPreserved || second.Status != 308 ||
		last.Status != 302 || last.QueryPreserved || last.Destination != "https://outside.test/end?done=1#more" {
		t.Fatalf("incorrect substitutions: %s", out)
	}
	out.Reset()
	if err := a.runRedirectTest([]string{start, "--zone=example.com"}); err != nil || !strings.Contains(out.String(), "Rule 2  Home") || !strings.Contains(out.String(), "path preserved, query preserved") {
		t.Fatalf("text output %v %s", err, out)
	}
	for _, r := range f.zoneAPI.requests {
		if r.Method != http.MethodGet || !strings.HasPrefix(r.URL, cloudflareAPIBase+"/zones") {
			t.Fatalf("unexpected request: %v", r)
		}
	}
}

func TestRedirectDiagnosticsOrderUnknownAndLoop(t *testing.T) {
	a, out, f := newRedirectFixture(t, zoneRateTestZoneID)
	test := func(url, stop string, hops int) {
		t.Helper()
		out.Reset()
		if err := a.runRedirectTest([]string{url, "--json"}); err != nil {
			t.Fatal(err)
		}
		var trace redirectTrace
		if err := decodeJSON(out.Bytes(), &trace); err != nil || trace.Stop != stop || len(trace.Hops) != hops || (trace.UnknownRule != nil) != (stop == "unknown") {
			t.Fatalf("expected %s after %d hops: %v %s", stop, hops, err, out)
		}
	}
	original := diagnosticRule(t, 1, "example.com", "@", "to", "www")
	back := diagnosticRule(t, 2, "example.com", "www", "to", "@")
	capture := diagnosticRule(t, 3, "https://www.example.com/page", "https://outside.test/", "301", "--prefix")
	f.ruleset["rules"] = []any{original, capture, back}
	test("https://example.com/page/sub?x=1", "outside_zone", 2)
	test("https://example.com/pager?x=1", "loop", 2)

	custom := diagnosticRule(t, 4, "example.com", "@", "to", "www")
	custom["expression"] = `http.request.method eq "GET"`
	f.ruleset["rules"] = []any{custom, original}
	test("https://example.com/", "unknown", 0)
	custom["enabled"] = false
	test("https://example.com/", "no_match", 1)

	from, _, _ := redirectAction(original)
	from["target_url"] = map[string]any{"expression": `concat("https://example.net/", ip.src.country)`}
	test("https://example.com/", "unknown", 0)
	test("https://other.example.com/", "no_match", 0)
	f.lookupStatus = 404
	test("https://example.com/", "no_match", 0)
}

func TestRedirectDiagnosticsDashboardApex(t *testing.T) {
	a, out, f := newRedirectFixture(t, zoneRateTestZoneID)
	rule := diagnosticRule(t, 1, "example.com", "@", "to", "www", "--name", "Apex to www")
	rule["expression"] = `(http.request.full_uri wildcard r"https://example.com/*")`
	from, _, _ := redirectAction(rule)
	from["target_url"] = map[string]any{"expression": `wildcard_replace(http.request.full_uri, r"https://example.com/*", r"https://www.example.com/${1}")`}
	f.ruleset["rules"] = []any{rule}
	for _, tc := range []struct {
		suffix   string
		preserve bool
	}{
		{"", true},
		{"/foo?bar=two", true},
		{"/a%2Fb?tag=one&tag=two&x=%26", false},
	} {
		out.Reset()
		from["preserve_query_string"] = tc.preserve
		if err := a.dispatch([]string{"redirect", "test", "https://example.com" + tc.suffix, "--json"}); err != nil {
			t.Fatal(err)
		}
		var trace redirectTrace
		want := "https://www.example.com" + defaultString(tc.suffix, "/")
		if err := decodeJSON(out.Bytes(), &trace); err != nil || len(trace.Hops) != 1 || trace.Stop != "no_match" ||
			trace.Hops[0].Destination != want || !trace.Hops[0].QueryPreserved || !trace.Hops[0].PathPreserved || trace.Live != nil {
			t.Fatalf("expected %q, got %s, %v", want, out, err)
		}
	}
	// The host is enough to skip this earlier rule, even without the visitor's country.
	first := diagnosticRule(t, 2, "example.com", "@", "to", "www")
	first["expression"] = `ip.src.country eq "GB" and http.host eq "blog.example.com"`
	f.ruleset["rules"] = []any{first, rule}
	out.Reset()
	if err := a.runRedirectTest([]string{"https://example.com"}); err != nil || !strings.Contains(out.String(), "Rule 2  Apex to www") {
		t.Fatalf("expected the second rule to match: %v %s", err, out)
	}
	for _, req := range f.zoneAPI.requests {
		if req.Method != http.MethodGet || !strings.HasPrefix(req.URL, cloudflareAPIBase+"/zones") {
			t.Fatalf("unexpected request: %v", req)
		}
	}
}

func TestRedirectDiagnosticsExplainsBlockers(t *testing.T) {
	a, out, f := newRedirectFixture(t, zoneRateTestZoneID)
	const condition = `(http.host eq "example.com" and ip.src.country eq "GB")`
	const source = "https://example.com/"
	first := diagnosticRule(t, 1, "example.com", "@", "to", "www", "--name", "UK visitors")
	first["expression"] = condition
	f.ruleset["rules"] = []any{first, diagnosticRule(t, 2, "example.com", "@", "to", "www", "--name", "Later fallback")}
	run := func(args ...string) string {
		t.Helper()
		out.Reset()
		if err := a.runRedirectTest(args); err != nil {
			t.Fatal(err)
		}
		return out.String()
	}
	check := func(got string, wants ...string) {
		t.Helper()
		for _, want := range wants {
			if !strings.Contains(got, want) || strings.Contains(got, "Later fallback") {
				t.Fatalf("wanted %q with no fallback in %s", want, got)
			}
		}
	}
	check(run(source), "Rule 1  UK visitors", condition, "cannot determine ip.src.country", "--live",
		"cf redirect get example.com "+stringValue(first["id"]), "could match first")
	if got := run("https://example.com:8443/"); strings.Contains(got, "--live") {
		t.Fatalf("suggested an unsupported port for --live: %s", got)
	}
	var trace redirectTrace
	if err := decodeJSON([]byte(run(source, "--json")), &trace); err != nil || trace.UnknownRule == nil || len(trace.Hops) != 0 {
		t.Fatalf("missing condition: %s, %v", out, err)
	}
	if b := trace.UnknownRule; b.Part != "condition" || b.Position != 1 || b.RuleID != first["id"] || b.Name != "UK visitors" ||
		b.Expression != condition || b.Destination != "" || !strings.Contains(b.Detail, "ip.src.country") {
		t.Fatalf("unexpected blocker: %+v", b)
	}
	const target = `regex_replace(http.request.uri.path, r"^/(.*)", r"https://outside.test/${1}")`
	first["expression"] = `http.host eq "example.com"`
	delete(first, "description")
	from, _, _ := redirectAction(first)
	from["target_url"] = map[string]any{"expression": target}
	check(run(source), "Rule 1  (unnamed)", target, "regex_replace() function", "Rule 1 matched")
	var second redirectTrace
	if err := decodeJSON([]byte(run(source, "--json")), &second); err != nil || second.UnknownRule == nil ||
		second.UnknownRule.Part != "destination" || second.UnknownRule.Destination != target || len(second.Hops) != 0 {
		t.Fatalf("missing destination: %v %s", err, out)
	}
	report, err := a.auditRedirects(zoneRef{Name: "example.com", ID: zoneRateTestZoneID}, []map[string]any{
		{"type": "A", "name": "example.com", "proxied": true},
	})
	if err != nil || len(report.Findings) == 0 || report.Findings[0].Kind != "unknown" || !strings.Contains(report.Findings[0].Message, "regex_replace()") {
		t.Fatalf("missing audit explanation: %+v %v", report, err)
	}
}

func TestRedirectDiagnosticsLiveAlongsideUnknown(t *testing.T) {
	a, out, f := newRedirectFixture(t, zoneRateTestZoneID)
	rule := diagnosticRule(t, 1, "example.com", "@", "to", "www")
	rule["expression"] = `http.request.method eq "GET"`
	f.ruleset["rules"] = []any{rule}
	original := f.zoneAPI.hook
	heads := 0
	f.zoneAPI.hook = func(r request) (response, error, bool) {
		if r.Method != http.MethodHead {
			return original(r)
		}
		heads++
		if heads == 1 {
			return response{Status: 301, Headers: http.Header{"Location": []string{"https://outside.test/"}}}, nil, true
		}
		return response{}, fmt.Errorf("mock HEAD failure"), true
	}
	args := []string{"https://example.com", "--live"}
	if err := a.runRedirectTest(args); err != nil {
		t.Fatal(err)
	}
	simulation, live, ok := strings.Cut(out.String(), "Live HTTP response (HEAD, first request only)")
	if !ok || heads != 1 || !strings.Contains(simulation, "http.request.method") || strings.Contains(simulation, "outside.test") ||
		!strings.Contains(live, "301") || !strings.Contains(live, "Location  https://outside.test/") {
		t.Fatalf("unexpected output: %s", out)
	}
	out.Reset()
	if err := a.runRedirectTest(append(args, "--json")); err == nil {
		t.Fatal("expected a nonzero exit on HEAD failure")
	}
	var trace redirectTrace
	if err := decodeJSON(out.Bytes(), &trace); err != nil || trace.UnknownRule == nil || trace.Live == nil ||
		!strings.Contains(trace.Live.Error, "mock HEAD failure") || heads != 2 {
		t.Fatalf("lost simulation or HEAD error: %v %s", err, out)
	}
}

func TestRedirectDiagnosticsUnauthenticatedHeadOnly(t *testing.T) {
	a, out, f := managedRedirectFixture(t)
	const source = "https://example.com/old"
	const elsewhere = "https://other.test/away"
	original := f.zoneAPI.hook
	observations := 0
	f.zoneAPI.hook = func(r request) (response, error, bool) {
		if r.Method == http.MethodHead {
			if r.URL != source || len(r.Headers) != 0 || len(r.Body) > 0 {
				t.Fatalf("unexpected website request: %v", r)
			}
			observations++
			return response{Status: 302, Headers: http.Header{"Location": []string{elsewhere}}}, nil, true
		}
		return original(r)
	}
	if err := a.runRedirectTest([]string{source, "--live", "--json"}); err != nil {
		t.Fatal(err)
	}
	var trace redirectTrace
	if err := decodeJSON(out.Bytes(), &trace); err != nil || trace.Live == nil || observations != 1 || trace.Live.Location != elsewhere || trace.Live.Status != 302 ||
		len(trace.Hops) != 1 || trace.Hops[0].Destination != "https://example.com/new" {
		t.Fatalf("unexpected observation %v %s", err, out)
	}
}

func TestRedirectDiagnosticsAudit(t *testing.T) {
	a, out, f := newRedirectFixture(t, zoneRateTestZoneID)
	custom := diagnosticRule(t, 6, "example.com", "@", "to", "www")
	custom["expression"] = `http.request.uri.path contains "custom"`
	f.ruleset["rules"] = []any{
		diagnosticRule(t, 1, "example.com", "@", "to", "www"),
		diagnosticRule(t, 2, "example.com", "www", "to", "@"),
		diagnosticRule(t, 3, "https://example.com/old", "https://outside.test/", "301"),
		diagnosticRule(t, 4, "https://docs.example.com/topic", "https://outside.test/", "301"),
		diagnosticRule(t, 5, "docs.example.com", "outside.test"),
		custom,
		diagnosticRule(t, 7, "disabled.example.com", "outside.test", "--disabled"),
	}
	original := f.zoneAPI.hook
	dnsReads := 0
	f.zoneAPI.hook = func(r request) (response, error, bool) {
		if r.Method == http.MethodGet && strings.Contains(r.URL, "/dns_records?") {
			dnsReads++
			return zoneRateTestEnvelope([]any{
				map[string]any{"id": "root", "name": "example.com", "type": "A", "proxied": true},
				map[string]any{"id": "wild", "name": "*.example.com", "type": "A", "proxied": true},
				map[string]any{"id": "www", "name": "www.example.com", "type": "A", "proxied": false},
			}), nil, true
		}
		return original(r)
	}
	if err := a.runRedirectAudit([]string{"example.com", "--json"}); err != nil {
		t.Fatal(err)
	}
	var report redirectAuditReport
	if err := decodeJSON(out.Bytes(), &report); err != nil || dnsReads != 1 || report.Enabled != 6 || report.ApexToWWW != "https://www.example.com/" {
		t.Fatalf("unexpected audit %v %s", err, out)
	}
	var got []string
	for _, finding := range report.Findings {
		got = append(got, fmt.Sprintf("%d:%s", finding.Position, finding.Kind))
	}
	if strings.Join(got, ",") != "1:loop,2:missing_proxy,2:loop,3:shadowed,5:overlap,6:unknown" {
		t.Fatalf("findings %v %s", got, out)
	}
	if len(f.zoneAPI.writes()) != 0 {
		t.Fatal("audit mutated the zone")
	}
	out.Reset()
	f.lookupStatus = http.StatusNotFound
	if err := a.runRedirectAudit([]string{"--zone", zoneRateTestZoneID}); err != nil || !strings.Contains(out.String(), "0 enabled") || dnsReads != 1 {
		t.Fatalf("empty report %v %s", err, out)
	}
}

func TestRedirectDiagnosticsWildcardExceptions(t *testing.T) {
	a, _, f := newRedirectFixture(t, zoneRateTestZoneID)
	rule := diagnosticRule(t, 1, "example.com", "--template", "subdomains-to-apex")
	rule["expression"] = `http.host wildcard "*.example.com" and not lower(http.host) in {"skip.example.com"}`
	f.ruleset["rules"] = []any{rule}
	report, err := a.auditRedirects(zoneRef{Name: "example.com", ID: zoneRateTestZoneID}, []map[string]any{
		{"type": "A", "name": "*.example.com", "proxied": true},
		{"type": "A", "name": "skip.example.com", "proxied": false},
		{"type": "A", "name": "blog.example.com", "proxied": false},
		{"type": "AAAA", "name": "blog.example.com", "proxied": false},
		{"type": "CNAME", "name": "docs.example.com", "proxied": true},
	})
	if err != nil || len(report.Findings) != 1 || report.Findings[0].Kind != "missing_proxy" ||
		!strings.Contains(report.Findings[0].Message, "1 (including blog.example.com)") {
		t.Fatalf("wrong wildcard exceptions: %v %+v", err, report)
	}
}

func TestRedirectDiagnosticsProxyPrecedence(t *testing.T) {
	records := map[string]bool{"*.example.com": true, "docs.example.com": false, "*.sub.example.com": false, "deep.docs.example.com": true}
	for host, want := range map[string]bool{
		"example.com": false, "foo.example.com": true, "foo.bar.example.com": true,
		"docs.example.com": false, "foo.docs.example.com": false, "deep.docs.example.com": true,
		"foo.sub.example.com": false,
	} {
		if redirectHasProxy(host, "example.com", records) != want {
			t.Errorf("wrong proxy for %s", host)
		}
	}
}

func TestRedirectDiagnosticsRejectInvalidInputBeforeRequests(t *testing.T) {
	a, _, f := newRedirectFixture(t, zoneRateTestZoneID)
	for _, args := range [][]string{
		nil, {"example.com"}, {"https://a:b@example.com/"}, {"https://example.com/#fragment"},
		{"https://example.com/", "--zone", "other.test", "--live"}, {"https://example.com:8080/", "--live"},
		{"https://example.com/", "--dry-run"}, {"https://example.com/", "--zone", "x", "--zone=y"},
	} {
		if err := a.runRedirectTest(args); err == nil {
			t.Errorf("accepted %v", args)
		}
	}
	for _, args := range [][]string{nil, {"--zone", "--json"}, {"example.com", "--live"}, {"example.com", "--zone=example.com"}} {
		if err := a.runRedirectAudit(args); err == nil {
			t.Errorf("accepted %v", args)
		}
	}
	if len(f.zoneAPI.requests) != 0 {
		t.Fatalf("invalid input sent requests: %v", f.zoneAPI.requests)
	}
}
