package app

import (
	"bytes"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

type snapshotFixture struct {
	mode        string
	priority    int
	unavailable string
	failDNS     bool
}

func snapshotApexRule(t *testing.T, zone string) map[string]any {
	t.Helper()
	o, err := parseRedirectAdd([]string{zone, "@", "www"})
	if err != nil {
		t.Fatal(err)
	}
	if err := o.buildPattern(zone); err != nil {
		t.Fatal(err)
	}
	rule := o.rule()
	rule["id"] = cacheTestAlphaID
	return rule
}

func newSnapshotFixture(t *testing.T) (*App, *bytes.Buffer, *snapshotFixture, *zoneRateTestAPI) {
	t.Helper()
	a, out, _, api := newZoneRateTestApp(t)
	a.env.values["XDG_STATE_HOME"] = t.TempDir()
	api.pages[0] = append(api.pages[0], zoneRateTestZone(zoneRateTestOtherZoneID, "example.net", testAccountID))
	f := &snapshotFixture{mode: "full"}
	api.hook = func(r request) (response, error, bool) {
		if r.Method != http.MethodGet {
			t.Fatalf("unexpected write %s %s", r.Method, r.URL)
		}
		zone := "example.com"
		if strings.Contains(r.URL, "/zones/"+zoneRateTestOtherZoneID+"/") {
			zone = "example.net"
		}
		switch {
		case strings.Contains(r.URL, "/dns_records?"):
			if f.failDNS {
				return zoneRateTestFailure(http.StatusForbidden), nil, true
			}
			records := []any{
				map[string]any{"id": "first" + zone, "type": "MX", "name": zone, "ttl": 3600, "content": "mail." + zone, "priority": f.priority, "tags": []any{"mx", "live"}},
				map[string]any{"id": "second" + zone, "type": "MX", "name": zone, "ttl": 3600, "content": "backup." + zone, "priority": 10},
			}
			if zone == "example.net" {
				slices.Reverse(records)
			}
			return zoneRateTestEnvelope(records), nil, true
		case strings.Contains(r.URL, "/rulesets/phases/"):
			phase := redirectPhase
			rule := snapshotApexRule(t, zone)
			if strings.Contains(r.URL, cacheRulesPhase) {
				phase = cacheRulesPhase
				rule = map[string]any{
					"id": cacheTestBetaID, "expression": redirectHostTerm(zone), "action": "set_cache_settings",
					"action_parameters": map[string]any{"cache": true}, "description": "Apex",
				}
			}
			return zoneRateTestEnvelope(map[string]any{"id": cacheTestRulesetID, "kind": "zone", "phase": phase, "rules": []any{rule}}), nil, true
		case strings.Contains(r.URL, "/settings/"):
			_, id, _ := strings.Cut(r.URL, "/settings/")
			if id == f.unavailable {
				return zoneRateTestFailure(http.StatusForbidden), nil, true
			}
			value := "on"
			if id == "ssl" {
				value = f.mode
			}
			return zoneRateTestEnvelope(map[string]any{"id": id, "value": value}), nil, true
		}
		return response{}, nil, false
	}
	return a, out, f, api
}

func TestSnapshotCreateDiffAndCompare(t *testing.T) {
	a, out, f, api := newSnapshotFixture(t)
	if err := a.dispatch([]string{"snapshot", "create", "example.com", "--json"}); err != nil {
		t.Fatal(err)
	}
	var summary snapshotSummary
	if err := decodeJSON(out.Bytes(), &summary); err != nil || summary.Counts["dns"] != 2 || summary.Counts["redirects"] != 1 || summary.Counts["cache"] != 1 || summary.ZoneID != zoneRateTestZoneID || summary.File != filepath.Join(a.env.Get("XDG_STATE_HOME"), "cf", "snapshots", zoneRateTestZoneID+".json") {
		t.Fatalf("unexpected snapshot summary: %v %s", err, out)
	}
	for path, perm := range map[string]os.FileMode{summary.File: 0o600, filepath.Dir(summary.File): 0o700} {
		if info, err := os.Stat(path); err != nil || info.Mode().Perm() != perm {
			t.Fatalf("permissions: %s %#v %v", path, info, err)
		}
	}
	original, err := os.ReadFile(summary.File)
	if err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := a.dispatch([]string{"snapshot", "diff", "example.com"}); err != nil || !strings.Contains(out.String(), "No differences") {
		t.Fatalf("no changes: %v %s", err, out)
	}
	out.Reset()
	if err := a.dispatch([]string{"snapshot", "compare", "example.com", "example.net", "--json"}); err != nil {
		t.Fatal(err)
	}
	var d snapshotDiff
	if err := decodeJSON(out.Bytes(), &d); err != nil || d.Changes == nil || len(d.Changes) != 0 || d.After.Zone != "example.net" || d.Before.File != "" {
		t.Fatalf("cross-zone normalization: %v %s", err, out)
	}
	f.mode, f.priority, f.unavailable = "strict", 1, "polish"
	out.Reset()
	if err := a.runSnapshot([]string{"diff", "example.com", "--json"}); err != nil {
		t.Fatal(err)
	}
	if err := decodeJSON(out.Bytes(), &d); err != nil || len(d.Changes) != 2 || d.Changes[0].Key != "@ MX" || d.Changes[1].Key != "ssl" ||
		d.Changes[1].Before != "full" || d.Changes[1].After != "strict" || !slices.Equal(d.Skipped, []string{"polish"}) {
		t.Fatalf("unexpected changes: %v %s", err, out)
	}
	out.Reset()
	if err := a.runSnapshot([]string{"diff", "--file=" + summary.File, zoneRateTestZoneID}); err != nil ||
		!strings.Contains(out.String(), "@ MX") || !strings.Contains(out.String(), "strict") ||
		!strings.Contains(out.String(), "polish") || strings.Contains(out.String(), "backup.") {
		t.Fatalf("expected only affected values: %v %s", err, out)
	}
	if err := a.runSnapshot([]string{"create", "example.com"}); err == nil || !strings.Contains(err.Error(), "polish") {
		t.Fatalf("partial read replaced complete baseline: %v", err)
	}
	f.failDNS = true
	if err := a.runSnapshot([]string{"create", "example.com"}); err == nil {
		t.Fatal("expected capture error")
	}
	if data, err := os.ReadFile(summary.File); err != nil || !bytes.Equal(data, original) || len(api.writes()) != 0 {
		t.Fatalf("unexpected changes to baseline or zone: %v", err)
	}
}

func TestSnapshotExplicitFileAndValidation(t *testing.T) {
	a, out, f, _ := newSnapshotFixture(t)
	path := filepath.Join(t.TempDir(), "before.json")
	if err := os.WriteFile(path, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	f.unavailable = "polish"
	if err := a.runSnapshot([]string{"create", "example.com", "--output=" + path}); err != nil || !strings.Contains(out.String(), "polish") {
		t.Fatalf("%s %v", out, err)
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("%v %v", info, err)
	}
	if err := a.runSnapshot([]string{"diff", "example.com"}); err == nil || !strings.Contains(err.Error(), "No snapshot") {
		t.Fatalf("unexpected default file: %v", err)
	}
	if err := a.runSnapshot([]string{"diff", "example.net", "--file", path}); err == nil || !strings.Contains(err.Error(), "does not belong") {
		t.Fatalf("wrong zone: %v", err)
	}
	f.unavailable = ""
	out.Reset()
	if err := a.runSnapshot([]string{"diff", "example.com", "--file", path}); err != nil || !strings.Contains(out.String(), "polish") || !strings.Contains(out.String(), "No differences") {
		t.Fatalf("previously unread setting mistaken for a change: %v %s", err, out)
	}
	link := path + ".link"
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"create", "example.com", "--output", link},
		{"diff", "example.com", "--file", link},
		{"compare", "example.com", zoneRateTestZoneID},
	} {
		if err := a.runSnapshot(args); err == nil {
			t.Fatalf("unexpected success %q", args)
		}
	}
	valid, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range [][]byte{
		[]byte("{}"), append(valid, '{', '}'),
		bytes.Replace(valid, []byte(snapshotFormat), []byte("invalid"), 1),
		bytes.Replace(valid, []byte(`"dns":`), []byte(`"missing":`), 1),
		bytes.Replace(valid, []byte(`"ttl": 3600`), []byte(`"ttl": 0`), 1),
		bytes.Replace(valid, []byte(`"action": "redirect"`), []byte(`"action": "other"`), 1),
	} {
		if err := os.WriteFile(path, bad, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := a.runSnapshot([]string{"diff", "example.com", "--file", path}); err == nil {
			t.Fatal("accepted invalid snapshot")
		}
	}
}

func TestSnapshotInvalidUsage(t *testing.T) {
	a, _, _, api := newSnapshotFixture(t)
	for _, args := range [][]string{
		{"refresh"}, {"create"}, {"create", "example.com", "--file", "foo"}, {"create", "example.com", "--output", "--json"},
		{"create", "example.com", "--output=one", "--output=two"}, {"create", "example.com", "--output=-"},
		{"diff", "example.com", "--file="}, {"diff", "https://example.com"},
		{"compare", "example.com", "--file", "foo"}, {"compare", "example.com"}, {"compare", "example.com", "example.net", "extra"},
	} {
		if err := a.runSnapshot(args); err == nil {
			t.Fatalf("unexpected success %q", args)
		}
	}
	if len(api.requests) != 0 {
		t.Fatalf("requests for invalid options: %v", api.requests)
	}
}

func TestSnapshotDiffTracksOrderAndLiteralValues(t *testing.T) {
	makeSnapshot := func(zone string) zoneSnapshot {
		return zoneSnapshot{Zone: zone,
			Redirects: snapshotRules([]any{
				snapshotApexRule(t, zone),
				transferRule(t, cacheTestBetaID, "https://"+zone+"/old?via=example.com", "https://otherexample.com/new?via=example.com", "307"),
			}),
			Cache: []map[string]any{
				{"action": "set_cache_settings", "expression": redirectHostTerm(zone), "enabled": true},
				{"action": "set_cache_settings", "expression": "true", "enabled": false},
			},
			DNS: []map[string]any{
				{"name": "www." + zone, "type": "A", "content": "192.0.2.1", "proxied": true, "ttl": 1},
				{"name": "www." + zone, "type": "A", "content": "192.0.2.1", "proxied": true, "ttl": 1},
				{"name": "www." + zone, "type": "TXT", "content": "example.com"},
			},
		}
	}
	before, after := makeSnapshot("example.com"), makeSnapshot("example.net")
	original := jsonString(after)
	if changes := compareSnapshots(before, after, "").Changes; len(changes) > 0 || jsonString(after) != original {
		t.Fatalf("false differences or mutation: %s", jsonString(changes))
	}
	slices.Reverse(after.Redirects)
	slices.Reverse(after.Cache)
	after.DNS = after.DNS[1:]
	after.DNS[1]["content"] = after.Zone
	if changes := compareSnapshots(before, after, "").Changes; len(changes) != 6 || changes[0].After != nil || changes[1].Key != "www TXT" {
		t.Fatalf("order or duplicate comparison: %s", jsonString(changes))
	}
}

func TestSnapshotStructuredTargetsAndDisplay(t *testing.T) {
	fixture := func(zone string) zoneSnapshot {
		return zoneSnapshot{Zone: zone, DNS: []map[string]any{
			{"type": "SRV", "name": "_test._tcp." + zone, "ttl": 300, "content": "5 80 app." + zone, "data": map[string]any{"priority": 1, "weight": 5, "port": 80, "target": "app." + zone}},
			{"type": "CNAME", "name": "docs." + zone, "ttl": 1, "proxied": true, "content": "app." + zone},
		}}
	}
	before, after := fixture("example.com"), fixture("example.net")
	if changes := compareSnapshots(before, after, "").Changes; len(changes) != 0 {
		t.Fatalf("unexpected relative differences: %s", jsonString(changes))
	}
	after.DNS[0]["data"].(map[string]any)["port"] = 81
	after.DNS[1]["content"] = "app.example.com"
	if changes := compareSnapshots(before, after, "").Changes; len(changes) != 2 {
		t.Fatalf("expected changed port and external target: %s", jsonString(changes))
	}
	changes := []snapshotChange{
		{"dns", "docs CNAME", before.DNS[1], nil},
		{"redirects", "Rule 1", nil, snapshotApexRule(t, "example.org")},
		{"cache", "Rule 2", nil, map[string]any{"enabled": false, "description": "Example", "expression": "true", "action_parameters": map[string]any{"cache": true}}},
	}
	a, out, _, _ := newSnapshotFixture(t)
	a.printSnapshotDiff(snapshotDiff{Before: before.summary(""), After: after.summary(""), Changes: changes})
	for _, fragment := range []string{"- app.example.com", "TTL auto", "proxied", "301 →", "keep query", "+ Example", "disabled", "cache=true"} {
		if !strings.Contains(out.String(), fragment) {
			t.Fatalf("missing %q in %s", fragment, out)
		}
	}
}

func TestSnapshotStatePaths(t *testing.T) {
	a, _, _, _ := newSnapshotFixture(t)
	a.env.values["HOME"] = t.TempDir()
	delete(a.env.values, "XDG_STATE_HOME")
	if path, err := a.defaultSnapshotPath(zoneRateTestZoneID); err != nil || path != filepath.Join(a.env.Get("HOME"), ".local", "state", "cf", "snapshots", zoneRateTestZoneID+".json") {
		t.Fatalf("unexpected state path: %s %v", path, err)
	}
	if _, err := a.defaultSnapshotPath("../untrusted"); err == nil {
		t.Fatal("accepted invalid zone ID")
	}
	a.env.values["XDG_STATE_HOME"] = "relative"
	if _, err := a.defaultSnapshotPath(zoneRateTestZoneID); err == nil {
		t.Fatal("accepted relative state root")
	}
}
