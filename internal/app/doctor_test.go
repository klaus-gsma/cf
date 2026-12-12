package app

import (
	"bytes"
	"context"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const doctorTestAccount = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

func doctorTestZone(id, name, status string) map[string]any {
	return map[string]any{"id": id, "name": name, "status": status, "account": map[string]any{"id": doctorTestAccount}, "plan": map[string]any{"legacy_id": "pro"}}
}

func doctorFixture(t *testing.T, handle func(path string, query url.Values) response) (*App, *bytes.Buffer) {
	t.Helper()
	// Any DNS lookups must go through this test's own fixture.
	t.Setenv("PATH", t.TempDir())
	app, _, out, _ := newDNSAddTestApp(t, nil, dnsPanicReader{})
	app.now = func() time.Time { return time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC) }
	app.client.transport = dnsAddTransportFunc(func(_ context.Context, req request) (response, error) {
		u, err := url.Parse(req.URL)
		if err != nil || req.Method != http.MethodGet || u.Host != "api.example.test" || len(req.Body) > 0 {
			t.Fatalf("unexpected request: %#v", req)
		}
		return handle(u.Path, u.Query()), nil
	})
	return app, out
}

func TestDoctorCombinedChecksShareOneInventory(t *testing.T) {
	redirect := redirectOptions{redirectSpec: redirectSpec{source: "@", destination: "www", status: 301}}
	if err := redirect.buildPattern("example.com"); err != nil {
		t.Fatal(err)
	}
	rule := redirect.rule()
	rule["id"] = strings.Repeat("c", 32)
	inventoryReads := 0
	settings := map[string]any{
		"ssl": "strict", "always_use_https": "on", "min_tls_version": "1.2",
		"security_header": map[string]any{"strict_transport_security": map[string]any{"enabled": false}},
	}
	app, out := doctorFixture(t, func(path string, q url.Values) response {
		if path == "/zones" && q.Get("name") == "example.com" {
			return dnsAddTestResponse([]any{doctorTestZone(dnsAddTestZoneID, "example.com", "active")})
		}
		endpoint, ok := strings.CutPrefix(path, "/zones/"+dnsAddTestZoneID)
		if !ok {
			t.Fatal(path)
		}
		if id, ok := strings.CutPrefix(endpoint, "/settings/"); ok {
			return dnsAddTestResponse(map[string]any{"id": id, "value": settings[id]})
		}
		switch endpoint {
		case "/dns_records":
			inventoryReads++
			return dnsAddTestResponse([]map[string]any{
				{"id": "1", "type": "A", "name": "example.com", "content": "192.0.2.55", "proxied": true},
				{"id": "2", "type": "A", "name": "www.example.com", "content": "192.0.2.5", "proxied": false},
				{"id": "3", "type": "MX", "name": "example.com", "content": "mx.example.net", "priority": 0},
				{"id": "4", "type": "TXT", "name": "example.com", "content": "v=spf1 -all"},
				{"id": "5", "type": "TXT", "name": "s1._domainkey.example.com", "content": "v=DKIM1; p=Zm9v"},
				{"id": "6", "type": "TXT", "name": "example.com", "content": "validation=private-token"},
			})
		case "/ssl/certificate_packs":
			return dnsAddTestResponse([]any{map[string]any{"id": "pack", "status": "active", "hosts": []string{"example.com"}, "expires_on": "2030-01-01T00:00:00Z"}})
		case "/rulesets/phases/" + redirectPhase + "/entrypoint":
			return dnsAddTestResponse(map[string]any{"id": strings.Repeat("b", 32), "kind": "zone", "phase": redirectPhase, "rules": []any{rule}})
		default:
			t.Fatal(path)
			return response{}
		}
	})
	dig := `#!/bin/sh
printf '%s\n' ';; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 123'
printf '%s\n' 'example.com. 300 IN NS ns.example.org.' 'example.com. 300 IN A 192.0.2.5' 'www.example.com. 300 IN A 192.0.2.5'
`
	if err := os.WriteFile(filepath.Join(os.Getenv("PATH"), "dig"), []byte(dig), 0700); err != nil {
		t.Fatal(err)
	}
	if err := app.runDoctor([]string{"EXAMPLE.com.", "--selector", "s1"}); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if inventoryReads != 1 || strings.Contains(out.String(), "private-token") {
		t.Fatalf("inventory reads=%d\n%s", inventoryReads, out)
	}
	for _, feature := range []string{"example.com  ·  pro  ·  active", "✓ Public nameservers · ns.example.org", "✓ example.com A", "! www.example.com is DNS-only", "Full (strict)", "Always Use HTTPS", "Active edge certificate", "Apex rule points to https://www.example.com", "✓ MX", "✓ SPF", "✓ DKIM", "! DMARC", "2 warnings · 0 unknown"} {
		if !strings.Contains(out.String(), feature) {
			t.Errorf("missing %q in\n%s", feature, out)
		}
	}
}

func TestDoctorAccountWarningsRetainTotalsAndPartialResults(t *testing.T) {
	const secondID = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	var checked []string
	app, out := doctorFixture(t, func(path string, q url.Values) response {
		if path == "/zones" {
			if q.Get("account.id") != doctorTestAccount || q.Has("status") {
				t.Fatal(q)
			}
			return dnsAddTestResponse([]any{
				doctorTestZone(secondID, "z.example", "pending"),
				doctorTestZone(dnsAddTestZoneID, "a.example", "active"),
			})
		}
		checked = append(checked, path)
		switch path {
		case "/zones/" + dnsAddTestZoneID + "/rulesets/phases/" + redirectPhase + "/entrypoint":
			return response{Status: http.StatusNotFound}
		case "/zones/" + secondID + "/rulesets/phases/" + redirectPhase + "/entrypoint":
			return response{Status: http.StatusForbidden}
		default:
			t.Fatal(path)
			return response{}
		}
	})
	err := app.runDoctor([]string{"--account=" + doctorTestAccount, "--all-zones", "--redirects", "--json", "--warnings-only"})
	if err == nil || app.report(err) != 3 || len(checked) != 2 {
		t.Fatalf("err=%v requests=%v", err, checked)
	}
	var report doctorReport
	if err := decodeJSON(out.Bytes(), &report); err != nil {
		t.Fatal(err)
	}
	want := doctorSummary{Zones: 2, Passed: 1, Warnings: 1, Unknown: 1}
	if report.Summary != want || len(report.Zones) != 1 || report.Zones[0].Name != "z.example" || len(report.Zones[0].Checks) != 2 || !strings.Contains(out.String(), "HTTP 403") {
		t.Fatalf("partial report: %s", out)
	}
}

func TestDoctorAccountShowsPausedZoneInWarningsOnly(t *testing.T) {
	paused := doctorTestZone(dnsAddTestZoneID, "example.com", "active")
	paused["paused"] = true
	app, out := doctorFixture(t, func(path string, q url.Values) response {
		if path == "/zones" {
			return dnsAddTestResponse([]any{paused})
		}
		if strings.HasSuffix(path, "/entrypoint") {
			return response{Status: http.StatusNotFound}
		}
		t.Fatal(path)
		return response{}
	})
	if err := app.runDoctor([]string{"--all-zones", "--account", doctorTestAccount, "--redirects", "--warnings-only", "--json"}); err != nil {
		t.Fatal(err)
	}
	var report doctorReport
	if err := decodeJSON(out.Bytes(), &report); err != nil || report.Summary.Warnings != 1 || report.Summary.Unknown != 0 ||
		len(report.Zones) != 1 || !report.Zones[0].Paused || len(report.Zones[0].Checks) != 1 ||
		!strings.Contains(report.Zones[0].Checks[0].Message, "paused") {
		t.Fatalf("missing pause warning for active zone: %v, %s", err, out)
	}
}

func TestDoctorUnavailableSettingsRetainIndependentChecks(t *testing.T) {
	app, out := doctorFixture(t, func(path string, q url.Values) response {
		switch {
		case path == "/zones/"+dnsAddTestZoneID:
			return dnsAddTestResponse(doctorTestZone(dnsAddTestZoneID, "example.com", "active"))
		case strings.HasSuffix(path, "/dns_records"):
			return dnsAddTestResponse([]any{})
		case strings.Contains(path, "/settings/"):
			return response{Status: http.StatusForbidden}
		default:
			t.Fatal(path)
			return response{}
		}
	})
	err := app.runDoctor([]string{dnsAddTestZoneID, "--tls", "--mail", "--warnings-only"})
	if err == nil || app.report(err) != 3 || !strings.Contains(out.String(), "HTTP 403") || !strings.Contains(out.String(), "! MX") || strings.Contains(out.String(), "Redirects") {
		t.Fatalf("err=%v report=%s", err, out)
	}
}

func TestDoctorStopsAfterRateLimitOrUnauthorized(t *testing.T) {
	for _, code := range []int{http.StatusUnauthorized, http.StatusTooManyRequests} {
		count := 0
		app, out := doctorFixture(t, func(path string, q url.Values) response {
			if path == "/zones" {
				return dnsAddTestResponse([]any{
					doctorTestZone(dnsAddTestZoneID, "a.example", "active"),
					doctorTestZone(strings.Repeat("b", 32), "b.example", "active"),
				})
			}
			count++
			return response{Status: code}
		})
		app.env.values["CF_ACCOUNT_ID"] = doctorTestAccount
		err := app.runDoctor([]string{"--all-zones", "--mail", "--warnings-only"})
		if err == nil || app.report(err) != 3 || count != 1 || !strings.Contains(out.String(), "Skipped") || !strings.Contains(out.String(), "2 unknown") {
			t.Fatalf("err=%v count=%d report=%s", err, count, out)
		}
	}
}

func TestDoctorRejectsInvalidScopesAndOptionsBeforeReading(t *testing.T) {
	app, _ := doctorFixture(t, func(path string, q url.Values) response {
		t.Fatalf("unexpected read: %s %s", path, q.Encode())
		return response{}
	})
	for _, args := range [][]string{
		{"--all-zones", "example.com"}, {"--json"}, {"example.com", "second.com"}, {"*.*"}, {"192.0.2.1"}, {"https://example.com"},
		{"example.com", "--selector=bad/selector"}, {"example.com", "--selector", "s1", "--dns"},
		{"example.com", "--account="}, {"example.com", "--unknown"}, {"--all-zones", "--account", "--json"},
		{"--all-zones", "--account", "one", "--account-id=two"},
	} {
		if err := app.runDoctor(args); err == nil {
			t.Errorf("accepted %q", args)
		}
	}
}
