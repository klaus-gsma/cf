package app

import (
	"bytes"
	"net/http"
	"strings"
	"testing"
	"time"
)

const tlsTestPath = cloudflareAPIBase + "/zones/" + zoneRateTestZoneID + "/ssl/certificate_packs?status=all"

func tlsTestApp(t *testing.T, packs ...any) (*App, *bytes.Buffer, *zoneRateTestAPI) {
	t.Helper()
	a, out, _, api := newZoneRateTestApp(t)
	a.now = func() time.Time { return time.Date(2026, time.May, 1, 0, 0, 0, 0, time.UTC) }
	settings := map[string]any{
		"ssl": "strict", "min_tls_version": "1.2", "always_use_https": "on",
		"security_header": map[string]any{"strict_transport_security": map[string]any{"enabled": false}},
	}
	api.hook = func(req request) (response, error, bool) {
		if req.Method != http.MethodGet || len(req.Body) > 0 {
			t.Fatalf("unexpected write: %s %s", req.Method, req.URL)
		}
		if id, found := strings.CutPrefix(req.URL, cloudflareAPIBase+"/zones/"+zoneRateTestZoneID+"/settings/"); found {
			if _, ok := settings[id]; !ok {
				t.Fatalf("unexpected setting %q", id)
			}
			return zoneRateTestEnvelope(map[string]any{"id": id, "value": settings[id]}), nil, true
		}
		if req.URL == tlsTestPath {
			if packs == nil {
				packs = []any{}
			}
			return zoneRateTestEnvelope(packs), nil, true
		}
		return response{}, nil, false
	}
	return a, out, api
}

func TestTLSStatusAndHostnameCoverage(t *testing.T) {
	active := map[string]any{
		"id": "pack-a", "type": "universal", "status": "active", "hosts": []string{"example.com", "*.example.com"},
		"certificates": []any{map[string]string{"expires_on": "2026-07-01T12:00:00Z"}, map[string]string{"expires_on": "2026-05-12T12:00:00+01:00"}},
	}
	a, out, _ := tlsTestApp(t, active,
		map[string]any{"id": "pending", "status": "pending_validation", "hosts": []string{"*.dev.example.com"}},
		map[string]any{"id": "expired", "status": "active", "hosts": []string{"app.dev.example.com"}, "expires_on": "2026-05-01T00:00:00Z"},
	)
	if err := a.runTLS([]string{"status", "EXAMPLE.COM."}); err != nil {
		t.Fatal(err)
	}
	for _, fragment := range []string{"example.com", "Full (strict)", "1.2", "Always Use HTTPS", "on", "HSTS", "off", "pack-a", "2026-05-12T11:00:00Z", "within 14 days"} {
		if !strings.Contains(out.String(), fragment) {
			t.Errorf("missing %q in %s", fragment, out)
		}
	}
	for _, tc := range []struct {
		host string
		want bool
	}{
		{"www.example.com", true}, {"dEv.EXAMPLE.com.", true}, {"app.dev.example.com", false},
	} {
		out.Reset()
		if err := a.runTLS([]string{"check", "--zone", zoneRateTestZoneID, tc.host, "--json"}); err != nil {
			t.Fatal(err)
		}
		var report tlsStatusReport
		if err := decodeJSON(out.Bytes(), &report); err != nil || report.Hostname != normalizeDNSName(tc.host) ||
			report.Mode != "strict" || report.MinVersion != "1.2" || report.AlwaysHTTPS != "on" || report.HSTS != "off" ||
			report.Covered != tc.want || (len(report.ActivePacks) == 1) != tc.want || (len(report.Warnings) == 1) != tc.want {
			t.Errorf("check %s returned %s, err %v", tc.host, out, err)
		}
	}
}

func TestTLSPausedZoneReportsConfigurationOnly(t *testing.T) {
	a, out, api := tlsTestApp(t, map[string]any{
		"id": "active", "status": "active", "hosts": []string{"example.com", "*.example.com"}, "expires_on": "2027-04-01T00:00:00Z",
	})
	api.zone["paused"] = true
	if err := a.runTLS([]string{"status", "example.com"}); err != nil || !strings.Contains(out.String(), "paused") || !strings.Contains(out.String(), "configuration only") {
		t.Fatalf("missing pause warning for named zone: %v, %s", err, out)
	}
	out.Reset()
	if err := a.runTLS([]string{"check", "www.example.com", "--zone", zoneRateTestZoneID, "--json"}); err != nil {
		t.Fatal(err)
	}
	var report tlsStatusReport
	if err := decodeJSON(out.Bytes(), &report); err != nil || !report.Paused || !report.Covered ||
		len(report.Warnings) != 1 || !strings.Contains(report.Warnings[0], "paused") {
		t.Fatalf("missing warning or pack match for hydrated zone: %v, %s", err, out)
	}
}

func TestTLSOptionalHSTS(t *testing.T) {
	a, out, api := tlsTestApp(t, map[string]any{
		"id": "active", "status": "active", "hosts": []string{"example.com"}, "expires_on": "2027-04-01T00:00:00Z",
	})
	original := api.hook
	for _, tc := range []struct {
		header any
		want   string
	}{
		{map[string]any{}, "unknown"},
		{map[string]any{"strict_transport_security": map[string]any{}}, "unknown"},
		{map[string]any{"strict_transport_security": map[string]any{"enabled": true}}, "on"},
		{map[string]any{"strict_transport_security": map[string]any{"enabled": false}}, "off"},
		{"broken", ""},
		{map[string]any{"strict_transport_security": "broken"}, ""},
		{map[string]any{"strict_transport_security": nil}, ""},
		{map[string]any{"strict_transport_security": map[string]any{"enabled": "false"}}, ""},
		{map[string]any{"strict_transport_security": map[string]any{"enabled": nil}}, ""},
	} {
		out.Reset()
		api.hook = func(req request) (response, error, bool) {
			if strings.HasSuffix(req.URL, "/settings/security_header") {
				return zoneRateTestEnvelope(map[string]any{"id": "security_header", "value": tc.header}), nil, true
			}
			return original(req)
		}
		err := a.runTLS([]string{"status", "example.com", "--json"})
		if tc.want == "" {
			if err == nil || out.Len() != 0 {
				t.Fatalf("accepted malformed HSTS %v: %v, %s", tc.header, err, out)
			}
			continue
		}
		var report tlsStatusReport
		if err != nil || decodeJSON(out.Bytes(), &report) != nil || report.HSTS != tc.want || !report.Covered ||
			report.Mode != "strict" || report.AlwaysHTTPS != "on" || report.MinVersion != "1.2" ||
			strings.Contains(strings.Join(report.Warnings, " "), "HSTS") != (tc.want == "unknown") {
			t.Fatalf("HSTS %v: %v, %s", tc.header, err, out)
		}
	}
}

func TestTLSCertificateInventoryFollowsPagination(t *testing.T) {
	a, out, api := tlsTestApp(t)
	first := map[string]any{
		"id": "pending", "status": "pending_validation", "hosts": []string{"example.com"},
		"validation_records": []any{map[string]string{"txt_value": "sensitive-validation-token"}},
	}
	last := map[string]any{
		"id": "active", "status": "active", "hosts": []string{"*.example.com"}, "type": "advanced",
		"certificate_authority": "google", "certificates": []any{map[string]string{"expires_on": "2026-08-01T12:00:00Z"}},
	}
	api.hook = func(req request) (response, error, bool) {
		if req.Method != http.MethodGet {
			t.Fatalf("unexpected write %s", req.URL)
		}
		switch req.URL {
		case tlsTestPath:
			return settingsApplyCountsResponse([]any{first}, map[string]any{"page": 1, "total_count": 2}), nil, true
		case tlsTestPath + "&page=2":
			return settingsApplyCountsResponse([]any{last}, map[string]any{"page": 2, "total_count": 2}), nil, true
		default:
			return response{}, nil, false
		}
	}
	for _, args := range [][]string{{"certificates", "example.com", "--json"}, {"certificates", zoneRateTestZoneID}} {
		out.Reset()
		if err := a.runTLS(args); err != nil {
			t.Fatal(err)
		}
		for _, want := range []string{"pending_validation", "active", "*.example.com", "2026-08-01T12:00:00Z", "google"} {
			if !strings.Contains(out.String(), want) || strings.Contains(out.String(), "validation-token") {
				t.Fatalf("certificate listing: %s", out)
			}
		}
	}
	last["id"] = "pending"
	out.Reset()
	if err := a.runTLS([]string{"certificates", "example.com", "--json"}); err == nil || out.Len() != 0 {
		t.Fatalf("published a repeated listing: %v, %s", err, out)
	}
}

func TestTLSLookupFailureIsDistinctFromNoMatch(t *testing.T) {
	a, _, api := tlsTestApp(t)
	zone := zoneRef{ID: zoneRateTestZoneID, Name: "example.com"}
	if r, err := a.tlsReport(zone, zone.Name); err != nil || r.Covered {
		t.Fatalf("empty inventory: %+v, %v", r, err)
	}
	original := api.hook
	for _, suffix := range []string{"/settings/ssl", "/ssl/certificate_packs?status=all"} {
		api.hook = func(req request) (response, error, bool) {
			if strings.HasSuffix(req.URL, suffix) {
				return zoneRateTestFailure(403), nil, true
			}
			return original(req)
		}
		if _, err := a.tlsReport(zone, zone.Name); err == nil || !strings.Contains(err.Error(), "403") {
			t.Errorf("lost lookup failure at %s: %v", suffix, err)
		}
	}
}

func TestTLSCheckInfersChildZoneAndFlagsUnknownExpiry(t *testing.T) {
	a, out, api := tlsTestApp(t, map[string]any{
		"id": "missing-expiry", "status": "active", "hosts": []string{"*.dev.example.com"},
	})
	delete(a.env.values, "CF_ZONE_ID")
	api.pages = [][]any{{
		zoneRateTestZone(zoneRateTestOtherZoneID, "example.com", testAccountID),
		zoneRateTestZone(zoneRateTestZoneID, "dev.example.com", testAccountID),
	}}
	if err := a.runTLS([]string{"check", "www.dev.example.com", "--json"}); err != nil {
		t.Fatal(err)
	}
	var r tlsStatusReport
	if err := decodeJSON(out.Bytes(), &r); err != nil || !r.Covered || r.Zone != "dev.example.com" || r.ExpiresOn != "" ||
		len(r.Warnings) != 1 || !strings.Contains(r.Warnings[0], "No expiry") {
		t.Fatalf("unexpected inferred report: %v, %s", err, out)
	}
}

func TestTLSMalformedPackIsNotEvidenceOfMissingCoverage(t *testing.T) {
	for _, pack := range []any{
		map[string]any{"id": "invalid", "status": "active"},
		map[string]any{"id": "invalid", "status": "active", "hosts": []string{"example.com"}, "certificates": []any{map[string]string{"expires_on": "bad date"}}},
		map[string]any{"id": "hidden\ntext", "status": "active", "hosts": []string{"example.com"}},
	} {
		a, out, _ := tlsTestApp(t, pack)
		if err := a.runTLS([]string{"status", "example.com", "--json"}); err == nil || out.Len() != 0 {
			t.Fatalf("reported a malformed pack: %v, %s", err, out)
		}
	}
}

func TestTLSRejectsAmbiguousOrMalformedRequests(t *testing.T) {
	a, out, api := tlsTestApp(t)
	for _, args := range [][]string{
		{"change", "example.com"}, {"status"}, {"check", "192.0.2.1"},
		{"check", "*.example.com"}, {"check", "https://example.com"},
		{"status", "example.com", "--zone", "example.com"}, {"check", "www.example.org", "--zone=example.com"},
		{"check", "www.example.com", "--zone=example.com", "--zone", "example.com"},
		{"certificates", "example.com", "example.org"}, {"check", "--zone", "--json", "example.com"},
	} {
		if err := a.runTLS(args); err == nil || out.Len() != 0 || len(api.requests) != 0 {
			t.Fatalf("expected local rejection for %q, got %v, %v", args, err, api.requests)
		}
	}
}
