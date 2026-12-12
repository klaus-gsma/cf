package app

import (
	"net/url"
	"strings"
	"testing"
)

func TestDNSGetRejectsInvalidScopeBeforeLookup(t *testing.T) {
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{""}, "DNS record name"},
		{[]string{"  "}, "DNS record name"},
		{[]string{"."}, "DNS record name"},
		{[]string{"--zone", dnsAddTestZoneID}, "DNS record name"},
		{[]string{"example.com", ""}, "Invalid DNS record type"},
		{[]string{"example.com", "A AAAA"}, "Invalid DNS record type"},
		{[]string{"example.com", "-n"}, "Unknown argument"},
		{[]string{"example.com", "--zone"}, "--zone requires"},
		{[]string{"example.com", "--zone", " "}, "--zone requires"},
		{[]string{"example.com", "--zone="}, "--zone requires"},
		{[]string{"example.com", "--zone", "--verbose"}, "--zone requires"},
	} {
		app, transport, _, _ := newDNSAddTestApp(t, nil, dnsPanicReader{})
		app.env.values["CF_ZONE_ID"] = dnsAddTestZoneID
		err := app.runDNSGet(tc.args)
		if err == nil || !strings.Contains(err.Error(), tc.want) || len(transport.requests) != 0 {
			t.Errorf("dns get %q: error = %v, requests = %v, want %q before lookup", tc.args, err, transport.requests, tc.want)
		}
	}
}

func TestDNSRejectsRepeatedZoneBeforeIO(t *testing.T) {
	for _, args := range [][]string{
		{"get", "example.com"},
		{"caa", "get", "example.com"},
		{"caa", "add", "example.com", "0", "issue", "example.net"},
		{"add", "example.com", "3600", "IN", "MX", "0", "mx.example.net"},
		{"set", "example.com", "A", "192.0.2.1"},
		{"delete", "example.com", "TXT", "--content", "--help"},
		{"import", "-", "--yes"},
	} {
		app, transport, _, _ := newDNSAddTestApp(t, nil, dnsPanicReader{})
		args = append(args, "--zone", "example.org", "--zone="+dnsAddTestZoneID)
		err := app.runDNS(args)
		if err == nil || !strings.Contains(err.Error(), "--zone may only be specified once") || len(transport.requests) != 0 {
			t.Errorf("dns %q: error = %v, requests = %v, want duplicate zone error before lookup", args, err, transport.requests)
		}
	}
}

func TestDNSGetSendsSelectedFilters(t *testing.T) {
	const defaultID = "11111111111111111111111111111111"
	for _, tc := range []struct {
		args                   []string
		zone, name, recordType string
	}{
		{[]string{"get", "https://EXAMPLE.COM/login", "mx", "--zone=" + dnsAddTestZoneID, "--no-resolve"}, dnsAddTestZoneID, "example.com", "MX"},
		{[]string{"caa", "list", "example.com", "--zone=" + dnsAddTestZoneID}, dnsAddTestZoneID, "example.com", "CAA"},
		{[]string{"get", "*.example.com", "--zone", dnsAddTestZoneID}, dnsAddTestZoneID, "*.example.com", ""},
		{[]string{"get", "_dmarc.example.com", "txt"}, defaultID, "_dmarc.example.com", "TXT"},
	} {
		responseType := tc.recordType
		if responseType == "" {
			responseType = "TXT"
		}
		app, transport, _, _ := newDNSAddTestApp(t, []map[string]any{{
			"id": "rec", "name": tc.name, "type": responseType, "content": "test",
		}}, nil)
		app.env.values["CF_ZONE_ID"] = defaultID
		if err := app.runDNS(tc.args); err != nil || len(transport.requests) != 1 {
			t.Fatalf("dns %q: error = %v, requests = %v", tc.args, err, transport.requests)
		}
		u, err := url.Parse(transport.requests[0].url)
		if err != nil {
			t.Fatal(err)
		}
		if u.Path != "/zones/"+tc.zone+"/dns_records" || u.Query().Get("name") != tc.name || u.Query().Get("type") != tc.recordType {
			t.Errorf("dns %q: unexpected request URL %s", tc.args, u)
		}
	}
}

func TestDNSImportExplicitZoneOverridesDefault(t *testing.T) {
	app, _, _, _ := newDNSAddTestApp(t, nil, nil)
	app.env.values["CF_ZONE_ID"] = dnsAddTestZoneID
	for _, tc := range []struct {
		args []string
		zone string
	}{
		{[]string{"-"}, dnsAddTestZoneID},
		{[]string{"-", "--zone=example.com"}, "example.com"},
	} {
		options, err := app.parseDNSImportOptions(tc.args)
		if err != nil || options.zone != tc.zone {
			t.Errorf("dns import %q: zone = %q, error = %v, want %q", tc.args, options.zone, err, tc.zone)
		}
	}
}
