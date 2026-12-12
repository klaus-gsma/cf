package app

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestSnapshotCaptureConfiguration(t *testing.T) {
	zone := zoneRef{ID: cacheTestZoneID, Name: "example.com"}
	_, _, redirects := managedRedirectFixture(t)
	cache := newCacheRulesTransport(t, false)
	base := cloudflareAPIBase + "/zones/" + zone.ID + "/"
	var settings []string
	a, _ := newCompletionTestApp(nil, transportFunc(func(_ context.Context, r request) (response, error) {
		if r.Method != http.MethodGet || !strings.HasPrefix(r.URL, base) {
			t.Fatalf("unexpected request %s %s", r.Method, r.URL)
		}
		path := strings.TrimPrefix(r.URL, base)
		switch {
		case strings.HasPrefix(path, "dns_records?"):
			record := map[string]any{
				"id": "record1", "type": "MX", "name": "EXAMPLE.COM.", "ttl": 3600,
				"content": "Mail.Example.com.", "priority": 0, "tags": []string{"z", "a"},
				"comment": "Requested by owner", "modified_on": "2026-01-01", "proxiable": false,
			}
			page := 1
			if strings.HasSuffix(path, "&page=2") {
				record = map[string]any{
					"id": "record2", "type": "A", "name": "www.example.com", "ttl": 1,
					"content": "192.0.2.45", "proxied": true, "settings": map[string]any{"ipv4_only": true},
				}
				page++
			}
			return settingsApplyCountsResponse([]any{record}, map[string]any{
				"page": page, "count": 1, "per_page": 1, "total_count": 2,
			}), nil
		case path == "rulesets/phases/"+redirectPhase+"/entrypoint":
			return settingsApplyCountsResponse(redirects.ruleset, nil), nil
		case path == "rulesets/phases/"+cacheRulesPhase+"/entrypoint":
			return settingsApplyCountsResponse(cache.ruleset, nil), nil
		case strings.HasPrefix(path, "settings/"):
			id := strings.TrimPrefix(path, "settings/")
			settings = append(settings, id)
			if id == "polish" {
				return response{Status: http.StatusForbidden}, nil
			}
			return settingsApplyCountsResponse(map[string]any{"id": id, "value": "on", "editable": true}, nil), nil
		default:
			t.Fatalf("unexpected path %s", path)
			return response{}, nil
		}
	}))
	a.now = func() time.Time { return time.Unix(1_800_000_000, 0) }
	s, err := a.captureSnapshot(zone)
	if err != nil {
		t.Fatal(err)
	}
	if s.Format != snapshotFormat || s.Zone != zone.Name || s.ZoneID != zone.ID || !s.CreatedAt.Equal(a.now()) {
		t.Fatalf("bad snapshot metadata: %+v", s)
	}
	if len(s.DNS) != 2 || jsonString(s.DNS[0]) != `{"comment":"Requested by owner","content":"mail.example.com","name":"example.com","priority":0,"proxied":false,"tags":["a","z"],"ttl":3600,"type":"MX"}` ||
		s.DNS[1]["proxied"] != true || jsonString(s.DNS[1]["settings"]) != `{"ipv4_only":true}` {
		t.Fatalf("DNS configuration: %s", jsonString(s.DNS))
	}
	for _, rules := range [][]map[string]any{s.Redirects, s.Cache} {
		if len(rules) != 2 || rules[0]["enabled"] != true || rules[1]["enabled"] != false ||
			rules[0]["action_parameters"] == nil || rules[1]["description"] == nil {
			t.Fatalf("rule order or config: %s", jsonString(rules))
		}
		for _, rule := range rules {
			for _, key := range []string{"id", "version", "ref", "last_updated"} {
				if _, ok := rule[key]; ok {
					t.Fatalf("unexpected %s in %v", key, rule)
				}
			}
		}
	}
	if !slices.Equal(settings, settingsCatalog) || !slices.Equal(s.Unavailable, []string{"polish"}) ||
		s.Settings["polish"] != nil || s.Settings["websockets"] != "on" || s.TLS["security_header"] != "on" ||
		s.TLS["ssl"] != "on" || len(s.TLS)+len(s.Settings)+len(s.Unavailable) != len(settingsCatalog) {
		t.Fatalf("incomplete settings: %+v", s)
	}
}

func TestSnapshotCaptureMissingAndFailedSections(t *testing.T) {
	for _, mode := range []string{"missing rulesets", "invalid cache", "denied rules", "no settings", "interrupted settings", "bad DNS"} {
		t.Run(mode, func(t *testing.T) {
			zone := zoneRef{ID: cacheTestZoneID, Name: "example.com"}
			a, _ := newCompletionTestApp(nil, transportFunc(func(_ context.Context, r request) (response, error) {
				if r.Method != http.MethodGet {
					t.Fatalf("unexpected method %s", r.Method)
				}
				switch {
				case strings.Contains(r.URL, "/dns_records?"):
					if mode == "bad DNS" {
						return settingsApplyCountsResponse([]any{map[string]any{
							"id": "1", "name": "other.example", "type": "TXT", "content": "test", "ttl": 300,
						}}, nil), nil
					}
					return settingsApplyCountsResponse([]any{}, nil), nil
				case strings.Contains(r.URL, "/rulesets/"):
					if mode == "invalid cache" && strings.Contains(r.URL, cacheRulesPhase) {
						return settingsApplyCountsResponse(map[string]any{
							"id": cacheTestRulesetID, "phase": cacheRulesPhase, "kind": "zone", "rules": nil,
						}, nil), nil
					}
					if mode == "denied rules" {
						return response{Status: http.StatusForbidden}, nil
					}
					return response{Status: http.StatusNotFound}, nil
				case strings.Contains(r.URL, "/settings/"):
					_, id, _ := strings.Cut(r.URL, "/settings/")
					if mode == "no settings" {
						return response{Status: http.StatusForbidden}, nil
					}
					if mode == "interrupted settings" && id == settingsCatalog[1] {
						return response{Status: http.StatusTooManyRequests}, nil
					}
					return settingsApplyCountsResponse(map[string]any{"id": id, "value": false}, nil), nil
				}
				t.Fatalf("unexpected URL %s", r.URL)
				return response{}, nil
			}))
			s, err := a.captureSnapshot(zone)
			if mode != "missing rulesets" {
				if err == nil || s.Format != "" {
					t.Fatalf("accepted failed capture: %+v, %v", s, err)
				}
				return
			}
			if err != nil || jsonString(s.DNS) != "[]" || jsonString(s.Redirects) != "[]" ||
				jsonString(s.Cache) != "[]" || jsonString(s.Unavailable) != "[]" {
				t.Fatalf("empty collections: %+v, %v", s, err)
			}
		})
	}
}

func TestSnapshotDNSRecordProjection(t *testing.T) {
	record := map[string]any{
		"type": "SRV", "ttl": 900, "name": "_service._tcp.example.com", "tags": []string{"z", "a"},
		"data": map[string]any{"target": "service.example.com", "priority": 0, "port": 443, "weight": 10},
	}
	original := jsonString(record)
	projected, err := snapshotDNSRecord(record, "example.com")
	if err != nil || !jsonEqual(projected["data"], record["data"]) || jsonString(record) != original {
		t.Fatalf("projection changed structured data: %v, %v", projected, err)
	}
	for _, field := range []string{"ttl", "name", "type", "data", "tags"} {
		value := record[field]
		record[field] = false
		if _, err := snapshotDNSRecord(record, "example.com"); err == nil {
			t.Errorf("accepted malformed %s", field)
		}
		record[field] = value
	}
}

func TestSnapshotDNSRecordMXRepresentations(t *testing.T) {
	for _, fields := range []map[string]any{
		{"content": "mail.example.com", "priority": 0},
		{"content": "0 Mail.EXAMPLE.com."},
		{"data": map[string]any{"target": "mail.example.com.", "priority": 0}},
	} {
		fields["type"], fields["name"], fields["ttl"] = "MX", "example.com", 3600
		got, err := snapshotDNSRecord(fields, "example.com")
		if err != nil || jsonString(got) != `{"content":"mail.example.com","name":"example.com","priority":0,"proxied":false,"ttl":3600,"type":"MX"}` {
			t.Errorf("MX fields %v: got %v, %v", fields, got, err)
		}
	}
}
