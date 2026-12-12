package app

import (
	"maps"
	"slices"
	"strconv"
	"strings"
)

func (a *App) captureSnapshot(zone zoneRef) (zoneSnapshot, error) {
	var empty zoneSnapshot
	records, err := a.fetchDNSRecords(a.ctx, zone.ID, "", "")
	if err != nil {
		return empty, err
	}
	for i, record := range records {
		records[i], err = snapshotDNSRecord(record, zone.Name)
		if err != nil {
			return empty, failf("Invalid DNS record %d for %s: %v", i+1, zone.Name, err)
		}
	}
	_, redirects, err := a.redirectTransferRules(zone)
	if err != nil {
		return empty, err
	}
	cache, err := a.snapshotCacheRules(zone.ID)
	if err != nil {
		return empty, err
	}

	// Use individual setting reads. Some settings can be unavailable on a
	// given plan. Never turn a stopped scan into an apparently valid baseline.
	scan := settingsScan{app: a}
	selected := settingsZoneWithAccount{Zone: settingsZone{ID: zone.ID, Name: zone.Name}}
	entries, err := scan.read([]settingsZoneWithAccount{selected}, settingsCatalog)
	if err != nil {
		return empty, err
	}
	if scan.stopped != nil {
		return empty, failf("Could not finish reading zone settings for %s. %s", zone.Name, scan.stopped.Message)
	}
	entry := entries[0]
	if entry.Error != nil {
		return empty, failf("No zone settings could be read for %s. %s", zone.Name, safeProfileText(entry.Error.Message))
	}
	if records == nil {
		records = []map[string]any{}
	}
	snapshot := zoneSnapshot{
		Format: snapshotFormat, Zone: zone.Name, ZoneID: zone.ID, CreatedAt: scan.now().UTC(),
		DNS: records, Redirects: snapshotRules(redirects), Cache: snapshotRules(cache),
		TLS: map[string]any{}, Settings: map[string]any{}, Unavailable: []string{},
	}
	for _, id := range settingsCatalog {
		value, ok := entry.Settings[id]
		switch {
		case !ok:
			snapshot.Unavailable = append(snapshot.Unavailable, id)
		case snapshotTLSSetting(id):
			snapshot.TLS[id] = value
		default:
			snapshot.Settings[id] = value
		}
	}
	return snapshot, nil
}

func snapshotTLSSetting(id string) bool {
	switch id {
	case "ssl", "ssl_automatic_mode", "min_tls_version", "tls_1_2_only", "tls_1_3",
		"tls_client_auth", "security_header", "always_use_https", "automatic_https_rewrites",
		"0rtt", "ciphers", "opportunistic_encryption", "origin_tls_compliance_modes", "sha1_support":
		return true
	}
	return false
}

// Keep every record type, including structured records and disabled proxy
// flags. IDs, timestamps and ownership metadata do not describe DNS behavior.
func snapshotDNSRecord(record map[string]any, zone string) (map[string]any, error) {
	name, _ := record["name"].(string)
	typ, _ := record["type"].(string)
	name, typ = normalizeDNSName(name), strings.ToUpper(typ)
	ttl, ok := parseJSONNumber(record["ttl"])
	if !dnsNameInZone(name, zone) || strings.TrimSpace(typ) == "" || !ok || ttl < 1 || ttl != float64(uint32(ttl)) {
		return nil, failf("Expected an in-zone name, record type and positive TTL.")
	}
	proxied, ok := record["proxied"].(bool)
	if !ok && (dnsTypeSupportsProxy(typ) || record["proxied"] != nil) {
		return nil, failf("Invalid proxy state.")
	}
	result := map[string]any{"name": name, "type": typ, "ttl": record["ttl"], "proxied": proxied}
	for _, key := range []string{"data", "settings"} {
		if value, valid := mapValue(record[key]); !valid && record[key] != nil {
			return nil, failf("Invalid DNS %s.", key)
		} else if len(value) > 0 {
			result[key] = value
		}
	}
	if comment, valid := record["comment"].(string); !valid && record["comment"] != nil {
		return nil, failf("Invalid DNS comment.")
	} else if comment != "" {
		result["comment"] = comment
	}
	if tags, valid := dnsUpdateRecordTags(record); !valid {
		return nil, failf("Invalid DNS tags.")
	} else if len(tags) > 0 {
		slices.Sort(tags)
		result["tags"] = tags
	}
	content, haveContent := record["content"].(string)
	data, _ := mapValue(result["data"])
	if !haveContent && (record["content"] != nil || len(data) == 0) {
		return nil, failf("Expected DNS content or structured data.")
	}
	if haveContent {
		result["content"] = content
	}
	switch typ {
	case "A", "AAAA":
		address, err := canonicalDNSAddress(typ, content)
		if err != nil {
			return nil, failf("Invalid %s address.", typ)
		}
		result["content"] = address
	case "MX":
		// Cloudflare can expose the target and priority separately, in
		// presentation form, or in data. Keep a single comparable pair.
		target, priority := dnsMXRecordContent(record, data)
		n, err := strconv.ParseUint(priority, 10, 16)
		target, targetErr := canonicalDNSAbsoluteName(target)
		if err != nil || targetErr != nil || target == "." && n != 0 {
			return nil, failf("Invalid MX target or priority.")
		}
		result["content"], result["priority"] = target, n
		delete(result, "data")
		extra := maps.Clone(data)
		delete(extra, "target")
		delete(extra, "priority")
		if len(extra) > 0 {
			result["data"] = extra
		}
	default:
		if record["priority"] != nil {
			result["priority"] = record["priority"]
		}
	}
	return result, nil
}

// A missing entry point is an empty ruleset. A successful response without
// a usable rule list is an error, since treating it as empty suggests deletions.
func (a *App) snapshotCacheRules(zoneID string) ([]any, error) {
	entry, missing, err := a.fetchCacheRuleset(zoneID)
	if err != nil || missing {
		return nil, err
	}
	rules, ok := arrayValue(entry["rules"])
	rulesetID, _ := entry["id"].(string)
	if !ok || entry["phase"] != cacheRulesPhase || entry["kind"] != "zone" || !isHexID(rulesetID) {
		return nil, failf("Cloudflare returned an invalid zone cache ruleset.")
	}
	seen := map[string]bool{}
	for i, raw := range rules {
		rule, _ := mapValue(raw)
		id, _ := rule["id"].(string)
		id = strings.ToLower(id)
		expression, _ := rule["expression"].(string)
		_, paramsOK := mapValue(rule["action_parameters"])
		if !isHexID(id) || seen[id] || strings.TrimSpace(expression) == "" || rule["action"] != "set_cache_settings" || !paramsOK {
			return nil, failf("Cloudflare returned an invalid or duplicate cache rule at position %d.", i+1)
		}
		if enabled, exists := rule["enabled"]; exists && enabled != true && enabled != false {
			return nil, failf("Invalid enabled state for cache rule %d.", i+1)
		}
		if _, ok := rule["description"].(string); !ok && rule["description"] != nil {
			return nil, failf("Invalid description for cache rule %d.", i+1)
		}
		seen[id] = true
	}
	return rules, nil
}

func snapshotRules(rules []any) []map[string]any {
	result := make([]map[string]any, 0, len(rules))
	for _, raw := range rules {
		rule := raw.(map[string]any)
		config := map[string]any{
			"action": rule["action"], "expression": rule["expression"],
			"action_parameters": rule["action_parameters"], "enabled": rule["enabled"] != false,
		}
		if description, _ := rule["description"].(string); description != "" {
			config["description"] = description
		}
		result = append(result, config)
	}
	return result
}
