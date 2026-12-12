package app

import (
	"fmt"
	"maps"
	"slices"
	"strings"
)

var snapshotSections = []struct{ key, title string }{
	{"dns", "DNS records"}, {"redirects", "Single Redirects"}, {"tls", "TLS settings"},
	{"settings", "Zone settings"}, {"cache", "Cache Rules"},
}

type snapshotDiff struct {
	Before  snapshotSummary  `json:"before"`
	After   snapshotSummary  `json:"after"`
	Changes []snapshotChange `json:"changes"`
	Skipped []string         `json:"skipped_settings"`
}

type snapshotChange struct {
	Section string `json:"section"`
	Key     string `json:"key"`
	Before  any    `json:"before"`
	After   any    `json:"after"`
}

func compareSnapshots(before, after zoneSnapshot, path string) snapshotDiff {
	d := snapshotDiff{
		Before: before.summary(path), After: after.summary(""),
		Changes: []snapshotChange{}, Skipped: []string{},
	}
	d.compareDNS(before, after)
	d.compareRules("redirects", before.Redirects, after.Redirects)
	d.compareRules("cache", before.Cache, after.Cache)

	// An unread setting on either side is a gap in coverage, never a
	// deletion. This also handles additions to the catalog across builds.
	for _, key := range settingsCatalog {
		section, old, current := "settings", before.Settings[key], after.Settings[key]
		if snapshotTLSSetting(key) {
			section, old, current = "tls", before.TLS[key], after.TLS[key]
		}
		if old == nil || current == nil {
			d.Skipped = append(d.Skipped, key)
		} else if !settingsJSONEqual(old, current) {
			d.Changes = append(d.Changes, snapshotChange{section, key, old, current})
		}
	}
	return d
}

// Compare a multiset per owner and record type. Cancel identical values
// first, so changing just one of several A or MX records produces one row.
type snapshotRecord struct {
	value string
	raw   map[string]any
}

func snapshotTarget(host, zone string) string {
	if host == "." {
		return host
	}
	target := normalizeDNSName(host)
	if dnsNameInZone(target, zone) {
		return strings.TrimSuffix(target, zone) + "@"
	}
	return target
}

func snapshotDNSGroups(s zoneSnapshot) map[string][]snapshotRecord {
	groups := map[string][]snapshotRecord{}
	for _, raw := range s.DNS {
		record := maps.Clone(raw)
		name := normalizeDNSName(stringValue(record["name"]))
		owner := "@"
		if name != s.Zone {
			owner = strings.TrimSuffix(name, "."+s.Zone)
		}
		delete(record, "name")
		kind := stringValue(record["type"])
		key := owner + " " + kind
		switch kind {
		case "CNAME", "MX", "NS", "PTR":
			record["content"] = snapshotTarget(stringValue(record["content"]), s.Zone)
		case "SRV", "HTTPS", "SVCB":
			// Cloudflare repeats the structured data in the presentation
			// string. Compare the fields when the full structure is present.
			rawData, _ := mapValue(record["data"])
			if target, ok := rawData["target"].(string); ok {
				data := maps.Clone(rawData)
				data["target"] = snapshotTarget(target, s.Zone)
				record["data"] = data
				if data["priority"] != nil && (kind == "SRV" && data["port"] != nil && data["weight"] != nil ||
					kind != "SRV" && data["value"] != nil) {
					delete(record, "content")
				}
			}
		}
		groups[key] = append(groups[key], snapshotRecord{jsonString(record), raw})
	}
	return groups
}

func (d *snapshotDiff) compareDNS(before, after zoneSnapshot) {
	old, current := snapshotDNSGroups(before), snapshotDNSGroups(after)
	keys := slices.AppendSeq(slices.Collect(maps.Keys(old)), maps.Keys(current))
	slices.Sort(keys)
	for _, key := range slices.Compact(keys) {
		left, right := old[key], current[key]
		byValue := func(a, b snapshotRecord) int { return strings.Compare(a.value, b.value) }
		slices.SortFunc(left, byValue)
		slices.SortFunc(right, byValue)
		var removed, added []map[string]any
		for len(left)+len(right) != 0 {
			switch {
			case len(right) == 0 || len(left) > 0 && left[0].value < right[0].value:
				removed, left = append(removed, left[0].raw), left[1:]
			case len(left) == 0 || right[0].value < left[0].value:
				added, right = append(added, right[0].raw), right[1:]
			default:
				left, right = left[1:], right[1:]
			}
		}
		for i := range max(len(removed), len(added)) {
			change := snapshotChange{Section: "dns", Key: key}
			if i < len(removed) {
				change.Before = removed[i]
			}
			if i < len(added) {
				change.After = added[i]
			}
			d.Changes = append(d.Changes, change)
		}
	}
}

// The position is part of a rule's behavior. Compare the same position
// in each sequence, retaining the original values for the report.
func (d *snapshotDiff) compareRules(section string, old, current []map[string]any) {
	var target string
	if d.Before.Zone != d.After.Zone {
		// Use an unused authority for relative comparisons. A real reference
		// to the other zone must still differ from a self-reference.
		target = "snapshot.invalid"
		raw := jsonString(old) + jsonString(current)
		for i := 1; strings.Contains(raw, target); i++ {
			target = fmt.Sprintf("snapshot%d.invalid", i)
		}
	}
	for i := range max(len(old), len(current)) {
		change := snapshotChange{Section: section, Key: fmt.Sprintf("Rule %d", i+1)}
		if i < len(old) {
			change.Before = old[i]
		}
		if i < len(current) {
			change.After = current[i]
		}
		if i < len(old) && i < len(current) &&
			snapshotRuleKey(old[i], d.Before.Zone, target) == snapshotRuleKey(current[i], d.After.Zone, target) {
			continue
		}
		d.Changes = append(d.Changes, change)
	}
}

func snapshotRuleKey(rule map[string]any, zone, target string) string {
	if target == "" {
		return jsonString(rule)
	}
	// Only translate recognized match and target formats. Paths, query
	// values, free-form conditions and custom names must remain literal.
	relative := maps.Clone(rule)
	change := redirectZoneChange{from: zone, to: target}
	if rule["action"] == "redirect" {
		if err := change.rebase(relative); err != nil {
			return jsonString(rule)
		}
	} else {
		m := parseRedirectMatch(stringValue(rule["expression"]))
		if m.expression() != "" && change.match(m) == nil {
			relative["expression"] = m.expression()
		}
	}
	return jsonString(relative)
}

func (a *App) printSnapshotWarnings(skipped []string) {
	if len(skipped) > 0 {
		a.println("  Partial coverage · %d unavailable settings\n    %s", len(skipped), safeProfileText(strings.Join(skipped, ", ")))
	}
}

func (a *App) printSnapshotDiff(d snapshotDiff) {
	if d.Before.File != "" {
		a.println("%s  ·  snapshot from %s → current", d.After.Zone, d.Before.CreatedAt.UTC().Format("2006-01-02 15:04:05 UTC"))
	} else {
		a.println("%s → %s  ·  live comparison", d.Before.Zone, d.After.Zone)
	}
	if len(d.Changes) == 0 {
		a.println("  No differences in the compared configuration.")
	}
	for _, section := range snapshotSections {
		first := true
		for _, c := range d.Changes {
			if c.Section != section.key {
				continue
			}
			if first {
				a.println("\n%s", section.title)
				first = false
			}
			if c.Section == "settings" || c.Section == "tls" {
				a.println("  %s  %s → %s", c.Key, safeProfileText(jsonString(c.Before)), safeProfileText(jsonString(c.After)))
				continue
			}
			a.println("  %s", safeProfileText(c.Key))
			if c.Before != nil {
				a.println("    - %s", safeProfileText(snapshotRow(c.Section, c.Before)))
			}
			if c.After != nil {
				a.println("    + %s", safeProfileText(snapshotRow(c.Section, c.After)))
			}
		}
	}
	a.printSnapshotWarnings(d.Skipped)
}

func snapshotRow(section string, value any) string {
	raw, _ := mapValue(value)
	row := maps.Clone(raw)
	var fields []string
	if section == "dns" {
		if content, ok := row["content"].(string); ok {
			fields = append(fields, content)
		}
		if p := row["priority"]; p != nil {
			fields = append(fields, "priority "+stringValue(p))
		}
		ttl := stringValue(row["ttl"])
		if ttl == "1" {
			ttl = "auto"
		}
		fields = append(fields, "TTL "+ttl)
		if row["proxied"] == true {
			fields = append(fields, "proxied")
		} else if dnsTypeSupportsProxy(stringValue(row["type"])) {
			fields = append(fields, "DNS only")
		}
		delete(row, "name")
		delete(row, "type")
		delete(row, "content")
		delete(row, "priority")
		delete(row, "proxied")
		delete(row, "ttl")
	} else {
		if label, ok := row["description"].(string); ok {
			fields = append(fields, label)
		}
		state := "enabled"
		if row["enabled"] == false {
			state = "disabled"
		}
		fields = append(fields, state, stringValue(row["expression"]))
		row, _ = mapValue(raw["action_parameters"])
		if section == "redirects" {
			from, literal, preserve := redirectAction(raw)
			target, _ := mapValue(from["target_url"])
			query := "drop query"
			if preserve {
				query = "keep query"
			}
			fields = append(fields, fmt.Sprintf("%d → %s", redirectStatus(from), defaultString(literal, stringValue(target["expression"]))), query)
			row = nil
		}
	}
	for _, key := range sortedKeys(row) {
		fields = append(fields, key+"="+jsonString(row[key]))
	}
	return strings.Join(fields, "  ·  ")
}
