package app

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"
)

// Build a new create request from writable fields. IDs, zone references,
// ownership flags, timestamps and other response-only fields stay behind.
func dnsCopyOptions(source map[string]any, name string) (dnsWriteOptions, error) {
	typ := strings.ToUpper(stringValue(source["type"]))
	o := dnsWriteOptions{name: name, recordType: typ}
	if !dnsImportTypeSupported(typ) {
		return o, failf("Cannot copy %s records through Cloudflare's Create DNS Record API.", typ)
	}
	ttl, err := strconv.ParseUint(stringValue(source["ttl"]), 10, 32)
	if err != nil || ttl != 1 && (ttl < 30 || ttl > 86400) {
		return o, failf("Invalid source TTL for %s.", typ)
	}
	o.ttl = int(ttl)
	proxied, ok := source["proxied"].(bool)
	if !ok && (dnsTypeSupportsProxy(typ) || source["proxied"] != nil) || proxied && !dnsTypeSupportsProxy(typ) {
		return o, failf("Invalid source proxy state for %s.", typ)
	}
	o.proxied = proxied
	if o.proxied {
		o.ttl = 1
	}
	if o.comment, ok = source["comment"].(string); !ok && source["comment"] != nil {
		return o, failf("Invalid source DNS comment.")
	}
	o.commentExplicit = o.comment != ""
	if o.tags, ok = dnsUpdateRecordTags(source); !ok {
		return o, failf("Invalid source DNS tags.")
	}
	content, hasContent := source["content"].(string)
	data, _ := mapValue(source["data"])
	switch typ {
	case "CAA":
		fields, ok := dnsCAAFieldsFromRecord(source)
		if !ok {
			return o, failf("Invalid source CAA fields.")
		}
		o.data, o.content = fields.data(), fields.content()
	case "MX":
		server, priority := dnsMXRecordContent(source, data)
		n, err := strconv.ParseUint(priority, 10, 16)
		if err != nil || server == "." && n != 0 {
			return o, failf("Invalid source MX priority.")
		}
		o.content, err = canonicalDNSAbsoluteName(server)
		if err != nil || strings.ContainsAny(server, "/:@?#") {
			return o, failf("Invalid source MX target.")
		}
		p := int(n)
		o.priority = &p
	case "SRV", "URI":
		// Never carry an old SRV owner (name, proto, service) to the new name.
		pref := dnsRecordPriority(source, data)
		identity, ok := dnsDeletionServiceIdentity(typ, data, pref)
		if !ok {
			return o, failf("Incomplete source %s data.", typ)
		}
		if typ == "SRV" {
			o.data = map[string]any{"priority": data["priority"], "port": data["port"], "weight": data["weight"], "target": data["target"]}
			if o.data["priority"] == nil {
				o.data["priority"] = source["priority"]
			}
		} else {
			n, _ := strconv.Atoi(pref)
			o.priority = &n
			o.data = map[string]any{"weight": data["weight"], "target": data["target"]}
		}
		o.content = identity
	case "A", "AAAA", "CNAME", "NS", "PTR", "TXT":
		if !hasContent {
			return o, failf("Missing source %s value.", typ)
		}
		if _, err := (dnsUpdateOptions{name: name, setContent: &content}).newContentSelector(typ); err != nil {
			return o, failf("Cannot copy %s: %v", typ, err)
		}
		o.content = content
	default:
		if len(data) > 0 {
			o.data = data
		} else if strings.TrimSpace(content) == "" {
			return o, failf("Missing source %s value.", typ)
		}
		o.content = content
	}
	return o, nil
}

func dnsCopyValueMatches(source, other map[string]any) bool {
	typ := strings.ToUpper(stringValue(source["type"]))
	if !strings.EqualFold(typ, stringValue(other["type"])) {
		return false
	}
	if typ == "CAA" {
		a, aOK := dnsCAAFieldsFromRecord(source)
		b, bOK := dnsCAAFieldsFromRecord(other)
		return aOK && bOK && a.equal(b)
	}
	if typ == "TXT" {
		if _, ok := other["content"].(string); !ok {
			return false
		}
	}
	if typ == "SRV" || typ == "URI" {
		data, _ := mapValue(source["data"])
		identity, ok := dnsDeletionServiceIdentity(typ, data, dnsRecordPriority(source, data))
		selector := dnsRecordContentSelector{recordType: typ, content: identity}
		return ok && selector.matches(other)
	}
	if typ != "TXT" && typ != "MX" && (stringValue(source["content"]) == "" || stringValue(other["content"]) == "") {
		data, _ := mapValue(source["data"])
		return len(data) > 0 && jsonEqual(data, other["data"])
	}
	return dnsImportExistingIdentity(source) == dnsImportExistingIdentity(other)
}

// A copy may add a sibling but never replace a target, combine singleton
// policies or change the effective proxy status of the address group.
func dnsCopyPreflight(source map[string]any, o dnsWriteOptions, existing []map[string]any) (map[string]any, error) {
	var duplicate map[string]any
	kind, _ := classifyDNSTXTSingleton(o.name, o.content)
	for _, r := range existing {
		typ := strings.ToUpper(stringValue(r["type"]))
		if dnsCopyValueMatches(source, r) {
			duplicate = r
			continue
		}
		if (typ == "NS") != (o.recordType == "NS") {
			return nil, failf("NS records cannot coexist with other record types at %s.", o.name)
		}
		if typ == "TXT" && o.recordType == "TXT" && kind != dnsTXTSingletonNone {
			c, ok := r["content"].(string)
			if !ok {
				return nil, failf("Cannot check existing TXT policies at %s.", o.name)
			}
			if current, _ := classifyDNSTXTSingleton(o.name, c); current == kind {
				return nil, failf("A %s TXT record already exists at %s.", strings.ToUpper(string(kind)), o.name)
			}
		}
	}
	if duplicate != nil {
		return duplicate, nil
	}
	if conflict := conflictingDNSCNAMERecord(existing, o.recordType); conflict != nil {
		return nil, failf("An incompatible %s record already exists at %s.", stringValue(conflict["type"]), o.name)
	}
	if dnsIsAddressType(o.recordType) {
		siblings := matchingDNSAddressRecords(existing, o.name)
		for _, r := range siblings {
			if _, ok := r["proxied"].(bool); !ok {
				return nil, failf("Cannot check the proxy state at %s.", o.name)
			}
		}
		if evaluateDNSAddressProxyImpact(siblings, []bool{o.proxied}) != dnsAddressProxyNoImpact {
			return nil, failf("Cannot copy to %s with different proxy settings. Cloudflare applies proxying across all A and AAAA records at a name.", o.name)
		}
	}
	return nil, validateDNSAddition(o, matchingDNSRRSet(existing, o.name, o.recordType))
}

func (a *App) runDNSCopy(o dnsPortabilityOptions) error {
	sourceZone, err := a.resolveDNSImportZone(o.source, o.zone)
	if err != nil {
		return err
	}
	targetZone := sourceZone
	if o.targetZone != "" || !dnsNameInZone(o.target, sourceZone.Name) || o.zone == "" && a.env.Get("CF_ZONE_ID") == "" {
		targetZone, err = a.resolveDNSImportZone(o.target, o.targetZone)
		if err != nil {
			return err
		}
	}
	if !dnsNameInZone(o.target, targetZone.Name) {
		return failf("%s is outside zone %s. Specify the destination with --target-zone.", o.target, targetZone.Name)
	}
	if o.source == o.target && sourceZone.ID == targetZone.ID {
		return failf("Source and destination are identical.")
	}
	source, _, err := a.dnsSelectedRecord(sourceZone, o.selector, dnsCopyPicker)
	if err != nil {
		return err
	}
	options, err := dnsCopyOptions(source, o.target)
	if err != nil {
		return err
	}
	existing, err := a.fetchDNSRecordsByExactName(a.ctx, targetZone.ID, o.target, "")
	if err != nil {
		return err
	}
	record, err := dnsCopyPreflight(source, options, existing)
	if err != nil {
		return err
	}
	action := "unchanged"
	if record == nil {
		record, err = a.dnsCopyPayload(targetZone, source, options)
		if err != nil {
			return err
		}
		action = "planned"
		if !o.dryRun {
			path := fmt.Sprintf("%s/zones/%s/dns_records", a.client.base, targetZone.ID)
			response, err := a.client.requestJSON(a.ctx, http.MethodPost, path, record)
			if err != nil {
				return err
			}
			saved, err := envelopeResultMap(response)
			if err != nil || !dnsCopyConfirmed(source, record, saved) {
				return failf("Cloudflare accepted the copy but did not confirm the destination record. Check cf dns get %s --no-resolve.", o.target)
			}
			action, record = "created", saved
		}
	}
	if o.json {
		return writeJSON(a.out, map[string]any{"action": action, "dry_run": o.dryRun, "source_zone_id": sourceZone.ID, "source_record_id": source["id"], "target_zone_id": targetZone.ID, "record": record}, a.terminal)
	}
	if action == "planned" {
		action = "Dry run: would create"
	}
	a.println("%s %s  zone=%s", action, dnsPortabilityDetails(record), targetZone.ID)
	return nil
}

func dnsCopyConfirmed(source, want, saved map[string]any) bool {
	id, _ := saved["id"].(string)
	if id == "" || normalizeDNSName(stringValue(saved["name"])) != want["name"] || !dnsCopyValueMatches(source, saved) {
		return false
	}
	if saved["comment"] != want["comment"] {
		return false
	}
	tags, ok := dnsUpdateRecordTags(saved)
	if !ok || !dnsUpdateTagsEqual(tags, dnsRecordTagValues(want)) {
		return false
	}
	if saved["proxied"] != want["proxied"] && (saved["proxied"] != nil || dnsTypeSupportsProxy(stringValue(want["type"]))) {
		return false
	}
	// Proxied records always use Auto. Recognize its effective TTL only
	// for proxied records, as 300 can be an explicit DNS-only TTL.
	ttl := jsonString(saved["ttl"])
	if ttl != jsonString(want["ttl"]) && !(want["proxied"] == true && ttl == "300") {
		return false
	}
	settings, _ := mapValue(saved["settings"])
	requested, _ := mapValue(want["settings"])
	for key, value := range requested {
		if settings[key] != value {
			return false
		}
	}
	return true
}

func (a *App) dnsCopyPayload(zone zoneRef, source map[string]any, o dnsWriteOptions) (map[string]any, error) {
	if o.ttl > 1 && o.ttl < 60 && !strings.EqualFold(zone.Plan, "enterprise") {
		return nil, failf("A TTL below 60 seconds requires an Enterprise destination zone.")
	}
	limit, err := a.dnsCommentLimitForZone(zone)
	if err != nil {
		return nil, err
	}
	if len(o.tags) > 0 && limit == 100 {
		return nil, failf("Cannot preserve DNS tags on a Free destination zone.")
	}
	if err := a.prepareDNSCreateAttribution(zone, &o); err != nil {
		return nil, err
	}
	payload := dnsPayload(o)
	settings, valid := mapValue(source["settings"])
	if !valid && source["settings"] != nil {
		return nil, failf("Invalid source DNS settings.")
	}
	keep := map[string]any{}
	for key, value := range settings {
		if value == false {
			continue
		}
		switch key {
		case "flatten_cname":
			if o.recordType != "CNAME" || o.proxied || o.name == zone.Name {
				continue
			}
			if limit == 100 {
				return nil, failf("Per-record CNAME flattening requires a paid destination zone.")
			}
		case "ipv4_only", "ipv6_only":
			if !o.proxied {
				continue
			}
		default:
			return nil, failf("Cannot safely preserve the DNS setting %q.", key)
		}
		if value != true {
			return nil, failf("Invalid source DNS setting %q.", key)
		}
		keep[key] = true
	}
	if len(keep) > 0 {
		payload["settings"] = keep
	}
	return payload, nil
}
