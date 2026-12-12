package app

import (
	"fmt"
	"slices"
	"strings"
)

type mailSetupPlan struct {
	Action    string           `json:"action"`
	Domain    string           `json:"domain"`
	Provider  string           `json:"provider"`
	ZoneID    string           `json:"zone_id"`
	DryRun    bool             `json:"dry_run"`
	Creates   []map[string]any `json:"creates"`
	Patches   []map[string]any `json:"patches"`
	SPFBefore string           `json:"spf_before,omitempty"`
	Note      string           `json:"note"`
}

func (a *App) runMailSetup(args []string) error {
	o, err := a.parseMailSetup(args)
	if err != nil {
		return err
	}
	zone, err := a.resolveZone(a.ctx, o.name, o.zone)
	if err != nil {
		return err
	}
	zone, err = a.hydrateZoneRef(a.ctx, zone)
	if err != nil {
		return err
	}
	if !dnsNameInZone(o.name, zone.Name) {
		return failf("%s is outside zone %s.", o.name, zone.Name)
	}
	if o.provider == "cloudflare" && o.name != zone.Name {
		return failf("Use the zone apex %s for Cloudflare Email Routing.", zone.Name)
	}
	records, err := a.fetchDNSRecordsByExactName(a.ctx, zone.ID, o.name, "")
	if err != nil {
		return err
	}
	plan, err := a.planMailSetup(zone, o, records)
	if err != nil {
		return err
	}
	switch {
	case len(plan.Creates)+len(plan.Patches) == 0:
		plan.Action = "unchanged"
	case !o.apply:
		plan.Action = "planned"
	default:
		if err := a.applyMailSetup(plan); err != nil {
			return err
		}
		plan.Action = "applied"
	}
	if o.json {
		return writeJSON(a.out, plan, a.terminal)
	}
	a.println("%s  %s  %s", plan.Action, o.provider, o.name)
	for _, r := range plan.Creates {
		a.println("  + %s -> %s%s", dnsDeletionRecordOwner(r), dnsDeletionRecordValue(r), dnsPickerMetadata(r))
	}
	for _, r := range plan.Patches {
		a.println("  ~ TXT %s  %q -> %q", o.name, plan.SPFBefore, canonicalDNSRecordContent("TXT", stringValue(r["content"])))
	}
	if plan.Action == "planned" {
		a.println("Preview only. Use --yes to apply the DNS changes.")
	}
	a.println("%s", plan.Note)
	return nil
}

func (a *App) planMailSetup(zone zoneRef, o mailSetupOptions, records []map[string]any) (mailSetupPlan, error) {
	plan := mailSetupPlan{
		Domain: o.name, ZoneID: zone.ID, Provider: o.provider, DryRun: !o.apply,
		Creates: []map[string]any{}, Patches: []map[string]any{},
		Note: "DNS only. Verify the domain, activate mail and configure DKIM with your provider. Check nested SPF lookups separately.",
	}
	var mx []mailSetupMX
	var policy, id string
	verified := false
	for _, r := range records {
		switch strings.ToUpper(stringValue(r["type"])) {
		case "NS", "CNAME":
			if o.name != zone.Name {
				return plan, failf("Check the existing %s at %s before mail setup.", r["type"], o.name)
			}
		case "MX":
			server, err := readMailSetupMX(r)
			if err != nil {
				return plan, err
			}
			mx = append(mx, server)
		case "TXT":
			text, ok := r["content"].(string)
			if !ok {
				return plan, failf("Cloudflare returned an incomplete TXT record at %s.", o.name)
			}
			kind, value := classifyDNSTXTSingleton(o.name, text)
			if kind == dnsTXTSingletonSPF {
				if policy != "" {
					return plan, failf("Multiple SPF records at %s. Keep a single policy before setup.", o.name)
				}
				policy, id = value, stringValue(r["id"])
			} else if strings.HasPrefix(strings.ToLower(strings.TrimLeft(value, " \"\t")), "v=spf1 ") {
				return plan, failf("Check the malformed SPF TXT record at %s before setup.", o.name)
			}
			if value == o.verification {
				verified = true
			}
		}
	}
	t, err := a.mailSetupTemplate(zone, o, mx)
	if err != nil {
		return plan, err
	}
	for _, server := range mx {
		if !slices.Contains(t.mx, server) {
			return plan, failf("Conflicting MX at %s with priority %d and server %q. No DNS records changed.", o.name, server.priority, server.host)
		}
	}
	updated, err := t.mergeSPF(policy)
	if err != nil {
		return plan, err
	}
	create := func(typ, content string, priority *int) error {
		options := dnsWriteOptions{name: o.name, recordType: typ, content: content, priority: priority, ttl: 1}
		if err := a.prepareDNSCreateAttribution(zone, &options); err != nil {
			return err
		}
		plan.Creates = append(plan.Creates, dnsPayload(options))
		return nil
	}
	// The SPF parser has already rejected non-ASCII and control characters.
	// Escape backslashes and quotes for TXT presentation, preserving macros.
	quoteTXT := func(s string) string { return "\"" + strings.NewReplacer("\\", "\\\\", "\"", "\\\"").Replace(s) + "\"" }
	if policy == "" {
		if err := create("TXT", quoteTXT(updated), nil); err != nil {
			return plan, err
		}
	} else if updated != policy {
		if !isHexID(id) {
			return plan, failf("Invalid record ID for the SPF policy at %s.", o.name)
		}
		plan.SPFBefore = policy
		plan.Patches = append(plan.Patches, map[string]any{"id": id, "content": quoteTXT(updated)})
	}
	if o.verification != "" && !verified {
		if err := create("TXT", quoteTXT(o.verification), nil); err != nil {
			return plan, err
		}
	}
	for _, server := range t.mx {
		if !slices.Contains(mx, server) {
			if err := create("MX", server.host, &server.priority); err != nil {
				return plan, err
			}
		}
	}
	return plan, nil
}

func (a *App) applyMailSetup(plan mailSetupPlan) error {
	url := fmt.Sprintf("%s/zones/%s/dns_records", a.client.base, plan.ZoneID)
	result, err := a.submitDNSBatchWithPatches(url, nil, plan.Patches, nil, plan.Creates)
	if err != nil {
		return err
	}
	seen := map[string]bool{}
	for group, requests := range map[string][]map[string]any{"posts": plan.Creates, "patches": plan.Patches} {
		for i, want := range requests {
			record, _ := mapValue(result[group][i])
			id := stringValue(record["id"])
			typ := stringValue(want["type"])
			if group == "patches" {
				typ = "TXT"
			}
			expected := dnsWriteOptions{recordType: typ, content: stringValue(want["content"])}
			if priority, ok := want["priority"].(int); ok {
				expected.priority = &priority
			}
			if id == "" || seen[id] || group == "patches" && id != want["id"] ||
				group == "posts" && !mailSetupMetadataConfirmed(record, want) ||
				normalizeDNSName(stringValue(record["name"])) != plan.Domain ||
				!strings.EqualFold(stringValue(record["type"]), typ) ||
				duplicateDNSRecord([]map[string]any{record}, expected) == nil {
				return failf("Cloudflare did not confirm all changes. Verify the DNS records at %s before retrying.", plan.Domain)
			}
			seen[id] = true
		}
	}
	return nil
}

// Creation sends an attribution comment. DNS-only MX and TXT replies may
// omit proxy status or TTL, but any values returned must agree with the plan.
func mailSetupMetadataConfirmed(record, want map[string]any) bool {
	if record["comment"] != want["comment"] {
		return false
	}
	if proxied, present := record["proxied"]; present && proxied != want["proxied"] {
		return false
	}
	if raw, present := record["ttl"]; present {
		ttl, ok := parseJSONNumber(raw)
		expected, valid := parseJSONNumber(want["ttl"])
		return ok && valid && ttl == expected
	}
	return true
}
