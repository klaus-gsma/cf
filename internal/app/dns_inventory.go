package app

import (
	"net/netip"
	"slices"
	"strings"
)

type dnsInventoryOptions struct {
	zone, account, name, recordType string
	content, tag, comment           string
	proxied                         *bool
	allZones, json                  bool
}

func parseDNSInventory(args []string) (dnsInventoryOptions, error) {
	var o dnsInventoryOptions
	if len(args) == 0 || args[0] != "list" && args[0] != "search" {
		return o, failf("Use cf dns list or cf dns search.")
	}
	action := args[0]
	var ip string
	var hasPositional bool
	seen := make(map[string]bool)
	for i := 1; i < len(args); i++ {
		arg := args[i]
		flag, _, inline := strings.Cut(arg, "=")
		positional := !strings.HasPrefix(arg, "-")
		if positional {
			if hasPositional {
				return o, failf("Expected at most one argument. Try cf dns %s --help.", action)
			}
			hasPositional = true
			if strings.TrimSpace(arg) == "" {
				return o, failf("Specify a non-empty zone, hostname or address.")
			}
			flag = "--zone"
			if action == "search" {
				flag = "--name"
				if _, err := netip.ParseAddr(arg); err == nil {
					flag = "--ip"
				}
			}
		} else if flag == "--hostname" {
			flag = "--name"
		}
		if seen[flag] {
			return o, failf("Specify one %s value. Try cf dns %s --help.", flag, action)
		}
		seen[flag] = true
		switch flag {
		case "--json", "--all-zones":
			if inline {
				return o, failf("%s does not take a value.", flag)
			}
			if flag == "--all-zones" && action != "search" {
				return o, failf("Use cf dns search with a filter to scan --all-zones.")
			}
			continue
		case "--zone", "--account", "--type", "--name", "--ip", "--content", "--tag", "--comment", "--proxied":
		default:
			return o, failf("Unknown dns %s option %q.", action, flag)
		}
		value := arg
		if !positional {
			var err error
			value, err = requiredOptionValue(args, &i)
			if err != nil {
				return o, err
			}
		}
		switch flag {
		case "--zone":
			o.zone = value
		case "--account":
			o.account = value
		case "--type":
			o.recordType = strings.ToUpper(value)
			if !dnsRecordTypePattern.MatchString(o.recordType) {
				return o, failf("Invalid DNS record type %q.", value)
			}
		case "--name":
			name, err := canonicalDNSAbsoluteName(value)
			if err != nil || !strings.Contains(name, ".") || name == "." || strings.ContainsAny(name, "/:@?#") {
				return o, failf("Provide a fully qualified DNS record name.")
			}
			o.name = name
		case "--ip":
			ip = value
		case "--content":
			o.content = value
		case "--comment":
			o.comment = strings.ToLower(value)
		case "--tag":
			var edit dnsTagEdit
			if err := edit.addFlag(flag, value); err != nil {
				return o, err
			}
			o.tag = dnsUpdateTagKey(value)
		case "--proxied":
			v, err := parseDNSBool(value)
			if err != nil {
				return o, err
			}
			o.proxied = &v
		}
	}
	o.allZones, o.json = seen["--all-zones"], seen["--json"]
	if o.allZones && o.zone != "" {
		return o, failf("Choose one zone or --all-zones.")
	}
	if ip != "" {
		addr, err := netip.ParseAddr(ip)
		if err != nil || addr.Zone() != "" {
			return o, failf("--ip requires an IPv4 or IPv6 address.")
		}
		kind := "AAAA"
		if addr.Is4() {
			kind = "A"
		}
		if o.content != "" || o.recordType != "" && o.recordType != kind {
			return o, failf("An IP filter already selects the %s record type and content.", kind)
		}
		o.recordType, o.content = kind, addr.String()
	}
	if action == "search" && o.name == "" && o.recordType == "" && o.content == "" && o.tag == "" && o.comment == "" && o.proxied == nil {
		return o, failf("Supply a DNS search filter. Use cf dns list <zone> to list every record in a zone.")
	}
	if o.content != "" && o.recordType != "" {
		if _, err := newDNSRecordContentSelector(o.recordType, o.content, nil); err != nil {
			return o, err
		}
	}
	return o, nil
}

func (a *App) dnsInventoryZones(o dnsInventoryOptions) ([]zoneRef, error) {
	if !o.allZones && o.zone == "" {
		o.zone = a.env.Get("CF_ZONE_ID")
		if o.zone == "" && o.name == "" {
			return nil, failf("Specify a zone name or ID with --zone, or use cf dns search --all-zones with a filter.")
		}
	}
	if o.zone != "" && !isHexID(o.zone) {
		name, err := normalizeCacheHost(o.zone)
		if err != nil {
			return nil, failf("Specify a fully qualified zone name or a zone ID.")
		}
		o.zone = name
	}
	var accountID string
	if o.allZones || o.account != "" {
		account, err := a.resolveAccount(a.ctx, o.account)
		if err != nil {
			return nil, err
		}
		if !isHexID(account.ID) {
			return nil, failf("Cloudflare returned an invalid account ID.")
		}
		accountID = account.ID
	}
	var zone zoneRef
	var err error
	switch {
	case o.zone != "":
		zone, err = a.resolveAPIZone(o.zone, accountID, false)
	case accountID == "":
		zone, err = a.resolveZone(a.ctx, o.name, "")
	default:
		var zones []zoneRef
		zones, err = a.fetchZonesStrictPagination(a.ctx, accountID, "")
		if err != nil || o.allZones {
			return zones, err
		}
		zone, err = dnsZoneForName(o.name, zones)
	}
	if err != nil {
		return nil, err
	}
	if zone.Name != zone.ID && o.name != "" && !dnsNameInZone(o.name, zone.Name) {
		return nil, failf("DNS name %s is outside zone %s.", o.name, zone.Name)
	}
	return []zoneRef{zone}, nil
}

// Type and exact owner are enforced by fetchDNSRecordsByExactName. Evaluate
// the remaining filters locally to use the same matching rules as dns update.
func (o dnsInventoryOptions) matches(record map[string]any) bool {
	if o.proxied != nil && record["proxied"] != *o.proxied {
		return false
	}
	if o.comment != "" && !strings.Contains(strings.ToLower(stringValue(record["comment"])), o.comment) {
		return false
	}
	if o.tag != "" && !slices.ContainsFunc(dnsRecordTagValues(record), func(tag string) bool {
		return dnsUpdateTagKey(tag) == o.tag
	}) {
		return false
	}
	if o.content != "" {
		selector, err := newDNSRecordContentSelector(stringValue(record["type"]), o.content, nil)
		return err == nil && selector.matches(record)
	}
	return true
}

func (a *App) runDNSInventory(args []string) error {
	o, err := parseDNSInventory(args)
	if err != nil {
		return err
	}
	zones, err := a.dnsInventoryZones(o)
	if err != nil {
		return err
	}
	// Buffer until every selected zone succeeds so redirects to a file
	// never appear to contain a complete inventory after a failed scan.
	results := make([]map[string]any, 0)
	for _, zone := range zones {
		if o.allZones && o.name != "" && !dnsNameInZone(o.name, zone.Name) {
			continue
		}
		records, err := a.fetchDNSRecordsByExactName(a.ctx, zone.ID, o.name, o.recordType)
		if err != nil {
			if controlled, ok := err.(*exitError); ok {
				return exitf(controlled.code, "Could not list DNS records for %s. %v", zone.Name, err)
			}
			return err
		}
		for _, record := range records {
			if id := stringValue(record["zone_id"]); id != "" && !strings.EqualFold(id, zone.ID) {
				return failf("Cloudflare returned a different zone ID than requested.")
			}
			if zone.Name != zone.ID && !dnsNameInZone(stringValue(record["name"]), zone.Name) {
				return failf("Cloudflare returned a record outside zone %s.", zone.Name)
			}
			if !o.matches(record) {
				continue
			}
			record["zone_id"] = zone.ID
			if zone.Name != zone.ID {
				record["zone_name"] = zone.Name
			}
			results = append(results, record)
		}
	}
	if o.json {
		return writeJSON(a.out, results, a.terminal)
	}
	if len(results) == 0 {
		a.println("No matching DNS records.")
	}
	for _, record := range results {
		prefix := ""
		if o.allZones {
			prefix = dnsDeletionDisplayValue(stringValue(record["zone_name"])) + "  "
		}
		a.println("%s%s", prefix, dnsDeletionRecordDetails(record))
	}
	return nil
}
