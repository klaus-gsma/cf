package app

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"
)

// An update selects one existing record. Unlike dns set, it never constructs
// a replacement record or writes the other members of an RRset.
type dnsUpdateOptions struct {
	name, recordType, zone, id string
	match                      *dnsRecordContentSelector
	setContent                 *string
	setPriority                *uint16
	proxied                    *bool
	ttl                        int
	comment                    dnsCommentEdit
	tags                       dnsTagEdit
	dryRun, json               bool
}

func parseDNSUpdate(args []string) (dnsUpdateOptions, error) {
	return parseDNSRecordEdit(args, false)
}

func parseDNSRecordEdit(args []string, proxyCommand bool) (dnsUpdateOptions, error) {
	var o dnsUpdateOptions
	var positional []string
	var content *string
	var priority *uint16
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case isDryRunFlag(arg):
			o.dryRun = true
			continue
		case arg == "--json":
			o.json = true
			continue
		case !strings.HasPrefix(arg, "-"):
			positional = append(positional, arg)
			continue
		}
		flag, value, inline := strings.Cut(arg, "=")
		if proxyCommand && flag != "--zone" && flag != "--id" && flag != "--content" {
			return o, failf("Unknown dns proxy option %q. Try cf dns proxy --help.", flag)
		}
		switch flag {
		case "--clear-comment", "--clear-requested-by", "--clear-tags":
			if inline {
				return o, failf("%s does not take a value.", flag)
			}
		case "--content", "--set-content":
			// TXT values can be empty or contain only spaces. Keep the exact
			// argument and let the shared record selector validate its type.
			if !inline {
				if i+1 == len(args) || strings.HasPrefix(args[i+1], "-") {
					return o, failf("%s requires a value. Use %s=<value> for text starting with a dash.", flag, flag)
				}
				i++
				value = args[i]
			}
		case "--zone", "--id", "--priority", "--set-priority", "--ttl", "--proxied", "--comment", "--requested-by",
			"--tag", "--tags", "--add-tag", "--add-tags", "--remove-tag", "--remove-tags":
			var err error
			value, err = requiredOptionValue(args, &i)
			if err != nil {
				return o, err
			}
		default:
			return o, failf("Unknown dns update option %q. Try cf dns update --help.", flag)
		}
		switch flag {
		case "--zone":
			if o.zone != "" {
				return o, failf("--zone may only be specified once.")
			}
			o.zone = value
		case "--id":
			if o.id != "" {
				return o, failf("--id may only be specified once.")
			}
			o.id = value
		case "--content":
			if content != nil {
				return o, failf("--content may only be specified once.")
			}
			content = &value
		case "--set-content":
			if o.setContent != nil {
				return o, failf("--set-content may only be specified once.")
			}
			o.setContent = &value
		case "--priority", "--set-priority":
			field := &priority
			if flag == "--set-priority" {
				field = &o.setPriority
			}
			n, err := strconv.ParseUint(value, 10, 16)
			if *field != nil || err != nil {
				return o, failf("Pass one MX priority from 0 to 65535 with %s.", flag)
			}
			p := uint16(n)
			*field = &p
		case "--ttl":
			ttl, err := parseDNSTTL(value)
			if o.ttl != 0 || err != nil || ttl != 1 && (ttl < 30 || ttl > 86400) {
				return o, failf("Pass --ttl once with auto or 60 to 86400 seconds (30 minimum on Enterprise).")
			}
			o.ttl = ttl
		case "--proxied":
			proxied, err := parseDNSBool(value)
			if o.proxied != nil || err != nil {
				return o, failf("Pass --proxied once with true or false.")
			}
			o.proxied = &proxied
		case "--comment", "--clear-comment", "--requested-by", "--clear-requested-by":
			if err := o.comment.addFlag(flag, value); err != nil {
				return o, err
			}
		default:
			if err := o.tags.addFlag(flag, value); err != nil {
				return o, err
			}
		}
	}
	if proxyCommand {
		if len(positional) < 2 || len(positional) > 3 {
			return o, failf("Usage: cf dns proxy <fqdn> [<type>] on|off [options]")
		}
		state := strings.ToLower(positional[len(positional)-1])
		if state != "on" && state != "off" {
			return o, failf("Choose on or off. Try cf dns proxy --help.")
		}
		proxied := state == "on"
		o.proxied = &proxied
		positional = positional[:len(positional)-1]
	}
	selector, err := parseDNSUpdateSelector(positional, o.id, content, priority)
	if err != nil {
		return o, err
	}
	o.name, o.recordType, o.id, o.match = selector.name, selector.recordType, selector.id, selector.match
	if o.setPriority != nil {
		if o.recordType != "" && o.recordType != "MX" {
			return o, failf("--set-priority only applies to MX records.")
		}
		o.recordType = "MX"
	}
	if o.proxied != nil {
		if o.recordType != "" && !dnsTypeSupportsProxy(o.recordType) {
			return o, failf("Cloudflare supports proxying only A, AAAA and CNAME records.")
		}
		if *o.proxied && o.ttl > 1 {
			return o, failf("Proxied records require --ttl auto.")
		}
	}
	if o.setContent != nil && o.recordType != "" {
		if _, err := o.newContentSelector(o.recordType); err != nil {
			return o, err
		}
	}
	if !o.comment.specified() && !o.tags.specified() && o.setContent == nil && o.setPriority == nil && o.proxied == nil && o.ttl == 0 {
		return o, failf("Choose at least one change. Try cf dns update --help.")
	}
	return o, nil
}

func parseDNSUpdateSelector(positional []string, id string, content *string, priority *uint16) (dnsUpdateOptions, error) {
	o := dnsUpdateOptions{id: strings.ToLower(id)}
	if id != "" && !isHexID(id) {
		return o, failf("Pass a 32-digit hexadecimal DNS record ID with --id.")
	}
	if len(positional) < 1 || len(positional) > 2 {
		return o, failf("Usage: cf dns update <fqdn> [<type>] [options]")
	}
	name, err := canonicalDNSAbsoluteName(positional[0])
	if err != nil || name == "." || !strings.Contains(name, ".") || strings.ContainsAny(name, "/:@?#") {
		return o, failf("Provide a fully qualified DNS record name.")
	}
	o.name = name
	if len(positional) == 2 {
		o.recordType = strings.ToUpper(positional[1])
		if !dnsRecordTypePattern.MatchString(o.recordType) {
			return o, failf("Invalid DNS record type %q.", positional[1])
		}
	}
	if priority != nil && (content == nil || o.recordType != "MX") {
		return o, failf("--priority requires MX and --content.")
	}
	if content != nil {
		if o.id != "" || o.recordType == "" {
			return o, failf("--content requires a record type and cannot be combined with --id.")
		}
		selector, err := newDNSRecordContentSelector(o.recordType, *content, priority)
		if err != nil {
			return o, err
		}
		o.match = &selector
	}
	return o, nil
}

func (a *App) dnsSelectedRecord(zone zoneRef, o dnsUpdateOptions, picker dnsRecordPicker) (map[string]any, []map[string]any, error) {
	if zone.Name != zone.ID && !dnsNameInZone(o.name, zone.Name) {
		return nil, nil, failf("DNS name %s is outside zone %s.", o.name, zone.Name)
	}
	filter := o.recordType
	if dnsIsAddressType(filter) && (o.proxied != nil || o.ttl > 1) {
		filter = "" // Check effective proxy status across both address families.
	}
	records, err := a.fetchDNSRecordsByExactName(a.ctx, zone.ID, o.name, filter)
	if err != nil {
		return nil, nil, err
	}
	var matches []map[string]any
	for _, record := range records {
		recordType := strings.ToUpper(stringValue(record["type"]))
		if o.recordType != "" && recordType != o.recordType || o.proxied != nil && !dnsTypeSupportsProxy(recordType) {
			continue
		}
		id := stringValue(record["id"])
		if o.id != "" && !strings.EqualFold(id, o.id) || o.match != nil && !o.match.matches(record) {
			continue
		}
		if !isHexID(id) {
			return nil, nil, failf("Cloudflare returned an invalid DNS record ID for %s.", o.name)
		}
		matches = append(matches, record)
	}
	switch len(matches) {
	case 0:
		return nil, nil, failf("No matching record at %s. Try cf dns get %s --no-resolve.", o.name, o.name)
	case 1:
		return matches[0], records, nil
	default:
		index, err := a.selectDNSRecord(matches, picker)
		if err != nil {
			return nil, nil, err
		}
		return matches[index], records, nil
	}
}

func (a *App) runDNSUpdate(args []string) error {
	o, err := parseDNSUpdate(args)
	if err != nil {
		return err
	}
	return a.editDNSRecord(o)
}

func (a *App) runDNSProxy(args []string) error {
	o, err := parseDNSRecordEdit(args, true)
	if err != nil {
		return err
	}
	return a.editDNSRecord(o)
}

func (a *App) editDNSRecord(o dnsUpdateOptions) error {
	zone, err := a.resolveZone(a.ctx, o.name, o.zone)
	if err != nil {
		return err
	}
	if o.ttl > 1 && o.ttl < 60 {
		zone, err = a.hydrateZoneRef(a.ctx, zone)
		if err != nil {
			return err
		}
		if !strings.EqualFold(zone.Plan, "enterprise") {
			return failf("A TTL below 60 seconds requires an Enterprise zone. Use --ttl auto or at least 60 seconds.")
		}
	}
	record, records, err := a.dnsSelectedRecord(zone, o, dnsUpdatePicker)
	if err != nil {
		return err
	}
	before, patch, err := a.dnsMetadataChanges(zone, record, o)
	if err != nil {
		return err
	}
	check, err := o.applyDNSValueChanges(record, records, before, patch)
	if err != nil {
		return err
	}
	warning, err := o.applyDNSProxyAndTTL(record, records, before, patch)
	if err != nil {
		return err
	}
	if warning != "" {
		fmt.Fprintln(a.err, "Warning:", warning)
	}
	id := stringValue(record["id"])
	action := "unchanged"
	if len(patch) > 0 {
		action = "planned"
		if !o.dryRun {
			path := fmt.Sprintf("%s/zones/%s/dns_records/%s", a.client.base, zone.ID, id)
			response, err := a.client.requestJSON(a.ctx, http.MethodPatch, path, patch)
			if err != nil {
				return err
			}
			updated, err := envelopeResultMap(response)
			if err != nil || !dnsMetadataConfirmed(record, updated, patch) || check != nil && !check.matches(updated) {
				return failf("Cloudflare accepted the update but did not confirm the changes to %s. Check cf dns get %s --no-resolve.", id, o.name)
			}
			action = "updated"
		}
	}
	if o.json {
		result := map[string]any{
			"action": action, "dry_run": o.dryRun, "zone_id": zone.ID, "record_id": id,
			"name": o.name, "type": record["type"], "before": before, "after": patch,
		}
		if warning != "" {
			result["warning"] = warning
		}
		return writeJSON(a.out, result, a.terminal)
	}
	if action == "planned" {
		action = "Dry run: would update"
	}
	a.println("%s %s -> %s  id=%s", action, dnsDeletionRecordOwner(record), dnsDeletionRecordValue(record), id)
	for _, field := range []string{"content", "data", "priority", "proxied", "ttl", "comment", "tags"} {
		if value, ok := patch[field]; ok {
			a.println("  %s  %s -> %s", field, dnsEditDisplay(before[field]), dnsEditDisplay(value))
		}
	}
	return nil
}

func dnsEditDisplay(value any) string {
	if s, ok := value.(string); ok {
		return strconv.Quote(s)
	}
	return jsonString(value)
}
