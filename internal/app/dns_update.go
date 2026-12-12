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
	comment                    dnsCommentEdit
	tags                       dnsTagEdit
	dryRun, json               bool
}

func parseDNSUpdate(args []string) (dnsUpdateOptions, error) {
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
		switch flag {
		case "--clear-comment", "--clear-requested-by", "--clear-tags":
			if inline {
				return o, failf("%s does not take a value.", flag)
			}
		case "--content":
			// TXT values can be empty or contain only spaces. Keep the exact
			// argument and let the shared record selector validate its type.
			if !inline {
				if i+1 == len(args) || strings.HasPrefix(args[i+1], "-") {
					return o, failf("--content requires a value. Use --content=<value> for text starting with a dash.")
				}
				i++
				value = args[i]
			}
		case "--zone", "--id", "--priority", "--comment", "--requested-by",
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
			if o.id != "" || !isHexID(value) {
				return o, failf("Pass one 32-digit hexadecimal DNS record ID with --id.")
			}
			o.id = strings.ToLower(value)
		case "--content":
			if content != nil {
				return o, failf("--content may only be specified once.")
			}
			content = &value
		case "--priority":
			n, err := strconv.ParseUint(value, 10, 16)
			if priority != nil || err != nil {
				return o, failf("Pass one MX priority from 0 to 65535 with --priority.")
			}
			p := uint16(n)
			priority = &p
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
	if !o.comment.specified() && !o.tags.specified() {
		return o, failf("Choose a comment, requester or tag change. Try cf dns update --help.")
	}
	return o, nil
}

func (a *App) dnsUpdateRecord(zone zoneRef, o dnsUpdateOptions) (map[string]any, error) {
	if zone.Name != zone.ID && !dnsNameInZone(o.name, zone.Name) {
		return nil, failf("DNS name %s is outside zone %s.", o.name, zone.Name)
	}
	records, err := a.fetchDNSRecordsByExactName(a.ctx, zone.ID, o.name, o.recordType)
	if err != nil {
		return nil, err
	}
	matches := records[:0]
	for _, record := range records {
		id := stringValue(record["id"])
		if o.id != "" && !strings.EqualFold(id, o.id) || o.match != nil && !o.match.matches(record) {
			continue
		}
		if !isHexID(id) {
			return nil, failf("Cloudflare returned an invalid DNS record ID for %s.", o.name)
		}
		matches = append(matches, record)
	}
	switch len(matches) {
	case 0:
		return nil, failf("No matching record at %s. Try cf dns get %s --no-resolve.", o.name, o.name)
	case 1:
		return matches[0], nil
	default:
		index, err := a.selectDNSRecordForUpdate(matches)
		if err != nil {
			return nil, err
		}
		return matches[index], nil
	}
}

func (a *App) runDNSUpdate(args []string) error {
	o, err := parseDNSUpdate(args)
	if err != nil {
		return err
	}
	zone, err := a.resolveZone(a.ctx, o.name, o.zone)
	if err != nil {
		return err
	}
	record, err := a.dnsUpdateRecord(zone, o)
	if err != nil {
		return err
	}
	before, patch, err := a.dnsMetadataChanges(zone, record, o)
	if err != nil {
		return err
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
			if err != nil || !dnsMetadataConfirmed(record, updated, patch) {
				return failf("Cloudflare accepted the update but did not confirm the changes to %s. Check cf dns get %s --no-resolve.", id, o.name)
			}
			action = "updated"
		}
	}
	if o.json {
		return writeJSON(a.out, map[string]any{
			"action": action, "dry_run": o.dryRun, "zone_id": zone.ID, "record_id": id,
			"name": o.name, "type": record["type"], "before": before, "after": patch,
		}, a.terminal)
	}
	if action == "planned" {
		action = "Dry run: would update"
	}
	a.println("%s %s -> %s  id=%s", action, dnsDeletionRecordOwner(record), dnsDeletionRecordValue(record), id)
	for _, field := range []string{"comment", "tags"} {
		if value, ok := patch[field]; ok {
			a.println("  %s  %q -> %q", field, before[field], value)
		}
	}
	return nil
}
