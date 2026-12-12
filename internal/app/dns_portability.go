package app

import (
	"fmt"
	"io"
	"maps"
	"os"
	"slices"
	"strconv"
	"strings"
)

type dnsPortabilityOptions struct {
	selector                         dnsUpdateOptions
	source, target, zone, targetZone string
	dryRun, json                     bool
}

func parseDNSPortability(args []string) (dnsPortabilityOptions, error) {
	var o dnsPortabilityOptions
	if len(args) == 0 || args[0] != "diff" && args[0] != "copy" {
		return o, failf("Expected dns diff or dns copy.")
	}
	copying := args[0] == "copy"
	var positional []string
	values := make(map[string]string)
	for i := 1; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "--json":
			o.json = true
			continue
		case copying && isDryRunFlag(arg):
			o.dryRun = true
			continue
		case !strings.HasPrefix(arg, "-") || (!copying && arg == "-"):
			positional = append(positional, arg)
			continue
		}
		flag, value, inline := strings.Cut(arg, "=")
		if _, ok := values[flag]; ok {
			return o, failf("%s may only be specified once.", flag)
		}
		if flag != "--zone" && !(copying && (flag == "--id" || flag == "--content" || flag == "--priority" || flag == "--target-zone")) {
			return o, failf("Unknown dns %s option %q.", args[0], flag)
		}
		if flag == "--content" {
			// An explicit empty string is a valid TXT selector.
			if !inline {
				if i+1 >= len(args) || strings.HasPrefix(args[i+1], "-") {
					return o, failf("--content requires a value. Use --content=<value> for text starting with a dash.")
				}
				i++
				value = args[i]
			}
		} else {
			var err error
			value, err = requiredOptionValue(args, &i)
			if err != nil {
				return o, err
			}
		}
		values[flag] = value
	}
	o.zone, o.targetZone = values["--zone"], values["--target-zone"]
	if !copying {
		if len(positional) != 2 || strings.TrimSpace(positional[1]) == "" {
			return o, failf("Usage: cf dns diff <zone-or-host> <backup|-> [--zone name|id] [--json]")
		}
		o.source, o.target = positional[0], positional[1]
		if isHexID(o.source) {
			if o.zone == "" {
				o.zone = o.source
			}
		} else {
			s, err := parseDNSUpdateSelector(positional[:1], "", nil, nil)
			if err != nil {
				return o, err
			}
			o.source = s.name
		}
		return o, nil
	}
	if len(positional) < 2 || len(positional) > 3 {
		return o, failf("Usage: cf dns copy <source-fqdn> <target-fqdn> [<type>] [options]")
	}
	target, err := parseDNSUpdateSelector(positional[1:2], "", nil, nil)
	if err != nil {
		return o, err
	}
	var content *string
	if v, set := values["--content"]; set {
		content = &v
	}
	var priority *uint16
	if v, set := values["--priority"]; set {
		p, err := strconv.ParseUint(v, 10, 16)
		if err != nil {
			return o, failf("Pass an MX priority from 0 to 65535.")
		}
		n := uint16(p)
		priority = &n
	}
	o.selector, err = parseDNSUpdateSelector(append([]string{positional[0]}, positional[2:]...), values["--id"], content, priority)
	if err != nil {
		return o, err
	}
	o.source, o.target = o.selector.name, target.name
	if o.source == o.target && o.targetZone == "" {
		return o, failf("Use a different destination hostname or specify a different --target-zone.")
	}
	return o, nil
}

func (a *App) runDNSPortability(args []string) error {
	o, err := parseDNSPortability(args)
	if err != nil {
		return err
	}
	if args[0] == "diff" {
		return a.runDNSDiff(o)
	}
	return a.runDNSCopy(o)
}

type dnsDiffEntry struct {
	payload map[string]any
	delta   int
}

// Compare both sides as BIND so Cloudflare-generated records, TTLs and
// reserved cf- tags are interpreted identically. Keep a multiset to avoid
// hiding duplicates or pairing unrelated members of an RRset.
type dnsDiff struct {
	rows      map[string]*dnsDiffEntry
	unchanged int
}

func (d *dnsDiff) read(input io.Reader, zone, subject string, current bool) error {
	state, err := newDNSBindParserState(zone)
	if err != nil {
		return err
	}
	total := 0
	err = walkDNSBindStatements(input, func(statement dnsBindStatement) error {
		record, ok, err := state.parse(statement)
		if err != nil || !ok {
			return err
		}
		total++
		if total > maxDNSRecordCount {
			return fmt.Errorf("too many records (maximum %d)", maxDNSRecordCount)
		}
		if !dnsNameInZone(record.Name, zone) {
			return fmt.Errorf("line %d: %s is outside zone %s", record.Line, record.Name, zone)
		}
		if subject != zone && record.Name != subject {
			return nil
		}
		payload := record.payload()
		if !dnsImportValueIsUTF8(payload) {
			return fmt.Errorf("line %d: record contains non-UTF-8 text", record.Line)
		}
		// Compare the logical TXT and canonical RDATA, preserving the
		// printable payload in the report. Tag order and name case do not matter.
		tags := make([]string, len(record.Tags))
		for i, tag := range record.Tags {
			tags[i] = dnsUpdateTagKey(tag)
		}
		slices.Sort(tags)
		key := record.Name + "\x00" + record.RecordType + "\x00" + jsonString([]any{
			dnsImportRecordIdentity(record), record.Data, record.TTL, record.Proxied, record.Comment, tags, record.Settings,
		})
		row := d.rows[key]
		if row == nil {
			row = &dnsDiffEntry{payload: payload}
			d.rows[key] = row
		}
		if current {
			if row.delta < 0 {
				d.unchanged++
			}
			row.delta++
			if row.delta > 0 {
				row.payload = payload
			}
		} else {
			row.delta--
		}
		return nil
	})
	if err != nil {
		return err
	}
	if total == 0 {
		return fmt.Errorf("no DNS records found")
	}
	return nil
}

func (a *App) runDNSDiff(o dnsPortabilityOptions) error {
	input := a.in
	if o.target != "-" {
		file, err := os.Open(o.target)
		if err != nil {
			return fmt.Errorf("open DNS backup: %w", err)
		}
		defer file.Close()
		input = file
	}
	zone, err := a.resolveDNSImportZone(o.source, o.zone)
	if err != nil {
		return err
	}
	if strings.EqualFold(o.source, zone.ID) {
		o.source = zone.Name
	}
	if !dnsNameInZone(o.source, zone.Name) {
		return failf("%s is outside zone %s.", o.source, zone.Name)
	}
	diff := dnsDiff{rows: make(map[string]*dnsDiffEntry)}
	if err := diff.read(input, zone.Name, o.source, false); err != nil {
		return failf("Cannot read BIND backup %s: %v", o.target, err)
	}
	path, err := a.fetchDNSBindExport(zone.ID)
	if err != nil {
		return err
	}
	defer os.Remove(path)
	file, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("open current DNS export: %w", err)
	}
	defer file.Close()
	if err := diff.read(file, zone.Name, o.source, true); err != nil {
		return failf("Cannot read current DNS export: %v", err)
	}
	removed, added := []map[string]any{}, []map[string]any{}
	for _, key := range slices.Sorted(maps.Keys(diff.rows)) {
		row := diff.rows[key]
		for range -row.delta {
			removed = append(removed, row.payload)
		}
		for range row.delta {
			added = append(added, row.payload)
		}
	}
	if len(diff.rows) == 0 {
		return failf("No records for %s in either snapshot.", o.source)
	}
	if o.json {
		return writeJSON(a.out, map[string]any{"zone_id": zone.ID, "name": o.source, "added": added, "removed": removed, "unchanged": diff.unchanged}, a.terminal)
	}
	a.println("%s  %d added  %d removed  %d unchanged  (backup to current)", o.source, len(added), len(removed), diff.unchanged)
	for _, record := range removed {
		a.println("- %s", dnsPortabilityDetails(record))
	}
	for _, record := range added {
		a.println("+ %s", dnsPortabilityDetails(record))
	}
	return nil
}

func dnsPortabilityDetails(record map[string]any) string {
	details := dnsDeletionRecordDetails(record)
	if settings, ok := mapValue(record["settings"]); ok && len(settings) > 0 {
		details += "  settings=" + jsonString(settings)
	}
	return details
}
