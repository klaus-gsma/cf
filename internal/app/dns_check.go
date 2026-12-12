package app

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"os/exec"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

type dnsCheckResult struct {
	Name       string   `json:"name"`
	Type       string   `json:"type"`
	Status     string   `json:"status"`
	Message    string   `json:"message"`
	Configured []string `json:"configured"`
	Public     []string `json:"public"`
}

func (a *App) runDNSCheck(args []string) error {
	var positional []string
	var zoneHint, recordType string
	var json bool
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "--json":
			json = true
		case arg == "--zone" || strings.HasPrefix(arg, "--zone="):
			if zoneHint != "" {
				return failf("--zone may only be specified once.")
			}
			var err error
			zoneHint, err = requiredOptionValue(args, &i)
			if err != nil {
				return err
			}
		case strings.HasPrefix(arg, "-"):
			return failf("Unknown dns check option %q.", arg)
		default:
			positional = append(positional, arg)
		}
	}
	if len(positional) < 1 || len(positional) > 2 {
		return failf("Usage: cf dns check <fqdn> [<type>] [--zone <name|id>] [--json]")
	}
	name, err := canonicalDNSAbsoluteName(positional[0])
	if err != nil || !strings.Contains(name, ".") || name == "." || strings.ContainsAny(name, "/:@?#*+") {
		return failf("Provide a fully qualified DNS name to check.")
	}
	if len(positional) == 2 {
		recordType = strings.ToUpper(positional[1])
		if !dnsImportTypeSupported(recordType) {
			return failf("Unsupported DNS record type %q.", positional[1])
		}
	}
	// Both scope validation and apex CNAME flattening require the real zone
	// name even when the caller supplied a zone ID.
	zone, err := a.resolveDNSImportZone(name, zoneHint)
	if err != nil {
		return err
	}
	results, err := a.checkDNSRecords(zone, name, recordType, nil)
	if err != nil {
		return err
	}
	if json {
		if err := writeJSON(a.out, results, a.terminal); err != nil {
			return err
		}
	}
	var failed bool
	for _, r := range results {
		failed = failed || r.Status != "pass"
		if !json {
			a.println("%-7s %s %s  %s", r.Status, r.Name, dnsDeletionDisplayValue(r.Type), r.Message)
			if r.Status != "pass" && len(r.Configured) > 0 {
				a.println("  Configured  %q", r.Configured)
			}
			if len(r.Public) > 0 {
				a.println("  Public      %q", r.Public)
			}
		}
	}
	if failed {
		return silentExit(1)
	}
	return nil
}

// Doctor supplies a whole-zone snapshot and requests ADDRESS to check only
// web records. A nil snapshot requests a fresh, exact-owner listing. Always
// fetch both address families because proxying one affects the other.
func (a *App) checkDNSRecords(zone zoneRef, name, recordType string, records []map[string]any) ([]dnsCheckResult, error) {
	name = normalizeDNSName(name)
	if !dnsNameInZone(name, zone.Name) {
		return nil, failf("DNS name %s is outside zone %s.", name, zone.Name)
	}
	if records == nil {
		var err error
		records, err = a.fetchDNSRecordsByExactName(a.ctx, zone.ID, name, "")
		if err != nil {
			return nil, err
		}
	}
	groups := make(map[string][]map[string]any)
	for _, record := range matchingDNSNameRecords(records, name) {
		kind := strings.ToUpper(stringValue(record["type"]))
		if recordType == "ADDRESS" && !dnsTypeSupportsProxy(kind) {
			continue
		}
		groups[kind] = append(groups[kind], record)
	}
	proxied := dnsAddressGroupIsEffectivelyProxied(groups["A"]) || dnsAddressGroupIsEffectivelyProxied(groups["AAAA"])
	types := slices.Sorted(maps.Keys(groups))
	if recordType != "" && recordType != "ADDRESS" {
		types = []string{recordType}
	}
	if len(types) == 0 {
		return []dnsCheckResult{{Name: name, Type: recordType, Status: "warn", Message: "No matching records configured at this exact name. Check for a wildcard."}}, nil
	}
	var results []dnsCheckResult
	for _, kind := range types {
		if err := a.ctx.Err(); err != nil {
			return nil, err
		}
		r := dnsCheckResult{Name: name, Type: kind, Configured: []string{}}
		if err := r.compare(a.ctx, zone, groups[kind], proxied, recordType == "ADDRESS"); err != nil {
			r.Status, r.Message = "unknown", err.Error()
		}
		results = append(results, r)
	}
	return results, a.ctx.Err()
}

func (r *dnsCheckResult) compare(ctx context.Context, zone zoneRef, records []map[string]any, proxied, web bool) error {
	if !dnsImportTypeSupported(r.Type) {
		return fmt.Errorf("unsupported DNS record type %q", r.Type)
	}
	for _, record := range records {
		value, err := dnsCheckValue(r.Type, record)
		if err != nil {
			return fmt.Errorf("cannot compare Cloudflare record %q: %w", record["id"], err)
		}
		r.Configured = append(r.Configured, value)
	}
	slices.Sort(r.Configured)
	r.Configured = slices.Compact(r.Configured)
	// Pausing the zone bypasses the proxy without changing stored flags.
	if r.Type == "CNAME" {
		proxied = len(records) > 0 && dnsRecordIsProxied(records[0])
	}
	proxied = proxied && !zone.Paused
	public, err := dnsCheckLookup(ctx, r.Name, r.Type, false)
	if err != nil {
		return err
	}
	r.Public = public
	r.Status = "warn"
	switch {
	case len(records) == 0:
		r.Message = "No explicit record configured. Public answers may be generated or inherited."
	case r.Type == "CNAME" && len(public) == 0:
		// A zone-wide flattening setting can also suppress a DNS-only CNAME.
		// Without a known reason, do not assume a public A proves a match.
		settings, _ := mapValue(records[0]["settings"])
		flattened := proxied || settings["flatten_cname"] == true ||
			r.Name == zone.Name || dnsNameInZone(r.Configured[0], zone.Name)
		return r.checkAddresses(ctx, true, flattened)
	case len(public) == 0:
		r.Message = "No matching public answer. Check delegation and DNS caches."
	case dnsIsAddressType(r.Type) && proxied:
		r.Status, r.Message = "pass", "Proxied hostname resolves. Origin addresses are not compared."
	case r.Type == "CNAME" && proxied:
		r.Message = "A proxied CNAME unexpectedly returned its target."
	case !slices.Equal(r.Configured, public):
		r.Message = "Public answers differ from Cloudflare."
	case web && r.Type == "CNAME":
		return r.checkAddresses(ctx, false, false)
	default:
		r.Status, r.Message = "pass", "Public answers match Cloudflare."
	}
	return nil
}

func (r *dnsCheckResult) checkAddresses(ctx context.Context, hidden, flattened bool) error {
	var lookupErr error
	for _, kind := range []string{"A", "AAAA"} {
		addresses, err := dnsCheckLookup(ctx, r.Name, kind, !hidden)
		if err != nil {
			lookupErr = err
			continue
		}
		if len(addresses) > 0 {
			r.Public = addresses
			switch {
			case !hidden:
				r.Status, r.Message = "pass", "CNAME target matches and resolves."
			case flattened:
				r.Status, r.Message = "pass", "Flattened CNAME resolves. The target is hidden."
			default:
				r.Status, r.Message = "unknown", "Addresses returned in place of the CNAME. Check zone-wide flattening."
			}
			return nil
		}
	}
	r.Message = "No public A or AAAA answer for the CNAME."
	return lookupErr
}

// Compare the same wire values as targeted DNS deletes, including MX priority.
func dnsCheckValue(kind string, record map[string]any) (string, error) {
	content, present := record["content"].(string)
	data, _ := mapValue(record["data"])
	switch kind {
	case "MX":
		target, value := dnsMXRecordContent(record, data)
		priority, err := strconv.ParseUint(value, 10, 16)
		if err != nil {
			return "", fmt.Errorf("invalid MX priority")
		}
		host, err := dnsDeletionTarget(target)
		return fmt.Sprintf("%d %s", priority, host), err
	case "CAA":
		if fields, ok := dnsCAAFieldsFromRecord(record); ok {
			return fields.content(), nil
		}
	case "SRV", "URI":
		priority := dnsRecordPriority(record, data)
		if value, ok := dnsDeletionServiceIdentity(kind, data, priority); ok {
			return value, nil
		}
		if _, err := dnsDeletionCanonicalContent(kind, content); err != nil && priority != "" {
			content = priority + " " + content
		}
	case "CNAME", "NS", "PTR":
		if content == "" {
			content, present = data["target"].(string)
		}
	}
	if !present || (content == "" && kind != "TXT") {
		return "", fmt.Errorf("record value unavailable")
	}
	return dnsDeletionCanonicalContent(kind, content)
}

// The existing CNAME display fallback discards lookup status and only asks
// for addresses. Here a resolver failure must stay distinct from no records.
func dnsCheckLookup(ctx context.Context, name, kind string, follow bool) ([]string, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	cmd := sanitizedCommandContext(ctx, "dig", "+time=3", "+tries=1", "+noall", "+comments", "+answer", "-q", name+".", "-t", kind)
	output, err := cmd.Output()
	if errors.Is(err, exec.ErrNotFound) {
		return nil, fmt.Errorf("install dig to check public DNS")
	}
	if err != nil {
		return nil, fmt.Errorf("dig failed for %s: %w", kind, err)
	}
	return parseDNSCheckAnswer(string(output), name, kind, follow)
}

var dnsCheckAnswerLine = regexp.MustCompile(`^(\S+)\s+[0-9]+\s+IN\s+(\S+)\s+(.+)$`)

func parseDNSCheckAnswer(output, name, kind string, follow bool) ([]string, error) {
	status := ""
	values := make(map[string][]string)
	aliases := make(map[string]string)
	for raw := range strings.SplitSeq(output, "\n") {
		line := strings.TrimSpace(raw)
		if strings.HasPrefix(line, ";; ->>HEADER<<-") {
			_, rest, _ := strings.Cut(line, "status: ")
			status, _, _ = strings.Cut(rest, ",")
		}
		if line == "" || strings.HasPrefix(line, ";") {
			continue
		}
		fields := dnsCheckAnswerLine.FindStringSubmatch(line)
		if fields == nil {
			return nil, fmt.Errorf("unrecognized dig response")
		}
		owner := normalizeDNSName(fields[1])
		if fields[2] == kind {
			value, err := dnsCheckValue(kind, map[string]any{"content": fields[3]})
			if err != nil {
				return nil, fmt.Errorf("invalid %s answer: %w", kind, err)
			}
			values[owner] = append(values[owner], value)
		} else if fields[2] == "CNAME" {
			aliases[owner] = normalizeDNSName(fields[3])
		}
	}
	switch status {
	case "NXDOMAIN":
		return []string{}, nil
	case "NOERROR":
	case "":
		return nil, fmt.Errorf("dig did not report a DNS status")
	default:
		return nil, fmt.Errorf("resolver returned %q", status)
	}
	for hops := 0; follow && aliases[name] != ""; hops++ {
		if hops >= dnsCNAMEMaxDepth {
			return nil, fmt.Errorf("public CNAME chain is too long or circular")
		}
		name = aliases[name]
	}
	if len(values[name]) == 0 {
		return []string{}, nil
	}
	slices.Sort(values[name])
	return slices.Compact(values[name]), nil
}
