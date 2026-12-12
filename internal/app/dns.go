package app

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
)

const (
	dnsCNAMEMaxDepth  = 16
	dnsRecordsPerPage = 100
	maxDNSRecordCount = 1000000
	maxDNSRecordPages = (maxDNSRecordCount + dnsRecordsPerPage - 1) / dnsRecordsPerPage
)

var (
	dnsRecordTypePattern = regexp.MustCompile(`^[A-Z][A-Z0-9]*$`)
	tunnelIDPattern      = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
)

type dnsWriteOptions struct {
	name            string
	recordType      string
	content         string
	priority        *int
	data            map[string]any
	rrset           bool
	force           bool
	dryRun          bool
	proxied         bool
	proxiedExplicit bool
	ttl             int
	ttlExplicit     bool
	comment         string
	commentExplicit bool
	requestedBy     *dnsAttributionIdentity
	tags            []string
	zone            string
}

type dnsAddressProxyImpact int

const (
	dnsAddressProxyNoImpact dnsAddressProxyImpact = iota
	dnsAddressProxyMixedIntent
	dnsAddressProxyEnablesOwner
	dnsAddressProxyDNSOnlyUnachievable
)

func (a *App) runDNS(args []string) error {
	if len(args) == 0 {
		io.WriteString(a.out, helpText(a.out, "dns"))
		return silentExit(1)
	}
	action := args[0]
	rest := args[1:]
	switch action {
	case "list", "search":
		return a.runDNSInventory(args)
	case "check":
		return a.runDNSCheck(rest)
	case "copy", "diff":
		return a.runDNSPortability(args)
	case "get":
		return a.runDNSGet(rest)
	case "backup":
		return a.runDNSBackup(rest)
	case "caa":
		return a.runDNSCAA(rest)
	case "spf":
		if len(rest) == 0 {
			io.WriteString(a.out, helpText(a.out, "dns spf"))
			return silentExit(1)
		}
		return a.runDNSSPF(rest)
	case "add", "set":
		return a.runDNSWrite(action, rest)
	case "update":
		return a.runDNSUpdate(rest)
	case "proxy":
		return a.runDNSProxy(rest)
	case "import":
		return a.runDNSImport(rest)
	case "delete", "del", "rm", "remove":
		return a.runDNSDelete(rest)
	default:
		io.WriteString(a.out, helpText(a.out, "dns"))
		return silentExit(1)
	}
}

func normalizeDNSName(value string) string {
	return strings.TrimSuffix(strings.ToLower(value), ".")
}

func normalizeDNSLookupName(value string) (string, error) {
	if !strings.Contains(value, "://") {
		return value, nil
	}
	parsed, err := url.Parse(value)
	if err != nil {
		return "", fmt.Errorf("parse URL %q: %w", value, err)
	}
	name := normalizeDNSName(parsed.Hostname())
	if name == "" {
		return "", fmt.Errorf("URL %q does not contain a hostname", value)
	}
	return name, nil
}

func canonicalDNSRecordContent(recordType, value string) string {
	switch recordType {
	case "A", "AAAA":
		if address, err := canonicalDNSAddress(recordType, value); err == nil {
			return address
		}
	case "CNAME":
		return normalizeDNSName(value)
	case "TXT":
		if logical, ok := parsePresentedDNSTXT(value); ok {
			return logical
		}
	}
	return value
}

func canonicalDNSAddress(recordType, value string) (string, error) {
	address, err := netip.ParseAddr(value)
	if err != nil || address.Zone() != "" || address.Is4() != (recordType == "A") {
		return "", fmt.Errorf("invalid %s address %q", recordType, value)
	}
	return address.String(), nil
}

// Cloudflare may present a long TXT value as adjacent quoted character
// strings. Compare their logical content without changing case or meaningful
// whitespace in the value itself.
func parsePresentedDNSTXT(value string) (string, bool) {
	value = strings.TrimSpace(value)
	if len(value) < 2 || value[0] != '"' {
		return "", false
	}
	var logical strings.Builder
	parsed := false
	for offset := 0; offset < len(value); {
		for offset < len(value) && (value[offset] == ' ' || value[offset] == '\t') {
			offset++
		}
		if offset == len(value) {
			break
		}
		if value[offset] != '"' {
			return "", false
		}
		parsed = true
		offset++
		closed := false
		for offset < len(value) {
			switch value[offset] {
			case '"':
				offset++
				closed = true
			case '\\':
				if offset+1 >= len(value) {
					return "", false
				}
				if offset+3 < len(value) && isDNSDecimal(value[offset+1]) && isDNSDecimal(value[offset+2]) && isDNSDecimal(value[offset+3]) {
					decoded := int(value[offset+1]-'0')*100 + int(value[offset+2]-'0')*10 + int(value[offset+3]-'0')
					if decoded > 255 {
						return "", false
					}
					logical.WriteByte(byte(decoded))
					offset += 4
				} else {
					logical.WriteByte(value[offset+1])
					offset += 2
				}
			default:
				logical.WriteByte(value[offset])
				offset++
			}
			if closed {
				break
			}
		}
		if !closed {
			return "", false
		}
		if offset < len(value) && value[offset] != ' ' && value[offset] != '\t' {
			return "", false
		}
	}
	return logical.String(), parsed
}

func isDNSDecimal(value byte) bool {
	return value >= '0' && value <= '9'
}

func dnsNameInZone(name, zone string) bool {
	name = normalizeDNSName(name)
	zone = normalizeDNSName(zone)
	return name != "" && zone != "" && (name == zone || strings.HasSuffix(name, "."+zone))
}

func (a *App) fetchDNSRecords(ctx context.Context, zoneID, name, recordType string) ([]map[string]any, error) {
	return a.fetchDNSRecordsWithNameFilter(ctx, zoneID, "name", name, recordType)
}

func (a *App) fetchDNSRecordsByExactName(ctx context.Context, zoneID, name, recordType string) ([]map[string]any, error) {
	return a.fetchDNSRecordsWithNameFilter(ctx, zoneID, "name.exact", name, recordType)
}

func (a *App) fetchDNSRecordsByNameSuffix(ctx context.Context, zoneID, suffix, recordType string) ([]map[string]any, error) {
	return a.fetchDNSRecordsWithNameFilter(ctx, zoneID, "name.endswith", suffix, recordType)
}

func (a *App) fetchDNSRecordsWithNameFilter(ctx context.Context, zoneID, filterName, filterValue, recordType string) ([]map[string]any, error) {
	var records []map[string]any
	seenIDs := make(map[string]bool)
	totalPages := 0
	expectedCount := -1
	for page := 1; ; page++ {
		endpoint := fmt.Sprintf("%s/zones/%s/dns_records?per_page=%d&page=%d", a.client.base, zoneID, dnsRecordsPerPage, page)
		if filterValue != "" {
			endpoint += "&" + filterName + "=" + encodeQueryComponent(filterValue)
		}
		if recordType != "" {
			endpoint += "&type=" + encodeQueryComponent(recordType)
		}
		envelope, err := a.client.requestJSON(ctx, http.MethodGet, endpoint, nil)
		if err != nil {
			return nil, err
		}
		items, err := envelopeResultArray(envelope)
		if err != nil {
			return nil, err
		}
		if len(items) > dnsRecordsPerPage {
			return nil, failf("Cloudflare returned more than the requested %d DNS records in one page.", dnsRecordsPerPage)
		}
		fetched := len(seenIDs) + len(items)
		totalPages, err = dnsRecordTotalPages(envelope, page, totalPages, fetched, len(items))
		if err != nil {
			return nil, err
		}
		info, _ := envelope["result_info"].(map[string]any)
		if count, ok := parseJSONNumber(info["total_count"]); ok {
			if count > maxDNSRecordCount || expectedCount >= 0 && expectedCount != int(count) {
				return nil, failf("Cloudflare returned an excessive or inconsistent DNS record count.")
			}
			expectedCount = int(count)
		}
		if expectedCount >= 0 && (fetched > expectedCount || (page == totalPages) != (fetched == expectedCount)) {
			return nil, failf("Cloudflare returned an incomplete DNS record listing.")
		}
		if fetched > maxDNSRecordCount {
			return nil, failf("DNS record result exceeds the supported safety limit of %d records.", maxDNSRecordCount)
		}
		for _, raw := range items {
			record, ok := raw.(map[string]any)
			if !ok {
				return nil, failf("Cloudflare returned a non-object DNS record.")
			}
			id, idOK := record["id"].(string)
			name, nameOK := record["name"].(string)
			typeName, typeOK := record["type"].(string)
			if !idOK || strings.TrimSpace(id) == "" || !nameOK || normalizeDNSName(name) == "" || !typeOK || strings.TrimSpace(typeName) == "" {
				return nil, failf("Cloudflare returned an incomplete DNS record.")
			}
			if seenIDs[id] {
				return nil, failf("Cloudflare repeated DNS record id %s across paginated results; refusing an unstable listing.", id)
			}
			seenIDs[id] = true
			if filterValue != "" {
				requestedName := normalizeDNSName(filterValue)
				recordName := normalizeDNSName(name)
				matches := recordName == requestedName
				if filterName == "name.endswith" {
					matches = dnsNameInZone(recordName, requestedName)
				}
				if !matches {
					continue
				}
			}
			if recordType != "" && !strings.EqualFold(typeName, recordType) {
				continue
			}
			records = append(records, record)
		}
		if page >= totalPages {
			return records, nil
		}
	}
}

func dnsRecordTotalPages(envelope map[string]any, page, previous, fetched, itemCount int) (int, error) {
	// Count every returned row, including those rejected by local filters.
	// Cloudflare can send total_count and per_page without total_pages.
	info, _ := envelope["result_info"].(map[string]any)
	if raw := info["count"]; raw != nil {
		if count, ok := parseJSONNumber(raw); !ok || count != float64(itemCount) {
			return 0, failf("Cloudflare returned an inconsistent DNS record page count.")
		}
	}
	if n, ok := parseJSONNumber(info["total_pages"]); ok && n >= 1 && n <= maxDNSRecordPages && n == float64(int(n)) {
		if itemCount == 0 && n > 1 {
			return 0, failf("Cloudflare returned an empty DNS record page before pagination completed.")
		}
		if previous != 0 && n != float64(previous) {
			return 0, failf("Cloudflare changed DNS record pagination metadata during the request.")
		}
	}
	pages, err := lookupPages(envelope, page, previous, fetched, itemCount, dnsRecordsPerPage)
	if err != nil || pages > maxDNSRecordPages {
		return 0, failf("Cloudflare returned invalid DNS record pagination metadata.")
	}
	return pages, nil
}

func dnsTags(record map[string]any) string {
	if tags, ok := record["tags"].([]string); ok {
		return strings.Join(tags, ",")
	}
	raw, ok := record["tags"].([]any)
	if !ok || len(raw) == 0 {
		return ""
	}
	values := make([]string, 0, len(raw))
	for _, item := range raw {
		values = append(values, stringValue(item))
	}
	return strings.Join(values, ",")
}

func dnsRecordPriority(record, data map[string]any) string {
	if priority := stringValue(data["priority"]); priority != "" {
		return priority
	}
	return stringValue(record["priority"])
}

func dnsMXRecordContent(record, data map[string]any) (target, priority string) {
	content, _ := record["content"].(string)
	target, _ = data["target"].(string)
	priority = dnsRecordPriority(record, data)
	if fields := strings.Fields(content); len(fields) == 2 {
		if _, err := strconv.ParseUint(fields[0], 10, 16); err == nil {
			content = fields[1]
			if priority == "" && (target == "" || normalizeDNSName(target) == normalizeDNSName(content)) {
				priority = fields[0]
			}
		}
	}
	if target == "" {
		target = content
	}
	return target, priority
}

func dnsRecordLine(prefix string, record map[string]any) string {
	line := ""
	if prefix != "" {
		line = prefix + " "
	}
	recordType, content := stringValue(record["type"]), stringValue(record["content"])
	priority := ""
	if strings.EqualFold(recordType, "MX") {
		data, _ := mapValue(record["data"])
		content, priority = dnsMXRecordContent(record, data)
	} else if data, ok := mapValue(record["data"]); ok && len(data) > 0 && content == "" {
		content = dnsDeletionRecordValue(record)
	}
	line += fmt.Sprintf("%s %s -> %s  id=%s  proxied=%s  ttl=%s",
		recordType, stringValue(record["name"]), content,
		stringValue(record["id"]), stringValue(record["proxied"]), stringValue(record["ttl"]))
	if priority != "" {
		line += "  priority=" + priority
	}
	if comment := stringValue(record["comment"]); comment != "" {
		line += "  comment=" + comment
	}
	if tags := dnsTags(record); tags != "" {
		line += "  tags=" + tags
	}
	return line
}

func printDNSRecords(writer io.Writer, records []map[string]any) {
	for _, record := range records {
		fmt.Fprintln(writer, dnsRecordLine("", record))
	}
}

func (a *App) runDNSGet(args []string) error {
	if len(args) == 0 {
		io.WriteString(a.out, helpText(a.out, "dns get"))
		return silentExit(1)
	}
	name, err := normalizeDNSLookupName(args[0])
	if err != nil {
		return failf("Invalid DNS lookup name: %v", err)
	}
	// An empty filter would list every record in the zone.
	if strings.TrimSpace(normalizeDNSName(name)) == "" || strings.HasPrefix(name, "-") || strings.ContainsAny(name, " \t\r\n") {
		return failf("Provide a valid DNS record name or URL before the options.")
	}
	args = args[1:]
	recordType := ""
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		recordType = strings.ToUpper(args[0])
		if !dnsRecordTypePattern.MatchString(recordType) {
			return failf("Invalid DNS record type %q.", recordType)
		}
		args = args[1:]
	}
	var zoneHint string
	resolveCNAMEs := true
	verbose := a.verbose != nil
	var unknown []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "--zone" || strings.HasPrefix(arg, "--zone="):
			if zoneHint != "" {
				return failf("--zone may only be specified once.")
			}
			zoneHint, err = requiredOptionValue(args, &i)
			if err != nil {
				return err
			}
		case arg == "--resolve":
			resolveCNAMEs = true
		case arg == "--no-resolve":
			resolveCNAMEs = false
		case isVerbose(arg):
			verbose = true
		default:
			unknown = append(unknown, arg)
		}
	}
	if len(unknown) > 0 {
		return failf("Unknown argument: %s", strings.Join(unknown, " "))
	}
	zone, err := a.resolveZone(a.ctx, name, zoneHint)
	if err != nil {
		return err
	}
	records, err := a.fetchDNSRecords(a.ctx, zone.ID, name, recordType)
	if err != nil {
		return err
	}
	if len(records) == 0 {
		if recordType != "" {
			return failf("No %s record(s) found for %s in zone %s.", recordType, name, zone.Name)
		}
		return failf("No records found for %s in zone %s.", name, zone.Name)
	}
	printDNSRecords(a.out, records)
	if resolveCNAMEs && recordsContainType(records, "CNAME") {
		return a.resolveDNSCNAMEs(records, zone, verbose)
	}
	return nil
}

func recordsContainType(records []map[string]any, recordType string) bool {
	for _, record := range records {
		if stringValue(record["type"]) == recordType {
			return true
		}
	}
	return false
}

type cnameTarget struct {
	name         string
	depth        int
	sourceZoneID string
}

func (a *App) resolveDNSCNAMEs(initial []map[string]any, source zoneRef, verbose bool) error {
	sourceZoneName := source.Name
	for _, record := range initial {
		if name := stringValue(record["zone_name"]); name != "" {
			sourceZoneName = name
			break
		}
	}
	sourceZoneName = normalizeDNSName(sourceZoneName)
	seen := make(map[string]bool)
	queue := make([]cnameTarget, 0)
	for _, record := range initial {
		if stringValue(record["type"]) != "CNAME" {
			continue
		}
		if name := normalizeDNSName(stringValue(record["name"])); name != "" {
			seen[name] = true
		}
		if target := normalizeDNSName(stringValue(record["content"])); target != "" {
			queue = append(queue, cnameTarget{name: target, depth: 1, sourceZoneID: source.ID})
		}
	}

	var zones []zoneRef
	zonesLoaded := false
	for len(queue) > 0 {
		item := queue[0]
		queue = queue[1:]
		if seen[item.name] {
			fmt.Fprintf(a.err, "CNAME resolution stopped at %s: loop detected.\n", item.name)
			continue
		}
		if item.depth > dnsCNAMEMaxDepth {
			fmt.Fprintf(a.err, "CNAME resolution stopped at %s after %d hops.\n", item.name, dnsCNAMEMaxDepth)
			continue
		}
		seen[item.name] = true

		targetZone := zoneRef{}
		if !isHexID(sourceZoneName) && dnsNameInZone(item.name, sourceZoneName) {
			targetZone = zoneRef{ID: source.ID, Name: sourceZoneName}
		} else {
			if !zonesLoaded {
				var err error
				zones, err = a.dnsZoneCandidates(a.ctx, "")
				if err != nil {
					zones = nil
				}
				zonesLoaded = true
			}
			// No unique accessible zone means we should use public DNS.
			targetZone, _ = dnsZoneForName(item.name, zones)
		}

		var resolution []map[string]any
		if targetZone.ID != "" {
			records, err := a.fetchDNSRecords(a.ctx, targetZone.ID, item.name, "")
			if err == nil {
				for _, record := range records {
					switch stringValue(record["type"]) {
					case "A", "AAAA", "CNAME":
						resolution = append(resolution, record)
					}
				}
			} else {
				a.debugf("unable to read CNAME target %s from Cloudflare zone %s; using DNS", item.name, targetZone.ID)
			}
		}
		if len(resolution) > 0 {
			if verbose {
				fmt.Fprintf(a.out, "\nResolved %s via Cloudflare API (zone %s):\n", item.name, targetZone.Name)
			}
			printDNSRecords(a.out, resolution)
			for _, record := range resolution {
				if stringValue(record["type"]) == "CNAME" {
					if target := normalizeDNSName(stringValue(record["content"])); target != "" {
						queue = append(queue, cnameTarget{name: target, depth: item.depth + 1, sourceZoneID: targetZone.ID})
					}
				}
			}
			continue
		}

		publicRecords, status := a.lookupDNSRecords(item.name)
		if status == 0 {
			if verbose {
				fmt.Fprintf(a.out, "\nResolved %s via system DNS:\n", item.name)
			}
			publicRecords = a.annotateTunnelDNS(publicRecords, item.name, item.sourceZoneID)
			for _, line := range publicRecords {
				fmt.Fprintln(a.out, line)
			}
		} else if status == 127 {
			fmt.Fprintf(a.err, "Could not resolve CNAME target %s: install dig or host, or use --no-resolve.\n", item.name)
		} else {
			fmt.Fprintf(a.err, "Could not resolve CNAME target %s through accessible Cloudflare zones or system DNS.\n", item.name)
		}
	}
	return nil
}

func (a *App) lookupDNSRecords(name string) ([]string, int) {
	dig, err := exec.LookPath("dig")
	if err == nil {
		return a.lookupDNSWithDig(dig, name)
	}
	host, err := exec.LookPath("host")
	if err == nil {
		return a.lookupDNSWithHost(host, name)
	}
	getent, err := exec.LookPath("getent")
	if err == nil {
		return a.lookupDNSWithGetent(getent, name)
	}
	return nil, 127
}

func (a *App) lookupDNSWithDig(dig, name string) ([]string, int) {
	seen := make(map[string]bool)
	var lines []string
	for _, queryType := range []string{"A", "AAAA"} {
		command := sanitizedCommandContext(a.ctx, dig, "+time=3", "+tries=1", "+noall", "+answer", name, queryType)
		var stdout bytes.Buffer
		command.Stdout = &stdout
		command.Stderr = io.Discard
		_ = command.Run()
		for _, rawLine := range strings.Split(stdout.String(), "\n") {
			fields := strings.Fields(rawLine)
			if len(fields) < 5 || (fields[3] != "A" && fields[3] != "AAAA" && fields[3] != "CNAME") {
				continue
			}
			recordName := strings.TrimSuffix(fields[0], ".")
			content := strings.TrimSuffix(fields[4], ".")
			key := fields[3] + "\t" + recordName + "\t" + content
			if seen[key] {
				continue
			}
			seen[key] = true
			lines = append(lines, fmt.Sprintf("%s %s -> %s  source=dns  ttl=%s", fields[3], recordName, content, fields[1]))
		}
	}
	if len(lines) == 0 {
		return nil, 1
	}
	return lines, 0
}

func (a *App) lookupDNSWithHost(host, name string) ([]string, int) {
	command := sanitizedCommandContext(a.ctx, host, name)
	var stdout bytes.Buffer
	command.Stdout = &stdout
	command.Stderr = io.Discard
	_ = command.Run()
	seen := make(map[string]bool)
	var lines []string
	for _, rawLine := range strings.Split(stdout.String(), "\n") {
		fields := strings.Fields(rawLine)
		var recordType, recordName, content string
		switch {
		case len(fields) >= 6 && fields[1] == "is" && fields[2] == "an" && fields[3] == "alias" && fields[4] == "for":
			recordType, recordName, content = "CNAME", fields[0], fields[5]
		case len(fields) >= 4 && fields[1] == "has" && fields[2] == "address":
			recordType, recordName, content = "A", fields[0], fields[3]
		case len(fields) >= 5 && fields[1] == "has" && fields[2] == "IPv6" && fields[3] == "address":
			recordType, recordName, content = "AAAA", fields[0], fields[4]
		default:
			continue
		}
		recordName = strings.TrimSuffix(recordName, ".")
		content = strings.TrimSuffix(content, ".")
		key := recordType + "\t" + recordName + "\t" + content
		if seen[key] {
			continue
		}
		seen[key] = true
		lines = append(lines, fmt.Sprintf("%s %s -> %s  source=dns", recordType, recordName, content))
	}
	if len(lines) == 0 {
		return nil, 1
	}
	return lines, 0
}

func (a *App) lookupDNSWithGetent(getent, name string) ([]string, int) {
	command := sanitizedCommandContext(a.ctx, getent, "ahosts", name)
	var stdout bytes.Buffer
	command.Stdout = &stdout
	command.Stderr = io.Discard
	_ = command.Run()
	seen := make(map[string]bool)
	var lines []string
	for _, rawLine := range strings.Split(stdout.String(), "\n") {
		fields := strings.Fields(rawLine)
		if len(fields) == 0 || fields[0] == "" {
			continue
		}
		recordType := "A"
		if strings.Contains(fields[0], ":") {
			recordType = "AAAA"
		}
		key := recordType + "\t" + fields[0]
		if seen[key] {
			continue
		}
		seen[key] = true
		lines = append(lines, fmt.Sprintf("%s %s -> %s  source=dns", recordType, name, fields[0]))
	}
	if len(lines) == 0 {
		return nil, 1
	}
	return lines, 0
}

func tunnelIDFromHostname(hostname string) (string, bool) {
	hostname = normalizeDNSName(hostname)
	const suffix = ".cfargotunnel.com"
	if !strings.HasSuffix(hostname, suffix) {
		return "", false
	}
	label := strings.TrimSuffix(hostname, suffix)
	if strings.Contains(label, ".") || !tunnelIDPattern.MatchString(label) {
		return "", false
	}
	return label, true
}

func (a *App) annotateTunnelDNS(records []string, target, sourceZoneID string) []string {
	tunnelID, ok := tunnelIDFromHostname(target)
	if !ok {
		return records
	}
	hasAAAA := false
	for _, line := range records {
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[0] == "AAAA" && strings.EqualFold(fields[1], target) {
			hasAAAA = true
			break
		}
	}
	if !hasAAAA {
		return records
	}
	annotation, ok := a.tunnelAnnotation(sourceZoneID, tunnelID)
	if !ok || annotation == "" {
		a.debugf("unable to read Cloudflare Tunnel %s for DNS annotation", tunnelID)
		return records
	}
	result := append([]string(nil), records...)
	for index, line := range result {
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[0] == "AAAA" && strings.EqualFold(fields[1], target) {
			result[index] = line + "  " + annotation
		}
	}
	return result
}

func (a *App) tunnelAnnotation(zoneID, tunnelID string) (string, bool) {
	accountID, accountName := "", ""
	zoneEnvelope, err := a.client.requestJSON(a.ctx, http.MethodGet, a.client.base+"/zones/"+zoneID, nil)
	if err == nil {
		if zone, mapErr := envelopeResultMap(zoneEnvelope); mapErr == nil {
			if account, ok := zone["account"].(map[string]any); ok {
				accountID = stringValue(account["id"])
				accountName = stringValue(account["name"])
			}
		}
	}
	if !isHexID(accountID) {
		if configured := a.env.Get("CF_ACCOUNT_ID"); isHexID(configured) {
			accountID = strings.ToLower(configured)
			accountName = a.cachedAccountName(accountID)
		}
	}
	if !isHexID(accountID) {
		return "", false
	}
	endpoint := fmt.Sprintf("%s/accounts/%s/cfd_tunnel/%s", a.client.base, accountID, tunnelID)
	envelope, err := a.client.requestJSON(a.ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return "", false
	}
	tunnel, err := envelopeResultMap(envelope)
	if err != nil {
		return "", false
	}
	clean := func(value string) string {
		return strings.NewReplacer("\r", " ", "\n", " ", "\t", " ").Replace(value)
	}
	var values []string
	if value := stringValue(tunnel["name"]); value != "" {
		values = append(values, "tunnel_name="+clean(value))
	}
	if value := stringValue(tunnel["status"]); value != "" {
		values = append(values, "tunnel_status="+clean(value))
	}
	if value := stringValue(tunnel["config_src"]); value != "" {
		values = append(values, "tunnel_config="+clean(value))
	}
	if accountName != "" {
		values = append(values, "account="+clean(accountName))
	}
	return strings.Join(values, "  "), true
}

func parseDNSBool(value string) (bool, error) {
	switch value {
	case "true", "TRUE", "yes", "YES", "1":
		return true, nil
	case "false", "FALSE", "no", "NO", "0":
		return false, nil
	default:
		return false, failf("Expected boolean true or false (got: %s)", value)
	}
}

func parseDNSTTL(value string) (int, error) {
	if value == "auto" {
		return 1, nil
	}
	if value == "" {
		return 0, failf("--ttl must be 'auto' or an integer number of seconds.")
	}
	for _, char := range value {
		if char < '0' || char > '9' {
			return 0, failf("--ttl must be 'auto' or an integer number of seconds.")
		}
	}
	var ttl int
	if _, err := fmt.Sscanf(value, "%d", &ttl); err != nil {
		return 0, failf("--ttl must be 'auto' or an integer number of seconds.")
	}
	return ttl, nil
}

func dnsTypeSupportsProxy(recordType string) bool {
	return recordType == "A" || recordType == "AAAA" || recordType == "CNAME"
}

func dnsNameDefaultsDNSOnly(name string) bool {
	labels := strings.Split(normalizeDNSName(name), ".")
	for _, label := range labels {
		switch label {
		case "_acme-challenge", "_dmarc", "_domainkey":
			return true
		}
	}
	if len(labels) == 0 {
		return false
	}
	switch labels[0] {
	case "mail", "smtp", "imap", "pop", "pop3", "autodiscover", "autoconfig":
		return true
	default:
		return false
	}
}

func dnsRecordDefaultsDNSOnly(name, recordType, content string) bool {
	if dnsNameDefaultsDNSOnly(name) {
		return true
	}
	return strings.EqualFold(recordType, "CNAME") && normalizeDNSName(content) == "view.ceros.com"
}

func dnsWriteOptionTakesValue(option string) bool {
	switch option {
	case "--proxied", "--ttl", "--comment", "--requested-by", "--tag", "--tags", "--zone":
		return true
	default:
		return false
	}
}

func (a *App) parseDNSWrite(args []string) (dnsWriteOptions, error) {
	options := dnsWriteOptions{proxied: true, ttl: 1}
	normalizedArgs, err := normalizeDNSCAAWriteArguments(args)
	if err != nil {
		return options, failf("Invalid CAA record: %v", err)
	}
	args = normalizedArgs
	if len(args) < 3 {
		return options, failf("Usage: cf dns <add|set> <fqdn> [[<ttl>] IN] <type> <content> [options]")
	}
	inlineTTL := ""
	options.name, args = args[0], args[1:]
	if allDigits(args[0]) && strings.EqualFold(args[1], "IN") {
		inlineTTL, args = args[0], args[1:]
	}
	if strings.EqualFold(args[0], "IN") {
		args = args[1:]
		if len(args) < 2 {
			return options, failf("Expected a DNS record type and content after IN.")
		}
	}
	options.recordType, options.content, args = args[0], args[1], args[2:]
	if strings.HasPrefix(options.content, "-") {
		return options, failf("Missing DNS record content before options. Enclose literal TXT strings starting with a dash in DNS double quotes.")
	}
	if strings.EqualFold(options.recordType, "MX") {
		if len(args) == 0 || strings.HasPrefix(args[0], "-") {
			return options, failf("MX requires a priority and mail server (for example, MX 0 mx.example.net).")
		}
		tokens := []dnsBindToken{{raw: options.content}, {raw: args[0]}}
		content, _, priority, _, parseErr := normalizeDNSBindRData("MX", tokens, ".")
		if parseErr != nil {
			return options, failf("Invalid MX record: %v", parseErr)
		}
		if content == "@" {
			return options, failf("Use the full MX mail server hostname instead of @. Only an explicit MX 0 . specifies a null MX.")
		}
		options.content, options.priority = content, priority
		args = args[1:]
	}
	var unknown []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch arg {
		case "--dry-run":
			options.dryRun = true
			continue
		case "--rrset":
			options.rrset = true
			continue
		case "--force":
			options.force = true
			continue
		}
		flag, _, _ := strings.Cut(arg, "=")
		if !dnsWriteOptionTakesValue(flag) {
			unknown = append(unknown, arg)
			continue
		}
		value, err := requiredOptionValue(args, &i)
		if err != nil {
			return options, err
		}
		switch flag {
		case "--proxied":
			options.proxied, err = parseDNSBool(value)
			if err != nil {
				return options, err
			}
			options.proxiedExplicit = true
		case "--ttl":
			options.ttl, err = parseDNSTTL(value)
			if err != nil {
				return options, err
			}
			options.ttlExplicit = true
		case "--comment":
			options.comment, options.commentExplicit = value, true
		case "--requested-by":
			if options.requestedBy != nil {
				return options, failf("--requested-by may only be specified once.")
			}
			requestedBy, err := parseDNSAttributionIdentity(value)
			if err != nil {
				return options, failf("--requested-by must use Full Name <email> format: %v", err)
			}
			options.requestedBy = &requestedBy
		case "--tag":
			options.tags = append(options.tags, value)
		case "--tags":
			for _, tag := range strings.Split(value, ",") {
				if tag != "" {
					options.tags = append(options.tags, tag)
				}
			}
		case "--zone":
			if options.zone != "" {
				return options, failf("--zone may only be specified once.")
			}
			options.zone = value
		}
	}
	if len(unknown) > 0 {
		return options, failf("Unknown argument: %s", strings.Join(unknown, " "))
	}
	if options.rrset && options.force {
		return options, failf("Use either --rrset or --force, not both.")
	}
	if inlineTTL != "" && !options.ttlExplicit {
		ttl, err := parseDNSTTL(inlineTTL)
		if err != nil {
			return options, err
		}
		options.ttl = ttl
	}
	options.name = normalizeDNSName(options.name)
	options.recordType = strings.ToUpper(options.recordType)
	if options.name == "" || strings.HasPrefix(options.name, "-") || strings.ContainsAny(options.name, " \t\r\n") {
		return options, failf("Provide a valid DNS record name before the options.")
	}
	if !dnsRecordTypePattern.MatchString(options.recordType) {
		return options, failf("Invalid DNS record type '%s'.", options.recordType)
	}
	if strings.TrimSpace(options.content) == "" {
		return options, failf("DNS record content cannot be empty.")
	}
	if options.commentExplicit {
		if err := validateDNSComment(options.comment); err != nil {
			return options, err
		}
	}
	if dnsIsAddressType(options.recordType) {
		options.content, err = canonicalDNSAddress(options.recordType, options.content)
		if err != nil {
			return options, err
		}
	}
	if options.recordType == "CNAME" {
		options.content = normalizeDNSName(options.content)
		if err := validateDNSBindResolvedName(options.content); err != nil {
			return options, failf("Invalid CNAME target: %v", err)
		}
	}
	if options.recordType == "CAA" {
		fields, err := parseDNSCAAContent(options.content)
		if err != nil {
			return options, failf("Invalid CAA record content: %v", err)
		}
		options.content = fields.content()
		options.data = fields.data()
	}
	if !dnsTypeSupportsProxy(options.recordType) {
		if options.proxiedExplicit && options.proxied {
			return options, failf("DNS record type %s cannot be proxied by Cloudflare; use --proxied false.", options.recordType)
		}
		options.proxied = false
	} else if !options.proxiedExplicit && dnsRecordDefaultsDNSOnly(options.name, options.recordType, options.content) {
		options.proxied = false
	}
	return options, nil
}

func allDigits(value string) bool {
	if value == "" {
		return false
	}
	for _, char := range value {
		if char < '0' || char > '9' {
			return false
		}
	}
	return true
}

func dnsPayload(options dnsWriteOptions) map[string]any {
	payload := map[string]any{
		"type": options.recordType, "name": options.name, "content": options.content,
		"proxied": options.proxied, "ttl": options.ttl,
	}
	if options.priority != nil {
		payload["priority"] = *options.priority
	}
	if len(options.data) > 0 {
		delete(payload, "content")
		data := make(map[string]any, len(options.data))
		for key, value := range options.data {
			data[key] = value
		}
		payload["data"] = data
	}
	if options.comment != "" {
		payload["comment"] = options.comment
	}
	if len(options.tags) > 0 {
		payload["tags"] = options.tags
	}
	return payload
}

func (a *App) writeDNSRecord(method, endpoint, outputPrefix string, options dnsWriteOptions) (map[string]any, error) {
	envelope, err := a.client.requestJSON(a.ctx, method, endpoint, dnsPayload(options))
	if err != nil {
		return nil, err
	}
	record, err := envelopeResultMap(envelope)
	if err != nil {
		return nil, err
	}
	a.println("%s", dnsRecordLine(outputPrefix, record))
	return record, nil
}

func matchingDNSRRSet(records []map[string]any, name, recordType string) []map[string]any {
	matching := make([]map[string]any, 0, len(records))
	for _, record := range records {
		if normalizeDNSName(stringValue(record["name"])) != name {
			continue
		}
		if !strings.EqualFold(stringValue(record["type"]), recordType) {
			continue
		}
		matching = append(matching, record)
	}
	return matching
}

func matchingDNSNameRecords(records []map[string]any, name string) []map[string]any {
	matching := make([]map[string]any, 0, len(records))
	for _, record := range records {
		if normalizeDNSName(stringValue(record["name"])) == name {
			matching = append(matching, record)
		}
	}
	return matching
}

func dnsIsAddressType(recordType string) bool {
	recordType = strings.ToUpper(recordType)
	return recordType == "A" || recordType == "AAAA"
}

func matchingDNSAddressRecords(records []map[string]any, name string) []map[string]any {
	matching := make([]map[string]any, 0, len(records))
	for _, record := range matchingDNSNameRecords(records, name) {
		if dnsIsAddressType(stringValue(record["type"])) {
			matching = append(matching, record)
		}
	}
	return matching
}

func dnsRecordIsProxied(record map[string]any) bool {
	proxied, _ := record["proxied"].(bool)
	return proxied
}

func dnsAddressGroupIsEffectivelyProxied(records []map[string]any) bool {
	for _, record := range records {
		if dnsRecordIsProxied(record) {
			return true
		}
	}
	return false
}

// evaluateDNSAddressProxyImpact models Cloudflare's owner-wide A/AAAA proxy
// behavior. Cloudflare treats every address record at an owner as proxied when
// any one of them is proxied, even though each record retains its stored flag.
func evaluateDNSAddressProxyImpact(existing []map[string]any, proposed []bool) dnsAddressProxyImpact {
	if len(proposed) == 0 {
		return dnsAddressProxyNoImpact
	}
	wantsProxied := proposed[0]
	for _, proxied := range proposed[1:] {
		if proxied != wantsProxied {
			return dnsAddressProxyMixedIntent
		}
	}
	if len(existing) == 0 {
		return dnsAddressProxyNoImpact
	}
	existingProxied := dnsAddressGroupIsEffectivelyProxied(existing)
	if wantsProxied && !existingProxied {
		return dnsAddressProxyEnablesOwner
	}
	if !wantsProxied && existingProxied {
		return dnsAddressProxyDNSOnlyUnachievable
	}
	return dnsAddressProxyNoImpact
}

func duplicateDNSRecord(records []map[string]any, options dnsWriteOptions) map[string]any {
	if options.recordType == "MX" && options.priority != nil {
		for _, record := range records {
			data, _ := mapValue(record["data"])
			mailServer, priority := dnsMXRecordContent(record, data)
			preference, err := strconv.ParseUint(priority, 10, 16)
			if err == nil && int(preference) == *options.priority && mailServer != "" &&
				normalizeDNSName(mailServer) == normalizeDNSName(options.content) {
				return record
			}
		}
		return nil
	}
	if options.recordType == "CAA" {
		wanted, err := parseDNSCAAContent(options.content)
		if err == nil {
			for _, record := range records {
				if existing, ok := dnsCAAFieldsFromRecord(record); ok && existing.equal(wanted) {
					return record
				}
			}
			return nil
		}
	}
	wanted := canonicalDNSRecordContent(options.recordType, options.content)
	for _, record := range records {
		if canonicalDNSRecordContent(options.recordType, stringValue(record["content"])) == wanted {
			return record
		}
	}
	return nil
}

func dnsTypeAllowsDistinctAdd(recordType string) bool {
	return recordType == "TXT" || recordType == "CAA"
}

func conflictingDNSCNAMERecord(records []map[string]any, proposedType string) map[string]any {
	for _, record := range records {
		existingType := strings.ToUpper(stringValue(record["type"]))
		if proposedType == "CNAME" && (existingType == "A" || existingType == "AAAA" || existingType == "CNAME") {
			return record
		}
		if (proposedType == "A" || proposedType == "AAAA") && existingType == "CNAME" {
			return record
		}
	}
	return nil
}

func dnsDuplicateDescription(record map[string]any) string {
	description := fmt.Sprintf("%s %s -> %s", stringValue(record["type"]), normalizeDNSName(stringValue(record["name"])), stringValue(record["content"]))
	if id := stringValue(record["id"]); id != "" {
		description += "  id=" + id
	}
	return description
}

func (a *App) confirmDNSRRSetAdd(options dnsWriteOptions) (bool, error) {
	content := options.content
	if options.priority != nil {
		content += fmt.Sprintf("  priority=%d", *options.priority)
	}
	fmt.Fprintf(a.err, "Add %s %s -> %s as another RRset member? [y/N] ", options.recordType, options.name, content)
	answer, err := bufio.NewReader(a.in).ReadString('\n')
	if err != nil {
		fmt.Fprintln(a.err)
		return false, failf("Confirmation input is unavailable; rerun with --rrset or --force for non-interactive use.")
	}
	answer = strings.TrimSuffix(strings.TrimSuffix(answer, "\n"), "\r")
	switch answer {
	case "y", "Y", "yes", "Yes", "YES":
		return true, nil
	default:
		return false, nil
	}
}

func (a *App) confirmDNSAddressProxyAdd(zone zoneRef, options dnsWriteOptions, existing []map[string]any, impact dnsAddressProxyImpact) (bool, error) {
	fmt.Fprintf(a.err, "Existing A/AAAA records for %s in zone %s:\n", options.name, zone.Name)
	printDNSRecords(a.err, existing)
	switch impact {
	case dnsAddressProxyEnablesOwner:
		fmt.Fprintf(a.err, "Cloudflare treats all A and AAAA records at one name as proxied when any member is proxied. Adding this proxied %s record will make the whole address group effectively proxied.\n", options.recordType)
		fmt.Fprintf(a.err, "Add %s %s -> %s and proxy the whole address group? [y/N] ", options.recordType, options.name, options.content)
	case dnsAddressProxyDNSOnlyUnachievable:
		fmt.Fprintln(a.err, "Cloudflare already treats this whole A/AAAA group as proxied, so the requested DNS-only state cannot be honored.")
		fmt.Fprintf(a.err, "Add %s %s -> %s as proxied instead? [y/N] ", options.recordType, options.name, options.content)
	default:
		return false, failf("Internal DNS proxy-impact confirmation error.")
	}
	answer, err := bufio.NewReader(a.in).ReadString('\n')
	if err != nil {
		fmt.Fprintln(a.err)
		return false, failf("Confirmation input is unavailable; rerun with --rrset or --force for non-interactive use.")
	}
	switch strings.ToLower(strings.TrimSpace(answer)) {
	case "y", "yes":
		return true, nil
	default:
		return false, nil
	}
}

func (a *App) runDNSAdd(zone zoneRef, collection string, options dnsWriteOptions) error {
	nameRecords, err := a.fetchDNSRecords(a.ctx, zone.ID, options.name, "")
	if err != nil {
		return err
	}
	nameRecords = matchingDNSNameRecords(nameRecords, options.name)
	records := matchingDNSRRSet(nameRecords, options.name, options.recordType)
	if duplicate := duplicateDNSRecord(records, options); duplicate != nil {
		description := dnsDuplicateDescription(duplicate)
		if options.force {
			fmt.Fprintf(a.err, "Warning: duplicate DNS record already exists; skipped: %s\n", description)
			return nil
		}
		return failf("Duplicate DNS record already exists; no record was created: %s", description)
	}
	if conflict := conflictingDNSCNAMERecord(nameRecords, options.recordType); conflict != nil {
		return failf("Cannot create %s record at %s because this incompatible record already exists: %s", options.recordType, options.name, dnsDuplicateDescription(conflict))
	}
	if err := validateDNSAddition(options, records); err != nil {
		return err
	}
	proxyImpactConfirmed := false
	if dnsIsAddressType(options.recordType) {
		addressRecords := matchingDNSAddressRecords(nameRecords, options.name)
		impact := evaluateDNSAddressProxyImpact(addressRecords, []bool{options.proxied})
		switch impact {
		case dnsAddressProxyEnablesOwner:
			switch {
			case options.rrset:
				return failf("Cannot add the proxied %s record with --rrset: Cloudflare would make every existing A/AAAA record at %s effectively proxied. Use interactive mode to confirm the owner-wide effect, or --force to warn and proceed.", options.recordType, options.name)
			case options.force || options.dryRun:
				fmt.Fprintf(a.err, "Warning: adding this proxied %s record makes every A/AAAA record at %s effectively proxied; existing stored proxy flags will not be changed.\n", options.recordType, options.name)
			default:
				confirmed, err := a.confirmDNSAddressProxyAdd(zone, options, addressRecords, impact)
				if err != nil {
					return err
				}
				if !confirmed {
					return plainExitf(1, "Cancelled.")
				}
				proxyImpactConfirmed = true
			}
		case dnsAddressProxyDNSOnlyUnachievable:
			switch {
			case options.rrset:
				return failf("Cannot add the DNS-only %s record with --rrset: an existing proxied A/AAAA record at %s means Cloudflare would treat it as proxied.", options.recordType, options.name)
			case options.force:
				fmt.Fprintf(a.err, "Warning: DNS-only %s record skipped because an existing proxied A/AAAA record makes the requested DNS-only state at %s unachievable.\n", options.recordType, options.name)
				return nil
			case options.dryRun:
				return failf("Cannot add a DNS-only %s record at %s while another A/AAAA record is proxied. Preview with --proxied true to add it as proxied.", options.recordType, options.name)
			default:
				confirmed, err := a.confirmDNSAddressProxyAdd(zone, options, addressRecords, impact)
				if err != nil {
					return err
				}
				if !confirmed {
					return plainExitf(1, "Cancelled.")
				}
				options.proxied = true
				proxyImpactConfirmed = true
			}
		}
	}
	if len(records) > 0 && !dnsTypeAllowsDistinctAdd(options.recordType) && !options.rrset && !options.force && !options.dryRun && !proxyImpactConfirmed {
		fmt.Fprintf(a.err, "Existing %s RRset for %s in zone %s:\n", options.recordType, options.name, zone.Name)
		printDNSRecords(a.err, records)
		confirmed, err := a.confirmDNSRRSetAdd(options)
		if err != nil {
			return err
		}
		if !confirmed {
			return plainExitf(1, "Cancelled.")
		}
	}
	return a.createDNSRecord(zone, collection, options)
}

func (a *App) createDNSRecord(zone zoneRef, collection string, options dnsWriteOptions) error {
	if err := a.prepareDNSCreateAttribution(zone, &options); err != nil {
		return err
	}
	if options.dryRun {
		return a.previewDNSWrite("create", zone, options, nil, nil)
	}
	_, err := a.writeDNSRecord(http.MethodPost, collection, "created", options)
	if err != nil && options.force {
		current, readErr := a.fetchDNSRecords(a.ctx, zone.ID, options.name, "")
		if readErr == nil {
			current = matchingDNSNameRecords(current, options.name)
			if duplicate := duplicateDNSRecord(matchingDNSRRSet(current, options.name, options.recordType), options); duplicate != nil {
				if dnsIsAddressType(options.recordType) {
					effectiveProxied := dnsAddressGroupIsEffectivelyProxied(matchingDNSAddressRecords(current, options.name))
					if effectiveProxied != options.proxied {
						fmt.Fprintf(a.err, "Warning: duplicate DNS record appeared after the create returned an error, but its owner-wide proxy state does not match the request; skipped: %s\n", dnsDuplicateDescription(duplicate))
						return nil
					}
				}
				if !dnsCreateMetadataMatches(duplicate, options) {
					fmt.Fprintf(a.err, "Warning: duplicate DNS record appeared after the create returned an error, but its proxy status, TTL, comment, or tags do not match the request; skipped: %s\n", dnsDuplicateDescription(duplicate))
					return nil
				}
				fmt.Fprintf(a.err, "Warning: DNS record exists after the create returned an error; treating the desired state as satisfied: %s\n", dnsDuplicateDescription(duplicate))
				return nil
			}
		}
	}
	return err
}

func (a *App) runDNSWrite(action string, args []string) error {
	dummy := len(args) >= 2 && strings.EqualFold(args[1], "DUMMY")
	if dummy {
		args = append([]string{args[0], "A", "192.0.2.1"}, args[2:]...)
	}
	options, err := a.parseDNSWrite(args)
	if err != nil {
		return err
	}
	if action != "add" && (options.rrset || options.force) {
		return failf("--rrset and --force are only supported by cf dns add.")
	}
	if action != "add" && options.requestedBy != nil {
		return failf("--requested-by is only supported by cf dns add, cf dns import and cf dns update. Use cf dns update to edit an existing record.")
	}
	zone, err := a.resolveZone(a.ctx, options.name, options.zone)
	if err != nil {
		return err
	}
	collection := fmt.Sprintf("%s/zones/%s/dns_records", a.client.base, zone.ID)
	if action == "add" {
		return a.runDNSAdd(zone, collection, options)
	}
	if dummy {
		return a.runDNSSetDummy(zone, collection, options)
	}
	filterType := options.recordType
	if dnsTypeSupportsProxy(options.recordType) {
		// An address change can affect both families, and an existing CNAME
		// conflicts with either family at this owner.
		filterType = ""
	}
	ownerRecords, err := a.fetchDNSRecords(a.ctx, zone.ID, options.name, filterType)
	if err != nil {
		return err
	}
	if err := a.validateDNSReplacement(zone, options, ownerRecords); err != nil {
		return err
	}
	records := matchingDNSRRSet(ownerRecords, options.name, options.recordType)
	if len(records) == 0 {
		return a.createDNSRecord(zone, collection, options)
	}
	keep := records[0]
	if options.recordType == "MX" {
		// Reuse an existing equivalent MX record to avoid a duplicate on update.
		if existing := duplicateDNSRecord(records, options); existing != nil {
			keep = existing
		}
	}
	if err := a.prepareDNSUpdateAttribution(zone, &options, keep); err != nil {
		return err
	}
	if len(records) > 1 {
		return a.replaceDNSRecordSet(zone, collection, options, records, keep)
	}
	if options.dryRun {
		return a.previewDNSWrite("update", zone, options, keep, nil)
	}
	keepID := stringValue(keep["id"])
	_, err = a.writeDNSRecord(http.MethodPut, collection+"/"+keepID, "updated", options)
	return err
}

func (a *App) deleteDNSRecord(zoneID, recordID string) error {
	_, err := a.client.requestJSON(a.ctx, http.MethodDelete,
		fmt.Sprintf("%s/zones/%s/dns_records/%s", a.client.base, zoneID, recordID), nil)
	return err
}

type dnsDeletion struct {
	zoneID string
	record map[string]any
}

func dnsDeletionHasRepeatedRRSet(planned []dnsDeletion) bool {
	type rrset struct {
		zoneID     string
		owner      string
		recordType string
	}
	seen := make(map[rrset]bool)
	for _, item := range planned {
		key := rrset{
			zoneID:     item.zoneID,
			owner:      normalizeDNSName(stringValue(item.record["name"])),
			recordType: strings.ToUpper(stringValue(item.record["type"])),
		}
		if seen[key] {
			return true
		}
		seen[key] = true
	}
	return false
}

func (a *App) runDNSDelete(args []string) error {
	return a.runDNSDeleteMatching(args, true)
}

func (a *App) runDNSDeleteMatching(args []string, allowPicker bool) error {
	if len(args) == 0 {
		return failf("Usage: cf dns delete <fqdn> [<fqdn> ...] [<type>] [--zone <zone>] [--include-subdomains] [--yes|--force|-f] [--dry-run]")
	}
	if caaArgs, ok := normalizeDNSCAABindDeleteArguments(args); ok {
		return a.runDNSCAADelete(caaArgs)
	}
	var names []string
	for len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		// A quoted empty shell variable must not turn a typed deletion into
		// an untyped one. Validate before peeling off the optional type.
		if strings.TrimSpace(normalizeDNSName(args[0])) == "" {
			return failf("DNS record name or type cannot be empty.")
		}
		names = append(names, args[0])
		args = args[1:]
	}
	recordType := ""
	if len(names) > 1 && !strings.Contains(names[len(names)-1], ".") {
		recordType = strings.ToUpper(names[len(names)-1])
		if !dnsRecordTypePattern.MatchString(recordType) {
			return failf("Invalid DNS record type %q.", recordType)
		}
		names = names[:len(names)-1]
	}
	var zoneHint string
	force := false
	dryRun := false
	includeSubdomains := false
	content := ""
	contentSpecified := false
	var priority *uint16
	var unknown []string
	for len(args) > 0 {
		arg := args[0]
		args = args[1:]
		switch {
		case arg == "--dry-run":
			dryRun = true
		case arg == "--zone" || strings.HasPrefix(arg, "--zone="):
			if zoneHint != "" {
				return failf("--zone may only be specified once.")
			}
			if arg == "--zone" {
				if len(args) == 0 || strings.HasPrefix(args[0], "-") {
					return failf("--zone requires a value.")
				}
				zoneHint, args = args[0], args[1:]
			} else {
				zoneHint = strings.TrimPrefix(arg, "--zone=")
			}
			if strings.TrimSpace(zoneHint) == "" {
				return failf("--zone requires a non-empty zone name or ID.")
			}
		case arg == "--yes" || arg == "--force" || arg == "-f":
			force = true
		case arg == "--include-subdomains":
			includeSubdomains = true
		case arg == "--content" || strings.HasPrefix(arg, "--content="):
			if contentSpecified {
				return failf("--content may only be specified once.")
			}
			if arg == "--content" {
				if len(args) == 0 || args[0] == "--dry-run" {
					return failf("--content requires a value. Use --content=--dry-run to match the literal text.")
				}
				content, args = args[0], args[1:]
			} else {
				content = strings.TrimPrefix(arg, "--content=")
			}
			contentSpecified = true
		case arg == "--priority" || strings.HasPrefix(arg, "--priority="):
			if priority != nil {
				return failf("--priority may only be specified once.")
			}
			value := strings.TrimPrefix(arg, "--priority=")
			if arg == "--priority" {
				if len(args) == 0 {
					return failf("--priority requires a value from 0 to 65535.")
				}
				value, args = args[0], args[1:]
			}
			number, err := strconv.ParseUint(value, 10, 16)
			if err != nil {
				return failf("--priority must be an integer from 0 to 65535.")
			}
			parsed := uint16(number)
			priority = &parsed
		default:
			unknown = append(unknown, arg)
		}
	}
	if len(unknown) > 0 {
		return failf("Unknown argument: %s", strings.Join(unknown, " "))
	}
	if len(names) == 0 {
		return failf("At least one DNS record name is required.")
	}
	if priority != nil && (!contentSpecified || recordType != "MX") {
		return failf("--priority requires MX and --content.")
	}
	var selector dnsRecordContentSelector
	if contentSpecified {
		if len(names) != 1 || !dnsRecordTypePattern.MatchString(recordType) {
			return failf("--content requires exactly one DNS record name followed by an explicit record type.")
		}
		if includeSubdomains {
			return failf("--content cannot be combined with --include-subdomains.")
		}
		var err error
		selector, err = newDNSRecordContentSelector(recordType, content, priority)
		if err != nil {
			return err
		}
	}
	allowPicker = allowPicker && !contentSpecified && !force
	pickTXT := allowPicker && len(names) == 1 && recordType == "TXT" && !includeSubdomains
	var planned []dnsDeletion
	seenIDs := make(map[string]bool)
	for _, name := range names {
		normalized := normalizeDNSName(name)
		zone, err := a.resolveZone(a.ctx, normalized, zoneHint)
		if err != nil {
			return err
		}
		if includeSubdomains {
			zone, err = a.hydrateZoneRef(a.ctx, zone)
			if err != nil {
				return err
			}
			if !dnsNameInZone(normalized, zone.Name) {
				return failf("DNS name %s is not within zone %s; no records were deleted.", normalized, zone.Name)
			}
		}
		var records []map[string]any
		if includeSubdomains {
			records, err = a.fetchDNSRecordsByNameSuffix(a.ctx, zone.ID, normalized, recordType)
		} else if contentSpecified || pickTXT {
			records, err = a.fetchDNSRecordsByExactName(a.ctx, zone.ID, normalized, recordType)
		} else {
			records, err = a.fetchDNSRecords(a.ctx, zone.ID, normalized, recordType)
		}
		if err != nil {
			return err
		}
		matched := 0
		for _, record := range records {
			id := stringValue(record["id"])
			if id == "" || stringValue(record["name"]) == "" {
				continue
			}
			recordName := normalizeDNSName(stringValue(record["name"]))
			if recordName != normalized && (!includeSubdomains || !strings.HasSuffix(recordName, "."+normalized)) {
				continue
			}
			if recordType != "" && !strings.EqualFold(stringValue(record["type"]), recordType) {
				continue
			}
			if pickTXT {
				if _, ok := record["content"].(string); !ok {
					return failf("Cloudflare returned a TXT record without text content at %s.", normalized)
				}
			}
			if contentSpecified && !selector.matches(record) {
				continue
			}
			matched++
			key := zone.ID + "/" + id
			if !seenIDs[key] {
				seenIDs[key] = true
				planned = append(planned, dnsDeletion{zoneID: zone.ID, record: record})
			}
		}
		if matched > 0 {
			continue
		}
		scope := normalized
		if includeSubdomains {
			scope += " or its subdomains"
		}
		if contentSpecified {
			match := "content"
			if priority != nil {
				match = fmt.Sprintf("content and priority %d", *priority)
			}
			return failf("No %s record with matching %s found for %s in zone %s.", recordType, match, scope, zone.Name)
		}
		if recordType != "" {
			return failf("No %s record(s) found for %s in zone %s.", recordType, scope, zone.Name)
		}
		return failf("No records found for %s in zone %s.", scope, zone.Name)
	}
	if contentSpecified && len(planned) > 1 {
		if recordType == "MX" && priority == nil {
			return failf("Multiple MX records matched --content. Specify --priority to identify one record.")
		}
		return failf("Multiple %s records matched the selector. Run the command without the selector in a terminal to choose by record ID.", recordType)
	}
	if dryRun {
		return a.previewDNSDeletes(planned)
	}
	pickRecords := allowPicker && (pickTXT || dnsDeletionHasRepeatedRRSet(planned))
	if pickRecords {
		candidates := make([]map[string]any, len(planned))
		for index, item := range planned {
			candidates[index] = item.record
		}
		selected, err := a.selectDNSRecordsForDeletion(candidates)
		if err != nil {
			return err
		}
		if len(selected) == 0 {
			return plainExitf(1, "Cancelled.")
		}
		chosen := make([]dnsDeletion, len(selected))
		for index, candidate := range selected {
			chosen[index] = planned[candidate]
		}
		planned = chosen
	}
	if !force {
		noun := "records"
		if len(planned) == 1 {
			noun = "record"
		}
		fmt.Fprintf(a.err, "The following DNS %s will be permanently deleted:\n", noun)
		for _, item := range planned {
			fmt.Fprintln(a.err, dnsDeletionRecordDetails(item.record))
		}
		fmt.Fprintf(a.err, "Delete %d DNS %s? [y/N] ", len(planned), noun)
		reader := bufio.NewReader(a.in)
		answer, readErr := reader.ReadString('\n')
		if readErr != nil {
			fmt.Fprintln(a.err)
			return failf("Confirmation input is unavailable; rerun with --yes (or --force) for non-interactive deletion.")
		}
		answer = strings.TrimSuffix(strings.TrimSuffix(answer, "\n"), "\r")
		switch answer {
		case "y", "Y", "yes", "Yes", "YES":
		default:
			return plainExitf(1, "Cancelled.")
		}
	}
	for _, item := range planned {
		record := item.record
		id := stringValue(record["id"])
		if err := a.deleteDNSRecord(item.zoneID, id); err != nil {
			return err
		}
		a.println("deleted %s", dnsDeletionRecordDetails(record))
	}
	return nil
}
