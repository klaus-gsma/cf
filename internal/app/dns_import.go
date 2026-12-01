package app

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"net/http"
	"os"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	dnsImportMaxFileBytes = 256 * 1024
	// Cloudflare allows 200 DNS batch operations on Free zones and 3,500 on
	// paid zones. Keep every zone batch safe for every plan rather than risking
	// a late, plan-dependent rejection.
	dnsImportMaxBatchOperations = 200
)

type dnsImportMode int

const (
	dnsImportModeInteractive dnsImportMode = iota
	dnsImportModeRRSet
	dnsImportModeForce
	dnsImportModeReplaceRRSet
)

type dnsImportOptions struct {
	file            string
	stdinImplicit   bool
	zone            string
	mode            dnsImportMode
	proxied         bool
	proxiedExplicit bool
	comment         string
	requestedBy     *dnsAttributionIdentity
	tags            []string
	dryRun          bool
	yes             bool
}

type dnsImportRRSetKey struct {
	name       string
	recordType string
}

type dnsImportRRSet struct {
	key      dnsImportRRSetKey
	records  []dnsImportRecord
	existing []map[string]any
}

type dnsImportPlan struct {
	posts           []map[string]any
	postRecords     []dnsImportRecord
	postExisting    []map[string]any
	postLineIndexes []int
	deletes         []map[string]any
	lines           []string
	skipped         int
	unchanged       int
	deletedIDs      map[string]bool
}

type dnsImportZonePlan struct {
	zone    zoneRef
	records []dnsImportRecord
	plan    dnsImportPlan
}

func (a *App) parseDNSImportOptions(args []string) (dnsImportOptions, error) {
	options := dnsImportOptions{zone: a.env.Get("CF_ZONE_ID")}
	modeSet := false
	proxySet := false
	for len(args) > 0 {
		arg := args[0]
		args = args[1:]
		readValue := func() (string, error) {
			if len(args) == 0 {
				return "", failf("%s requires a value.", arg)
			}
			value := args[0]
			args = args[1:]
			return value, nil
		}
		setMode := func(mode dnsImportMode, flag string) error {
			if modeSet {
				return failf("Use only one of --rrset, --force, or --replace-rrset (got %s).", flag)
			}
			options.mode = mode
			modeSet = true
			return nil
		}
		setProxy := func(value bool, flag string) error {
			if proxySet {
				return failf("Use only one of --proxy, --no-proxy, or --proxied (got %s).", flag)
			}
			options.proxied = value
			options.proxiedExplicit = true
			proxySet = true
			return nil
		}

		switch {
		case arg == "--zone":
			value, err := readValue()
			if err != nil {
				return options, err
			}
			options.zone = value
		case strings.HasPrefix(arg, "--zone="):
			options.zone = strings.TrimPrefix(arg, "--zone=")
		case arg == "--proxy":
			if err := setProxy(true, arg); err != nil {
				return options, err
			}
		case arg == "--no-proxy":
			if err := setProxy(false, arg); err != nil {
				return options, err
			}
		case arg == "--proxied":
			value, err := readValue()
			if err != nil {
				return options, err
			}
			proxied, err := parseDNSBool(value)
			if err != nil {
				return options, err
			}
			if err := setProxy(proxied, arg); err != nil {
				return options, err
			}
		case strings.HasPrefix(arg, "--proxied="):
			proxied, err := parseDNSBool(strings.TrimPrefix(arg, "--proxied="))
			if err != nil {
				return options, err
			}
			if err := setProxy(proxied, "--proxied"); err != nil {
				return options, err
			}
		case arg == "--comment":
			value, err := readValue()
			if err != nil {
				return options, err
			}
			options.comment = value
		case arg == "--requested-by":
			value, err := readValue()
			if err != nil {
				return options, err
			}
			if options.requestedBy != nil {
				return options, failf("--requested-by may only be specified once.")
			}
			requestedBy, err := parseDNSAttributionIdentity(value)
			if err != nil {
				return options, failf("--requested-by must use Full Name <email> format: %v", err)
			}
			options.requestedBy = &requestedBy
		case strings.HasPrefix(arg, "--requested-by="):
			if options.requestedBy != nil {
				return options, failf("--requested-by may only be specified once.")
			}
			requestedBy, err := parseDNSAttributionIdentity(strings.TrimPrefix(arg, "--requested-by="))
			if err != nil {
				return options, failf("--requested-by must use Full Name <email> format: %v", err)
			}
			options.requestedBy = &requestedBy
		case arg == "--tag":
			value, err := readValue()
			if err != nil {
				return options, err
			}
			options.tags = append(options.tags, value)
		case arg == "--tags":
			value, err := readValue()
			if err != nil {
				return options, err
			}
			for _, tag := range strings.Split(value, ",") {
				if tag != "" {
					options.tags = append(options.tags, tag)
				}
			}
		case arg == "--rrset":
			if err := setMode(dnsImportModeRRSet, arg); err != nil {
				return options, err
			}
		case arg == "--force":
			if err := setMode(dnsImportModeForce, arg); err != nil {
				return options, err
			}
		case arg == "--replace-rrset":
			if err := setMode(dnsImportModeReplaceRRSet, arg); err != nil {
				return options, err
			}
		case arg == "--dry-run":
			options.dryRun = true
		case arg == "--yes":
			options.yes = true
		case arg == "--":
			if len(args) > 1 || options.file != "" {
				return options, failf("Usage: cf dns import [<file|->] [options]")
			}
			if len(args) == 1 {
				options.file = args[0]
			}
			args = nil
		case arg == "-" || !strings.HasPrefix(arg, "-"):
			if options.file != "" {
				return options, failf("cf dns import accepts exactly one input file.")
			}
			options.file = arg
		default:
			return options, failf("Unknown argument: %s", arg)
		}
	}
	if options.file == "" {
		options.file = "-"
		options.stdinImplicit = true
	}
	return options, nil
}

func readDNSImportSource(path string, stdin io.Reader) ([]byte, error) {
	reader := stdin
	var file *os.File
	if path != "-" {
		opened, err := os.Open(path)
		if err != nil {
			return nil, failf("Cannot read DNS import file %s: %v", path, err)
		}
		file = opened
		defer file.Close()
		reader = file
	}
	data, err := io.ReadAll(io.LimitReader(reader, dnsImportMaxFileBytes+1))
	if err != nil {
		return nil, failf("Cannot read DNS import file %s: %v", path, err)
	}
	if len(data) > dnsImportMaxFileBytes {
		return nil, failf("DNS import file exceeds Cloudflare's 256 KiB limit.")
	}
	return data, nil
}

type dnsImportPromptInput struct {
	open      func() (io.ReadCloser, error)
	reader    io.ReadCloser
	attempted bool
	err       error
}

func (input *dnsImportPromptInput) Read(buffer []byte) (int, error) {
	if !input.attempted {
		input.attempted = true
		opener := input.open
		if opener == nil {
			opener = openControllingTerminal
		}
		input.reader, input.err = opener()
		if input.err == nil && input.reader == nil {
			input.err = fmt.Errorf("controlling terminal opener returned no input")
		}
	}
	if input.err != nil {
		return 0, input.err
	}
	return input.reader.Read(buffer)
}

func (input *dnsImportPromptInput) Close() error {
	if input.reader == nil {
		return nil
	}
	return input.reader.Close()
}

func openControllingTerminal() (io.ReadCloser, error) {
	path := "/dev/tty"
	if runtime.GOOS == "windows" {
		path = "CONIN$"
	}
	terminal, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("cannot open controlling terminal %s: %w", path, err)
	}
	return terminal, nil
}

func prepareDNSImportRecords(data []byte, sourceName, defaultOrigin string, options dnsImportOptions, warnings io.Writer) ([]dnsImportRecord, int, error) {
	records, err := parseDNSImport(bytes.NewReader(data), defaultOrigin)
	if err != nil {
		return nil, 0, failf("Cannot parse DNS import file %s: %v", sourceName, err)
	}
	if len(records) == 0 {
		return nil, 0, failf("DNS import file contains no records.")
	}
	for _, record := range records {
		if !dnsImportValueIsUTF8(record.Name) || !dnsImportValueIsUTF8(record.Content) ||
			!dnsImportValueIsUTF8(record.TXTValue) || !dnsImportValueIsUTF8(record.Comment) ||
			!dnsImportValueIsUTF8(record.Tags) || !dnsImportValueIsUTF8(record.Data) ||
			!dnsImportValueIsUTF8(record.Settings) || !dnsImportValueIsUTF8(record.payload()) {
			return nil, 0, failf("Line %d: record contains non-UTF-8 text that Cloudflare's JSON API cannot preserve; use UTF-8 text instead of arbitrary octets.", record.Line)
		}
	}
	if err := applyDNSImportDefaults(records, options); err != nil {
		return nil, 0, err
	}
	if err := validateDNSImportAddressProxyIntent(records); err != nil {
		return nil, 0, err
	}
	records, skipped, err := dedupeDNSImportRecords(records, options.mode, warnings)
	if err != nil {
		return nil, skipped, err
	}
	if err := validateDNSImportRecords(records); err != nil {
		return nil, skipped, err
	}
	return records, skipped, nil
}

func dnsImportValueIsUTF8(value any) bool {
	switch typed := value.(type) {
	case nil:
		return true
	case string:
		return utf8.ValidString(typed)
	case []string:
		for _, item := range typed {
			if !utf8.ValidString(item) {
				return false
			}
		}
		return true
	case []any:
		for _, item := range typed {
			if !dnsImportValueIsUTF8(item) {
				return false
			}
		}
		return true
	case map[string]any:
		for key, item := range typed {
			if !utf8.ValidString(key) || !dnsImportValueIsUTF8(item) {
				return false
			}
		}
		return true
	default:
		return true
	}
}

func (a *App) resolveDNSImportZone(subject, hint string) (zoneRef, error) {
	zone, err := a.resolveZone(a.ctx, subject, hint)
	if err != nil {
		return zoneRef{}, err
	}
	return a.hydrateZoneRef(a.ctx, zone)
}

func (a *App) resolveDNSImportZonePlans(records []dnsImportRecord, hint string) ([]dnsImportZonePlan, error) {
	if hint != "" {
		zone, err := a.resolveDNSImportZone(records[0].Name, hint)
		if err != nil {
			return nil, err
		}
		for _, record := range records {
			if !dnsNameInZone(record.Name, zone.Name) {
				return nil, failf("Line %d: DNS name %s is outside zone %s; nothing was changed.", record.Line, record.Name, zone.Name)
			}
		}
		return []dnsImportZonePlan{{zone: zone, records: records}}, nil
	}

	zones, err := a.fetchZones(a.ctx, "", "")
	if err != nil {
		return nil, err
	}
	indexes := make(map[string]int)
	plans := make([]dnsImportZonePlan, 0)
	for _, record := range records {
		zone, err := dnsImportZoneForName(record.Name, zones)
		if err != nil {
			return nil, failf("Line %d: %s; nothing was changed.", record.Line, err)
		}
		key := zone.ID
		if key == "" {
			key = normalizeDNSName(zone.Name)
		}
		index, ok := indexes[key]
		if !ok {
			index = len(plans)
			indexes[key] = index
			plans = append(plans, dnsImportZonePlan{zone: zone})
		}
		plans[index].records = append(plans[index].records, record)
	}
	return plans, nil
}

func dnsImportZoneForName(name string, zones []zoneRef) (zoneRef, error) {
	var matched zoneRef
	matchedLength := -1
	ambiguous := false
	for _, candidate := range zones {
		candidateName := normalizeDNSName(candidate.Name)
		if !dnsNameInZone(name, candidateName) {
			continue
		}
		if len(candidateName) > matchedLength {
			matched = candidate
			matchedLength = len(candidateName)
			ambiguous = false
			continue
		}
		if len(candidateName) == matchedLength && candidate.ID != matched.ID {
			ambiguous = true
		}
	}
	if matchedLength < 0 {
		return zoneRef{}, fmt.Errorf("no accessible Cloudflare zone contains DNS name %s", name)
	}
	if ambiguous {
		return zoneRef{}, fmt.Errorf("DNS name %s matches multiple accessible Cloudflare zones named %s; pass --zone to select one", name, matched.Name)
	}
	return matched, nil
}

func applyDNSImportDefaults(records []dnsImportRecord, options dnsImportOptions) error {
	for index := range records {
		record := &records[index]
		if options.comment != "" {
			if record.Comment != "" {
				record.Comment += "; "
			}
			record.Comment += options.comment
		}
		if len(options.tags) > 0 {
			record.Tags = append(record.Tags, options.tags...)
		}
		if !record.TTLExplicit {
			record.TTL = 1
		}
		if record.TTL != 1 && (record.TTL < 60 || record.TTL > 86400) {
			return failf("Line %d: TTL %d is outside Cloudflare's all-plan supported range (use auto/1, or 60..86400 seconds).", record.Line, record.TTL)
		}
		if record.ProxiedExplicit {
			if record.Proxied && !dnsTypeSupportsProxy(record.RecordType) {
				return failf("Line %d: DNS record type %s cannot be proxied by Cloudflare.", record.Line, record.RecordType)
			}
			continue
		}
		if !dnsTypeSupportsProxy(record.RecordType) {
			record.Proxied = false
			continue
		}
		if options.proxiedExplicit {
			record.Proxied = options.proxied
			continue
		}
		record.Proxied = !dnsRecordDefaultsDNSOnly(record.Name, record.RecordType, record.Content)
	}
	return nil
}

func dnsImportIdentity(recordType string, record map[string]any) string {
	recordType = strings.ToUpper(recordType)
	content := stringValue(record["content"])
	switch recordType {
	case "DS":
		if identity, ok := canonicalDNSImportHexRData(content, []int{16, 8, 8}); ok {
			return identity
		}
	case "TLSA", "SMIMEA":
		if identity, ok := canonicalDNSImportHexRData(content, []int{8, 8, 8}); ok {
			return identity
		}
	case "SSHFP":
		if identity, ok := canonicalDNSImportHexRData(content, []int{8, 8}); ok {
			return identity
		}
	case "SVCB", "HTTPS":
		if identity, ok := canonicalDNSImportServiceBinding(content); ok {
			return identity
		}
	case "SRV":
		if data, ok := record["data"].(map[string]any); ok {
			return strings.Join([]string{
				stringValue(data["priority"]),
				stringValue(data["weight"]),
				stringValue(data["port"]),
				normalizeDNSName(stringValue(data["target"])),
			}, "\x00")
		}
		fields := strings.Fields(content)
		if len(fields) == 4 {
			fields[3] = normalizeDNSName(fields[3])
			return strings.Join(fields, "\x00")
		}
		if len(fields) == 3 && stringValue(record["priority"]) != "" {
			fields[2] = normalizeDNSName(fields[2])
			return stringValue(record["priority"]) + "\x00" + strings.Join(fields, "\x00")
		}
	case "URI":
		priority := stringValue(record["priority"])
		if data, ok := record["data"].(map[string]any); ok {
			return strings.Join([]string{priority, stringValue(data["weight"]), stringValue(data["target"])}, "\x00")
		}
		weight, target := splitDNSImportURIContent(content)
		return strings.Join([]string{priority, weight, target}, "\x00")
	case "CNAME", "DNAME", "MX", "NS", "PTR":
		content = normalizeDNSName(content)
	default:
		content = canonicalDNSRecordContent(recordType, content)
	}
	identity := content
	if recordType == "MX" && stringValue(record["priority"]) != "" {
		priority := stringValue(record["priority"])
		identity = priority + "\x00" + identity
	}
	return identity
}

// canonicalDNSImportHexRData compares the wire-significant numeric fields
// and hexadecimal octets rather than their zone-file presentation. DS, TLSA,
// and SMIMEA allow presentation differences in their hex text; Cloudflare's
// API returns the same data as one formatted content string.
func canonicalDNSImportHexRData(content string, numericBits []int) (string, bool) {
	fields := strings.Fields(content)
	if len(fields) <= len(numericBits) {
		return "", false
	}
	identity := make([]string, 0, len(numericBits)+1)
	for index, bits := range numericBits {
		value, err := strconv.ParseUint(fields[index], 10, bits)
		if err != nil {
			return "", false
		}
		identity = append(identity, strconv.FormatUint(value, 10))
	}
	hexValue := strings.Join(fields[len(numericBits):], "")
	if hexValue == "" || len(hexValue)%2 != 0 {
		return "", false
	}
	for _, char := range hexValue {
		if !((char >= '0' && char <= '9') || (char >= 'a' && char <= 'f') || (char >= 'A' && char <= 'F')) {
			return "", false
		}
	}
	identity = append(identity, strings.ToLower(hexValue))
	return strings.Join(identity, "\x00"), true
}

// canonicalDNSImportServiceBinding follows the identity rules from RFC 9460:
// TargetName is a DNS name, SvcParams may appear in any order, and quoted
// and unquoted SvcParamValues are decoded as character strings. Escaped
// values remain presentation-sensitive here; that conservative fallback can
// miss a duplicate but cannot merge distinct wire values.
func canonicalDNSImportServiceBinding(content string) (string, bool) {
	tokens, err := lexDNSBindStatement(strings.TrimSpace(content))
	if err != nil || len(tokens) < 2 {
		return "", false
	}
	priorityText, err := decodeDNSBindToken(tokens[0])
	if err != nil {
		return "", false
	}
	priority, err := strconv.ParseUint(priorityText, 10, 16)
	if err != nil {
		return "", false
	}
	target, err := decodeDNSBindToken(tokens[1])
	if err != nil {
		return "", false
	}
	if target != "." {
		target = normalizeDNSName(target)
		if target == "" {
			return "", false
		}
	}

	params := make([]string, 0, len(tokens)-2)
	seen := make(map[string]bool, len(tokens)-2)
	for _, token := range tokens[2:] {
		raw := token.raw
		separator := strings.IndexByte(raw, '=')
		key, rawValue := raw, ""
		if separator >= 0 {
			key, rawValue = raw[:separator], raw[separator+1:]
		}
		if !validDNSImportSvcParamKey(key) || seen[key] {
			return "", false
		}
		seen[key] = true
		value := canonicalDNSImportSvcParamValue(key, rawValue)
		params = append(params, key+"\x00"+value)
	}
	sort.Strings(params)
	return strconv.FormatUint(priority, 10) + "\x00" + target + "\x00" + strings.Join(params, "\x00\x00"), true
}

func validDNSImportSvcParamKey(value string) bool {
	if len(value) == 0 || len(value) > 63 {
		return false
	}
	for _, char := range value {
		if (char < 'a' || char > 'z') && (char < '0' || char > '9') && char != '-' {
			return false
		}
	}
	return true
}

func canonicalDNSImportSvcParamValue(key, raw string) string {
	// RFC 9460 applies character-string decoding before key-specific parsing.
	// Preserve escaped forms verbatim until this CLI implements the complete
	// value-list escape algorithm from Appendix A.1.
	if strings.Contains(raw, `\`) {
		return "raw\x00" + raw
	}
	value := raw
	if strings.HasPrefix(raw, `"`) {
		tokens, err := lexDNSBindStatement(raw)
		if err != nil || len(tokens) != 1 || !tokens[0].quoted || tokens[0].raw != raw {
			return "raw\x00" + raw
		}
		decoded, err := decodeDNSBindToken(tokens[0])
		if err != nil {
			return "raw\x00" + raw
		}
		value = decoded
	} else if strings.Contains(raw, `"`) {
		return "raw\x00" + raw
	}
	if key == "port" {
		if port, err := strconv.ParseUint(value, 10, 16); err == nil {
			value = strconv.FormatUint(port, 10)
		}
	}
	if key == "mandatory" && value != "" {
		keys := strings.Split(value, ",")
		for _, mandatoryKey := range keys {
			if !validDNSImportSvcParamKey(mandatoryKey) {
				return "decoded\x00" + value
			}
		}
		sort.Strings(keys)
		value = strings.Join(keys, ",")
	}
	return "decoded\x00" + value
}

func dnsImportRecordIdentity(record dnsImportRecord) string {
	switch record.RecordType {
	case "TXT":
		return record.TXTValue
	case "SRV":
		priority := ""
		if record.Priority != nil {
			priority = fmt.Sprint(*record.Priority)
		}
		if len(record.Data) > 0 {
			return strings.Join([]string{
				priority,
				stringValue(record.Data["weight"]),
				stringValue(record.Data["port"]),
				normalizeDNSName(stringValue(record.Data["target"])),
			}, "\x00")
		}
		fields := strings.Fields(record.Content)
		if len(fields) == 3 {
			fields[2] = normalizeDNSName(fields[2])
		}
		return priority + "\x00" + strings.Join(fields, "\x00")
	case "URI":
		priority := ""
		if record.Priority != nil {
			priority = fmt.Sprint(*record.Priority)
		}
		if len(record.Data) > 0 {
			return strings.Join([]string{priority, stringValue(record.Data["weight"]), stringValue(record.Data["target"])}, "\x00")
		}
		weight, target := splitDNSImportURIContent(record.Content)
		return strings.Join([]string{priority, weight, target}, "\x00")
	default:
		return dnsImportIdentity(record.RecordType, record.payload())
	}
}

func splitDNSImportURIContent(content string) (string, string) {
	content = strings.TrimSpace(content)
	separator := strings.IndexAny(content, " \t")
	if separator < 0 {
		return content, ""
	}
	weight := content[:separator]
	target := strings.TrimSpace(content[separator:])
	if logical, ok := parsePresentedDNSTXT(target); ok {
		target = logical
	}
	return weight, target
}

func dedupeDNSImportRecords(records []dnsImportRecord, mode dnsImportMode, warnings io.Writer) ([]dnsImportRecord, int, error) {
	seen := make(map[string]dnsImportRecord, len(records))
	result := make([]dnsImportRecord, 0, len(records))
	skipped := 0
	for _, record := range records {
		key := record.Name + "\x00" + record.RecordType + "\x00" + dnsImportRecordIdentity(record)
		if first, ok := seen[key]; ok {
			if mode == dnsImportModeInteractive || mode == dnsImportModeRRSet {
				return nil, skipped, failf("Duplicate DNS record in import on lines %d and %d: %s", first.Line, record.Line, dnsImportRecordDescription(record))
			}
			fmt.Fprintf(warnings, "Warning: duplicate DNS record in import skipped on line %d (first appears on line %d): %s\n", record.Line, first.Line, dnsImportRecordDescription(record))
			skipped++
			continue
		}
		seen[key] = record
		result = append(result, record)
	}
	return result, skipped, nil
}

func validateDNSImportRecords(records []dnsImportRecord) error {
	byName := make(map[string]map[string]bool)
	cnameValues := make(map[string]string)
	txtSingletons := make(map[string]dnsImportRecord)
	for _, record := range records {
		if !dnsImportTypeSupported(record.RecordType) {
			return failf("Line %d: DNS record type %s is not supported by Cloudflare's Create DNS Record API.", record.Line, record.RecordType)
		}
		types := byName[record.Name]
		if types == nil {
			types = make(map[string]bool)
			byName[record.Name] = types
		}
		types[record.RecordType] = true
		if record.RecordType == "CNAME" {
			identity := dnsImportRecordIdentity(record)
			if first, ok := cnameValues[record.Name]; ok && first != identity {
				return failf("Import contains more than one CNAME target for %s.", record.Name)
			}
			cnameValues[record.Name] = identity
		}
		if record.RecordType == "TXT" {
			kind := record.TXTSingleton
			if kind == dnsTXTSingletonNone {
				continue
			}
			key := record.Name + "\x00" + string(kind)
			if first, ok := txtSingletons[key]; ok && dnsImportRecordIdentity(first) != dnsImportRecordIdentity(record) {
				return failf("Import contains conflicting %s TXT records for %s on lines %d and %d.", strings.ToUpper(string(kind)), record.Name, first.Line, record.Line)
			}
			txtSingletons[key] = record
		}
	}
	for name, types := range byName {
		if types["CNAME"] && (types["A"] || types["AAAA"]) {
			return failf("Import contains incompatible CNAME and address records for %s.", name)
		}
		if types["NS"] && len(types) > 1 {
			return failf("Import contains an NS record and another record type at %s; Cloudflare does not allow NS to coexist with other record types at the same name.", name)
		}
	}
	return nil
}

func validateDNSImportAddressProxyIntent(records []dnsImportRecord) error {
	intentByName := make(map[string]dnsImportRecord)
	for _, record := range records {
		if !dnsIsAddressType(record.RecordType) {
			continue
		}
		if first, ok := intentByName[record.Name]; ok && first.Proxied != record.Proxied {
			return failf("Import contains mixed proxy intent for A/AAAA records at %s on lines %d and %d. Cloudflare applies proxying to the whole address group; use one proxy state for every imported A/AAAA record at that name.", record.Name, first.Line, record.Line)
		}
		intentByName[record.Name] = record
	}
	return nil
}

func dnsImportTypeSupported(recordType string) bool {
	switch recordType {
	case "A", "AAAA", "CAA", "CERT", "CNAME", "DNSKEY", "DS", "HTTPS", "LOC", "MX", "NAPTR", "NS", "OPENPGPKEY", "PTR", "SMIMEA", "SRV", "SSHFP", "SVCB", "TLSA", "TXT", "URI":
		return true
	default:
		return false
	}
}

func groupDNSImportRecords(records []dnsImportRecord, existing []map[string]any) []dnsImportRRSet {
	index := make(map[dnsImportRRSetKey]int)
	groups := make([]dnsImportRRSet, 0)
	for _, record := range records {
		key := dnsImportRRSetKey{name: record.Name, recordType: record.RecordType}
		position, ok := index[key]
		if !ok {
			position = len(groups)
			index[key] = position
			groups = append(groups, dnsImportRRSet{key: key})
		}
		groups[position].records = append(groups[position].records, record)
	}
	for position := range groups {
		groups[position].existing = matchingDNSRRSet(existing, groups[position].key.name, groups[position].key.recordType)
	}
	return groups
}

func dnsImportExistingIdentity(record map[string]any) string {
	return dnsImportIdentity(strings.ToUpper(stringValue(record["type"])), record)
}

func dnsImportNewRecords(group dnsImportRRSet) (newRecords []dnsImportRecord, duplicates []dnsImportRecord) {
	existing := make(map[string]bool, len(group.existing))
	for _, record := range group.existing {
		existing[dnsImportExistingIdentity(record)] = true
	}
	for _, record := range group.records {
		if existing[dnsImportRecordIdentity(record)] {
			duplicates = append(duplicates, record)
		} else {
			newRecords = append(newRecords, record)
		}
	}
	return newRecords, duplicates
}

func dnsImportUnchangedDescription(group dnsImportRRSet, incoming dnsImportRecord) string {
	wanted := dnsImportRecordIdentity(incoming)
	for _, existing := range group.existing {
		if dnsImportExistingIdentity(existing) == wanted {
			return dnsImportExistingDescription(existing) + fmt.Sprintf("  matched incoming line=%d; incoming metadata was not applied", incoming.Line)
		}
	}
	return dnsImportRecordDescription(incoming)
}

func dnsImportCNAMEConflicts(group dnsImportRRSet, allExisting []map[string]any, deleted map[string]bool) []map[string]any {
	if group.key.recordType != "A" && group.key.recordType != "AAAA" && group.key.recordType != "CNAME" {
		return nil
	}
	identities := make(map[string]bool, len(group.records))
	for _, record := range group.records {
		identities[dnsImportRecordIdentity(record)] = true
	}
	var conflicts []map[string]any
	for _, record := range matchingDNSNameRecords(allExisting, group.key.name) {
		if deleted[stringValue(record["id"])] {
			continue
		}
		existingType := strings.ToUpper(stringValue(record["type"]))
		incompatible := group.key.recordType == "CNAME" && (existingType == "A" || existingType == "AAAA")
		incompatible = incompatible || ((group.key.recordType == "A" || group.key.recordType == "AAAA") && existingType == "CNAME")
		if group.key.recordType == "CNAME" && existingType == "CNAME" && !identities[dnsImportExistingIdentity(record)] {
			incompatible = true
		}
		if incompatible {
			conflicts = append(conflicts, record)
		}
	}
	return conflicts
}

func dnsImportNSConflicts(group dnsImportRRSet, allExisting []map[string]any, deleted map[string]bool) []map[string]any {
	var conflicts []map[string]any
	for _, record := range matchingDNSNameRecords(allExisting, group.key.name) {
		if deleted[stringValue(record["id"])] {
			continue
		}
		existingType := strings.ToUpper(stringValue(record["type"]))
		if (group.key.recordType == "NS" && existingType != "NS") ||
			(group.key.recordType != "NS" && existingType == "NS") {
			conflicts = append(conflicts, record)
		}
	}
	return conflicts
}

func dnsImportTXTConflicts(group dnsImportRRSet, deleted map[string]bool) []map[string]any {
	if group.key.recordType != "TXT" {
		return nil
	}
	wanted := make(map[dnsTXTSingletonKind]map[string]bool)
	for _, record := range group.records {
		kind := record.TXTSingleton
		if kind == dnsTXTSingletonNone {
			continue
		}
		if wanted[kind] == nil {
			wanted[kind] = make(map[string]bool)
		}
		wanted[kind][dnsImportRecordIdentity(record)] = true
	}
	if len(wanted) == 0 {
		return nil
	}
	var conflicts []map[string]any
	for _, record := range group.existing {
		if deleted[stringValue(record["id"])] {
			continue
		}
		kind, _ := classifyDNSTXTSingleton(group.key.name, stringValue(record["content"]))
		if identities := wanted[kind]; len(identities) > 0 && !identities[dnsImportExistingIdentity(record)] {
			conflicts = append(conflicts, record)
		}
	}
	return conflicts
}

func dnsImportConflictingTXTKinds(group dnsImportRRSet, conflicts []map[string]any) map[dnsTXTSingletonKind]bool {
	kinds := make(map[dnsTXTSingletonKind]bool)
	for _, conflict := range conflicts {
		kind, _ := classifyDNSTXTSingleton(group.key.name, stringValue(conflict["content"]))
		if kind != dnsTXTSingletonNone {
			kinds[kind] = true
		}
	}
	return kinds
}

func appendUniqueDNSImportRecords(first, second []map[string]any) []map[string]any {
	seen := make(map[string]bool)
	result := make([]map[string]any, 0, len(first)+len(second))
	for _, records := range [][]map[string]any{first, second} {
		for _, record := range records {
			id := stringValue(record["id"])
			key := id
			if key == "" {
				key = stringValue(record["type"]) + "\x00" + normalizeDNSName(stringValue(record["name"])) + "\x00" + dnsImportExistingIdentity(record)
			}
			if seen[key] {
				continue
			}
			seen[key] = true
			result = append(result, record)
		}
	}
	return result
}

func dnsImportRecordDescription(record dnsImportRecord) string {
	payload := record.payload()
	content := record.Content
	if record.Priority != nil && (record.RecordType == "MX" || record.RecordType == "SRV" || record.RecordType == "URI") {
		content = fmt.Sprintf("%d %s", *record.Priority, content)
	}
	line := fmt.Sprintf("%s %s -> %s (line %d)  ttl=%d  proxied=%t", record.RecordType, record.Name, content, record.Line, record.TTL, record.Proxied)
	if record.Comment != "" {
		line += "  comment=" + record.Comment
	}
	if len(record.Tags) > 0 {
		line += "  tags=" + strings.Join(record.Tags, ",")
	}
	if data, ok := payload["data"].(map[string]any); ok && len(data) > 0 {
		line += "  data=" + string(compactJSON(data))
	}
	if settings, ok := payload["settings"].(map[string]any); ok && len(settings) > 0 {
		line += "  settings=" + string(compactJSON(settings))
	}
	return line
}

func dnsImportExistingDescription(record map[string]any) string {
	line := dnsRecordLine("", record)
	if priority := stringValue(record["priority"]); priority != "" {
		line += "  priority=" + priority
	}
	if data, ok := record["data"].(map[string]any); ok && len(data) > 0 {
		line += "  data=" + string(compactJSON(data))
	}
	if settings, ok := record["settings"].(map[string]any); ok && len(settings) > 0 {
		line += "  settings=" + string(compactJSON(settings))
	}
	return line
}

func printDNSImportExistingRecords(writer io.Writer, records []map[string]any) {
	for _, record := range records {
		fmt.Fprintln(writer, dnsImportExistingDescription(record))
	}
}

func (a *App) chooseDNSImportRRSet(reader *bufio.Reader, zone zoneRef, group dnsImportRRSet, conflicts []map[string]any, canAdd bool) (string, error) {
	fmt.Fprintf(a.err, "Existing records for incoming %s RRset at %s in zone %s:\n", group.key.recordType, group.key.name, zone.Name)
	printDNSImportExistingRecords(a.err, appendUniqueDNSImportRecords(group.existing, conflicts))
	fmt.Fprintln(a.err, "Incoming RRset:")
	for _, record := range group.records {
		fmt.Fprintf(a.err, "  %s\n", dnsImportRecordDescription(record))
	}
	for {
		if canAdd {
			fmt.Fprint(a.err, "Choose [a]dd, [r]eplace, [s]kip, or abor[t]: ")
		} else {
			fmt.Fprint(a.err, "Choose [r]eplace, [s]kip, or abor[t] (add is not valid for this conflict): ")
		}
		answer, err := reader.ReadString('\n')
		if err != nil {
			fmt.Fprintln(a.err)
			return "", failf("Confirmation input is unavailable. When importing from stdin, prompts use the controlling terminal; rerun with --rrset, --force, or --replace-rrset for non-interactive use.")
		}
		switch strings.ToLower(strings.TrimSpace(answer)) {
		case "a", "add":
			if canAdd {
				return "add", nil
			}
		case "r", "replace":
			return "replace", nil
		case "s", "skip":
			return "skip", nil
		case "t", "abort":
			return "abort", nil
		}
		fmt.Fprintln(a.err, "Please enter a, r, s, or t.")
	}
}

type dnsImportAddressOwner struct {
	name             string
	recordIndexes    []int
	candidateIndexes []int
	touchedTypes     map[string]bool
}

func dnsImportAddressOwners(records []dnsImportRecord, existing []map[string]any, mode dnsImportMode) []dnsImportAddressOwner {
	positions := make(map[string]int)
	owners := make([]dnsImportAddressOwner, 0)
	for index, record := range records {
		if !dnsIsAddressType(record.RecordType) {
			continue
		}
		position, ok := positions[record.Name]
		if !ok {
			position = len(owners)
			positions[record.Name] = position
			owners = append(owners, dnsImportAddressOwner{name: record.Name, touchedTypes: make(map[string]bool)})
		}
		owner := &owners[position]
		owner.recordIndexes = append(owner.recordIndexes, index)
		owner.touchedTypes[record.RecordType] = true
	}

	for position := range owners {
		owner := &owners[position]
		if mode == dnsImportModeReplaceRRSet {
			owner.candidateIndexes = append(owner.candidateIndexes, owner.recordIndexes...)
			continue
		}
		existingIdentities := make(map[string]bool)
		for _, record := range matchingDNSAddressRecords(existing, owner.name) {
			key := strings.ToUpper(stringValue(record["type"])) + "\x00" + dnsImportExistingIdentity(record)
			existingIdentities[key] = true
		}
		for _, index := range owner.recordIndexes {
			record := records[index]
			key := record.RecordType + "\x00" + dnsImportRecordIdentity(record)
			if !existingIdentities[key] {
				owner.candidateIndexes = append(owner.candidateIndexes, index)
			}
		}
	}
	return owners
}

func projectedDNSImportAddressRecords(existing []map[string]any, owner dnsImportAddressOwner, mode dnsImportMode) []map[string]any {
	addressRecords := matchingDNSAddressRecords(existing, owner.name)
	if mode != dnsImportModeReplaceRRSet {
		return addressRecords
	}
	projected := make([]map[string]any, 0, len(addressRecords))
	for _, record := range addressRecords {
		if owner.touchedTypes[strings.ToUpper(stringValue(record["type"]))] {
			continue
		}
		projected = append(projected, record)
	}
	return projected
}

func (a *App) chooseDNSImportAddressProxy(reader *bufio.Reader, zone zoneRef, owner dnsImportAddressOwner, records []dnsImportRecord, existing []map[string]any, impact dnsAddressProxyImpact, canReplace bool) (string, error) {
	fmt.Fprintf(a.err, "Existing A/AAAA records for %s in zone %s:\n", owner.name, zone.Name)
	printDNSImportExistingRecords(a.err, existing)
	fmt.Fprintln(a.err, "Incoming address records:")
	for _, index := range owner.recordIndexes {
		fmt.Fprintf(a.err, "  %s\n", dnsImportRecordDescription(records[index]))
	}
	switch impact {
	case dnsAddressProxyEnablesOwner:
		fmt.Fprintln(a.err, "Cloudflare treats all A and AAAA records at one name as proxied when any member is proxied. This creates an owner-wide proxy effect: adding these records will make the whole address group effectively proxied.")
		if canReplace {
			fmt.Fprint(a.err, "Choose [a]dd, [r]eplace the touched address RRset(s), [s]kip, or abor[t]: ")
		} else {
			fmt.Fprint(a.err, "Choose [a]dd, [s]kip, or abor[t]: ")
		}
	case dnsAddressProxyDNSOnlyUnachievable:
		fmt.Fprintln(a.err, "An existing proxied A/AAAA record means Cloudflare already applies proxying to the whole address group, so the incoming DNS-only state cannot be honored by adding it.")
		if canReplace {
			fmt.Fprint(a.err, "Choose [p]roxy and add, [r]eplace the touched address RRset(s) as DNS-only, [s]kip, or abor[t]: ")
		} else {
			fmt.Fprint(a.err, "Choose [p]roxy and add, [s]kip, or abor[t]: ")
		}
	default:
		return "", failf("Internal DNS import proxy-impact decision error.")
	}
	for {
		answer, err := reader.ReadString('\n')
		if err != nil {
			fmt.Fprintln(a.err)
			return "", failf("Confirmation input is unavailable. When importing from stdin, prompts use the controlling terminal; rerun with --rrset, --force, or --replace-rrset for non-interactive use.")
		}
		switch strings.ToLower(strings.TrimSpace(answer)) {
		case "a", "add":
			if impact == dnsAddressProxyEnablesOwner {
				return "add", nil
			}
		case "p", "proxy", "proxy and add":
			if impact == dnsAddressProxyDNSOnlyUnachievable {
				return "proxy", nil
			}
		case "r", "replace":
			if canReplace {
				return "replace", nil
			}
		case "s", "skip":
			return "skip", nil
		case "t", "abort":
			return "abort", nil
		}
		if impact == dnsAddressProxyEnablesOwner {
			if canReplace {
				fmt.Fprint(a.err, "Please enter a, r, s, or t: ")
			} else {
				fmt.Fprint(a.err, "Please enter a, s, or t: ")
			}
		} else {
			if canReplace {
				fmt.Fprint(a.err, "Please enter p, r, s, or t: ")
			} else {
				fmt.Fprint(a.err, "Please enter p, s, or t: ")
			}
		}
	}
}

type dnsImportAddressProxyChoices struct {
	approvedAdd map[string]bool
	skipped     map[string]bool
	replace     map[string]bool
}

func newDNSImportAddressProxyChoices() dnsImportAddressProxyChoices {
	return dnsImportAddressProxyChoices{
		approvedAdd: make(map[string]bool),
		skipped:     make(map[string]bool),
		replace:     make(map[string]bool),
	}
}

func dnsImportAddressHasTouchedExisting(owner dnsImportAddressOwner, existing []map[string]any) bool {
	for _, record := range matchingDNSAddressRecords(existing, owner.name) {
		if owner.touchedTypes[strings.ToUpper(stringValue(record["type"]))] {
			return true
		}
	}
	return false
}

func (a *App) planDNSImportAddressProxy(zone zoneRef, records []dnsImportRecord, existing []map[string]any, options dnsImportOptions, reader *bufio.Reader) (dnsImportAddressProxyChoices, error) {
	choices := newDNSImportAddressProxyChoices()
	for _, owner := range dnsImportAddressOwners(records, existing, options.mode) {
		if len(owner.candidateIndexes) == 0 {
			continue
		}
		proposed := make([]bool, 0, len(owner.candidateIndexes))
		for _, index := range owner.candidateIndexes {
			proposed = append(proposed, records[index].Proxied)
		}
		projectedExisting := projectedDNSImportAddressRecords(existing, owner, options.mode)
		impact := evaluateDNSAddressProxyImpact(projectedExisting, proposed)
		if impact == dnsAddressProxyMixedIntent {
			return choices, failf("Import contains mixed proxy intent for A/AAAA records at %s.", owner.name)
		}
		if impact == dnsAddressProxyNoImpact {
			continue
		}

		switch options.mode {
		case dnsImportModeRRSet:
			if impact == dnsAddressProxyEnablesOwner {
				return choices, failf("Cannot import the proxied A/AAAA records at %s with --rrset: Cloudflare's owner-wide proxy behavior would make the existing DNS-only address group effectively proxied.", owner.name)
			}
			return choices, failf("Cannot import DNS-only A/AAAA records at %s with --rrset: a surviving proxied address record makes the requested proxy state unachievable.", owner.name)
		case dnsImportModeForce:
			if impact == dnsAddressProxyEnablesOwner {
				fmt.Fprintf(a.err, "Warning: Cloudflare's owner-wide proxy behavior makes every A/AAAA record at %s effectively proxied; existing stored proxy flags will not be changed.\n", owner.name)
				continue
			}
			fmt.Fprintf(a.err, "Warning: DNS-only A/AAAA records at %s skipped because an existing proxied address record makes the requested DNS-only proxy state unachievable.\n", owner.name)
			choices.skipped[owner.name] = true
		case dnsImportModeReplaceRRSet:
			if impact == dnsAddressProxyDNSOnlyUnachievable {
				return choices, failf("Cannot replace the DNS-only A/AAAA RRset at %s: a proxied record in the other address family would survive and Cloudflare would still apply proxying to the owner. Include that family in the import or keep the incoming records proxied.", owner.name)
			}
			fmt.Fprintf(a.err, "Warning: replacing with a proxied address RRset creates an owner-wide proxy effect for surviving A/AAAA records at %s; their stored proxy flags will not be changed.\n", owner.name)
		case dnsImportModeInteractive:
			canReplace := false
			if dnsImportAddressHasTouchedExisting(owner, existing) {
				replaceExisting := projectedDNSImportAddressRecords(existing, owner, dnsImportModeReplaceRRSet)
				replaceImpact := evaluateDNSAddressProxyImpact(replaceExisting, proposed)
				canReplace = replaceImpact != dnsAddressProxyDNSOnlyUnachievable && replaceImpact != dnsAddressProxyMixedIntent
			}
			choice, err := a.chooseDNSImportAddressProxy(reader, zone, owner, records, matchingDNSAddressRecords(existing, owner.name), impact, canReplace)
			if err != nil {
				return choices, err
			}
			switch choice {
			case "abort":
				return choices, plainExitf(1, "Cancelled.")
			case "skip":
				choices.skipped[owner.name] = true
			case "proxy":
				for _, index := range owner.candidateIndexes {
					records[index].Proxied = true
				}
				choices.approvedAdd[owner.name] = true
			case "add":
				choices.approvedAdd[owner.name] = true
			case "replace":
				choices.replace[owner.name] = true
			}
		}
	}
	return choices, nil
}

func (plan *dnsImportPlan) addDelete(record map[string]any) error {
	id := stringValue(record["id"])
	if id == "" {
		return failf("Cloudflare returned an existing DNS record without an id; cannot build a safe replacement plan.")
	}
	if plan.deletedIDs[id] {
		return nil
	}
	plan.deletedIDs[id] = true
	plan.deletes = append(plan.deletes, map[string]any{"id": id})
	plan.lines = append(plan.lines, "delete "+dnsImportExistingDescription(record))
	return nil
}

func (plan *dnsImportPlan) addPost(record dnsImportRecord, existing map[string]any) {
	plan.posts = append(plan.posts, record.payload())
	plan.postRecords = append(plan.postRecords, record)
	plan.postExisting = append(plan.postExisting, existing)
	plan.postLineIndexes = append(plan.postLineIndexes, len(plan.lines))
	plan.lines = append(plan.lines, "create "+dnsImportRecordDescription(record))
}

func matchDNSImportReplacementRecords(incoming []dnsImportRecord, existing []map[string]any) []map[string]any {
	matches := make([]map[string]any, len(incoming))
	usedExisting := make([]bool, len(existing))
	for incomingIndex, record := range incoming {
		identity := dnsImportRecordIdentity(record)
		for existingIndex, candidate := range existing {
			if usedExisting[existingIndex] || !strings.EqualFold(stringValue(candidate["type"]), record.RecordType) ||
				normalizeDNSName(stringValue(candidate["name"])) != record.Name || dnsImportExistingIdentity(candidate) != identity {
				continue
			}
			matches[incomingIndex] = candidate
			usedExisting[existingIndex] = true
			break
		}
	}

	var unmatchedIncoming, unmatchedExisting []int
	for index, match := range matches {
		if match == nil {
			unmatchedIncoming = append(unmatchedIncoming, index)
		}
	}
	for index, used := range usedExisting {
		if !used {
			unmatchedExisting = append(unmatchedExisting, index)
		}
	}
	// A sole remaining old/new pair is an unambiguous edit even when its RDATA
	// changed. Many-to-many replacements are deliberately not paired: copying
	// one record's attribution to an arbitrary new record would invent history.
	if len(unmatchedIncoming) == 1 && len(unmatchedExisting) == 1 {
		matches[unmatchedIncoming[0]] = existing[unmatchedExisting[0]]
	}
	return matches
}

func (a *App) addDNSImportAttribution(zone zoneRef, plan *dnsImportPlan, importOptions dnsImportOptions) error {
	if len(plan.posts) == 0 {
		return nil
	}
	if len(plan.postRecords) != len(plan.posts) || len(plan.postExisting) != len(plan.posts) || len(plan.postLineIndexes) != len(plan.posts) {
		return failf("Internal DNS import plan attribution error; nothing was changed.")
	}
	for index, record := range plan.postRecords {
		options := record.writeOptions()
		options.requestedBy = importOptions.requestedBy
		// A human comment parsed from the BIND input is explicit operator input.
		// Validate it strictly before adding automatic attribution; never silently
		// truncate the operator's original text merely because it came from a file.
		options.commentExplicit = record.Comment != ""
		var err error
		if existing := plan.postExisting[index]; existing != nil {
			err = a.prepareDNSUpdateAttribution(zone, &options, existing)
		} else {
			err = a.prepareDNSCreateAttribution(zone, &options)
		}
		if err != nil {
			return err
		}
		record.Comment = options.comment
		plan.postRecords[index] = record
		plan.posts[index] = record.payload()
		lineIndex := plan.postLineIndexes[index]
		if lineIndex < 0 || lineIndex >= len(plan.lines) {
			return failf("Internal DNS import plan attribution error; nothing was changed.")
		}
		plan.lines[lineIndex] = "create " + dnsImportRecordDescription(record)
	}
	return nil
}

func (a *App) buildDNSImportPlan(zone zoneRef, records []dnsImportRecord, existing []map[string]any, options dnsImportOptions, reader *bufio.Reader) (dnsImportPlan, error) {
	plan := dnsImportPlan{deletedIDs: make(map[string]bool)}
	if options.mode == dnsImportModeRRSet {
		for _, group := range groupDNSImportRecords(records, existing) {
			_, duplicates := dnsImportNewRecords(group)
			if len(duplicates) > 0 {
				return plan, failf("Duplicate DNS record already exists; --rrset aborts the whole import: %s", dnsImportUnchangedDescription(group, duplicates[0]))
			}
		}
	}
	addressChoices, err := a.planDNSImportAddressProxy(zone, records, existing, options, reader)
	if err != nil {
		return plan, err
	}
	groups := groupDNSImportRecords(records, existing)
	for _, group := range groups {
		newRecords, duplicates := dnsImportNewRecords(group)
		if options.mode == dnsImportModeForce {
			for _, duplicate := range duplicates {
				fmt.Fprintf(a.err, "Warning: duplicate DNS record already exists; skipped: %s\n", dnsImportUnchangedDescription(group, duplicate))
				plan.skipped++
			}
		}
		if dnsIsAddressType(group.key.recordType) && addressChoices.skipped[group.key.name] {
			plan.skipped += len(newRecords)
			if len(newRecords) > 0 {
				plan.lines = append(plan.lines, fmt.Sprintf("skip %s %s RRset (%d incoming record(s); requested DNS-only state cannot be honored)", group.key.recordType, group.key.name, len(newRecords)))
			}
			if options.mode == dnsImportModeInteractive {
				plan.unchanged += len(duplicates)
				for _, duplicate := range duplicates {
					plan.lines = append(plan.lines, "unchanged "+dnsImportUnchangedDescription(group, duplicate))
				}
			}
			continue
		}

		cnameConflicts := dnsImportCNAMEConflicts(group, existing, plan.deletedIDs)
		nsConflicts := dnsImportNSConflicts(group, existing, plan.deletedIDs)
		txtConflicts := dnsImportTXTConflicts(group, plan.deletedIDs)
		hardConflicts := appendUniqueDNSImportRecords(cnameConflicts, nsConflicts)
		conflicts := appendUniqueDNSImportRecords(hardConflicts, txtConflicts)
		if options.mode == dnsImportModeForce && len(hardConflicts) == 0 && len(txtConflicts) > 0 {
			blockedKinds := dnsImportConflictingTXTKinds(group, txtConflicts)
			safe := make([]dnsImportRecord, 0, len(newRecords))
			for _, record := range newRecords {
				if blockedKinds[record.TXTSingleton] {
					fmt.Fprintf(a.err, "Warning: conflicting %s TXT record skipped: %s\n", strings.ToUpper(string(record.TXTSingleton)), dnsImportRecordDescription(record))
					plan.skipped++
					continue
				}
				safe = append(safe, record)
			}
			newRecords = safe
			conflicts = nil
		}
		canAdd := len(conflicts) == 0
		action := "add"

		switch options.mode {
		case dnsImportModeReplaceRRSet:
			activeExisting := make([]map[string]any, 0, len(group.existing))
			for _, record := range group.existing {
				if !plan.deletedIDs[stringValue(record["id"])] {
					activeExisting = append(activeExisting, record)
				}
			}
			if len(activeExisting) > 0 || len(conflicts) > 0 {
				action = "replace"
			}
		case dnsImportModeRRSet:
			if !canAdd {
				return plan, failf("Cannot add %s because it conflicts with an existing Cloudflare-incompatible record; use --replace-rrset to replace it: %s", dnsImportRecordDescription(group.records[0]), dnsImportExistingDescription(conflicts[0]))
			}
		case dnsImportModeForce:
			if !canAdd {
				fmt.Fprintf(a.err, "Warning: conflicting DNS RRset skipped: %s\n", dnsImportRecordDescription(group.records[0]))
				plan.skipped += len(newRecords)
				continue
			}
		case dnsImportModeInteractive:
			if dnsIsAddressType(group.key.recordType) && addressChoices.replace[group.key.name] {
				action = "replace"
				break
			}
			addressAddAlreadyApproved := dnsIsAddressType(group.key.recordType) && addressChoices.approvedAdd[group.key.name]
			needsChoice := len(conflicts) > 0 || (len(group.existing) > 0 && len(newRecords) > 0 && group.key.recordType != "TXT" && !addressAddAlreadyApproved)
			if needsChoice {
				choice, err := a.chooseDNSImportRRSet(reader, zone, group, conflicts, canAdd)
				if err != nil {
					return plan, err
				}
				if choice == "abort" {
					return plan, plainExitf(1, "Cancelled.")
				}
				if choice == "skip" {
					plan.skipped += len(group.records)
					plan.lines = append(plan.lines, fmt.Sprintf("skip %s %s RRset (%d incoming record(s))", group.key.recordType, group.key.name, len(group.records)))
					continue
				}
				action = choice
			}
		}

		if action == "replace" {
			for _, record := range appendUniqueDNSImportRecords(group.existing, conflicts) {
				if err := plan.addDelete(record); err != nil {
					return plan, err
				}
			}
			replacementMatches := matchDNSImportReplacementRecords(group.records, group.existing)
			for index, record := range group.records {
				plan.addPost(record, replacementMatches[index])
			}
			continue
		}
		for _, record := range newRecords {
			plan.addPost(record, nil)
		}
		if options.mode == dnsImportModeInteractive {
			plan.unchanged += len(duplicates)
			for _, duplicate := range duplicates {
				plan.lines = append(plan.lines, "unchanged "+dnsImportUnchangedDescription(group, duplicate))
			}
		}
	}
	return plan, nil
}

func printDNSImportPlan(writer io.Writer, zone zoneRef, plan dnsImportPlan) {
	fmt.Fprintf(writer, "DNS import plan for zone %s:\n", zone.Name)
	for _, line := range plan.lines {
		fmt.Fprintf(writer, "  %s\n", line)
	}
	fmt.Fprintf(writer, "Summary: %d create, %d delete, %d unchanged, %d skipped.\n", len(plan.posts), len(plan.deletes), plan.unchanged, plan.skipped)
}

func dnsImportPlanTotals(plans []dnsImportZonePlan) (creates, deletes, batches int) {
	for _, zonePlan := range plans {
		creates += len(zonePlan.plan.posts)
		deletes += len(zonePlan.plan.deletes)
		if len(zonePlan.plan.posts)+len(zonePlan.plan.deletes) > 0 {
			batches++
		}
	}
	return creates, deletes, batches
}

func (a *App) confirmDNSImport(reader *bufio.Reader, plans []dnsImportZonePlan) (bool, error) {
	creates, deletes, batches := dnsImportPlanTotals(plans)
	if batches == 1 {
		fmt.Fprintf(a.err, "Apply %d create(s) and %d delete(s) as one Cloudflare batch? [y/N] ", creates, deletes)
	} else {
		fmt.Fprintf(a.err, "Apply %d create(s) and %d delete(s) as %d Cloudflare zone batches? [y/N] ", creates, deletes, batches)
	}
	answer, err := reader.ReadString('\n')
	if err != nil {
		fmt.Fprintln(a.err)
		return false, failf("Confirmation input is unavailable. When importing from stdin, prompts use the controlling terminal; rerun with --yes after reviewing with --dry-run.")
	}
	switch strings.ToLower(strings.TrimSpace(answer)) {
	case "y", "yes":
		return true, nil
	default:
		return false, nil
	}
}

func (a *App) applyDNSImport(zone zoneRef, plan dnsImportPlan, includeZone bool) error {
	operations := len(plan.posts) + len(plan.deletes)
	if operations > dnsImportMaxBatchOperations {
		return failf("DNS import needs %d batch operations, exceeding the all-plan-safe limit of %d (Cloudflare's Free-zone batch limit); nothing was changed.", operations, dnsImportMaxBatchOperations)
	}
	deletes := plan.deletes
	if deletes == nil {
		deletes = []map[string]any{}
	}
	posts := plan.posts
	if posts == nil {
		posts = []map[string]any{}
	}
	body := map[string]any{
		"deletes": deletes,
		"patches": []any{},
		"posts":   posts,
		"puts":    []any{},
	}
	endpoint := fmt.Sprintf("%s/zones/%s/dns_records/batch", a.client.base, zone.ID)
	envelope, err := a.client.requestJSON(a.ctx, http.MethodPost, endpoint, body)
	if err != nil {
		if strings.Contains(err.Error(), "Cloudflare API transport failed:") || strings.Contains(err.Error(), "invalid JSON response") {
			return plainExitf(3, "%s\nThe batch outcome is uncertain. No retry was attempted; verify the zone's DNS records before retrying this import.", err)
		}
		return err
	}
	result, err := envelopeResultMap(envelope)
	if err != nil {
		return failf("Cloudflare returned an unexpected batch result; the DNS outcome may need verification.")
	}
	expected := map[string]int{"deletes": len(plan.deletes), "patches": 0, "posts": len(plan.posts), "puts": 0}
	for _, key := range []string{"deletes", "patches", "posts", "puts"} {
		raw, present := result[key]
		if expected[key] == 0 && (!present || raw == nil) {
			continue
		}
		items, ok := raw.([]any)
		if !ok || len(items) != expected[key] {
			return failf("Cloudflare returned an unexpected %s result count; the DNS outcome may need verification.", key)
		}
	}
	if includeZone {
		fmt.Fprintf(a.out, "Applied DNS import to zone %s: %d created, %d deleted in one batch.\n", zone.Name, len(plan.posts), len(plan.deletes))
	} else {
		fmt.Fprintf(a.out, "Applied DNS import: %d created, %d deleted in one batch.\n", len(plan.posts), len(plan.deletes))
	}
	return nil
}

func (a *App) applyDNSImportPlans(plans []dnsImportZonePlan) error {
	includeZone := len(plans) > 1
	appliedZones := make([]string, 0, len(plans))
	for _, zonePlan := range plans {
		if len(zonePlan.plan.posts)+len(zonePlan.plan.deletes) == 0 {
			continue
		}
		if err := a.applyDNSImport(zonePlan.zone, zonePlan.plan, includeZone); err != nil {
			if len(appliedZones) > 0 {
				fmt.Fprintf(a.err, "Warning: DNS import was partially applied: zone batch(es) for %s succeeded before zone %s failed.\n", strings.Join(appliedZones, ", "), zonePlan.zone.Name)
			}
			return err
		}
		appliedZones = append(appliedZones, zonePlan.zone.Name)
	}
	return nil
}

func (a *App) runDNSImport(args []string) error {
	options, err := a.parseDNSImportOptions(args)
	if err != nil {
		return err
	}
	if options.stdinImplicit && a.inputTerminal {
		return failf("No DNS import file was provided and stdin is a terminal; pipe zone data into the command, pass a file, or use '-' explicitly to type input until EOF.")
	}
	data, err := readDNSImportSource(options.file, a.in)
	if err != nil {
		return err
	}
	// In the relaxed CLI format, an import without --zone treats DNS names as
	// rooted even when their trailing dot is omitted. Supplying --zone (or a
	// later $ORIGIN directive) restores normal BIND relative-name semantics.
	defaultOrigin := "."
	warnings := io.Writer(a.err)
	if options.zone != "" && !isHexID(options.zone) {
		defaultOrigin = options.zone
	} else if isHexID(options.zone) {
		// A placeholder permits complete local parsing and validation before the
		// read-only zone lookup supplies the real origin for relative names.
		defaultOrigin = "cf-import.invalid"
		warnings = io.Discard
	}
	records, inputSkipped, err := prepareDNSImportRecords(data, options.file, defaultOrigin, options, warnings)
	if err != nil {
		return err
	}
	var zonePlans []dnsImportZonePlan
	if isHexID(options.zone) {
		zone, err := a.resolveDNSImportZone(records[0].Name, options.zone)
		if err != nil {
			return err
		}
		records, inputSkipped, err = prepareDNSImportRecords(data, options.file, zone.Name, options, a.err)
		if err != nil {
			return err
		}
		for _, record := range records {
			if !dnsNameInZone(record.Name, zone.Name) {
				return failf("Line %d: DNS name %s is outside zone %s; nothing was changed.", record.Line, record.Name, zone.Name)
			}
		}
		zonePlans = []dnsImportZonePlan{{zone: zone, records: records}}
	} else {
		zonePlans, err = a.resolveDNSImportZonePlans(records, options.zone)
		if err != nil {
			return err
		}
	}
	promptReader := a.in
	var promptInput *dnsImportPromptInput
	if options.file == "-" {
		promptInput = &dnsImportPromptInput{open: a.openPromptInput}
		defer promptInput.Close()
		promptReader = promptInput
	}
	reader := bufio.NewReader(promptReader)
	for index := range zonePlans {
		existing, err := a.fetchDNSImportExistingRecords(zonePlans[index])
		if err != nil {
			return err
		}
		plan, err := a.buildDNSImportPlan(zonePlans[index].zone, zonePlans[index].records, existing, options, reader)
		if err != nil {
			return err
		}
		zonePlans[index].plan = plan
	}
	zonePlans[0].plan.skipped += inputSkipped
	for _, zonePlan := range zonePlans {
		operations := len(zonePlan.plan.posts) + len(zonePlan.plan.deletes)
		if operations <= dnsImportMaxBatchOperations {
			continue
		}
		for _, printable := range zonePlans {
			printDNSImportPlan(a.out, printable.zone, printable.plan)
		}
		if len(zonePlans) == 1 {
			return failf("DNS import needs %d batch operations, exceeding the all-plan-safe limit of %d (Cloudflare's Free-zone batch limit); nothing was changed.", operations, dnsImportMaxBatchOperations)
		}
		return failf("DNS import for zone %s needs %d batch operations, exceeding the all-plan-safe limit of %d (Cloudflare's Free-zone batch limit); nothing was changed.", zonePlan.zone.Name, operations, dnsImportMaxBatchOperations)
	}
	for index := range zonePlans {
		if err := a.addDNSImportAttribution(zonePlans[index].zone, &zonePlans[index].plan, options); err != nil {
			return err
		}
		printDNSImportPlan(a.out, zonePlans[index].zone, zonePlans[index].plan)
	}
	if options.dryRun {
		fmt.Fprintln(a.out, "Dry run: no DNS changes were applied.")
		return nil
	}
	creates, deletes, _ := dnsImportPlanTotals(zonePlans)
	if creates+deletes == 0 {
		fmt.Fprintln(a.out, "No DNS changes to apply.")
		return nil
	}
	if !options.yes {
		confirmed, err := a.confirmDNSImport(reader, zonePlans)
		if err != nil {
			return err
		}
		if !confirmed {
			return plainExitf(1, "Cancelled.")
		}
	}
	return a.applyDNSImportPlans(zonePlans)
}

func (a *App) fetchDNSImportExistingRecords(zonePlan dnsImportZonePlan) ([]map[string]any, error) {
	names := make(map[string]struct{})
	for _, record := range zonePlan.records {
		name := normalizeDNSName(record.Name)
		if name != "" {
			names[name] = struct{}{}
		}
	}
	ordered := make([]string, 0, len(names))
	for name := range names {
		ordered = append(ordered, name)
	}
	sort.Strings(ordered)

	existing := make([]map[string]any, 0)
	seen := make(map[string]struct{})
	for _, name := range ordered {
		records, err := a.fetchDNSRecordsByExactName(a.ctx, zonePlan.zone.ID, name, "")
		if err != nil {
			return nil, err
		}
		for _, record := range records {
			// Treat the exact query as a narrowing request, not as permission to
			// trust a surprising server response or test transport.
			if normalizeDNSName(stringValue(record["name"])) != name {
				continue
			}
			identity := stringValue(record["id"])
			if identity == "" {
				identity = string(compactJSON(record))
			}
			if _, duplicate := seen[identity]; duplicate {
				continue
			}
			seen[identity] = struct{}{}
			existing = append(existing, record)
		}
	}
	return existing, nil
}
