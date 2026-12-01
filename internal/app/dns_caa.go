package app

import (
	"bufio"
	"fmt"
	"io"
	"strconv"
	"strings"
)

const dnsCAAUsageText = `Usage:
  cf dns caa add <fqdn> <flags> <tag> <value> [--ttl <seconds|auto>] [--comment <text>] [--tag <metadata-tag>] [--tags <a,b,c>] [--requested-by 'Full Name <email>'] [--zone <zone>] [--force]
  cf dns caa add <fqdn> --bundle <aws|digicert|google|letsencrypt|sectigo> [options]
  cf dns caa get <fqdn> [--zone <zone>]
  cf dns caa delete <fqdn> <flags> <tag> <value> [--zone <zone>] [--yes|--force|-f]
  cf dns caa delete <fqdn> --bundle <aws|digicert|google|letsencrypt|sectigo> [--zone <zone>] [--yes|--force|-f]
  cf dns caa delete <fqdn> --all [--zone <zone>] [--yes|--force|-f]

Aliases:
  create (add); list, ls, show (get); del, rm, remove (delete)
`

type dnsCAAFields struct {
	flags int
	tag   string
	value string
}

var dnsCAABundles = map[string][]string{
	"aws":         {"amazon.com", "amazontrust.com", "awstrust.com", "amazonaws.com"},
	"digicert":    {"digicert.com"},
	"google":      {"pki.goog"},
	"letsencrypt": {"letsencrypt.org"},
	"sectigo":     {"sectigo.com"},
}

var dnsCAABundleAliases = map[string]string{
	"amazon":       "aws",
	"amazon-acm":   "aws",
	"gts":          "google",
	"lets-encrypt": "letsencrypt",
}

const dnsCAABundleNames = "aws, digicert, google, letsencrypt, sectigo"

func newDNSCAAFields(flagsText, tag, value string) (dnsCAAFields, error) {
	flags, err := strconv.ParseUint(flagsText, 10, 8)
	if err != nil {
		return dnsCAAFields{}, fmt.Errorf("CAA flags must be an integer from 0 through 255 (got %q)", flagsText)
	}
	tag = strings.TrimSpace(tag)
	if tag == "" || strings.ContainsAny(tag, " \t\r\n") {
		return dnsCAAFields{}, fmt.Errorf("CAA tag must be a non-empty value without whitespace")
	}
	if strings.ContainsAny(value, "\r\n") {
		return dnsCAAFields{}, fmt.Errorf("CAA value cannot contain a line break")
	}
	return dnsCAAFields{flags: int(flags), tag: strings.ToLower(tag), value: value}, nil
}

func parseDNSCAAContent(content string) (dnsCAAFields, error) {
	content = strings.TrimSpace(content)
	flagsEnd := strings.IndexAny(content, " \t\r\n")
	if flagsEnd < 1 {
		return dnsCAAFields{}, fmt.Errorf("expected '<flags> <tag> <value>'")
	}
	flagsText := content[:flagsEnd]
	rest := strings.TrimSpace(content[flagsEnd:])
	tagEnd := strings.IndexAny(rest, " \t\r\n")
	if tagEnd < 1 {
		return dnsCAAFields{}, fmt.Errorf("expected '<flags> <tag> <value>'")
	}
	tag := rest[:tagEnd]
	presentedValue := strings.TrimSpace(rest[tagEnd:])
	if presentedValue == "" {
		return dnsCAAFields{}, fmt.Errorf("expected '<flags> <tag> <value>'")
	}
	value := presentedValue
	if strings.HasPrefix(presentedValue, `"`) {
		logical, ok := parsePresentedDNSTXT(presentedValue)
		if !ok {
			return dnsCAAFields{}, fmt.Errorf("invalid quoted CAA value %q", presentedValue)
		}
		value = logical
	}
	return newDNSCAAFields(flagsText, tag, value)
}

func (fields dnsCAAFields) data() map[string]any {
	return map[string]any{
		"flags": fields.flags,
		"tag":   fields.tag,
		"value": fields.value,
	}
}

func (fields dnsCAAFields) content() string {
	var value strings.Builder
	value.WriteByte('"')
	for _, character := range []byte(fields.value) {
		switch {
		case character == '\\' || character == '"':
			value.WriteByte('\\')
			value.WriteByte(character)
		case character < 0x20 || character >= 0x7f:
			fmt.Fprintf(&value, "\\%03d", character)
		default:
			value.WriteByte(character)
		}
	}
	value.WriteByte('"')
	return fmt.Sprintf("%d %s %s", fields.flags, fields.tag, value.String())
}

func (fields dnsCAAFields) equal(other dnsCAAFields) bool {
	return fields.flags == other.flags && strings.EqualFold(fields.tag, other.tag) && fields.value == other.value
}

func dnsCAAFlagValue(value any) (int, bool) {
	switch number := value.(type) {
	case int:
		return number, number >= 0 && number <= 255
	case int64:
		return int(number), number >= 0 && number <= 255
	case uint64:
		return int(number), number <= 255
	case float64:
		integer := int(number)
		return integer, number == float64(integer) && integer >= 0 && integer <= 255
	}
	parsed, err := strconv.ParseUint(strings.TrimSpace(fmt.Sprint(value)), 10, 8)
	if err != nil {
		return 0, false
	}
	return int(parsed), true
}

func dnsCAAFieldsFromRecord(record map[string]any) (dnsCAAFields, bool) {
	if data, ok := record["data"].(map[string]any); ok {
		flags, flagsOK := dnsCAAFlagValue(data["flags"])
		tagValue, tagOK := data["tag"]
		valueValue, valueOK := data["value"]
		if flagsOK && tagOK && valueOK {
			fields, err := newDNSCAAFields(strconv.Itoa(flags), stringValue(tagValue), stringValue(valueValue))
			if err == nil {
				return fields, true
			}
		}
	}
	fields, err := parseDNSCAAContent(stringValue(record["content"]))
	return fields, err == nil
}

func dnsCAABundle(name string) (string, []string, bool) {
	canonical := strings.ToLower(strings.TrimSpace(name))
	if alias, ok := dnsCAABundleAliases[canonical]; ok {
		canonical = alias
	}
	issuers, ok := dnsCAABundles[canonical]
	return canonical, issuers, ok
}

func dnsCAAOptionTakesValue(option string) bool {
	switch option {
	case "--proxied", "--ttl", "--comment", "--requested-by", "--tag", "--tags", "--zone":
		return true
	default:
		return false
	}
}

func extractDNSCAABundleOption(args []string) (string, []string, bool, error) {
	if len(args) == 0 {
		return "", args, false, nil
	}
	remaining := []string{args[0]}
	bundleName := ""
	for index := 1; index < len(args); index++ {
		argument := args[index]
		switch {
		case argument == "--bundle":
			if index+1 >= len(args) {
				return "", nil, false, fmt.Errorf("--bundle requires a value")
			}
			if bundleName != "" {
				return "", nil, false, fmt.Errorf("--bundle may only be specified once")
			}
			bundleName = args[index+1]
			index++
		case strings.HasPrefix(argument, "--bundle="):
			if bundleName != "" {
				return "", nil, false, fmt.Errorf("--bundle may only be specified once")
			}
			bundleName = strings.TrimPrefix(argument, "--bundle=")
			if bundleName == "" {
				return "", nil, false, fmt.Errorf("--bundle requires a value")
			}
		default:
			remaining = append(remaining, argument)
			if dnsCAAOptionTakesValue(argument) && index+1 < len(args) {
				remaining = append(remaining, args[index+1])
				index++
			}
		}
	}
	if bundleName == "" {
		return "", args, false, nil
	}
	canonical, _, ok := dnsCAABundle(bundleName)
	if !ok {
		return "", nil, false, fmt.Errorf("unknown CAA bundle %q; available bundles: %s", bundleName, dnsCAABundleNames)
	}
	return canonical, remaining, true, nil
}

func extractDNSCAABundleOptions(args []string) ([]string, []string, bool, error) {
	if len(args) == 0 {
		return nil, args, false, nil
	}
	remaining := []string{args[0]}
	bundleNames := make([]string, 0, 2)
	seen := make(map[string]bool)
	addBundle := func(name string) error {
		canonical, _, ok := dnsCAABundle(name)
		if !ok {
			return fmt.Errorf("unknown CAA bundle %q; available bundles: %s", name, dnsCAABundleNames)
		}
		if !seen[canonical] {
			seen[canonical] = true
			bundleNames = append(bundleNames, canonical)
		}
		return nil
	}
	for index := 1; index < len(args); index++ {
		argument := args[index]
		switch {
		case argument == "--bundle":
			if index+1 >= len(args) {
				return nil, nil, false, fmt.Errorf("--bundle requires a value")
			}
			if err := addBundle(args[index+1]); err != nil {
				return nil, nil, false, err
			}
			index++
		case strings.HasPrefix(argument, "--bundle="):
			if err := addBundle(strings.TrimPrefix(argument, "--bundle=")); err != nil {
				return nil, nil, false, err
			}
		default:
			remaining = append(remaining, argument)
			if dnsCAAOptionTakesValue(argument) && index+1 < len(args) {
				remaining = append(remaining, args[index+1])
				index++
			}
		}
	}
	if len(bundleNames) == 0 {
		return nil, args, false, nil
	}
	return bundleNames, remaining, true, nil
}

func dnsCAABundleRecords(issuers []string) []dnsCAAFields {
	records := make([]dnsCAAFields, 0, len(issuers)*2)
	for _, tag := range []string{"issue", "issuewild"} {
		for _, issuer := range issuers {
			records = append(records, dnsCAAFields{flags: 0, tag: tag, value: issuer})
		}
	}
	return records
}

func dnsCAABundleIssuers(bundleNames []string) ([]string, bool) {
	if len(bundleNames) == 0 {
		return nil, false
	}
	issuers := make([]string, 0, len(bundleNames))
	seen := make(map[string]bool)
	for _, bundleName := range bundleNames {
		_, bundleIssuers, ok := dnsCAABundle(bundleName)
		if !ok {
			return nil, false
		}
		for _, issuer := range bundleIssuers {
			key := strings.ToLower(issuer)
			if !seen[key] {
				seen[key] = true
				issuers = append(issuers, issuer)
			}
		}
	}
	return issuers, true
}

func dnsCAABundleRecordTags(existing, bundleNames []string, issuer string) []string {
	tags := append([]string(nil), existing...)
	seen := make(map[string]bool, len(tags)+len(bundleNames))
	for _, tag := range tags {
		seen[strings.ToLower(tag)] = true
	}
	for _, bundleName := range bundleNames {
		canonical, issuers, ok := dnsCAABundle(bundleName)
		if !ok {
			continue
		}
		for _, bundleIssuer := range issuers {
			if !strings.EqualFold(bundleIssuer, issuer) {
				continue
			}
			tag := "caa-" + canonical
			key := strings.ToLower(tag)
			if !seen[key] {
				seen[key] = true
				tags = append(tags, tag)
			}
			break
		}
	}
	return tags
}

func dnsCAABundleRecordKey(fields dnsCAAFields) string {
	return strconv.Itoa(fields.flags) + "\x00" + strings.ToLower(fields.tag) + "\x00" + fields.value
}

func normalizeDNSCAAWriteArguments(args []string) ([]string, error) {
	rdataStart := -1
	switch {
	case len(args) >= 2 && strings.EqualFold(args[1], "CAA"):
		rdataStart = 2
	case len(args) >= 3 && strings.EqualFold(args[1], "IN") && strings.EqualFold(args[2], "CAA"):
		rdataStart = 3
	case len(args) >= 4 && allDigits(args[1]) && strings.EqualFold(args[2], "IN") && strings.EqualFold(args[3], "CAA"):
		rdataStart = 4
	}
	if rdataStart < 0 || len(args) < rdataStart+3 {
		return args, nil
	}
	// A presentation-format content argument already contains whitespace and is
	// handled by parseDNSCAAContent after the normal DNS argument parser runs.
	if strings.ContainsAny(args[rdataStart], " \t\r\n") {
		return args, nil
	}
	fields, err := newDNSCAAFields(args[rdataStart], args[rdataStart+1], args[rdataStart+2])
	if err != nil {
		return nil, err
	}
	normalized := make([]string, 0, len(args)-2)
	normalized = append(normalized, args[:rdataStart]...)
	normalized = append(normalized, fields.content())
	normalized = append(normalized, args[rdataStart+3:]...)
	return normalized, nil
}

func normalizeDNSCAABindDeleteArguments(args []string) ([]string, bool) {
	rdataStart := -1
	switch {
	case len(args) >= 2 && strings.EqualFold(args[1], "CAA"):
		rdataStart = 2
	case len(args) >= 3 && strings.EqualFold(args[1], "IN") && strings.EqualFold(args[2], "CAA"):
		rdataStart = 3
	case len(args) >= 4 && allDigits(args[1]) && strings.EqualFold(args[2], "IN") && strings.EqualFold(args[3], "CAA"):
		rdataStart = 4
	}
	if rdataStart >= 0 && len(args) > rdataStart {
		firstRData := args[rdataStart]
		if firstRData == "--zone" || strings.HasPrefix(firstRData, "--zone=") || firstRData == "--yes" || firstRData == "--force" || firstRData == "-f" || firstRData == "--include-subdomains" {
			return nil, false
		}
	}
	if rdataStart < 0 || len(args) < rdataStart+3 {
		return nil, false
	}
	normalized := make([]string, 0, len(args)-2)
	normalized = append(normalized, args[0], args[rdataStart], args[rdataStart+1], args[rdataStart+2])
	normalized = append(normalized, args[rdataStart+3:]...)
	return normalized, true
}

func (a *App) runDNSCAA(args []string) error {
	if len(args) == 0 {
		io.WriteString(a.out, dnsCAAUsageText)
		return silentExit(1)
	}
	action := args[0]
	rest := args[1:]
	switch action {
	case "add", "create":
		return a.runDNSCAAAdd(rest)
	case "get", "list", "ls", "show":
		return a.runDNSCAAGet(rest)
	case "delete", "del", "rm", "remove":
		return a.runDNSCAADelete(rest)
	default:
		io.WriteString(a.out, dnsCAAUsageText)
		return silentExit(1)
	}
}

func (a *App) runDNSCAAAdd(args []string) error {
	bundleNames, remaining, hasBundle, err := extractDNSCAABundleOptions(args)
	if err != nil {
		return failf("Invalid CAA bundle: %v", err)
	}
	if hasBundle {
		return a.runDNSCAABundleAdd(bundleNames, remaining)
	}
	if len(args) < 4 {
		return failf("Usage: cf dns caa add <fqdn> <flags> <tag> <value> [options]")
	}
	fields, err := newDNSCAAFields(args[1], args[2], args[3])
	if err != nil {
		return failf("Invalid CAA record: %v", err)
	}
	writeArgs := []string{args[0], "CAA", fields.content()}
	writeArgs = append(writeArgs, args[4:]...)
	return a.runDNSWrite("add", writeArgs)
}

func (a *App) runDNSCAABundleAdd(bundleNames []string, args []string) error {
	if len(args) == 0 {
		return failf("Usage: cf dns caa add <fqdn> --bundle <name> [--bundle <name> ...] [options]")
	}
	issuers, ok := dnsCAABundleIssuers(bundleNames)
	if !ok {
		return failf("Unknown CAA bundle; available bundles: %s.", dnsCAABundleNames)
	}
	bundleLabel := strings.Join(bundleNames, ",")
	records := dnsCAABundleRecords(issuers)
	writeArgs := []string{args[0], "CAA", records[0].content()}
	writeArgs = append(writeArgs, args[1:]...)
	options, err := a.parseDNSWrite(writeArgs)
	if err != nil {
		return err
	}
	if !options.rrset && !options.force {
		options.force = true
	}
	zone, err := a.resolveZone(a.ctx, options.name, options.zone)
	if err != nil {
		return err
	}
	collection := fmt.Sprintf("%s/zones/%s/dns_records", a.client.base, zone.ID)
	for _, fields := range records {
		recordOptions := options
		recordOptions.content = fields.content()
		recordOptions.data = fields.data()
		recordOptions.tags = dnsCAABundleRecordTags(options.tags, bundleNames, fields.value)
		if err := a.runDNSAdd(zone, collection, recordOptions); err != nil {
			return failf("CAA bundles %s stopped while adding %s: %v", bundleLabel, fields.content(), err)
		}
	}
	return nil
}

func (a *App) runDNSCAAGet(args []string) error {
	if len(args) == 0 {
		return failf("Usage: cf dns caa get <fqdn> [--zone <zone>]")
	}
	getArgs := []string{args[0], "CAA"}
	getArgs = append(getArgs, args[1:]...)
	return a.runDNSGet(getArgs)
}

func normalizeDNSCAADeleteAllArguments(args []string) ([]string, bool, error) {
	if len(args) == 0 {
		return nil, false, nil
	}
	allCount := 0
	for _, argument := range args[1:] {
		if argument == "--all" {
			allCount++
		}
	}
	if allCount == 0 {
		return nil, false, nil
	}
	if allCount > 1 {
		return nil, true, fmt.Errorf("--all may only be specified once")
	}

	deleteArgs := []string{args[0], "CAA"}
	for index := 1; index < len(args); index++ {
		argument := args[index]
		switch {
		case argument == "--all":
			continue
		case argument == "--zone":
			if index+1 >= len(args) || strings.HasPrefix(args[index+1], "-") {
				return nil, true, fmt.Errorf("--zone requires a value")
			}
			deleteArgs = append(deleteArgs, argument, args[index+1])
			index++
		case strings.HasPrefix(argument, "--zone="):
			if strings.TrimPrefix(argument, "--zone=") == "" {
				return nil, true, fmt.Errorf("--zone requires a value")
			}
			deleteArgs = append(deleteArgs, argument)
		case argument == "--yes" || argument == "--force" || argument == "-f":
			deleteArgs = append(deleteArgs, argument)
		default:
			return nil, true, fmt.Errorf("--all cannot be combined with %q", argument)
		}
	}
	return deleteArgs, true, nil
}

func (a *App) runDNSCAADelete(args []string) error {
	bundleNames, remaining, hasBundle, err := extractDNSCAABundleOptions(args)
	if err != nil {
		return failf("Invalid CAA bundle: %v", err)
	}
	allDeleteArgs, hasAll, err := normalizeDNSCAADeleteAllArguments(remaining)
	if err != nil {
		return failf("Invalid CAA --all deletion: %v", err)
	}
	if hasBundle && hasAll {
		return failf("Invalid CAA deletion: --all cannot be combined with --bundle.")
	}
	if hasAll {
		return a.runDNSDelete(allDeleteArgs)
	}
	if hasBundle {
		return a.runDNSCAABundleDelete(bundleNames, remaining)
	}
	if len(args) < 4 {
		return failf("Usage: cf dns caa delete <fqdn> <flags> <tag> <value> [--zone <zone>] [--yes|--force|-f]")
	}
	name := normalizeDNSName(args[0])
	if name == "" {
		return failf("DNS record name cannot be empty.")
	}
	wanted, err := newDNSCAAFields(args[1], args[2], args[3])
	if err != nil {
		return failf("Invalid CAA record: %v", err)
	}
	zoneHint := a.env.Get("CF_ZONE_ID")
	force := false
	var unknown []string
	remaining = args[4:]
	for len(remaining) > 0 {
		arg := remaining[0]
		remaining = remaining[1:]
		switch {
		case arg == "--zone":
			if len(remaining) == 0 {
				return failf("--zone requires a value.")
			}
			zoneHint, remaining = remaining[0], remaining[1:]
		case strings.HasPrefix(arg, "--zone="):
			zoneHint = strings.TrimPrefix(arg, "--zone=")
		case arg == "--yes" || arg == "--force" || arg == "-f":
			force = true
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
	records, err := a.fetchDNSRecords(a.ctx, zone.ID, name, "CAA")
	if err != nil {
		return err
	}
	matches := make([]map[string]any, 0, len(records))
	seenIDs := make(map[string]bool, len(records))
	for _, record := range records {
		id := stringValue(record["id"])
		fields, ok := dnsCAAFieldsFromRecord(record)
		if id == "" || seenIDs[id] || normalizeDNSName(stringValue(record["name"])) != name || !strings.EqualFold(stringValue(record["type"]), "CAA") || !ok || !fields.equal(wanted) {
			continue
		}
		seenIDs[id] = true
		matches = append(matches, record)
	}
	if len(matches) == 0 {
		return failf("No matching CAA record found for %s: %s.", name, wanted.content())
	}
	if !force {
		noun := "records"
		if len(matches) == 1 {
			noun = "record"
		}
		fmt.Fprintf(a.err, "The following CAA %s will be permanently deleted:\n", noun)
		printDNSRecords(a.err, matches)
		fmt.Fprintf(a.err, "Delete %d CAA %s? [y/N] ", len(matches), noun)
		answer, readErr := bufio.NewReader(a.in).ReadString('\n')
		if readErr != nil {
			fmt.Fprintln(a.err)
			return failf("Confirmation input is unavailable; rerun with --yes (or --force) for non-interactive deletion.")
		}
		switch strings.ToLower(strings.TrimSpace(answer)) {
		case "y", "yes":
		default:
			return plainExitf(1, "Cancelled.")
		}
	}
	for _, record := range matches {
		id := stringValue(record["id"])
		if err := a.deleteDNSRecord(zone.ID, id); err != nil {
			return err
		}
		content := stringValue(record["content"])
		if content == "" {
			content = wanted.content()
		}
		a.println("deleted CAA %s -> %s  id=%s", stringValue(record["name"]), content, id)
	}
	return nil
}

func (a *App) runDNSCAABundleDelete(bundleNames []string, args []string) error {
	if len(args) == 0 {
		return failf("Usage: cf dns caa delete <fqdn> --bundle <name> [--bundle <name> ...] [--zone <zone>] [--yes|--force|-f]")
	}
	name := normalizeDNSName(args[0])
	if name == "" {
		return failf("DNS record name cannot be empty.")
	}
	issuers, ok := dnsCAABundleIssuers(bundleNames)
	if !ok {
		return failf("Unknown CAA bundle; available bundles: %s.", dnsCAABundleNames)
	}
	bundleLabel := strings.Join(bundleNames, ",")
	zoneHint := a.env.Get("CF_ZONE_ID")
	force := false
	var unknown []string
	for remaining := args[1:]; len(remaining) > 0; {
		argument := remaining[0]
		remaining = remaining[1:]
		switch {
		case argument == "--zone":
			if len(remaining) == 0 {
				return failf("--zone requires a value.")
			}
			zoneHint, remaining = remaining[0], remaining[1:]
		case strings.HasPrefix(argument, "--zone="):
			zoneHint = strings.TrimPrefix(argument, "--zone=")
		case argument == "--yes" || argument == "--force" || argument == "-f":
			force = true
		default:
			unknown = append(unknown, argument)
		}
	}
	if len(unknown) > 0 {
		return failf("Unknown argument: %s", strings.Join(unknown, " "))
	}
	zone, err := a.resolveZone(a.ctx, name, zoneHint)
	if err != nil {
		return err
	}
	records, err := a.fetchDNSRecords(a.ctx, zone.ID, name, "CAA")
	if err != nil {
		return err
	}
	desired := make(map[string]bool, len(issuers)*2)
	for _, fields := range dnsCAABundleRecords(issuers) {
		desired[dnsCAABundleRecordKey(fields)] = true
	}
	matches := make([]map[string]any, 0, len(desired))
	found := make(map[string]bool, len(desired))
	seenIDs := make(map[string]bool, len(records))
	for _, record := range records {
		id := stringValue(record["id"])
		fields, valid := dnsCAAFieldsFromRecord(record)
		key := dnsCAABundleRecordKey(fields)
		if id == "" || seenIDs[id] || normalizeDNSName(stringValue(record["name"])) != name || !strings.EqualFold(stringValue(record["type"]), "CAA") || !valid || !desired[key] {
			continue
		}
		seenIDs[id] = true
		found[key] = true
		matches = append(matches, record)
	}
	if len(matches) == 0 {
		fmt.Fprintf(a.err, "CAA bundles %s are already absent from %s; nothing to remove.\n", bundleLabel, name)
		return nil
	}
	if len(found) < len(desired) {
		fmt.Fprintf(a.err, "Warning: found %d of %d CAA bundles %s members at %s; removing the members that are present.\n", len(found), len(desired), bundleLabel, name)
	}
	if !force {
		noun := "records"
		if len(matches) == 1 {
			noun = "record"
		}
		fmt.Fprintf(a.err, "The following %d CAA bundles %s %s will be permanently deleted:\n", len(matches), bundleLabel, noun)
		printDNSRecords(a.err, matches)
		fmt.Fprintf(a.err, "Delete %d CAA %s? [y/N] ", len(matches), noun)
		answer, readErr := bufio.NewReader(a.in).ReadString('\n')
		if readErr != nil {
			fmt.Fprintln(a.err)
			return failf("Confirmation input is unavailable; rerun with --yes (or --force) for non-interactive deletion.")
		}
		switch strings.ToLower(strings.TrimSpace(answer)) {
		case "y", "yes":
		default:
			return plainExitf(1, "Cancelled.")
		}
	}
	for _, record := range matches {
		id := stringValue(record["id"])
		if err := a.deleteDNSRecord(zone.ID, id); err != nil {
			return err
		}
		content := stringValue(record["content"])
		if content == "" {
			if fields, valid := dnsCAAFieldsFromRecord(record); valid {
				content = fields.content()
			}
		}
		a.println("deleted CAA %s -> %s  id=%s  bundle=%s", stringValue(record["name"]), content, id, bundleLabel)
	}
	return nil
}
