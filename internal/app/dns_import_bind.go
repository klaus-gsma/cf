package app

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"strconv"
	"strings"
)

const dnsImportScannerLimit = 1024 * 1024

type dnsTXTSingletonKind string

const (
	dnsTXTSingletonNone   dnsTXTSingletonKind = ""
	dnsTXTSingletonSPF    dnsTXTSingletonKind = "spf"
	dnsTXTSingletonDKIM   dnsTXTSingletonKind = "dkim"
	dnsTXTSingletonDMARC  dnsTXTSingletonKind = "dmarc"
	dnsTXTSingletonMTASTS dnsTXTSingletonKind = "mta-sts"
	dnsTXTSingletonTLSRPT dnsTXTSingletonKind = "tls-rpt"
)

// dnsImportRecord is the parser/planner boundary for a BIND import. Content
// retains the DNS presentation form (including TXT character-string chunks),
// while TXTValue contains the decoded concatenation used for comparison.
type dnsImportRecord struct {
	Line            int
	Name            string
	RecordType      string
	Content         string
	TTL             int
	TTLExplicit     bool
	Proxied         bool
	ProxiedExplicit bool
	Comment         string
	Tags            []string
	// Priority is separate from Content in Cloudflare's MX, SRV, and URI
	// record representation. A pointer preserves a valid zero priority.
	Priority     *int
	Data         map[string]any
	Settings     map[string]any
	TXTValue     string
	TXTSingleton dnsTXTSingletonKind
}

func (record dnsImportRecord) writeOptions() dnsWriteOptions {
	return dnsWriteOptions{
		name:            record.Name,
		recordType:      record.RecordType,
		content:         record.Content,
		proxied:         record.Proxied,
		proxiedExplicit: record.ProxiedExplicit,
		ttl:             record.TTL,
		ttlExplicit:     record.TTLExplicit,
		comment:         record.Comment,
		tags:            append([]string(nil), record.Tags...),
	}
}

func (record dnsImportRecord) payload() map[string]any {
	options := record.writeOptions()
	if record.RecordType == "TXT" {
		// Content preserves the BIND presentation for display and diagnostics;
		// the JSON API expects the logical value represented by those chunks.
		options.content = record.TXTValue
	}
	payload := dnsPayload(options)
	if record.Priority != nil && (record.RecordType == "MX" || record.RecordType == "URI") {
		payload["priority"] = *record.Priority
	}
	if len(record.Data) > 0 {
		delete(payload, "content")
		data := make(map[string]any, len(record.Data))
		for key, value := range record.Data {
			data[key] = value
		}
		payload["data"] = data
	}
	if len(record.Settings) > 0 {
		settings := make(map[string]any, len(record.Settings))
		for key, value := range record.Settings {
			// Proxied CNAMEs are always flattened, and Cloudflare documents the
			// per-record flatten_cname setting as unavailable for them.
			if key == "flatten_cname" && record.Proxied {
				continue
			}
			settings[key] = value
		}
		if len(settings) > 0 {
			payload["settings"] = settings
		}
	}
	return payload
}

type dnsBindStatement struct {
	line         int
	ownerOmitted bool
	text         string
	comments     []string
}

type dnsBindToken struct {
	raw    string
	quoted bool
}

// parseDNSImport parses records without performing network or filesystem I/O.
// It intentionally rejects $INCLUDE: imports must not gain ambient authority
// to read another path merely because the input contains a directive.
func parseDNSImport(reader io.Reader, defaultOrigin string) ([]dnsImportRecord, error) {
	state, err := newDNSBindParserState(defaultOrigin)
	if err != nil {
		return nil, err
	}
	records := make([]dnsImportRecord, 0)
	err = walkDNSBindStatements(reader, func(statement dnsBindStatement) error {
		record, isRecord, err := state.parse(statement)
		if err != nil {
			return err
		}
		if isRecord {
			records = append(records, record)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return records, nil
}

type dnsBindParserState struct {
	origin        string
	defaultTTL    int
	defaultTTLSet bool
	lastOwner     string
}

func newDNSBindParserState(defaultOrigin string) (*dnsBindParserState, error) {
	originInput := strings.TrimSpace(defaultOrigin)
	origin := normalizeDNSName(originInput)
	if originInput == "." {
		origin = "."
	}
	if origin != "" {
		if err := validateDNSBindResolvedName(origin); err != nil {
			return nil, fmt.Errorf("invalid default origin: %w", err)
		}
	}
	return &dnsBindParserState{origin: origin, defaultTTL: 1}, nil
}

func (state *dnsBindParserState) parse(statement dnsBindStatement) (dnsImportRecord, bool, error) {
	var empty dnsImportRecord
	tokens, err := lexDNSBindStatement(statement.text)
	if err != nil {
		return empty, false, dnsBindLineError(statement.line, err)
	}
	if len(tokens) == 0 {
		return empty, false, nil
	}

	first, err := decodeDNSBindToken(tokens[0])
	if err != nil {
		return empty, false, dnsBindLineError(statement.line, err)
	}
	if strings.HasPrefix(first, "$") {
		switch strings.ToUpper(first) {
		case "$ORIGIN":
			if len(tokens) != 2 {
				return empty, false, dnsBindLineError(statement.line, fmt.Errorf("$ORIGIN requires one domain name"))
			}
			if err := validateDNSBindNameToken(tokens[1], "$ORIGIN"); err != nil {
				return empty, false, dnsBindLineError(statement.line, err)
			}
			value, err := decodeDNSBindToken(tokens[1])
			if err != nil {
				return empty, false, dnsBindLineError(statement.line, err)
			}
			state.origin, err = resolveDNSBindName(value, state.origin)
			if err != nil {
				return empty, false, dnsBindLineError(statement.line, fmt.Errorf("invalid $ORIGIN: %w", err))
			}
		case "$TTL":
			if len(tokens) != 2 {
				return empty, false, dnsBindLineError(statement.line, fmt.Errorf("$TTL requires one value"))
			}
			value, err := decodeDNSBindToken(tokens[1])
			if err != nil {
				return empty, false, dnsBindLineError(statement.line, err)
			}
			var looksLikeTTL bool
			state.defaultTTL, looksLikeTTL, err = parseDNSBindTTL(value)
			if err != nil {
				return empty, false, dnsBindLineError(statement.line, fmt.Errorf("invalid $TTL: %w", err))
			}
			if !looksLikeTTL {
				return empty, false, dnsBindLineError(statement.line, fmt.Errorf("invalid $TTL %q", value))
			}
			state.defaultTTLSet = true
		case "$INCLUDE":
			return empty, false, dnsBindLineError(statement.line, fmt.Errorf("$INCLUDE is not supported"))
		default:
			return empty, false, dnsBindLineError(statement.line, fmt.Errorf("unsupported directive %s", first))
		}
		return empty, false, nil
	}

	record, owner, err := parseDNSBindRecord(statement, tokens, state.origin, state.lastOwner, state.defaultTTL, state.defaultTTLSet)
	if err != nil {
		return empty, false, dnsBindLineError(statement.line, err)
	}
	state.lastOwner = owner
	return record, true, nil
}

func parseDNSBindRecord(statement dnsBindStatement, tokens []dnsBindToken, origin, lastOwner string, defaultTTL int, defaultTTLSet bool) (dnsImportRecord, string, error) {
	record := dnsImportRecord{Line: statement.line, TTL: 1}
	index := 0
	owner := lastOwner
	if !statement.ownerOmitted {
		if err := validateDNSBindNameToken(tokens[index], "owner"); err != nil {
			return record, lastOwner, err
		}
		value, err := decodeDNSBindToken(tokens[index])
		if err != nil {
			return record, lastOwner, err
		}
		owner, err = resolveDNSBindName(value, origin)
		if err != nil {
			return record, lastOwner, fmt.Errorf("invalid owner %q: %w", value, err)
		}
		index++
	} else if owner == "" {
		return record, lastOwner, fmt.Errorf("owner is omitted before any owner has been declared")
	}

	ttl, ttlSet := defaultTTL, defaultTTLSet
	classSet := false
	for index < len(tokens) {
		value, err := decodeDNSBindToken(tokens[index])
		if err != nil {
			return record, lastOwner, err
		}
		upper := strings.ToUpper(value)
		if upper == "IN" {
			if classSet {
				return record, lastOwner, fmt.Errorf("record class IN is repeated")
			}
			classSet = true
			index++
			continue
		}
		if upper == "CH" || upper == "HS" || upper == "NONE" || upper == "ANY" {
			return record, lastOwner, fmt.Errorf("DNS class %s is not supported; imports must use IN", upper)
		}
		parsedTTL, looksLikeTTL, err := parseDNSBindTTL(value)
		if looksLikeTTL {
			if err != nil {
				return record, lastOwner, fmt.Errorf("invalid TTL %q: %w", value, err)
			}
			if ttlSet && !defaultTTLSet {
				return record, lastOwner, fmt.Errorf("record TTL is repeated")
			}
			ttl, ttlSet = parsedTTL, true
			defaultTTLSet = false // a second inline TTL is still detected
			index++
			continue
		}
		break
	}
	if index >= len(tokens) {
		return record, lastOwner, fmt.Errorf("record type is missing")
	}

	recordType, err := decodeDNSBindToken(tokens[index])
	if err != nil {
		return record, lastOwner, err
	}
	recordType = strings.ToUpper(recordType)
	if !dnsRecordTypePattern.MatchString(recordType) {
		return record, lastOwner, fmt.Errorf("invalid DNS record type %q", recordType)
	}
	index++
	if index >= len(tokens) {
		return record, lastOwner, fmt.Errorf("%s record content is missing", recordType)
	}

	content, txtValue, priority, data, err := normalizeDNSBindRData(recordType, tokens[index:], origin)
	if err != nil {
		return record, lastOwner, err
	}
	metadata, err := parseDNSBindMetadata(statement.comments)
	if err != nil {
		return record, lastOwner, err
	}
	if metadata.proxiedExplicit && metadata.proxied && !dnsTypeSupportsProxy(recordType) {
		return record, lastOwner, fmt.Errorf("DNS record type %s cannot be proxied", recordType)
	}
	if metadata.flattenCNAME && recordType != "CNAME" {
		return record, lastOwner, fmt.Errorf("cf-flatten-cname is only valid for CNAME records")
	}

	record.Name = owner
	record.RecordType = recordType
	record.Content = content
	record.TTL = ttl
	record.TTLExplicit = ttlSet
	record.Proxied = metadata.proxied
	record.ProxiedExplicit = metadata.proxiedExplicit
	record.Comment = metadata.comment
	record.Tags = metadata.tags
	record.Priority = priority
	record.Data = data
	if metadata.flattenCNAME {
		record.Settings = map[string]any{"flatten_cname": true}
	}
	record.TXTValue = txtValue
	if recordType == "TXT" {
		record.TXTSingleton = classifyCanonicalDNSTXTSingleton(owner, txtValue)
	}
	return record, owner, nil
}

func dnsBindLineError(line int, err error) error {
	return fmt.Errorf("line %d: %w", line, err)
}

func scanDNSBindStatements(reader io.Reader) ([]dnsBindStatement, error) {
	statements := make([]dnsBindStatement, 0)
	err := walkDNSBindStatements(reader, func(statement dnsBindStatement) error {
		statements = append(statements, statement)
		return nil
	})
	return statements, err
}

func walkDNSBindStatements(reader io.Reader, visit func(dnsBindStatement) error) error {
	scanner := bufio.NewScanner(reader)
	scanner.Buffer(make([]byte, 4096), dnsImportScannerLimit)
	var text strings.Builder
	var comments []string
	startLine, parenDepth := 0, 0
	ownerOmitted := false

	for lineNumber := 1; scanner.Scan(); lineNumber++ {
		line := strings.TrimSuffix(scanner.Text(), "\r")
		code, comment, nextDepth, err := splitDNSBindPhysicalLine(line, parenDepth)
		if err != nil {
			return dnsBindLineError(lineNumber, err)
		}
		trimmed := strings.TrimSpace(code)
		if startLine == 0 && trimmed != "" {
			startLine = lineNumber
			ownerOmitted = len(code) > 0 && (code[0] == ' ' || code[0] == '\t')
		}
		if trimmed != "" {
			if text.Len() > 0 {
				text.WriteByte(' ')
			}
			text.WriteString(trimmed)
		}
		if value := strings.TrimSpace(comment); value != "" && startLine != 0 {
			comments = append(comments, value)
		}
		parenDepth = nextDepth
		if startLine != 0 && parenDepth == 0 {
			statement := dnsBindStatement{
				line: startLine, ownerOmitted: ownerOmitted, text: text.String(), comments: comments,
			}
			if err := visit(statement); err != nil {
				return err
			}
			text.Reset()
			comments = nil
			startLine = 0
			ownerOmitted = false
		}
	}
	if err := scanner.Err(); err != nil {
		return fmt.Errorf("read zone file: %w", err)
	}
	if parenDepth != 0 {
		return dnsBindLineError(startLine, fmt.Errorf("unclosed parenthesized record"))
	}
	return nil
}

func splitDNSBindPhysicalLine(line string, initialDepth int) (string, string, int, error) {
	var code strings.Builder
	inQuote, escaped := false, false
	depth := initialDepth
	for index := 0; index < len(line); index++ {
		char := line[index]
		if escaped {
			code.WriteByte(char)
			escaped = false
			continue
		}
		if char == '\\' {
			code.WriteByte(char)
			escaped = true
			continue
		}
		if char == '"' {
			inQuote = !inQuote
			code.WriteByte(char)
			continue
		}
		if !inQuote {
			switch char {
			case ';':
				return code.String(), line[index+1:], depth, nil
			case '(':
				depth++
				code.WriteByte(' ')
				continue
			case ')':
				depth--
				if depth < 0 {
					return "", "", depth, fmt.Errorf("unexpected closing parenthesis")
				}
				code.WriteByte(' ')
				continue
			}
		}
		code.WriteByte(char)
	}
	if inQuote {
		return "", "", depth, fmt.Errorf("unterminated quoted string")
	}
	return code.String(), "", depth, nil
}

func lexDNSBindStatement(text string) ([]dnsBindToken, error) {
	tokens := make([]dnsBindToken, 0)
	for offset := 0; offset < len(text); {
		for offset < len(text) && (text[offset] == ' ' || text[offset] == '\t' || text[offset] == '\r' || text[offset] == '\n') {
			offset++
		}
		if offset == len(text) {
			break
		}
		start := offset
		quoted := text[offset] == '"'
		if quoted {
			offset++
			closed := false
			for offset < len(text) {
				if text[offset] == '\\' {
					offset += 2
					continue
				}
				if text[offset] == '"' {
					offset++
					closed = true
					break
				}
				offset++
			}
			if !closed {
				return nil, fmt.Errorf("unterminated quoted string")
			}
			if offset < len(text) && text[offset] != ' ' && text[offset] != '\t' && text[offset] != '\r' && text[offset] != '\n' {
				return nil, fmt.Errorf("quoted character-string must be separated from the next token")
			}
		} else {
			inQuote := false
			for offset < len(text) {
				if !inQuote && (text[offset] == ' ' || text[offset] == '\t' || text[offset] == '\r' || text[offset] == '\n') {
					break
				}
				if text[offset] == '\\' {
					if offset+1 >= len(text) {
						return nil, fmt.Errorf("trailing escape")
					}
					offset += 2
					continue
				}
				if text[offset] == '"' {
					inQuote = !inQuote
					offset++
					continue
				}
				offset++
			}
			if inQuote {
				return nil, fmt.Errorf("unterminated quoted substring")
			}
		}
		tokens = append(tokens, dnsBindToken{raw: text[start:offset], quoted: quoted})
	}
	return tokens, nil
}

func decodeDNSBindToken(token dnsBindToken) (string, error) {
	value := token.raw
	if token.quoted {
		if len(value) < 2 || value[0] != '"' || value[len(value)-1] != '"' {
			return "", fmt.Errorf("invalid quoted character-string")
		}
		value = value[1 : len(value)-1]
	}
	var decoded strings.Builder
	for offset := 0; offset < len(value); offset++ {
		if value[offset] != '\\' {
			decoded.WriteByte(value[offset])
			continue
		}
		if offset+1 >= len(value) {
			return "", fmt.Errorf("trailing escape")
		}
		if offset+3 < len(value) && isDNSDecimal(value[offset+1]) && isDNSDecimal(value[offset+2]) && isDNSDecimal(value[offset+3]) {
			number, _ := strconv.Atoi(value[offset+1 : offset+4])
			if number > 255 {
				return "", fmt.Errorf("decimal escape \\%s exceeds 255", value[offset+1:offset+4])
			}
			decoded.WriteByte(byte(number))
			offset += 3
			continue
		}
		decoded.WriteByte(value[offset+1])
		offset++
	}
	return decoded.String(), nil
}

func parseDNSBindTTL(value string) (int, bool, error) {
	if strings.EqualFold(value, "auto") {
		return 1, true, nil
	}
	if value == "" || value[0] < '0' || value[0] > '9' {
		return 0, false, nil
	}
	var total uint64
	for offset := 0; offset < len(value); {
		start := offset
		for offset < len(value) && value[offset] >= '0' && value[offset] <= '9' {
			offset++
		}
		if start == offset {
			return 0, true, fmt.Errorf("expected a number")
		}
		number, err := strconv.ParseUint(value[start:offset], 10, 64)
		if err != nil {
			return 0, true, fmt.Errorf("value is too large")
		}
		multiplier := uint64(1)
		if offset < len(value) {
			switch value[offset] {
			case 'w', 'W':
				multiplier = 7 * 24 * 60 * 60
			case 'd', 'D':
				multiplier = 24 * 60 * 60
			case 'h', 'H':
				multiplier = 60 * 60
			case 'm', 'M':
				multiplier = 60
			case 's', 'S':
				multiplier = 1
			default:
				return 0, true, fmt.Errorf("unknown duration suffix %q", value[offset:])
			}
			offset++
		}
		if number > math.MaxUint32/multiplier || total > math.MaxUint32-number*multiplier {
			return 0, true, fmt.Errorf("TTL exceeds 4294967295 seconds")
		}
		total += number * multiplier
	}
	return int(total), true, nil
}

func resolveDNSBindName(value, origin string) (string, error) {
	value = strings.TrimSpace(value)
	if value == "@" {
		if origin == "" {
			return "", fmt.Errorf("@ requires an origin")
		}
		if err := validateDNSBindResolvedName(origin); err != nil {
			return "", err
		}
		if origin == "." {
			return ".", nil
		}
		return normalizeDNSName(origin), nil
	}
	if !strings.HasSuffix(value, ".") {
		if origin == "" {
			return "", fmt.Errorf("relative name %q requires an origin", value)
		}
		if origin != "." {
			value += "." + origin
		}
	}
	return canonicalDNSAbsoluteName(value)
}

// Keep the root label distinct from an empty or malformed target. Stripping
// the final dot before checking for empty labels would turn ".." into ".".
func canonicalDNSAbsoluteName(value string) (string, error) {
	if value == "." {
		return ".", nil
	}
	if strings.HasSuffix(value, "..") {
		return "", fmt.Errorf("domain name %q contains an empty label", value)
	}
	value = strings.TrimSuffix(value, ".")
	if err := validateDNSBindResolvedName(value); err != nil {
		return "", err
	}
	return strings.ToLower(value), nil
}

func validateDNSBindNameToken(token dnsBindToken, field string) error {
	if token.quoted {
		return fmt.Errorf("%s DNS name cannot be quoted", field)
	}
	if strings.Contains(token.raw, `\`) {
		return fmt.Errorf("%s DNS name uses escaped characters, which this importer does not support", field)
	}
	return nil
}

func validateDNSBindResolvedName(value string) error {
	if value == "." {
		return nil
	}
	if value == "" {
		return fmt.Errorf("domain name is empty")
	}
	if strings.HasPrefix(value, ".") || strings.HasSuffix(value, ".") || strings.Contains(value, "..") {
		return fmt.Errorf("domain name %q contains an empty label", value)
	}
	if len(value) > 253 {
		return fmt.Errorf("domain name %q exceeds 253 bytes", value)
	}
	for _, label := range strings.Split(value, ".") {
		if len(label) > 63 {
			return fmt.Errorf("domain name %q contains a label longer than 63 bytes", value)
		}
		for _, char := range []byte(label) {
			if char == '\\' {
				return fmt.Errorf("domain name %q uses escaped characters, which this importer does not support", value)
			}
			if char < 0x21 || char > 0x7e {
				return fmt.Errorf("domain name %q contains non-ASCII or control characters; use its Punycode form", value)
			}
		}
	}
	return nil
}

func normalizeDNSBindRData(recordType string, tokens []dnsBindToken, origin string) (string, string, *int, map[string]any, error) {
	if recordType == "TXT" {
		presentation := make([]string, 0, len(tokens))
		var logical strings.Builder
		for _, token := range tokens {
			value, err := decodeDNSBindToken(token)
			if err != nil {
				return "", "", nil, nil, fmt.Errorf("invalid TXT character-string: %w", err)
			}
			if len(value) > 255 {
				return "", "", nil, nil, fmt.Errorf("TXT character-string is %d bytes; maximum is 255", len(value))
			}
			presentation = append(presentation, token.raw)
			logical.WriteString(value)
		}
		return strings.Join(presentation, " "), logical.String(), nil, nil, nil
	}

	raw := make([]string, len(tokens))
	for index, token := range tokens {
		raw[index] = token.raw
	}
	normalizeTarget := func(index int) error {
		if index < 0 || index >= len(tokens) {
			return fmt.Errorf("%s record has too few fields", recordType)
		}
		if err := validateDNSBindNameToken(tokens[index], recordType+" target"); err != nil {
			return err
		}
		value, err := decodeDNSBindToken(tokens[index])
		if err != nil {
			return err
		}
		raw[index], err = resolveDNSBindName(value, origin)
		return err
	}
	requireFields := func(count int) error {
		if len(tokens) != count {
			return fmt.Errorf("%s record requires %d content field(s), got %d", recordType, count, len(tokens))
		}
		return nil
	}

	switch recordType {
	case "A", "AAAA":
		if err := requireFields(1); err != nil {
			return "", "", nil, nil, err
		}
		value, err := decodeDNSBindToken(tokens[0])
		if err != nil {
			return "", "", nil, nil, fmt.Errorf("invalid %s address: %w", recordType, err)
		}
		address, err := canonicalDNSAddress(recordType, value)
		return address, "", nil, nil, err
	case "CNAME", "DNAME", "NS", "PTR":
		if err := requireFields(1); err != nil {
			return "", "", nil, nil, err
		}
		if err := normalizeTarget(0); err != nil {
			return "", "", nil, nil, fmt.Errorf("invalid %s target: %w", recordType, err)
		}
	case "CAA":
		if err := requireFields(3); err != nil {
			return "", "", nil, nil, err
		}
		flags, err := parseDNSBindUint16(tokens[0], "CAA flags")
		if err != nil || flags > 255 {
			return "", "", nil, nil, fmt.Errorf("invalid CAA flags %q; expected 0..255", raw[0])
		}
		tag, err := decodeDNSBindToken(tokens[1])
		if err != nil {
			return "", "", nil, nil, fmt.Errorf("invalid CAA tag: %w", err)
		}
		value, err := decodeDNSBindToken(tokens[2])
		if err != nil {
			return "", "", nil, nil, fmt.Errorf("invalid CAA value: %w", err)
		}
		fields, err := newDNSCAAFields(strconv.Itoa(flags), tag, value)
		if err != nil {
			return "", "", nil, nil, err
		}
		return fields.content(), "", nil, fields.data(), nil
	case "MX":
		if err := requireFields(2); err != nil {
			return "", "", nil, nil, err
		}
		if err := normalizeTarget(1); err != nil {
			return "", "", nil, nil, fmt.Errorf("invalid MX target: %w", err)
		}
		priority, err := parseDNSBindUint16(tokens[0], "MX priority")
		if err != nil {
			return "", "", nil, nil, err
		}
		if raw[1] == "." && (priority != 0 || tokens[1].raw != ".") {
			return "", "", nil, nil, fmt.Errorf("only an explicit MX 0 . specifies a null MX")
		}
		// Cloudflare represents the preference in its priority property and
		// the exchange alone in content.
		return raw[1], "", &priority, nil, nil
	case "KX", "AFSDB", "RT":
		if err := requireFields(2); err != nil {
			return "", "", nil, nil, err
		}
		if err := normalizeTarget(1); err != nil {
			return "", "", nil, nil, fmt.Errorf("invalid %s target: %w", recordType, err)
		}
	case "SRV":
		if err := requireFields(4); err != nil {
			return "", "", nil, nil, err
		}
		if err := normalizeTarget(3); err != nil {
			return "", "", nil, nil, fmt.Errorf("invalid SRV target: %w", err)
		}
		priority, err := parseDNSBindUint16(tokens[0], "SRV priority")
		if err != nil {
			return "", "", nil, nil, err
		}
		weight, err := parseDNSBindUint16(tokens[1], "SRV weight")
		if err != nil {
			return "", "", nil, nil, err
		}
		port, err := parseDNSBindUint16(tokens[2], "SRV port")
		if err != nil {
			return "", "", nil, nil, err
		}
		// Cloudflare's formatted content excludes the separate priority.
		return fmt.Sprintf("%d %d %s", weight, port, raw[3]), "", &priority, map[string]any{
			"priority": priority, "weight": weight, "port": port, "target": raw[3],
		}, nil
	case "URI":
		if err := requireFields(3); err != nil {
			return "", "", nil, nil, err
		}
		priority, err := parseDNSBindUint16(tokens[0], "URI priority")
		if err != nil {
			return "", "", nil, nil, err
		}
		weight, err := parseDNSBindUint16(tokens[1], "URI weight")
		if err != nil {
			return "", "", nil, nil, err
		}
		target, err := decodeDNSBindToken(tokens[2])
		if err != nil {
			return "", "", nil, nil, fmt.Errorf("invalid URI target: %w", err)
		}
		return fmt.Sprintf("%d %s", weight, raw[2]), "", &priority, map[string]any{
			"weight": weight, "target": target,
		}, nil
	case "SOA":
		if err := requireFields(7); err != nil {
			return "", "", nil, nil, err
		}
		if err := normalizeTarget(0); err != nil {
			return "", "", nil, nil, fmt.Errorf("invalid SOA primary server: %w", err)
		}
		if err := normalizeTarget(1); err != nil {
			return "", "", nil, nil, fmt.Errorf("invalid SOA responsible mailbox: %w", err)
		}
	case "RP", "MINFO":
		if err := requireFields(2); err != nil {
			return "", "", nil, nil, err
		}
		if err := normalizeTarget(0); err != nil {
			return "", "", nil, nil, err
		}
		if err := normalizeTarget(1); err != nil {
			return "", "", nil, nil, err
		}
	case "NAPTR":
		if err := requireFields(6); err != nil {
			return "", "", nil, nil, err
		}
		if err := normalizeTarget(5); err != nil {
			return "", "", nil, nil, fmt.Errorf("invalid NAPTR replacement: %w", err)
		}
	case "SVCB", "HTTPS":
		if len(tokens) < 2 {
			return "", "", nil, nil, fmt.Errorf("%s record requires a priority and target", recordType)
		}
		if err := normalizeTarget(1); err != nil {
			return "", "", nil, nil, fmt.Errorf("invalid %s target: %w", recordType, err)
		}
	}
	return strings.Join(raw, " "), "", nil, nil, nil
}

func parseDNSBindUint16(token dnsBindToken, field string) (int, error) {
	value, err := decodeDNSBindToken(token)
	if err != nil {
		return 0, fmt.Errorf("invalid %s: %w", field, err)
	}
	number, err := strconv.ParseUint(value, 10, 16)
	if err != nil {
		return 0, fmt.Errorf("invalid %s %q; expected 0..65535", field, value)
	}
	return int(number), nil
}

type dnsBindMetadata struct {
	proxied         bool
	proxiedExplicit bool
	flattenCNAME    bool
	comment         string
	tags            []string
}

type dnsBindCFTag struct {
	name     string
	value    string
	hasValue bool
}

func parseDNSBindMetadata(comments []string) (dnsBindMetadata, error) {
	metadata := dnsBindMetadata{}
	rawComment := strings.TrimSpace(strings.Join(comments, " "))
	human, tags, err := splitDNSBindCFTagMetadata(rawComment)
	if err != nil {
		return metadata, err
	}
	human, legacyProxy, err := stripDNSBindProxyDirectives(human)
	if err != nil {
		return metadata, err
	}
	var taggedProxy *bool
	seenTags := make(map[string]bool)

	setProxy := func(current **bool, value bool, source string) error {
		if *current != nil && **current != value {
			return fmt.Errorf("conflicting %s proxy directives", source)
		}
		copy := value
		*current = &copy
		return nil
	}

	for _, tag := range tags {
		switch strings.ToLower(tag.name) {
		case "cf-proxied":
			if !tag.hasValue || tag.value == "" {
				return metadata, fmt.Errorf("invalid cf-proxied metadata; expected true or false")
			}
			proxied, err := parseDNSBool(strings.ToLower(tag.value))
			if err != nil {
				return metadata, fmt.Errorf("invalid cf-proxied:%s metadata", tag.value)
			}
			if err := setProxy(&taggedProxy, proxied, "cf-proxied"); err != nil {
				return metadata, err
			}
			continue
		case "cf-flatten-cname":
			if tag.hasValue && tag.value != "" {
				return metadata, fmt.Errorf("invalid cf-flatten-cname metadata; the tag does not take a value")
			}
			metadata.flattenCNAME = true
			continue
		}
		logical := tag.name
		if tag.hasValue && tag.value != "" {
			logical += ":" + tag.value
		}
		key := strings.ToLower(tag.name) + "\x00" + tag.value
		if !seenTags[key] {
			metadata.tags = append(metadata.tags, logical)
			seenTags[key] = true
		}
	}
	if legacyProxy != nil && taggedProxy != nil && *legacyProxy != *taggedProxy {
		return metadata, fmt.Errorf("comment proxy directive conflicts with cf-proxied metadata")
	}
	chosen := taggedProxy
	if chosen == nil {
		chosen = legacyProxy
	}
	if chosen != nil {
		metadata.proxied = *chosen
		metadata.proxiedExplicit = true
	}
	metadata.comment = human
	return metadata, nil
}

func splitDNSBindCFTagMetadata(comment string) (string, []dnsBindCFTag, error) {
	const marker = "cf_tags="
	var candidates []int
	for offset := 0; offset < len(comment); {
		relative := strings.Index(comment[offset:], marker)
		if relative < 0 {
			break
		}
		position := offset + relative
		if position == 0 || isDNSBindWhitespace(comment[position-1]) {
			candidates = append(candidates, position)
		}
		offset = position + len(marker)
	}
	if len(candidates) == 0 {
		return strings.TrimSpace(comment), nil, nil
	}

	var lastErr error
	for index := len(candidates) - 1; index >= 0; index-- {
		position := candidates[index]
		tags, err := parseDNSBindCFTags(comment[position+len(marker):])
		if err == nil {
			return strings.TrimSpace(comment[:position]), tags, nil
		}
		if lastErr == nil {
			lastErr = err
		}
	}
	return "", nil, fmt.Errorf("invalid cf_tags metadata: %w", lastErr)
}

func parseDNSBindCFTags(input string) ([]dnsBindCFTag, error) {
	input = strings.TrimSpace(input)
	if input == "" {
		return nil, nil
	}
	parts := make([]string, 0, strings.Count(input, ",")+1)
	start := 0
	inQuote, escaped := false, false
	for index := 0; index < len(input); index++ {
		char := input[index]
		if escaped {
			escaped = false
			continue
		}
		if inQuote && char == '\\' {
			escaped = true
			continue
		}
		if char == '"' {
			inQuote = !inQuote
			continue
		}
		if char == ',' && !inQuote {
			parts = append(parts, input[start:index])
			start = index + 1
		}
	}
	if escaped || inQuote {
		return nil, fmt.Errorf("unterminated quoted tag value")
	}
	parts = append(parts, input[start:])

	tags := make([]dnsBindCFTag, 0, len(parts))
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			return nil, fmt.Errorf("empty tag between commas")
		}
		name, rawValue, hasValue := part, "", false
		if separator := strings.IndexByte(part, ':'); separator >= 0 {
			name = strings.TrimSpace(part[:separator])
			rawValue = strings.TrimSpace(part[separator+1:])
			hasValue = true
		}
		if err := validateDNSBindCFTagName(name); err != nil {
			return nil, err
		}
		value := rawValue
		if strings.HasPrefix(rawValue, "\"") {
			if err := json.Unmarshal([]byte(rawValue), &value); err != nil {
				return nil, fmt.Errorf("invalid quoted value for tag %s: %w", name, err)
			}
		} else if strings.ContainsAny(rawValue, "\"=\\") {
			return nil, fmt.Errorf("tag %s value must be a JSON string when it contains a quote, equals sign, comma, or backslash", name)
		}
		if strings.ContainsAny(value, "\r\n") {
			return nil, fmt.Errorf("tag %s value cannot contain a newline", name)
		}
		if len([]rune(value)) > 100 {
			return nil, fmt.Errorf("tag %s value exceeds 100 characters", name)
		}
		tags = append(tags, dnsBindCFTag{name: name, value: value, hasValue: hasValue})
	}
	return tags, nil
}

func validateDNSBindCFTagName(name string) error {
	if name == "" {
		return fmt.Errorf("tag name is empty")
	}
	if len(name) > 32 {
		return fmt.Errorf("tag name %q exceeds 32 characters", name)
	}
	for _, char := range name {
		if (char >= 'a' && char <= 'z') || (char >= 'A' && char <= 'Z') ||
			(char >= '0' && char <= '9') || char == '-' || char == '_' {
			continue
		}
		return fmt.Errorf("invalid tag name %q; use only letters, numbers, hyphens, and underscores", name)
	}
	return nil
}

func stripDNSBindProxyDirectives(comment string) (string, *bool, error) {
	var chosen *bool
	removed := make([]bool, len(comment))
	set := func(value bool) error {
		if chosen != nil && *chosen != value {
			return fmt.Errorf("conflicting comment proxy directives")
		}
		copy := value
		chosen = &copy
		return nil
	}

	for offset := 0; offset < len(comment); {
		for offset < len(comment) && isDNSBindWhitespace(comment[offset]) {
			offset++
		}
		start := offset
		for offset < len(comment) && !isDNSBindWhitespace(comment[offset]) {
			offset++
		}
		if start == offset {
			break
		}
		token := comment[start:offset]
		var value bool
		switch token {
		case "--proxy":
			value = true
		case "--no-proxy":
			value = false
		default:
			continue
		}
		if err := set(value); err != nil {
			return "", nil, err
		}
		for index := start; index < offset; index++ {
			removed[index] = true
		}
		if offset < len(comment) {
			for offset < len(comment) && isDNSBindWhitespace(comment[offset]) {
				removed[offset] = true
				offset++
			}
		} else {
			for index := start - 1; index >= 0 && isDNSBindWhitespace(comment[index]); index-- {
				removed[index] = true
			}
		}
	}

	var cleaned strings.Builder
	for index := range comment {
		if !removed[index] {
			cleaned.WriteByte(comment[index])
		}
	}
	return strings.TrimSpace(cleaned.String()), chosen, nil
}

func isDNSBindWhitespace(value byte) bool {
	return value == ' ' || value == '\t' || value == '\r' || value == '\n'
}

// classifyDNSTXTSingleton returns both the policy family and the logical TXT
// value. Adjacent quoted character-strings are concatenated without inserting
// whitespace, as required by the DNS TXT wire format.
func classifyDNSTXTSingleton(name, content string) (dnsTXTSingletonKind, string) {
	value := content
	if parsed, ok := parsePresentedDNSTXT(content); ok {
		value = parsed
	}
	return classifyCanonicalDNSTXTSingleton(name, value), value
}

func classifyCanonicalDNSTXTSingleton(name, value string) dnsTXTSingletonKind {
	labels := strings.Split(normalizeDNSName(name), ".")
	for index, label := range labels {
		if label == "_domainkey" && index > 0 && index < len(labels)-1 {
			// A DKIM selector lookup is required to yield one TXT RR. The v tag
			// is optional, so owner shape is the reliable classifier.
			return dnsTXTSingletonDKIM
		}
	}
	if len(labels) > 0 && labels[0] == "_dmarc" && hasDNSPolicyVersion(value, "DMARC1") {
		return dnsTXTSingletonDMARC
	}
	if len(labels) > 0 && labels[0] == "_mta-sts" && hasDNSPolicyVersion(value, "STSv1") {
		return dnsTXTSingletonMTASTS
	}
	if len(labels) > 1 && labels[0] == "_smtp" && labels[1] == "_tls" && hasDNSPolicyVersion(value, "TLSRPTv1") {
		return dnsTXTSingletonTLSRPT
	}
	if len(value) >= len("v=spf1") && strings.EqualFold(value[:len("v=spf1")], "v=spf1") {
		if len(value) == len("v=spf1") || value[len("v=spf1")] == ' ' || value[len("v=spf1")] == '\t' {
			return dnsTXTSingletonSPF
		}
	}
	return dnsTXTSingletonNone
}

func hasDNSPolicyVersion(value, version string) bool {
	if value == "" || value[0] == ' ' || value[0] == '\t' {
		return false
	}
	first := value
	if separator := strings.IndexByte(first, ';'); separator >= 0 {
		first = first[:separator]
	}
	parts := strings.SplitN(first, "=", 2)
	return len(parts) == 2 && strings.EqualFold(strings.TrimSpace(parts[0]), "v") && strings.TrimSpace(parts[1]) == version
}
