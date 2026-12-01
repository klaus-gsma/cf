package app

import (
	"net/url"
	"strings"
)

const diagnosticRedactedValue = "<redacted>"

// diagnosticURL preserves the request target while withholding every query
// value. Query parameters are routinely used for delegated credentials and
// must not be copied to dry-run output, debug logs, or error messages.
func diagnosticURL(raw string) string {
	question := strings.IndexByte(raw, '?')
	if question < 0 {
		return raw
	}
	parsed, err := url.Parse(raw)
	if err != nil {
		return raw[:question+1] + url.QueryEscape(diagnosticRedactedValue)
	}
	if parsed.RawQuery == "" {
		return parsed.String()
	}
	redacted := make([]string, 0, strings.Count(parsed.RawQuery, "&")+1)
	for _, component := range strings.Split(parsed.RawQuery, "&") {
		name, _, hasValue := strings.Cut(component, "=")
		if !hasValue || name == "" {
			redacted = append(redacted, url.QueryEscape(diagnosticRedactedValue))
			continue
		}
		if _, err := url.QueryUnescape(name); err != nil {
			redacted = append(redacted, url.QueryEscape(diagnosticRedactedValue))
			continue
		}
		redacted = append(redacted, name+"="+url.QueryEscape(diagnosticRedactedValue))
	}
	parsed.RawQuery = strings.Join(redacted, "&")
	return parsed.String()
}

func diagnosticHeader(input header) header {
	return header{Name: input.Name, Value: diagnosticRedactedValue}
}

func diagnosticTransportDetail(err error, endpoint string, headerGroups ...[]header) string {
	return diagnosticSensitiveText(err.Error(), endpoint, headerGroups...)
}

func diagnosticSensitiveText(value, endpoint string, headerGroups ...[]header) string {
	result := value
	if strings.Contains(endpoint, "?") {
		parsed, parseErr := url.Parse(endpoint)
		if parseErr != nil {
			return diagnosticRedactedValue
		}
		result = diagnosticReplaceFold(result, endpoint, diagnosticURL(endpoint))
		for _, component := range strings.Split(parsed.RawQuery, "&") {
			_, encodedValue, hasValue := strings.Cut(component, "=")
			if !hasValue {
				return diagnosticRedactedValue
			}
			decodedValue, decodeErr := url.QueryUnescape(encodedValue)
			if decodeErr != nil {
				return diagnosticRedactedValue
			}
			result = diagnosticRedactRepresentations(result, encodedValue, decodedValue)
		}
	}
	for _, headers := range headerGroups {
		for _, item := range headers {
			result = diagnosticRedactRepresentations(result, item.Value)
			if strings.EqualFold(item.Name, "Authorization") {
				if _, credential, ok := strings.Cut(item.Value, " "); ok {
					result = diagnosticRedactRepresentations(result, strings.TrimSpace(credential))
				}
			}
		}
	}
	return result
}

func diagnosticRequestError(err error, endpoint string, headerGroups ...[]header) error {
	controlled, ok := err.(*exitError)
	if !ok {
		return err
	}
	result := *controlled
	result.message = diagnosticSensitiveText(result.message, endpoint, headerGroups...)
	return &result
}

func diagnosticRedactRepresentations(value string, representations ...string) string {
	for _, representation := range representations {
		if representation == "" {
			continue
		}
		decoded, decodeErr := url.QueryUnescape(representation)
		candidates := []string{representation}
		if decodeErr == nil && decoded != representation {
			candidates = append(candidates, decoded)
		}
		for _, candidate := range candidates {
			value = diagnosticReplaceEncoded(value, candidate, diagnosticRedactedValue)
		}
	}
	return value
}

// diagnosticReplaceEncoded also recognizes mixed URL-percent and JSON Unicode
// representations. Servers, proxies, and net/http errors may normalize a
// credential before echoing it, including encoding only otherwise-unreserved
// bytes, so enumerating a few whole-string encodings is not sufficient.
func diagnosticReplaceEncoded(value, secret, replacement string) string {
	if secret == "" {
		return value
	}
	start := 0
	var result strings.Builder
	for index := 0; index < len(value); {
		length, matched := diagnosticEncodedMatch(value, index, secret)
		if !matched {
			index++
			continue
		}
		result.WriteString(value[start:index])
		result.WriteString(replacement)
		index += length
		start = index
	}
	if start == 0 {
		return value
	}
	result.WriteString(value[start:])
	return result.String()
}

func diagnosticEncodedMatch(value string, start int, secret string) (int, bool) {
	characters := []rune(secret)
	type state struct {
		valueIndex  int
		secretIndex int
	}
	failed := make(map[state]bool)
	var match func(int, int) (int, bool)
	match = func(valueIndex, secretIndex int) (int, bool) {
		if secretIndex == len(characters) {
			return valueIndex, true
		}
		current := state{valueIndex: valueIndex, secretIndex: secretIndex}
		if failed[current] {
			return 0, false
		}
		for _, length := range diagnosticRuneRepresentations(value, valueIndex, characters[secretIndex]) {
			if end, ok := match(valueIndex+length, secretIndex+1); ok {
				return end, true
			}
		}
		failed[current] = true
		return 0, false
	}
	end, ok := match(start, 0)
	return end - start, ok
}

func diagnosticRuneRepresentations(value string, start int, character rune) []int {
	if start >= len(value) {
		return nil
	}
	var lengths []int
	raw := []byte(string(character))
	if start+len(raw) <= len(value) {
		matches := true
		for index, expected := range raw {
			if !diagnosticByteEqualFold(value[start+index], expected) {
				matches = false
				break
			}
		}
		if matches {
			lengths = append(lengths, len(raw))
		}
	}
	if start+len(raw)*3 <= len(value) {
		matches := true
		for index, expected := range raw {
			offset := start + index*3
			decoded, ok := diagnosticHexByte(value[offset+1], value[offset+2])
			if value[offset] != '%' || !ok || !diagnosticByteEqualFold(decoded, expected) {
				matches = false
				break
			}
		}
		if matches {
			lengths = append(lengths, len(raw)*3)
		}
	}
	if character == ' ' && value[start] == '+' {
		lengths = append(lengths, 1)
	}
	if length := diagnosticJSONRuneLength(value, start, character); length > 0 {
		lengths = append(lengths, length)
	}
	return lengths
}

func diagnosticJSONRuneLength(value string, start int, character rune) int {
	if start+2 <= len(value) && value[start] == '\\' {
		short := map[byte]rune{'"': '"', '\\': '\\', '/': '/', 'b': '\b', 'f': '\f', 'n': '\n', 'r': '\r', 't': '\t'}
		if decoded, ok := short[value[start+1]]; ok && decoded == character {
			return 2
		}
	}
	first, ok := diagnosticJSONCodeUnit(value, start)
	if !ok {
		return 0
	}
	if first < 0xd800 || first > 0xdfff {
		if diagnosticRuneEqualFold(rune(first), character) {
			return 6
		}
		return 0
	}
	if first > 0xdbff {
		return 0
	}
	second, ok := diagnosticJSONCodeUnit(value, start+6)
	if !ok || second < 0xdc00 || second > 0xdfff {
		return 0
	}
	decoded := rune(0x10000 + (uint32(first)-0xd800)*0x400 + uint32(second) - 0xdc00)
	if decoded == character {
		return 12
	}
	return 0
}

func diagnosticJSONCodeUnit(value string, start int) (uint16, bool) {
	if start+6 > len(value) || value[start] != '\\' || value[start+1] != 'u' && value[start+1] != 'U' {
		return 0, false
	}
	var result uint16
	for index := start + 2; index < start+6; index++ {
		digit, ok := diagnosticHexDigit(value[index])
		if !ok {
			return 0, false
		}
		result = result*16 + uint16(digit)
	}
	return result, true
}

func diagnosticHexByte(high, low byte) (byte, bool) {
	highValue, highOK := diagnosticHexDigit(high)
	lowValue, lowOK := diagnosticHexDigit(low)
	if !highOK || !lowOK {
		return 0, false
	}
	return highValue*16 + lowValue, true
}

func diagnosticHexDigit(value byte) (byte, bool) {
	switch {
	case value >= '0' && value <= '9':
		return value - '0', true
	case value >= 'a' && value <= 'f':
		return value - 'a' + 10, true
	case value >= 'A' && value <= 'F':
		return value - 'A' + 10, true
	default:
		return 0, false
	}
}

func diagnosticByteEqualFold(left, right byte) bool {
	if left >= 'A' && left <= 'Z' {
		left += 'a' - 'A'
	}
	if right >= 'A' && right <= 'Z' {
		right += 'a' - 'A'
	}
	return left == right
}

func diagnosticRuneEqualFold(left, right rune) bool {
	if left == right {
		return true
	}
	if left > 127 || right > 127 {
		return false
	}
	return diagnosticByteEqualFold(byte(left), byte(right))
}

func diagnosticReplaceFold(value, target, replacement string) string {
	if target == "" {
		return value
	}
	lowerValue, lowerTarget := diagnosticASCIILower(value), diagnosticASCIILower(target)
	start := 0
	var result strings.Builder
	for start < len(value) {
		relative := strings.Index(lowerValue[start:], lowerTarget)
		if relative < 0 {
			break
		}
		index := start + relative
		result.WriteString(value[start:index])
		result.WriteString(replacement)
		start = index + len(target)
	}
	if start == 0 {
		return value
	}
	result.WriteString(value[start:])
	return result.String()
}

func diagnosticASCIILower(value string) string {
	result := []byte(value)
	for index, character := range result {
		if character >= 'A' && character <= 'Z' {
			result[index] = character + ('a' - 'A')
		}
	}
	return string(result)
}
