package app

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"reflect"
	"sort"
	"strconv"
	"unicode"
)

func decodeJSON(data []byte, target any) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		if err == nil {
			return fmt.Errorf("multiple JSON values")
		}
		return err
	}
	return nil
}

func decodeAny(data []byte) (any, error) {
	var value any
	if err := decodeJSON(data, &value); err != nil {
		return nil, err
	}
	return value, nil
}

func compactJSON(value any) []byte {
	data, _ := json.Marshal(value)
	return data
}

func indentedJSON(value any) []byte {
	data, _ := json.MarshalIndent(value, "", "  ")
	return append(data, '\n')
}

func jsonEqual(left, right any) bool {
	return reflect.DeepEqual(normalizeJSONNumber(left), normalizeJSONNumber(right))
}

func normalizeJSONNumber(value any) any {
	switch value := value.(type) {
	case json.Number:
		return value.String()
	case []any:
		result := make([]any, len(value))
		for i := range value {
			result[i] = normalizeJSONNumber(value[i])
		}
		return result
	case map[string]any:
		result := make(map[string]any, len(value))
		for key, child := range value {
			result[key] = normalizeJSONNumber(child)
		}
		return result
	default:
		return value
	}
}

func jsonString(value any) string { return string(compactJSON(value)) }

func mapValue(value any) (map[string]any, bool) {
	result, ok := value.(map[string]any)
	return result, ok
}

func arrayValue(value any) ([]any, bool) {
	result, ok := value.([]any)
	return result, ok
}

func stringValue(value any) string {
	switch value := value.(type) {
	case string:
		return value
	case json.Number:
		return value.String()
	case float64:
		return strconv.FormatFloat(value, 'f', -1, 64)
	case nil:
		return ""
	default:
		return fmt.Sprint(value)
	}
}

func sortedKeys(value map[string]any) []string {
	keys := make([]string, 0, len(value))
	for key := range value {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

func isTerminal(writer io.Writer) bool {
	file, ok := writer.(*os.File)
	if !ok {
		return false
	}
	info, err := file.Stat()
	return err == nil && info.Mode()&os.ModeCharDevice != 0
}

func isInputTerminal(reader io.Reader) bool {
	file, ok := reader.(*os.File)
	if !ok {
		return false
	}
	info, err := file.Stat()
	return err == nil && info.Mode()&os.ModeCharDevice != 0
}

func writeJSON(writer io.Writer, value any, pretty bool) error {
	data := compactJSON(value)
	if pretty {
		data = indentedJSON(value)
	}
	_, err := writer.Write(data)
	if err == nil && len(data) > 0 && data[len(data)-1] != '\n' {
		_, err = io.WriteString(writer, "\n")
	}
	return err
}

func shellGlobMatch(pattern, value string) bool {
	matched, err := filepathMatch(pattern, value)
	return err == nil && matched
}

var filepathMatch = func(pattern, value string) (bool, error) {
	// Kept behind a variable to make focused unit tests deterministic.
	return filepathMatchImpl(pattern, value)
}

func filepathMatchImpl(pattern, value string) (bool, error) {
	// Match the pattern semantics of Bash's [[ value == $pattern ]]. Unlike
	// path/filepath matching, slash is an ordinary character here.
	return matchRunes([]rune(pattern), []rune(value))
}

func matchRunes(pattern, value []rune) (bool, error) {
	type state struct{ pattern, value int }
	memo := make(map[state]bool)
	known := make(map[state]bool)
	var match func(int, int) bool
	match = func(patternIndex, valueIndex int) bool {
		current := state{pattern: patternIndex, value: valueIndex}
		if known[current] {
			return memo[current]
		}
		known[current] = true
		result := false
		defer func() { memo[current] = result }()

		if patternIndex == len(pattern) {
			result = valueIndex == len(value)
			return result
		}
		switch pattern[patternIndex] {
		case '*':
			for patternIndex+1 < len(pattern) && pattern[patternIndex+1] == '*' {
				patternIndex++
			}
			for next := valueIndex; next <= len(value); next++ {
				if match(patternIndex+1, next) {
					result = true
					return result
				}
			}
		case '?':
			result = valueIndex < len(value) && match(patternIndex+1, valueIndex+1)
		case '[':
			tokens, negated, consumed, valid := parseGlobBracket(pattern[patternIndex:])
			if valid {
				result = valueIndex < len(value) && globBracketMatches(tokens, negated, value[valueIndex]) && match(patternIndex+consumed, valueIndex+1)
			} else {
				// Bash treats an unterminated bracket expression supplied through a
				// variable as a literal '[' rather than rejecting the pattern.
				result = valueIndex < len(value) && value[valueIndex] == '[' && match(patternIndex+1, valueIndex+1)
			}
		case '\\':
			expected, consumed := '\\', 1
			if patternIndex+1 < len(pattern) {
				expected, consumed = pattern[patternIndex+1], 2
			}
			result = valueIndex < len(value) && value[valueIndex] == expected && match(patternIndex+consumed, valueIndex+1)
		default:
			result = valueIndex < len(value) && value[valueIndex] == pattern[patternIndex] && match(patternIndex+1, valueIndex+1)
		}
		return result
	}
	return match(0, 0), nil
}

type globBracketToken struct {
	literal       rune
	class         string
	rangeOperator bool
}

func parseGlobBracket(pattern []rune) ([]globBracketToken, bool, int, bool) {
	if len(pattern) < 2 || pattern[0] != '[' {
		return nil, false, 0, false
	}
	index := 1
	negated := false
	if index < len(pattern) && (pattern[index] == '!' || pattern[index] == '^') {
		negated = true
		index++
	}
	var tokens []globBracketToken
	for index < len(pattern) {
		if pattern[index] == ']' && len(tokens) > 0 {
			return tokens, negated, index + 1, true
		}
		if pattern[index] == '\\' && index+1 < len(pattern) {
			tokens = append(tokens, globBracketToken{literal: pattern[index+1]})
			index += 2
			continue
		}
		if pattern[index] == '[' && index+1 < len(pattern) && pattern[index+1] == ':' {
			end := index + 2
			for end+1 < len(pattern) && !(pattern[end] == ':' && pattern[end+1] == ']') {
				end++
			}
			if end+1 >= len(pattern) {
				return nil, false, 0, false
			}
			name := string(pattern[index+2 : end])
			if !knownGlobClass(name) {
				return nil, false, 0, false
			}
			tokens = append(tokens, globBracketToken{class: name})
			index = end + 2
			continue
		}
		tokens = append(tokens, globBracketToken{literal: pattern[index], rangeOperator: pattern[index] == '-'})
		index++
	}
	return nil, false, 0, false
}

func globBracketMatches(tokens []globBracketToken, negated bool, value rune) bool {
	matched := false
	for index := 0; index < len(tokens); {
		if tokens[index].class == "" && index+2 < len(tokens) && tokens[index+1].rangeOperator && tokens[index+2].class == "" {
			matched = matched || value >= tokens[index].literal && value <= tokens[index+2].literal
			index += 3
			continue
		}
		if tokens[index].class != "" {
			matched = matched || globClassMatches(tokens[index].class, value)
		} else {
			matched = matched || tokens[index].literal == value
		}
		index++
	}
	if negated {
		return !matched
	}
	return matched
}

func knownGlobClass(name string) bool {
	switch name {
	case "alnum", "alpha", "ascii", "blank", "cntrl", "digit", "graph", "lower", "print", "punct", "space", "upper", "word", "xdigit":
		return true
	default:
		return false
	}
}

func globClassMatches(name string, value rune) bool {
	switch name {
	case "alnum":
		return unicode.IsLetter(value) || unicode.IsDigit(value)
	case "alpha":
		return unicode.IsLetter(value)
	case "ascii":
		return value >= 0 && value <= unicode.MaxASCII
	case "blank":
		return value == ' ' || value == '\t'
	case "cntrl":
		return unicode.IsControl(value)
	case "digit":
		return unicode.IsDigit(value)
	case "graph":
		return unicode.IsGraphic(value) && !unicode.IsSpace(value)
	case "lower":
		return unicode.IsLower(value)
	case "print":
		return unicode.IsPrint(value)
	case "punct":
		return unicode.IsGraphic(value) && !unicode.IsLetter(value) && !unicode.IsDigit(value) && !unicode.IsSpace(value)
	case "space":
		return unicode.IsSpace(value)
	case "upper":
		return unicode.IsUpper(value)
	case "word":
		return value == '_' || unicode.IsLetter(value) || unicode.IsDigit(value)
	case "xdigit":
		return value >= '0' && value <= '9' || value >= 'a' && value <= 'f' || value >= 'A' && value <= 'F'
	default:
		return false
	}
}
