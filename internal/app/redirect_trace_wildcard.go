package app

import (
	"fmt"
	"regexp"
	"strings"
)

const maxTraceURLBytes = 65536

// Dashboard wildcards match the entire field, including slashes. Only
// unescaped stars capture, and each takes the shortest possible match.
func traceWildcard(pattern string, strict bool) (*regexp.Regexp, error) {
	var re strings.Builder
	if !strict {
		re.WriteString("(?i)")
	}
	re.WriteString("(?s)^")
	groups := 0
	for len(pattern) > 0 {
		i := strings.IndexAny(pattern, `*\`)
		if i < 0 {
			re.WriteString(regexp.QuoteMeta(pattern))
			break
		}
		re.WriteString(regexp.QuoteMeta(pattern[:i]))
		pattern = pattern[i:]
		if pattern[0] == '\\' {
			if len(pattern) < 2 || pattern[1] != '*' && pattern[1] != '\\' {
				return nil, fmt.Errorf(`a wildcard backslash must escape * or \`)
			}
			re.WriteString(pattern[:2])
			pattern = pattern[2:]
			continue
		}
		if strings.HasPrefix(pattern, "**") {
			return nil, fmt.Errorf("a wildcard pattern cannot contain adjacent unescaped stars")
		}
		// Only the first eight captures can be referenced by wildcard_replace.
		if groups < 8 {
			re.WriteString("(.*?)")
			groups++
		} else {
			re.WriteString(".*?")
		}
		pattern = pattern[1:]
	}
	re.WriteByte('$')
	return regexp.Compile(re.String())
}

func traceWildcardReplace(source, pattern, replacement string, strict bool) (string, error) {
	re, err := traceWildcard(pattern, strict)
	if err != nil {
		return "", err
	}
	groups := re.FindStringSubmatch(source)
	if groups == nil {
		return source, nil
	}
	// Validate Cloudflare's narrower replacement syntax explicitly. Go's
	// regexp expansion would silently erase a missing capture.
	var result strings.Builder
	refs := 0
	for len(replacement) > 0 {
		literal, rest, dollar := strings.Cut(replacement, "$")
		var insert string
		switch {
		case !dollar:
		case strings.HasPrefix(rest, "$"):
			insert, rest = "$", rest[1:]
		case len(rest) >= 3 && rest[0] == '{' && rest[1] >= '1' && rest[1] <= '8' && rest[2] == '}':
			n := int(rest[1] - '0')
			if n >= len(groups) {
				return "", fmt.Errorf("wildcard_replace references missing capture ${%d}", n)
			}
			refs++
			if refs > 8 {
				return "", fmt.Errorf("wildcard_replace supports at most eight references")
			}
			insert, rest = groups[n], rest[3:]
		default:
			return "", fmt.Errorf("wildcard_replace expects ${1} through ${8} or $$ for a literal dollar sign")
		}
		if result.Len()+len(literal)+len(insert) > maxTraceURLBytes {
			return "", fmt.Errorf("wildcard_replace result exceeds 64 KiB")
		}
		result.WriteString(literal)
		result.WriteString(insert)
		replacement = rest
	}
	return result.String(), nil
}
