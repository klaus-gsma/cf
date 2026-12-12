package app

import (
	"fmt"
	"net/url"
	"strings"
)

// This evaluator only answers questions about a supplied URL. Never use it to
// reconstruct an editable rule: dashboard expressions must round-trip intact.
type traceExpression struct {
	text  string
	terms traceTerms
	err   error
}

type traceTerms []traceToken

type traceToken struct {
	word  string // empty for a string literal, "(" or "{" for a group
	value string
	group traceTerms
}

func parseTraceExpression(text string) traceExpression {
	expr := traceExpression{text: text}
	if len(text) > 4096*4 {
		expr.err = fmt.Errorf("The expression exceeds the simulator's size limit.")
		return expr
	}
	expr.terms, expr.err = readTraceTerms(&text, "", 0)
	return expr
}

// Group parentheses and inline sets before looking for operators. Delimiters,
// commas and operator names inside quoted or raw strings are always data.
func readTraceTerms(rest *string, end string, depth int) (traceTerms, error) {
	if depth > 64 {
		return nil, fmt.Errorf("The expression exceeds 64 levels of nesting.")
	}
	const delimiters = " \t\r\n(),{}\"!=&|^~<>"
	var terms traceTerms
	for {
		s := strings.TrimLeft(*rest, " \t\r\n")
		if s == "" {
			if end != "" {
				return nil, fmt.Errorf("Missing closing %s.", end)
			}
			return terms, nil
		}
		t := traceToken{word: s[:1]}
		*rest = s[1:]
		switch t.word {
		case ")", "}":
			if t.word != end {
				return nil, fmt.Errorf("Unexpected %s in expression.", t.word)
			}
			return terms, nil
		case "(", "{":
			close := ")"
			if t.word == "{" {
				close = "}"
			}
			group, err := readTraceTerms(rest, close, depth+1)
			if err != nil {
				return nil, err
			}
			t.group = group
		case "\"":
			t.word = ""
			var value strings.Builder
			for {
				if len(*rest) == 0 {
					return nil, fmt.Errorf("Unterminated quoted string.")
				}
				c := (*rest)[0]
				*rest = (*rest)[1:]
				if c == '"' {
					break
				}
				if c == '\\' {
					if len(*rest) == 0 || ((*rest)[0] != '\\' && (*rest)[0] != '"') {
						return nil, fmt.Errorf("Unsupported escape in a quoted string.")
					}
					c = (*rest)[0]
					*rest = (*rest)[1:]
				}
				value.WriteByte(c)
			}
			t.value = value.String()
		default:
			if len(s) >= 2 {
				switch s[:2] {
				case "==", "!=", "&&", "||", "^^", "<=", ">=":
					t.word, *rest = s[:2], s[2:]
				}
			}
			if i := strings.IndexAny(s, delimiters); i != 0 {
				if i < 0 {
					i = len(s)
				}
				t.word, *rest = s[:i], s[i:]
				if s[0] == 'r' && i < len(s) && s[i] == '"' && strings.Trim(s[1:i], "#") == "" {
					ending := "\"" + s[1:i]
					value, tail, ok := strings.Cut(s[i+1:], ending)
					if !ok || i > 256 {
						return nil, fmt.Errorf("Invalid raw string delimiter.")
					}
					t.word, t.value, *rest = "", value, tail
				}
			}
		}
		terms = append(terms, t)
	}
}

func (terms traceTerms) split(operator, alias string) []traceTerms {
	var parts []traceTerms
	start := 0
	for i, t := range terms {
		if t.word == operator || alias != "" && t.word == alias {
			parts = append(parts, terms[start:i])
			start = i + 1
		}
	}
	if start == 0 {
		return nil
	}
	return append(parts, terms[start:])
}

func (terms traceTerms) arguments() []traceTerms {
	if args := terms.split(",", ""); args != nil {
		return args
	}
	return []traceTerms{terms}
}

// Raw and regular fields use the URL supplied to the simulation. The zone's
// edge normalization settings and any previous rewrites are not simulated.
func (terms traceTerms) value(u *url.URL) (string, error) {
	if len(terms) == 0 {
		return "", fmt.Errorf("Missing a value in the expression.")
	}
	name := terms[0].word
	if len(terms) == 1 {
		switch name {
		case "":
			return terms[0].value, nil
		case "http.host":
			return u.Hostname(), nil
		case "http.request.full_uri", "raw.http.request.full_uri":
			return u.String(), nil
		case "http.request.uri", "raw.http.request.uri":
			return u.RequestURI(), nil
		case "http.request.uri.path", "raw.http.request.uri.path":
			return u.EscapedPath(), nil
		case "http.request.uri.query", "raw.http.request.uri.query":
			return u.RawQuery, nil
		case "(":
			return terms[0].group.value(u)
		}
	}
	if len(terms) != 2 || terms[1].word != "(" {
		return "", fmt.Errorf("The simulator cannot determine %s from a URL alone.", name)
	}
	args := terms[1].group.arguments()
	switch name {
	case "lower", "upper":
		if len(args) != 1 {
			break
		}
		s, err := args[0].value(u)
		// The Rules language only changes ASCII letters.
		return strings.Map(func(r rune) rune {
			switch {
			case name == "lower" && r >= 'A' && r <= 'Z':
				return r + ('a' - 'A')
			case name == "upper" && r >= 'a' && r <= 'z':
				return r - ('a' - 'A')
			}
			return r
		}, s), err
	case "concat":
		var b strings.Builder
		for _, arg := range args {
			s, err := arg.value(u)
			if err != nil {
				return "", err
			}
			if b.Len()+len(s) > maxTraceURLBytes {
				return "", fmt.Errorf("The concat() result exceeds 64 KiB.")
			}
			b.WriteString(s)
		}
		return b.String(), nil
	case "wildcard_replace":
		if len(args) != 3 && len(args) != 4 {
			break
		}
		for _, arg := range args[1:] {
			if len(arg) != 1 || arg[0].word != "" {
				return "", fmt.Errorf("wildcard_replace() needs literal pattern, replacement and flag values.")
			}
		}
		strict := len(args) == 4
		if strict && args[3][0].value != "s" {
			return "", fmt.Errorf("Only the wildcard_replace() flag \"s\" is supported.")
		}
		source, err := args[0].value(u)
		if err != nil {
			return "", err
		}
		out, err := traceWildcardReplace(source, args[1][0].value, args[2][0].value, strict)
		if err != nil {
			return "", fmt.Errorf("Cannot apply wildcard_replace(): %w.", err)
		}
		return out, nil
	default:
		return "", fmt.Errorf("The simulator does not support the %s() function.", name)
	}
	return "", fmt.Errorf("Unsupported arguments to %s().", name)
}
