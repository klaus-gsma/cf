package app

import (
	"net/url"
	"regexp"
	"strings"
)

type redirectMatchOptions struct {
	prefix, ignoreTrailingSlash, ignoreQuery bool
}

// Each term compares the complete request URL, so scheme, hostname and port
// remain part of every match. A literal '/' or '?' delimits the broader terms.
type redirectSourceMatch struct {
	exact, prefixes []string
}

var (
	redirectEquality = regexp.MustCompile(`^http\.request\.full_uri\s*(?:eq|==)\s*(r#*)?"([^"\\\s]+)"(#*)$`)
	redirectPrefix   = regexp.MustCompile(`^starts_with\(\s*http\.request\.full_uri\s*,\s*"([^"\\\s]+)"\s*\)$`)
)

// Recognize only complete full-URI comparisons and disjunctions like those
// emitted below. A literal inside a custom condition is not a redirect edge.
func parseRedirectMatch(expression string) redirectSourceMatch {
	expression = strings.TrimSpace(expression)
	for strings.HasPrefix(expression, "(") && strings.HasSuffix(expression, ")") {
		expression = strings.TrimSpace(expression[1 : len(expression)-1])
	}
	var m redirectSourceMatch
	for _, term := range strings.Split(expression, " or ") {
		term = strings.TrimSpace(term)
		if parts := redirectEquality.FindStringSubmatch(term); parts != nil && strings.TrimPrefix(parts[1], "r") == parts[3] {
			// Raw string literals such as r#"https://…"# use matching delimiters.
			m.exact = append(m.exact, parts[2])
		} else if parts := redirectPrefix.FindStringSubmatch(term); parts != nil {
			m.prefixes = append(m.prefixes, parts[1])
		} else {
			return redirectSourceMatch{}
		}
	}
	return m
}

func (o redirectMatchOptions) build(source *url.URL) redirectSourceMatch {
	base, query, _ := strings.Cut(source.String(), "?")
	root := source.EscapedPath() == "/"
	if o.prefix {
		if root {
			return redirectSourceMatch{prefixes: []string{base}}
		}
		base = strings.TrimSuffix(base, "/")
		return redirectSourceMatch{exact: []string{base}, prefixes: []string{base + "/", base + "?"}}
	}

	paths := []string{base}
	if o.ignoreTrailingSlash && !root {
		base = strings.TrimSuffix(base, "/")
		paths = []string{base, base + "/"}
	}
	var m redirectSourceMatch
	for _, path := range paths {
		if o.ignoreQuery {
			m.prefixes = append(m.prefixes, path+"?")
		} else if source.ForceQuery || query != "" {
			path += "?" + query
		}
		m.exact = append(m.exact, path)
	}
	return m
}

func (m redirectSourceMatch) isExact() bool {
	return len(m.exact) == 1 && len(m.prefixes) == 0
}

func (m redirectSourceMatch) matches(uri string) bool {
	for _, exact := range m.exact {
		if uri == exact {
			return true
		}
	}
	return m.matchesPrefix(uri)
}

func (m redirectSourceMatch) matchesPrefix(uri string) bool {
	for _, prefix := range m.prefixes {
		if strings.HasPrefix(uri, prefix) {
			return true
		}
	}
	return false
}

// An earlier rule shadows a later one only if it covers every source term.
// Matching a prefix's literal URL by equality would still leave its descendants.
func (m redirectSourceMatch) covers(other redirectSourceMatch) bool {
	for _, exact := range other.exact {
		if !m.matches(exact) {
			return false
		}
	}
	for _, prefix := range other.prefixes {
		if !m.matchesPrefix(prefix) {
			return false
		}
	}
	return len(other.exact)+len(other.prefixes) > 0
}

func (m redirectSourceMatch) expression() string {
	var terms []string
	for _, uri := range m.exact {
		terms = append(terms, "http.request.full_uri eq "+redirectLiteral(uri))
	}
	for _, prefix := range m.prefixes {
		terms = append(terms, "starts_with(http.request.full_uri, "+redirectLiteral(prefix)+")")
	}
	return strings.Join(terms, " or ")
}
