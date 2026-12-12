package app

import (
	"maps"
	"strings"
)

// Rewrite DNS suffixes in authorities only. Never substitute the old zone
// inside an arbitrary expression, a path, a query value or another domain.
type redirectZoneChange struct {
	from, to string
}

func (z redirectZoneChange) host(host string) (string, error) {
	if !dnsNameInZone(host, z.from) {
		return "", failf("Source host %q is outside %s.", host, z.from)
	}
	result := strings.TrimSuffix(normalizeDNSName(host), z.from) + z.to
	if !validRedirectHostPattern(result) {
		return "", failf("Invalid resulting host %q.", result)
	}
	return result, nil
}

func (z redirectZoneChange) endpoint(raw string, source bool) (string, error) {
	if !source && strings.HasPrefix(raw, "/") && !strings.HasPrefix(raw, "//") {
		return raw, nil
	}
	u, err := parseRedirectURL(raw, source)
	if err != nil {
		return "", err
	}
	if !source && !dnsNameInZone(u.Hostname(), z.from) {
		return raw, nil
	}
	host, err := z.host(u.Hostname())
	if err != nil {
		return "", err
	}
	// net/url would percent-encode replacement tokens such as ${1}.
	scheme, rest, _ := strings.Cut(raw, "://")
	end := strings.IndexAny(rest, ":/?#")
	if end < 0 {
		end = len(rest)
	}
	return scheme + "://" + host + rest[end:], nil
}

func (z redirectZoneChange) match(m redirectSourceMatch) error {
	if m.pattern != nil {
		for _, hosts := range [][]string{m.pattern.hosts, m.pattern.excluded} {
			for i, host := range hosts {
				replacement, err := z.host(host)
				if err != nil {
					return err
				}
				hosts[i] = replacement
			}
		}
		return m.pattern.compile()
	}
	for _, urls := range [][]string{m.exact, m.prefixes} {
		for i, uri := range urls {
			replacement, err := z.endpoint(uri, true)
			if err != nil {
				return err
			}
			urls[i] = replacement
		}
	}
	return nil
}

func portableRedirectRef(m redirectSourceMatch) string {
	spec := redirectSpec{match: m}
	if m.isExact() {
		spec.source = m.exact[0]
	}
	return spec.ref()
}

func (z redirectZoneChange) rebase(rule map[string]any) error {
	if z.from == z.to {
		return nil
	}
	m := parseRedirectMatch(stringValue(rule["expression"]))
	if m.expression() == "" {
		return failf("Cannot translate a custom match to %s. Select recognized rules with --rule.", z.to)
	}
	generatedName := rule["description"] == redirectEditName(rule)
	generatedRef := rule["ref"] == portableRedirectRef(m)
	hop := redirectRuleHop(m, rule)
	if err := z.match(m); err != nil {
		return err
	}
	rule["expression"] = m.expression()
	from, destination, _ := redirectAction(rule)
	target := make(map[string]any)
	switch {
	case destination != "":
		value, err := z.endpoint(destination, false)
		if err != nil {
			return err
		}
		target["value"] = value
	case hop.origin != "":
		origin, err := z.endpoint(hop.origin, false)
		if err != nil {
			return err
		}
		target["expression"] = "concat(" + redirectLiteral(origin) + ", http.request.uri.path)"
	case hop.replacement != "":
		replacement, err := z.endpoint(hop.replacement, false)
		if err != nil {
			return err
		}
		target["expression"] = "wildcard_replace(http.request.uri.path, " + redirectLiteral(m.pattern.path) + ", " + redirectLiteral(replacement) + ")"
	default:
		return failf("Cannot translate a custom target to %s. Select recognized rules with --rule.", z.to)
	}
	from = maps.Clone(from)
	from["target_url"] = target
	rule["action_parameters"] = map[string]any{"from_value": from}
	if generatedName {
		rule["description"] = redirectEditName(rule)
	}
	if generatedRef {
		rule["ref"] = portableRedirectRef(m)
	}
	return nil
}
