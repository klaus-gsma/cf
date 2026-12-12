package app

import (
	"slices"
	"strings"
)

type redirectSubdomainEdit struct {
	add, remove []string
}

func (e *redirectSubdomainEdit) resolve(zone string) error {
	var err error
	e.add, err = redirectSubdomainHosts(e.add, zone)
	if err != nil {
		return err
	}
	e.remove, err = redirectSubdomainHosts(e.remove, zone)
	if err != nil {
		return err
	}
	for _, host := range e.add {
		if _, found := slices.BinarySearch(e.remove, host); found {
			return failf("Cannot add and remove %q in the same update.", host)
		}
	}
	return nil
}

// A template has no separate type in the API. Check the actual predicate
// and destination before replacing anything, regardless of the rule name.
func (e redirectSubdomainEdit) apply(zone string, body map[string]any) error {
	match := parseRedirectMatch(stringValue(body["expression"]))
	p := match.pattern
	origin := "https://" + zone
	if p == nil || p.path != "/*" || p.scheme != "" || redirectRuleHop(match, body).origin != origin {
		return failf("Select a subdomains-to-apex rule that forwards every path to %s.", origin)
	}
	for _, host := range slices.Concat(p.hosts, p.excluded) {
		if host == zone || !dnsNameInZone(host, zone) {
			return failf("This redirect includes %q, which is not a subdomain of %s.", host, zone)
		}
	}
	for _, host := range p.excluded {
		if !p.includesHost(host) || slices.Contains(p.hosts, host) {
			return failf("Cannot edit this redirect's custom exclusion for %q.", host)
		}
	}

	next, err := e.selection(p, zone)
	if err != nil {
		return err
	}
	// Keep an equivalent user-ordered expression byte-for-byte on retries.
	originalSource := p.source()
	slices.Sort(p.hosts)
	slices.Sort(p.excluded)
	if slices.Equal(next.hosts, slices.Compact(p.hosts)) && slices.Equal(next.excluded, slices.Compact(p.excluded)) {
		return nil
	}
	body["expression"] = next.expression()
	// Keep custom names and the original ref so scripts can continue to
	// select this same rule even as its source changes.
	from, _, _ := redirectAction(body)
	spec := redirectSpec{source: originalSource, destination: origin + "/*", status: redirectStatus(from)}
	if body["description"] == spec.description() {
		spec.source = next.source()
		body["description"] = spec.description()
	}
	return nil
}

func (e redirectSubdomainEdit) selection(current *redirectPattern, zone string) (*redirectPattern, error) {
	// Apply wildcard edits first. Removing a pattern removes just that
	// entry, never all the literal hosts it happens to match.
	next := &redirectPattern{path: "/*"}
	for _, host := range current.hosts {
		if !slices.Contains(e.remove, host) {
			next.hosts = append(next.hosts, host)
		}
	}
	all := "*." + zone
	for _, host := range e.add {
		if strings.Contains(host, "*") && !slices.Contains(next.hosts, all) {
			next.hosts = append(next.hosts, host)
		}
	}
	for _, host := range e.add {
		if !strings.Contains(host, "*") && !next.includesHost(host) {
			next.hosts = append(next.hosts, host)
		}
	}
	slices.Sort(next.hosts)
	next.hosts = slices.Compact(next.hosts)
	if len(next.hosts) == 0 {
		return nil, failf("Cannot remove the last subdomain. Add another in the same update, or use cf redirect disable or cf redirect delete.")
	}
	if len(next.hosts) > 1 && slices.Contains(next.hosts, all) {
		return nil, failf("A wildcard for all subdomains must stand alone.")
	}

	// An exact host inside a wildcard needs an exception. Drop exceptions
	// when their wildcard disappears or the user explicitly adds them back.
	for _, host := range slices.Concat(current.excluded, e.remove) {
		if !strings.Contains(host, "*") && !slices.Contains(e.add, host) && next.includesHost(host) {
			next.excluded = append(next.excluded, host)
		}
	}
	slices.Sort(next.excluded)
	next.excluded = slices.Compact(next.excluded)
	if err := next.compile(); err != nil {
		return nil, err
	}
	return next, nil
}
