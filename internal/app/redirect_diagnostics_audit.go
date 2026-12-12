package app

import (
	"fmt"
	"net/url"
	"slices"
	"strings"
)

type redirectFinding struct {
	redirectDiagnosticIdentity
	Kind    string `json:"kind"`
	Message string `json:"message"`
}

type redirectAuditReport struct {
	Zone      string            `json:"zone"`
	Enabled   int               `json:"enabled"`
	ApexToWWW string            `json:"apex_to_www,omitempty"`
	Findings  []redirectFinding `json:"findings"`
}

func (a *App) runRedirectAudit(args []string) error {
	o, err := parseRedirectDiagnostic("audit", args, a.env.Get("CF_ZONE_ID"))
	if err != nil {
		return err
	}
	zone, err := a.resolveRedirectScope(o.zone)
	if err != nil {
		return err
	}
	report, err := a.auditRedirects(zone, nil)
	if err != nil {
		return err
	}
	if o.json {
		return writeJSON(a.out, report, a.terminal)
	}
	a.println("Single Redirects in %s  ·  %d enabled", zone.Name, report.Enabled)
	for _, f := range report.Findings {
		label := f.Name
		if label == "" {
			label = f.RuleID
		}
		a.println("  Rule %d  %s  [%s]\n    %s", f.Position, safeProfileText(label), f.Kind, safeProfileText(f.Message))
	}
	if len(report.Findings) == 0 {
		a.println("No issues found in the checks performed.")
	}
	if report.Enabled > 0 {
		a.println("Loops and overlaps are checked with sample URLs. No site requests were made.")
	}
	return nil
}

// The DNS snapshot can be shared with doctor. An empty ruleset doesn't
// require DNS read permission or a second trip to the API.
func (a *App) auditRedirects(zone zoneRef, records []map[string]any) (redirectAuditReport, error) {
	rules, err := a.redirectDiagnosticRules(zone)
	report := redirectAuditReport{Zone: zone.Name, Enabled: len(rules), Findings: []redirectFinding{}}
	if err != nil || len(rules) == 0 {
		return report, err
	}
	if records == nil {
		records, err = a.fetchDNSRecords(a.ctx, zone.ID, "", "")
		if err != nil {
			return report, err
		}
	}
	proxied := make(map[string]bool)
	var addresses []string
	for _, record := range records {
		host := normalizeDNSName(stringValue(record["name"]))
		// A specific TXT or MX owner also prevents wildcard synthesis.
		proxied[host] = proxied[host] || record["proxied"] == true
		switch record["type"] {
		case "A", "AAAA", "CNAME":
			if !strings.Contains(host, "*") && dnsNameInZone(host, zone.Name) {
				addresses = append(addresses, host)
			}
		}
	}
	slices.Sort(addresses)
	addresses = slices.Compact(addresses)
	apex := &url.URL{Scheme: "https", Host: zone.Name, Path: "/"}
	trace := traceRedirects(zone.Name, rules, apex)
	if len(trace.Hops) > 0 {
		dest, err := url.Parse(trace.Hops[0].Destination)
		if err == nil && dest.Hostname() == "www."+zone.Name {
			report.ApexToWWW = dest.String()
		}
	}

	// Use one deterministic set of actual request examples per rule.
	// Testing each from the start avoids reporting loops behind a catch-all.
	samples := make([][]string, len(rules))
	for i, rule := range rules {
		samples[i] = rule.auditSamples(apex)
	}
	for i, rule := range rules {
		add := func(kind, msg string, args ...any) {
			report.Findings = append(report.Findings, redirectFinding{
				redirectDiagnosticIdentity: rule.redirectDiagnosticIdentity, Kind: kind, Message: fmt.Sprintf(msg, args...),
			})
		}
		if rule.custom {
			// A URL can answer a predicate without establishing coverage
			// across every possible URL, which the order audit needs.
			add("unknown", "Cannot determine coverage for this condition. Use cf redirect test with a specific URL.")
			continue
		}
		if !rule.all && rule.match.expression() == "" {
			add("unreachable", "The condition is always false.")
			continue
		}
		var overlap, shadow int
		for j, earlier := range rules[:i] {
			if earlier.all || !rule.all && earlier.match.covers(rule.match) {
				shadow = earlier.Position
				break
			}
			if overlap == 0 && (rule.acceptsExample(samples[j]) || earlier.acceptsExample(samples[i])) {
				overlap = earlier.Position
			}
		}
		if shadow != 0 {
			add("shadowed", "Earlier rule %d covers every matching URL.", shadow)
			continue
		}
		if overlap != 0 {
			add("overlap", "Some URLs also match earlier rule %d, which takes priority.", overlap)
		}
		hosts := rule.auditHosts()
		for _, host := range hosts {
			switch {
			case !dnsNameInZone(host, zone.Name):
				add("unreachable", "Source %s is outside %s.", host, zone.Name)
			case !redirectHasProxy(host, zone.Name, proxied):
				if strings.Contains(host, "*") {
					add("missing_proxy", "No proxied DNS wildcard covers %s. Specific proxied names may still work.", host)
				} else {
					add("missing_proxy", "No proxied DNS record covers %s.", host)
				}
			}
		}
		// An explicit DNS-only address hides even a proxied wildcard.
		// Report these once per rule and honor its hostname exceptions.
		if p := rule.match.pattern; p != nil && slices.ContainsFunc(hosts, func(host string) bool { return strings.Contains(host, "*") }) {
			var first string
			count := 0
			for _, host := range addresses {
				if !proxied[host] && p.acceptsHost(host) && !slices.Contains(hosts, host) {
					if count == 0 {
						first = host
					}
					count++
				}
			}
			if count > 0 {
				add("missing_proxy", "DNS-only hosts matching the pattern: %d (including %s).", count, first)
			}
		}
		for _, raw := range samples[i] {
			input, err := parseRedirectURL(raw, true)
			if err != nil {
				continue
			}
			trace := traceRedirects(zone.Name, rules, input)
			if b := trace.UnknownRule; b != nil && b.Position == rule.Position && b.Part == "destination" {
				add("unknown", "Cannot evaluate the destination for %s. %s", raw, b.Detail)
				break
			}
			if len(trace.Hops) == 0 || trace.Hops[0].RuleID != rule.RuleID {
				continue
			}
			if trace.Stop == "loop" || trace.Stop == "limit" {
				add(trace.Stop, "%s Example request: %s", trace.Reason, raw)
				break
			}
		}
	}
	return report, nil
}

func (r redirectDiagnosticRule) acceptsExample(samples []string) bool {
	for _, s := range samples {
		if r.all || r.match.matches(s) {
			return true
		}
	}
	return false
}

func (r redirectDiagnosticRule) auditSamples(apex *url.URL) []string {
	if r.all {
		return []string{apex.String(), apex.String() + "sample", "https://www." + apex.Host + "/"}
	}
	inputs := r.inputs(nil)
	for _, prefix := range r.match.prefixes {
		inputs = append(inputs, prefix+"sample")
	}
	if dest, err := r.destination(apex); err == nil {
		dest.Fragment, dest.RawFragment = "", ""
		if r.match.matches(dest.String()) {
			inputs = append(inputs, dest.String())
		}
	}
	slices.Sort(inputs)
	return slices.Compact(inputs)
}

// The normalization checks use absolute URL edges. For a dashboard catch-all
// or root-relative Location, compare browser-style traces in both orders too.
func checkRedirectTraceLoops(zone string, before, after []any) error {
	next := redirectTraceRules(after)
	if !slices.ContainsFunc(next, func(r redirectDiagnosticRule) bool {
		return r.all || strings.HasPrefix(r.literal, "/")
	}) {
		return nil
	}
	old := redirectTraceRules(before)
	apex := &url.URL{Scheme: "https", Host: zone, Path: "/"}
	seen := make(map[string]bool)
	for _, rule := range slices.Concat(next, old) {
		for _, raw := range rule.auditSamples(apex) {
			if seen[raw] {
				continue
			}
			seen[raw] = true
			input, err := parseRedirectURL(raw, true)
			if err != nil {
				continue
			}
			if traceRedirects(zone, next, input).Stop == "loop" && traceRedirects(zone, old, input).Stop != "loop" {
				return failf("This change would expose a redirect loop for %s.", safeProfileText(raw))
			}
		}
	}
	return nil
}

func (r redirectDiagnosticRule) auditHosts() []string {
	if r.match.pattern != nil {
		return r.match.pattern.hosts
	}
	var hosts []string
	for _, literal := range slices.Concat(r.match.exact, r.match.prefixes) {
		if u, err := url.Parse(literal); err == nil && u.Hostname() != "" {
			hosts = append(hosts, normalizeDNSName(u.Hostname()))
		}
	}
	slices.Sort(hosts)
	return slices.Compact(hosts)
}

// Cloudflare DNS wildcards cover multiple labels, but a more specific
// owner takes precedence and blocks inherited wildcards below that node.
func redirectHasProxy(host, zone string, proxied map[string]bool) bool {
	if value, found := proxied[host]; found {
		return value
	}
	for host != zone {
		_, parent, ok := strings.Cut(host, ".")
		if !ok {
			break
		}
		if value, found := proxied["*."+parent]; found {
			return value
		}
		if _, specific := proxied[parent]; specific {
			return false
		}
		host = parent
	}
	return false
}
