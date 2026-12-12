package app

import "net/url"

type redirectPreviewURLs []*url.URL

func (urls *redirectPreviewURLs) add(args []string, i *int) error {
	value, err := requiredOptionValue(args, i)
	if err != nil {
		return err
	}
	u, err := parseRedirectURL(value, true)
	if err != nil {
		return failf("Invalid --test-url. %v", err)
	}
	*urls = append(*urls, u)
	return nil
}

func (urls redirectPreviewURLs) validate(dryRun bool, zone string) error {
	if len(urls) == 0 {
		return nil
	}
	if !dryRun {
		return failf("--test-url requires --dry-run.")
	}
	// A named zone can be checked before any lookup. Zone IDs and inferred
	// zones are checked once the actual zone name is known.
	if zone == "" || isHexID(zone) {
		return nil
	}
	return urls.checkZone(zone)
}

func (urls redirectPreviewURLs) checkZone(zone string) error {
	for _, u := range urls {
		if !dnsNameInZone(u.Hostname(), zone) {
			return failf("--test-url host %s is outside zone %s.", u.Hostname(), safeProfileText(zone))
		}
	}
	return nil
}

type redirectURLPreview struct {
	URL    string        `json:"url"`
	Before redirectTrace `json:"before"`
	After  redirectTrace `json:"after"`
}

// Compile the two orders once, from the same ruleset read used for planning.
func (urls redirectPreviewURLs) simulate(zone string, before, after []any) []redirectURLPreview {
	old, next := redirectTraceRules(before), redirectTraceRules(after)
	previews := make([]redirectURLPreview, 0, len(urls))
	for _, u := range urls {
		previews = append(previews, redirectURLPreview{
			URL:    u.String(),
			Before: traceRedirectChain(zone, old, u, true),
			After:  traceRedirectChain(zone, next, u, true),
		})
	}
	return previews
}

// A redirect terminates evaluation. Probe later conditions only for evidence
// of overlap on this URL. Never evaluate their targets or change the winner.
func (hop *redirectTestHop) checkOverlaps(u *url.URL, later []redirectDiagnosticRule) {
	for _, other := range later {
		matched, err := other.matchesURL(u)
		if err != nil {
			hop.UnknownMatches = append(hop.UnknownMatches, other.redirectDiagnosticIdentity)
		} else if matched {
			hop.Shadowed = append(hop.Shadowed, other.redirectDiagnosticIdentity)
		}
	}
}

func (a *App) printRedirectPreviews(previews []redirectURLPreview) {
	for _, p := range previews {
		a.println("\nLocal preview  %s", safeProfileText(p.URL))
		a.printRedirectPreviewTrace("Before", p.Before)
		a.printRedirectPreviewTrace("After", p.After)
	}
}

func (a *App) printRedirectPreviewTrace(label string, trace redirectTrace) {
	if len(trace.Hops) == 0 && trace.Stop == "no_match" {
		a.println("  %-6s  No redirect", label)
		return
	}
	overlap := false
	for _, hop := range trace.Hops {
		a.println("  %-6s  %d  →  %s", label, hop.Status, safeProfileText(hop.Destination))
		label = ""
		a.println("          %s", hop.description())
		for _, other := range hop.Shadowed {
			overlap = true
			a.println("          Also matches rule %d  %s  ·  rule %d wins", other.Position, safeProfileText(defaultString(other.Name, other.RuleID)), hop.Position)
		}
		for _, other := range hop.UnknownMatches {
			overlap = true
			a.println("          Could not check overlap with rule %d  %s", other.Position, safeProfileText(defaultString(other.Name, other.RuleID)))
		}
	}
	if b := trace.UnknownRule; b != nil {
		a.println("  %-6s  Unknown %s on rule %d  %s", label, b.Part, b.Position, safeProfileText(defaultString(b.Name, b.RuleID)))
		a.println("          %s", safeProfileText(b.Detail))
		return
	}
	if trace.Stop == "no_match" && !overlap {
		a.println("          No loop or competing match for this URL in %s.", safeProfileText(trace.Zone))
		return
	}
	a.println("  %-6s  %s", label, trace.Reason)
}
