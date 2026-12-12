package app

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
)

type redirectDiagnosticOptions struct {
	zone       string
	url        *url.URL
	json, live bool
}

func parseRedirectDiagnostic(action string, args []string, defaultZone string) (redirectDiagnosticOptions, error) {
	var o redirectDiagnosticOptions
	var positional []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "--json":
			o.json = true
		case arg == "--live" && action == "test":
			o.live = true
		case arg == "--zone" || strings.HasPrefix(arg, "--zone="):
			if o.zone != "" {
				return o, failf("Specify --zone only once.")
			}
			value, err := requiredOptionValue(args, &i)
			if err != nil {
				return o, err
			}
			o.zone = value
		case strings.HasPrefix(arg, "-"):
			return o, failf("Unknown redirect %s option %q.", action, arg)
		default:
			positional = append(positional, arg)
		}
	}
	if action == "test" {
		if len(positional) != 1 {
			return o, failf("Supply one absolute URL. Try cf redirect test --help.")
		}
		source, err := parseRedirectURL(positional[0], true)
		if err != nil {
			return o, err
		}
		if o.live && source.Port() != "" {
			return o, failf("Use --live only with a standard HTTP or HTTPS port.")
		}
		o.url = source
	} else if len(positional) != 0 {
		if len(positional) != 1 || o.zone != "" || strings.TrimSpace(positional[0]) == "" {
			return o, failf("Use a single zone argument or --zone. Try cf redirect audit --help.")
		}
		o.zone = positional[0]
	}
	if o.zone == "" {
		o.zone = strings.TrimSpace(defaultZone)
	}
	if o.zone == "" && action == "audit" {
		return o, failf("Specify a zone name or ID, use --zone, or set CF_ZONE_ID.")
	}
	return o, nil
}

type redirectDiagnosticIdentity struct {
	Position int    `json:"position"`
	RuleID   string `json:"rule_id"`
	Name     string `json:"name"`
}

type redirectDiagnosticRule struct {
	redirectDiagnosticIdentity
	redirectHop
	status                 int
	literal                string
	condition, target      traceExpression
	all, custom, canonical bool
}

// Retain the dashboard positions, even when a disabled rule is skipped.
// An unrecognized predicate is a barrier, since it could win before a match
// we do understand. A recognized predicate with an unknown target need only
// stop the trace if that predicate actually matches.
func (a *App) redirectDiagnosticRules(zone zoneRef) ([]redirectDiagnosticRule, error) {
	envelope, missing, err := a.readRedirectRules(zone)
	if err != nil || missing {
		return nil, err
	}
	_, rules, err := redirectRuleset(envelope)
	if err != nil {
		return nil, err
	}
	return redirectTraceRules(rules), nil
}

func redirectTraceRules(rules []any) []redirectDiagnosticRule {
	var active []redirectDiagnosticRule
	for i, raw := range rules {
		rule := raw.(map[string]any)
		if rule["enabled"] == false {
			continue
		}
		expr := stringValue(rule["expression"])
		match := parseRedirectMatch(expr)
		from, literal, _ := redirectAction(rule)
		target, _ := mapValue(from["target_url"])
		trimmed := strings.TrimSpace(expr)
		canonical := match.expression()
		condition := traceExpression{text: expr}
		// Reuse the compiled match for rules emitted by cf. Audits and
		// loop checks may test the same rule against many sample URLs.
		useMatch := canonical != "" && trimmed == canonical
		if !useMatch {
			condition = parseTraceExpression(expr)
		}
		active = append(active, redirectDiagnosticRule{
			redirectDiagnosticIdentity: redirectDiagnosticIdentity{
				Position: i + 1, RuleID: stringValue(rule["id"]), Name: stringValue(rule["description"]),
			},
			redirectHop: redirectRuleHop(match, rule), status: redirectStatus(from), literal: literal,
			condition: condition, canonical: useMatch,
			target: parseTraceExpression(stringValue(target["expression"])),
			all:    trimmed == "true", custom: trimmed != "true" && trimmed != "false" && canonical == "",
		})
	}
	return active
}

type redirectTestHop struct {
	redirectDiagnosticIdentity
	Source         string                       `json:"source"`
	Destination    string                       `json:"destination"`
	Status         int                          `json:"status_code"`
	PathPreserved  bool                         `json:"path_preserved"`
	QueryPreserved bool                         `json:"query_preserved"`
	Shadowed       []redirectDiagnosticIdentity `json:"shadowed,omitempty"`
	UnknownMatches []redirectDiagnosticIdentity `json:"unknown_matches,omitempty"`
}

type redirectObservation struct {
	Status   int    `json:"status_code,omitempty"`
	Location string `json:"location,omitempty"`
	Error    string `json:"error,omitempty"`
}

type redirectTraceBlocker struct {
	redirectDiagnosticIdentity
	Part        string `json:"part"`
	Expression  string `json:"expression"`
	Destination string `json:"destination,omitempty"`
	Detail      string `json:"detail"`
}

type redirectTrace struct {
	Zone        string                `json:"zone"`
	URL         string                `json:"url"`
	Hops        []redirectTestHop     `json:"hops"`
	Stop        string                `json:"stop"`
	Reason      string                `json:"reason"`
	UnknownRule *redirectTraceBlocker `json:"unknown_rule,omitempty"`
	Live        *redirectObservation  `json:"live,omitempty"`
}

// A redirect's Location may contain a fragment. Retain it for display,
// but leave it out of the next HTTP request. A relative target beginning
// with "/" is resolved against the current origin.
func (r redirectDiagnosticRule) destination(u *url.URL) (*url.URL, error) {
	target := r.literal
	if target == "" {
		if r.target.err != nil {
			return nil, r.target.err
		}
		var err error
		target, err = r.target.terms.value(u)
		if err != nil {
			return nil, err
		}
	}
	if strings.HasPrefix(target, "/") && !strings.HasPrefix(target, "//") {
		target = u.Scheme + "://" + u.Host + target
	}
	out, err := parseRedirectURL(target, false)
	if err != nil {
		return nil, err
	}
	if r.preserveQuery {
		out.RawQuery, out.ForceQuery = u.RawQuery, u.ForceQuery
	}
	return out, nil
}

func (r redirectDiagnosticRule) matchesURL(u *url.URL) (bool, error) {
	if r.canonical {
		if r.match.pattern != nil {
			return r.match.pattern.matches(u), nil
		}
		return r.match.matches(u.String()), nil
	}
	if r.condition.err != nil {
		return false, r.condition.err
	}
	return r.condition.terms.matches(u)
}

func (trace *redirectTrace) stopAt(rule redirectDiagnosticRule, part string, cause error) {
	blocker := &redirectTraceBlocker{
		redirectDiagnosticIdentity: rule.redirectDiagnosticIdentity,
		Part:                       part, Expression: rule.condition.text, Detail: cause.Error(),
	}
	trace.Stop, trace.UnknownRule = "unknown", blocker
	trace.Reason = fmt.Sprintf("Rule %d could match first. The simulation stopped before checking later rules.", rule.Position)
	if part == "destination" {
		blocker.Destination = rule.target.text
		if blocker.Destination == "" {
			blocker.Destination = rule.literal
		}
		trace.Reason = fmt.Sprintf("Rule %d matched, but the simulator could not determine the destination.", rule.Position)
	}
}

func traceRedirects(zone string, rules []redirectDiagnosticRule, start *url.URL) redirectTrace {
	return traceRedirectChain(zone, rules, start, false)
}

func traceRedirectChain(zone string, rules []redirectDiagnosticRule, start *url.URL, checkOverlaps bool) redirectTrace {
	trace := redirectTrace{Zone: zone, URL: start.String(), Hops: []redirectTestHop{}}
	seen := make(map[string]bool)
	u := start
	for {
		uri := u.String()
		switch {
		case !dnsNameInZone(u.Hostname(), zone):
			trace.Stop, trace.Reason = "outside_zone", "Destination leaves the selected zone."
			return trace
		case seen[uri]:
			trace.Stop, trace.Reason = "loop", "Loop detected. A request URL repeats."
			return trace
		case len(trace.Hops) >= 32 || len(uri) > maxTraceURLBytes:
			trace.Stop, trace.Reason = "limit", "Trace stopped at 32 hops or 64 KiB per URL. Check for a growing path."
			return trace
		}
		seen[uri] = true
		var next *url.URL
		for i, rule := range rules {
			matched, err := rule.matchesURL(u)
			if err != nil {
				trace.stopAt(rule, "condition", err)
				return trace
			}
			if !matched {
				continue
			}
			next, err = rule.destination(u)
			if err != nil {
				trace.stopAt(rule, "destination", err)
				return trace
			}
			hop := redirectTestHop{
				redirectDiagnosticIdentity: rule.redirectDiagnosticIdentity, Source: uri, Destination: next.String(), Status: rule.status,
				PathPreserved:  u.EscapedPath() == next.EscapedPath(),
				QueryPreserved: u.RawQuery == next.RawQuery && u.ForceQuery == next.ForceQuery,
			}
			if checkOverlaps {
				hop.checkOverlaps(u, rules[i+1:])
			}
			trace.Hops = append(trace.Hops, hop)
			break
		}
		if next == nil {
			trace.Stop, trace.Reason = "no_match", "No matching Single Redirect."
			if len(trace.Hops) > 0 {
				trace.Reason = "No further matching Single Redirect."
			}
			return trace
		}
		next.Fragment, next.RawFragment = "", ""
		u = next
	}
}

func (a *App) runRedirectTest(args []string) error {
	o, err := parseRedirectDiagnostic("test", args, a.env.Get("CF_ZONE_ID"))
	if err != nil {
		return err
	}
	zone, err := a.resolveRedirectZone(o.url.Hostname(), o.zone)
	if err != nil {
		return err
	}
	rules, err := a.redirectDiagnosticRules(zone)
	if err != nil {
		return err
	}
	trace := traceRedirects(zone.Name, rules, o.url)
	if o.live {
		// Send a single unauthenticated HEAD to the specified in-zone URL
		// through the non-following transport. Never request a Location URL.
		ctx, cancel := context.WithTimeout(a.ctx, 12*time.Second)
		defer cancel()
		response, err := a.client.transport.Do(ctx, request{Method: http.MethodHead, URL: trace.URL})
		if err != nil {
			trace.Live = &redirectObservation{Error: err.Error()}
		} else {
			trace.Live = &redirectObservation{Status: response.Status, Location: response.Headers.Get("Location")}
		}
	}
	if o.json {
		if err := writeJSON(a.out, trace, a.terminal); err != nil {
			return err
		}
	} else {
		a.printRedirectTrace(trace, o.url.Port() == "")
	}
	if trace.Live != nil && trace.Live.Error != "" {
		return silentExit(1)
	}
	return nil
}

func (hop redirectTestHop) description() string {
	path, query := "changed", "changed"
	if hop.PathPreserved {
		path = "preserved"
	}
	if hop.QueryPreserved {
		query = "preserved"
	}
	return fmt.Sprintf("Rule %d  %s  ·  path %s, query %s", hop.Position, safeProfileText(defaultString(hop.Name, hop.RuleID)), path, query)
}

func (a *App) printRedirectTrace(trace redirectTrace, allowLive bool) {
	a.println("Single Redirects in %s (simulation)\n  %s", safeProfileText(trace.Zone), safeProfileText(trace.URL))
	for _, hop := range trace.Hops {
		a.println("  %d  →  %s\n       %s", hop.Status, safeProfileText(hop.Destination), hop.description())
	}
	if b := trace.UnknownRule; b != nil {
		a.println("\n  Rule %d  %s", b.Position, safeProfileText(defaultString(b.Name, "(unnamed)")))
		a.println("  Condition    %s", safeProfileText(b.Expression))
		if b.Destination != "" {
			a.println("  Destination  %s", safeProfileText(b.Destination))
		}
		a.println("  Reason       %s", safeProfileText(b.Detail))
		a.println("  Inspect      cf redirect get %s %s", safeProfileText(trace.Zone), b.RuleID)
		// Request Trace evaluates one request. A later hop can have a
		// different host and query, and fragments never reach Cloudflare.
		requestURL := trace.URL
		if n := len(trace.Hops); n != 0 {
			requestURL, _, _ = strings.Cut(trace.Hops[n-1].Destination, "#")
		}
		a.println("  Cloudflare   cf rule simulate %s\n", bashQuote(requestURL))
	}
	a.println("%s", trace.Reason)
	if trace.UnknownRule != nil && allowLive && trace.Live == nil {
		a.println("Use --live to check the first HTTP response from the website.")
	}
	if live := trace.Live; live != nil {
		a.println("\nLive HTTP response (HEAD, first request only)")
		if live.Error != "" {
			a.println("  Request failed  %s", safeProfileText(live.Error))
			return
		}
		a.println("  %d  %s", live.Status, http.StatusText(live.Status))
		if live.Location != "" {
			a.println("  Location  %s", safeProfileText(live.Location))
		}
	}
}
