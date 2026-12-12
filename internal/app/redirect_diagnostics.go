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
	status       int
	literal      string
	all, unknown bool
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
		expr := strings.TrimSpace(stringValue(rule["expression"]))
		match := parseRedirectMatch(expr)
		from, literal, _ := redirectAction(rule)
		active = append(active, redirectDiagnosticRule{
			redirectDiagnosticIdentity: redirectDiagnosticIdentity{
				Position: i + 1, RuleID: stringValue(rule["id"]), Name: stringValue(rule["description"]),
			},
			redirectHop: redirectRuleHop(match, rule), status: redirectStatus(from), literal: literal,
			all: expr == "true", unknown: expr != "false" && expr != "true" && match.expression() == "",
		})
	}
	return active
}

type redirectTestHop struct {
	redirectDiagnosticIdentity
	Source         string `json:"source"`
	Destination    string `json:"destination"`
	Status         int    `json:"status_code"`
	PathPreserved  bool   `json:"path_preserved"`
	QueryPreserved bool   `json:"query_preserved"`
}

type redirectObservation struct {
	Status   int    `json:"status_code"`
	Location string `json:"location,omitempty"`
}

type redirectTrace struct {
	Zone        string                      `json:"zone"`
	URL         string                      `json:"url"`
	Hops        []redirectTestHop           `json:"hops"`
	Stop        string                      `json:"stop"`
	Reason      string                      `json:"reason"`
	UnknownRule *redirectDiagnosticIdentity `json:"unknown_rule,omitempty"`
	Live        *redirectObservation        `json:"live,omitempty"`
}

// A redirect's Location may contain a fragment. Retain it for display,
// but leave it out of the next HTTP request. A relative target beginning
// with "/" is resolved against the current origin.
func (r redirectDiagnosticRule) destination(u *url.URL) *url.URL {
	path := u.EscapedPath()
	target := r.literal
	switch {
	case r.origin != "":
		target = r.origin + path
	case r.replacement != "":
		target = r.match.pattern.pathRE.ReplaceAllString(path, r.replacement)
	case strings.HasPrefix(target, "/") && !strings.HasPrefix(target, "//"):
		target = u.Scheme + "://" + u.Host + target
	case target == "":
		return nil
	}
	out, err := parseRedirectURL(target, false)
	if err != nil {
		return nil
	}
	if r.preserveQuery {
		out.RawQuery, out.ForceQuery = u.RawQuery, u.ForceQuery
	}
	return out
}

func traceRedirects(zone string, rules []redirectDiagnosticRule, start *url.URL) redirectTrace {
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
		case len(trace.Hops) >= 32 || len(uri) > 65536:
			trace.Stop, trace.Reason = "limit", "Trace stopped at 32 hops or 64 KiB per URL. Check for a growing path."
			return trace
		}
		seen[uri] = true
		var next *url.URL
		for _, rule := range rules {
			if !rule.unknown && !rule.all && !rule.match.matches(uri) {
				continue
			}
			if !rule.unknown {
				next = rule.destination(u)
			}
			if next == nil {
				part := "destination"
				if rule.unknown {
					part = "condition"
				}
				trace.Stop, trace.Reason = "unknown", fmt.Sprintf("Unknown %s on rule %d. Later rules may not run.", part, rule.Position)
				trace.UnknownRule = &rule.redirectDiagnosticIdentity
				return trace
			}
			trace.Hops = append(trace.Hops, redirectTestHop{
				redirectDiagnosticIdentity: rule.redirectDiagnosticIdentity, Source: uri, Destination: next.String(), Status: rule.status,
				PathPreserved:  u.EscapedPath() == next.EscapedPath(),
				QueryPreserved: u.RawQuery == next.RawQuery && u.ForceQuery == next.ForceQuery,
			})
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
			return failf("Could not verify the original URL with HEAD: %v", err)
		}
		trace.Live = &redirectObservation{Status: response.Status, Location: response.Headers.Get("Location")}
	}
	if o.json {
		return writeJSON(a.out, trace, a.terminal)
	}
	a.println("Single Redirects in %s (simulation)\n  %s", zone.Name, safeProfileText(trace.URL))
	for _, hop := range trace.Hops {
		label := hop.Name
		if label == "" {
			label = hop.RuleID
		}
		path, query := "changed", "changed"
		if hop.PathPreserved {
			path = "preserved"
		}
		if hop.QueryPreserved {
			query = "preserved"
		}
		a.println("  %d  →  %s\n       Rule %d  %s  ·  path %s, query %s", hop.Status, safeProfileText(hop.Destination), hop.Position, safeProfileText(label), path, query)
	}
	a.println("%s", trace.Reason)
	if trace.Live != nil {
		a.println("Live HEAD  %d  %s", trace.Live.Status, safeProfileText(trace.Live.Location))
	}
	return nil
}
