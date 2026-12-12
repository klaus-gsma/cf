package app

import (
	"net/url"
	"regexp"
	"slices"
	"strings"
)

// Keep recognized rules in evaluation order. The first matching redirect
// wins, including when its dynamic target can't be evaluated locally.
type redirectHop struct {
	match               redirectSourceMatch
	requests            [3]string
	preserveQuery       bool
	origin, replacement string
}

var (
	redirectConcat  = regexp.MustCompile(`^concat\(\s*"(https?://)(?:"\s*,\s*")?([a-zA-Z0-9.-]+)"\s*,\s*http\.request\.uri\.path\s*\)$`)
	redirectReplace = regexp.MustCompile(`^wildcard_replace\(http\.request\.uri\.path, "([^"\\]+)", "(https?://[^"\\]+)"\)$`)
)

func redirectRuleHop(match redirectSourceMatch, rule map[string]any) redirectHop {
	from, destination, preserve := redirectAction(rule)
	hop := redirectHop{match: match, preserveQuery: preserve}
	if destination != "" {
		if u, err := parseRedirectURL(destination, false); err == nil {
			hop.requests = redirectRequests(*u)
		}
		return hop
	}
	target, _ := mapValue(from["target_url"])
	expr := stringValue(target["expression"])
	if m := redirectConcat.FindStringSubmatch(expr); m != nil {
		hop.origin = m[1] + strings.ToLower(m[2])
	} else if m := redirectReplace.FindStringSubmatch(expr); m != nil && match.pattern != nil && match.pattern.path == m[1] && match.pattern.pathRE != nil {
		hop.replacement = m[2]
	}
	return hop
}

func redirectSummaryURLs(rule map[string]any) (source, destination string) {
	source = stringValue(rule["expression"])
	match := parseRedirectMatch(source)
	if match.isExact() {
		source = match.exact[0]
	} else if match.pattern != nil {
		source = match.pattern.source()
	}
	from, destination, _ := redirectAction(rule)
	if destination == "" {
		hop := redirectRuleHop(match, rule)
		switch {
		case hop.origin != "":
			destination = hop.origin + "/*"
		case hop.replacement != "":
			destination = hop.replacement
		default:
			target, _ := mapValue(from["target_url"])
			destination = stringValue(target["expression"])
		}
	}
	return source, destination
}

func (h redirectHop) next(request string, mode int) string {
	target := h.requests[mode]
	if h.origin != "" || h.replacement != "" {
		u, err := url.Parse(request)
		if err != nil {
			return ""
		}
		path := u.EscapedPath()
		target = h.origin + path
		if h.replacement != "" {
			target = h.match.pattern.pathRE.ReplaceAllString(path, h.replacement)
		}
		out, err := parseRedirectURL(target, false)
		if err != nil {
			return ""
		}
		target = redirectRequests(*out)[mode]
	}
	if target == "" || !h.preserveQuery {
		return target
	}
	path, _, _ := strings.Cut(target, "?")
	if _, query, present := strings.Cut(request, "?"); present {
		return path + "?" + query
	}
	return path
}

func (h redirectHop) inputs(existing []redirectHop) []string {
	if p := h.match.pattern; p != nil {
		// Sample empty and nonempty captures. Try paths used by neighboring
		// rules too, e.g. a host redirect followed by an exact /login rule.
		paths := map[string]bool{
			strings.ReplaceAll(p.path, "*", ""):       true,
			strings.ReplaceAll(p.path, "*", "sample"): true,
		}
		hosts := make(map[string]bool)
		for _, host := range p.hosts {
			hosts[strings.ReplaceAll(host, "*", "sample")] = true
		}
		for _, rule := range existing {
			for _, literal := range append([]string{rule.requests[0], rule.origin}, rule.match.exact...) {
				if u, err := url.Parse(literal); err == nil && u.Host != "" {
					if p.acceptsHost(u.Hostname()) {
						hosts[u.Hostname()] = true
					}
					paths[u.RequestURI()] = true
				}
			}
			if other := rule.match.pattern; other != nil {
				paths[strings.ReplaceAll(other.path, "*", "sample")] = true
				// Include exact exceptions and hosts in later rules that a
				// wildcard may stop covering when it is edited.
				for _, host := range slices.Concat(other.hosts, other.excluded) {
					sample := strings.ReplaceAll(host, "*", "sample")
					if p.acceptsHost(sample) {
						hosts[sample] = true
					}
				}
			}
		}
		var inputs []string
		for host := range hosts {
			for path := range paths {
				for _, scheme := range []string{"https", "http"} {
					request := scheme + "://" + host + path
					if h.match.matches(request) {
						inputs = append(inputs, request)
					}
				}
			}
		}
		return inputs
	}

	inputs := append([]string{}, h.match.exact...)
	if len(h.match.prefixes) == 0 {
		return inputs
	}
	base, _, _ := strings.Cut(h.match.prefixes[0], "?")
	inputs = append(inputs, base)
	if !h.preserveQuery {
		return inputs
	}
	// A prefix or query-insensitive rule can forward any query. Check
	// explicit queries and one other query for the fallback case, since
	// an earlier exact rule can intercept just the queryless request.
	queries := make(map[string]bool)
	for _, rule := range existing {
		for _, literal := range rule.match.exact {
			if _, query, ok := strings.Cut(literal, "?"); ok {
				queries[query] = true
			}
		}
	}
	other := "q"
	for queries[other] {
		other += "q"
	}
	queries[other] = true
	for query := range queries {
		inputs = append(inputs, base+"?"+query)
	}
	return inputs
}

func (r redirectSpec) wouldLoop(existing []redirectHop) bool {
	proposed := redirectRuleHop(r.match, r.rule())
	return proposed.loops(append(existing, proposed))
}

// Evaluate the proposed definition at the original position, including
// redirects that follow it. Appending a second copy changes which rule wins.
func (a *App) checkRedirectChange(rules []any, index int, body map[string]any) error {
	original := rules[index].(map[string]any)
	editing := body["expression"] != original["expression"]
	proposed := redirectRuleHop(parseRedirectMatch(stringValue(body["expression"])), body)
	var shadowedBy string
	var chain []redirectHop
	var position int
	for i, raw := range rules {
		if i == index {
			position = len(chain)
			chain = append(chain, proposed)
			continue
		}
		rule, _ := mapValue(raw)
		match := parseRedirectMatch(stringValue(rule["expression"]))
		if editing && match.expression() == body["expression"] {
			return failf("Redirect %s already matches this selection. Inspect it before updating the rule.", rule["id"])
		}
		if rule["enabled"] == false {
			continue
		}
		if i < index && shadowedBy == "" && match.covers(proposed.match) {
			shadowedBy = stringValue(rule["id"])
		}
		chain = append(chain, redirectRuleHop(match, rule))
	}
	if body["enabled"] == false {
		return nil
	}
	if proposed.loops(chain) {
		return failf("Changing redirect %s would cause a loop.", original["id"])
	}
	// Removing a host can also expose a loop in later rules. Check only
	// requests released by this change that previously terminated.
	if editing && position+1 < len(chain) {
		old := redirectRuleHop(parseRedirectMatch(stringValue(original["expression"])), original)
		before := slices.Clone(chain)
		before[position] = old
		for _, input := range old.inputs(chain) {
			if proposed.match.matches(input) {
				continue
			}
			for mode := range old.requests {
				if redirectChainLoops(input, mode, chain) && !redirectChainLoops(input, mode, before) {
					return failf("Changing redirect %s would expose a loop for %s.", original["id"], input)
				}
			}
		}
	}
	a.warnRedirectShadow(shadowedBy)
	return nil
}

func (h redirectHop) loops(chain []redirectHop) bool {
	inputs := h.inputs(chain)
	// Evaluate each normalization mode independently. Dynamic substitutions
	// can also grow a path forever, e.g. /a/* -> /a/new/${1}. Bound both the
	// number of hops and the size of the simulated request.
	for mode := range h.requests {
		for _, input := range inputs {
			if redirectChainLoops(h.next(input, mode), mode, chain) {
				return true
			}
		}
	}
	return false
}

func redirectChainLoops(request string, mode int, chain []redirectHop) bool {
	seen := make(map[string]bool)
	for request != "" {
		if seen[request] || len(seen) > len(chain)*2+8 {
			return true
		}
		seen[request] = true
		next := ""
		for _, rule := range chain {
			if rule.match.matches(request) {
				if len(request) > 65536 {
					return true
				}
				next = rule.next(request, mode)
				break
			}
		}
		request = next
	}
	return false
}
