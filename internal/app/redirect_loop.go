package app

import "strings"

// Keep recognized rules in evaluation order. The first matching redirect
// wins, including when its dynamic target can't be evaluated locally.
type redirectHop struct {
	match         redirectSourceMatch
	requests      [3]string
	preserveQuery bool
}

func newRedirectHop(match redirectSourceMatch, target string, preserve bool) redirectHop {
	hop := redirectHop{match: match, preserveQuery: preserve}
	if u, err := parseRedirectURL(target, false); err == nil {
		hop.requests = redirectRequests(*u)
	}
	return hop
}

func (h redirectHop) next(request string, mode int) string {
	target := h.requests[mode]
	if target == "" || !h.preserveQuery {
		return target
	}
	path, _, _ := strings.Cut(target, "?")
	if _, query, present := strings.Cut(request, "?"); present {
		return path + "?" + query
	}
	return path
}

func (r staticRedirect) redirectInputs(existing []redirectHop) []string {
	inputs := []string{r.source}
	if !r.preserveQuery || len(r.match.prefixes) == 0 {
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
		inputs = append(inputs, r.source+"?"+query)
	}
	return inputs
}

func (r staticRedirect) wouldLoop(existing []redirectHop) bool {
	if len(existing) == 0 {
		return false
	}
	proposed := newRedirectHop(r.match, r.destination, r.preserveQuery)
	chain := append(existing, proposed)
	inputs := r.redirectInputs(existing)
	// Evaluate each normalization mode independently. A repeated request
	// in one traversal proves a cycle. Paths can only come from literal
	// destinations, and queries are either literal or carried forward.
	for mode := range proposed.requests {
		for _, input := range inputs {
			seen := make(map[string]bool)
			for request := proposed.next(input, mode); request != ""; {
				if seen[request] {
					return true
				}
				seen[request] = true
				next := ""
				for _, rule := range chain {
					if rule.match.matches(request) {
						next = rule.next(request, mode)
						break
					}
				}
				request = next
			}
		}
	}
	return false
}
