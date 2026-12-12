package app

func redirectDiagnosticsHelp() map[string]commandHelp {
	json := helpOption{Forms: []string{"--json"}, Description: "Print the report as JSON."}
	return map[string]commandHelp{
		"redirect test": {
			Summary:  "Trace one URL through ordered Single Redirects.",
			Keywords: "simulate preview verify chain loops destination match query string path",
			Usage:    []string{"cf redirect test <url> [--zone <name|id>] [--live] [--json]"},
			Notes: []string{
				"Reads the zone's rules. Only --live contacts the website.",
				"Quote URLs with query strings. The first enabled match wins.",
			},
			Options: []helpOption{
				{Forms: []string{"--zone"}, Value: "<name|id>", Brief: "Select a zone containing the URL.", Description: "Select a zone by name or ID. Defaults to CF_ZONE_ID or the most specific enclosing zone."},
				{Forms: []string{"--live"}, Brief: "Check the first response with HEAD.", Description: "Send one unauthenticated HEAD to the original URL, including its query, on a standard HTTP or HTTPS port. Never follow the returned Location."},
				json,
			},
			Examples: []string{
				"cf redirect test 'https://example.com/foo?bar=two'",
				"cf redirect test https://blog.example.com/ --zone example.com --json",
				"cf redirect test https://example.com/ --live",
			},
			Details: `The simulation reads Single Redirects in one zone and evaluates the
supplied URL against known conditions and destinations. It supports exact
and prefix matches, templates and wildcard paths created by cf. It stops
at an unknown expression that could affect the result, a repeated request,
the zone boundary, 32 hops or a 64 KiB URL.

The simulation uses the given path. Edge normalization, proxy settings,
other products and your origin can affect the actual response. A HEAD
response can also differ from a browser GET. For DNS checks use
cf redirect audit.

Cloudflare documentation:
  https://developers.cloudflare.com/rules/url-forwarding/#execution-order
  https://developers.cloudflare.com/rules/url-forwarding/single-redirects/settings/`,
		},
		"redirect audit": {
			Summary:  "Check rule order, loops and DNS proxy coverage.",
			Keywords: "shadowed overlap unreachable redirects missing proxied wildcard diagnostics",
			Usage:    []string{"cf redirect audit [<zone>] [--json]"},
			Notes:    []string{"Reads enabled Single Redirects and DNS records. No site requests."},
			Options: []helpOption{
				{Forms: []string{"--zone"}, Value: "<name|id>", Brief: "Select the zone by name or ID.", Description: "Supply a zone name or ID instead of the positional zone. Both forms override CF_ZONE_ID."}, json,
			},
			Examples: []string{
				"cf redirect audit example.com",
				"cf redirect audit --zone example.com --json",
			},
			Details: `Check which enabled rules are covered by earlier rules. Sample matching
requests to spot overlapping conditions and loops. These checks cannot
prove that every possible URL is safe. Unsupported custom conditions
and destinations are reported as unknown.

Single Redirects require proxied traffic. The DNS check looks for a proxied
record at each source hostname or an applicable DNS wildcard. It also
checks for explicit DNS-only hosts matching a pattern. Check delegations
and any external DNS providers separately.

Cloudflare documentation:
  https://developers.cloudflare.com/rules/url-forwarding/single-redirects/create-dashboard/
  https://developers.cloudflare.com/dns/manage-dns-records/reference/wildcard-dns-records/`,
		},
	}
}
