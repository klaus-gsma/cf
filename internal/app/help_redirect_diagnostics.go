package app

func redirectDiagnosticsHelp() map[string]commandHelp {
	json := helpOption{Forms: []string{"--json"}, Description: "Print the report as JSON."}
	return map[string]commandHelp{
		"redirect test": {
			Summary:  "Test one URL against Single Redirects locally.",
			Keywords: "simulate preview verify chain loops destination match query string path wildcard dashboard condition unknown",
			Usage:    []string{"cf redirect test <url> [--zone <name|id>] [--live] [--json]"},
			Notes: []string{
				"Reads the zone's rules. Only --live contacts the website.",
				"Use cf rule simulate to check one request across Cloudflare products.",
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
			Details: `Trace a URL through one zone's Single Redirects. Alongside cf templates,
the simulator understands common dashboard rules, including full URL
wildcards, grouped host and path conditions, concat() and wildcard_replace().

If the result depends on an unsupported expression or missing information
such as the visitor's country, the trace shows the rule, expression and
reason. Use the suggested cf redirect get command to inspect the rule.
Tracing also stops on a loop, a zone change, 32 hops or a 64 KiB URL.

Use cf rule simulate <url> --country GB to have Cloudflare evaluate
that request with a specific visitor location. See cf rule simulate --help
for permissions and other request options.

The simulation uses the supplied path and query. Edge normalization, DNS,
other products and the origin can affect the actual response. With --live,
the first HEAD response appears separately and may differ from a browser
GET. In JSON, see unknown_rule for details and live for the HTTP result.

Cloudflare documentation:
  https://developers.cloudflare.com/rules/simulator/how-to/
  https://developers.cloudflare.com/rules/url-forwarding/examples/redirect-root-to-www/
  https://developers.cloudflare.com/ruleset-engine/rules-language/operators/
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
