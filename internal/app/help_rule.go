package app

func ruleCommandHelp() map[string]commandHelp {
	topics := map[string]commandHelp{
		"rule": {
			Summary:  "Inspect how Cloudflare rules process requests.",
			Usage:    []string{"cf rule <command> [arguments] [options]"},
			Examples: []string{"cf rule simulate 'https://example.com/foo?bar=two'"},
		},
		"rule simulate": {
			Summary:  "Check a request with Cloudflare Rules simulator.",
			Keywords: "rules simulator trace simulation request tracer diagnose redirect match order debug cache WAF page rule workers geolocation",
			Usage:    []string{"cf rule simulate <url> [options]"},
			Notes: []string{
				"Cloudflare evaluates one request across products and skips the origin.",
				"Requires Allow Request Tracer Read. Use --all to include misses.",
			},
			Examples: []string{
				"cf rule simulate 'https://example.com/foo?bar=two'",
				"cf rule simulate https://example.com/ --only cache --explain",
				"cf rule simulate https://example.com/ --header 'Accept-Language: fr' --json",
			},
			Options: []helpOption{
				{Forms: []string{"--only"}, Value: "redirects|cache", Brief: "Filter displayed steps locally.", Description: "Show Single and Bulk Redirects or Cache Rules, including the enclosing steps. Cloudflare still evaluates all applicable products."},
				{Forms: []string{"--explain"}, Brief: "Explain rule matches and actions.", Description: "Explain each displayed rule's reported match and configured action in plain language."},
				{Forms: []string{"--all"}, Brief: "Include unmatched steps and step IDs.", Description: "Include rules that did not match and steps with no match status. Preserves the --only filter."},
				{Forms: []string{"--json"}, Brief: "Print the complete Cloudflare result.", Description: "Print the full result object, including nested steps, unmatched rules and any reported status code."},
				{Forms: []string{"--method"}, Value: "method", Description: "Simulate an HTTP method. Defaults to GET."},
				{Forms: []string{"--country"}, Value: "code", Description: "Set a two-letter country code such as GB."},
				{Forms: []string{"--city"}, Value: "name", Description: "Simulate a visitor city such as London."},
				{Forms: []string{"--header", "-H"}, Value: "'Name: value'", Brief: "Add a simulated header. Repeat for more.", Description: "Add a test header, such as 'User-Agent: Example'. Repeat with different names."},
				{Forms: []string{"--cookie"}, Value: "name=value", Brief: "Add a test cookie. Repeat for more.", Description: "Add a simulated cookie, such as locale=en. Repeat with different names."},
				{Forms: []string{"--body"}, Value: "text", Description: "Plain text for POST, PUT or PATCH."},
				{Forms: []string{"--protocol"}, Value: "version", Description: "Select an HTTP version such as HTTP/1.1."},
				{Forms: []string{"--account", "--account-id"}, Value: "name|id", Brief: "Select an account by name or ID.", Description: "Select the account that owns the URL. An explicit account overrides the saved account and zone. Supply an ID to skip account lookup."},
				{Forms: []string{"--zone"}, Value: "name|id", Brief: "Check the URL belongs to this zone.", Description: "Select a zone by name or ID and verify the hostname belongs to it. Zone lookup requires Zone Read."},
			},
			Details: `Cloudflare Rules simulator runs one HTTP or HTTPS request through the
account's configuration. The CLI sets skip_response to true. No origin
request is needed and redirects are not followed. Use synthetic inputs.
The URL, headers, cookies and body are sent to Cloudflare for evaluation.

The API evaluates applicable rules across products in order. The flags
--only, --all and --explain change the display locally. The status code
always covers the whole request. Indented steps belong to the phase,
ruleset or rule above them. Use --json without --only or --explain.
A configured redirect target may be an expression.
For a local Single Redirect chain, use cf redirect test <url>. To check
the first HTTP response from the website, run that command with --live.

Without an explicit account or zone, cf uses CF_ZONE_ID if set, then
CF_ACCOUNT_ID, then the most specific accessible zone for the URL.
An account ID alone avoids zone and account lookups.

Cloudflare documentation:
  https://developers.cloudflare.com/rules/simulator/how-to/
  https://developers.cloudflare.com/api/request-tracers/traces/methods/create/`,
		},
	}
	alias := topics["rule simulate"]
	alias.Summary = "Alias for cf rule simulate."
	alias.Usage = []string{"cf redirect simulate <url> [options]"}
	alias.Examples = []string{
		"cf redirect simulate 'https://example.com/foo?bar=two'",
		"cf redirect simulate https://example.com/ --only redirects --explain",
		"cf redirect simulate https://example.com/ --json",
	}
	topics["redirect simulate"] = alias
	return topics
}
