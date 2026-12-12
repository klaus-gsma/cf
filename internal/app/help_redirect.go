package app

func redirectCommandHelp() map[string]commandHelp {
	zone := helpOption{Forms: []string{"--zone"}, Value: "<name|id>", Brief: "Select a zone in place of the first argument.", Description: "Use a zone name or ID in place of the positional zone. Both forms override CF_ZONE_ID."}
	addZone := zone
	addZone.Description += " With a fully qualified source and no zone configured, select the most specific enclosing zone in the selected account."
	json := helpOption{Forms: []string{"--json"}, Description: "Print the result or preview as JSON."}
	dryRun := helpOption{Forms: []string{"--dry-run", "-n"}, Brief: "Read current rules and preview the change.", Description: "Look up the zone and its current rules, then preview the change without writing."}
	testURL := helpOption{Forms: []string{"--test-url"}, Value: "<url>", Brief: "Preview a URL with --dry-run. Repeatable.", Description: "With --dry-run, compare the current and proposed Single Redirects locally. Use an absolute URL in the zone and repeat for more URLs. Shows matching rules, path and query changes, overlaps and loops. No site requests. Use --json for the planned request and previews."}
	read := []helpOption{zone, json}
	preview := []helpOption{zone, dryRun, testURL, json}
	const selector = "Select one rule by ID, reference or exact, unique name."
	const selection = `Use cf redirect list to find a rule. Names are case-sensitive. If more than
one rule matches, use the rule ID. Quote names with spaces and use -- before
positional names that start with a dash.`
	return map[string]commandHelp{
		"redirect": {
			Summary: "Manage Cloudflare Single Redirects for a zone.",
			Usage:   []string{"cf redirect <command> [arguments] [options]"},
			Notes:   []string{"The source must be proxied. The first matching enabled rule wins."},
			Details: `Use a zone name or ID, --zone, or CF_ZONE_ID. Zone lookup needs Zone Read.
Use Dynamic URL Redirects Read to inspect rules and Dynamic URL Redirects
Write to change them. The CLI leaves DNS records unchanged.

Cloudflare documentation:
https://developers.cloudflare.com/rules/url-forwarding/single-redirects/create-api/
https://developers.cloudflare.com/ruleset-engine/rulesets-api/update-rule/`,
			Examples: []string{
				"cf redirect templates",
				"cf redirect add example.com @ to www --dry-run",
				"cf redirect list example.com",
				"cf redirect add example.com @ www --name 'Apex to www' --dry-run",
				"cf redirect disable example.com 'Apex to www' --dry-run",
			},
		},
		"redirect templates": {
			Summary:  "Browse built-in redirects or inspect one offline.",
			Aliases:  []string{"template"},
			Keywords: "presets catalogue shortcuts",
			Usage:    []string{"cf redirect templates [<name>] [--json]"},
			Options:  []helpOption{json},
			Notes:    []string{"Templates keep the path and query. Each creates one rule with cf redirect add."},
			Details: `Listing and inspecting templates works offline without credentials.
Use cf redirect add --template to apply one to a zone. For zone-wide HTTP
to HTTPS redirects, see SSL/TLS > Edge Certificates > Always Use HTTPS.
Existing rules keep working. You can still redirect individual hosts.`,
			Examples: []string{
				"cf redirect templates",
				"cf redirect templates apex-to-www",
				"cf redirect add example.com --template apex-to-www --dry-run",
			},
		},
		"redirect add": {
			Summary:  "Redirect a host, wildcard pattern or single page.",
			Keywords: "create apex root www domain forward keep path query capture rewrite subdomain",
			Usage: []string{
				"cf redirect add [<zone>] <source> <destination> [<status>] [options]",
				"cf redirect add [<zone>] --template <name> [<status>] [options]",
				"cf redirect add <source-url> <destination-url> <status> [options]",
			},
			Notes: []string{
				"@ means the zone apex. Host redirects keep the path and query (301).",
				"Static URLs need a status. Use 301 or 308 permanently, 302 or 307 temporarily.",
				"The source must be proxied. New rules go last. The first match wins.",
			},
			Options: []helpOption{
				{Forms: []string{"--template"}, Value: "<name>", Brief: "Choose a rule from cf redirect templates.", Description: "Use a built-in source and destination. List them with cf redirect templates. Accepts names like apex-to-www or a quoted phrase like '@ to www'."},
				{Forms: []string{"--subdomain"}, Value: "<host>", Brief: "Repeat per host for subdomains-to-apex.", Description: "For subdomains-to-apex, give one label, full hostname in the zone or quoted pattern like '*.old'. Repeat this flag or combine it with --subdomains to select more hosts in the same rule."},
				{Forms: []string{"--subdomains"}, Value: "<list>", Brief: "Select comma-separated hosts or patterns.", Description: "For subdomains-to-apex, give comma-separated labels, full hostnames in the zone or quoted patterns like '*.old' and 'preview-*'. Repeat this flag or combine it with --subdomain. Omit both to match every subdomain. A catch-all * must stand alone."},
				{Forms: []string{"--name"}, Value: "<text>", Brief: "Name the rule. Defaults to status and URLs.", Description: "Set the Cloudflare rule description. The default includes the status, source and destination, for example '301: example.com/* -> https://www.example.com/*'. Use cf redirect rename to change it later."},
				{Forms: []string{"--disabled"}, Description: "Create the rule disabled."},
				{Forms: []string{"--wildcard"}, Brief: "Use wildcard mode. A source * implies it.", Description: "Match * case-insensitively. In the destination path, use ${1} through ${8} for source path captures or * in order. Single-quote both patterns in the shell."},
				{Forms: []string{"--preserve-path"}, Brief: "Keep the path when changing origins.", Description: "Forward the matched path to a destination origin without a path, query or fragment. A source scheme limits the rule to that scheme. The incoming query is kept by default."},
				{Forms: []string{"--preserve-query-string"}, Brief: "Forward the incoming query string.", Description: "Replace any destination query with the incoming query. A request with no query redirects without one. Static redirects default to the supplied destination."},
				{Forms: []string{"--no-preserve-query-string"}, Brief: "Drop the incoming query string.", Description: "Keep only the destination query, if any. Host and wildcard redirects normally forward the incoming query unless the destination has its own."},
				{Forms: []string{"--prefix"}, Brief: "Send a path and descendants to one URL.", Description: "Match the base path with or without its trailing slash and all paths beneath it, with any query string. Supply a source URL without a query."},
				{Forms: []string{"--ignore-trailing-slash"}, Brief: "Accept the path with or without a final slash.", Description: "Match the page with or without its trailing slash. Combine with --ignore-query to accept any query string."},
				{Forms: []string{"--ignore-query"}, Brief: "Match regardless of the query string.", Description: "Match the source path with any incoming query string. Supply a source URL without a query."},
				addZone, dryRun, testURL, json,
			},
			Details: `Templates
  Run cf redirect templates to see all names. For apex-to-www, you can
  also type cf redirect add example.com @ to www. Supply a zone, use
  --zone or set CF_ZONE_ID. Override the status, name, enabled state
  and query forwarding just as you would for a hand-written host rule.

  With subdomains-to-apex, --subdomain www --subdomain '*.old' and
  --subdomains 'www,*.old' create the same rule. Repeat or mix the flags
  to include more hosts. Omit both to match all subdomains except the apex.
  A wildcard can span dots. Use '*.old' for hosts below old.example.com
  and add old to include that host too. A catch-all * must stand alone.
  Use cf redirect update to change the hosts on an existing rule.

Host redirects
  Give a zone to use @ for its apex and a label such as www for a subdomain.
  Without a source scheme, both HTTP and HTTPS match. A bare destination
  hostname uses HTTPS and keeps the path. For example, redirecting @ to www
  sends example.com/foo?bar=two to https://www.example.com/foo?bar=two.
  Add a trailing slash to the target to send every match to its root.

Wildcard redirects
  Quote both patterns. A host like *.example.com matches subdomains and
  excludes the apex. With a zone, '*' alone means all subdomains.
  Only path wildcards count towards capture numbers.
  Use up to eight path wildcards. Adjacent asterisks (**) are invalid.
  A wildcard can span slashes, so /old/* to /new/${1} carries /old/a/b to
  /new/a/b. Omit the source query. All queries match and are forwarded by
  default unless the destination specifies a query.

Static redirects
  Give two absolute HTTP or HTTPS URLs and a status. The full source URL
  must match after zone URL normalization, including the scheme, trailing
  slash and query. Use --ignore-query or --prefix to accept any query, then
  --preserve-query-string to forward it. With --prefix, /coverage matches
  /coverage and /coverage/maps but excludes /coverage-old. Every match goes
  to the same destination. Use a wildcard to retain a matched suffix.

Use a normalized source path. For ambiguous escapes, dot segments or repeated
slashes, the error suggests a spelling. Codes 307 and 308 keep the HTTP method.

Preview and apply check for loops through recognized rules in the selected
zone. Both warn if an earlier recognized rule covers every requested URL.
Existing rules keep their order. Repeating an identical add is safe. Use
cf redirect get to inspect a conflicting rule. Adding requires Zone Read
and Dynamic URL Redirects Write.

Cloudflare documentation:
https://developers.cloudflare.com/rules/url-forwarding/single-redirects/create-api/
https://developers.cloudflare.com/ruleset-engine/rules-language/operators/#wildcard-matching
https://developers.cloudflare.com/rules/url-forwarding/single-redirects/settings/`,
			Examples: []string{
				"cf redirect add example.com @ www --dry-run --test-url 'https://example.com/foo?bar=two'",
				"cf redirect add 'example.com/old/*' 'https://example.com/new/${1}' --dry-run",
				"cf redirect add https://example.com/a https://example.com/b 301 --dry-run",
				"cf redirect add example.com --template apex-to-www 308 --dry-run",
				"cf redirect add example.com --template subdomains-to-apex --subdomain www --subdomain '*.old' --dry-run",
				"cf redirect add example.com --template subdomains-to-apex --subdomains 'www,blog,*.old,preview-*' --dry-run",
				"cf redirect add example.com @ to www --dry-run",
				"cf redirect add @ www --zone example.com --name 'Apex to www' --disabled --dry-run",
				"cf redirect add example.com www.example.com 308 --no-preserve-query-string --dry-run",
				"cf redirect add https://example.com https://www.example.com 301 --preserve-path --dry-run",
				"cf redirect add '*.example.com' example.com --wildcard --dry-run",
				"cf redirect add https://www.example.com/coverage/ https://www.example.net/coverage-maps 308 --ignore-trailing-slash --ignore-query --preserve-query-string --dry-run",
				"cf redirect add https://www.example.com/coverage/ https://www.example.net/coverage-maps 308 --prefix --dry-run",
			},
		},
		"redirect list": {
			Summary:  "List enabled and disabled rules in evaluation order.",
			Usage:    []string{"cf redirect list [<zone>] [options]"},
			Aliases:  []string{"ls"},
			Options:  read,
			Details:  "Use --json for an array of rules. Use cf redirect get to inspect one rule.",
			Examples: []string{"cf redirect list example.com", "cf redirect list --zone example.com --json"},
		},
		"redirect get": {
			Summary:  "Inspect a rule and its destination.",
			Usage:    []string{"cf redirect get [<zone>] <rule> [options]"},
			Aliases:  []string{"show"},
			Options:  read,
			Notes:    []string{selector},
			Details:  selection,
			Examples: []string{"cf redirect get example.com 'Apex to www'", "cf redirect get 'Apex to www' --zone example.com --json"},
		},
		"redirect move": {
			Summary:  "Change the evaluation order of a redirect.",
			Usage:    []string{"cf redirect move [<zone>] <rule> (--first | --last | --before <rule> | --after <rule>) [options]"},
			Keywords: "reorder position priority first match",
			Notes:    []string{selector, "Choose one position. The first matching enabled rule wins."},
			Options: []helpOption{
				{Forms: []string{"--first"}, Description: "Move the rule to the top of the list."},
				{Forms: []string{"--last"}, Description: "Move the rule to the end of the list."},
				{Forms: []string{"--before"}, Value: "<rule>", Brief: "Move immediately before another rule.", Description: "Place this rule immediately before another rule identified by its ID, reference or exact name."},
				{Forms: []string{"--after"}, Value: "<rule>", Brief: "Move immediately after another rule.", Description: "Place this rule immediately after another rule identified by its ID, reference or exact name."},
				zone, dryRun, testURL, json,
			},
			Details: selection + `

Moving a rule changes its position only. The preview shows the old and
new positions, counting from 1 and including disabled rules. Moving a rule
to its current position skips the write. Loop checks use sample URLs and
recognized expressions. Use cf redirect test to check specific requests.

https://developers.cloudflare.com/ruleset-engine/rulesets-api/update-rule/`,
			Examples: []string{
				"cf redirect move example.com 'Old shop' --before 'All subdomains' --dry-run",
				"cf redirect move example.com 'Apex to www' --first --dry-run --test-url https://example.com/",
				"cf redirect move example.com Aliases --last --dry-run",
				"cf redirect move example.com Aliases --after 'Old shop' --dry-run",
			},
		},
		"redirect update": {
			Summary:  "Edit a redirect target, status, query or subdomains.",
			Usage:    []string{"cf redirect update [<zone>] <rule> [options]"},
			Keywords: "edit change existing include exclude exception",
			Notes: []string{
				selector,
				"Combine changes in one update. Omitted settings stay unchanged.",
				"For subdomains-to-apex, removing a host under a wildcard adds an exception.",
			},
			Options: []helpOption{
				{Forms: []string{"--destination"}, Value: "<target>", Brief: "Set the destination URL or hostname.", Description: "Use an HTTP(S) URL or hostname. Host and wildcard rules keep the path for a bare origin. Add a trailing slash to send every match to the root. Quote wildcard captures. Use --no-preserve-query-string to keep a fixed destination query."},
				{Forms: []string{"--status-code"}, Value: "<code>", Brief: "Choose 301, 302, 307 or 308.", Description: "Use 301 or 308 for a permanent redirect, 302 or 307 for a temporary redirect. Codes 307 and 308 preserve the request method."},
				{Forms: []string{"--preserve-query-string"}, Brief: "Forward the incoming query string.", Description: "Replace the destination query with the incoming query. A request with no query redirects without one."},
				{Forms: []string{"--no-preserve-query-string"}, Brief: "Drop the incoming query string.", Description: "Keep only the destination query, if present."},
				{Forms: []string{"--add-subdomain"}, Value: "<host>", Brief: "Add one host or pattern. Repeat for more.", Description: "Add a label, full hostname in the zone or quoted pattern like '*.old'. Adding an excluded host clears its exception. Repeat for more hosts."},
				{Forms: []string{"--remove-subdomain"}, Value: "<host>", Brief: "Remove one host or pattern. Repeatable.", Description: "Remove one host or the exact pattern you specify. A host covered by a wildcard becomes an exception. Repeat for more hosts."},
				{Forms: []string{"--add-subdomains"}, Value: "<list>", Brief: "Add comma-separated hosts or patterns.", Description: "Add a comma-separated list of hosts or patterns. Quote the list if it contains wildcards. You can mix this with --add-subdomain."},
				{Forms: []string{"--remove-subdomains"}, Value: "<list>", Brief: "Remove comma-separated hosts or patterns.", Description: "Remove a comma-separated list of hosts or patterns. Use the exact wildcard entry to remove it. At least one source must remain."},
				zone, dryRun, testURL, json,
			},
			Details: selection + `

Use --destination to replace the current target, including a custom
target expression. For a host or wildcard rule, use the same destination
syntax as cf redirect add. For an exact URL, prefix or custom match, the
new target is static. Use --status-code or a query flag on its own to
keep an existing dynamic target.

To edit subdomains, the rule must redirect every path to the same
path on the apex over HTTPS. Use --remove-subdomain blog to exclude
blog.example.com from an all-subdomains rule. Use --add-subdomain blog to
restore it. Removing '*.old' leaves individual host entries intact.
At least one source must remain. To stop the rule, use cf redirect disable
or cf redirect delete.

A single update keeps the rule ID, reference, order and enabled state.
Generated names follow changes to the rule. Custom names stay the same.
If the requested settings already apply, the CLI skips the write.
Loop checks use sample URLs and recognized expressions. Use cf redirect
test to check specific requests.

https://developers.cloudflare.com/rules/url-forwarding/single-redirects/settings/`,
			Examples: []string{
				"cf redirect update example.com 'Old shop' --destination https://shop.example.net/ --status-code 302 --dry-run",
				"cf redirect update example.com Aliases --add-subdomain blog --dry-run --test-url https://blog.example.com/news",
				"cf redirect update example.com Aliases --preserve-query-string --dry-run",
				"cf redirect update example.com Aliases --no-preserve-query-string --dry-run",
				"cf redirect update example.com Aliases --remove-subdomain shop --dry-run",
				"cf redirect update example.com Aliases --add-subdomains 'www,*.old' --remove-subdomains dev,test --dry-run",
			},
		},
		"redirect enable": {
			Summary:  "Turn on a rule in its current position.",
			Usage:    []string{"cf redirect enable [<zone>] <rule> [options]"},
			Keywords: "activate resume",
			Options:  preview,
			Notes:    []string{selector},
			Details:  selection,
			Examples: []string{"cf redirect enable example.com 'Apex to www' --dry-run --test-url https://example.com/"},
		},
		"redirect disable": {
			Summary:  "Pause a rule and keep its settings.",
			Usage:    []string{"cf redirect disable [<zone>] <rule> [options]"},
			Options:  preview,
			Notes:    []string{selector},
			Details:  selection,
			Examples: []string{"cf redirect disable example.com 'Apex to www' --dry-run --test-url https://example.com/"},
		},
		"redirect rename": {
			Summary:  "Change the rule name and keep its reference.",
			Usage:    []string{"cf redirect rename [<zone>] <rule> <new-name> [options]"},
			Options:  []helpOption{zone, dryRun, json},
			Notes:    []string{selector},
			Details:  selection,
			Examples: []string{"cf redirect rename example.com 'Apex to www' 'Main site' --dry-run"},
		},
		"redirect delete": {
			Summary: "Delete one rule after explicit confirmation.",
			Usage:   []string{"cf redirect delete [<zone>] <rule> (--dry-run | --yes) [options]"},
			Aliases: []string{"rm", "del", "remove"},
			Options: []helpOption{
				zone,
				{Forms: []string{"--yes", "--force", "-f"}, Description: "Confirm deletion of the selected rule."},
				dryRun, json,
			},
			Notes:    []string{selector, "Preview with --dry-run. Use --yes to delete without a prompt."},
			Details:  selection + "\nTo keep the rule for later, use cf redirect disable.",
			Examples: []string{"cf redirect delete example.com 'Apex to www' --dry-run", "cf redirect delete example.com 'Apex to www' --yes"},
		},
	}
}
