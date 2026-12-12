package app

// cacheKVCommandHelp describes the supported CLI options, rather than exposing
// every field in the underlying Cloudflare API schemas.
func cacheKVCommandHelp() map[string]commandHelp {
	combine := func(groups ...[]helpOption) []helpOption {
		var result []helpOption
		for _, group := range groups {
			result = append(result, group...)
		}
		return result
	}
	cacheRead := []helpOption{
		{Forms: []string{"--zone"}, Value: "<name|id>", Brief: "Select a zone or use CF_ZONE_ID.", Description: "Zone to manage; defaults to CF_ZONE_ID. Required when no default is configured."},
		{Forms: []string{"--json"}, Description: "Print the Cloudflare result as JSON."},
	}
	cacheChanges := []helpOption{
		{Forms: []string{"--expression", "--expr"}, Value: "<expression>", Brief: "Match requests. Required for new rules.", Description: "Cloudflare Rules expression matching requests. Required for add."},
		{Forms: []string{"--description", "--desc"}, Value: "<text>", Brief: "Set or clear the description.", Description: "Human-readable description; an empty string clears it."},
		{Forms: []string{"--params", "--parameters", "--action-parameters"}, Value: "<json|@file>", Brief: "Supply complete action parameters.", Description: "Complete action_parameters JSON object, inline or from a file."},
		{Forms: []string{"--cache"}, Value: "<true|false>", Brief: "Override the cache setting in --params.", Description: "Set cache eligibility, overriding cache in --params."},
		{Forms: []string{"--ref"}, Value: "<reference>", Brief: "Use a stable reference for this rule.", Description: "Stable rule reference usable instead of its rule ID."},
		{Forms: []string{"--enabled"}, Value: "<true|false>", Brief: "New rules are enabled by default.", Description: "Enable or disable the rule; new rules default to true."},
		{Forms: []string{"--before"}, Value: "<id|ref>", Description: "Place the rule before another rule."},
		{Forms: []string{"--after"}, Value: "<id|ref>", Description: "Place the rule after another rule."},
		{Forms: []string{"--first"}, Description: "Place the rule first in the ruleset."},
		{Forms: []string{"--last"}, Description: "Place the rule last in the ruleset."},
		{Forms: []string{"--index"}, Value: "<number>", Description: "Place the rule at a positive, one-based position."},
	}
	cacheWrite := combine(cacheRead, cacheChanges)
	wpRead := []helpOption{
		{Forms: []string{"--zone", "--zone-id"}, Value: "<name|id>", Brief: "Override CF_ZONE_ID or zone inference.", Description: "Zone to manage; defaults to CF_ZONE_ID, or is inferred from supplied hosts when possible."},
		{Forms: []string{"--json"}, Description: "Print the plan, status, or result as JSON."},
	}
	dryRun := []helpOption{{Forms: []string{"--dry-run", "-n"}, Brief: "Preview without making changes.", Description: "Preview the operation without changing Cloudflare."}}
	confirm := []helpOption{{Forms: []string{"--yes", "-y"}, Description: "Confirm deletion of the selected rules."}}
	wpPolicy := []helpOption{
		{Forms: []string{"--edge-ttl"}, Value: "<seconds>", Brief: "Fresh lifetime (default 900 seconds).", Description: "Fresh edge lifetime, 1..2147483647 seconds; default CF_WORDPRESS_EDGE_TTL or 900."},
		{Forms: []string{"--stale-while-revalidate"}, Value: "<seconds>", Brief: "Stale refresh window (default 30s).", Description: "Stale refresh window, 0..2147483647 seconds; default CF_WORDPRESS_STALE_WHILE_REVALIDATE or 30."},
		{Forms: []string{"--stale-if-error"}, Value: "<seconds>", Brief: "Stale on error (default 86400s).", Description: "Stale origin-error window, 0..2147483647 seconds; default CF_WORDPRESS_STALE_IF_ERROR or 86400."},
		{Forms: []string{"--bypass-cookie"}, Value: "<prefix>", Brief: "Bypass a cookie name prefix. Repeatable.", Description: "Additional cookie-name prefix that bypasses caching; repeatable. Use letters, digits, dot, underscore, or hyphen."},
		{Forms: []string{"--bypass-path"}, Value: "<path-prefix>", Brief: "Bypass a path starting with /. Repeatable.", Description: "Additional URL path prefix that bypasses caching; repeatable, and must start with /."},
	}
	wpPolicyDetails := `Hosts must be fully-qualified ASCII/punycode hostnames in one zone, without
schemes, paths, ports, or wildcards. Separate hosts with spaces or commas;
at most 100 distinct hosts are accepted. The supplied list is authoritative.

The policy considers anonymous GET/HEAD requests and Cloudflare's internal
PURGE candidates. WordPress/WooCommerce session cookies, authorization, and
dynamic paths bypass caching. Origin responses must be safe HTML: 200 or 304,
no Set-Cookie, and no private/no-store directive. Query parameters remaining
on the Worker's fetch URL remain part of Cloudflare's cache key.
`
	kvAccount := []helpOption{{Forms: []string{"--account", "--account-id"}, Value: "<name|id>", Brief: "Override the default account.", Description: "Account to use; defaults to CF_ACCOUNT_ID (including the account saved by cf use)."}}
	kvContext := `A namespace can be selected by title or ID. With no account selection, the
only accessible account is selected; multiple accounts require --account.
Use -- before positional values beginning with a dash. Quote shell globs.
`
	kvRetries := `CF_KV_BULK_RETRIES controls key-listing and bulk-delete retries (default 5,
range 0..20). Bulk deletion uses batches of at most 10,000 keys.
After a partial response, only identified failed keys are retried. Incomplete
or contradictory counts stop the operation with a nonzero exit status.
HTTP 429 responses can trigger a delayed retry. A connection failure or
server error stops deletion. Check the namespace before retrying.
`
	namespaces := commandHelp{
		Summary: "List Workers KV namespaces by name or glob.",
		Usage:   []string{"cf kv namespaces [list] [<glob>] [options]"},
		Aliases: []string{"namespace", "ns"}, Options: kvAccount,
		Details: "Print every namespace as a tab-separated title and ID. The optional glob\n" +
			"matches either field. All namespace pages are retrieved. Requires Workers KV\n" +
			"read access on the selected account.\n\n" + kvContext,
		Examples: []string{"cf kv namespaces", "cf kv namespaces 'prod-*' --account 'My Account'"},
	}
	namespaceList := namespaces
	namespaceList.Usage = []string{"cf kv namespaces list [<glob>] [options]"}
	namespaceList.Aliases = []string{"ls"}
	namespaceList.Examples = []string{"cf kv namespaces list 'prod-*'"}
	topics := map[string]commandHelp{
		"cache": {
			Summary:  "Purge cache, edit rules and tune WordPress caching.",
			Usage:    []string{"cf cache purge [<zone>] [options]", "cf cache <rules|wordpress> <command> [options]"},
			Examples: []string{"cf cache purge example.com --url https://example.com/ --dry-run", "cf cache rules list --zone example.com"},
		},
		"cache purge": {
			Keywords: "clear flush invalidate cached files",
			Summary:  "Purge a zone or target URLs, hosts, tags or prefixes.",
			Notes: []string{
				"A zone alone purges everything immediately, without a prompt.",
				"Prefer --url for individual files to limit traffic to your origin.",
			},
			Usage: []string{
				"cf cache purge (<zone-name|zone-id> | --zone <name|id>) [--dry-run|-n] [--json]",
				"cf cache purge [<zone>] (--url <url> | --host <hostname> | --tag <tag> | --prefix <host/path>) [options]",
				"cf cache purge --dry-run [--json]",
			},
			Options: []helpOption{
				{Forms: []string{"--zone"}, Value: "<name|id>", Brief: "Select a zone by name or ID.", Description: "Select a zone in place of the positional argument. Targeted purges and previews can use CF_ZONE_ID."},
				{Forms: []string{"--url"}, Value: "<url>", Brief: "Purge an exact URL. Repeat for more.", Description: "Purge an exact HTTP or HTTPS URL, including its query string if present. Repeat for additional URLs."},
				{Forms: []string{"--host"}, Value: "<hostname>", Brief: "Purge a hostname. Repeat for more.", Description: "Purge cached content for this hostname. Repeat for additional hosts."},
				{Forms: []string{"--tag"}, Value: "<tag>", Brief: "Purge by Cache-Tag. Repeat for more.", Description: "Purge cached responses carrying this Cache-Tag. Repeat for additional tags."},
				{Forms: []string{"--prefix"}, Value: "<host/path>", Brief: "Purge a host/path prefix. Repeatable.", Description: "Purge content under a hostname and path prefix. Omit the scheme, query string, and fragment. Repeat for additional prefixes."},
				{Forms: []string{"--dry-run", "-n"}, Brief: "Resolve the zone and preview the purge.", Description: "Resolve the zone and preview the purge request without sending it."},
				{Forms: []string{"--json"}, Description: "Print the preview or result as JSON."},
			},
			Details: "A full cache purge requires an explicit zone name or ID. With no selector,\n" +
				"the command immediately purges all cached content in that zone.\n" +
				"Use one selector type per invocation. Cloudflare accepts up to 100 values per\n" +
				"request, or up to 500 URLs on Enterprise. Prefixes allow up to 31 path separators.\n" +
				"The API token needs Cache Purge. Zone Read is also needed to resolve names\n" +
				"or verify a saved zone ID against the selected account, including in previews.\n\n" +
				"https://developers.cloudflare.com/api/resources/cache/methods/purge/",
			Examples: []string{
				"cf cache purge example.com --url https://example.com/logo.png --dry-run",
				"cf cache purge example.com --dry-run",
				"cf cache purge example.com --prefix www.example.com/images",
				"cf cache purge --zone example.com --tag product-42 --tag product-43",
			},
		},
		"cache rules": {
			Summary:  "Manage Cache Rules by ID or stable reference.",
			Examples: []string{"cf cache rules list --zone example.com", "cf cache rules get cache_static --zone example.com"},
			Usage:    []string{"cf cache rules <command> [options]"}, Aliases: []string{"rule"},
			Details: "Cache Rules use the http_request_cache_settings phase and set_cache_settings\n" +
				"action. Supply --zone or configure CF_ZONE_ID.\n\nCloudflare documentation:\n" +
				"  https://developers.cloudflare.com/cache/how-to/cache-rules/create-api/\n",
		},
		"cache rules list": {
			Summary: "List all Cache Rules in a zone.", Usage: []string{"cf cache rules list [options]"},
			Aliases: []string{"ls"}, Options: cacheRead,
			Details:  "Print rule IDs, references, enabled state, and descriptions. If the zone has\nno Cache Rules entry point, the JSON result is an empty array.\n",
			Examples: []string{"cf cache rules list --zone example.com", "cf cache rules list --zone example.com --json"},
		},
		"cache rules get": {
			Summary: "Read one Cache Rule by ID or stable reference.", Usage: []string{"cf cache rules get <id|ref> [options]"},
			Aliases: []string{"show"}, Options: cacheRead,
			Details:  "The complete rule is printed as JSON. A reference must identify exactly one\nrule; use its ID if multiple rules match.\n",
			Examples: []string{"cf cache rules get cache_static --zone example.com"},
		},
		"cache rules add": {
			Summary: "Create a Cache Rule in the selected zone.",
			Notes:   []string{"Writes immediately. New rules are enabled and appended by default."},
			Usage:   []string{"cf cache rules add --expression <expression> [options]"},
			Aliases: []string{"create"}, Options: cacheWrite,
			Details: "The command creates the phase entry point if needed.\n" +
				"New rules default to enabled with action_parameters {\"cache\":true}. Supply\n" +
				"--params to set the full action parameter object. Choose at most one position\n" +
				"flag; without one, the new rule is appended. Existing rules are preserved.\n" +
				"The command writes immediately; it does not require confirmation.\n",
			Examples: []string{"cf cache rules add --zone example.com --expression '(http.host eq \"static.example.com\")' --ref cache_static --cache true", "cf cache rules add --zone example.com --expression '(http.host eq \"private.example.com\")' --cache false --first"},
		},
		"cache rules update": {
			Summary: "Change a Cache Rule by ID or stable reference.",
			Notes:   []string{"--params and --cache each replace all action parameters immediately."},
			Usage:   []string{"cf cache rules update <id|ref> <change-options> [options]"},
			Aliases: []string{"set"}, Options: cacheWrite,
			Details: "Provide at least one change flag. Unspecified rule fields are retained.\n" +
				"--params or --cache replaces the action_parameters object; include every\n" +
				"parameter you want to retain. Choose at most one position flag. The command\n" +
				"writes immediately and does not require confirmation.\n",
			Examples: []string{"cf cache rules update cache_static --zone example.com --description 'Static assets'", "cf cache rules update cache_static --zone example.com --params @cache-params.json --last"},
		},
		"cache rules delete": {
			Summary: "Delete one Cache Rule by ID or stable reference.", Usage: []string{"cf cache rules delete <id|ref> [options]"},
			Notes:   []string{"Without --yes, cf previews the rule and exits with status 2."},
			Aliases: []string{"del", "rm"}, Options: combine(cacheRead, confirm),
			Details:  "Without --yes, show the selected rule and exit with status 2 without deleting\nit. There is no interactive confirmation prompt.\n",
			Examples: []string{"cf cache rules delete cache_static --zone example.com", "cf cache rules delete cache_static --zone example.com --yes"},
		},
		"cache wordpress": {
			Summary: "Manage a cache policy for anonymous WordPress HTML.", Usage: []string{"cf cache wordpress <command> [options]"},
			Examples: []string{"cf cache wordpress plan www.example.com --zone example.com", "cf cache wordpress status --zone example.com"},
			Aliases:  []string{"wp"}, Details: wpPolicyDetails,
		},
		"cache wordpress plan": {
			Summary: "Preview WordPress request and response cache rules.",
			Usage:   []string{"cf cache wordpress plan <host> [<host> ...] [options]"},
			Aliases: []string{"preview"}, Options: combine(wpRead, wpPolicy, dryRun),
			Details:  "Reads the existing rulesets and prints the desired policy and deployment\nsequence without writing changes.\n\n" + wpPolicyDetails,
			Examples: []string{"cf cache wordpress plan www.example.com --zone example.com", "cf cache wordpress plan example.com www.example.com --edge-ttl 1800 --bypass-path /members/ --json"},
		},
		"cache wordpress apply": {
			Summary: "Create or update four WordPress cache rules.",
			Notes:   []string{"The host list replaces the current list. Include every host to keep."},
			Usage:   []string{"cf cache wordpress apply <host> [<host> ...] [options]"},
			Aliases: []string{"install", "update", "set"},
			Options: combine(wpRead, wpPolicy, dryRun, []helpOption{{Forms: []string{"--purge"}, Brief: "Purge old and new hosts after applying.", Description: "Purge previous and new hosts after a successful apply. Cannot be combined with --dry-run."}}),
			Details: "The host list replaces the previous managed host list. Rules deploy in a\n" +
				"guarded sequence: response guards, request eligibility, then response\n" +
				"finalization. --dry-run performs the same preview as plan. If a purge fails,\n" +
				"the policy stays applied. Use the printed purge command to retry the\n" +
				"unconfirmed hosts, including any removed from the policy.\n\n" + wpPolicyDetails,
			Examples: []string{"cf cache wordpress apply www.example.com --zone example.com --dry-run", "cf cache wordpress apply www.example.com --zone example.com --purge"},
		},
		"cache wordpress status": {
			Summary: "Check managed WordPress rules and active policy.",
			Usage:   []string{"cf cache wordpress status [options]"}, Aliases: []string{"show"}, Options: wpRead,
			Details:  "Supply --zone or CF_ZONE_ID; host arguments are not accepted. Output includes\nconfiguration health, rule IDs, managed hosts, and effective edge TTLs.\n",
			Examples: []string{"cf cache wordpress status --zone example.com --json"},
		},
		"cache wordpress purge": {
			Summary: "Purge cache for selected or managed hosts.",
			Notes:   []string{"Omitting hosts purges all managed hosts in the zone without a prompt."},
			Usage:   []string{"cf cache wordpress purge [<host> ...] [options]"}, Options: combine(wpRead, dryRun),
			Details: "With no host arguments, read the managed hosts from the selected zone.\n" +
				"Supply --zone or CF_ZONE_ID in that case; with explicit hosts, the zone may\n" +
				"be inferred. All supplied hosts must be in one zone. Purging runs immediately\n" +
				"unless --dry-run is present. It does not change the cache policy.\n" +
				"Hosts are deduplicated and sent in batches of up to 100. On failure,\n" +
				"--json reports purged_hosts and unconfirmed_hosts.\n",
			Examples: []string{"cf cache wordpress purge --zone example.com --dry-run", "cf cache wordpress purge www.example.com --zone example.com"},
		},
		"cache wordpress remove": {
			Summary: "Remove only the managed WordPress cache rules.",
			Usage:   []string{"cf cache wordpress remove [options]"},
			Aliases: []string{"uninstall", "delete", "del", "rm"}, Options: combine(wpRead, dryRun, confirm),
			Details: "Supply --zone or CF_ZONE_ID; host arguments are not accepted. --dry-run\n" +
				"previews removal and exits successfully. Without --yes, existing rules are\n" +
				"shown but not removed (exit status 2). --dry-run and --yes are mutually\n" +
				"exclusive. Unrelated rules are preserved.\n",
			Examples: []string{"cf cache wordpress remove --zone example.com --dry-run", "cf cache wordpress remove --zone example.com --yes"},
		},
		"kv": {
			Summary: "Read and write Workers KV keys and list namespaces.", Usage: []string{"cf kv <command> [options]"},
			Examples: []string{"cf kv namespaces", "cf kv list sessions 'user:*'"},
			Details:  kvContext + "\nCloudflare documentation:\n  https://developers.cloudflare.com/api/resources/kv/\n",
		},
		"kv namespaces":      namespaces,
		"kv namespaces list": namespaceList,
		"kv list": {
			Summary: "List KV keys, optionally filtered by glob.",
			Usage:   []string{"cf kv list <namespace-name|id> [<glob>] [options]"}, Aliases: []string{"ls"}, Options: kvAccount,
			Details:  "Print one matching key per line, retrieving every page. Requires Workers KV\nread access. CF_KV_BULK_RETRIES sets listing retries (default 5, range 0..20).\n\n" + kvContext,
			Examples: []string{"cf kv list sessions", "cf kv list sessions 'user:*' --account 'My Account'"},
		},
		"kv get": {
			Summary: "Read one Workers KV value as raw bytes.", Usage: []string{"cf kv get <namespace-name|id> <key> [options]"}, Options: kvAccount,
			Details:  "The key is literal, not a glob. Print the value without adding a newline,\nsuitable for redirection to a file. Requires Workers KV read access.\n\n" + kvContext,
			Examples: []string{"cf kv get sessions 'user:42'", "cf kv get assets logo > logo.png"},
		},
		"kv set": {
			Summary: "Write a KV value from text, a file or stdin.",
			Notes:   []string{"Existing values are overwritten immediately unless you use --dry-run."},
			Usage:   []string{"cf kv set <namespace-name|id> <key> <value> [options]", "cf kv set <namespace-name|id> <key> --file <path> [options]", "cf kv set <namespace-name|id> <key> --stdin [options]"},
			Options: combine(kvAccount, dryRun, []helpOption{
				{Forms: []string{"--ttl"}, Value: "<seconds>", Brief: "Expire after 60 seconds or more.", Description: "Expire the value this many seconds after writing; minimum 60. Takes precedence over --expiration."},
				{Forms: []string{"--expiration"}, Value: "<unix-seconds>", Description: "Absolute expiry timestamp, at least 60 seconds in the future."},
				{Forms: []string{"--metadata"}, Value: "<json>", Brief: "Attach up to 1024 bytes of JSON metadata.", Description: "JSON object associated with the value; at most 1024 bytes when compacted."},
				{Forms: []string{"--file", "--path"}, Value: "<path>", Description: "Read the value bytes from this regular file instead of an inline value."},
				{Forms: []string{"--stdin"}, Description: "Read the value bytes from standard input instead of an inline value."},
			}),
			Details: "Choose exactly one value source: inline text, --file/--path, or --stdin.\n" +
				"Values may be at most 25 MiB. With neither expiry option, the value does not\n" +
				"expire. Both expiry values are validated when supplied. Flags taking values\n" +
				"use separate arguments, except --account/--account-id also accept =value.\n" +
				"--dry-run resolves the account and namespace, but does not read file/stdin\n" +
				"contents or write a value. Requires Workers KV edit access.\n" +
				"Writes with expiry or metadata use CF_KV_BULK_RETRIES (default 5, 0..20);\n" +
				"plain value writes are not automatically retried.\n\n" + kvContext,
			Examples: []string{"cf kv set sessions 'user:42' active --ttl 3600 --dry-run", "cf kv set sessions 'user:42' '{\"active\":true}' --ttl 3600 --metadata '{\"env\":\"prod\"}'", "cf kv set assets logo --file logo.png", "printf hello | cf kv set assets greeting --stdin"},
		},
		"kv delete": {
			Summary: "Delete one KV key or all keys matching a glob.",
			Notes: []string{
				"Without --dry-run, a literal key is deleted immediately.",
				"Quote wildcard patterns. Use --dry-run to preview or --yes to delete.",
			},
			Usage: []string{"cf kv delete <namespace-name|id> <key|glob> [options]"}, Aliases: []string{"del", "rm"},
			Options: combine(kvAccount, dryRun, []helpOption{{Forms: []string{"--yes", "-y"}, Brief: "Delete all keys matching the glob.", Description: "Confirm deletion of keys matching a glob; literal keys do not require confirmation."}}),
			Details: "A literal key is deleted immediately unless --dry-run is present. Any *, ?,\n" +
				"or [ in the key selects glob matching. All matches are enumerated before\n" +
				"deletion. --dry-run lists matching keys; glob deletion without --yes refuses\n" +
				"to write and exits with status 2. For globs, --dry-run and --yes are mutually\n" +
				"exclusive. Requires Workers KV edit access (and read access for globs).\n\n" + kvContext + "\n" + kvRetries,
			Examples: []string{"cf kv delete sessions 'expired:*' --dry-run", "cf kv delete sessions 'user:42'", "cf kv delete sessions 'expired:*' --yes"},
		},
		"kv trunc": {
			Keywords: "clear empty namespace",
			Summary:  "Delete all KV keys and keep the namespace.",
			Usage:    []string{"cf kv trunc <namespace-name|id> [options]"}, Aliases: []string{"truncate"},
			Options: combine(kvAccount, dryRun, []helpOption{{Forms: []string{"--yes", "-y"}, Description: "Confirm deletion of every key in the namespace."}}),
			Details: "Every key is enumerated before deletion. --dry-run prints the keys without\n" +
				"deleting them. Without --yes, a nonempty namespace is left unchanged and the\n" +
				"command exits with status 2. --dry-run and --yes are mutually exclusive.\n" +
				"Requires Workers KV read and edit access.\n\n" + kvContext + "\n" + kvRetries,
			Examples: []string{"cf kv trunc sessions --dry-run", "cf kv trunc sessions --yes"},
		},
	}
	for _, action := range []string{"enable", "disable"} {
		summary := "Enable a Cache Rule by ID or stable reference."
		if action == "disable" {
			summary = "Disable a Cache Rule by ID or stable reference."
		}
		topics["cache rules "+action] = commandHelp{
			Summary: summary,
			Usage:   []string{"cf cache rules " + action + " <id|ref> [options]"}, Options: cacheWrite,
			Details: "The rule ID or reference must be the first argument. This command sets the\n" +
				"enabled state and accepts the same additional changes as update. Unspecified\n" +
				"fields are retained. --params or --cache replaces action_parameters. A later\n" +
				"--enabled option overrides the command's default state. Choose at most one\n" +
				"position flag. Changes are written immediately without confirmation.\n",
			Examples: []string{"cf cache rules " + action + " cache_static --zone example.com"},
		}
	}
	return topics
}
