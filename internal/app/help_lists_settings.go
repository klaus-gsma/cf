package app

// listsSettingsCommandHelp describes the options accepted by each action,
// including the aliases handled by the shared list and settings parsers.
func listsSettingsCommandHelp() map[string]commandHelp {
	account := helpOption{Forms: []string{"--account", "--account-id"}, Value: "<name|id>", Brief: "Override the default account.", Description: "Select an account; defaults to CF_ACCOUNT_ID, including the account saved by cf use."}
	json := helpOption{Forms: []string{"--json"}, Brief: "Print JSON.", Description: "Print JSON instead of the human-readable result."}
	confirm := helpOption{Forms: []string{"--force", "-f", "--yes", "-y"}, Brief: "Skip the confirmation prompt.", Description: "Proceed without the confirmation prompt."}
	description := helpOption{Forms: []string{"--description", "--desc"}, Value: "<text>", Brief: "Describe the list in up to 500 characters.", Description: "List description, at most 500 characters; an empty value clears it when updating."}
	common := func(extra ...helpOption) []helpOption {
		return append([]helpOption{account, json}, extra...)
	}
	listRead := "Permissions: Account Filter Lists Read or Edit. List references accept a name or a 32-character hexadecimal ID."
	listWrite := "Permissions: Account Filter Lists Edit. List references accept a name or a 32-character hexadecimal ID."
	async := "Item changes are asynchronous. The result includes an operation ID; inspect it with cf list status <operation-id>."
	itemValues := `Arguments:
  <list-id|name> selects an existing list and determines its item type.
  ip: IPv4/IPv6 addresses or CIDRs.
  hostname: hostnames, including quoted wildcard hostnames.
  asn: unsigned 32-bit numbers such as 13335 or AS13335.
  redirect: one or more SOURCE_URL TARGET_URL pairs.

File input:
  --file accepts a Cloudflare-native JSON array, or - for stdin. Put comments
  and redirect/hostname settings inside that JSON. File input cannot be combined
  with positional values or item-formatting flags. Input is limited to 100 MB
  and 1,000,000 items; account and plan limits may be lower.
  Example IP JSON: [{"ip":"192.0.2.0/24","comment":"Office"}]`
	itemOptions := []helpOption{
		{Forms: []string{"--comment"}, Value: "<text>", Description: "Apply a comment to each positional item."},
		{Forms: []string{"--file"}, Value: "<items.json|->", Brief: "Read a JSON array from file or stdin (-).", Description: "Read a native JSON item array from a regular file or stdin (-)."},
		{Forms: []string{"--include-root"}, Brief: "Include the wildcard's root hostname.", Description: "For hostname lists, include the exact root of a wildcard hostname."},
		{Forms: []string{"--status-code"}, Value: "<301|302|307|308>", Description: "Redirect response status; default: 301."},
		{Forms: []string{"--include-subdomains"}, Brief: "Redirect matching subdomains.", Description: "For redirect lists, include subdomains; default: false."},
		{Forms: []string{"--subpath-matching"}, Brief: "Redirect matching subpaths.", Description: "For redirect lists, match source URL subpaths; default: false."},
		{Forms: []string{"--preserve-query-string"}, Brief: "Keep the original query on redirect.", Description: "For redirect lists, preserve the incoming query string; default: false."},
		{Forms: []string{"--preserve-path-suffix"}, Brief: "Append the matched suffix on redirect.", Description: "For redirect lists, append the matched path suffix to the target; default: false."},
	}
	zone := helpOption{Forms: []string{"--zone", "--zone-id"}, Value: "<name|id>", Brief: "Select an exact zone by name or ID.", Description: "Limit the selected zones to one exact zone name or ID."}
	inactive := helpOption{Forms: []string{"--include-inactive"}, Brief: "Include zones that are not active.", Description: "Include non-active zones; by default only active zones are inspected."}
	allAccounts := helpOption{Forms: []string{"--all-accounts"}, Brief: "Include every accessible account.", Description: "Inspect every accessible account; cannot be combined with --account."}
	scope := func(extra ...helpOption) []helpOption {
		return append([]helpOption{account, allAccounts, zone, inactive, json}, extra...)
	}
	settingsRead := `Scope and permissions:
  Uses the selected account and active zones by default. Requires Zone Read
  and Zone Settings Read. The CLI reads Cloudflare configuration without
  probing the origin or public HTTP headers. Scans over 1,000 reads pace
  requests. A throttled read is retried once if Retry-After specifies a
  wait of up to five minutes. An unresolved rate limit stops further reads.`
	baselineFormat := `Baseline format:
  A JSON object with schema_version: 1, a name, and a rules array. Each rule has
  a dot-separated path, an operator, and a value when its operator needs one.
  Example with an optional stored scope and explicit remediation:
  {
    "schema_version": 1,
    "name": "Production zone policy",
    "scope": {
      "account": {"id":"0123456789abcdef0123456789abcdef"},
      "zones": ["*.example"],
      "lists": ["production_sites"]
    },
    "rules": [
      {"path":"min_tls_version","operator":"in","value":["1.2","1.3"],"remediation":"1.2"},
      {"path":"security_header.strict_transport_security.enabled","operator":"eq","value":true}
    ]
  }
  Files must be regular readable files of at most 1 MiB.`
	operators := `Operators:
  eq, ne, in, not_in, contains, not_contains, contains_all,
  not_contains_any, min, max, exists, missing.
  Hyphenated aliases such as not-in are accepted. Values can be JSON literals
  or plain strings. in, not_in, contains_all, and not_contains_any accept a
  JSON array or comma-separated values. exists and missing take no value.`

	return map[string]commandHelp{
		"list": {
			Summary: "Manage account-level Cloudflare Rules Lists.",
			Usage:   []string{"cf list [--account <name|id>] [--json]", "cf list <command> [options]"},
			Aliases: []string{"lists"}, Options: common(),
			Details:  "With no command, list the Rules Lists in the selected account.\n\n" + listRead + "\nMutations require Account Filter Lists Edit.\n\nCloudflare documentation:\n  https://developers.cloudflare.com/waf/tools/lists/lists-api/",
			Examples: []string{"cf list", "cf list --account 'My Account' --json"},
		},
		"list list": {
			Summary: "List the selected account's Rules Lists by name.",
			Usage:   []string{"cf list list [options]"}, Aliases: []string{"ls"}, Options: common(),
			Details: listRead, Examples: []string{"cf list list --account 'My Account'"},
		},
		"list get": {
			Summary: "Show a Rules List's kind, item count and metadata.",
			Usage:   []string{"cf list get <list-id|name> [options]"}, Aliases: []string{"show"}, Options: common(),
			Details: listRead, Examples: []string{"cf list get trusted_networks --json"},
		},
		"list create": {
			Summary: "Create an empty Rules List of a given type.",
			Usage:   []string{"cf list create <name> <ip|hostname|asn|redirect> [options]"}, Aliases: []string{"add"}, Options: common(description),
			Details:  "The name must contain 1-50 letters, numbers, or underscores. The kind is\nrequired and determines the schema of items later added to this list.\n\n" + listWrite,
			Examples: []string{"cf list create trusted_networks ip --description 'Office networks'", "cf list create redirects redirect"},
		},
		"list update": {
			Summary: "Change an existing Rules List's description.",
			Usage:   []string{"cf list update <list-id|name> --description <text> [options]"}, Aliases: []string{"set"}, Options: common(description),
			Details:  "--description is required. Use --description '' to clear it. The list name\nand kind are unchanged.\n\n" + listWrite,
			Examples: []string{"cf list update trusted_networks --description 'Production networks'"},
		},
		"list delete": {
			Summary: "Permanently delete a Rules List.",
			Notes:   []string{"Remove references from all rules first, including disabled rules."},
			Usage:   []string{"cf list delete <list-id|name> [options]"}, Aliases: []string{"del", "rm"}, Options: common(confirm),
			Details:  "Displays the list and asks for confirmation unless a confirmation flag is\nsupplied. A declined confirmation exits with status 1.\n\n" + listWrite,
			Examples: []string{"cf list delete obsolete_networks", "cf list delete obsolete_networks --yes"},
		},
		"list items": {
			Summary:  "Read or change items within a Rules List.",
			Notes:    []string{"Track an item change with cf list status <operation-id>."},
			Examples: []string{"cf list items list trusted_networks --search 192.0.2"},
			Usage:    []string{"cf list items <command> <list-id|name> [options]"}, Aliases: []string{"item"},
			Details: "List names are resolved within the selected account.\nItem IDs are 32-character hexadecimal identifiers.\n\n" + async,
		},
		"list items list": {
			Summary: "Read all matching items across every page.",
			Usage:   []string{"cf list items list <list-id|name> [options]"}, Aliases: []string{"ls"},
			Options:  common(helpOption{Forms: []string{"--search"}, Value: "<value>", Description: "Pass an item-value search filter to Cloudflare."}),
			Details:  "JSON output is one array containing the matched items across all pages.\n\n" + listRead,
			Examples: []string{"cf list items list trusted_networks --json", "cf list items list trusted_networks --search 192.0.2"},
		},
		"list items get": {
			Summary: "Read a list item by its 32-character hex ID.",
			Usage:   []string{"cf list items get <list-id|name> <item-id> [options]"}, Aliases: []string{"show"}, Options: common(),
			Details: listRead, Examples: []string{"cf list items get trusted_networks 0123456789abcdef0123456789abcdef --json"},
		},
		"list items add": {
			Summary: "Append one or more items to an existing Rules List.",
			Usage:   []string{"cf list items add <list-id|name> <value> [value ...] [options]", "cf list items add <list-id|name> --file <items.json|-> [options]"},
			Aliases: []string{"create"}, Options: common(itemOptions...),
			Details:  itemValues + "\n\nAt least one item is required.\n" + async + "\n\n" + listWrite,
			Examples: []string{"cf list items add trusted_networks 192.0.2.0/24 --comment 'Office'", "cf list items add sites '*.example.com' --include-root", "cf list items add redirects example.com/old https://example.com/new --status-code 302", "cf list items add trusted_networks --file items.json"},
		},
		"list items replace": {
			Summary: "Replace every item in a Rules List.",
			Notes:   []string{"An empty JSON array clears the list. Use cf list items add to append."},
			Usage:   []string{"cf list items replace <list-id|name> <value> [value ...] [options]", "cf list items replace <list-id|name> --file <items.json|-> [options]"},
			Aliases: []string{"set"}, Options: common(append(append([]helpOption{}, itemOptions...), confirm)...),
			Details:  itemValues + "\n\nThis replaces the entire list contents. An empty JSON array clears the list.\nAsks for confirmation unless a confirmation flag is supplied.\n" + async + "\n\n" + listWrite,
			Examples: []string{"cf list items replace trusted_networks --file items.json", "cf list items replace trusted_networks 192.0.2.0/24 --yes"},
		},
		"list items delete": {
			Summary: "Delete selected items using their item IDs.",
			Usage:   []string{"cf list items delete <list-id|name> <item-id> [item-id ...] [options]"}, Aliases: []string{"del", "rm"}, Options: common(confirm),
			Details:  "Each item ID must be 32 hexadecimal characters. Asks for confirmation\nunless a confirmation flag is supplied.\n" + async + "\n\n" + listWrite,
			Examples: []string{"cf list items delete trusted_networks 0123456789abcdef0123456789abcdef", "cf list items delete trusted_networks 0123456789abcdef0123456789abcdef --yes"},
		},
		"list items clear": {
			Summary: "Clear all items and keep the Rules List.",
			Usage:   []string{"cf list items clear <list-id|name> [options]"}, Options: common(confirm),
			Details:  "Asks for confirmation unless a confirmation flag is supplied.\n" + async + "\n\n" + listWrite,
			Examples: []string{"cf list items clear temporary_networks", "cf list items clear temporary_networks --yes"},
		},
		"list status": {
			Summary: "Check the status of a Rules List item change.",
			Usage:   []string{"cf list status <operation-id> [options]"}, Aliases: []string{"operation"}, Options: common(),
			Details:  "Use the 32-character hexadecimal operation ID returned by an item mutation.\nPerforms one status lookup; it does not wait or poll until completion.\n\nPermissions: Account Filter Lists Read or Edit.",
			Examples: []string{"cf list status 0123456789abcdef0123456789abcdef --json"},
		},
		"settings": {
			Summary:  "Query, audit and apply Cloudflare zone settings.",
			Notes:    []string{"Reads cover active zones in the selected account by default."},
			Examples: []string{"cf settings get min_tls_version --zone example.com", "cf settings set always_use_https on --zone example.com --dry-run", "cf settings audit baseline.json"},
			Usage:    []string{"cf settings", "cf settings <command> [options]"}, Aliases: []string{"setting"},
			Details: "With no command, lists settings for the selected account.\n\n" + settingsRead + "\n\nCloudflare API reference:\n  https://developers.cloudflare.com/api/resources/zones/subresources/settings/",
		},
		"settings list": {
			Summary: "List setting paths and values for selected zones.",
			Usage:   []string{"cf settings list [options]"}, Aliases: []string{"ls"}, Options: scope(),
			Details:  "Reads the local catalogue of standard settings one setting at a time.\nNested fields use dot-separated paths. Unreadable settings appear as UNKNOWN.\n\n" + settingsRead,
			Examples: []string{"cf settings list --account 'My Account'", "cf settings list --all-accounts --include-inactive --json"},
		},
		"settings get": {
			Summary: "Read one setting or all values under a prefix.",
			Usage:   []string{"cf settings get <setting.path|setting.prefix.*> [options]"}, Aliases: []string{"show"}, Options: scope(),
			Details:  "A final .* recursively selects descendant leaf paths. Quote wildcard\nselectors to prevent expansion by the shell. Missing values and inaccessible\nzones are reported explicitly.\n\n" + settingsRead,
			Examples: []string{"cf settings get min_tls_version --zone example.com", "cf settings get 'security_header.strict_transport_security.*' --json"},
		},
		"settings set": {
			Summary:  "Change one setting on one zone.",
			Usage:    []string{"cf settings set <setting.path> <value> --zone <name|id> [options]"},
			Keywords: "edit change https minimum tls version",
			Notes:    []string{"Use a dotted path to change one field and preserve its siblings."},
			Options:  []helpOption{zone, account, {Forms: []string{"--dry-run", "-n"}, Description: "Preview the change without writing."}, json},
			Details:  "Supply one exact zone. The CLI reads the current value and checks that it is editable. Strings such as 1.2 stay strings. Use JSON for numbers, booleans and arrays. Choose a field inside an object to avoid replacing the whole object. An unchanged value skips the write.\n\nhttps://developers.cloudflare.com/api/zones/settings/methods/edit/",
			Examples: []string{"cf settings set always_use_https on --zone example.com --dry-run", "cf settings set min_tls_version 1.2 --zone example.com --dry-run", "cf settings set security_header.strict_transport_security.enabled true --zone example.com --dry-run"},
		},
		"settings find": {
			Summary: "Find zones whose setting satisfies a comparison.",
			Usage:   []string{"cf settings find <setting.path> <operator> [value] [options]"}, Options: scope(),
			Details:  operators + "\n\nPrints matching zones and UNKNOWN results for inaccessible or incompatible\nvalues. The setting path must be exact; wildcard selectors are not accepted.\n\n" + settingsRead,
			Examples: []string{"cf settings find min_tls_version in '[\"1.0\",\"1.1\"]'", "cf settings find always_use_https eq off --json", "cf settings find security_header.strict_transport_security.enabled missing"},
		},
		"settings export": {
			Summary: "Export the standard settings inventory as JSON.",
			Notes:   []string{"An incomplete export still writes JSON and exits with status 3."},
			Usage:   []string{"cf settings export [options]"}, Options: scope(),
			Details:  "Reads the local catalogue one setting at a time. JSON includes account and\nzone metadata, settings, setting_details and any setting_errors by ID.\nA zone with no readable settings also includes an error. An incomplete\nexport or empty scope still produces JSON and exits with status 3.\n\n" + settingsRead,
			Examples: []string{"cf settings export --account 'My Account' > settings.json"},
		},
		"settings audit": {
			Summary: "Audit zones against a local JSON baseline.",
			Notes:   []string{"The default only reports findings. Use --fail-on-findings in CI."},
			Usage:   []string{"cf settings audit <baseline.json> [options]"},
			Options: scope(
				helpOption{Forms: []string{"--all"}, Brief: "Include passing checks.", Description: "Include PASS rows; normally only FAIL and UNKNOWN rows are printed."},
				helpOption{Forms: []string{"--fail-on-findings"}, Brief: "Exit 2 on FAIL, 3 if inconclusive.", Description: "Exit 2 for any FAIL, otherwise 3 for UNKNOWN or no evaluations, or 0 for a complete pass."},
			),
			Details: "Each required setting is read once per zone. Failed reads are UNKNOWN,\neven for exists and missing. These operators can test an absent nested key\nin a readable setting. Incomplete audits warn on stderr. Without\n--fail-on-findings, results are report-only.\n\n" + baselineFormat + `

Baseline operators:
  eq, ne, in, not_in, contains, not_contains, contains_all,
  not_contains_any, min, max, exists, missing.
  Use the underscore spellings in JSON. in, not_in, contains_all, and
  not_contains_any require JSON arrays. min and max require numbers.
  exists and missing must omit value.

` + settingsRead,
			Examples: []string{"cf settings audit baseline.json --fail-on-findings", "cf settings audit baseline.json --all --json --zone example.com"},
		},
		"settings baseline": {
			Summary:  "Create, inspect, validate or apply a baseline.",
			Examples: []string{"cf settings baseline validate baseline.json", "cf settings baseline apply baseline.json example.com --dry-run"},
			Usage:    []string{"cf settings baseline <command> [options]"}, Details: baselineFormat,
		},
		"settings baseline create": {
			Summary: "Build a baseline interactively from zone settings.",
			Notes:   []string{"--zone chooses source data. Use --scope with --account to save targets."},
			Usage:   []string{"cf settings baseline create <file> [options]"},
			Options: []helpOption{
				account, allAccounts, zone, inactive,
				{Forms: []string{"--from-zone"}, Value: "<name|id>", Brief: "Suggest values from a reference zone.", Description: "Suggest values from one reference zone in the selected source scope."},
				{Forms: []string{"--from-consensus"}, Brief: "Suggest the most common values.", Description: "Suggest the most common observed value for each setting."},
				{Forms: []string{"--empty"}, Brief: "Choose values without suggestions.", Description: "Choose desired values interactively without preselected policy values."},
				{Forms: []string{"--name"}, Value: "<name>", Brief: "Set the baseline display name.", Description: "Baseline display name; otherwise prompted, defaulting to Cloudflare zone settings baseline."},
				{Forms: []string{"--scope", "--target"}, Value: "<zone|pattern|$list>", Brief: "Save a target. Requires --account.", Description: "Store an apply target; repeatable. Requires an explicit --account."},
				{Forms: []string{"--force", "-f", "--yes", "-y"}, Brief: "Skip only the file write confirmation.", Description: "Skip only the final file write/overwrite confirmation; other wizard prompts remain."},
			},
			Details: `Choose at most one of --from-zone, --from-consensus, and --empty. If omitted,
the wizard asks which source to use. It prompts for selected settings and
desired values, previews the resulting policy, then writes the local file.
Incomplete source data requires explicit confirmation even with --force.
An authentication failure or unresolved rate limit stops baseline creation.

Source scope (--zone/--account/--all-accounts) controls the inventory used to
build the baseline. Repeat --scope to store future apply targets: exact zones,
domain wildcard patterns, or an exact hostname Rules List such as '$events'.
Quote wildcards and $list values. Stored scope requires an explicit --account
and records its resolved ID. --json is not supported by this interactive command.

` + baselineFormat + "\n\n" + settingsRead,
			Examples: []string{"cf settings baseline create baseline.json --from-zone example.com", "cf settings baseline create baseline_dev.json --account 'My Account' --from-consensus --scope '*.dev' --scope '$development_sites'"},
		},
		"settings baseline apply": {
			Summary: "Preview and apply baseline changes to chosen zones.",
			Notes: []string{
				"A file with a saved scope can target zones without extra arguments.",
				"Command-line targets can only narrow that scope. Preview with --dry-run.",
			},
			Usage: []string{"cf settings baseline apply <file> [zone|pattern|'$list' ...] [options]"},
			Options: []helpOption{
				account, zone, inactive,
				{Forms: []string{"--all-zones"}, Brief: "Target one account's zones if unscoped.", Description: "Select every zone in one account, only when no explicit targets or stored scope exist."},
				{Forms: []string{"--dry-run", "-n"}, Brief: "Check all targets and preview the plan.", Description: "Perform the full read-only preflight and print the plan without applying changes."},
				{Forms: []string{"--yes", "-y", "--force", "-f"}, Brief: "Skip the prompt. Excludes --dry-run.", Description: "Apply the plan without asking for confirmation; mutually exclusive with --dry-run."},
				{Forms: []string{"--json"}, Brief: "JSON output requires --dry-run or --yes.", Description: "Print the JSON plan or result; requires --dry-run or --yes/--force."},
			},
			Details: `Targets:
  Supply exact zone names, zone IDs, quoted domain wildcards such as '*.dev',
  or an exact hostname Rules List such as '$events'. At least one target is
  required unless the baseline stores a scope or --all-zones is supplied.
  --zone adds one explicit target. Rules List names cannot contain wildcards.
  Command-line targets may restrict, but cannot broaden, a stored scope.
  A stored account must match any explicit --account. One account is supported;
  --all-accounts is not accepted for apply.

Behavior:
  Uses a rule's explicit remediation; eq rules may use their value instead.
  Reads every selected zone before writing, preserves unrelated nested values,
  and sends one PATCH per changed top-level setting. Preflight errors stop all
  writes. Normal execution prints the plan and asks once before proceeding.

Permissions:
  Zone Read and Zone Settings Write. Hostname list scopes also require Account
  Rule Lists Read (called Account Filter Lists Read by older tokens).

` + baselineFormat,
			Examples: []string{"cf settings baseline apply baseline.json example.com example.net --dry-run", "cf settings baseline apply baseline.json '$events' --yes", "cf settings baseline apply baseline.json --all-zones --dry-run --json"},
		},
		"settings baseline validate": {
			Summary: "Validate a baseline file offline.",
			Usage:   []string{"cf settings baseline validate <file> [options]"}, Options: []helpOption{json},
			Details:  "Works offline without credentials. Successful validation exits 0; invalid\nfiles exit nonzero with validation errors. Cloudflare scope flags do not apply.\n\n" + baselineFormat,
			Examples: []string{"cf settings baseline validate baseline.json --json"},
		},
		"settings baseline show": {
			Summary:  "Validate and pretty-print baseline JSON offline.",
			Usage:    []string{"cf settings baseline show <file> [options]"},
			Options:  []helpOption{{Forms: []string{"--json"}, Description: "Accepted for consistency; output is always formatted JSON."}},
			Details:  "Works without credentials or API requests. Cloudflare scope flags do not\napply. Invalid files exit nonzero instead of being printed.\n\n" + baselineFormat,
			Examples: []string{"cf settings baseline show baseline.json"},
		},
	}
}
