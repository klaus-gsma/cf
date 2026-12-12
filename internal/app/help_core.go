package app

func coreCommandHelp() map[string]commandHelp {
	jsonOption := helpOption{Forms: []string{"--json"}, Description: "Print the API result as JSON instead of the human-readable summary."}
	topics := map[string]commandHelp{
		"version": {
			Summary:  "Identify the running build and its embedded completions.",
			Keywords: "installation executable binary revision git build id",
			Aliases:  []string{"--version"},
			Usage:    []string{"cf version [--verbose] [--json]"},
			Notes:    []string{"Works offline without credentials or a configuration file."},
			Details:  "The build ID records the exact source tree. A staged build can have no matching commit. The completion digest covers all three embedded shell definitions and the API catalog.",
			Options: []helpOption{
				{Forms: []string{"-v", "--verbose"}, Description: "Show the path, revision, build ID, completion digest and runtime."},
				{Forms: []string{"--json"}, Description: "Print all build details as JSON."},
			},
			Examples: []string{"cf version", "cf version -v", "cf --version --json"},
		},
		"api": {
			Keywords: "rest endpoint request",
			Summary:  "Call any endpoint in Cloudflare's v4 REST API.",
			Aliases:  []string{"request"},
			Usage:    []string{"cf api <endpoint> [-X <method>] [options]", "cf api <method> <endpoint> [options]"},
			Details: `Endpoint:
  Supply a path below https://api.cloudflare.com/client/v4. Full URLs must use
  that exact origin. Resolve {account_id} and {zone_id} with --account and --zone
  or CF_ACCOUNT_ID and CF_ZONE_ID. Quote paths containing shell metacharacters.
  --account also scopes {zone_id} when the path omits {account_id}. A request
  using both IDs checks zone ownership first. A dry run with two explicit IDs
  previews the path offline and skips this check.

Bodies:
  Use only one of --data, --data-binary, or --form. @file reads a file and - reads
  stdin for data options. For multipart uploads, use --form file=@path.
  Authentication headers and Host are managed by cf and cannot be overridden.

Output:
  Valid JSON is pretty-printed when stdout is a terminal. Pipes, redirections,
  and --output preserve response bytes. Non-JSON responses are emitted unchanged.
  --jq requires jq and cannot be combined with --result. --output cannot be
  combined with --result, --jq, or --paginate.
  --paginate combines result arrays using cursors, total_pages or total_count.
  It requires GET without a body or --include. Omit page and cursor from the
  endpoint. A repeated cursor or inconsistent totals fail without partial output.

Cloudflare API reference and OpenAPI schema:
  https://developers.cloudflare.com/api/
  https://github.com/cloudflare/api-schemas`,
			Options: []helpOption{
				{Forms: []string{"-X", "--method"}, Value: "<method>", Brief: "GET by default, POST with a body.", Description: "HTTP method; default GET, or POST with a body. Specify the method only once."},
				{Forms: []string{"-q", "--query"}, Value: "<name=value>", Brief: "Add a query parameter. Repeat as needed.", Description: "Add a URL-encoded query parameter; repeatable."},
				{Forms: []string{"-d", "--data"}, Value: "<json|@file|->", Brief: "JSON body from text, a file or stdin.", Description: "Send a JSON request body from a literal value, file, or stdin."},
				{Forms: []string{"--data-binary"}, Value: "<value|@file|->", Brief: "Raw body from text, a file or stdin.", Description: "Send an arbitrary request body from a literal value, file, or stdin."},
				{Forms: []string{"-F", "--form"}, Value: "<name=value>", Brief: "Add a multipart field or file. Repeatable.", Description: "Add a multipart field or name=@file upload; repeatable."},
				{Forms: []string{"-H", "--header"}, Value: "<name:value>", Description: "Add a request header; repeatable."},
				{Forms: []string{"--account", "--account-id"}, Value: "<id|name>", Brief: "Resolve the account and scope zone lookup.", Description: "Resolve {account_id} and scope {zone_id}. Defaults to CF_ACCOUNT_ID."},
				{Forms: []string{"--zone", "--zone-id"}, Value: "<id|name>", Description: "Resolve {zone_id}; defaults to CF_ZONE_ID."},
				{Forms: []string{"--retry"}, Value: "<count>", Brief: "Retry 429 or 5xx responses 0–20 times.", Description: "Retry HTTP 429 and 5xx responses, from 0 to 20; defaults to CF_API_RETRIES, otherwise 2 for GET/HEAD/OPTIONS and 0 for writes."},
				{Forms: []string{"--result"}, Brief: "Only print the result field.", Description: "Print only the standard response envelope's result."},
				{Forms: []string{"--jq"}, Value: "<filter>", Description: "Transform the JSON response with jq."},
				{Forms: []string{"--paginate"}, Brief: "Combine all pages into one array.", Description: "Fetch every page and print one combined result array."},
				{Forms: []string{"--max-pages"}, Value: "<count>", Brief: "Pagination request limit (default 1000).", Description: "Positive maximum number of pagination requests; default 1000. Requires --paginate."},
				{Forms: []string{"-i", "--include"}, Description: "Print response headers before the body."},
				{Forms: []string{"-o", "--output"}, Value: "<path>", Brief: "Save the raw response body to a file.", Description: "Write the unmodified response body to a file."},
				{Forms: []string{"--dry-run"}, Brief: "Preview only. Lookups may call the API.", Description: "Resolve and print the request without sending it; account/zone resolution can still query the API."},
			},
			Examples: []string{
				"cf api /zones --query name=example.com --result",
				"cf api /zones --output zones.json",
				"cf api /zones --paginate --max-pages 5",
				"cf api PATCH '/zones/{zone_id}/settings/always_use_https' --zone example.com --dry-run --data '{\"value\":\"on\"}'",
				"cf api '/accounts/{account_id}/workers/scripts' --account 'My Account' --paginate",
				"cf api POST '/accounts/{account_id}/images/v1' --account Example --form file=@image.png --dry-run",
			},
		},
		"auth": {Summary: "Verify configured Cloudflare credentials.", Notes: []string{"See cf help config for credentials, defaults and environment variables."}},
		"auth verify": {
			Keywords: "check authentication credentials api token",
			Summary:  "Verify a user token, account token, or Global API Key.",
			Usage:    []string{"cf auth verify [--account <name|id>] [--token-file <path>] [--json]"},
			Notes:    []string{"Use CF_API_TOKEN for a user token. See cf help config for alternatives."},
			Details: `Without --account or --token-file, API tokens use GET /user/tokens/verify; Global API Keys use
GET /user. Set CF_API_TOKEN (or CLOUDFLARE_API_TOKEN), or CF_API_KEY together
with CF_API_EMAIL (aliases CLOUDFLARE_API_KEY and CLOUDFLARE_EMAIL). Tokens
take precedence. Credentials may also be loaded from the configured .env file.
Use --account to check an account-owned token with GET /accounts/{account_id}/tokens/verify.
--token-file reads a private token secret file without changing configured credentials;
it requires an account ID through --account or CF_ACCOUNT_ID. Verification checks
token validity, not resource-level read or write authorization.`,
			Options: []helpOption{
				{Forms: []string{"--json"}, Description: "Print structured verification results."},
				{Forms: []string{"--account", "--account-id"}, Value: "<name|id>", Description: "Verify an account-owned token in this account."},
				{Forms: []string{"--token-file"}, Value: "<path>", Brief: "Read a private token file with an account ID.", Description: "Read a token from a private regular file. Requires an account ID; uses no other credentials."},
			},
			Examples: []string{"cf auth verify", "cf auth verify --account Example", `cf auth verify --account <account-id> --token-file "$HOME/.access-policy-sync.token"`},
		},
		"profile": {
			Summary: "View or update the authenticated Cloudflare user's profile.",
			Usage:   []string{"cf profile [get|show] [--json]", "cf profile set <field=value>... [--json]"},
			Details: "With no action, reads the current profile. show is an alias for get.",
			Options: []helpOption{jsonOption},
		},
		"profile get": {
			Keywords: "who am I whoami current user identity",
			Summary:  "Read the authenticated user's profile.", Aliases: []string{"show"},
			Usage:   []string{"cf profile get [--json]"},
			Details: "Shows name, email, country, telephone, and postal code.\nRequires User Details Read or User Details Write; calls GET /user.",
			Options: []helpOption{jsonOption}, Examples: []string{"cf profile get", "cf profile show --json"},
		},
		"profile set": {
			Summary: "Update selected fields of the authenticated user's profile.",
			Usage:   []string{"cf profile set <field=value>... [--json]"},
			Notes:   []string{"Fields: first_name, last_name, country, telephone and zipcode."},
			Details: `Writable fields (UTF-8 character limits):
  first_name   Given name; maximum 60 characters.
  last_name    Family name; maximum 60 characters.
  country      Country; maximum 30 characters.
  telephone    Telephone number; maximum 20 characters.
  zipcode      Postal or ZIP code; maximum 20 characters.

Supply at least one assignment. Each field may occur only once; quote values
containing spaces. telephone= sends an empty string. null is a literal value,
not a deletion marker. Fields not supplied are left unchanged.
Requires User Details Write; calls PATCH /user.`,
			Options:  []helpOption{jsonOption},
			Examples: []string{"cf profile set first_name=Jamie last_name=Smith", "cf profile set country=GB telephone='+44 20 7946 0000' zipcode='SW1A 1AA'"},
		},
		"open": {
			Keywords: "browser launch domain",
			Summary:  "Open a zone in the Cloudflare dashboard.",
			Usage:    []string{"cf open <zone-name|zone-id> [dns]"},
			Notes:    []string{"Requires Zone Read to resolve the zone and its account."},
			Details: `Supply an exact zone name or a 32-character zone ID. The command resolves
the zone and its account using Zone Read access. CF_ACCOUNT_ID limits name
lookups; an ambiguous name requires selecting an account or using the zone ID.

Destinations:
  With no destination, opens https://dash.cloudflare.com/<account-id>/<zone-name>.
  dns opens https://dash.cloudflare.com/<account-id>/<zone-name>/dns/records.`,
			Examples: []string{"cf open example.com", "cf open example.com dns"},
		},
		"use": {
			Keywords: "which current default switch account",
			Summary:  "Show, set or clear the default Cloudflare account.",
			Usage:    []string{"cf use", "cf use <account-id|account-name>", "cf use --clear"},
			Notes:    []string{"A 32-character account ID works offline. Names require API credentials.", "An exported CF_ACCOUNT_ID takes precedence over the saved selection."},
			Details: `With no argument, prints the current selection. Showing or clearing it and
selecting a 32-character account ID work without API credentials.
Account names require credentials for GET /accounts.
The selection is saved as CF_ACCOUNT_ID in the configured .env file, preserving
other settings. CF_CONFIG_FILE selects another file. An explicitly exported
CF_ACCOUNT_ID takes precedence over the saved value.`,
			Options:  []helpOption{{Forms: []string{"--clear"}, Description: "Remove the saved CF_ACCOUNT_ID selection; accepts no account argument."}},
			Examples: []string{"cf use 'My Cloudflare Account'", "cf use", "cf use --clear"},
		},
		"completion": {
			Summary: "Generate shell completion or refresh completion caches.", Aliases: []string{"completions"},
			Notes: []string{"Set CF_COMPLETION_LIVE_LOOKUP=off to disable live lookups on Tab."},
			Details: `Completion definitions and the API catalog are embedded in the executable.
Generating completion attempts to refresh account and Rules List caches when
credentials are available; failed lookups retain the previous cache.
CF_COMPLETION_ACCOUNT_LOOKUP=off and CF_COMPLETION_LIST_LOOKUP=off disable those
automatic refreshes. Tab completion can make a brief read-only GET request.
It falls back to cached names or literal paths if the lookup fails.
CF_COMPLETION_LIVE_LOOKUP=off disables Tab-time API lookups.
CF_COMPLETION_CACHE_DIR overrides the cache directory. CF_COMPLETION_ASSET_DIR
overrides embedded assets and must point only to a trusted directory.`,
		},
		"completion refresh-accounts": {
			Summary:  "Refresh cached account names and IDs.",
			Usage:    []string{"cf completion refresh-accounts"},
			Details:  "Requires configured credentials. Queries GET /accounts and caches every visible\naccount for completion. Cache entries are scoped to the active credentials.",
			Examples: []string{"cf completion refresh-accounts"},
		},
		"completion refresh-lists": {
			Summary:  "Refresh cached Rules List names and IDs.",
			Usage:    []string{"cf completion refresh-lists"},
			Details:  "Requires configured credentials. Refreshes accounts, then queries their\nGET /accounts/{account_id}/rules/lists resources for completion.\nUses CF_COMPLETION_CACHE_DIR or the default cf cache directory.",
			Examples: []string{"cf completion refresh-lists"},
		},
	}
	for path, topic := range redirectCommandHelp() {
		topics[path] = topic
	}
	for _, shell := range []string{"bash", "zsh", "fish"} {
		example := "source <(cf completion " + shell + ")"
		if shell == "fish" {
			example = "cf completion fish | source"
		}
		topics["completion "+shell] = commandHelp{
			Summary:  "Print the " + shell + " completion definition.",
			Usage:    []string{"cf completion " + shell},
			Details:  "Source the generated shell code in the current shell, or add the example to\nyour shell startup file. No credentials are needed to print the embedded code.\nWhen credentials are available, account and Rules List caches are refreshed.\nSet CF_COMPLETION_ACCOUNT_LOOKUP=off to disable automatic refreshes, and\nCF_COMPLETION_LIVE_LOOKUP=off to disable read-only Tab-time API lookups.",
			Examples: []string{example},
		}
	}
	return topics
}
