package app

func dnsCommandHelp() map[string]commandHelp {
	const addressKeywords = "ipv4 ipv6 AAAA CNAME"
	dryRun := helpOption{Forms: []string{"--dry-run"}, Brief: "Read records and preview without writing.", Description: "Read the current records and show the proposed changes without writing or prompting."}
	zone := helpOption{Forms: []string{"--zone"}, Value: "name|id", Brief: "Override CF_ZONE_ID or zone inference.", Description: "Pass once as --zone VALUE or --zone=VALUE. Defaults to CF_ZONE_ID or the zone inferred from the owner name."}
	proxy := helpOption{Forms: []string{"--proxied"}, Value: "true|false", Brief: "Proxy A, AAAA or CNAME (default varies).", Description: "Set proxy status for A, AAAA, or CNAME. Defaults to true except for the DNS-only defaults below."}
	ttl := helpOption{Forms: []string{"--ttl"}, Value: "seconds|auto", Brief: "Override the inline TTL (default auto).", Description: "Set the TTL (default: auto, API value 1); overrides an inline BIND TTL. Cloudflare validates numeric TTLs for the zone."}
	comment := helpOption{Forms: []string{"--comment"}, Value: "text", Brief: "Add a one-line comment before attribution.", Description: "Set a human comment before automatic attribution; quote spaces. Line breaks are not allowed."}
	tag := helpOption{Forms: []string{"--tag"}, Value: "tag", Brief: "Add a metadata tag. Repeat for more tags.", Description: "Add one record metadata tag; repeat to add more tags."}
	tags := helpOption{Forms: []string{"--tags"}, Value: "a,b,c", Brief: "Add comma-separated tags alongside --tag.", Description: "Add comma-separated record metadata tags; may be combined with --tag."}
	requestedBy := helpOption{Forms: []string{"--requested-by"}, Value: "Full Name <email>", Brief: "Credit the requester. Quote the entire value.", Description: "Add requester attribution before the current user's attribution; quote the whole value. May be supplied once."}
	rrset := helpOption{Forms: []string{"--rrset"}, Brief: "Skip the prompt. Reject duplicates.", Description: "Add a distinct member to an existing RRset without prompting. Fail on duplicates, conflicts, or an unsafe owner-wide proxy change."}
	force := helpOption{Forms: []string{"--force"}, Brief: "Skip duplicates and the confirmation prompt.", Description: "Add without RRset confirmation; warn and skip duplicates or an unachievable DNS-only addition. Does not bypass CNAME conflicts."}
	confirmDelete := helpOption{Forms: []string{"--yes", "--force", "-f"}, Brief: "Delete all matches without confirmation.", Description: "Skip the deletion confirmation prompt."}
	resolve := helpOption{Forms: []string{"--resolve"}, Description: "Follow CNAME targets (default)."}
	noResolve := helpOption{Forms: []string{"--no-resolve"}, Brief: "Show only records at the requested name.", Description: "Print only the requested records without following CNAME targets."}
	verbose := helpOption{Forms: []string{"-v", "--verbose"}, Brief: "Show CNAME sources and request timings.", Description: "Include source information while resolving CNAME targets and log request timings to stderr."}
	bundle := helpOption{Forms: []string{"--bundle"}, Value: "name", Brief: "Select an issuer bundle. Repeat to combine.", Description: "Select aws, digicert, google, letsencrypt, or sectigo; repeat to combine bundles. Also accepts --bundle=name."}
	id := helpOption{Forms: []string{"--id"}, Value: "record-id", Brief: "Select by the 32-digit hexadecimal ID.", Description: "Select a record at this name by its 32-digit hexadecimal record ID. Use --id or --content separately."}
	preview := helpOption{Forms: []string{"--dry-run", "-n"}, Description: "Preview changes without writing."}
	json := helpOption{Forms: []string{"--json"}, Description: "Print the result or preview as JSON."}

	return map[string]commandHelp{
		"dns": {
			Summary:  "Look up, edit, import and back up DNS records.",
			Usage:    []string{"cf dns <command> [arguments] [options]"},
			Examples: []string{"cf dns get example.com MX", "cf dns delete example.com TXT", "cf dns spf add example.com include:_spf.example.net --dry-run"},
			Details: "Owner names are fully qualified hostnames. Pass --zone VALUE or --zone=VALUE\n" +
				"once to select a zone by name or ID. Otherwise cf uses CF_ZONE_ID or the\n" +
				"zone inferred from the record name.\n" +
				"Name lookups use the selected account (CF_ACCOUNT_ID). If the most specific\n" +
				"zone is ambiguous, select an account with cf use or pass a zone ID.\n" +
				"Read operations require DNS Read or DNS Write. Changes require DNS Write.",
		},
		"dns add": {
			Keywords: addressKeywords,
			Summary:  "Create one DNS record and keep the others.",
			Usage: []string{
				"cf dns add <fqdn> <type> <content> [options]",
				"cf dns add <fqdn> [[<ttl>] IN] MX <priority> <mail-server> [options]",
				"cf dns add <fqdn> DUMMY [options]",
				"cf dns add <fqdn> [<ttl>] IN <type> <content> [options]",
				"cf dns add <fqdn> [[<ttl>] IN] CAA <flags> <tag> <value> [options]",
			},
			Notes: []string{
				"Use --rrset to add another A, AAAA or MX record without a prompt.",
				"DUMMY creates A 192.0.2.1. Use cf dns spf to edit an existing SPF policy.",
			},
			Options: []helpOption{proxy, ttl, comment, tag, tags, zone, requestedBy, rrset, force, dryRun},
			Details: dnsWriteArgumentsHelp + "\n\n" +
				"DUMMY is a case-insensitive shorthand for A 192.0.2.1 and\n" +
				"takes no content argument. Normal options and duplicate checks still apply.\n\n" +
				dnsMXWriteArgumentsHelp + "\n" +
				"Duplicate MX records match both the mail server and priority.\n\n" +
				"Existing records:\n" +
				"  An RRset is the set of records with the same owner name and record type.\n" +
				"  Exact duplicates fail by default; --force warns and skips the write.\n" +
				"  Duplicate identity ignores TTL, proxy status, comments, and tags.\n" +
				"  Use cf dns spf add or remove to edit an existing SPF policy. A second\n" +
				"  policy is rejected even with --force. Distinct ordinary TXT and CAA values\n" +
				"  are added directly. Other existing RRsets require\n" +
				"  confirmation, --rrset, or --force. Those two flags are mutually exclusive.\n" +
				"  A conflicting CNAME or a second distinct CNAME is rejected in every mode.\n" +
				"  Both A and AAAA records are checked before changing effective proxy status:\n" +
				"  if any address record is proxied, the whole owner is effectively proxied.\n" +
				"  --rrset rejects such a change; --force warns before enabling proxying,\n" +
				"  or skips a DNS-only addition when a proxied sibling makes it impossible.\n\n" +
				dnsProxyDefaultsHelp + "\n\n" + dnsAttributionHelp + "\n\n" + dnsRecordsDocsHelp,
			Examples: []string{
				"cf dns add www.example.com A 192.0.2.10 --proxied false --dry-run",
				"cf dns add example.com 3600 IN MX 0 mx.example.net --dry-run",
				"cf dns add example.com TXT 'site-verification=token' --dry-run",
				"cf dns add example.com DUMMY",
				"cf dns add selector._domainkey.example.com. 300 IN CNAME selector.provider.example.",
				"cf dns add example.com TXT 'site-verification=token' --comment 'Domain verification'",
				"cf dns add api.example.com A 192.0.2.20 --rrset --requested-by 'Jane Doe <jane@example.com>'",
			},
		},
		"dns set": {
			Keywords: addressKeywords + " update change replace overwrite",
			Summary:  "Create or replace all records of one name and type.",
			Usage: []string{
				"cf dns set <fqdn> <type> <content> [options]",
				"cf dns set <fqdn> [[<ttl>] IN] MX <priority> <mail-server> [options]",
				"cf dns set <fqdn> DUMMY [options]",
				"cf dns set <fqdn> [<ttl>] IN <type> <content> [options]",
				"cf dns set <fqdn> [[<ttl>] IN] CAA <flags> <tag> <value> [options]",
			},
			Notes: []string{
				"Replacement can delete unrelated TXT values without asking. Use --dry-run.",
				"DUMMY replaces all A, AAAA and CNAME records at this name with A 192.0.2.1.",
			},
			Options: []helpOption{proxy, ttl, comment, tag, tags, zone, dryRun},
			Details: dnsWriteArgumentsHelp + "\n\n" +
				"If records of this name and type exist, update one and delete the rest.\n" +
				"Replacement itself skips confirmation, including for unrelated TXT values.\n" +
				"Use --dry-run to check the retained ID and each deletion. Multiple records\n" +
				"are replaced in a single batch of up to 200 operations. Larger changes fail.\n" +
				"If the RRset is empty, create one record. Omitted TTL and proxy options\n" +
				"use the defaults below.\n\n" +
				"If the default would also proxy the other address family, confirm the\n" +
				"change or specify --proxied true. A DNS-only request fails when a proxied\n" +
				"record in the other address family would remain at this name.\n\n" +
				dnsMXWriteArgumentsHelp + "\n" +
				"For MX, retain the ID of an existing record with the same mail server\n" +
				"and priority when one exists. In other cases, update the first record.\n\n" +
				"DUMMY takes no content argument and sets one A record to 192.0.2.1. It\n" +
				"replaces A, AAAA, and CNAME records at the exact owner, preserving other\n" +
				"record types and descendant names. Existing records are replaced in one\n" +
				"batch without prompting. If an A record exists, its ID is retained.\n\n" +
				dnsProxyDefaultsHelp + "\n\n" + dnsAttributionHelp + "\n\n" +
				"Updates preserve existing attribution and add Edited by (E:<email> on\n" +
				"Free zones) only when the current user is not already attributed.\n\n" + dnsRecordsDocsHelp,
			Examples: []string{
				"cf dns set www.example.com A 192.0.2.10 --proxied false --ttl 300 --dry-run",
				"cf dns set example.com 3600 IN MX 0 mx.example.net --dry-run",
				"cf dns set example.com DUMMY --dry-run",
				"cf dns set selector._domainkey.example.com. IN CNAME selector.provider.example. --dry-run",
			},
		},
		"dns proxy": {
			Summary:  "Turn proxying on or off for one A, AAAA or CNAME.",
			Keywords: "toggle orange grey gray cloud dns only enable disable ipv4 ipv6",
			Usage:    []string{"cf dns proxy <fqdn> [<type>] on|off [options]"},
			Notes: []string{
				"Enabling the proxy sets the TTL to auto.",
				"One proxied A or AAAA makes all addresses at that name effectively proxied.",
			},
			Options: []helpOption{
				id,
				{Forms: []string{"--content"}, Value: "value", Brief: "Match the current value. Requires type.", Description: "Match the current IP address or CNAME target. Specify the type before on or off."},
				zone, preview, json,
			},
			Details: `Select one A, AAAA or CNAME record at the exact hostname. If several
match, choose one in a terminal or narrow the selection by ID or value.
Only the selected record's stored flag changes. If another A or AAAA
at the same name is proxied, turn off that flag too for DNS-only service.
For a custom TTL, use cf dns update with --proxied false and --ttl.

Cloudflare documentation:
  https://developers.cloudflare.com/dns/proxy-status/
  https://developers.cloudflare.com/dns/manage-dns-records/reference/ttl/`,
			Examples: []string{
				"cf dns proxy www.example.com on --dry-run",
				"cf dns proxy www.example.com A off --content 192.0.2.10 --dry-run",
				"cf dns proxy www.example.com off --id 0123456789abcdef0123456789abcdef --dry-run",
			},
		},
		"dns update": {
			Summary:  "Edit a record, TTL, proxy, comment, requester or tags.",
			Keywords: "metadata attribution requested missing forgot change remove existing",
			Usage:    []string{"cf dns update <fqdn> [<type>] [options]"},
			Notes: []string{
				"Pick one match in a terminal or narrow by --id or by type and --content.",
				"Use --content to match the old value and --set-content to change it.",
			},
			Options: []helpOption{
				{Forms: []string{"--set-content"}, Value: "value", Brief: "Set the new value.", Description: "Change the value of the selected record. For MX, pass only the mail server. For CAA, SRV and URI, quote the complete record data."},
				{Forms: []string{"--set-priority"}, Value: "0..65535", Brief: "Set the new MX priority.", Description: "Change the selected MX priority, including to zero. The mail server stays unchanged unless you pass --set-content."},
				{Forms: []string{"--ttl"}, Value: "seconds|auto", Brief: "Change the TTL.", Description: "Use auto or 60 to 86400 seconds. Enterprise zones allow 30 seconds. Proxied records require auto."},
				{Forms: []string{"--proxied"}, Value: "true|false", Brief: "Toggle the proxy for this record.", Description: "Set proxy status for A, AAAA or CNAME. Enabling the proxy sets the TTL to auto. Any proxied A or AAAA proxies all addresses at this name."},
				{Forms: []string{"--requested-by"}, Value: "Full Name <email>", Brief: "Set or correct the requester. Quote it.", Description: "Set or replace the requester while keeping the note and existing Added by and Edited by entries. Quote the full name and email together."},
				{Forms: []string{"--clear-requested-by"}, Description: "Remove the requester and keep the note."},
				{Forms: []string{"--comment"}, Value: "text", Brief: "Replace the note. Keep attribution.", Description: "Replace the one-line note while keeping attribution, including the requester. Quote text containing spaces."},
				{Forms: []string{"--clear-comment"}, Description: "Clear the note and keep attribution."},
				{Forms: []string{"--tag", "--add-tag"}, Value: "tag", Brief: "Add one tag. Repeat for more.", Description: "Add a tag while keeping other tags. Repeat for more tags. Tag changes require a paid zone."},
				{Forms: []string{"--tags", "--add-tags"}, Value: "a,b,c", Brief: "Add comma-separated tags.", Description: "Add a comma-separated list of tags while keeping other tags. Repeat or combine with --tag."},
				{Forms: []string{"--remove-tag"}, Value: "tag", Brief: "Remove one tag. Repeat for more.", Description: "Remove a specific tag, including its value. Repeat to remove more tags."},
				{Forms: []string{"--remove-tags"}, Value: "a,b,c", Description: "Remove comma-separated tags."},
				{Forms: []string{"--clear-tags"}, Description: "Remove all tags from the selected record."},
				id,
				{Forms: []string{"--content"}, Value: "value", Brief: "Match the current value. Requires type.", Description: "Match the complete existing value at the given name and type. For MX, supply the mail server and optionally --priority."},
				{Forms: []string{"--priority"}, Value: "0..65535", Brief: "Match MX priority alongside --content.", Description: "Match the current MX priority, including zero. Requires MX and --content."},
				zone, preview, json,
			},
			Details: `Supply at least one change. Omit the type to consider all record types at
the exact hostname. If several records match, choose one in a terminal.
Scripts require a unique match. Use cf dns get <fqdn> --no-resolve to
inspect the records and their IDs.

Only the selected ID is patched. Omitted fields stay unchanged except
that enabling proxying sets the TTL to auto. A proxied A or AAAA makes
all addresses at this hostname effectively proxied.

Note and requester edits preserve existing author and editor attribution.
The CLI credits the current editor unless already attributed. Configure
CF_FIRST_NAME, CF_LAST_NAME and CF_API_EMAIL for local attribution or grant
User Details Read for GET /user. The complete comment must fit within
100 characters on Free zones (compact attribution) or 500 on paid zones.
The update fails if the comment would need truncation.

Tag-only changes leave the comment untouched and skip the profile lookup.
Paid zones allow up to 20 tags per record. Names ignore case, but values
are case-sensitive. You can add and remove tags in the same update.
The CLI sends one PATCH for the changed fields and skips unchanged records.

Cloudflare documentation:
  https://developers.cloudflare.com/dns/manage-dns-records/reference/record-attributes/
  https://developers.cloudflare.com/dns/proxy-status/
  https://developers.cloudflare.com/dns/manage-dns-records/reference/ttl/
  https://developers.cloudflare.com/api/resources/dns/subresources/records/methods/edit/`,
			Examples: []string{
				"cf dns update example.com MX --requested-by 'Jo Li <jo@example.com>' --dry-run",
				"cf dns update www.example.com A --tag team:web --dry-run",
				"cf dns update example.com MX --comment 'Inbound mail' --tag env:prod --dry-run",
				"cf dns update example.com MX --content mx.example.net --priority 0 --set-priority 10 --dry-run",
				"cf dns update www.example.com A --content 192.0.2.10 --set-content 192.0.2.20 --dry-run",
				"cf dns update www.example.com A --proxied false --ttl 3600 --dry-run",
				"cf dns update example.com MX --content mx.example.net --priority 0 --comment 'Primary MX' --dry-run",
				"cf dns update example.com TXT --content 'site-verification=token' --clear-comment --dry-run",
				"cf dns update www.example.com A --tags env:prod,team:web --remove-tag env:test --dry-run",
				"cf dns update example.com --id 0123456789abcdef0123456789abcdef --remove-tags env:test,team:ops --dry-run",
				"cf dns update example.com MX --clear-requested-by --dry-run",
				"cf dns update www.example.com A --clear-tags --dry-run",
			},
		},
		"dns get": {
			Keywords: addressKeywords + " find show list read lookup records domain",
			Summary:  "Look up a hostname or URL, optionally by type.",
			Usage:    []string{"cf dns get <fqdn|url> [<type>] [options]"},
			Options:  []helpOption{zone, resolve, noResolve, verbose},
			Details: "Arguments:\n" +
				"  fqdn|url  Owner hostname, or a URL whose hostname will be used.\n" +
				"  type      Case-insensitive type such as A, AAAA, MX, CNAME, TXT or CAA.\n" +
				"            Omit it to list all types at this name. Empty values are invalid.\n\n" +
				"Print all matching records with their content and metadata. CNAME chains\n" +
				"are followed by default, using accessible Cloudflare zones and external\n" +
				"DNS helpers when available. Resolution stops at loops or 16 levels.\n" +
				"A missing match is an error. The --verbose flag explains resolution sources.\n\n" +
				dnsRecordsDocsHelp,
			Examples: []string{
				"cf dns get www.example.com",
				"cf dns get example.com MX",
				"cf dns get example.com TXT --no-resolve",
				"cf dns get https://www.example.com/path A",
				"cf dns get www.example.com CNAME --no-resolve",
				"cf dns get www.example.com --resolve --verbose --zone example.com",
			},
		},
		"dns delete": {
			Keywords: addressKeywords + " remove select individual specific records",
			Summary:  "Delete DNS records by owner, type, or exact content.",
			Aliases:  []string{"del", "rm", "remove"},
			Usage: []string{
				"cf dns delete <fqdn> [<fqdn> ...] [<type>] [options]",
				"cf dns delete <fqdn> <type> --content <value> [options]",
				"cf dns delete <fqdn> TXT [--zone <zone>] [--dry-run]",
				"cf dns delete <fqdn> MX --content <mail-server> [--priority <0..65535>] [options]",
				"cf dns delete <fqdn> [[<ttl>] IN] CAA <flags> <tag> <value> [--zone <zone>] [--yes|--force|-f] [--dry-run]",
			},
			Notes: []string{
				"Pick TXT or repeated records in a terminal. Use --content for one match.",
				"--yes skips the picker and deletes all matches. Preview with --dry-run.",
			},
			Options: []helpOption{
				zone,
				{Forms: []string{"--include-subdomains"}, Brief: "Include descendants in the same zone.", Description: "Include descendant owners in the same zone; the optional type filter applies to all matched owners."},
				{Forms: []string{"--content"}, Value: "value", Brief: "Match one record by its complete value.", Description: "Match one record by its complete value at one owner and type. Also accepts --content=value."},
				{Forms: []string{"--priority"}, Value: "0..65535", Brief: "Match MX priority too. Requires --content.", Description: "Match the MX priority as well as the mail server supplied with --content. Also accepts --priority=value."},
				confirmDelete, dryRun,
			},
			Details: "Arguments:\n" +
				"  fqdn  One or more exact owner hostnames to delete.\n" +
				"  type  Optional record type; omit it to select every type at those owners.\n\n" +
				"If the matches include multiple records of the same type at one hostname,\n" +
				"a terminal picker lists all matches. One exact owner with an explicit\n" +
				"TXT type also opens the picker for a single record. Use ↑/↓ to move,\n" +
				"Space to toggle, ←/→ to scroll details, Enter to review, and Esc to cancel.\n" +
				"MX rows show priorities. Basic terminals show a numbered list. The final\n" +
				"prompt confirms only the selected records.\n\n" +
				"Without the picker, the confirmation shows all matching records.\n" +
				"--include-subdomains matches the owner and its descendants, never siblings\n" +
				"or another zone. Using the zone apex with this flag selects the whole zone.\n" +
				"All names are checked before deletion; a missing match is an error.\n" +
				"--yes, --force, and -f skip confirmation. Without --content, these flags\n" +
				"delete every matching record. --dry-run skips the picker and lists all\n" +
				"matches without deleting anything, even with --yes. Empty owner or type\n" +
				"arguments are rejected.\n\n" +
				"--content requires one exact owner and an explicit type. It skips the picker\n" +
				"and requires a unique match. For MX, give the mail server as the value and\n" +
				"add --priority to distinguish entries for the same server. For TXT, quoted\n" +
				"chunks are joined before comparison, preserving case and spaces. For SRV,\n" +
				"quote the priority, weight, port and target together as one value. For a\n" +
				"LOC record without formatted content, pass its entire data object as JSON.\n" +
				"Inline values work too, including --priority=0 and --content=--dry-run for\n" +
				"a TXT record whose literal value is --dry-run.\n\n" +
				"The BIND-style CAA form deletes only the exact flags/tag/value tuple. It\n" +
				"accepts an optional IN, or a TTL followed by IN. An inline TTL is ignored\n" +
				"for matching; --include-subdomains is not supported for tuple deletion.\n\n" +
				dnsRecordsDocsHelp,
			Examples: []string{
				"cf dns delete example.com TXT",
				"cf dns delete example.com MX --content mx.example.net --priority 0 --dry-run",
				"cf dns delete example.com TXT --content 'site-verification=old' --dry-run",
				"cf dns delete example.com MX",
				"cf dns delete old.example.com A --content 192.0.2.10 --dry-run",
				"cf dns delete _sip._tcp.example.com SRV --content '10 5 5060 sip.example.net' --dry-run",
				"cf dns delete a.example.com b.example.com --dry-run",
				"cf dns delete staging.example.com --include-subdomains --dry-run",
				"cf dns remove example.com IN CAA 0 issue letsencrypt.org --dry-run",
			},
		},
		"dns spf": {
			Summary: "Edit terms in an existing SPF policy.",
			Usage:   []string{"cf dns spf <add|remove> <fqdn> <term> [--zone <name|id>] [--dry-run]"},
			Notes:   []string{"Check for one v=spf1 policy with cf dns get example.com TXT --no-resolve."},
			Examples: []string{
				"cf dns spf add example.com include:_spf.example.net --dry-run",
				"cf dns spf remove example.com ip4:192.0.2.10 --dry-run",
			},
			Details: "SPF is stored in a TXT record starting with v=spf1. Each edit requires one\n" +
				"existing SPF record at the exact owner and updates that record's content.\n" +
				"Use cf dns get <fqdn> TXT --no-resolve to inspect the current TXT records.\n\n" +
				"Cloudflare documentation:\n" +
				"  https://developers.cloudflare.com/dns/manage-dns-records/how-to/set-up-google-workspace/#spf\n" +
				"  https://developers.cloudflare.com/api/dns/records/methods/edit/",
		},
		"dns spf add": {
			Keywords: "edit include policy",
			Summary:  "Add one term to an existing SPF policy.",
			Usage:    []string{"cf dns spf add <fqdn> <term> [--zone <name|id>] [--dry-run]"},
			Options:  []helpOption{zone, dryRun},
			Notes: []string{
				"Requires exactly one v=spf1 TXT record. Other TXT records stay intact.",
				"New mechanisms go before all. Use --dry-run to compare both policies.",
			},
			Details: dnsSPFEditHelp + "\n\n" +
				"New mechanisms are inserted before the policy's all mechanism if present.\n" +
				"Adding a term that is already present succeeds without writing to DNS.\n" +
				"Adding all and redirect to the same policy is rejected because all would\n" +
				"hide the redirect.",
			Examples: []string{"cf dns spf add example.com include:_spf.example.net --dry-run", "cf dns spf add example.com ip4:192.0.2.10 --dry-run"},
		},
		"dns spf remove": {
			Keywords: "edit part include policy",
			Summary:  "Remove one term from an existing SPF policy.",
			Usage:    []string{"cf dns spf remove <fqdn> <term> [--zone <name|id>] [--dry-run]"},
			Options:  []helpOption{zone, dryRun},
			Notes: []string{
				"Requires exactly one v=spf1 TXT record. Other TXT records stay intact.",
				"Match the complete term, including its qualifier. Preview with --dry-run.",
			},
			Details: dnsSPFEditHelp + "\n\n" +
				"Supply a complete SPF term, including any qualifier. Removing an absent\n" +
				"term succeeds without writing to DNS. Removing all is rejected if it\n" +
				"would activate a previously bypassed mechanism or redirect.",
			Examples: []string{"cf dns spf remove example.com include:_spf.example.net --dry-run", "cf dns spf remove example.com '~ip4:192.0.2.10' --dry-run"},
		},
		"dns backup": {
			Keywords: "download save export zone records",
			Summary:  "Export one hostname or a whole zone in BIND format.",
			Usage:    []string{"cf dns backup <zone-or-host> [--zone <name|id>] [--file [path]]"},
			Options: []helpOption{
				zone,
				{Forms: []string{"--file"}, Value: "path", OptionalValue: true, Brief: "Write a file. Defaults to <name>.zone.", Description: "Write a file instead of stdout. Without a path, use <zone-or-host>.zone; --file=path is also accepted."},
			},
			Details: "Arguments:\n" +
				"  zone-or-host  Zone name or ID for a complete export; hostname or URL for\n" +
				"                records at one exact owner.\n\n" +
				"A zone request writes Cloudflare's native export unchanged. A host request\n" +
				"filters it to that exact owner, excluding descendants. Output defaults to\n" +
				"stdout. Put an optional file path after --file and after the subject, or\n" +
				"use --file=path. File output replaces the destination atomically with\n" +
				"owner-only permissions. An empty host export is an error.\n\n" +
				"Cloudflare documentation:\n" +
				"  https://developers.cloudflare.com/dns/manage-dns-records/how-to/import-and-export/",
			Examples: []string{
				"cf dns backup example.com > example.com.zone",
				"cf dns backup www.example.com --file",
				"cf dns backup www.example.com --zone example.com --file backups/www.zone",
			},
		},
		"dns import": {
			Keywords: "bulk insert upload records",
			Summary:  "Preview or apply a BIND zone file or stdin.",
			Usage:    []string{"cf dns import [file|-] [options]"},
			Notes: []string{
				"Omit the file or pass - to read stdin. Preview every change with --dry-run.",
				"--replace-rrset replaces every record for each incoming name and type.",
			},
			Options: []helpOption{
				zone,
				{Forms: []string{"--proxy"}, Brief: "Proxy eligible records by default.", Description: "Proxy eligible records unless a per-record annotation overrides it."},
				{Forms: []string{"--no-proxy"}, Brief: "Use DNS-only by default.", Description: "Use DNS-only records unless a per-record annotation overrides it."},
				{Forms: []string{"--proxied"}, Value: "true|false", Brief: "Alternative to --proxy or --no-proxy.", Description: "Set the command-wide proxy default; mutually exclusive with --proxy and --no-proxy."},
				comment, requestedBy, tag, tags,
				{Forms: []string{"--rrset"}, Brief: "Add distinct records. Reject conflicts.", Description: "Add legal distinct RRset members without conflict prompts; abort on duplicates or singleton conflicts."},
				{Forms: []string{"--force"}, Brief: "Warn and skip duplicates or conflicts.", Description: "Warn and skip duplicates or conflicts, applying the remaining safe additions."},
				{Forms: []string{"--replace-rrset"}, Brief: "Replace each affected record set.", Description: "Replace each touched (owner, type) RRset with the incoming group."},
				{Forms: []string{"--dry-run"}, Brief: "Print the full plan without writing.", Description: "Read and validate input, fetch existing records, and print the complete plan without writing or final confirmation."},
				{Forms: []string{"--yes"}, Brief: "Skip only the final confirmation.", Description: "Skip the final apply confirmation; does not choose how to handle RRset conflicts."},
				{Forms: []string{"--"}, Brief: "Treat a filename starting with - literally.", Description: "End options so a following filename beginning with a dash is treated literally."},
			},
			Details: "Input:\n" +
				"  Omit file or use - to read stdin. Input is limited to 256 KiB.\n" +
				"  Supports optional TTL and IN, $ORIGIN, $TTL, omitted owners, quoted/split\n" +
				"  TXT strings, parenthesized records, comments, and Cloudflare tag metadata.\n" +
				"  Without --zone, CF_ZONE_ID, or $ORIGIN, names without a trailing dot are\n" +
				"  treated as absolute. With an origin, they are relative to that origin.\n" +
				"  $INCLUDE, $GENERATE, unsupported types such as SOA, escaped DNS-name\n" +
				"  labels, and non-UTF-8 text are rejected. Explicit TTLs must be 60..86400\n" +
				"  seconds, or 1 for auto.\n\n" +
				"Planning and confirmation:\n" +
				"  The whole file is validated before changes are planned by RRset. New\n" +
				"  records and distinct ordinary TXT values are added; exact records are\n" +
				"  unchanged by default. Existing non-TXT RRsets prompt for add, replace,\n" +
				"  skip, or abort. Policy TXT records remain singleton-safe.\n" +
				"  A null MX (MX 0 .) must be the only exchange for that owner.\n" +
				"  --rrset, --force, and --replace-rrset are mutually exclusive.\n" +
				"  Choose at most one of --proxy, --no-proxy and --proxied.\n" +
				"  Use the same proxy setting for A and AAAA records at one name. A single\n" +
				"  proxied address makes the whole name effectively proxied.\n" +
				"  When reading zone data from stdin, decisions use the controlling terminal.\n" +
				"  With a file, decisions use stdin. Without confirmation input, supply a\n" +
				"  conflict mode when needed and --yes to apply.\n" +
				"  The confirmed plan uses one batch per zone, limited to 200 operations\n" +
				"  per batch; it is not split. Zones are applied sequentially, so a later\n" +
				"  failure can leave earlier zones applied. DNS propagation is not atomic.\n\n" +
				"Metadata:\n" +
				"  BIND comments and tags are preserved. --comment, --requested-by, --tag,\n" +
				"  and --tags apply to every incoming record. Per-record ; --proxy,\n" +
				"  ; --no-proxy, and cf-proxied annotations override command-wide defaults.\n" +
				"  Replacement preserves prior attribution when an exact or sole one-to-one\n" +
				"  pairing is safe; ambiguous or new posts receive new-record attribution.\n\n" +
				dnsProxyDefaultsHelp + "\n\n" + dnsAttributionHelp + "\n\n" +
				"Cloudflare documentation:\n" +
				"  https://developers.cloudflare.com/dns/manage-dns-records/how-to/import-and-export/\n" +
				"  https://developers.cloudflare.com/dns/manage-dns-records/how-to/batch-record-changes/",
			Examples: []string{
				"cf dns import records.zone --zone example.com --dry-run",
				"pbpaste | cf dns import --dry-run",
				"cf dns import records.zone --zone example.com --dry-run --rrset",
				"cf dns import records.zone --zone example.com --replace-rrset --dry-run",
				"cf dns import - --force --dry-run --requested-by 'Jane Doe <jane@example.com>'",
			},
		},
		"dns caa": {
			Summary: "Manage CAA records and certificate issuer bundles.",
			Usage:   []string{"cf dns caa <add|get|delete> [arguments] [options]"},
			Details: "CAA (Certification Authority Authorization) records control certificate\n" +
				"issuance for a name. Use individual flags/tag/value tuples or\n" +
				"predefined bundles containing issue and issuewild entries.",
		},
		"dns caa add": {
			Summary: "Add one CAA record or issuer bundles.",
			Aliases: []string{"create"},
			Usage: []string{
				"cf dns caa add <fqdn> <flags> <tag> <value> [options]",
				"cf dns caa add <fqdn> --bundle <name> [--bundle <name> ...] [options]",
			},
			Options: []helpOption{
				bundle, ttl, comment, tag, tags, requestedBy, zone, rrset, force, dryRun,
				{Forms: []string{"--proxied"}, Value: "false", Description: "CAA records are always DNS-only; true is rejected."},
			},
			Details: dnsCAAArgumentsHelp + "\n\n" + dnsCAABundlesHelp + "\n\n" +
				"Individual additions reject duplicates unless --force is used. Distinct\n" +
				"CAA tuples are added directly, including to an existing CAA RRset.\n" +
				"Bundle additions skip exact existing members by default. --rrset makes\n" +
				"duplicates fail instead. Generated records get a caa-<bundle> metadata tag;\n" +
				"additional supplied tags are preserved. Writes are performed sequentially,\n" +
				"so a later failure can leave earlier bundle members added.\n\n" +
				dnsAttributionHelp + "\n\n" + dnsRecordsDocsHelp,
			Examples: []string{
				"cf dns caa add example.com 0 issue letsencrypt.org --ttl 300 --dry-run",
				"cf dns caa add example.com --bundle digicert --bundle google --dry-run",
				"cf dns caa create example.com --bundle=aws --comment 'Certificate authorities'",
			},
		},
		"dns caa get": {
			Summary: "Read all CAA records at an exact owner name.",
			Aliases: []string{"list", "ls", "show"},
			Usage:   []string{"cf dns caa get <fqdn|url> [options]"},
			Options: []helpOption{zone, resolve, noResolve, verbose},
			Details: "Print CAA flags, tag, value, and record metadata. URL-shaped input uses\n" +
				"only its hostname. This is an exact-owner lookup, not a search of parent\n" +
				"CAA policies. A missing match is an error. The shared CNAME resolution\n" +
				"flags are accepted but have no effect on CAA-only results.\n\n" + dnsRecordsDocsHelp,
			Examples: []string{"cf dns caa get example.com", "cf dns caa list www.example.com --zone example.com"},
		},
		"dns caa delete": {
			Summary: "Delete one CAA record, bundles or all at a name.",
			Aliases: []string{"del", "rm", "remove"},
			Usage: []string{
				"cf dns caa delete <fqdn> <flags> <tag> <value> [options]",
				"cf dns caa delete <fqdn> --bundle <name> [--bundle <name> ...] [options]",
				"cf dns caa delete <fqdn> --all [options]",
			},
			Options: []helpOption{
				bundle,
				{Forms: []string{"--all"}, Description: "Delete every CAA record at the exact owner. Cannot be combined with --bundle or tuple arguments."},
				zone, confirmDelete, dryRun,
			},
			Details: dnsCAAArgumentsHelp + "\n\n" + dnsCAABundlesHelp + "\n\n" +
				"Only exact flags/tag/value matches are removed; TTL and metadata do not\n" +
				"affect matching. Bundle deletion preserves unrelated CAA records, is\n" +
				"idempotent, and warns when only part of a bundle exists. All matches are\n" +
				"shown for one confirmation unless --yes, --force, or -f is supplied.\n" +
				"Neither --all nor bundle deletion touches other record types or descendant\n" +
				"owners. Individual tuple deletion fails when no exact match exists.\n\n" + dnsRecordsDocsHelp,
			Examples: []string{
				"cf dns caa delete example.com 0 issue letsencrypt.org --dry-run",
				"cf dns caa remove example.com --bundle digicert --bundle google --dry-run",
				"cf dns caa remove example.com --all --dry-run",
			},
		},
	}
}

const dnsWriteArgumentsHelp = `Arguments:
  fqdn     Fully qualified owner name; a trailing dot is accepted.
  type     DNS record type, such as A, AAAA, CNAME, TXT, or CAA.
  content  Record value: IPv4 for A, IPv6 for AAAA, target hostname for CNAME,
           or text for TXT. Quote content containing spaces.
  ttl      Optional integer seconds before IN in BIND-style input.

The default TTL is auto (API value 1). Cloudflare validates numeric TTLs
for the zone. Use --ttl to override the inline value.

Supply content before options. Preserve the DNS double quotes for TXT
values starting with a dash, for example TXT '"-example"'. For an option
value starting with a dash, use the inline form such as --comment=--help.
CAA content may be one quoted flags/tag/value string or three arguments.
Direct CNAME targets are absolute with or without a trailing dot.`

const dnsMXWriteArgumentsHelp = `For MX, pass the priority (0–65535) and mail server as separate arguments.
Give the actual hostname instead of @. Only MX 0 . requests a null MX,
which must be the sole MX record and declares that this name accepts no mail.`

const dnsSPFEditHelp = `The exact hostname must have one TXT record starting with v=spf1. The edit
updates only its content, preserving TTL, comments, tags and other TXT records.
Inspect the policy first with cf dns get <fqdn> TXT --no-resolve.`

const dnsProxyDefaultsHelp = `Proxy defaults:
  A, AAAA, and CNAME normally default to proxied. All other types are DNS-only.
  Names containing _acme-challenge, _dmarc, or _domainkey labels, and names
  beginning with mail, smtp, imap, pop, pop3, autodiscover, or autoconfig
  default to DNS-only. CNAME targets of view.ceros.com also default DNS-only.
  Explicit proxy flags override these defaults for proxy-eligible types.
  Proxied records use Cloudflare's automatic TTL.`

const dnsAttributionHelp = `Attribution:
  New records append the current user's identity to their comments.
  Set CF_FIRST_NAME, CF_LAST_NAME, and CF_API_EMAIL (or CLOUDFLARE_EMAIL)
  together for local attribution. Partial local identities are rejected.
  Otherwise GET /user supplies the identity and needs User Details Read.
  Paid zones use full names and emails, with up to 500 comment characters.
  Free zones use compact A:<email>, R:<email>, and E:<email> markers and
  truncate the assembled comment to 100 characters, even inside an email.
  Incomplete markers do not count as an identity. No line breaks are allowed.`

const dnsCAAArgumentsHelp = `Arguments:
  fqdn   Fully qualified owner name.
  flags  Integer from 0 through 255; normally 0.
  tag    CAA property such as issue, issuewild, or iodef; not a metadata tag.
  value  Issuer domain or property value; quote spaces or an empty string.

Tuple arguments and --bundle are alternative forms.`

const dnsCAABundlesHelp = `Bundles (flags 0, with both issue and issuewild for each issuer):
  aws          amazon.com, amazontrust.com, awstrust.com, amazonaws.com
  digicert     digicert.com
  google       pki.goog
  letsencrypt  letsencrypt.org
  sectigo      sectigo.com
  Aliases: amazon and amazon-acm = aws; gts = google;
           lets-encrypt = letsencrypt.
Repeat --bundle or --bundle=name to combine issuers. Duplicates are ignored.`

const dnsRecordsDocsHelp = `Cloudflare documentation:
  https://developers.cloudflare.com/dns/manage-dns-records/reference/dns-record-types/
  https://developers.cloudflare.com/dns/proxy-status/`
