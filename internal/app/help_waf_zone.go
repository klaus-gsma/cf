package app

func wafZoneCommandHelp() map[string]commandHelp {
	wafCommon := []helpOption{
		{Forms: []string{"--account", "--account-id"}, Value: "<name|id>", Brief: "Override the default account.", Description: "Select an account; defaults to CF_ACCOUNT_ID (including the saved account), or the only visible account."},
		{Forms: []string{"--exclude"}, Value: "<zone-name|id>", Brief: "Skip an exact zone. Repeat for more.", Description: "Exclude one exact zone name or ID. Repeat for multiple zones; no globs or comma-separated lists."},
		{Forms: []string{"--json"}, Brief: "Print the report as JSON.", Description: "Print a structured report; any preview and confirmation prompt go to stderr."},
		{Forms: []string{"--"}, Brief: "Treat remaining arguments as literals.", Description: "End option parsing; subsequent arguments are positional values."},
	}
	wafScope := `Arguments and scope:
  <ruleset-id|cloudflare|owasp> selects one managed ruleset.
  cloudflare = efb7b8c949ac4650a09736fc376e9aee (Cloudflare Managed Ruleset).
  owasp = 4814384a9e5d4991b9815dcfc25d2f1f (Cloudflare OWASP Core Ruleset).
  Other IDs must contain 32 hexadecimal characters and identify a managed
  ruleset in the http_request_firewall_managed phase.
  All accessible zones in the selected account are included automatically.
  Exclusions match exact names case-insensitively, allowing a trailing dot,
  or zone IDs. An unmatched exclusion stops the command before any WAF reads.
  Excluded zones receive no WAF requests. This command operates at zone scope.
`
	wafAdd := append([]helpOption{}, wafCommon...)
	wafAdd = append(wafAdd,
		helpOption{Forms: []string{"--rule"}, Value: "<rule-id>", Brief: "Enable one rule by ID. Repeat for more.", Description: "Enable this managed rule; repeat for multiple 32-character hexadecimal rule IDs."},
		helpOption{Forms: []string{"--dry-run", "-n"}, Brief: "Check all zones and preview changes.", Description: "Validate every selected zone and print the complete plan without writing, even with --yes."},
		helpOption{Forms: []string{"--yes", "-y"}, Brief: "Skip the prompt but keep the preview.", Description: "Skip the confirmation prompt; validation and preview still run."},
	)
	zoneCommon := []helpOption{
		{Forms: []string{"--account", "--account-id"}, Value: "<name|id>", Brief: "Restrict lookup to this account.", Description: "Restrict the zone to this account; defaults to CF_ACCOUNT_ID when configured. May be supplied only once."},
		{Forms: []string{"--json"}, Brief: "Print subscription details as JSON.", Description: "Print structured results, including the subscription when returned; prompts go to stderr."},
		{Forms: []string{"--"}, Brief: "Treat remaining arguments as literals.", Description: "End option parsing; subsequent arguments are positional values."},
	}
	zoneSet := append([]helpOption{}, zoneCommon...)
	zoneSet = append(zoneSet,
		helpOption{Forms: []string{"--dry-run", "-n"}, Brief: "Check availability and preview the plan.", Description: "Resolve the zone and check plan availability, then preview without submitting a change."},
		helpOption{Forms: []string{"--yes", "-y"}, Brief: "Skip the prompt but recheck the plan.", Description: "Skip confirmation; still preview the change and recheck the subscription before writing."},
	)
	zoneSelection := `Zone selection:
  <zone-name|id> must be an exact zone name or ID, not a URL or wildcard.
  Names are case-insensitive and may have a trailing dot. Ambiguous names
  require --account or a specific zone ID. The positional zone takes
  precedence over CF_ZONE_ID. Account restrictions also apply to explicit IDs.
  plan is an alias for rate.
`
	return map[string]commandHelp{
		"waf": {
			Summary:  "Inspect or deploy managed WAF rules across zones.",
			Examples: []string{"cf waf managed get cloudflare", "cf waf managed add owasp --dry-run"},
			Usage:    []string{"cf waf managed <get|add> <ruleset-id|cloudflare|owasp> [options]"},
			Details:  "With no subcommand, show WAF help. All operations in this family target zone-level deployments.",
		},
		"waf managed": {
			Summary:  "Check or enable a ruleset across selected zones.",
			Examples: []string{"cf waf managed get owasp", "cf waf managed add cloudflare --dry-run"},
			Usage:    []string{"cf waf managed <get|add> <ruleset-id|cloudflare|owasp> [options]"},
			Details:  "With no action, show managed-rules help. Use repeated --exclude flags to omit individual zones.",
		},
		"waf managed get": {
			Summary: "Show managed ruleset status by zone.",
			Usage:   []string{"cf waf managed get <ruleset-id|cloudflare|owasp> [options]"},
			Options: wafCommon,
			Details: wafScope + `
Status and output:
  Reports enabled, disabled, not_deployed, excluded, or error for every zone.
  enabled describes the execute rule: scope expressions, overrides, and skip
  rules still determine which requests and individual rules take effect.
  Deployment scope and overrides are included when present. Account-level
  deployments are not evaluated. not_deployed does not assess plan availability.
  Read errors are reported per zone while other zones are checked; any error
  gives a nonzero exit status. This command never writes or prompts.

Permissions:
  Zone Read and Zone WAF Read across the intended zones. Account-name lookup
  also needs Account Read.

Cloudflare documentation:
  https://developers.cloudflare.com/waf/managed-rules/
  https://developers.cloudflare.com/ruleset-engine/rulesets-api/view/#view-a-specific-ruleset`,
			Examples: []string{
				"cf waf managed get cloudflare --account 'My Account'",
				"cf waf managed get owasp --exclude staging.example.com --exclude legacy.example.net --json",
			},
		},
		"waf managed add": {
			Summary: "Deploy or enable a ruleset across selected zones.",
			Notes: []string{
				"Targets every accessible zone in the account unless you use --exclude.",
				"Preview with --dry-run. Earlier changes can remain if a later zone fails.",
			},
			Usage:   []string{"cf waf managed add <ruleset-id|cloudflare|owasp> [options]"},
			Options: wafAdd,
			Details: wafScope + `
Rule selection:
  Without --rule, new deployments use Cloudflare's default configuration.
  With --rule, a new deployment disables the other rules and enables only the
  selected rules. Existing deployments preserve their scope, actions, other
  overrides, and skip exceptions while enabling the selected rules.
  A disabled existing deployment is reactivated, including its previously
  configured rules. Already enabled deployments are unchanged without --rule.
  OWASP uses aggregate scoring: creating a new selected-rules-only OWASP
  deployment fails preflight. Deploy the complete ruleset before selecting
  individual rules on that deployment. Selected rules are checked against the
  current managed definition; an incompatible pinned version is rejected.

Confirmation and failures:
  Every selected zone is checked before any writes; a preflight error blocks
  the entire run. Review the plan, then answer Are you sure? [y/N]. Empty input,
  a negative answer, or unavailable input makes no changes. Each entry point
  is checked again before its write. Application stops after a failure;
  earlier successful zone changes remain and are reported. Inspect the report
  before retrying an uncertain write.

Permissions and availability:
  Zone Read and Zone WAF Write/Edit across the intended zones. Account-name
  lookup needs Account Read. --rule also needs Account WAF Read or Account
  Rulesets Read access to the managed definition (Write access also works).
  Cloudflare Managed Ruleset and OWASP require Pro, Business, or Enterprise;
  exclude Free zones or choose a ruleset available on their plans.

Cloudflare documentation:
  https://developers.cloudflare.com/waf/managed-rules/
  https://developers.cloudflare.com/waf/managed-rules/reference/cloudflare-managed-ruleset/
  https://developers.cloudflare.com/ruleset-engine/managed-rulesets/override-managed-ruleset/`,
			Examples: []string{
				"cf waf managed add cloudflare --account 'My Account' --exclude staging.example.com --dry-run",
				"cf waf managed add cloudflare --rule <rule-id> --rule <another-rule-id>",
				"cf waf managed add owasp --exclude legacy.example.net --yes --json",
			},
		},
		"zone": {
			Summary:  "Manage zones, nameservers, activation and plans.",
			Examples: []string{"cf zone list", "cf zone info example.com", "cf zone add example.com --dry-run", "cf zone example.com get plan", "cf zone example.com set rate pro --dry-run"},
			Usage: []string{
				"cf zone <command> [arguments] [options]",
				"cf zone <zone-name|id> get rate [options]",
				"cf zone <zone-name|id> set rate <plan-id> [options]",
			},
			Details: "For subscription plans, place the zone name or ID before get or set. The plan keyword is an alias for rate.",
		},
		"zone <zone>": {
			Summary:  "Choose a zone to view or change its plan.",
			Examples: []string{"cf zone example.com get rate", "cf zone example.com set plan pro --dry-run"},
			Usage: []string{
				"cf zone <zone-name|id> get rate [options]",
				"cf zone <zone-name|id> set rate <plan-id> [options]",
			},
			Details: zoneSelection,
		},
		"zone <zone> get": {
			Summary: "Read the selected zone's subscription information.",
			Usage:   []string{"cf zone <zone-name|id> get rate [options]"},
		},
		"zone <zone> get rate": {
			Summary: "Show a zone's current Cloudflare plan.",
			Usage:   []string{"cf zone <zone-name|id> get rate [options]"},
			Aliases: []string{"plan"},
			Options: zoneCommon,
			Details: zoneSelection + `
Output:
  Shows the zone, account, current plan, subscription state, and billing
  frequency when available. --json includes the full subscription object.
  This command does not prompt or change billing.

Permissions:
  Zone Read and Billing Read access as required by the API. Account-name
  lookup also needs Account Read.

Cloudflare documentation:
  https://developers.cloudflare.com/api/resources/zones/subresources/subscriptions/methods/get/`,
			Examples: []string{
				"cf zone example.com get rate --account 'My Account'",
				"cf zone example.com get plan --json",
			},
		},
		"zone <zone> set": {
			Summary: "Review and change the zone's subscription plan.",
			Usage:   []string{"cf zone <zone-name|id> set rate <plan-id> [options]"},
		},
		"zone <zone> set rate": {
			Summary: "Request a new subscription plan for one zone.",
			Notes: []string{
				"Plan changes require Super Administrator access.",
				"Upgrades can incur charges. Downgrades apply at the billing period's end.",
			},
			Usage:   []string{"cf zone <zone-name|id> set rate <plan-id> [options]"},
			Aliases: []string{"plan"},
			Options: zoneSet,
			Details: zoneSelection + `
Plan selection:
  <plan-id> is a case-insensitive available rate-plan ID, such as free, pro,
  business, or enterprise. The command checks availability for this zone.
  IDs may contain letters, digits, underscores, and hyphens (128 characters
  maximum), beginning with a letter or digit. If the current plan matches,
  no update is sent.

Confirmation and billing:
  The preview shows the zone, account, current plan, and requested plan before
  asking Are you sure? [y/N]. Empty or unavailable input makes no changes.
  The subscription is rechecked immediately before writing; a changed
  subscription requires a fresh preview. Writes are not automatically retried.
  Only rate_plan.id is submitted, preserving billing frequency. Available-plan
  component prices are not a quote. Enterprise availability and charges depend
  on your agreement. Success confirms submission; a downgrade can take effect
  at the end of the billing period. Pending-payment or failed states return a
  nonzero status. Inspect billing before retrying an uncertain request.

Permissions:
  Zone Read and Billing Read/Write as required by the API. Account-name lookup
  also needs Account Read. Cloudflare's plan-change guide requires a Super
  Administrator. Contact your Customer Success Manager when an Enterprise
  change is unavailable.

Cloudflare documentation:
  https://developers.cloudflare.com/api/resources/zones/subresources/subscriptions/methods/update/
  https://developers.cloudflare.com/billing/manage/change-plan/`,
			Examples: []string{
				"cf zone example.com set rate pro --account 'My Account' --dry-run",
				"cf zone example.com set rate pro",
				"cf zone example.com set plan business --yes --json",
			},
		},
	}
}
