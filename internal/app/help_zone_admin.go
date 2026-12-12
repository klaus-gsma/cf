package app

func zoneAdminHelp() map[string]commandHelp {
	common := []helpOption{
		{Forms: []string{"--account", "--account-id"}, Value: "<name|id>", Brief: "Restrict to a single account.", Description: "Select an account by name or ID. Overrides CF_ACCOUNT_ID and the saved default."},
		{Forms: []string{"--json"}, Description: "Print the result as JSON."},
	}
	const scope = `Use an exact zone name or a 32-character zone ID. A positional zone takes
precedence over CF_ZONE_ID. Without an account selection, a name must be
unique across all accessible accounts. Account filters also apply to IDs.

https://developers.cloudflare.com/api/zones/methods/get/`
	return map[string]commandHelp{
		"zone list": {
			Summary:  "List zones, status, plan, account and zone ID.",
			Keywords: "domains sites inventory",
			Usage:    []string{"cf zone list [options]"},
			Options: append(common, helpOption{
				Forms: []string{"--status"}, Value: "<status>", Brief: "Filter by zone status.",
				Description: "Show only zones in one state. Choose initializing, pending, active or moved.",
			}),
			Examples: []string{"cf zone list", "cf zone list --status pending --account 'My Account' --json"},
			Details: `Includes all pages and zone statuses in the selected account by default.
With no default or explicit account, lists all accessible zones.

https://developers.cloudflare.com/api/zones/methods/list/`,
		},
		"zone info": {
			Summary:  "Show a zone's account, plan, setup, status and nameservers.",
			Keywords: "overview details domain",
			Usage:    []string{"cf zone info <zone-name|id> [options]"},
			Options:  common,
			Examples: []string{"cf zone info example.com", "cf zone info example.com --account 'My Account' --json"},
			Details:  scope,
		},
		"zone status": {
			Summary:  "Check zone activation and whether the zone is paused.",
			Keywords: "pending active domain",
			Usage:    []string{"cf zone status <zone-name|id> [options]"},
			Options:  common,
			Examples: []string{"cf zone status example.com", "cf zone status example.com --json"},
			Details:  scope + "\nhttps://developers.cloudflare.com/dns/zone-setups/reference/domain-status/",
		},
		"zone nameservers": {
			Summary:  "Show Cloudflare's assigned nameservers, one per line.",
			Keywords: "NS name servers registrar delegation",
			Usage:    []string{"cf zone nameservers <zone-name|id> [options]"},
			Options:  common,
			Examples: []string{"cf zone nameservers example.com", "cf zone nameservers example.com --json"},
			Details:  "Reads assigned nameservers from Cloudflare. Public delegation can differ.\n\n" + scope,
		},
		"zone add": {
			Summary:  "Create a full DNS zone and show its assigned nameservers.",
			Keywords: "add site domain onboard create",
			Usage:    []string{"cf zone add <zone-name> [options]"},
			Notes:    []string{"Existing zones remain unchanged. Registrar delegation is a separate step."},
			Options: append(common, helpOption{
				Forms: []string{"--dry-run", "-n"}, Brief: "Preview without creating a zone.",
				Description: "Resolve the account and check for an existing zone without creating one.",
			}),
			Examples: []string{"cf zone add example.com --dry-run", "cf zone add example.com --account 'My Account' --dry-run --json"},
			Details: `Use a domain name in ASCII or Punycode. Without an explicit or saved
account, creation requires a single visible account. The command looks up
the exact name before creating a full zone. It leaves subscriptions and
registrar settings alone. Verify DNS records before changing delegation.

https://developers.cloudflare.com/fundamentals/manage-domains/add-multiple-sites-automation/`,
		},
	}
}
