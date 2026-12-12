package app

func accountAdminHelp() map[string]commandHelp {
	account := helpOption{
		Forms: []string{"--account"}, Value: "<name|id>", Brief: "Override the default account.",
		Description: "Use an account name or ID. Defaults to CF_ACCOUNT_ID, the saved account, or the only visible account. An ID skips account discovery.",
	}
	jsonOutput := helpOption{Forms: []string{"--json"}, Description: "Print the result as JSON."}
	return map[string]commandHelp{
		"account": {
			Summary:  "Find accounts, inspect details and review usage.",
			Usage:    []string{"cf account <list|info|usage> [options]"},
			Examples: []string{"cf account list", "cf account info --account Example", "cf account usage"},
		},
		"account list": {
			Summary:  "List visible account IDs and names.",
			Usage:    []string{"cf account list [--json]"},
			Options:  []helpOption{jsonOutput},
			Details:  "Fetch all pages, including accounts besides your default. Use cf use <account-id> to select one for future commands.",
			Examples: []string{"cf account list", "cf account list --json"},
		},
		"account info": {
			Summary:  "Show details for one account.",
			Usage:    []string{"cf account info [--account <name|id>] [--json]"},
			Options:  []helpOption{account, jsonOutput},
			Details:  "Shows the account name, ID, type, creation date and two-factor authentication requirement when available. JSON returns the full account details from Cloudflare.",
			Examples: []string{"cf account info", "cf account info --account Example --json"},
		},
		"account usage": {
			Summary:  "Review metered charges or count visible zones.",
			Keywords: "billing billable cost spend usage plan status inventory",
			Usage:    []string{"cf account usage [--account <name|id>] [--from <date> --to <date> | --zones] [--json]"},
			Notes:    []string{"Defaults to the current billing period. Metered charges require Billing Read."},
			Options: []helpOption{
				account,
				{Forms: []string{"--from"}, Value: "YYYY-MM-DD", Description: "Start of the usage range. Supply both dates."},
				{Forms: []string{"--to"}, Value: "YYYY-MM-DD", Description: "End of the usage range."},
				{Forms: []string{"--zones"}, Brief: "Count zones by plan and status.", Description: "Count currently visible zones by plan and status. Uses Zone Read and skips billing entirely."},
				{Forms: []string{"--json"}, Brief: "Print charge rows or zone counts.", Description: "Print original billable usage rows or the zone count summary as JSON."},
			},
			Details: `The billable usage API reports metered usage only. Fixed subscription
fees are excluded. The table groups charges by billing period, service,
unit and currency. A custom date range must include the subscription's
billing cycle start day or Cloudflare may return an empty result.

Use --zones separately for an inventory of visible zones in all states.
Zone counts reflect your token's scope.

Cloudflare documentation
  https://developers.cloudflare.com/api/billing/usage/methods/get-v1/
  https://developers.cloudflare.com/api/zones/methods/list/`,
			Examples: []string{
				"cf account usage",
				"cf account usage --from 2026-01-01 --to 2026-01-31 --json",
				"cf account usage --zones --account Example",
			},
		},
	}
}
