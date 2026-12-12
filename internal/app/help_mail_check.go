package app

func mailCheckHelp() map[string]commandHelp {
	zone := helpOption{Forms: []string{"--zone"}, Value: "name|id", Description: "Override CF_ZONE_ID or the zone inferred from the domain."}
	json := helpOption{Forms: []string{"--json"}, Description: "Print checks and matching records as JSON."}
	selector := helpOption{Forms: []string{"--selector"}, Value: "name", Description: "Give the selector before ._domainkey in the DKIM record name."}
	const scope = "Checks read configured Cloudflare DNS records. They do not send mail,\n" +
		"query public DNS or verify message signatures. Warnings appear in the\n" +
		"report. Failed lookups return a command error."
	const docs = "\n\nCloudflare documentation:\n" +
		"  https://developers.cloudflare.com/dns/manage-dns-records/how-to/email-records/\n" +
		"  https://developers.cloudflare.com/dns/manage-dns-records/how-to/set-up-google-workspace/"

	return map[string]commandHelp{
		"mail": {
			Summary:  "Check mail records and set up a provider's DNS.",
			Usage:    []string{"cf mail <command> <domain> [options]"},
			Examples: []string{"cf mail check example.com", "cf mail dkim example.com --selector selector1", "cf mail setup example.com google-workspace --dry-run"},
			Details:  scope + docs,
		},
		"mail check": {
			Summary:  "Check MX, SPF, DMARC and optionally DKIM together.",
			Keywords: "email authentication diagnostics",
			Usage:    []string{"cf mail check <domain> [options]"},
			Notes:    []string{"Add --selector to include the corresponding DKIM record."},
			Options:  []helpOption{selector, zone, json},
			Examples: []string{"cf mail check example.com", "cf mail check example.com --selector selector1 --json"},
			Details:  scope + "\nChecks cover exact DNS names. Parent policies and aliases are not followed." + docs,
		},
		"mail mx": {
			Keywords: "mail server priority",
			Summary:  "Show mail exchangers and check their priorities.",
			Usage:    []string{"cf mail mx <domain> [options]"},
			Options:  []helpOption{zone, json},
			Examples: []string{"cf mail mx example.com"},
			Details:  "A single MX 0 . explicitly declines incoming mail. Mail server names\nand priorities are checked locally. Server reachability is untested." + docs,
		},
		"mail spf": {
			Summary:  "Find duplicate SPF records and check local terms.",
			Usage:    []string{"cf mail spf <domain> [options]"},
			Options:  []helpOption{zone, json},
			Examples: []string{"cf mail spf example.com"},
			Details: "Only TXT policies beginning with v=spf1 are considered. Nested includes\n" +
				"and redirects are not expanded. Edit the policy with cf dns spf." + docs,
		},
		"mail dmarc": {
			Summary:  "Inspect the DMARC policy at _dmarc.<domain>.",
			Usage:    []string{"cf mail dmarc <domain> [options]"},
			Options:  []helpOption{zone, json},
			Examples: []string{"cf mail dmarc example.com"},
			Details: "Checks the policy published at this exact name. A parent domain policy\n" +
				"may apply even when this name has no local DMARC record." + docs,
		},
		"mail dkim": {
			Summary:  "Inspect one DKIM selector's TXT key or CNAME.",
			Usage:    []string{"cf mail dkim <domain> --selector <name> [options]"},
			Options:  []helpOption{selector, zone, json},
			Examples: []string{"cf mail dkim example.com --selector selector1"},
			Details: "Examines the local TXT key encoding or CNAME configuration. An alias\n" +
				"without a local key is reported as unknown. No remote key lookup or\n" +
				"cryptographic verification is performed." + docs,
		},
	}
}
