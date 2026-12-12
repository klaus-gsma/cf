package app

func doctorHelp() map[string]commandHelp {
	return map[string]commandHelp{
		"doctor": {
			Summary:  "Check DNS, SSL/TLS, redirects and email for one zone or an account.",
			Keywords: "diagnose health troubleshoot domain warnings",
			Usage:    []string{"cf doctor <zone> [options]", "cf doctor --all-zones [options]"},
			Notes: []string{
				"All four checks run by default. Combine flags to select checks.",
				"DNS checks use dig to query the system resolver.",
			},
			Options: []helpOption{
				{Forms: []string{"--dns"}, Description: "Check public NS records and addresses for the apex and www."},
				{Forms: []string{"--tls"}, Description: "Review encryption, Always Use HTTPS and apex edge certificate coverage."},
				{Forms: []string{"--redirects"}, Description: "Check Single Redirects for conflicts, loops and proxy coverage."},
				{Forms: []string{"--mail"}, Description: "Check configured MX, SPF and DMARC records."},
				{Forms: []string{"--selector"}, Value: "name", Description: "Include this DKIM selector in mail checks."},
				{Forms: []string{"--all-zones"}, Description: "Check every zone in the selected account, including inactive zones."},
				{Forms: []string{"--account", "--account-id"}, Value: "name|id", Description: "Scope checks to this account. Defaults to CF_ACCOUNT_ID."},
				{Forms: []string{"--warnings-only"}, Description: "Hide passing checks. Retain warnings, unknowns and full totals."},
				{Forms: []string{"--json"}, Description: "Print a machine-readable report and summary."},
			},
			Examples: []string{
				"cf doctor example.com",
				"cf doctor example.com --mail --selector selector1",
				"cf doctor --all-zones --warnings-only",
				"cf doctor example.com --dns --tls --redirects --json",
				"cf doctor --account 'Example Team' --all-zones --json",
			},
			Details: `Supply an exact zone name or ID. Account checks use your selected account
or the only account visible to your credentials. They include pending zones.
Zone status indicates activation. The nameserver check shows NS records
visible to the system resolver. Verify delegation separately with dig +trace.
An active zone can still be paused. The report warns when web traffic
bypasses Cloudflare and checks DNS against the configured origin addresses.

The CLI reads Cloudflare configuration and samples redirects locally. DNS
uses dig for NS records and web hosts. For proxied hostnames it checks
resolution without comparing public addresses to the origin. Mail checks
examine configured records. TLS checks report active certificate pack
coverage for proxied traffic. No requests are sent to the site itself.

Warnings are advisory. Unknown results, such as missing access or an
unsupported expression, produce exit code 3 after printing the report.
A throttled or unauthorized scan marks the remaining zones as unknown.
With --warnings-only the summary still counts all checks and zones.

Cloudflare documentation:
  https://developers.cloudflare.com/dns/zone-setups/reference/domain-status/
  https://developers.cloudflare.com/dns/zone-setups/troubleshooting/pending-nameservers/
  https://developers.cloudflare.com/dns/proxy-status/
  https://developers.cloudflare.com/fundamentals/manage-domains/pause-cloudflare/
  https://developers.cloudflare.com/ssl/origin-configuration/ssl-modes/
  https://developers.cloudflare.com/fundamentals/api/reference/limits/`,
		},
	}
}
