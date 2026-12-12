package app

func mailSetupHelp() map[string]commandHelp {
	return map[string]commandHelp{
		"mail setup": {
			Summary:  "Preview and apply DNS records for a mail provider.",
			Keywords: "email routing microsoft365 outlook google-workspace gmail verification",
			Usage:    []string{"cf mail setup <domain> <microsoft365|google-workspace|cloudflare> [options]"},
			Notes: []string{
				"Preview by default. Use --yes to apply one DNS batch.",
				"Review mail routing before applying. Conflicting MX records stop setup.",
			},
			Options: []helpOption{
				{Forms: []string{"--mx"}, Value: "server", Brief: "Microsoft 365 mail server.", Description: "Use the exact Microsoft 365 mail server from the admin center. A terminal can prompt for it."},
				{Forms: []string{"--priority"}, Value: "0..65535", Description: "Microsoft 365 MX priority. Defaults to 0."},
				{Forms: []string{"--verification"}, Value: "TXT", Brief: "Add a provider verification TXT record.", Description: "Add the full MS=ms… or google-site-verification=… TXT value."},
				{Forms: []string{"--zone"}, Value: "name|id", Description: "Override CF_ZONE_ID or zone inference."},
				{Forms: []string{"--dry-run", "-n"}, Description: "Preview without applying. This is the default."},
				{Forms: []string{"--yes"}, Description: "Apply the DNS changes."},
				{Forms: []string{"--json"}, Description: "Print the plan or result as JSON."},
			},
			Details: `The templates add missing records. They never delete an MX record.
Google Workspace uses smtp.google.com and preserves existing legacy sets.
Cloudflare Email Routing requires the zone apex and reads its assigned
priorities through the Email Routing DNS endpoint (Zone Settings Read).

The provider's include is inserted before an existing SPF fallback. Multiple
SPF policies or a conflicting include stop setup. Check the full ten-lookup
budget separately because nested policies are not resolved. A single DNS
batch keeps unrelated records intact. Propagation can still take time.

New records use normal DNS attribution. Verify the domain and configure
mailboxes, forwarding and DKIM with your provider. This command changes
DNS only and does not activate mail service.

Provider guidance
  https://learn.microsoft.com/en-us/microsoft-365/enterprise/external-domain-name-system-records
  https://developers.cloudflare.com/dns/manage-dns-records/how-to/set-up-google-workspace/
  https://developers.cloudflare.com/email-service/configuration/domains/
  https://developers.cloudflare.com/api/email-routing/dns/methods/get/
  https://developers.cloudflare.com/dns/manage-dns-records/how-to/batch-record-changes/`,
			Examples: []string{
				"cf mail setup example.com google-workspace --dry-run",
				"cf mail setup example.com microsoft365 --mx example-com.mail.protection.outlook.com --priority 0 -n",
				"cf mail setup example.com cloudflare --json",
				"cf mail setup example.com google-workspace --verification google-site-verification=TOKEN -n",
				"cf mail setup example.com google-workspace --yes",
			},
		},
	}
}
