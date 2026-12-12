package app

func dnsPortabilityHelp() map[string]commandHelp {
	return map[string]commandHelp{
		"dns diff": {
			Summary:  "Compare a BIND backup with current DNS records.",
			Keywords: "changes compare before after snapshot export drift",
			Usage:    []string{"cf dns diff <zone-or-host> <backup|-> [options]"},
			Notes:    []string{"A minus marks a record only in the backup. A plus marks a current addition."},
			Examples: []string{
				"cf dns diff example.com example.com.zone",
				"cf dns diff www.example.com www.example.com.zone --json",
				"cf dns diff example.com - --zone example.com < backup.zone",
			},
			Options: []helpOption{
				{Forms: []string{"--zone"}, Value: "name|id", Description: "Override zone selection for the hostname."},
				{Forms: []string{"--json"}, Description: "Print added and removed records and the unchanged count as JSON."},
			},
			Details: `Read a BIND file from cf dns backup or use - for stdin. Pass a zone
name or ID for a whole-zone comparison, or a hostname for that exact
owner in both snapshots. The CLI reads the current Cloudflare export.
No changes are applied.

This compares records, TTL, proxy settings, comments and tags. It ignores
line order, tag order and TXT splitting. A change appears as a removal
and an addition. The command succeeds even when differences are found.

Cloudflare documentation:
  https://developers.cloudflare.com/dns/manage-dns-records/how-to/import-and-export/`,
		},
		"dns copy": {
			Summary:  "Copy one record to another hostname or zone.",
			Keywords: "duplicate clone transfer existing record",
			Usage:    []string{"cf dns copy <source-fqdn> <target-fqdn> [<type>] [options]"},
			Notes:    []string{"Pick one source record in the terminal or narrow the match with flags.", "Existing destination records stay unchanged."},
			Examples: []string{
				"cf dns copy www.example.com app.example.com A --dry-run",
				"cf dns copy example.com example.org MX --content mx.example.net --priority 0 --dry-run",
				"cf dns copy example.com example.org TXT --zone example.com --target-zone example.org --dry-run",
				"cf dns copy www.example.com app.example.com --id 0123456789abcdef0123456789abcdef --json -n",
			},
			Options: []helpOption{
				{Forms: []string{"--id"}, Value: "record-id", Description: "Select the source by its 32-digit hexadecimal record ID."},
				{Forms: []string{"--content"}, Value: "value", Description: "Match a complete existing value. Requires type and excludes --id."},
				{Forms: []string{"--priority"}, Value: "0..65535", Description: "Match an MX priority together with --content."},
				{Forms: []string{"--zone"}, Value: "name|id", Description: "Override the source zone."},
				{Forms: []string{"--target-zone"}, Value: "name|id", Description: "Override the destination zone, including a saved CF_ZONE_ID."},
				{Forms: []string{"--dry-run", "-n"}, Description: "Preview the new record without creating it."},
				{Forms: []string{"--json"}, Description: "Print the action, source ID and destination record as JSON."},
			},
			Details: `Give two fully qualified hostnames. Scripts must identify exactly one
source. A copy keeps the original value, including any embedded domain
names, as well as TTL, proxy status, comment and tags. Normal creation
attribution applies. Specify --target-zone to override a saved zone ID
or select a delegated child zone.

An identical value at the target is skipped, even if metadata differs.
Conflicting records and changes to the effective proxy status of other
addresses block creation. The source stays in place.

Cloudflare documentation:
  https://developers.cloudflare.com/dns/manage-dns-records/troubleshooting/records-with-same-name/
  https://developers.cloudflare.com/dns/proxy-status/`,
		},
	}
}
