package app

func dnsInventoryHelp() map[string]commandHelp {
	filters := []helpOption{
		{Forms: []string{"--type"}, Value: "type", Description: "Filter by record type, such as TXT or MX."},
		{Forms: []string{"--name", "--hostname"}, Value: "fqdn", Description: "Match the exact, fully qualified owner."},
		{Forms: []string{"--ip"}, Value: "address", Brief: "Match an A or AAAA address.", Description: "Match a complete IPv4 or IPv6 address. Use separately from --content."},
		{Forms: []string{"--content"}, Value: "value", Brief: "Match the complete record value.", Description: "Match the complete value using DNS type rules. For MX, supply the mail server. For TXT, adjacent quoted strings are joined."},
		{Forms: []string{"--tag"}, Value: "tag", Brief: "Match one complete tag.", Description: "Match a complete tag. Names ignore case and values preserve case."},
		{Forms: []string{"--comment"}, Value: "text", Description: "Find text in comments, ignoring case."},
		{Forms: []string{"--proxied"}, Value: "true|false", Description: "Filter by the record's proxy flag."},
		{Forms: []string{"--zone"}, Value: "name|id", Description: "Select a zone, overriding CF_ZONE_ID."},
		{Forms: []string{"--account"}, Value: "name|id", Description: "Select an account, overriding CF_ACCOUNT_ID."},
		{Forms: []string{"--json"}, Brief: "Print one JSON array.", Description: "Print one array with zone_id and, when available, zone_name on each record."},
	}
	const details = `All filters must match. The command reads every page without following
CNAMEs. It returns an empty array with --json when no records match.
The zone defaults to CF_ZONE_ID, then to the zone inferred from an exact
owner name. For an IP or content search, supply a zone or --all-zones.

Cloudflare documentation:
  https://developers.cloudflare.com/api/resources/dns/subresources/records/methods/list/
  https://developers.cloudflare.com/dns/manage-dns-records/reference/record-attributes/`
	return map[string]commandHelp{
		"dns list": {
			Summary:  "List and filter records in one zone.",
			Keywords: "inventory zone records",
			Usage:    []string{"cf dns list [<zone>] [options]"},
			Options:  filters,
			Details:  details,
			Examples: []string{
				"cf dns list example.com",
				"cf dns list example.com --type TXT --json",
				"cf dns list example.com --tag team:web --proxied true",
			},
		},
		"dns search": {
			Summary:  "Search records by hostname, IP or content across zones.",
			Keywords: "filter inventory",
			Usage:    []string{"cf dns search [<hostname|ip>] [options]"},
			Notes:    []string{"Supply a filter. Use --all-zones to search one account."},
			Options:  append([]helpOption{{Forms: []string{"--all-zones"}, Brief: "Search every zone in one account.", Description: "Search all accessible zones in one account, ignoring CF_ZONE_ID. If several accounts are visible, select one with --account or cf use."}}, filters...),
			Details:  details,
			Examples: []string{
				"cf dns search --content 192.0.2.10 --all-zones",
				"cf dns search www.example.com --type AAAA",
				"cf dns search --comment 'requested by' --zone example.com --json",
				"cf dns search 2001:db8::1 --all-zones --account Example",
			},
		},
	}
}
