package app

func dnsCheckHelp() map[string]commandHelp {
	return map[string]commandHelp{
		"dns check": {
			Summary:  "Compare configured records with public DNS answers.",
			Keywords: "resolve propagation resolver lookup verify dig match",
			Usage:    []string{"cf dns check <fqdn> [<type>] [options]"},
			Notes: []string{
				"Uses dig and your system resolver. Cached answers may lag behind changes.",
				"Omit the type to check all configured types at this exact name.",
			},
			Options: []helpOption{
				{Forms: []string{"--zone"}, Value: "name|id", Description: "Override CF_ZONE_ID or zone inference."},
				{Forms: []string{"--json"}, Description: "Print the check results as a JSON array."},
			},
			Examples: []string{
				"cf dns check www.example.com",
				"cf dns check example.com MX --json",
				"cf dns check _dmarc.example.com TXT --zone example.com",
			},
			Details: `Compares record values, including MX priorities and the logical contents
of split TXT records. Answer order, caching TTLs and metadata are ignored.
Proxied addresses and flattened CNAMEs are checked for resolution only.
Their public answers cannot verify the underlying origin or hidden target.
On paused zones the check compares DNS-only answers.
The check uses your resolver, which can differ from other networks.
Requires DNS Read and Zone Read to verify the exact zone and apex.

Each type reports pass, warn for a difference or missing answer, or unknown
if the lookup failed or cannot be verified. The command exits with status 1
if any result is warn or unknown.

Cloudflare documentation:
  https://developers.cloudflare.com/dns/proxy-status/
  https://developers.cloudflare.com/dns/cname-flattening/set-up-cname-flattening/
  https://developers.cloudflare.com/dns/troubleshooting/dns-issues/`,
		},
	}
}
