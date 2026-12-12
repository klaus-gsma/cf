package app

func tlsCommandHelp() map[string]commandHelp {
	json := helpOption{Forms: []string{"--json"}, Description: "Print the result as JSON."}
	const scope = "Edge coverage requires proxied traffic. These commands never connect to the host."
	const settings = `Reads SSL mode, minimum TLS version, Always Use HTTPS and HSTS from
the zone's settings. Individual host overrides can differ. Requires Zone
Read, Zone Settings Read and SSL and Certificates Read.
If Cloudflare omits the HSTS setting, the report shows unknown.

Coverage is based on active Cloudflare edge certificate packs. The next
expiry is the earliest known expiry among matching packs. The CLI flags
expiries within 14 days and active packs without an expiry date.
On paused zones the report describes configuration only. Web traffic
bypasses Cloudflare and uses the origin's TLS configuration.

Cloudflare documentation
https://developers.cloudflare.com/api/zones/settings/methods/get/
https://developers.cloudflare.com/fundamentals/manage-domains/pause-cloudflare/
https://developers.cloudflare.com/ssl/edge-certificates/universal-ssl/`
	return map[string]commandHelp{
		"tls": {
			Summary:  "Inspect SSL/TLS settings and edge certificate coverage.",
			Keywords: "ssl https",
			Usage:    []string{"cf tls <command> [arguments] [options]"},
			Notes:    []string{scope},
			Examples: []string{"cf tls status example.com", "cf tls certificates example.com", "cf tls check www.example.com"},
		},
		"tls status": {
			Summary:  "Show TLS settings and certificate coverage for the zone apex.",
			Keywords: "encryption mode ssl strict minimum version always use https hsts",
			Usage:    []string{"cf tls status <zone> [--json]"},
			Options:  []helpOption{json},
			Notes:    []string{"Supply the zone name or ID. Use cf tls check for a specific hostname."},
			Details:  settings,
			Examples: []string{"cf tls status example.com", "cf tls status example.com --json"},
		},
		"tls certificates": {
			Summary:  "List edge certificate packs, hostnames, status and expiry.",
			Keywords: "ssl expiration wildcard universal advanced custom",
			Usage:    []string{"cf tls certificates <zone> [--json]"},
			Options:  []helpOption{json},
			Notes:    []string{"Supply the zone name or ID. Includes pending and inactive packs."},
			Details: `Shows the earliest certificate expiry reported within each pack. Requires
Zone Read and SSL and Certificates Read. Validation records are omitted.

Cloudflare documentation
https://developers.cloudflare.com/api/ssl/certificate-packs/methods/list/`,
			Examples: []string{"cf tls certificates example.com", "cf tls certificates example.com --json"},
		},
		"tls check": {
			Summary:  "Check a hostname against active edge certificate packs.",
			Keywords: "ssl expiry wildcard coverage subdomain",
			Usage:    []string{"cf tls check <hostname> [--zone <name|id>] [--json]"},
			Options: []helpOption{
				{Forms: []string{"--zone"}, Value: "<name|id>", Brief: "Select the enclosing zone.", Description: "Override CF_ZONE_ID or automatic selection of the most specific enclosing zone."},
				json,
			},
			Notes: []string{
				"A wildcard such as *.example.com matches exactly one label.",
				scope,
			},
			Details:  settings,
			Examples: []string{"cf tls check www.example.com", "cf tls check app.dev.example.com --zone example.com --json"},
		},
	}
}
