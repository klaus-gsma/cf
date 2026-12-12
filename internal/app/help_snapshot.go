package app

func snapshotCommandHelp() map[string]commandHelp {
	const scope = `Reads DNS records, Single Redirects, TLS settings, zone settings and
Cache Rules. Requires read access to the zone and each of these products.
Each catalog setting requires a separate read. Unavailable settings are
listed and excluded from comparison. A failed section aborts the capture.
The snapshot contains configuration data, including DNS values and rule
expressions. Keep these files private. No changes are sent to Cloudflare.`
	const comparison = `Compare DNS records by owner and type, including duplicate records.
Compare rules in evaluation order. IDs, timestamps and rule references
are excluded. A minus marks the old value and a plus marks the new one.
The comparison reports differences without modifying either side.`
	asJSON := helpOption{Forms: []string{"--json"}, Description: "Print both inventories’ counts, changes and skipped settings as JSON."}
	return map[string]commandHelp{
		"snapshot": {
			Summary:  "Save a zone’s configuration and compare changes.",
			Usage:    []string{"cf snapshot <command> [arguments] [options]"},
			Notes:    []string{"Read DNS, Single Redirects, TLS, zone settings and Cache Rules."},
			Examples: []string{"cf snapshot create example.com", "cf snapshot diff example.com", "cf snapshot compare example.com example.net"},
			Details:  scope,
		},
		"snapshot create": {
			Summary:  "Save a private local baseline for a zone.",
			Keywords: "backup export save configuration dns tls settings redirects cache",
			Usage:    []string{"cf snapshot create <zone> [--output <path>] [--json]"},
			Notes:    []string{"Use a zone name or ID. The default baseline is replaced on success.", "Use --output to keep a separate copy. Snapshots can contain sensitive data."},
			Examples: []string{"cf snapshot create example.com", "cf snapshot create example.com --output before.json"},
			Options: []helpOption{
				{Forms: []string{"--output"}, Value: "<path>", Description: "Write the snapshot here instead of updating the default baseline."},
				{Forms: []string{"--json"}, Description: "Print the saved path, counts and unavailable settings as JSON."},
			},
			Details: scope + `

The default path is $XDG_STATE_HOME/cf/snapshots/<zone-id>.json, falling
back to ~/.local/state/cf/snapshots/<zone-id>.json. Files are saved atomically
with owner-only permissions. Previously captured settings must still be
readable to replace the default baseline. Use --output for a separate file.`,
		},
		"snapshot diff": {
			Summary:  "Compare a saved baseline with the current zone.",
			Keywords: "configuration changes drift compare baseline",
			Usage:    []string{"cf snapshot diff <zone> [--file <path>] [--json]"},
			Notes:    []string{"Reads the current zone and keeps the saved snapshot unchanged."},
			Examples: []string{"cf snapshot diff example.com", "cf snapshot diff example.com --file before.json --json"},
			Options: []helpOption{
				{Forms: []string{"--file"}, Value: "<path>", Description: "Read a saved snapshot for this zone instead of the default baseline."},
				asJSON,
			},
			Details: comparison + "\n\n" + scope,
		},
		"snapshot compare": {
			Summary:  "Compare two zones using their current configuration.",
			Keywords: "live zone differences configuration drift",
			Usage:    []string{"cf snapshot compare <zone> <other-zone> [--json]"},
			Notes:    []string{"Use two zone names or IDs. Both zones are read live. No snapshot is saved."},
			Examples: []string{"cf snapshot compare example.com example.net", "cf snapshot compare example.com example.net --json"},
			Options:  []helpOption{asJSON},
			Details: comparison + `

In-zone DNS names and recognized rule hosts are compared relative to
each zone. External targets, arbitrary expressions and text remain literal.

` + scope,
		},
	}
}
