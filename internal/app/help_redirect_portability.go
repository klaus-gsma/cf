package app

func redirectPortabilityHelp() map[string]commandHelp {
	rule := helpOption{Forms: []string{"--rule"}, Value: "<selector>", Brief: "Select by rule ID, reference or exact name.", Description: "Select a rule by ID, reference or exact name. Repeat for more rules. Rules retain source order."}
	importRule := rule
	importRule.Brief = "Select by reference or exact name."
	importRule.Description = "Select an exported rule by reference or exact name. Repeat for more rules. Export files omit rule IDs."
	json := helpOption{Forms: []string{"--json"}, Description: "Print the result or preview as JSON."}
	dryRun := helpOption{Forms: []string{"--dry-run", "-n"}, Description: "Preview the proposed rules without writing."}
	const details = `Use explicit zone names or IDs. --rule may be repeated. The command checks
the full selection before writing, skips identical definitions and stops on
conflicts. Enabled state and query forwarding travel with each rule.

Across zones, recognized rules use the new zone for source hosts and
in-zone destination hosts. Paths, query values and external destinations
stay intact. Exclude custom expressions with --rule before changing zones.
Within the same zone, custom rules are restored as written.

Cloudflare appends each new rule after the existing ones. The first match
wins. A failed request can leave earlier additions in place. Check the
destination with cf redirect list, then preview the retry with --dry-run.
Source DNS records must already be proxied.

https://developers.cloudflare.com/rules/url-forwarding/single-redirects/create-api/
https://developers.cloudflare.com/ruleset-engine/rulesets-api/add-rule/`
	return map[string]commandHelp{
		"redirect export": {
			Summary:  "Export ordered Single Redirects as portable JSON.",
			Keywords: "backup file",
			Usage:    []string{"cf redirect export <zone> [--output <file>] [options]"},
			Notes:    []string{"Writes JSON to stdout by default. Use --output to save a file."},
			Options: []helpOption{
				{Forms: []string{"--output"}, Value: "<file>", Description: "Write a private JSON file, replacing it atomically."},
				rule,
				{Forms: []string{"--dry-run", "-n"}, Description: "Print the export to stdout without writing a file."},
				{Forms: []string{"--json"}, Description: "With --output, print a JSON summary after saving the file."},
			},
			Examples: []string{"cf redirect export example.com --output redirects.json", "cf redirect export example.com --rule 'Apex to www'"},
			Details: `The export includes the zone name and writable rule fields in evaluation
order. Rule IDs, timestamps and versions stay out of the file. Save the
JSON for cf redirect import. Keep backups private, as rules may include
internal hostnames or query values.`,
		},
		"redirect import": {
			Summary:  "Append missing rules from a redirect export.",
			Keywords: "restore file",
			Usage:    []string{"cf redirect import <zone> <file|-> [options]"},
			Notes:    []string{"Use - to read JSON from stdin. Preview changes with --dry-run."},
			Options:  []helpOption{importRule, dryRun, json},
			Examples: []string{"cf redirect import example.com redirects.json --dry-run", "cf redirect import example.net - --rule 'Apex to www' --dry-run --json"},
			Details:  "Read a JSON file from cf redirect export, up to 16 MiB.\n\n" + details,
		},
		"redirect copy": {
			Summary:  "Copy selected redirects to another zone.",
			Keywords: "clone transfer migrate",
			Usage:    []string{"cf redirect copy <from-zone> <to-zone> [options]"},
			Notes:    []string{"Omit --rule to copy all rules. Existing rules keep their order."},
			Options:  []helpOption{rule, dryRun, json},
			Examples: []string{"cf redirect copy example.com example.net --dry-run", "cf redirect copy example.com example.net --rule 'Apex to www' --dry-run --json"},
			Details:  details,
		},
	}
}
