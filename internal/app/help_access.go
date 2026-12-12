package app

import "strings"

func addAccessUsage(text, command string) string {
	lines := "  " + command + " access add --file <path|-> [--account <name|id>] [--dry-run] [--json]\n" +
		"  " + command + " access add <name> --hostname <host>... --allow-email <email>... [options]\n" +
		"  " + command + " access wizard [--account <name|id>] [--dry-run] [--json]\n" +
		"  " + command + " access list [--account <name|id>] [--json]\n" +
		"  " + command + " access get <app-name|id> [--account <name|id>] [--json]\n" +
		"  " + command + " access set <app-name|id> --file <path|-> [--account <name|id>] [--dry-run] [--json]\n" +
		"  " + command + " access delete <app-name|id> [--yes|-y] [--account <name|id>] [--dry-run] [--json]\n"
	return strings.Replace(text, "Usage:\n", "Usage:\n"+lines, 1)
}

func accessCommandHelp() map[string]commandHelp {
	readOptions := []helpOption{
		{Forms: []string{"--account", "--account-id"}, Value: "name|id", Description: "Select an account; otherwise use the saved default account or the only visible account."},
		{Forms: []string{"--json"}, Description: "Print structured results."},
	}
	writeOptions := append(append([]helpOption{}, readOptions...), helpOption{
		Forms: []string{"--dry-run", "-n"}, Description: "Read current resources and print the request plan without creating, changing, or deleting resources. New-policy IDs are symbolic in the plan.",
	})
	fileOptions := append(append([]helpOption{}, writeOptions...), helpOption{
		Forms: []string{"--file"}, Value: "path|-", Description: "Read one JSON application definition from a file, or use - to read stdin. Alternative to definition flags; the two forms cannot be mixed.",
	})
	definitionOptions := append(fileOptions,
		helpOption{Forms: []string{"--name"}, Value: "name", Description: "Application name. For add, an alternative to the positional name. For set, rename the application; omit to retain its current name."},
		helpOption{Forms: []string{"--hostname", "--host"}, Value: "host", Description: "Public hostname or hostname/path to protect. Repeat for multiple destinations. Required with flags."},
		helpOption{Forms: []string{"--allow-email"}, Value: "email", Description: "Email address allowed by the generated policy. Repeat to allow more addresses. Required with flags."},
		helpOption{Forms: []string{"--policy-name"}, Value: "name", Description: "Name of the generated Allow policy (default: Allow approved emails)."},
		helpOption{Forms: []string{"--session-duration"}, Value: "duration", Description: "Optional application session duration, for example 24h or 2h45m. Use hours for days."},
	)
	definition := "The JSON definition must describe a self_hosted application with public\n" +
		"destinations and at least one policy. Each destination uses type public and\n" +
		"a hostname or hostname/path in uri. The optional domain is the primary\n" +
		"hostname; when omitted, the first public destination supplies it.\n\n" +
		"Policy objects with name, decision, and include create new reusable Access\n" +
		"policies, then attach their returned IDs. To attach an existing reusable\n" +
		"policy unchanged, use {\"id\":\"<policy-id>\",\"precedence\":1}.\n\n" +
		"Optional session_duration values use ns, us (or µs), ms, s, m, or h.\n" +
		"Use 24h for one day. Durations are checked before any policy is created.\n\n" +
		"The credential needs Access: Apps and Policies Write for changes. Public\n" +
		"hostnames must belong to domains in the selected Cloudflare account.\n" +
		"Access is denied by default; the attached policies determine who may access.\n\n" +
		"Writes are not retried automatically. If a later request fails, the command\n" +
		"reports any new policy IDs so you can inspect and reuse them.\n\n" +
		"Cloudflare documentation:\n" +
		"  https://developers.cloudflare.com/cloudflare-one/access-controls/applications/http-apps/self-hosted-public-app/\n" +
		"  https://developers.cloudflare.com/cloudflare-one/access-controls/policies/policy-management/"
	return map[string]commandHelp{
		"access": {
			Summary: "Create and manage Cloudflare Access applications.",
			Usage:   []string{"cf access <add|wizard|list|get|set|delete> [arguments] [options]"},
			Details: "Manage account-scoped self-hosted applications and their public hostnames.\nUse JSON files, stdin, configuration flags, or the interactive wizard.",
		},
		"access add": {
			Summary: "Create a self-hosted Access application from JSON or flags.",
			Usage: []string{
				"cf access add --file <path|-> [--account <name|id>] [--dry-run] [--json]",
				"cf access add [<name>] --hostname <host>... --allow-email <email>... [options]",
			},
			Aliases: []string{"create"},
			Options: definitionOptions,
			Details: "An existing application with the same exact name is rejected before creation.\n" +
				"With flags, supply the application name positionally or with --name. Repeat\n" +
				"--hostname and --allow-email to build one multi-hostname application and\n" +
				"one Allow policy. JSON file input cannot be mixed with definition flags.\n\n" + definition,
			Examples: []string{
				"cf access add --file examples/access/portal-staging.json --account Example --dry-run",
				`cf access add "Portal staging" --hostname portal.staging.example.com --hostname api.staging.example.com --allow-email jamie@example.com --policy-name "Allow Jamie" --account Example --dry-run`,
				"cat examples/access/portal-staging.json | cf access add --file - --account Example",
			},
		},
		"access wizard": {
			Summary: "Create an Access application through interactive prompts.",
			Usage:   []string{"cf access wizard [--account <name|id>] [--dry-run] [--json]"},
			Options: writeOptions,
			Details: "Prompt for the application name, comma-separated hostnames and allowed\n" +
				"email addresses, policy name (default: Allow approved emails), and an\n" +
				"optional session duration. The wizard shows the complete application\n" +
				"scope and asks for confirmation before creating policies or the application.\n" +
				"With --dry-run it prints the plan without a write confirmation or changes.\n\n" + definition,
			Examples: []string{"cf access wizard --account Example", "cf access wizard --account Example --dry-run"},
		},
		"access list": {
			Summary:  "List Access applications in an account.",
			Usage:    []string{"cf access list [--account <name|id>] [--json]"},
			Aliases:  []string{"ls"},
			Options:  readOptions,
			Details:  "Show all visible Access applications in the selected account. Use the ID\nfor applications marked (unnamed).",
			Examples: []string{"cf access list --account Example", "cf access list --json"},
		},
		"access get": {
			Summary: "Inspect an Access application by exact name or ID.",
			Usage:   []string{"cf access get <app-name|id> [--account <name|id>] [--json]"},
			Aliases: []string{"show"},
			Options: readOptions,
			Details: "Exact names require a complete list with pagination totals.\n" +
				"If a name is ambiguous, use an ID to bypass name lookup.",
			Examples: []string{`cf access get "Portal staging" --account Example --json`},
		},
		"access set": {
			Summary: "Replace an Access application from complete JSON or flags.",
			Usage: []string{
				"cf access set <app-name|id> --file <path|-> [--account <name|id>] [--dry-run] [--json]",
				"cf access set <app-name|id> --hostname <host>... --allow-email <email>... [options]",
			},
			Aliases: []string{"update"},
			Options: definitionOptions,
			Details: "This is a full replacement: include every application setting and policy\n" +
				"attachment that you want to keep. Omitted settings may be cleared by\n" +
				"Cloudflare. With flags, the application name is retained unless --name\n" +
				"renames it. Supply --name if the application has no name.\n" +
				"Existing reusable policies are not edited by this command.\n\n" + definition,
			Examples: []string{`cf access set "Portal staging" --file examples/access/portal-staging.json --account Example --dry-run`},
		},
		"access delete": {
			Summary: "Delete a self-hosted Access application with public destinations after confirmation.",
			Usage:   []string{"cf access delete <app-name|id> [--yes|-y] [--account <name|id>] [--dry-run] [--json]"},
			Aliases: []string{"del", "rm", "remove"},
			Options: append(append([]helpOption{}, writeOptions...), helpOption{Forms: []string{"--yes", "-y"}, Description: "Skip the deletion confirmation prompt."}),
			Details: "Use an exact application name or ID. --dry-run previews deletion. Removing\n" +
				"the application removes its Access protection; reusable policies remain\n" +
				"available for other applications. The delete request is not retried.",
			Examples: []string{`cf access delete "Portal staging" --account Example --dry-run`},
		},
	}
}
