package app

func tokenCommandHelp() map[string]commandHelp {
	readOptions := []helpOption{
		{Forms: []string{"--account", "--account-id"}, Value: "<name|id>", Description: "Select an account. Defaults to CF_ACCOUNT_ID, the saved account, or the only visible account."},
		{Forms: []string{"--json"}, Description: "Print structured results without token secrets."},
		{Forms: []string{"--"}, Description: "End option parsing."},
	}
	writeOptions := append(append([]helpOption{}, readOptions...), helpOption{
		Forms: []string{"--dry-run", "-n"}, Description: "Read current metadata and print the proposed request without creating, changing, or revoking a token or writing a secret file.",
	})
	secretOption := helpOption{Forms: []string{"--secret-file"}, Value: "<new-path>", Description: "Save the returned secret to a new owner-only file (0600). Required for creation and rotation unless --dry-run is supplied. Existing files and symlinks are refused."}
	createOptions := append(append([]helpOption{}, writeOptions...),
		helpOption{Forms: []string{"--permission"}, Value: "<name|id>", Description: "Account-token permission group to grant. Required and repeatable. Names must match exactly; use IDs to resolve ambiguous names."},
		helpOption{Forms: []string{"--scope"}, Value: "account", Description: "Grant the chosen permissions across the selected account. Choose exactly one scope form."},
		helpOption{Forms: []string{"--resources-file"}, Value: "<path>", Description: "Use an explicit token resources JSON object. Alternative to --scope account; the resource expressions are sent unchanged."},
		helpOption{Forms: []string{"--expires"}, Value: "<RFC3339>", Description: "Set the token expiry, for example 2027-01-01T00:00:00Z."},
		helpOption{Forms: []string{"--not-before"}, Value: "<RFC3339>", Description: "Set the earliest time the token may be used."},
		secretOption,
	)
	return map[string]commandHelp{
		"token": {
			Summary: "Create and manage account-owned API tokens.",
			Usage: []string{
				"cf token create <name> --permission <name|id>... (--scope account | --resources-file <path>) [options]",
				"cf token list [options]",
				"cf token get <token-id> [options]",
				"cf token revoke <token-id> [options]",
				"cf token rotate <token-id> [--secret-file <new-path>] [options]",
				"cf token verify [options]",
				"cf token permissions <list|get> [options]",
			},
			Details: "These commands manage account-owned tokens. Select permissions from the account-token catalogue. Token secrets are written only to the requested private file, never to text or JSON reports.",
		},
		"token create": {
			Summary: "Create an account-owned API token with an explicit permission scope.",
			Usage:   []string{"cf token create <name> --permission <name|id>... (--scope account | --resources-file <path>) [--secret-file <new-path>] [--expires <RFC3339>] [--not-before <RFC3339>] [--dry-run] [--account <name|id>] [--json]"},
			Options: createOptions,
			Details: `The configured credential needs Account API Tokens Write. Permissions are
resolved from the selected account's token permission catalogue, including its
selectability metadata. A visible duplicate token name is rejected before creation.

An explicit scope is required. --scope account grants the selected permissions
across that account. Access: Policies Write therefore covers all applicable
Access policies in the account, including creation and deletion.

--resources-file accepts a non-empty JSON object mapping resource expressions
to strings or nested string maps. The command checks the JSON shape and sends
the supplied expressions unchanged. Cloudflare determines their meaning and
whether the scope is allowed; this option does not establish support for an
individual Access-policy scope. No account-wide fallback is applied.

--dry-run performs read-only discovery and prints the proposed creation body.
It does not ask Cloudflare to validate or enforce that body. To create the token,
omit --dry-run and provide a new --secret-file path. The raw secret is saved once
with permissions 0600 and is excluded from reports. Token creation is never
retried automatically; inspect current tokens after an uncertain outcome.

Cloudflare documentation:
  https://developers.cloudflare.com/fundamentals/api/get-started/account-owned-tokens/
  https://developers.cloudflare.com/fundamentals/api/how-to/create-via-api/`,
			Examples: []string{
				`cf token create "Access Policy Sync" --account Example --permission "Access: Policies Write" --scope account --dry-run`,
				`cf token create "Access Policy Sync" --account Example --permission "Access: Policies Write" --scope account --secret-file "$HOME/.access-policy-sync.token"`,
			},
		},
		"token list": {
			Summary:  "List account-owned API tokens without exposing their secrets.",
			Usage:    []string{"cf token list [--include-expired] [--account <name|id>] [--json]"},
			Options:  append(append([]helpOption{}, readOptions...), helpOption{Forms: []string{"--include-expired"}, Description: "Include recently expired tokens returned by Cloudflare."}),
			Details:  "Fetch every page of visible account-owned tokens. Cloudflare may restrict visibility to the tokens created by the caller.",
			Examples: []string{"cf token list --account Example", "cf token list --include-expired --json"},
		},
		"token get": {
			Summary: "Inspect an account-owned token's metadata and policies.",
			Usage:   []string{"cf token get <token-id> [--account <name|id>] [--json]"},
			Options: readOptions,
			Details: "Supply the token ID from cf token list. Existing token secrets cannot be retrieved through this command.",
		},
		"token revoke": {
			Summary:  "Permanently revoke an account-owned API token.",
			Usage:    []string{"cf token revoke <token-id> [--dry-run] [--account <name|id>] [--json]"},
			Options:  writeOptions,
			Details:  "Supply an exact token ID. Without --dry-run, the command immediately deletes that token. The request is not retried automatically; inspect token status after an uncertain outcome.",
			Examples: []string{"cf token revoke <token-id> --account Example --dry-run"},
		},
		"token rotate": {
			Summary:  "Replace an account-owned token's secret and save the replacement.",
			Usage:    []string{"cf token rotate <token-id> [--secret-file <new-path>] [--dry-run] [--account <name|id>] [--json]"},
			Options:  append(append([]helpOption{}, writeOptions...), secretOption),
			Details:  "Without --dry-run, rotation changes the token secret immediately and requires a new --secret-file path. The replacement is saved with permissions 0600, never included in reports, and does not overwrite the old secret file. Rotation is never retried automatically. The report identifies the token by ID and name when available. Use cf token get <token-id> for current metadata.",
			Examples: []string{"cf token rotate <token-id> --account Example --dry-run", `cf token rotate <token-id> --account Example --secret-file "$HOME/.access-policy-sync-new.token"`},
		},
		"token verify": {
			Summary: "Check the validity of an account-owned token.",
			Usage:   []string{"cf token verify [--account <name|id>] [--token-file <path>] [--json]"},
			Options: append(append([]helpOption{}, readOptions...), helpOption{Forms: []string{"--token-file"}, Value: "<path>", Description: "Verify the secret in a private regular file. Requires a 32-character account ID from --account or CF_ACCOUNT_ID; account names are not accepted with this option."}),
			Details: `Uses GET /accounts/{account_id}/tokens/verify with the configured bearer
token, or the secret supplied through --token-file. File-based verification does
not require a configured API credential and does not change saved credentials.
The file must be private and contain one token secret. Disabled and expired
tokens fail verification. A successful status check does not prove access to a
particular policy or prove read/write isolation.`,
			Examples: []string{`cf token verify --account <account-id> --token-file "$HOME/.access-policy-sync.token"`},
		},
		"token permissions": {
			Summary: "Discover permissions available for account-owned tokens.",
			Usage: []string{
				"cf token permissions list [search] [--account <name|id>] [--json]",
				"cf token permissions get <name|id> [--account <name|id>] [--json]",
			},
			Details: "Uses /accounts/{account_id}/tokens/permission_groups. This catalogue is separate from the account-member IAM permissions shown by cf user permissions. Availability and selectability do not establish enforcement of a supplied resource expression.",
		},
		"token permissions list": {
			Summary:  "List or search account-token permissions and supported scopes.",
			Usage:    []string{"cf token permissions list [search] [--account <name|id>] [--json]"},
			Options:  readOptions,
			Details:  "Show the permission IDs, names, scopes, and selectability returned by Cloudflare. Search the catalogue with optional text. Requires Account API Tokens Read or Account API Tokens Write.",
			Examples: []string{`cf token permissions list "Access" --account Example`},
		},
		"token permissions get": {
			Summary:  "Inspect one account-token permission by exact name or ID.",
			Usage:    []string{"cf token permissions get <name|id> [--account <name|id>] [--json]"},
			Options:  readOptions,
			Details:  "Use an exact name or permission-group ID from cf token permissions list. An ambiguous name requires an ID. Cloudflare's is_selectable field describes whether the caller may select the permission; token creation performs the authoritative permission check.",
			Examples: []string{`cf token permissions get "Individual Access Policy Admin" --account Example --json`, `cf token permissions get "Access: Policies Write" --account Example`},
		},
	}
}
