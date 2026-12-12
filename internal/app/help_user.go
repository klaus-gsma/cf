package app

func userCommandHelp() map[string]commandHelp {
	readOptions := []helpOption{
		{Forms: []string{"--account", "--account-id"}, Value: "<name|id>", Description: "Select an account. Defaults to CF_ACCOUNT_ID, the saved account, or the only visible account."},
		{Forms: []string{"--json"}, Description: "Print a structured report."},
		{Forms: []string{"--"}, Description: "End option parsing."},
	}
	writeOptions := append(append([]helpOption{}, readOptions...), helpOption{
		Forms: []string{"--dry-run", "-n"}, Description: "Read the current assignments and display proposed changes.",
	})
	copyOptions := append(append([]helpOption{}, writeOptions...), helpOption{
		Forms: []string{"--replace"}, Description: "Make the destination's direct policies and Cloudflare-managed group memberships match the source, removing destination extras.",
	})
	addOptions := append(append([]helpOption{}, writeOptions...),
		helpOption{Forms: []string{"--permission"}, Value: "<name|id>", Description: "Permission group to grant. Required and repeatable."},
		helpOption{Forms: []string{"--scope"}, Value: "account", Description: "Apply permissions across the selected account. Choose one scope form."},
		helpOption{Forms: []string{"--zone"}, Value: "<name|id>", Description: "Apply permissions to these zones in the selected account. Repeat for multiple zones."},
		helpOption{Forms: []string{"--resource-group"}, Value: "<id>", Description: "Apply permissions to existing IAM resource groups. Repeat for multiple resource groups."},
	)
	return map[string]commandHelp{
		"user": {
			Summary: "Inspect account members and manage their permission assignments.",
			Usage: []string{
				"cf user list [options]",
				"cf user get <email> [options]",
				"cf user compare <email> <email> [options]",
				"cf user create <email> --copy-permissions <src-email> [options]",
				"cf user copy-permissions <src-email> <dst-email> [options]",
				"cf user permissions <list|get|add> [options]",
			},
		},
		"user list": {
			Summary: "List the members in the selected Cloudflare account.",
			Usage:   []string{"cf user list [--account <name|id>] [--json]"},
			Options: readOptions,
			Details: "Shows email, membership status, 2FA status, and member ID. 2FA is Enabled or Disabled when Cloudflare returns a boolean value, and Unknown when the status is unavailable. JSON includes the API field at user.two_factor_authentication_enabled when provided.",
			Examples: []string{
				"cf user list --account Example",
				"cf user list --json",
			},
		},
		"user get": {
			Summary: "Inspect one member's policies and group memberships.",
			Usage:   []string{"cf user get <email> [--account <name|id>] [--json]"},
			Options: readOptions,
			Details: "Select a member by email in the selected account. The report includes direct policy assignments and policies inherited through groups, with their resource scopes.",
			Examples: []string{
				"cf user get existing@example.com",
				"cf user get existing@example.com --account Example --json",
			},
		},
		"user compare": {
			Summary: "Compare two members' policy and group assignments.",
			Usage:   []string{"cf user compare <email> <email> [--account <name|id>] [--json]"},
			Options: readOptions,
			Details: "Both members must belong to the selected account. Compare reports assignment differences and identifies direct and group-derived policies. The comparison covers the returned policies, their scopes, and group memberships.",
			Examples: []string{
				"cf user compare source@example.com destination@example.com",
				"cf user compare source@example.com destination@example.com --json",
			},
		},
		"user copy-permissions": {
			Summary: "Copy policy and group assignments between existing account members.",
			Usage:   []string{"cf user copy-permissions <src-email> <dst-email> [--replace] [--dry-run] [--account <name|id>] [--json]"},
			Options: copyOptions,
			Details: `Both members must already belong to the selected account. The default
adds the source's direct policies and Cloudflare-managed groups while preserving
the destination's additional assignments. --replace makes the destination's
direct policies and group memberships match the source and removes extras.

The command applies changes immediately unless --dry-run is supplied. Review
the dry-run report before using --replace. Policy and group updates use separate
requests, so a failure can leave some changes completed. Inspect the report and
current membership before retrying. SCIM-managed group memberships must be
changed through the identity provider.

Legacy role assignments can merge with legacy role assignments. A merge that
mixes legacy roles and permission policies requires migrating the legacy
assignments first because Cloudflare accepts one update format at a time.`,
			Examples: []string{
				"cf user copy-permissions source@example.com destination@example.com --dry-run",
				"cf user copy-permissions source@example.com destination@example.com",
				"cf user copy-permissions source@example.com destination@example.com --replace --dry-run --json",
			},
		},
		"user permissions": {
			Summary: "Find available permission groups and grant scoped permissions.",
			Usage: []string{
				"cf user permissions list [search] [options]",
				"cf user permissions get <name|id> [options]",
				"cf user permissions add <email> --permission <name|id>... (--scope account | --zone <name|id>... | --resource-group <id>...) [options]",
			},
			Details: "The permission catalog comes from Cloudflare's IAM Permission Groups API and includes the descriptions and supported scopes returned by Cloudflare.",
		},
		"user permissions list": {
			Summary: "List or search the available IAM permission groups.",
			Usage:   []string{"cf user permissions list [search] [--account <name|id>] [--json]"},
			Options: readOptions,
			Details: "Use the optional search text to find permissions by name or description. Results include permission-group IDs, descriptions, and supported scopes.",
			Examples: []string{
				"cf user permissions list",
				"cf user permissions list DNS",
			},
		},
		"user permissions get": {
			Summary: "Show a permission group's description and supported scopes.",
			Usage:   []string{"cf user permissions get <name|id> [--account <name|id>] [--json]"},
			Options: readOptions,
			Details: "Use a permission name or its IAM permission-group ID. Use the ID to resolve ambiguous names.",
			Examples: []string{
				"cf user permissions get <permission-group-id>",
			},
		},
		"user permissions add": {
			Summary: "Grant scoped permissions to an existing account member.",
			Usage:   []string{"cf user permissions add <email> --permission <name|id>... (--scope account | --zone <name|id>... | --resource-group <id>...) [--dry-run] [--account <name|id>] [--json]"},
			Options: addOptions,
			Details: `Choose permissions from the IAM catalog. Repeat --permission for multiple
permission groups. An explicit scope is required. Choose --scope account,
one or more --zone values, or one or more --resource-group IDs.

The command adds direct allow policies and preserves the member's existing
policies and group memberships. Changes apply immediately unless --dry-run
is supplied. Scopes must be compatible with the selected permissions.

Members with legacy role assignments need those assignments migrated to
permission policies before adding scoped permissions.

Cloudflare documentation:
  https://developers.cloudflare.com/fundamentals/manage-members/policies/
  https://developers.cloudflare.com/fundamentals/manage-members/scope/
  https://developers.cloudflare.com/fundamentals/api/reference/deprecations/#2026-07-21`,
			Examples: []string{
				"cf user permissions add member@example.com --permission <permission-group-id> --zone example.com --dry-run",
				"cf user permissions add member@example.com --permission <permission-group-id> --scope account --dry-run",
			},
		},
		"user create": {
			Summary: "Create an account membership with copied policies and groups.",
			Usage:   []string{"cf user create <email> --copy-permissions <src-email> [--account <name|id>] [--dry-run] [--skip-email] [--json]"},
			Options: []helpOption{
				{Forms: []string{"--copy-permissions"}, Value: "<src-email>", Description: "Required. Copy direct policies and Cloudflare-managed group memberships from this member in the selected account."},
				{Forms: []string{"--account", "--account-id"}, Value: "<name|id>", Description: "Select an account. Defaults to CF_ACCOUNT_ID, the saved account, or the only visible account."},
				{Forms: []string{"--dry-run", "-n"}, Description: "Read and display the proposed policies, scopes, groups, and invitation mode."},
				{Forms: []string{"--skip-email"}, Description: "Request immediate membership with status accepted. Requires an Enterprise account and an existing Cloudflare user."},
				{Forms: []string{"--json"}, Description: "Print a structured report."},
				{Forms: []string{"--"}, Description: "End option parsing."},
			},
			Details: `The default sends an email invitation with pending status. Email is the
only personal field required. Cloudflare manages each user's profile.

Copying preserves policy permissions, resource scopes, and allow or deny
access. The new member joins the source member's Cloudflare-managed groups
and inherits future changes to those groups' policies. SCIM-managed groups
require membership changes through the identity provider.

Creation and group assignment use separate requests. An error can leave a
created membership with some group assignments completed. Inspect the report
and current membership before retrying.

Cloudflare documentation:
  https://developers.cloudflare.com/fundamentals/manage-members/manage/
  https://developers.cloudflare.com/fundamentals/manage-members/user-groups/
  https://developers.cloudflare.com/api/resources/accounts/subresources/members/methods/create/`,
			Examples: []string{
				"cf user create new@example.com --copy-permissions existing@example.com --dry-run",
				"cf user create new@example.com --copy-permissions existing@example.com --account 'My Account'",
				"cf user create new@example.com --copy-permissions existing@example.com --skip-email --json",
			},
		},
	}
}
