package app

import "strings"

// These topics describe the flags accepted by the focused client, rather than
// the separate Cloudflare CLI. Keep gateway assignments aligned with aigSettings.
func aigR2CommandHelp() map[string]commandHelp {
	common := []helpOption{
		{Forms: []string{"--account", "--account-id"}, Value: "<name|id>", Description: "Cloudflare account; defaults to CF_ACCOUNT_ID or the only visible account."},
		{Forms: []string{"--json"}, Description: "Print the API result as JSON without its envelope or explanatory text."},
	}
	options := func(extra ...helpOption) []helpOption {
		return append(append([]helpOption{}, common...), extra...)
	}
	const readDetails = "Requires AI Gateway Read or Write permission. Account names are resolved through the Cloudflare API.\nValue options accept --option value or --option=value. Use -- to end option parsing."
	const writeDetails = "Requires AI Gateway Write (Edit in the dashboard). Account names are resolved through the Cloudflare API.\nValue options accept --option value or --option=value. Use -- to end option parsing."
	const gatewayID = "Gateway IDs contain 1-64 lowercase letters, digits, or underscores, separated by single hyphens."
	const fields = `Gateway settings (field=value; quote assignments containing spaces or JSON):
  authentication                     true|false: require gateway authentication
  byok_only                          true|false: require provider credentials
  cache_invalidate_on_update         true|false: invalidate cache after updates
  collect_logs                       true|false: collect request logs
  logpush                            true|false: enable Logpush
  zdr                                true|false: zero data retention
  cache_ttl                          non-negative integer or null: cache lifetime
  rate_limiting_interval             non-negative integer or null: rate limit window
  rate_limiting_limit                non-negative integer or null: request limit
  rate_limiting_technique            fixed|sliding|null
  workers_ai_billing_mode            postpaid|unified
  retry_backoff                      constant|linear|exponential|null
  retry_delay                        0-60000 milliseconds or null
  retry_max_attempts                 1-5 or null
  log_management                     10000-10000000 or null
  log_management_strategy            STOP_INSERTING|DELETE_OLDEST|null
  logpush_public_key                 text or null
  store_id                           text or null
Each field may be assigned once. Null is accepted only for fields marked nullable.`
	const gatewayDocs = "Cloudflare documentation:\n  https://developers.cloudflare.com/ai-gateway/configuration/manage-gateway/"
	topics := map[string]commandHelp{
		"aig": {
			Summary: "Manage AI Gateways and account-wide billing credits.",
			Usage:   []string{"cf aig <command> [options]"},
			Details: "Gateway commands manage configuration; billing credits are shared across all gateways in the account. With no command, aig prints help.",
		},
		"aig list": {
			Summary: "List one page of AI Gateways.",
			Usage:   []string{"cf aig list [options]"}, Aliases: []string{"ls"},
			Options: options(
				helpOption{Forms: []string{"--search"}, Value: "<text>", Description: "Filter gateways using the API search parameter."},
				helpOption{Forms: []string{"--page"}, Value: "<number>", Description: "Page number, 1-2147483647 (default: 1)."},
				helpOption{Forms: []string{"--per-page"}, Value: "<1-100>", Description: "Gateways per page (default: 20)."},
			),
			Details:  "Results are JSON. Listing does not automatically fetch subsequent pages.\n" + readDetails,
			Examples: []string{"cf aig list --search production --page 1 --per-page 100"},
		},
		"aig get": {
			Summary: "Read one gateway's configuration.",
			Usage:   []string{"cf aig get <gateway-id> [options]"}, Aliases: []string{"show"},
			Options: options(), Details: gatewayID + "\n" + readDetails,
			Examples: []string{"cf aig get my-gateway --json"},
		},
		"aig create": {
			Summary: "Create an AI Gateway with optional setting assignments.",
			Usage:   []string{"cf aig create <gateway-id> [field=value]... [options]"}, Aliases: []string{"add"},
			Options:  options(),
			Details:  gatewayID + "\n\n" + fields + "\n\nDefaults: collect_logs=true, cache_ttl=0, cache_invalidate_on_update=false,\nrate_limiting_interval=0, rate_limiting_limit=0. Other fields use API defaults.\n\n" + writeDetails + "\n\n" + gatewayDocs,
			Examples: []string{"cf aig create my-gateway workers_ai_billing_mode=unified", "cf aig create production authentication=true cache_ttl=300"},
		},
		"aig update": {
			Summary: "Update selected gateway settings while preserving the others.",
			Usage:   []string{"cf aig update <gateway-id> <field=value>... [options]"}, Aliases: []string{"set"},
			Options: options(),
			Details: gatewayID + "\nAt least one assignment is required. Reads the current configuration before PUT,\npreserving every documented writable setting not explicitly changed.\n\n" + fields + `

Additional update-only fields:
  log_classification                 true|false
  dlp                                JSON object
  guardrails, spend_limits, stripe    JSON object or null
  otel                               JSON array or null
Cloudflare validates the nested JSON schema of advanced fields.

` + writeDetails + "\n\n" + gatewayDocs,
			Examples: []string{"cf aig update my-gateway collect_logs=false cache_ttl=300", "cf aig update my-gateway 'guardrails={\"prompt\":{\"P1\":\"BLOCK\"}}'"},
		},
		"aig delete": {
			Summary: "Permanently delete a gateway and its logs.",
			Usage:   []string{"cf aig delete <gateway-id> [options]"}, Aliases: []string{"del", "rm"},
			Options:  options(helpOption{Forms: []string{"--yes", "-y", "--force", "-f"}, Description: "Skip the deletion confirmation."}),
			Details:  "Prompts before deletion unless a confirmation flag is supplied.\n" + gatewayID + "\n" + writeDetails,
			Examples: []string{"cf aig delete my-gateway", "cf aig delete my-gateway --yes"},
		},
		"aig url": {
			Summary: "Get the gateway endpoint URL for a provider.",
			Usage:   []string{"cf aig url <gateway-id> <provider> [options]"},
			Options: options(), Details: "Provider is a non-empty name such as openai. Prints a URL by default; --json prints a JSON string.\n" + gatewayID + "\n" + readDetails,
			Examples: []string{"cf aig url my-gateway openai"},
		},
		"aig billing": {
			Summary: "Manage the account's shared AI Gateway credits and billing history.",
			Usage:   []string{"cf aig billing [command] [options]"}, Options: options(),
			Details:  "With no billing command, displays the credit balance. The billing commands also work directly under cf aig.\n" + readDetails,
			Examples: []string{"cf aig billing", "cf aig billing invoices --type manual"},
		},
		"aig balance": {
			Summary: "Read the account's AI Gateway credit balance.",
			Usage:   []string{"cf aig balance [options]"}, Aliases: []string{"credits"},
			Options: options(), Details: "Credits belong to the account and are shared across its gateways. The JSON result preserves the API's units.\n" + readDetails,
			Examples: []string{"cf aig balance --account 'My Account'"},
		},
		"aig topup": {
			Summary: "Purchase AI Gateway credits in USD using a saved payment card.",
			Usage:   []string{"cf aig topup <dollars> [options]"},
			Options: options(
				helpOption{Forms: []string{"--payment-method"}, Value: "<id>", Description: "Use this saved payment method instead of the account default."},
				helpOption{Forms: []string{"--yes", "-y"}, Description: "Skip the balance/card preview lookups and confirmation, and submit the payment."},
			),
			Details: `Amount is decimal USD with up to two decimal places; 10, 10.0, and 10.00 all
send exactly 1000 cents. Minimum: $10.00. Cloudflare adds a 5% credit-purchase fee.
The normal flow shows the account, current balance in USD, card, and amount,
then asks "Are you sure? [y/N]". Only y or yes proceeds. Unavailable balance,
card details, or confirmation input stops the command before payment.
--json still prompts, with the preview and prompt on stderr. Explicit
--payment-method previews additionally require Billing Read or Write permission.

Payment requests are never automatically retried. An initiated payment does
not mean credits have arrived. Check the returned payment_intent_id with
cf aig topup-status; complete any required authentication in the dashboard.
If the response is lost, check billing before submitting another payment.
Ordinary output omits payment client secrets; --json may include one.

` + writeDetails + "\n\nCloudflare documentation:\n  https://developers.cloudflare.com/ai-gateway/features/unified-billing/",
			Examples: []string{"cf aig topup 10.00", "cf aig topup 10.00 --payment-method pm_example --yes"},
		},
		"aig topup-status": {
			Summary: "Check a previously initiated credit purchase.",
			Usage:   []string{"cf aig topup-status <payment-intent-id> [options]"},
			Options: options(), Details: "Use the payment_intent_id returned by topup. Sends a status lookup, not another credit purchase.\nThe result is JSON. Complete any required payment authentication in the Cloudflare dashboard.\n" + readDetails,
			Examples: []string{"cf aig topup-status in_123"},
		},
		"aig topup-limits": {
			Summary: "Read the account-specific credit purchase limits.",
			Usage:   []string{"cf aig topup-limits [options]"},
			Options: options(), Details: "Returns Cloudflare's current minimum and maximum in the API's original units.\n" + readDetails,
			Examples: []string{"cf aig topup-limits"},
		},
		"aig invoices": {
			Summary:  "Read AI Gateway credit invoice history.",
			Usage:    []string{"cf aig invoices [options]"},
			Options:  options(helpOption{Forms: []string{"--type"}, Value: "<all|auto|manual>", Description: "Filter invoice type (default: all)."}),
			Details:  "Returns the API's JSON history, preserving amount units and pagination metadata.\n" + readDetails,
			Examples: []string{"cf aig invoices --type manual --json"},
		},
		"aig invoice-preview": {
			Summary: "Read the upcoming AI Gateway invoice preview.",
			Usage:   []string{"cf aig invoice-preview [options]"},
			Options: options(), Details: "Returns the JSON preview without changing billing. Amounts retain their API units.\n" + readDetails,
			Examples: []string{"cf aig invoice-preview"},
		},
		"aig usage": {
			Summary: "Read AI Gateway billing usage for a time range.",
			Usage:   []string{"cf aig usage [options]"},
			Options: options(
				helpOption{Forms: []string{"--group"}, Value: "<day|hour>", Description: "Usage grouping window (default: day)."},
				helpOption{Forms: []string{"--start"}, Value: "<time>", Description: "Start time as RFC3339 or non-negative Unix milliseconds."},
				helpOption{Forms: []string{"--end"}, Value: "<time>", Description: "End time as RFC3339 or non-negative Unix milliseconds; must follow --start when both are supplied."},
			),
			Details:  "With neither time flag, covers the last seven days (168 hours), ending now.\nWhen either time flag is supplied, sends only the explicitly provided bounds.\nReturns JSON in the API's original units.\n" + readDetails,
			Examples: []string{"cf aig usage", "cf aig usage --group hour --start 2026-09-01T00:00:00Z --end 2026-09-02T00:00:00Z"},
		},
		"aig auto-topup": {
			Summary:  "Read the automatic credit top-up configuration.",
			Usage:    []string{"cf aig auto-topup [options]"},
			Options:  options(),
			Details:  "This command only reads configuration. Cloudflare restricts configuration writes to dashboard sessions.\nTo change it, open AI Gateway > Credits Available > Manage in the Cloudflare dashboard.\n" + readDetails,
			Examples: []string{"cf aig auto-topup --json"},
		},
	}
	// Billing commands have identical options and semantics at either depth.
	for _, action := range []string{"balance", "topup", "topup-status", "topup-limits", "invoices", "invoice-preview", "usage", "auto-topup"} {
		topic := topics["aig "+action]
		topic.Usage = append([]string(nil), topic.Usage...)
		topic.Examples = append([]string(nil), topic.Examples...)
		for i, usage := range topic.Usage {
			topic.Usage[i] = strings.Replace(usage, "cf aig "+action, "cf aig billing "+action, 1)
		}
		for i, example := range topic.Examples {
			topic.Examples[i] = strings.Replace(example, "cf aig "+action, "cf aig billing "+action, 1)
		}
		topics["aig billing "+action] = topic
	}
	for path, topic := range r2CommandHelp() {
		topics[path] = topic
	}
	return topics
}
