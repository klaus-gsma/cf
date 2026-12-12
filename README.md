# cf

`cf` is a Go command-line client for Cloudflare. It provides focused commands
for DNS, zone settings, Rules Lists, Cache Rules, WAF managed rules, WordPress caching, Workers KV,
account members and API tokens, user profiles, dashboard navigation, AI Gateway and its billing, and R2, plus a generic client for every
Cloudflare REST API endpoint below `https://api.cloudflare.com/client/v4`.

The examples use a fictional account named `Example`. Substitute your own
account, hostnames and email addresses before running the commands.

## Build and configuration

Go 1.24 or newer is required to build the executable:

```bash
./scripts/build
```

When changing the source, review and stage the intended changes, including new
files, before running `./scripts/check` and `./scripts/build`. Both commands use
the staged snapshot; unstaged edits are not included when changes are staged.

The build is written to `./cf`. To check which binary your shell runs, use
`cf version` or `cf --version`. Both work offline without configuration.

```bash
cf version -v
./cf version --json
```

The detailed view shows the resolved executable path, revision, build ID,
runtime and a digest of the embedded shell definitions and API catalog.
Repository builds embed the staged Git tree as `cf-git-tree-<tree-id>`.
A staged build shows a commit only when its tree matches HEAD at build time.

Use `-v` or `--verbose` before or after a command to see its name, HTTP
statuses, request count and elapsed time on stderr. For example,
`cf -v redirect list example.com --json` keeps stdout valid JSON. These
diagnostics omit URLs, headers and payloads. As before, `cf dns get -v`
also labels CNAME resolution sources in its human-readable output.

Create an owner-readable-only `.env` beside the executable and add a scoped
API token.

```bash
install -m 600 .env.example .env
./cf auth verify
```

Protect an existing dotenv file with `chmod 600 .env`. When `CF_CONFIG_FILE`
points to a managed secret mount or another credential file, apply equivalent
access controls so only the intended user can read it.

`CF_API_TOKEN` and the standard `CLOUDFLARE_API_TOKEN` alias are supported. For
legacy Global API Key authentication, set both `CF_API_KEY` and `CF_API_EMAIL`,
or their `CLOUDFLARE_API_KEY` and `CLOUDFLARE_EMAIL` aliases. A configured API
token takes precedence. Every variable present in the process environment,
including one explicitly set to an empty value, takes precedence over the
dotenv file.

Set `CF_CONFIG_FILE` to load another dotenv file. The parser accepts ordinary
assignments and `export` prefixes, but deliberately does not execute shell code.
Because the default `.env` is resolved beside the executable, a copied `cf`
remains self-contained when its configuration is copied with it.

The executable embeds Bash, Zsh, and Fish completion definitions, detailed
help, and the API completion catalog. It therefore remains fully usable when
copied without the repository. `CF_COMPLETION_ASSET_DIR` can override the
embedded completion definition and `cf-api.tsv` for local development. A
completion definition is shell code, so point this override only to a trusted
directory. Set it to an empty value in the process environment to force the
embedded assets even if the dotenv file contains an override.

Runtime HTTP uses Go's standard library and does not require `curl`, `split`,
or Bash. File and stdin request bodies, multipart file parts, KV file values,
and `api --output` downloads use bounded-memory streaming. The optional
`api --jq` transformation invokes `jq`. External CNAME resolution uses `dig`,
`host`, or `getent` when available. These helpers and platform browser openers
receive a sanitized environment without exported Cloudflare or R2/AWS
credential families.

The API layer follows Cloudflare's v4 authentication and response-envelope
conventions. Cache Rules use the `http_request_cache_settings` phase and
`set_cache_settings` action, while DNS records and Workers KV operations use
their documented REST resources:

- [Cloudflare API fundamentals](https://developers.cloudflare.com/fundamentals/api/)
- [Create Cache Rules with the API](https://developers.cloudflare.com/cache/how-to/cache-rules/create-api/)
- [Manage DNS records](https://developers.cloudflare.com/dns/manage-dns-records/)
- [Workers KV REST API](https://developers.cloudflare.com/api/resources/kv/)

## Account selection and core commands

Persist the default account used by account-scoped commands:

```bash
cf use "My Cloudflare Account"
cf use
cf use --clear
```

You can show or clear the selection and save a 32-character account ID without
API credentials. Selecting a name requires credentials for `GET /accounts`.
`cf use` updates `CF_ACCOUNT_ID` in the configured
dotenv file while preserving unrelated settings. An explicitly exported
`CF_ACCOUNT_ID` takes precedence over the saved selection.

The generic API client accepts an API path or method plus path. Credentials are
sent only to Cloudflare's fixed API origin; unrelated absolute URLs are
rejected to prevent credential leakage:

```bash
cf api /zones --query name=example.com --result
cf api PATCH /zones/{zone_id}/settings/always_use_https \
  --zone example.com --data '{"value":"on"}'
cf api /accounts/{account_id}/workers/scripts \
  --account "My Cloudflare Account" --paginate
```

`{account_id}` and `{zone_id}` placeholders are resolved from explicit IDs,
names, or configured defaults. Use `--account` to scope a zone lookup even
when the path only contains `{zone_id}`. Explicit scope flags must be nonempty
and apply to a placeholder in the endpoint. When resolving both an account
and a zone ID, the CLI checks zone ownership before sending the request.
A dry run with two explicit IDs previews the path offline without that check.

The client supports JSON and binary bodies,
multipart forms, pagination, bounded retries, raw downloads, and result-only or
`jq` output. Valid JSON is pretty-printed when written directly to a terminal;
pipes, redirections, and `--output` preserve the original response bytes.
`--retry` and `CF_API_RETRIES` accept at most 20 retries. Retry delays are
cancellable and capped at Cloudflare's five-minute global rate-limit window;
response headers must arrive within 30 seconds, while response bodies remain
streamable under the command context.

For a GET that returns a result array, `--paginate` follows cursors or page
numbers, including responses that supply `total_count` without `total_pages`.
An empty listing prints `[]`. Repeated cursors, inconsistent totals and the
`--max-pages` limit cause an error without publishing a partial array.

Focused command families include:

```bash
cf dns get www.example.com A
cf dns get https://www.example.com/ A
cf settings audit cloudflare-baseline.json --fail-on-findings
cf list items add trusted_networks 192.0.2.0/24 --comment 'London office'
cf cache rules list --zone example.com
cf cache wordpress plan www.example.com --zone example.com
cf kv namespaces
```

`dns get` accepts a hostname or a URL. For URLs, only the hostname is used
for zone inference and DNS record filtering. Record types are case-insensitive.
Omit the type to list all types at that name. Empty names and empty types are
rejected. To override `CF_ZONE_ID`, pass `--zone <name-or-id>` or
`--zone=<name-or-id>` once.

## Check one domain or an account

```bash
cf doctor example.com
cf doctor example.com --dns --redirects
cf doctor example.com --mail --selector selector1 --json
cf doctor --all-zones --warnings-only
```

By default, `doctor` checks DNS, TLS, redirects and mail. Combine `--dns`,
`--tls`, `--redirects` and `--mail` for a smaller report. DNS checks use
`dig` and your system resolver. Nameserver visibility alone cannot verify
registrar delegation. The TLS and redirect sections inspect configuration
without contacting the website.

The report keeps successful results if a check fails. Warnings alone exit
successfully. Incomplete results exit with status 3. Use `--account` with
`--all-zones` to select an account explicitly.

## Zone snapshots

Save a private baseline, check what changed since then, or compare two
zones directly. These commands only read from Cloudflare.

```bash
cf snapshot create example.com
cf snapshot diff example.com
cf snapshot compare example.com example.net
cf snapshot create example.com --output before.json
cf snapshot diff example.com --file before.json --json
```

`create` saves or replaces the zone’s baseline at
`${XDG_STATE_HOME:-$HOME/.local/state}/cf/snapshots/<zone-id>.json`.
Use `--output` for a separate file. Snapshots can include private DNS
values, comments and rule expressions. Files are written atomically with
owner-only permissions. Keep them out of version control.

`diff` reads the saved file and the current zone. `compare` reads both
zones live and leaves baselines untouched. Comparisons include DNS records
(including multiple values, priorities, TTL, proxy state and metadata),
ordered Single Redirects, TLS settings, other zone settings and Cache Rules.
When comparing zones, in-zone DNS names and recognized rule hosts are
relative to each zone. Free-form expressions and external targets stay
literal. Rule order matters. Rule IDs, references and timestamps are ignored.

Allow read access to each product. The CLI uses separate requests for
[individual zone settings](https://developers.cloudflare.com/fundamentals/api/reference/deprecations/).
Unavailable settings are listed and skipped in comparisons. A failed
section stops the capture. A default baseline is kept if previously
captured settings become unreadable. Use `--json` for capture summaries
or structured differences, including any gaps in coverage.

## Finding a command

Run `cf --help` for an overview grouped by task. If you know what you want
to do but don't know the command name, search by task or flag.

```bash
cf help search "delete mx"
cf help search clear cache
cf help search --priority
```

Search returns up to eight matches. A flag unique to one command takes you
straight to its description. You can also go directly to a command or option.

| To see | Run |
| --- | --- |
| DNS commands and common examples | `cf dns --help` |
| Arguments, examples and all options for a command | `cf dns delete --help` |
| One option and a matching example when available | `cf help dns delete --priority` |
| All forms, defaults, caveats and examples | `cf dns delete --help=full` |
| A complete group reference | `cf help --all dns` |
| The index of every command | `cf help --all` |
| Credentials, configuration and environment variables | `cf help config` |

`cf help dns delete`, `cf --help dns delete` and `cf dns delete -h` show the
same guide. Aliases resolve to their canonical commands. Help and search run
locally without credentials, a valid configuration file or network access.
Piped output is plain text. Set `NO_COLOR=1` to disable terminal styling.
Use `--comment=--help` for a literal comment. The `--` delimiter ends help
scanning.

The hierarchy and task search follow Cloudflare's [CLI discovery guidance](https://developers.cloudflare.com/cf/get-started/resources/)
using this client's own command names and options.

The generic endpoint catalog is sourced from
Cloudflare's [API reference](https://developers.cloudflare.com/api/) and
[OpenAPI schema](https://github.com/cloudflare/api-schemas).

## AI Gateway and billing

Use `aig` to manage gateways and their shared account credit balance:

```bash
cf aig list
cf aig get my-gateway
cf aig create my-gateway workers_ai_billing_mode=unified
cf aig update my-gateway collect_logs=false cache_ttl=300
cf aig url my-gateway openai
cf aig delete my-gateway --yes

cf aig balance
cf aig topup                       # Open the account's AI Gateway credits page
cf aig topup-status in_123         # Check an existing payment intent
cf aig topup-limits
cf aig invoices --type manual
cf aig invoice-preview
cf aig usage                      # Last seven days, grouped by day
cf aig usage --group day --start 2026-09-01T00:00:00Z --end 2026-10-01T00:00:00Z
cf aig auto-topup
```

All commands accept `--account <name|id>` and `--json`. The billing commands also work
under `cf aig billing`, which defaults to `balance`.

Credit purchases require a Cloudflare dashboard session. Run `cf aig topup`
to open the selected account's AI Gateway credits page in your default browser.
You can open it without API credentials by passing `--account <account-id>`,
setting `CF_ACCOUNT_ID`, or saving the ID with `cf use <account-id>`. Account
names and automatic account discovery still require API credentials.

Select **Top-up credits**, enter the amount, then select
**Confirm and pay**. Cloudflare adds a 5% fee to the credit amount. [Cloudflare Unified Billing](https://developers.cloudflare.com/ai-gateway/features/unified-billing/#load-credits)

The CLI prints instructions to stderr and exits nonzero because payment still
requires confirmation in the dashboard. If the browser cannot open, follow the
printed link. With `--json`, stdout stays empty.
`--yes`, `-y`, and `--payment-method <id>` are accepted for compatibility.

Gateway creation defaults to collecting logs, with caching and rate limiting
set to zero. `update` reads the existing gateway before sending a PUT, preserving
its other documented writable settings. `delete` removes the gateway and its
logs and prompts unless `--yes` or `--force` is supplied. `list` returns one
page, with `--page` and `--per-page` controls (up to 100 gateways per page).
Billing history retains the API's units and pagination metadata. With neither
`--start` nor `--end`, `usage` defaults to the last seven days (168 hours) ending
now, grouped by day. Explicit time flags retain their supplied bounds and
accept RFC3339 timestamps or Unix milliseconds.

`auto-topup` displays the current configuration. Cloudflare restricts changes
to automatic top-ups to dashboard sessions, so configure those under
**AI Gateway > Credits Available > Manage**. Gateway changes require AI Gateway
Write (Edit in the dashboard). See `cf aig update --help=full` for writable settings.

This implementation follows Cloudflare's official guidance for
[gateway management](https://developers.cloudflare.com/ai-gateway/configuration/manage-gateway/),
[Unified Billing](https://developers.cloudflare.com/ai-gateway/features/unified-billing/),
[credit balances](https://developers.cloudflare.com/api/resources/ai_gateway/subresources/billing/methods/credit_balance/),
[usage history time ranges](https://developers.cloudflare.com/api/resources/ai_gateway/subresources/billing/methods/usage_history/),
[manual top-up session requirements](https://developers.cloudflare.com/api/resources/ai_gateway/subresources/billing/subresources/topup/methods/create/),
and [automatic top-up restrictions](https://developers.cloudflare.com/api/resources/ai_gateway/subresources/billing/subresources/topup/subresources/config/methods/create/).

## WAF managed rules across an account

Inspect or deploy a managed ruleset across all accessible zones in the selected account,
with repeatable `--exclude` flags for zones to omit:

```bash
cf waf managed get efb7b8c949ac4650a09736fc376e9aee --account Example
cf waf managed get cloudflare --account "My Account" \
  --exclude staging.example.com --exclude legacy.example.net --json

cf waf managed add cloudflare --account "My Account" \
  --exclude staging.example.com --exclude legacy.example.net --dry-run

cf waf managed add cloudflare --account "My Account" \
  --exclude staging.example.com --exclude legacy.example.net

cf waf managed add cloudflare --rule RULE_ID --rule ANOTHER_RULE_ID
cf waf managed add owasp --exclude free-plan.example.com --yes --json
```

Use `cloudflare`, `owasp`, or a managed ruleset ID. `--account-id` is an alias
for `--account`. Without `--account`, the
command uses the saved account, `CF_ACCOUNT_ID`, or the only visible account.
Exclusions accept exact zone names (case-insensitive, with an optional trailing
dot) or zone IDs. Repeat the flag for each zone; globs and comma-separated
lists are not supported. An unmatched exclusion stops the command before any
WAF requests. Excluded zones receive no WAF requests from this command; exclusion
leaves their existing zone and account configurations untouched.

`managed get` reads the managed-rules entry point for each selected zone and
reports `enabled`, `disabled`, `not_deployed`, `excluded`, or `error`. An enabled
status describes the zone's execute rule; the reported scope and overrides,
plus skip rules, determine which requests and individual rules it applies to.
This report does not evaluate account-level deployments. `not_deployed` means
no matching zone deployment was found, without assessing plan eligibility.
Get never prompts or writes, and does not accept `--rule`, `--dry-run`, or
`--yes`. It reports per-zone errors while continuing to inspect the remaining
zones, then returns a nonzero exit status if any zone failed.

`managed add` checks every selected zone and previews the changes before asking
**Are you sure? [y/N]**. Any preflight failure blocks all writes. `--dry-run`
fetches and previews without writing; `--yes` skips only confirmation. Apply
results are reported per zone, with a nonzero exit status if any apply fails;
successful changes to earlier zones are not rolled back. `--json` emits
structured results and sends the confirmation prompt to stderr.

Without `--rule`, new deployments use Cloudflare's default configuration,
including rules that Cloudflare leaves disabled by default. Repeat `--rule`
to enable particular managed rule IDs. A new deployment with `--rule` enables
only the selected rules and disables the others. Existing deployments retain
their scope, actions, other overrides, and skip exceptions; already enabled
deployments are unchanged when no `--rule` is supplied. Existing scopes and
skip exceptions can limit where enabled rules take effect. Account-level
deployments are unchanged.

OWASP uses aggregate scoring and a final threshold rule. Deploy the complete
`owasp` ruleset first, then use `--rule` to adjust its existing deployment.
Creating a selected-rules-only OWASP deployment fails preflight.

Use **Zone Read** across all intended zones, plus **Zone WAF Read** for get or
**Zone WAF Edit** for add. Account-name lookup also needs **Account Read**.
`--rule` also reads the managed
ruleset definition at account scope and needs **Account WAF Read** or
**Account Rulesets Read** (the corresponding Write permission also works).
Whole-ruleset deployments do not need this additional account permission.
The Cloudflare Managed and
OWASP rulesets require Pro, Business, or Enterprise zones. Exclude Free zones
or choose a ruleset their plans support. See `cf help --all waf` for full syntax.

These commands follow Cloudflare's documentation for
[reading phase entry points](https://developers.cloudflare.com/ruleset-engine/rulesets-api/view/#view-a-specific-ruleset),
[managed ruleset deployment and defaults](https://developers.cloudflare.com/waf/managed-rules/reference/cloudflare-managed-ruleset/),
[rule overrides](https://developers.cloudflare.com/ruleset-engine/managed-rulesets/override-managed-ruleset/),
[availability and exception precedence](https://developers.cloudflare.com/waf/managed-rules/),
[OWASP scoring](https://developers.cloudflare.com/waf/managed-rules/reference/owasp-core-ruleset/),
and [managed ruleset definition permissions](https://developers.cloudflare.com/api/resources/rulesets/methods/get/).

## Account and zone administration

```bash
cf account list
cf account info --account Example
cf account usage
cf account usage --zones --json
cf zone list --status pending
cf zone info example.com
cf zone status example.com
cf zone nameservers example.com
cf zone add example.com --account Example --dry-run
```

`account usage` shows [metered charges](https://developers.cloudflare.com/api/billing/usage/methods/get-v1/)
for the current billing period. Supply both `--from` and `--to` for a
date range, or use `--zones` for a count by plan and status without billing
access. `zone add` creates a full zone if missing and shows the assigned
nameservers. Delegation at the registrar is a separate step.

## Zone subscription plans

View a zone's current plan with `cf zone <zone> get rate`, or change it with
`cf zone <zone> set rate <plan>`:

```bash
cf zone example.com get rate --account Example
cf zone example.com get plan --json
cf zone example.com set rate enterprise --account Example --dry-run
cf zone example.com set rate enterprise --account Example
cf zone example.com set plan pro --yes --json
```

`get plan` and `set plan` are aliases for `get rate` and `set rate`.
`get rate` reads the current subscription without prompting or changing billing;
`--json` includes its full subscription object as well as the zone, account,
and current plan. The `get` command does not accept `--yes` or `--dry-run`.

Use an exact zone name or zone ID and
a rate plan ID such as `free`, `pro`, `business`, or `enterprise`. Zone names
and plan IDs are case-insensitive. `--account` (or `--account-id`) restricts
the lookup to that account and defaults to `CF_ACCOUNT_ID` when configured.
Ambiguous zone names require an account or a specific zone ID; the explicit
zone argument takes precedence over `CF_ZONE_ID`.

The command reads the current subscription and available plans, then shows
the zone, account, current plan, and requested plan before asking
**Are you sure? [y/N]**. `--dry-run` previews without writing; `--yes` skips
the prompt while retaining checks and the preview. An already selected plan
is left unchanged. `--json` emits structured results with the preview and
prompt on stderr.

The subscription is checked again before the update so a concurrent change
requires a fresh preview. The update sends only `rate_plan.id`, without
requesting a change to billing frequency. Available-plan component prices
are not a quote for the resulting charge; Enterprise eligibility and charges
depend on your Cloudflare agreement. A successful request confirms submission;
Cloudflare may schedule a downgrade for the end of the billing period.

Reading the current plan uses the documented
[zone subscription details endpoint](https://developers.cloudflare.com/api/resources/zones/subresources/subscriptions/methods/get/).
Changing a plan uses Cloudflare's documented flow to
[check available plans and update the subscription](https://developers.cloudflare.com/billing/manage/change-plan/).
The [update API requires Billing Write](https://developers.cloudflare.com/api/resources/zones/subresources/subscriptions/methods/update/);
the preceding reads also require access to the zone and its billing details.
Cloudflare's plan-change guide requires a Super Administrator. If an Enterprise
change is unavailable, contact your Customer Success Manager.

## TLS and edge certificates

```bash
cf tls status example.com
cf tls certificates example.com --json
cf tls check www.example.com
```

Review the configured SSL mode, minimum TLS version, Always Use HTTPS,
HSTS and [edge certificate packs](https://developers.cloudflare.com/api/ssl/certificate-packs/methods/list/).
The hostname check uses active packs and flags upcoming expiries. It does
not perform a live TLS handshake. On a [paused zone](https://developers.cloudflare.com/fundamentals/manage-domains/pause-cloudflare/),
requests bypass the Cloudflare proxy.

## Zone settings and baselines

Change one setting on one exact zone with `cf settings set`. Preview the
current and proposed values first, then omit `--dry-run` to apply.

```bash
cf settings set always_use_https on --zone example.com --dry-run
cf settings set min_tls_version 1.2 --zone example.com --dry-run
cf settings set security_header.strict_transport_security.enabled true --zone example.com --dry-run
```

The CLI uses the current value's type, so TLS versions stay strings.
Use a dotted path for a nested field. The [single-setting update](https://developers.cloudflare.com/api/zones/settings/methods/edit/)
keeps its sibling fields and skips unchanged values. Use `--account` to
disambiguate a zone name and `--json` for scripts.

`cf settings` inventories Cloudflare-managed zone settings without probing
origins, public DNS, or HTTP response headers. Active zones in the account
selected by `cf use` are the default scope:

```bash
cf settings list
cf settings get 'security_header.strict_transport_security.*'
cf settings find min_tls_version not-in '["1.2","1.3"]'
cf settings export > cloudflare-settings.json
```

Cloudflare is [retiring the batch settings endpoints](https://developers.cloudflare.com/fundamentals/api/reference/deprecations/#2026-07-27)
on 31 March 2027. The CLI uses [individual setting reads](https://developers.cloudflare.com/api/zones/settings/methods/get/).
`get` and `find` read one top-level setting per zone. Audits and baseline
apply read each required setting once, even when several rules use nested
fields of the same setting.

`list` and `export` read the [local catalogue](internal/app/settings_catalog.go)
of standard settings in sequence for each zone. Use `--zone` to limit large
inventories. You can request a new standard setting directly by ID before
it appears in the catalogue. Product-specific endpoints with other response
formats still require `cf api`.

An export keeps successful values in `settings`, the original objects in
`setting_details` and read errors by setting ID in `setting_errors`. A zone
with no readable settings also has an `error`. Export writes the JSON and
exits **3** if any reads failed or were skipped, or no zones were found.

Scans over 1,000 reads space requests at least 300 ms apart. The CLI uses
[Cloudflare's quota headers](https://developers.cloudflare.com/fundamentals/api/reference/limits/)
to slow down as needed. On HTTP 429 it retries the read once if `Retry-After`
specifies a delay of up to five minutes. An unresolved rate limit or HTTP 401
stops the scan and marks unread values as unavailable.

Create a baseline from one zone, the consensus across selected zones, or an
empty guided policy, then validate, audit, or apply it:

```bash
cf settings baseline create baseline.json --from-consensus
cf settings baseline validate baseline.json
cf settings audit baseline.json --fail-on-findings
cf settings baseline apply baseline.json '*.dev' --dry-run
cf settings baseline apply baseline.json --all-zones
```

The reference-zone wizard reads the catalogue for the source zone and
only the selected settings elsewhere. The wizard asks before using an incomplete
source inventory, even with `--force`, and stops if a scan was interrupted.
Baseline apply blocks all writes when a required setting cannot be read.

Audit reports include `UNKNOWN` for failed reads, even for `exists` and
`missing` rules. An absent nested key in a successful response still
supports both presence tests. An incomplete audit prints a warning to
stderr and preserves the report on stdout. Without `--fail-on-findings`,
the audit remains report-only. With that flag, completed reports use these
exit codes.

| Exit | Audit outcome |
| --- | --- |
| 0 | Every evaluation passed. |
| 2 | At least one rule failed, including when other results are unknown. |
| 3 | No confirmed failures, but at least one result is unknown or there were no evaluations. |

Quote wildcard and `$list` targets so the shell passes them literally. Apply
resolves and validates every target before mutation, prints the complete plan,
and asks once before proceeding. `--dry-run` prints the same plan without
writing; `--yes` applies it non-interactively. Baseline validation and display
are offline operations. See Cloudflare's
[Zone Settings API](https://developers.cloudflare.com/api/resources/zones/subresources/settings/).

## Cloudflare Rules simulator

Use `cf rule simulate` to see how Cloudflare would process one request.
The alias `cf redirect simulate` accepts the same options and shows the
same results across all applicable products.
The [Rules simulator](https://developers.cloudflare.com/rules/simulator/how-to/)
evaluates active account and zone configurations in order, including
redirects, cache rules and WAF rules.

```bash
cf rule simulate 'https://example.com/foo?bar=two'
cf redirect simulate https://example.com/ --only redirects --explain
cf rule simulate https://example.com/ --only cache --all
cf rule simulate https://example.com/ --country GB --city London --all
cf rule simulate https://example.com/ -H 'Accept-Language: fr' --cookie locale=fr
cf rule simulate https://example.com/form --method POST --body 'plan=demo' --json
```

By default, `cf` shows matching steps under their phases and rulesets.
`--only redirects` focuses on Single and Bulk Redirects and `--only cache`
focuses on Cache Rules. These filters apply locally after Cloudflare has
evaluated all applicable products. The status covers the whole request.

Use `--explain` for a plain-language explanation of each displayed rule's
match and action. Add `--all` to include misses and IDs. A redirect may
show its configured expression in place of a resolved destination. Each
simulation covers one URL and stops there. For Cloudflare's full result
object, use `--json` without `--only` or `--explain`.

The [Request Trace API](https://developers.cloudflare.com/api/request-tracers/traces/methods/create/)
requires **Allow Request Tracer Read**. The CLI sends the URL and any test
properties to Cloudflare with `skip_response: true` to skip the origin.
Use synthetic data for headers, cookies, query strings and bodies.

Use `--account <id>` to skip discovery. Without explicit options, `cf` uses
`CF_ZONE_ID`, then `CF_ACCOUNT_ID`, then the most specific accessible zone
containing the hostname. Zone lookups require Zone Read. An explicit
`--account` overrides a saved zone. Use `--zone` to check the hostname
against a particular zone.

## Single Redirects

Trace how a URL would pass through the zone's enabled rules, or check all
rules for ordering problems, potential loops and missing proxied DNS records.

```bash
cf redirect test 'https://example.com/foo?bar=two'
cf redirect simulate 'https://example.com/foo?bar=two' --country GB
cf redirect audit example.com
```

`cf redirect test` reads the zone's Single Redirects and simulates them
locally in
[execution order](https://developers.cloudflare.com/rules/url-forwarding/#execution-order).
It handles `cf` templates and common dashboard rules, including Cloudflare's
[apex-to-www wildcard](https://developers.cloudflare.com/rules/url-forwarding/examples/redirect-root-to-www/),
grouped hostname, path and query checks, `concat()` and `wildcard_replace()`.
Each hop shows the destination and whether it preserved the path and query.

If the result depends on an unsupported expression or information missing
from the URL, such as a visitor's country, the trace stops and shows the rule,
expression, reason and a `cf redirect get` command. Use the suggested
[`cf rule simulate` command](#cloudflare-rules-simulator) to evaluate the
request where the chain stopped. Add `--country GB` to specify the visitor's
country.

To compare the local result with the website, `cf redirect test --live`
sends one unauthenticated HEAD to the original URL without following
redirects. The local simulation skips edge normalization and other
products. A browser GET can also differ from HEAD.

Both commands support `--json`. A local trace reports unresolved expressions in
`unknown_rule` and the optional HTTP response or error in `live`. The audit
uses sample URLs for loops and overlaps. It can flag a rule's overall coverage
as unknown even when `cf redirect test` can evaluate a specific URL.

Use the rule's ID, reference or unique name to edit it or change its position.
Moves accept `--first`, `--last`, `--before <rule>` or `--after <rule>`.

```bash
cf redirect move example.com 'Apex to www' --first --dry-run
cf redirect update example.com Aliases --status-code 302 --preserve-query-string --dry-run
cf redirect update example.com 'Old pricing' --destination https://example.com/plans --dry-run
```

Preview the effect on one or more URLs before changing a rule.

```bash
cf redirect add example.com @ www --dry-run \
  --test-url 'https://example.com/foo?bar=two' \
  --test-url 'https://example.com/'
cf redirect move example.com 'Apex to www' --first --dry-run \
  --test-url 'https://example.com/pricing'
```

Use `--test-url` with `--dry-run` on `add`, `update`, `move`, `enable`
or `disable`. Supply an absolute HTTP or HTTPS URL inside the zone. The
preview reads the current rules once, then evaluates the current and
proposed orders locally without contacting the website or saving changes.
Each hop shows the winning rule, destination, path and query handling.
Overlaps, loops and unknown conditions are reported for the URLs tested.
Use `--json` for the change plan and a `previews` array with `before` and
`after` traces.

Export a backup, import it into a zone or copy a rule directly.

```bash
cf redirect export example.com --output redirects.json
cf redirect import example.com redirects.json --dry-run
cf redirect copy example.com example.net --rule 'Apex to www' --dry-run
```

Import and copy keep existing rules, skip identical definitions and append
missing ones in source order. Across zones they translate recognized in-zone
hosts. Custom expressions are portable only within the same zone. Each rule
is a separate [append operation](https://developers.cloudflare.com/ruleset-engine/rulesets-api/add-rule/).
If a later write fails, check `cf redirect list` before retrying.

### Start from a template

Run `cf redirect templates` to browse offline or inspect one example by name.

```bash
cf redirect templates apex-to-www
cf redirect add example.com --template apex-to-www --dry-run
cf redirect add example.com @ to www --dry-run
```

The last two commands preview the same rule. Remove `--dry-run` to add it.
Choose one direction for the apex and www to avoid a redirect loop.

| Template | Requests matched | HTTPS destination |
| --- | --- | --- |
| `apex-to-www` | Apex (`@`) | `www.example.com` |
| `www-to-apex` | `www.example.com` | `example.com` |
| `subdomains-to-apex` | All subdomains by default, or those selected with `--subdomain` or `--subdomains` | `example.com` |

Each template creates one Single Redirect. The default is 301 with the path
and query string preserved. Use the usual status, `--name`, `--disabled` or
`--no-preserve-query-string` options to change those defaults.

```bash
cf redirect add example.com --template www-to-apex 308 --name 'Prefer apex' --disabled --dry-run
```

For zone-wide HTTP to HTTPS redirects, Cloudflare offers
[Always Use HTTPS](https://developers.cloudflare.com/ssl/edge-certificates/additional-options/always-use-https/)
under **SSL/TLS → Edge Certificates**. Existing rules keep working. To upgrade
only one host, use a custom redirect with `--preserve-path`.

### Redirect selected subdomains to the apex

Use one `--subdomain` per host or pattern, or pass a comma-separated list
with `--subdomains`. These commands preview the same rule.

```bash
cf redirect add example.com --template subdomains-to-apex \
  --subdomain www --subdomain blog \
  --subdomain '*.old' --subdomain 'preview-*' --dry-run

cf redirect add example.com --template subdomains-to-apex \
  --subdomains 'www,blog,*.old,preview-*' --dry-run
```

For example, `news.old.example.com/foo?bar=two` goes to
`https://example.com/foo?bar=two`.
The pattern `*.old` matches hosts below `old.example.com`. Add `old` separately
to include that host too. Quote wildcards because the shell can expand them.
Cloudflare's [wildcard operator](https://developers.cloudflare.com/ruleset-engine/rules-language/operators/#wildcard-matching)
can match across dots.

Only `subdomains-to-apex` accepts these flags. You can repeat or mix them,
as in `--subdomain=www --subdomains 'blog,*.old'`. For nested names, include
the full hostname, such as `news.old.example.com`. Omit both flags to match
all subdomains, including www. The apex is always excluded. A catch-all
`*` cannot be combined with narrower entries.

### Edit the subdomains on an existing redirect

Use `cf redirect list` to find the rule ID, reference or exact, unique name.
For a `subdomains-to-apex` rule named `Aliases`, preview adding `blog` and
removing `shop` together.

```bash
cf redirect list example.com
cf redirect update example.com Aliases \
  --add-subdomain blog --remove-subdomain shop --dry-run
```

Remove `--dry-run` to apply the changes. You can repeat either flag or
mix in lists such as `--add-subdomains 'www,*.old'` and
`--remove-subdomains dev,test`. Use full hostnames for nested subdomains.

If a wildcard covers `shop.example.com`, removing `shop` creates an exception
for just that host. This also works on the default all-subdomains rule.
Use `--add-subdomain shop` to clear the exception. To remove a wildcard
entry itself, pass its exact pattern, such as `--remove-subdomain '*.old'`.
Individual entries remain in place. At least one source must remain.
Use `cf redirect disable` or `cf redirect delete` to stop the rule entirely.

The CLI [updates the rule in place](https://developers.cloudflare.com/ruleset-engine/rulesets-api/update-rule/)
and keeps its ID, reference, position, enabled state, status code and query
settings. Generated names reflect the new selection. Custom names stay the
same. If the selection is unchanged, the CLI skips the write.

### Redirect the apex to www

```bash
cf redirect add example.com @ www --dry-run
```

This previews a single 301 rule for HTTP and HTTPS. Both
`http://example.com/foo?bar=two` and `https://example.com/foo?bar=two` go to
`https://www.example.com/foo?bar=two`. The path and query survive the redirect.
Remove `--dry-run` to add the rule. A preview reads the zone and rules from
Cloudflare without writing.

`@` means the zone apex and `www` expands to `www.example.com`. You can also
use `cf redirect add @ www --zone example.com` or specify both hostnames with
`cf redirect add example.com www.example.com`. A bare target hostname uses
HTTPS and keeps the path. To send all paths to the home page, use a target
ending in `/`, such as `https://www.example.com/`. To match just one scheme
and keep the path, use full origins and `--preserve-path`.

```bash
cf redirect add https://example.com https://www.example.com 308 --preserve-path --dry-run
```

Make sure the [apex is proxied and www has a DNS record](https://developers.cloudflare.com/fundamentals/manage-domains/manage-subdomains/#redirect-the-apex-domain-to-a-subdomain).
Redirect commands leave DNS records unchanged.

### Name and manage rules

The default name includes the status, source and destination, for example
`301: example.com/* -> https://www.example.com/*`. Use `--name` to set a
custom name and `--disabled` to create a rule without activating it.

```bash
cf redirect add example.com @ www --name 'Apex to www' --disabled --dry-run
cf redirect list example.com
cf redirect get example.com 'Apex to www' --json
cf redirect enable example.com 'Apex to www' --dry-run
cf redirect disable example.com 'Apex to www' --dry-run
cf redirect rename example.com 'Apex to www' 'Main site' --dry-run
cf redirect delete example.com 'Apex to www' --dry-run
```

`list` includes disabled rules and shows the evaluation order. Select a rule
by ID, reference or exact, case-sensitive name. If the name is ambiguous, use
the ID. The name is the Cloudflare rule description. Renaming leaves its
reference and position unchanged. Repeating an identical `add` leaves the rule
in place. A conflicting rule needs review before you can add the same source.
To delete, replace `--dry-run` with `--yes`. For a temporary pause, use
`disable`. Every command supports `--json`.

### Match wildcards and carry path segments

```bash
cf redirect add 'example.com/old/*' 'https://example.com/new/${1}' --dry-run
cf redirect add 'example.com/*/posts/*' 'https://blog.example.com/${2}/${1}' 308 --dry-run
cf redirect add '*.example.com' example.com --dry-run
```

The first example sends `example.com/old/a/b?lang=en` to
`https://example.com/new/a/b?lang=en`. A source `*` selects wildcard mode
automatically. [Wildcard matching](https://developers.cloudflare.com/ruleset-engine/rules-language/operators/#wildcard-matching)
ignores case and can span slashes. A host like `*.example.com` matches
subdomains and excludes the apex. With a zone supplied, the equivalent
shorthand is `cf redirect add example.com '*' @ --dry-run`.

Single-quote the patterns so the shell leaves `*` and `${1}` intact. Use
[`${1}` through `${8}`](https://developers.cloudflare.com/ruleset-engine/rules-language/functions/#wildcard_replace)
in the destination path to reuse source path matches by number, or use `*`
to reuse them in order. Only path wildcards count towards these numbers.
Use up to eight path wildcards with no adjacent asterisks. Omit the source
query because wildcard and host rules match any incoming query.

Host and wildcard redirects keep the incoming query by default unless the
destination has its own query. Use `--no-preserve-query-string` to drop the
incoming query or `--preserve-query-string` to replace the destination query.

### Redirect a page or prefix to a fixed URL

Preview a permanent redirect for both `/coverage` and `/coverage/`, carrying
the incoming query string to the destination.

```bash
cf redirect add https://www.example.com/coverage/ https://www.example.net/coverage-maps 308 \
  --ignore-trailing-slash --ignore-query --preserve-query-string --dry-run
```

Static redirects require a status code. Use `301` or `308` for a permanent
redirect and `302` or `307` for a temporary one. Codes `307` and `308` preserve
the HTTP method. By default the source matches the full request URL after the
zone's URL normalization, including its scheme, trailing slash and query string.

Use an unambiguous source path. If a path contains repeated slashes, dot
segments or an escape such as `/co%76erage`, the CLI suggests a normalized
spelling before it contacts Cloudflare. An escaped slash (`%2F`) remains
distinct from a path separator.
[Cloudflare URL normalization](https://developers.cloudflare.com/rules/normalization/how-it-works/)

| To match | Add |
| --- | --- |
| The same page with or without its trailing slash | `--ignore-trailing-slash` |
| The same path with any query string | `--ignore-query` |
| Both spellings of the page with any query string | `--ignore-trailing-slash --ignore-query` |
| The page and every path beneath it, with any query string | `--prefix` |

For example, `--prefix` on `https://www.example.com/coverage/` includes
`/coverage`, `/coverage/?ref=email`, and `/coverage/maps`. It excludes the
sibling `/coverage-old`. Supply a source without a query string when using
`--prefix` or `--ignore-query`.

By default, every static match goes to the destination URL exactly as supplied.
`--preserve-query-string` forwards the incoming
query string to the destination, replacing any query already in that URL.
An incoming request with no query produces a redirect with no query.
In the example above,
`--ignore-query` lets `/coverage?ref=email` match, and `--preserve-query-string`
sends the visitor to `https://www.example.net/coverage-maps?ref=email`.
[Cloudflare Single Redirects settings](https://developers.cloudflare.com/rules/url-forwarding/single-redirects/settings/#static-url-redirect)

### Zone selection, permissions and rule order

Supply a zone name or ID as the first argument after the action, use
`--zone <name|id>`, or configure `CF_ZONE_ID`. An explicit zone overrides
the default. When adding a fully qualified source with no configured zone,
`cf` selects the most specific enclosing zone in the selected account.
The token needs `Zone Read` for lookup and `Dynamic URL Redirects Read` or
`Dynamic URL Redirects Write` to inspect rules. Changes require write access.
New rules are appended and
[the first matching redirect wins](https://developers.cloudflare.com/rules/url-forwarding/#execution-order).
Preview and apply warn on stderr when an earlier enabled rule with a
recognized expression covers every URL in the requested redirect. The warning
identifies the earlier rule. The CLI preserves the existing order and still
adds the new rule on apply. For example, a prefix rule for `/coverage`
already handles an exact redirect for `/coverage/maps` on the same origin.
[Cloudflare Single Redirects API](https://developers.cloudflare.com/rules/url-forwarding/single-redirects/create-api/)

Preview and apply check for loops through recognized enabled redirects in
the selected ruleset, including chains longer than two hops. These checks
cannot detect every possible loop through wildcard captures, custom rules,
other zones or redirects issued by an origin.

## Rules Lists, Cache Rules, and Workers KV

`cf list` manages account-level Rules Lists by ID or exact name, including
`ip`, `hostname`, `asn`, and `redirect` lists:

```bash
cf list create trusted_networks ip --description 'Office networks'
cf list items add trusted_networks 192.0.2.0/24 2001:db8::/32
cf list items list trusted_networks
cf list status <operation-id>
```

Bulk item commands accept Cloudflare's native JSON arrays through
`--file items.json` or `--file -`, with a 100 MB local request-safety limit and
Cloudflare's documented plan/type quotas (up to one million Bulk Redirects).
Paginated list output is
spooled incrementally and published only after pagination completes. Destructive
replacement, clearing, and deletion prompt unless a documented confirmation
flag is supplied. Item mutations are asynchronous and return an operation ID. See the official
[Rules Lists API](https://developers.cloudflare.com/api/resources/rules/subresources/lists/).

Running `cf cache purge example.com` immediately purges the zone's entire cache.
**A full purge requires an explicit zone name or ID**, either as an argument
or with `--zone`. A bare `cf cache purge` fails even when `CF_ZONE_ID` is set.
Previews and targeted purges can still use the saved zone. With a selected
account, the CLI verifies that a saved zone ID belongs to it. This requires
Zone Read. An explicitly supplied zone ID needs only Cache Purge.

Use `--dry-run` to preview a request. Cloudflare recommends
[purging individual URLs when possible](https://developers.cloudflare.com/cache/how-to/purge-cache/purge-everything/).
Choose one selector type and repeat its flag for additional values.

```bash
cf cache purge example.com --dry-run
cf cache purge example.com --url 'https://www.example.com/app.css?v=2'
cf cache purge example.com --host static.example.com
cf cache purge example.com --tag product-42 --tag product-43
cf cache purge --zone example.com --prefix www.example.com/images
```

Use an absolute URL for `--url`. If a custom cache key includes request headers,
use `cf api` to supply the matching header values in the purge request.
For `--prefix`, supply the hostname and optional path, omitting the scheme,
query string, and fragment. Purging requires `Cache Purge` for the zone. Use a
zone ID if your token lacks `Zone Read` for name lookups.
[Purge Cached Content API](https://developers.cloudflare.com/api/resources/cache/methods/purge/)

An applied purge sends one purge request. Cloudflare accepts up to 100 hosts,
tags, or prefixes, or 100 URLs (500 URLs on Enterprise). Each prefix can have up
to 31 path separators. [Purge limits](https://developers.cloudflare.com/cache/how-to/purge-cache/#availability-and-limits)

Other cache commands manage individual Cache Rules or a versioned, fail-closed
WordPress HTML policy:

```bash
cf cache rules list --zone example.com
cf cache wordpress plan www.example.com --zone example.com
cf cache wordpress apply www.example.com --zone example.com --purge
cf cache wordpress status --zone example.com
```

The WordPress workflow preserves unrelated rules, stages safe updates, and
requires explicit confirmation for removal. Its behavior follows Cloudflare's
[Cache Rules documentation](https://developers.cloudflare.com/cache/how-to/cache-rules/).

`cache wordpress apply --purge` purges both previous and new hosts after the
rules are applied. The final policy accepts up to 100 hosts. Purges use
[batches of up to 100 hosts](https://developers.cloudflare.com/cache/how-to/purge-cache/#availability-and-limits).
If a request fails, the new policy stays in place. The CLI exits unsuccessfully
and prints a `cache wordpress purge` command for the unconfirmed hosts.
This includes removed hosts that a fresh policy lookup would miss. With
`--json`, use `purged_hosts` and `unconfirmed_hosts` to track progress.

Workers KV commands resolve namespaces by ID or exact name and support streamed
file/stdin values plus safe wildcard deletion. Values are limited to
Cloudflare's documented 25 MiB maximum, including writes with TTL, expiration,
or metadata:

```bash
cf kv namespaces
cf kv list app-cache 'session:*'
cf kv set app-cache greeting 'hello'
cf kv delete app-cache 'session:*' --dry-run
cf kv delete app-cache 'session:*' --yes
```

Preview multi-key deletion with `--dry-run` and supply `--yes` to apply.
For wildcard deletion and truncation, the CLI checks each
[bulk delete response](https://developers.cloudflare.com/api/kv/keys/methods/bulk-delete/).
On partial success, only identified failed keys are eligible for retry.
Rate-limited requests and failed keys share the configured retry budget.
Connection failures and server errors stop deletion without replaying the batch.
If counts are inconsistent or failures cannot be identified, the CLI
reports confirmed progress and exits unsuccessfully. Inspect the namespace
before retrying an uncertain operation.

## User profile

`profile` shows or updates the authenticated Cloudflare user's details. With no
action it behaves like `profile get`; `show` is an alias. Use `--json` when the
result will be consumed by another command:

```bash
cf profile
cf profile show --json
cf profile set first_name=Jamie last_name=Smith
cf profile set country=GB telephone='+44 20 7946 0000' zipcode='SW1A 1AA'
```

The writable fields are `first_name` and `last_name` (up to 60 characters),
`country` (up to 30), and `telephone` and `zipcode` (up to 20). An empty
assignment such as `telephone=` sends an empty string; the text `null` is an
ordinary literal value rather than a deletion marker. Reads use Cloudflare's
[`GET /user`](https://developers.cloudflare.com/api/resources/user/methods/get/)
endpoint and require either
[`User Details Read` or `User Details Write`](https://developers.cloudflare.com/fundamentals/api/reference/permissions/).
Updates use [`PATCH /user`](https://developers.cloudflare.com/api/resources/user/methods/edit/)
and require `User Details Write`. All assignments in one `profile set` command
are sent together as one profile update.

## Account members and permissions

List members, inspect one member's assignments, or compare two members in the
selected account.

```bash
cf user list --account Example
cf user get existing@example.com
cf user compare source@example.com destination@example.com --json
```

`user list` includes a 2FA column showing Enabled, Disabled, or Unknown when
Cloudflare does not provide the status. It uses the member's
`user.two_factor_authentication_enabled` field, also available in `--json`
output when provided. [Cloudflare List Members API](https://developers.cloudflare.com/api/resources/accounts/subresources/members/methods/list/)

The comparison reports direct policy and group assignment differences, including
which policies come from groups and their resource scopes.

Create an account membership by copying an existing member's direct policies
and Cloudflare-managed group memberships within the selected account.

```bash
cf user create new@example.com --copy-permissions existing@example.com --dry-run
cf user create new@example.com --copy-permissions existing@example.com --account Example
cf user create new@example.com --copy-permissions existing@example.com --skip-email --json
```

`--copy-permissions` is required. Account selection uses `--account` or
`--account-id`, `CF_ACCOUNT_ID`, the saved `cf use` account, or the only visible
account. `--dry-run` (`-n`) reads and displays the proposed policies, resource
scopes, group memberships, and invitation mode. `--json` produces a structured
report.

The default sends an invitation with pending status. `--skip-email` requests
accepted status and immediate membership. Cloudflare supports this for Enterprise
accounts when the recipient already has a Cloudflare user account. Email is the
only personal field required. [Cloudflare member management](https://developers.cloudflare.com/fundamentals/manage-members/manage/)

Direct policy copies preserve permission groups, resource scopes, and allow or
deny access. Joining the same groups lets the new member inherit future group
policy changes. SCIM-managed group membership is controlled by the identity
provider. [Cloudflare policies](https://developers.cloudflare.com/fundamentals/manage-members/policies/)
[Cloudflare User Groups](https://developers.cloudflare.com/fundamentals/manage-members/user-groups/)

Creation and group assignment use separate API requests. A failure can leave a
created membership with some group assignments completed. Inspect the command's
report and the current membership before retrying.

Copy assignments between two existing members with `copy-permissions`. The
default adds the source's direct policies and groups while retaining the
destination's additional assignments. `--replace` makes the destination's direct
policies and groups match the source and removes extras. These commands apply
immediately unless `--dry-run` is supplied.

```bash
cf user copy-permissions source@example.com destination@example.com --dry-run
cf user copy-permissions source@example.com destination@example.com
cf user copy-permissions source@example.com destination@example.com --replace --dry-run
```

Find available permission groups through the IAM catalog. The optional search
matches names and descriptions, and `get` shows a selected permission group's
description and supported scopes. Use the returned name or ID when granting
access. Cloudflare's current catalog supports account, zone, and resource scopes.
[Permission Groups API guidance](https://developers.cloudflare.com/fundamentals/api/reference/deprecations/#2026-07-21)

```bash
cf user permissions list
cf user permissions list DNS
cf user permissions get <permission-group-id>
cf user permissions add member@example.com --permission <permission-group-id> --zone example.com --dry-run
cf user permissions add member@example.com --permission <permission-group-id> --scope account --dry-run
cf user permissions add member@example.com --permission <permission-group-id> --resource-group <resource-group-id> --dry-run
```

`permissions add` requires one or more `--permission` values and an explicit
scope. Choose `--scope account`, one or more `--zone` values, or one or more
`--resource-group` IDs. The command adds direct allow policies while preserving
the member's current policies and groups. The chosen scope must be compatible
with each selected permission group. [Cloudflare role scopes](https://developers.cloudflare.com/fundamentals/manage-members/scope/)

Legacy role assignments can be copied between members using legacy roles.
Adding scoped policies to a legacy membership, or merging legacy roles with
policies, requires migrating those assignments first. Cloudflare's member-update
API accepts one of these request formats at a time. [Member update API](https://developers.cloudflare.com/api/resources/accounts/subresources/members/methods/update/)

## Cloudflare Access applications

`access` manages account-scoped self-hosted applications with public hostnames.
Save a complete application definition as JSON, including one or more policy
definitions or references to existing reusable policies:

```json
{
  "name": "Portal staging",
  "type": "self_hosted",
  "domain": "portal.staging.example.com",
  "destinations": [
    {"type": "public", "uri": "portal.staging.example.com"},
    {"type": "public", "uri": "api.staging.example.com"},
    {"type": "public", "uri": "admin.staging.example.com"},
    {"type": "public", "uri": "reports.staging.example.com"},
    {"type": "public", "uri": "portal.staging.example.net"},
    {"type": "public", "uri": "api.staging.example.net"}
  ],
  "policies": [{
    "name": "Allow Jamie",
    "decision": "allow",
    "include": [{"email": {"email": "jamie@example.com"}}]
  }]
}
```

Adapt [the included application definition](examples/access/portal-staging.json)
to your hostnames and allowed email address. Preview the requests before
creating the application.

```bash
cf access add --file examples/access/portal-staging.json --account Example --dry-run
cf access add --file examples/access/portal-staging.json --account Example
cf access list --account Example
cf access get "Portal staging" --account Example --json
```

`--file -` reads the definition from stdin. Account selection uses `--account`,
the saved default, or the only visible account. `domain` is optional when
destinations are supplied; the first public hostname is used as the primary.
An application with the same exact name is rejected before creation.

For common email-based policies, use flags instead of a JSON file:

```bash
cf access add "Portal staging" \
  --hostname portal.staging.example.com \
  --hostname api.staging.example.com \
  --hostname admin.staging.example.com \
  --hostname reports.staging.example.com \
  --hostname portal.staging.example.net \
  --hostname api.staging.example.net \
  --allow-email jamie@example.com \
  --policy-name "Allow Jamie" \
  --session-duration 24h \
  --account Example --dry-run
```

Repeat `--hostname` (or `--host`) for destinations and `--allow-email` for
allowed addresses. Supply the application name positionally or with `--name`.
The default policy name is `Allow approved emails`; session duration is optional.
Use `24h` for one day or a compound duration such as `2h45m`. The CLI
checks [application and policy durations](https://developers.cloudflare.com/api/zero-trust/access/applications/methods/create/)
before creating any reusable policy. A day suffix such as `1d` is invalid.
Use either `--file` or configuration flags in one invocation.

For guided setup, run:

```bash
cf access wizard --account Example
# Collect answers and preview the plan:
cf access wizard --account Example --dry-run
```

The wizard asks for an application name, comma-separated hostnames and allowed
email addresses, a policy name, and an optional session duration. It shows the
application scope and requires confirmation before creating resources.
`--dry-run` prints the plan without applying changes or asking for a write
confirmation.

Inline policy definitions create new reusable policies through
`/accounts/{account_id}/access/policies`; the application receives their IDs
and precedence. To attach an existing policy unchanged, use
`{"id":"<policy-id>","precedence":1}` instead. Applications require at least
one policy. Public hostnames must belong to domains in the selected account,
and changes require `Access: Apps and Policies Write`.
[Cloudflare self-hosted application guidance](https://developers.cloudflare.com/cloudflare-one/access-controls/applications/http-apps/self-hosted-public-app/)

Update and delete by exact application name or ID. Creation and name lookups
require a complete application listing with consistent pagination totals.
An existing application's ID bypasses the listing. Updates and deletions
require a self-hosted application with public destinations. Unnamed applications
appear as `(unnamed)` in text listings and can be selected by ID. When
updating one with flags, supply `--name`.

```bash
cf access set "Portal staging" --file examples/access/portal-staging.json --account Example --dry-run
cf access delete "Portal staging" --account Example --dry-run
```

`set` replaces the whole application: include every setting and policy
attachment that you want to keep. It does not edit referenced reusable policies.
It also accepts the configuration flags above. With flags, `set` retains the
application name unless `--name` supplies a replacement.
Deletion prompts unless `--yes` or `-y` is supplied and leaves reusable policies
available to other applications. `--dry-run` performs read-only discovery and
prints a request plan with symbolic IDs for new policies. Writes are not retried
automatically; failures report policy IDs already created so they can be
inspected and reused.
[Cloudflare policy management](https://developers.cloudflare.com/cloudflare-one/access-controls/policies/policy-management/)

## Account API tokens

`token` creates and manages account-owned API tokens. The configured credential
needs **Account API Tokens Write** for creation, rotation, and revocation.
Account members must have token-provisioning capabilities or Super Administrator
status and can grant only permissions they may provision.
[Account-owned tokens](https://developers.cloudflare.com/fundamentals/api/get-started/account-owned-tokens/)

Discover available token permissions before creating a token:

```bash
cf token permissions list Access --account Example
cf token permissions get "Access: Policies Write" --account Example --json
cf token permissions get "Individual Access Policy Admin" --account Example --json
```

These commands read the account-token permission catalogue, including permission
IDs, scopes, and `is_selectable` when supplied. This is separate from the
account-member IAM catalogue exposed by `cf user permissions`. Selectability
describes what the caller can request; Cloudflare makes the authoritative
permission check during creation.
[Token permission groups](https://developers.cloudflare.com/api/resources/accounts/subresources/tokens/subresources/permission_groups/methods/list/)

Creation requires one or more `--permission` values and exactly one scope form.
Use `--scope account` to grant the selected permissions throughout the selected
account. For `Access: Policies Write`, this includes reading, creating, updating,
and deleting applicable Access policies in that account. It does not restrict
the token to any one policy.
[Access policy permissions](https://developers.cloudflare.com/api/resources/zero_trust/subresources/access/subresources/policies/methods/update/)

Preview the named token with account scope:

```bash
cf token create "Access Policy Sync" \
  --account Example \
  --permission "Access: Policies Write" \
  --scope account \
  --dry-run
```

The dry run performs read-only discovery and prints the proposed JSON body. It
does not create a token, write a secret file, or ask Cloudflare to validate the
body. A duplicate name among visible tokens is rejected before creation. To
create the token, remove `--dry-run` and save its secret to a new private file:

```bash
cf token create "Access Policy Sync" \
  --account Example \
  --permission "Access: Policies Write" \
  --scope account \
  --secret-file "$HOME/.access-policy-sync.token"
```

`--expires` and `--not-before` accept RFC3339 timestamps, such as
`2027-01-01T00:00:00Z`. The secret file is created with owner-only permissions
(`0600`); an existing file or symlink is refused. The raw secret is written only
to that file and is never included in normal or JSON reports. Creation and
rotation are not retried automatically. If their outcome is uncertain, inspect
the account's token list before retrying.
[Create-token API](https://developers.cloudflare.com/api/resources/accounts/subresources/tokens/methods/create/)

For a resource expression confirmed by Cloudflare, `--resources-file <path>`
can replace `--scope account`. The file must contain a non-empty token
`resources` JSON object: a mapping to strings, or a mapping to nested string
maps. The supplied expressions are sent unchanged after local shape checks.
The command does not infer an individual Access-policy expression, establish
that Cloudflare supports it, or fall back to account-wide access. Confirm the
exact expression and its enforcement before relying on single-policy scope.
[Token resource syntax](https://developers.cloudflare.com/fundamentals/api/how-to/create-via-api/#resources)

Inspect and manage tokens by their IDs:

```bash
cf token list --account Example
cf token list --account Example --include-expired --json
cf token get <token-id> --account Example --json
cf token rotate <token-id> --account Example --dry-run
cf token revoke <token-id> --account Example --dry-run
```

Rotation requires a new `--secret-file` path when applied. The preview shows
the current metadata. After a rotation attempt, the report identifies the
token by ID and name when available. Run `cf token get <token-id>` to read
the current suffix and modification time.
[Cloudflare token rotation](https://developers.cloudflare.com/fundamentals/api/how-to/roll-token/)

Revocation permanently deletes the selected token when `--dry-run` is omitted.
Neither operation uses automatic retries.

Use the account ID printed in the creation report when verifying the saved
secret. File-based verification requires an ID, since a restricted token may
not have permission to list accounts by name:

```bash
cf token verify --account <account-id> \
  --token-file "$HOME/.access-policy-sync.token"
cf auth verify --account <account-id> \
  --token-file "$HOME/.access-policy-sync.token"
```

Verification checks token status through the account-token endpoint without
changing configured credentials. It does not prove access to a particular
Access policy or prove that writes to other policies would be refused.
User and account token checks print the status in text or JSON. Only
`active` succeeds. Both `disabled` and `expired` return exit code 1.
[Verify-token API](https://developers.cloudflare.com/api/resources/accounts/subresources/tokens/methods/verify/)

## Open a zone in the dashboard

`open` resolves a zone and its owning account, then opens the corresponding
Cloudflare dashboard page in the system's default browser:

```bash
cf open example.com
cf open example.com dns
```

The first form opens
`https://dash.cloudflare.com/<account-id>/<zone-name>`. The `dns` destination
opens `https://dash.cloudflare.com/<account-id>/<zone-name>/dns/records`.
Zone IDs are accepted as well as names; the resolved zone name is always used
in the dashboard URL. The configured credentials must be able to read the
requested zone.

Shell completion offers the `dns` destination and, when it is exported in the
current shell, `CF_ZONE_ID` as a zone hint. The URL structure follows
Cloudflare's documented [dashboard zone routes](https://developers.cloudflare.com/fundamentals/account/find-account-and-zone-ids/)
and [DNS records route](https://developers.cloudflare.com/dns/zone-setups/full-setup/setup/).

## List and search DNS records

```bash
cf dns list example.com --type TXT
cf dns list example.com --tag team:web --proxied true
cf dns search www.example.com
cf dns search --content 192.0.2.10 --all-zones --json
cf dns search --comment 'requested by' --zone example.com
```

`list` reads a single zone. `search` requires a filter and can search every
visible zone in one account with `--all-zones`. Select the account with
`--account` or `cf use`. Use exact hostnames and complete record values.
Comment searches match part of the text and ignore case.

## DNS backup

`dns backup` writes a BIND zone file to stdout by default. Passing the zone apex
streams Cloudflare's native export unchanged. Passing a host below the apex
emits only records at that exact owner name, not records at descendant names:

```bash
cf dns backup example.com > example.com.zone
cf dns backup www.example.com > www.example.com.zone
cf dns backup example.com --file
cf dns backup www.example.com --file backups/www.zone
```

`--file` without a path writes `<zone-or-host>.zone` in the current directory.
Pass a path after the flag, or use `--file=<path>`, to choose the destination.
The completed backup atomically replaces the destination; new files use mode
`0600`, older over-permissive files are tightened to `0600`, and file mode
produces no DNS payload on stdout. Exports and exact-owner filters are completed
in private temporary spools before anything is published.

Backup uses the same zone selection as other DNS commands and Cloudflare's
[Export DNS Records API](https://developers.cloudflare.com/api/resources/dns/subresources/records/methods/export/),
which accepts DNS Read or DNS Write permission.

## DNS zone selection and previews

DNS commands use `--zone`, then `CF_ZONE_ID`, then the most specific zone
containing the owner. A selected account (`cf use` or `CF_ACCOUNT_ID`)
scopes both named and inferred [zone lookups](https://developers.cloudflare.com/api/zones/methods/list/).
If the best match is ambiguous, select the intended account or supply the
zone ID. A saved zone ID is checked against the selected account. Passing a
different ID with `--zone` explicitly overrides the saved selection.

Preview a change with `--dry-run`. These commands read the current records
and show the proposed changes without prompting or writing to Cloudflare.

```bash
cf dns add example.com 3600 IN MX 0 mx.example.net --dry-run
cf dns set example.com 3600 IN MX 0 mx.example.net --dry-run
cf dns delete example.com MX --content mx.example.net --priority 0 --dry-run
cf dns spf add example.com include:_spf.example.net --dry-run
cf dns caa add example.com --bundle letsencrypt --dry-run
```

`dns set` replaces **every record of the given type at that name** with
one record. For TXT this includes verification records and SPF. A preview
shows the retained ID, the value being overwritten and each deletion. Multi-record
replacements use one [Cloudflare batch](https://developers.cloudflare.com/dns/manage-dns-records/how-to/batch-record-changes/).
The CLI refuses more than 200 operations on all plans to keep the replacement
in one database transaction. Individual records can propagate at different times.

## DNS add safety

`DUMMY` is shorthand for an A record pointing to `192.0.2.1`:

```bash
cf dns add example.com DUMMY
# Equivalent to:
cf dns add example.com A 192.0.2.1
```

The type is case-insensitive and takes no content argument. Normal options,
proxy defaults, attribution, and add duplicate checks apply. Cloudflare's
[placeholder record guidance](https://developers.cloudflare.com/rules/page-rules/#page-rules-require-proxied-dns-records)
uses this reserved IPv4 address for hostnames without a real origin server.

Use `set` to replace the existing A, AAAA, and CNAME records at that exact name
with one placeholder A record, or create it if none exist:

```bash
cf dns set example.com DUMMY
```

Replacement does not prompt. Other record types and descendant names are
preserved. An existing A record keeps its ID; replacing another type uses a
delete and create in one batch, following Cloudflare's
[DNS record type change guidance](https://developers.cloudflare.com/fundamentals/api/reference/deprecations/#2026-01-23).
If Cloudflare rejects any operation, the batch applies no changes.

For MX records, `dns add` and `dns set` both take the priority and mail
server as separate arguments. Priority accepts `0` through `65535`.
[Cloudflare MX record example](https://developers.cloudflare.com/dns/manage-dns-records/how-to/email-records/#send-and-receive-email)

```bash
cf dns add example.com 3600 IN MX 0 mx.example.net
cf dns set example.com 3600 IN MX 0 mx.example.net
```

`dns set` reduces the MX record set at that hostname to the specified record.
It retains the ID of an existing record with that mail server and priority.
Use the mail server hostname with or without a trailing dot. Direct commands
reject `@` as the exchange. Only an explicit `MX 0 .` requests a
[null MX](https://www.rfc-editor.org/rfc/rfc7505#section-3), which must be
the only MX and declares that the domain accepts no mail. Imports reject
a null MX mixed with ordinary exchanges for the same owner. To switch
between the two, preview `dns import --replace-rrset --dry-run` first.

`dns add` reads the existing same-name, same-type RRset before creating a
record. An exact duplicate is rejected. `--force` instead reports and skips a
duplicate as a successful no-op, while `--rrset` remains strict and fails.
Distinct ordinary TXT and CAA values are added directly. A second
[SPF policy](https://developers.cloudflare.com/email-service/reference/troubleshooting/#multiple-spf-records)
is rejected even with `--force`. Use `dns spf add` or `dns spf remove` to
edit an existing policy. Other distinct RRset members are displayed for confirmation. Use
`--rrset` or `--force` for intentional non-interactive additions. The two flags
are mutually exclusive. Cloudflare's documented CNAME/A/AAAA conflicts, and a
second distinct CNAME at the same owner, fail before any create request in every
mode.

Cloudflare's [proxy status guidance](https://developers.cloudflare.com/dns/proxy-status/)
applies proxying across the complete A/AAAA group at one owner: if any member
is proxied, every A and AAAA record there is served as proxied.
`dns add` therefore inspects both address families. Interactive use shows the
whole group before a new proxied record changes a DNS-only group's effective
behavior, or offers to create an explicitly DNS-only record as proxied when a
proxied sibling makes DNS-only impossible. `--rrset` aborts either case;
`--force` warns and proceeds with the former, but warns and skips the
unachievable DNS-only addition. Existing records' stored proxy flags are never
silently rewritten.

`dns set` checks which records in the other address family will remain.
It rejects a DNS-only request if a proxied sibling would keep the name
proxied. When the default would also proxy DNS-only siblings, the CLI asks
for confirmation. Use `--proxied true` to explicitly accept that effect or
`--proxied false` to keep the whole group DNS-only.

For `dns add`, `dns set`, and `dns import`, a CNAME whose normalized target is
exactly `view.ceros.com` defaults to DNS-only. An explicit `--proxied true`
overrides that default for `add` and `set`; import accepts `--proxy` or
`--proxied true`, and a record's BIND-valid `; --proxy` annotation takes
precedence over a command-wide proxy flag. In relaxed BIND import input without
`--zone` or `$ORIGIN`, names such as `view.ceros.com` are treated as absolute
even when their trailing dot is omitted. With `--zone` or `$ORIGIN`, normal
BIND behavior applies: names without a trailing dot are relative to that
origin. Direct `dns add` and `dns set` accept the target with or without the
trailing dot.

Duplicate identity ignores TTL, proxy status, comments, and tags. Owner names,
CNAME targets, IP addresses, and Cloudflare's quoted/split presentation of TXT
character strings are normalized for comparison, while TXT case and meaningful
whitespace remain unchanged. This follows Cloudflare's guidance on
[records with the same name](https://developers.cloudflare.com/dns/manage-dns-records/troubleshooting/records-with-same-name/)
and [TXT character-string splitting](https://developers.cloudflare.com/dns/faq/#why-does-my-txt-record-show-a-double-quote-in-the-middle-of-the-value).

## Edit, copy and check individual DNS records

Match an existing record by value with `--content`. For MX, use `--priority`
to match the current priority, including zero. The `--set-content` and
`--set-priority` flags specify the replacement values.

```bash
cf dns update example.com MX --content mx.example.net --priority 0 --set-priority 10 -n
cf dns update www.example.com A --content 192.0.2.10 --set-content 192.0.2.20 -n
cf dns update www.example.com A --proxied false --ttl 300 -n
cf dns proxy www.example.com on -n
cf dns copy www.example.com staging.example.net A --target-zone example.net -n
cf dns diff example.com example.com.zone
cf dns check example.com MX --json
```

Each edit targets one record. Enabling proxying sets TTL to Auto.
[Cloudflare proxies all addresses at a name](https://developers.cloudflare.com/dns/proxy-status/)
if any A or AAAA at that name is proxied. The CLI warns when the effective
proxy status of another address is involved.

`copy` keeps the source value, skips an existing identical value, and
leaves other destination records alone. `diff` compares a BIND backup with
the current export, including metadata. `check` compares configured records
with answers from `dig` using your system resolver. For proxied or flattened
records, public DNS can confirm resolution but can hide the actual target.

## Edit a DNS comment, requester or tags

Use `cf dns update` to correct a single record after creating it. For example,
if you forgot `--requested-by`, add it without retyping the record value or
the existing comment.

```bash
cf dns update www.example.com A --requested-by 'Jane Doe <jane@example.com>' --dry-run
```

Remove `--dry-run` to apply the change. If several records match, choose one
in the terminal. Scripts need a unique match. Use `--id` with the record ID
from `cf dns get example.com --no-resolve`, or give the type and match the
current value with `--content`. For MX, you can also match the priority.

```bash
cf dns update example.com MX --content mx.example.net --priority 0 \
  --comment 'Primary mail server' --dry-run

cf dns update www.example.com A --tag team:web --dry-run

cf dns update example.com TXT --content 'site-verification=token' \
  --comment 'Domain verification' --requested-by 'Jane Doe <jane@example.com>' \
  --tags team:web,env:prod --remove-tag env:test --dry-run
```

| To change | Options |
| --- | --- |
| The note | `--comment 'New note'` replaces it. `--clear-comment` clears it. Both keep attribution. |
| The requester | `--requested-by 'Full Name <email>'` sets or corrects the requester. `--clear-requested-by` removes that entry. Both keep the note and any `Added by` and `Edited by` entries. |
| Tags | `--tag` and `--tags` add to the existing tags. Use `--remove-tag` or `--remove-tags` to remove specific tags, or `--clear-tags` to remove all. |

Repeat the tag options or use comma-separated lists with the plural forms.
`--add-tag` and `--add-tags` are aliases for `--tag` and `--tags`. Match the
full tag when removing it. Tag names ignore case, but values are case-sensitive.
Tag edits alone leave the comment untouched and skip the user profile lookup.
[Cloudflare supports up to 20 tags per record on paid plans](https://developers.cloudflare.com/dns/manage-dns-records/reference/record-attributes/).

Note and requester changes follow the [editor attribution rules](#dns-attribution).
`dns update` refuses an edit if the complete comment would exceed 100 characters
on Free zones or 500 on paid zones. A metadata-only edit sends just the changed fields in
[one PATCH](https://developers.cloudflare.com/dns/manage-dns-records/how-to/create-dns-records/#edit-dns-records).
The record value, MX priority, TTL, proxy status and other records stay unchanged.

## DNS attribution

Every record created by `dns add`, `dns set`, or `dns import` gets an
attribution entry in its comment. Paid zones retain the descriptive,
name-and-email form:

```text
Added by: Full Name <email>
```

For local attribution without a profile lookup, set `CF_FIRST_NAME` and
`CF_LAST_NAME`, then reuse the existing `CF_API_EMAIL` or `CLOUDFLARE_EMAIL`
setting for the email address:

```dotenv
CF_FIRST_NAME=Jamie
CF_LAST_NAME=Smith
CF_API_EMAIL=jamie@example.com
```

When either name is configured, all three values must be present. With a complete
local identity, `dns add`, `dns set`, `dns import` and comment edits with
`dns update` skip the `GET /user` lookup. These settings apply only to
attribution comments. Your Cloudflare profile stays unchanged.

When neither local name is configured, the command reads the authenticated
person's name and email from Cloudflare's
[`GET /user`](https://developers.cloudflare.com/api/resources/user/methods/get/)
endpoint before the mutation. API tokens then need
[`User Details Read`](https://developers.cloudflare.com/fundamentals/api/reference/permissions/)
in addition to the relevant DNS write permission. An
account-owned token cannot identify a person, and a missing permission or an
incomplete user profile stops the write rather than silently omitting the audit
entry.

`dns add --requested-by 'Full Name <email>'` records both participants after
any explicit `--comment`. On paid zones, the entries appear in this order:

```text
Requested by: Full Name <email>; Added by: Current User <email>
```

On paid zones, when `dns set` updates an existing record or `dns update`
changes a note or requester, the CLI appends `Edited by: Current User <email>`
unless that user is already named in an `Added by`, `Requested by`, or
`Edited by` entry. Different editors can therefore accumulate as separate
semicolon-delimited entries. When `dns set` creates a missing record, it uses
`Added by` instead.

Free zones instead use compact, email-only markers so more attribution fits in
Cloudflare's smaller comment field:

```text
R:<requester@example.com>;A:<adder@example.com>;E:<editor@example.com>
```

`R`, `A`, and `E` mean requested by, added by, and edited by respectively. The
normal Free-zone forms are `A:<email>` for a new record,
`R:<email>;A:<email>` with `--requested-by`, and an appended `E:<email>` for a
new editor. For `dns add`, `dns set` and `dns import`, the CLI truncates an
oversized Free-zone comment to 100 Unicode characters. The cut can occur
within a marker or email address, for example ending
with `;E:<jamie@exam`. An incomplete final segment is never treated as a
complete identity during later de-duplication. Paid-zone comments keep the full
`Requested by`, `Added by`, and `Edited by` names and email addresses and may
contain up to 500 characters. Comments on either plan cannot contain line
breaks.

These limits follow Cloudflare's
[DNS record-attribute guidance](https://developers.cloudflare.com/dns/manage-dns-records/reference/record-attributes/).

## DNS CAA records

CAA records use dedicated commands so their flags, property tag, and value are
sent through Cloudflare's structured `data` fields:

```bash
cf dns caa add example.com 0 issue amazontrust.com
cf dns caa add example.com 0 issuewild amazontrust.com
cf dns caa list example.com
cf dns caa remove example.com 0 issue amazontrust.com --yes
```

The generic `dns add`, `dns set` and `dns remove` commands accept CAA records
in BIND field order. You can omit `IN` when there is no inline TTL.
If you specify a TTL before the type, follow it with `IN`.

```bash
cf dns add example.com. CAA 0 issue "amazontrust.com"
cf dns add example.com. IN CAA 0 issuewild "awstrust.com"
cf dns add example.com. 300 IN CAA 0 issue "amazonaws.com"
cf dns set example.com. 300 IN CAA 0 issue "amazonaws.com" --dry-run
cf dns remove example.com. CAA 0 issue "amazontrust.com" --yes
```

CAA records in a BIND zone file are supported by `dns import`, including
multiple records in the same RRset:

```bind
example.com. 300 IN CAA 0 issue "amazontrust.com"
example.com. 300 IN CAA 0 issue "awstrust.com"
example.com. 300 IN CAA 0 issuewild "amazonaws.com"
```

```bash
cf dns import records.zone
```

`create` aliases `add`; `list`, `ls`, and `show` alias `get`; and `del`, `rm`,
and `remove` alias `delete`. Deletion matches the exact flags, tag, and value,
then prompts unless `--yes`, `--force`, or `-f` is supplied. The generic
presentation form also produces the same structured payload:

```bash
cf dns add example.com CAA '0 issue "amazontrust.com"'
```

Flags must be in Cloudflare's documented `0..255` range. The payload shape
follows the
[Create DNS Record API](https://developers.cloudflare.com/api/resources/dns/subresources/records/methods/create/),
which defines CAA records with `data.flags`, `data.tag`, and `data.value`.

### CAA bundles

`dns caa add --bundle` expands a certificate authority bundle into explicit
`issue` and `issuewild` records. Existing exact records are skipped, making a
bundle add idempotent by default:

```bash
cf dns caa add example.com --bundle aws
cf dns caa add example.com --bundle digicert
cf dns caa add example.com --bundle=google
cf dns caa add example.net --bundle digicert --bundle google
cf dns caa remove example.com --bundle aws --yes
cf dns caa remove example.com --bundle=digicert --yes
cf dns caa remove example.net --bundle digicert --bundle google --yes
cf dns caa remove example.net --all --yes
```

Repeat `--bundle` to combine bundles. Repeated aliases and overlapping issuer
values are deduplicated while preserving command-line order.

`dns caa remove NAME --all` removes every CAA record at that exact owner name.
It does not remove other record types or CAA records on descendant names, and it
prompts unless `--yes`, `--force`, or `-f` is supplied.

Each generated record is tagged with its canonical bundle name, such as
`caa-aws`, `caa-digicert`, or `caa-google`. Additional `--tag` and `--tags`
values are preserved.

The built-in bundles are:

| Bundle | Issuer values | Records |
| --- | --- | ---: |
| `aws` | `amazon.com`, `amazontrust.com`, `awstrust.com`, `amazonaws.com` | 8 |
| `digicert` | `digicert.com` | 2 |
| `google` | `pki.goog` | 2 |
| `letsencrypt` | `letsencrypt.org` | 2 |
| `sectigo` | `sectigo.com` | 2 |

Each issuer receives flags `0` with both tags. `amazon` and `amazon-acm` alias
`aws`; `gts` aliases `google`; and `lets-encrypt` aliases `letsencrypt`.
Use `--rrset` when an existing exact member should be treated as an error
instead of an idempotent skip. Normal write options such as `--ttl`,
`--comment`, `--requested-by`, and `--zone` apply to every generated record.
Bundle removal is also idempotent, accepts either `--bundle NAME` or
`--bundle=NAME`, and removes only exact members of that bundle. Unrelated CAA
records at the same owner are preserved. Removal prompts once for the complete
matched set unless `--yes`, `--force`, or `-f` is supplied; a partially present
bundle produces a warning and removes the members that exist.

Issuer identifiers follow the certificate authorities' current documentation:
[AWS ACM](https://docs.aws.amazon.com/acm/latest/userguide/troubleshooting-caa.html),
[DigiCert](https://docs.digicert.com/en/certcentral/perform-domain-control-validation--dcv-/validate-domains-and-perform-validation-checks/manage-dns-caa-records/dns-caa-resource-record-check.html),
[Google Trust Services](https://developers.google.com/public-key-infrastructure/faq/configure-caa),
[Let's Encrypt](https://letsencrypt.org/docs/caa/), and
[Sectigo](https://www.sectigo.com/faqs/detail/CAA-Record-Certification-Authority-Authorization-1527076091491).

## Email delivery and authentication

```bash
cf mail check example.com --selector selector1
cf mail mx example.com
cf mail spf example.com
cf mail dmarc example.com
cf mail dkim example.com --selector selector1 --json
```

These read the configured [mail records](https://developers.cloudflare.com/dns/manage-dns-records/how-to/email-records/)
in Cloudflare. The optional selector adds DKIM to the combined report.
Checks cover the specified DNS names. They do not send messages, validate
signatures, follow aliases or evaluate nested SPF policies.

Preview a provider's MX and SPF changes. For Microsoft 365, use the actual
mail server shown in the Microsoft admin center.

```bash
cf mail setup example.com microsoft365 --mx example-com.mail.protection.outlook.com --priority 0
cf mail setup example.com google-workspace --verification google-site-verification=TOKEN
cf mail setup example.com cloudflare
```

Setup previews by default. `--yes` applies the DNS changes in
[one batch](https://developers.cloudflare.com/dns/manage-dns-records/how-to/batch-record-changes/).
It adds missing MX records, merges the provider into an existing SPF policy
and stops on conflicting MX or SPF records. Cloudflare Email Routing uses
the zone's [assigned DNS records](https://developers.cloudflare.com/api/email-routing/dns/methods/get/).
Complete provider activation, mailbox or forwarding setup, domain
verification and DKIM with the provider.

## DNS TXT and SPF records

`dns get NAME TXT --no-resolve` lists TXT values at an exact owner.
`dns add NAME TXT VALUE` adds a distinct value alongside existing TXT records.
`dns set NAME TXT VALUE` replaces the entire TXT record set at that owner.
Supply the value before any options. For text beginning with a dash, keep
the DNS double quotes inside the shell quotes, as in `TXT '"-example"'`.
Use `--dry-run` to preview the entire change.

```bash
cf dns get example.com TXT --no-resolve
cf dns add example.com TXT 'site-verification=new-token'
cf dns delete example.com TXT
cf dns delete example.com TXT --content 'site-verification=old-token'
```

`dns delete NAME TXT` opens the terminal picker even if there is only one TXT
record at that hostname.

TXT content matching preserves case and spaces. It accepts Cloudflare's quoted
and split TXT presentation.
[Cloudflare TXT record format](https://developers.cloudflare.com/dns/faq/#why-does-my-txt-record-show-a-double-quote-in-the-middle-of-the-value)

```bash
cf dns spf add example.com include:_spf.example.net
cf dns spf remove example.com include:_spf.example.net
```

The SPF commands require one existing `v=spf1` TXT policy at the exact owner.
Each edit updates that record by ID and preserves its TTL, comment, tags, and
other TXT records. New mechanisms go before `all` when present. Supply a
complete term to remove, including its qualifier. Adding a term that is already
present or removing an absent term succeeds without a write. An edit that
would mask a `redirect` or activate terms bypassed by `all` is rejected. Use
`--zone` to select the zone by name or ID.
[Cloudflare SPF guidance](https://developers.cloudflare.com/dns/manage-dns-records/how-to/set-up-google-workspace/#spf) ·
[Cloudflare Update DNS Record API](https://developers.cloudflare.com/api/dns/records/methods/edit/)

## DNS deletion scope

`--dry-run` lists every matching record without opening the picker or
deleting anything, even with `--yes`. Omit the type to match all types.
An empty or whitespace-only owner or type (for example, an empty quoted
shell variable) stops the command before lookup. Use `--content=--dry-run`
to select a TXT record whose literal value is `--dry-run`.

Use `dns delete NAME TYPE --content VALUE` to select one exact record and skip
the picker. The selector requires one hostname, an explicit type, and a unique
match. Add `--yes` for scripts that should skip the final confirmation.

```bash
cf dns delete www.example.com A --content 192.0.2.10 --yes
cf dns delete example.com MX --content mx.example.net --priority 10 --yes
cf dns delete example.com CAA --content '0 issue "letsencrypt.org"' --yes
```

For MX records, supply the mail server as `--content`. Use `--priority` (`0`
through `65535`) to select a specific priority when several MX records use the
same server. A selector that matches multiple records stops before deletion.
Supply the full value for types with several fields, such as
`--content '10 5 5223 chat.example.net'` for SRV. For a LOC record with no
formatted content, supply the entire `data` object as JSON.
[Cloudflare DNS record fields](https://developers.cloudflare.com/api/dns/records/methods/list/)

When multiple matching records share a hostname and type, `dns delete` opens
a picker in the terminal. For example, `cf dns delete example.com MX` shows
the mail servers and their priorities, and `cf dns delete www.example.com A`
shows the matching IPv4 addresses. Deleting by hostname without a type also
opens the picker if any matched hostname has repeated records of one type.

The picker lists the records in scope and starts with nothing selected. Use
↑/↓ to move, Space to toggle, ←/→ to scroll long details, Enter to review,
and Esc to cancel. Basic terminals use a numbered list. After confirmation,
only selected records are deleted by ID.
[Cloudflare DNS record fields](https://developers.cloudflare.com/api/dns/records/methods/list/) ·
[Cloudflare Delete DNS Record API](https://developers.cloudflare.com/api/dns/records/methods/delete/)

`dns delete NAME [NAME ...]` checks every requested owner before showing a
picker or a confirmation prompt. If any owner has no matches, deletion stops.

`dns delete NAME --include-subdomains` selects records at `NAME` and at every
descendant owner name in the same zone. For example, deleting
`a.example.com` this way includes `a.example.com` and
`anything-else.a.example.com`, but not the sibling `b.example.com`. Supplying
an optional record type applies that filter to both the requested owner and
its descendants. When the picker is skipped, the confirmation shows the
matches. Without `--content`, `--yes`, `--force`, and `-f` delete all matches
without a prompt. `dns del` and `dns rm` accept the same options.
Using the zone apex as `NAME` with `--include-subdomains` selects every DNS
record in that zone that matches the optional type filter.
DNS record pagination is fail-closed: page metadata must remain stable, each
page is limited to the requested 100 records, and in-memory record operations
stop at the documented default Enterprise account quota of one million records.

## DNS import

`dns import [FILE|-]` reads a relaxed BIND zone format with optional TTL and
`IN` fields. Omitting the input file, or naming it `-`, reads the zone text from
standard input:

```bash
pbpaste | cf dns import
```

When no `--zone` or `$ORIGIN` is supplied, omitted trailing dots are implied,
so `www.example.com CNAME origin.example.com` contains two absolute names. A
zone supplies the origin for standard relative names, so this is equivalent:

```bash
printf '%s\n' 'www CNAME origin' | cf dns import - --zone example.com --dry-run
```

The import's RRset decisions and final confirmation are read from the
controlling terminal rather than standard input, so the piped form remains
interactive at a terminal. In an environment without a controlling terminal,
use `--yes` to skip the final confirmation and supply `--rrset`, `--force`, or
`--replace-rrset` whenever the plan needs an RRset decision. `--dry-run` can
inspect the complete plan without making a write or requiring final
confirmation.

Proxy-eligible records use the normal DNS defaults; a record can
override them with the BIND-valid comments `; --proxy` or `; --no-proxy`, and
Cloudflare's `; cf_tags=cf-proxied:true|false` annotation is also understood.
Per-record annotations take precedence over the command-wide `--proxy`,
`--no-proxy`, or `--proxied` override. Cloudflare's JSON-quoted tag values are
decoded, comments and custom tags are preserved, and `cf-flatten-cname` maps to
the corresponding per-record CNAME setting.

Every incoming record preserves its human comment from the BIND input. Genuine
additions receive the same automatic attribution as `dns add`: Free zones
append compact `A:<email>`, while paid zones append
`Added by: Full Name <email>`.

With `--replace-rrset`, an incoming record receives edit attribution only when
it can be safely paired with an existing record of the same type: either it is
an exact record match, or it is the sole remaining one-to-one pairing. That
replacement preserves the existing record's prior attribution and uses
`E:<email>` on Free zones or `Edited by: Full Name <email>` on paid zones; the
normal rule that avoids repeating an already-attributed actor still applies.
Ambiguous replacement posts and genuinely new records use `A:<email>` or
`Added by` instead. The plan displays the complete final comment that will be
stored, so it can be reviewed before the batch write.

```bind
$ORIGIN example.com.
$TTL 300
@     IN TXT "google-site-verification=..."
www   IN A   192.0.2.10 ; --no-proxy
api   60 AAAA 2001:db8::10 ; cf_tags=cf-proxied:true
```

`$ORIGIN`, `$TTL`, omitted owners, quoted/split TXT strings, and parenthesized
records are supported. `$INCLUDE`, `$GENERATE`, and other directives are
rejected by this locally planned import. Records must be types accepted by
Cloudflare's Create DNS Record API; provider-managed zone-file records such as
SOA are rejected before any change. Escaped DNS-name labels and arbitrary
non-UTF-8 record text are also rejected rather than being transformed by the
JSON API. When a zone ID is supplied, the command
resolves its zone name so `@` and other relative owners have the correct origin
and every owner can be checked for zone membership. Input is capped at
Cloudflare's documented 256 KiB zone-file limit.

The command parses and validates the whole file, then plans changes per RRset.
New records and unique ordinary TXT values are added automatically. Exact
records already present are reported as unchanged. A distinct existing
non-TXT RRset prompts for add, replace, skip, or abort; replacement makes the
incoming group the complete `(name, type)` RRset. Policy TXT records such as
SPF, DKIM, DMARC, MTA-STS, and TLS-RPT remain singleton-safe and cannot be
added alongside a different policy of the same family.

For automation, `--rrset` adds legal distinct members but aborts the whole
import on a duplicate or singleton conflict. `--force` warns and skips
duplicates or conflicts while applying the remaining safe changes.
`--replace-rrset` replaces each touched RRset. `--dry-run` prints the complete
plan, and `--yes` skips only its final confirmation (it does not invent an
interactive conflict choice). Once confirmed, the plan is sent as one
Cloudflare DNS batch; it is never split. Cloudflare applies that request
transactionally, although propagation is not atomic. The CLI currently caps an
import at the all-plan-safe Free-zone limit of 200 operations; Cloudflare permits
up to 3,500 on paid zones, but the CLI does not yet infer the zone plan. Explicit
TTLs likewise use the all-plan range of 60 through 86,400 seconds (or `1` for
automatic). See Cloudflare's
[zone-file import guidance](https://developers.cloudflare.com/dns/manage-dns-records/how-to/import-and-export/)
and [batch record documentation](https://developers.cloudflare.com/dns/manage-dns-records/how-to/batch-record-changes/).

Imports apply the same owner-wide A/AAAA proxy check before planning the batch.
Mixed proxy intent for imported A/AAAA records at one owner is rejected.
Interactive imports can explicitly add a DNS-only request as proxied or skip
the owner; `--rrset` aborts owner-wide proxy impacts, while `--force` warns and
either proceeds with an intentional proxy enablement or skips an unachievable
DNS-only addition. `--replace-rrset` remains type-scoped: it never deletes the
other address family, evaluates the projected final owner state, and refuses a
DNS-only replacement if a proxied sibling would survive.

## R2 S3 API

`cf` also talks directly to R2's S3-compatible API with AWS
Signature Version 4 credentials; it does not route these commands through the
Cloudflare REST API or attach `CF_API_TOKEN`:

```bash
export CF_R2_ACCOUNT_ID=0123456789abcdef0123456789abcdef
export CF_R2_ACCESS_KEY_ID=...
export CF_R2_SECRET_ACCESS_KEY=...

cf r2 buckets
cf r2 list media --prefix images/ --delimiter /
cf r2 get media images/logo.png --output logo.png
cf r2 put media images/logo.png --file logo.png --content-type image/png
cf r2 delete media images/old.png --yes
cf r2 presign get media images/logo.png --expires 3600
```

Credential families are selected without mixing values, in this order:
`CF_R2_*`, `R2_*`, then `AWS_*`. The matching optional session token is used
for temporary credentials. The account ID comes from `CF_R2_ACCOUNT_ID`, then
`R2_ACCOUNT_ID`, then `CF_ACCOUNT_ID`. `--jurisdiction default|eu|fedramp`
selects only Cloudflare's documented fixed endpoint for that jurisdiction;
custom and ambient AWS endpoint overrides are not used. Signing always uses
region `auto`. Requests use path-style addressing on that exact account host,
and bucket names are validated against R2's lowercase, numeric, and hyphen
rules. AWS-reserved alias suffixes are refused so SDK-only access-point, MRAP,
or S3 Express behavior cannot change the endpoint or authentication flow.

`put` is create-only by default (`If-None-Match: *`); use `--overwrite` or
`--if-match` deliberately. `delete` prompts unless `--yes` is supplied.
`--dry-run` for either mutation validates and prints the plan without loading
credentials, reading stdin, signing, or opening a network connection. File
uploads stream from disk. Stdin uploads use a private bounded temporary file so
they can be signed safely, and reject data beyond R2's documented single-request
ceiling of 5 GiB minus 5 MiB. Downloads to files are written atomically, and
redirects are not followed. JSON listings are assembled atomically in a bounded
64 MiB spool; use text output for larger inventories, or `--limit` for object
listings. Larger uploads need a multipart-capable S3 tool.

`r2 buckets` follows [R2 continuation tokens](https://developers.cloudflare.com/r2/api/s3/extensions/#listbuckets)
from the XML response or HTTP headers. Missing or repeated tokens on
truncated pages cause an error. For `r2 list`, objects and common prefixes
both count towards `--limit`. The CLI checks each page's continuation tokens
before printing any entries from that page, even when it would satisfy the
limit. Reaching the limit stops further page requests.

Presigned URLs support GET, PUT, HEAD, and DELETE, with expirations up to seven
days. PUT presigns are also create-only by default, and an explicitly requested
content type is included in the signed required headers.

The implementation follows Cloudflare's official
[AWS SDK for Go example](https://developers.cloudflare.com/r2/examples/aws/aws-sdk-go/),
[S3 compatibility matrix](https://developers.cloudflare.com/r2/api/s3/api/),
[bucket naming guidance](https://developers.cloudflare.com/r2/buckets/create-buckets/),
[presigned URL guidance](https://developers.cloudflare.com/r2/api/s3/presigned-urls/),
and [jurisdiction endpoint guidance](https://developers.cloudflare.com/r2/reference/data-location/#using-jurisdictions-with-the-s3-api).
Its automated coverage uses local capturing clients and loopback servers, not
production R2 calls.

## Development and verification

```bash
./scripts/check
```

The check validates formatting, static analysis, unit tests, embedded assets,
and the repository's full offline acceptance suite against a temporary `cf`
binary. The test-only transport routes requests through `tests/mock-curl`;
normal builds always use native HTTP. Tests do not contact Cloudflare.

The [CI workflow](.github/workflows/ci.yml) runs on pushes and pull requests.
It installs dependencies, disables Go module downloads for the checks,
runs `./scripts/check` with Bash, Zsh, Fish and ShellCheck installed,
and runs `go test -race -count=1 ./...` on the clean checkout.
The race detector needs a C compiler and CGO. Local checks report when
Fish or ShellCheck is unavailable. Run the shell suite through `./scripts/check`
so it uses the test binary. The standalone runner rejects production builds.

Both `scripts/check` and `scripts/build` capture and operate on one immutable
index snapshot rather than the potentially different working tree. With no
staged changes they require a clean, fully tracked source tree. They reject a
success result if the live index changes while the snapshot operation runs.
The snapshot is materialized directly from verified raw Git blobs, with Git
checkout filters and caller-provided Git/Go override settings disabled. Builds
also verify the module cache against `go.sum` before compiling.
An index guard rejects dotenv secrets, local exports, build artifacts, symlinks,
submodules, and unmerged entries even if an ignore rule was bypassed forcibly.

The final shell definitions are maintained under `completions/`, mirrored in
`internal/app/assets/completions/`, and embedded directly into the executable.
The embedded copies are checked byte-for-byte against the published files.
Refresh `cf-api.tsv` from Cloudflare's official OpenAPI schema with
`scripts/update-api-completions`. Canonical refreshes download the immutable
commit and verify both the schema and generated-catalog SHA-256 values recorded
in `scripts/cloudflare-openapi.lock`; update that lock deliberately when adopting
a newer schema or reviewed generator output. The declarative core vocabulary and its
generated implementation references live under `completions/spec.json`,
`completions/templates/`, and `completions/reference/`; update those references
with `scripts/generate-completions` when the shared core changes. The published
and embedded definitions include the complete DNS import, profile, open, AI
Gateway, WAF managed rules, and R2 command layers.

## Shell completion

Load the generated definition for your shell:

```bash
# Bash
source <(cf completion bash)

# Zsh
source <(cf completion zsh)

# Fish
cf completion fish | source
```

Add the matching command to your shell startup file for future sessions.

Generic `api` completion is backed by the embedded Cloudflare OpenAPI catalog.
It completes endpoint paths and parameter names, documented enum/default/example
values after `name=` or `Header:`, and compact JSON request-body scaffolds after
`--data`. The body scaffolds redact credential-like example fields and are
bounded in size. These metadata suggestions are fully offline; only the
separately documented account, Rules Lists, and live resource discovery features
can perform read-only completion lookups.

The emitted Bash, Zsh, and Fish definitions include command, alias, option,
file, and bounded-value completion for the complete `cf` command suite,
including DNS import, profile, open, and R2.
