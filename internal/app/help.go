package app

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

var (
	helpCommandName     = helpExecutableName(os.Args[0])
	baseUsageText       = mustHelpText("usage", helpCommandName)
	r2UsageText         = mustHelpText("r2", helpCommandName)
	aigUsageText        = mustHelpText("aig", helpCommandName)
	wafUsageText        = mustHelpText("waf", helpCommandName)
	zoneUsageText       = mustHelpText("zone", helpCommandName)
	userUsageText       = mustHelpText("user", helpCommandName)
	usageText           = addAccessUsage(addGoOpenUsage(addGoProfileUsage(addGoDNSUsage(addR2Usage(baseUsageText, helpCommandName), helpCommandName), helpCommandName), helpCommandName), helpCommandName)
	apiUsageText        = mustHelpText("api", helpCommandName)
	authUsageText       = mustHelpText("auth", helpCommandName)
	profileUsageText    = renderHelpCommand(profileHelpTemplate, helpCommandName)
	openUsageText       = renderHelpCommand(openHelpTemplate, helpCommandName)
	useUsageText        = mustHelpText("use", helpCommandName)
	listsUsageText      = mustHelpText("lists", helpCommandName)
	settingsUsageText   = mustHelpText("settings", helpCommandName)
	wordpressUsageText  = mustHelpText("wordpress", helpCommandName)
	completionUsageText = mustHelpText("completion", helpCommandName)
)

var (
	dnsUsageText        = mustScopedUsageText(usageText, helpCommandName, "dns")
	kvUsageText         = mustScopedUsageText(usageText, helpCommandName, "kv")
	cacheUsageText      = mustScopedUsageText(usageText, helpCommandName, "cache")
	cacheRulesUsageText = mustScopedUsageText(usageText, helpCommandName, "cache rules")
)

func mustScopedUsageText(text, command, scope string) string {
	prefix := "  " + command + " " + scope + " "
	lines := strings.Split(text, "\n")
	usage := make([]string, 0)
	inUsage := false
	for _, line := range lines {
		if line == "Usage:" {
			inUsage = true
			continue
		}
		if !inUsage {
			continue
		}
		if line == "" {
			break
		}
		if strings.HasPrefix(line, prefix) {
			usage = append(usage, line)
		}
	}
	if len(usage) == 0 {
		panic(fmt.Sprintf("help text has no usage lines for %s %s", command, scope))
	}
	return "Usage:\n" + strings.Join(usage, "\n") + "\n"
}

const openHelpTemplate = `Usage:
  cf open <zone-name|zone-id> [dns]

Open a Cloudflare zone in the system's default browser. The command resolves
the zone and its account before constructing the dashboard URL.

Destinations:
  dns   Open the zone's DNS records page

With no destination, the zone overview is opened:
  https://dash.cloudflare.com/<account-id>/<zone-name>

The dns destination opens:
  https://dash.cloudflare.com/<account-id>/<zone-name>/dns/records

Examples:
  cf open example.com
  cf open example.com dns

Cloudflare documentation:
  https://developers.cloudflare.com/fundamentals/account/find-account-and-zone-ids/
  https://developers.cloudflare.com/dns/zone-setups/full-setup/setup/
`

const profileHelpTemplate = `Usage:
  cf profile [get|show] [--json]
  cf profile set <field=value>... [--json]

View or update the authenticated Cloudflare user's profile. With no action,
profile behaves like profile get; show is an alias for get.

Writable fields:
  first_name   Given name (maximum 60 characters)
  last_name    Family name (maximum 60 characters)
  country      Country (maximum 30 characters)
  telephone    Telephone number (maximum 20 characters)
  zipcode      Postal or ZIP code (maximum 20 characters)

An empty assignment such as telephone= sends an empty string.
The text null is treated as a literal value, not as a special deletion marker.

Permissions:
  Reading requires User Details Read or User Details Write. Updating requires
  User Details Write.

Examples:
  cf profile
  cf profile show --json
  cf profile set first_name=Jamie last_name=Smith
  cf profile set country=GB telephone='+44 20 7946 0000' zipcode='SW1A 1AA'

Cloudflare API:
  https://developers.cloudflare.com/api/resources/user/methods/get/
  https://developers.cloudflare.com/api/resources/user/methods/edit/
`

func addGoProfileUsage(text, command string) string {
	usageAnchor := "  " + command + " auth verify [--account <name|id>] [--token-file <path>] [--json]\n"
	usage := "  " + command + " profile [get|show] [--json]\n" +
		"  " + command + " profile set <field=value>... [--json]\n"
	if strings.Contains(text, usageAnchor) {
		text = strings.Replace(text, usageAnchor, usageAnchor+usage, 1)
	}
	exampleAnchor := "  " + command + " auth verify\n"
	examples := "  " + command + " profile\n" +
		"  " + command + " profile set first_name=Jamie last_name=Smith\n"
	if strings.Contains(text, exampleAnchor) {
		text = strings.Replace(text, exampleAnchor, exampleAnchor+examples, 1)
	}
	return text
}

func addGoOpenUsage(text, command string) string {
	usageAnchor := "  " + command + " profile set <field=value>... [--json]\n"
	usage := "  " + command + " open <zone-name|zone-id> [dns]\n"
	if strings.Contains(text, usageAnchor) {
		text = strings.Replace(text, usageAnchor, usageAnchor+usage, 1)
	}
	exampleAnchor := "  " + command + " profile set first_name=Jamie last_name=Smith\n"
	example := "  " + command + " open example.com dns\n"
	if strings.Contains(text, exampleAnchor) {
		text = strings.Replace(text, exampleAnchor, exampleAnchor+example, 1)
	}
	return text
}

func addGoDNSUsage(text, command string) string {
	sharedLine := "  " + command + " dns add <fqdn> <type> <content> [--proxied true|false] [--ttl <seconds|auto>] [--comment <text>] [--tag <tag>] [--tags <a,b,c>] [--zone <zone>]\n"
	goLine := strings.TrimSuffix(sharedLine, "\n") + " [--requested-by 'Full Name <email>'] [--rrset|--force] [--dry-run]\n"
	dummyLine := "  " + command + " dns add <fqdn> DUMMY [options] (equivalent to A 192.0.2.1)\n"
	dummySetLine := "  " + command + " dns set <fqdn> DUMMY [options] (replace A/AAAA/CNAME with A 192.0.2.1)\n"
	if strings.Contains(text, sharedLine) {
		text = strings.Replace(text, sharedLine, goLine+dummyLine+dummySetLine, 1)
	}
	caaLines := "  " + command + " dns caa add <fqdn> <flags> <tag> <value> [options]\n" +
		"  " + command + " dns caa add <fqdn> --bundle <aws|digicert|google|letsencrypt|sectigo> [options]\n" +
		"  " + command + " dns caa get <fqdn> [--zone <zone>]\n" +
		"  " + command + " dns caa delete <fqdn> <flags> <tag> <value> [--zone <zone>] [--yes|--force|-f] [--dry-run]\n" +
		"  " + command + " dns caa delete <fqdn> --bundle <aws|digicert|google|letsencrypt|sectigo> [--zone <zone>] [--yes|--force|-f] [--dry-run]\n" +
		"  " + command + " dns caa delete <fqdn> --all [--zone <zone>] [--yes|--force|-f] [--dry-run]\n"
	if strings.Contains(text, goLine) {
		text = strings.Replace(text, goLine, goLine+caaLines, 1)
	}
	sharedDeleteLine := "  " + command + " dns delete <fqdn> [<type>] [--zone <zone>] [--force|-f]\n"
	goDeleteLine := "  " + command + " dns delete <fqdn> [<fqdn> ...] [<type>] [--zone <zone>] [--include-subdomains] [--yes|--force|-f] [--dry-run]\n"
	if strings.Contains(text, sharedDeleteLine) {
		text = strings.Replace(text, sharedDeleteLine, goDeleteLine, 1)
	}
	bindCAADeleteLine := "  " + command + " dns remove <fqdn> [[<ttl>] IN] CAA <flags> <tag> <value> [--zone <zone>] [--yes|--force|-f] [--dry-run]\n"
	contentDeleteLines := "  " + command + " dns delete <fqdn> <type> --content <value> [--zone <zone>] [--yes|--force|-f] [--dry-run]\n" +
		"  " + command + " dns delete <fqdn> MX --content <mail-server> [--priority <0..65535>] [options]\n"
	spfLine := "  " + command + " dns spf <add|remove> <fqdn> <term> [--zone <zone>] [--dry-run]\n"
	if strings.Contains(text, goDeleteLine) {
		text = strings.Replace(text, goDeleteLine, goDeleteLine+contentDeleteLines+bindCAADeleteLine+spfLine, 1)
	}
	bindLine := "  " + command + " dns add <fqdn> [<ttl>] IN <type> <content> [options]\n"
	mxLines := "  " + command + " dns add <fqdn> [[<ttl>] IN] MX <priority> <mail-server> [options]\n" +
		"  " + command + " dns set <fqdn> [[<ttl>] IN] MX <priority> <mail-server> [options]\n"
	bindCAALine := "  " + command + " dns add <fqdn> [[<ttl>] IN] CAA <flags> <tag> <value> [options]\n" +
		"  " + command + " dns set <fqdn> [[<ttl>] IN] CAA <flags> <tag> <value> [options]\n"
	importLine := "  " + command + " dns import [file|-] [--zone <zone>] [--proxy|--no-proxy|--proxied true|false] [--comment <text>] [--requested-by 'Full Name <email>'] [--tag <tag>] [--tags <a,b,c>] [--rrset|--force|--replace-rrset] [--dry-run] [--yes]\n"
	backupLine := "  " + command + " dns backup <zone-or-host> [--zone <zone>] [--file [path]]\n"
	if strings.Contains(text, bindLine) {
		text = strings.Replace(text, bindLine, bindLine+mxLines+bindCAALine+importLine+backupLine, 1)
	}
	anchor := "  TTL defaults to auto; a BIND-style inline TTL is used unless --ttl is set.\n"
	guidance := "  Use --dry-run with dns add, set, delete, caa and spf changes to preview\n" +
		"  the results without writing. Deletion previews list all matches.\n" +
		"  dns set replaces a whole RRset. Multiple replacements use one batch.\n" +
		"  dns add rejects duplicates and a second SPF policy. Use dns spf to edit SPF.\n" +
		"  Distinct TXT values are added directly for ordinary TXT records. Other\n" +
		"  existing RRsets require confirmation, --rrset, or --force. With a duplicate,\n" +
		"  --rrset fails while --force warns and skips the write.\n" +
		"  dns get accepts URL-shaped names and uses only their hostname for zone\n" +
		"  inference and record filtering.\n" +
		"  dns backup writes Cloudflare's BIND export to stdout. Zone requests write the\n" +
		"  native export unchanged; host requests include only that exact owner name.\n" +
		"  Use --file to write <zone-or-host>.zone, or provide an explicit output path.\n" +
		"  dns caa add sends Cloudflare's structured flags, tag, and value fields. caa\n" +
		"  get/list shows CAA records. caa delete/remove matches one exact tuple, while\n" +
		"  --all removes every CAA record at the exact owner name.\n" +
		"  CAA bundles add issue and issuewild entries for each bundled issuer. Built-in\n" +
		"  bundles are aws, digicert, google, letsencrypt, and sectigo.\n" +
		"  Bundle deletion removes only matching bundle members and prompts unless a\n" +
		"  non-interactive deletion flag is supplied. Both --bundle NAME and =NAME work.\n" +
		"  Generic dns add and remove accept BIND-style NAME [TTL] IN CAA fields, and\n" +
		"  dns import accepts CAA records in BIND zone files.\n" +
		"  CAA create/get/delete aliases are documented in the README.\n" +
		"  dns add, dns set, and dns import use CF_FIRST_NAME + CF_LAST_NAME with\n" +
		"  CF_API_EMAIL (or CLOUDFLARE_EMAIL) for local attribution when all three\n" +
		"  values are present.\n" +
		"  A partial local identity is rejected; with neither name set, they fetch\n" +
		"  GET /user. These local values do not update the Cloudflare profile.\n" +
		"  On paid zones, new records append Added by with the user's full name and\n" +
		"  email; dns set appends Edited by only when that user is not already\n" +
		"  attributed. Free zones use compact R:<email>, A:<email>, and E:<email> markers.\n" +
		"  API tokens using GET /user require User Details Read.\n" +
		"  dns add, dns caa add, and dns import --requested-by 'Full Name <email>'\n" +
		"  append Requested by before Added by on paid zones, or R:<email> before\n" +
		"  A:<email> on Free zones. Import --comment, --requested-by, --tag, and\n" +
		"  --tags apply to every incoming record after preserving per-record metadata.\n" +
		"  Free-zone comments are hard-truncated to 100 characters, even within an\n" +
		"  email address; paid comments retain full names and are limited to 500. An\n" +
		"  incomplete compact segment is not treated as an identity. No comments may\n" +
		"  contain line breaks.\n" +
		"  dns delete opens a picker for multiple records with the same name and type.\n" +
		"  dns delete NAME TXT also opens the picker for a single record.\n" +
		"  dns delete --include-subdomains deletes records at the requested owner and\n" +
		"  descendant owners in the same zone, but never sibling owners. An optional\n" +
		"  record type applies to both the requested owner and its descendants. dns del,\n" +
		"  dns rm, and dns remove are aliases; --yes, --force, and -f all skip confirmation.\n" +
		"  A/AAAA proxy status applies to the whole owner; both address families are\n" +
		"  checked before add or import can change the effective proxy state.\n" +
		"  CNAME records targeting view.ceros.com default to DNS-only for dns add, dns\n" +
		"  set, and dns import. Explicit proxy flags override this default; an import's\n" +
		"  per-record ; --proxy annotation takes precedence over command-wide flags.\n" +
		"  Without --zone or $ORIGIN, dns import treats omitted trailing dots as absolute.\n" +
		"  With --zone or $ORIGIN, names without a trailing dot are relative to that origin.\n" +
		"  Direct add and set accept targets with or without a trailing dot.\n" +
		"  dns import reads relaxed BIND records, plans changes by RRset, and asks before\n" +
		"  one batch write. Omit file (or use -) to read the zone text from stdin. Any\n" +
		"  decisions and the final confirmation use the controlling terminal, not stdin.\n" +
		"  Without one, use --yes plus --rrset, --force, or --replace-rrset as needed.\n" +
		"  Planned additions preserve BIND human comments and append Added by attribution\n" +
		"  (A:<email> on Free zones). With --replace-rrset, an exact match or sole safe\n" +
		"  one-to-one pairing preserves prior attribution and uses Edited by (E:<email>\n" +
		"  on Free); ambiguous and new posts use Added by.\n" +
		"  The plan displays the final comment before the batch write.\n" +
		"  Use --dry-run to inspect the complete plan without writing.\n"
	if strings.Contains(text, anchor) {
		text = strings.Replace(text, anchor, anchor+guidance, 1)
	}
	exampleAnchor := "  " + command + " dns set selector._domainkey.example.com. IN CNAME selector.provider.example.\n"
	stdinExample := "  pbpaste | " + command + " dns import\n"
	caaExample := "  " + command + " dns caa add example.com 0 issue amazontrust.com\n"
	if strings.Contains(text, exampleAnchor) {
		text = strings.Replace(text, exampleAnchor, exampleAnchor+caaExample+stdinExample, 1)
	}
	environmentAnchor := "  CF_DEBUG=1 (log API request metadata without credentials or response bodies)\n"
	environment := "  CF_FIRST_NAME + CF_LAST_NAME + CF_API_EMAIL/CLOUDFLARE_EMAIL\n" +
		"    (optional local DNS attribution identity; overrides GET /user, not the profile)\n"
	if strings.Contains(text, environmentAnchor) {
		text = strings.Replace(text, environmentAnchor, environment+environmentAnchor, 1)
	}
	return text
}

func addR2Usage(text, command string) string {
	usageLine := "  " + command + " r2 <buckets|list|head|get|put|delete|presign> [options]\n"
	anchor := "  " + command + " completion refresh-lists\n"
	if strings.Contains(text, anchor) {
		text = strings.Replace(text, anchor, anchor+usageLine, 1)
	}
	environment := "  CF_R2_ACCESS_KEY_ID + CF_R2_SECRET_ACCESS_KEY (R2 S3 credentials)\n" +
		"  R2_ACCESS_KEY_ID/R2_SECRET_ACCESS_KEY or AWS_ACCESS_KEY_ID/AWS_SECRET_ACCESS_KEY (fallbacks)\n" +
		"  CF_R2_SESSION_TOKEN, R2_SESSION_TOKEN, or AWS_SESSION_TOKEN (optional temporary credential)\n" +
		"  CF_R2_ACCOUNT_ID or R2_ACCOUNT_ID (optional R2-specific account ID)\n" +
		"  CF_R2_JURISDICTION or R2_JURISDICTION (optional: default, eu, or fedramp)\n" +
		"  CF_R2_RETRIES (optional R2 S3 retry count; default: 2, maximum: 20)\n"
	environmentAnchor := "  CF_DEBUG=1 (log API request metadata without credentials or response bodies)\n"
	if strings.Contains(text, environmentAnchor) {
		text = strings.Replace(text, environmentAnchor, environment+environmentAnchor, 1)
	}
	return text
}

func helpExecutableName(argv0 string) string {
	name := filepath.Base(argv0)
	if name == "" || name == "." || strings.HasSuffix(name, ".test") {
		return "cf"
	}
	return name
}

func mustHelpText(name, command string) string {
	path := filepath.ToSlash(filepath.Join("assets", "help", name+".txt"))
	data, err := embeddedAssets.ReadFile(path)
	if err != nil {
		panic(fmt.Sprintf("read embedded help asset %s: %v", path, err))
	}
	text := string(data)
	if name == "api" {
		text = strings.Replace(
			text,
			"  Valid JSON is pretty-printed with json_pp when stdout is a terminal (or jq\n  when json_pp is unavailable). Pipes, redirections, and --output are not\n",
			"  Valid JSON is pretty-printed when stdout is a terminal. Pipes, redirections,\n  and --output are not\n",
			1,
		)
	}
	// The embedded help uses `cf` as its canonical command name. Render only
	// command tokens, leaving names such as cfargotunnel.com and cf-api untouched.
	return renderHelpCommand(text, command)
}

func renderHelpCommand(text, command string) string {
	var rendered strings.Builder
	for offset := 0; offset < len(text); {
		relative := strings.Index(text[offset:], "cf")
		if relative < 0 {
			rendered.WriteString(text[offset:])
			break
		}
		index := offset + relative
		rendered.WriteString(text[offset:index])
		if helpCommandBoundaryBefore(text, index) && helpCommandBoundaryAfter(text, index+2) {
			rendered.WriteString(command)
		} else {
			rendered.WriteString("cf")
		}
		offset = index + 2
	}
	return rendered.String()
}

func helpCommandBoundaryBefore(text string, index int) bool {
	if index == 0 {
		return true
	}
	switch text[index-1] {
	case ' ', '\t', '\n', '(', '|', '`':
		return true
	default:
		return false
	}
}

func helpCommandBoundaryAfter(text string, index int) bool {
	if index == len(text) {
		return true
	}
	switch text[index] {
	case ' ', '\t', '\n', ')', '`', ',', ';', ':':
		return true
	default:
		return false
	}
}
