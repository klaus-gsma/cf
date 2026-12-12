package app

import (
	"io"
	"net"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

type redirectOptions struct {
	redirectSpec
	host, zone                       string
	subdomains                       []string
	testURLs                         redirectPreviewURLs
	dryRun, json                     bool
	pattern, preservePath, dropQuery bool
}

func (a *App) runRedirect(args []string) error {
	if len(args) == 0 {
		_, err := io.WriteString(a.out, helpText(a.out, "redirect"))
		return err
	}
	if isRedirectTemplateCommand(args) {
		return a.showRedirectTemplates(args[1:])
	}
	switch args[0] {
	case "simulate":
		return a.runRuleSimulation("redirect simulate", args[1:])
	case "test":
		return a.runRedirectTest(args[1:])
	case "audit":
		return a.runRedirectAudit(args[1:])
	case "export", "import", "copy":
		return a.runRedirectPortability(args)
	case "add":
	default:
		return a.manageRedirect(args)
	}
	o, err := parseRedirectAdd(args[1:])
	if err != nil {
		return err
	}
	if o.zone == "" {
		o.zone = a.env.Get("CF_ZONE_ID")
	}
	// A zone ID must be resolved before expanding relative hosts like @.
	// Names and fully qualified patterns can be validated without a lookup.
	var zone zoneRef
	if o.pattern {
		name := normalizeDNSName(o.zone)
		if isHexID(o.zone) {
			zone, err = a.resolveRedirectScope(o.zone)
			if err != nil {
				return err
			}
			name = zone.Name
		}
		if err := o.buildPattern(name); err != nil {
			return err
		}
	}
	if zone.ID == "" {
		zone, err = a.resolveRedirectZone(o.host, o.zone)
		if err != nil {
			return err
		}
	} else if !dnsNameInZone(o.host, zone.Name) {
		return failf("Source host %s is outside zone %s.", o.host, zone.Name)
	}
	if err := o.testURLs.checkZone(zone.Name); err != nil {
		return err
	}
	return a.addRedirectRule(zone, o)
}

func parseRedirectAdd(args []string) (redirectOptions, error) {
	var o redirectOptions
	var matchOptions redirectMatchOptions
	var template string
	var positional []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		flag, _, _ := strings.Cut(arg, "=")
		switch {
		case isDryRunFlag(arg):
			o.dryRun = true
		case flag == "--test-url":
			if err := o.testURLs.add(args, &i); err != nil {
				return o, err
			}
		case arg == "--disabled":
			o.disabled = true
		case arg == "--wildcard":
			o.pattern = true
		case arg == "--preserve-path":
			o.preservePath = true
		case arg == "--prefix":
			matchOptions.prefix = true
		case arg == "--ignore-trailing-slash":
			matchOptions.ignoreTrailingSlash = true
		case arg == "--ignore-query":
			matchOptions.ignoreQuery = true
		case arg == "--preserve-query-string":
			o.preserveQuery = true
		case arg == "--no-preserve-query-string":
			o.dropQuery = true
		case arg == "--json":
			o.json = true
		case flag == "--subdomain" || flag == "--subdomains":
			names, err := redirectSubdomainValues(args, &i, flag)
			if err != nil {
				return o, err
			}
			o.subdomains = append(o.subdomains, names...)
		case flag == "--template":
			if template != "" {
				return o, failf("Specify --template only once.")
			}
			value, err := requiredOptionValue(args, &i)
			if err != nil {
				return o, err
			}
			template = value
		case flag == "--name":
			if o.name != "" {
				return o, failf("Specify --name only once.")
			}
			name, err := requiredOptionValue(args, &i)
			if err != nil {
				return o, err
			}
			if err := validateRedirectName(name); err != nil {
				return o, err
			}
			o.name = name
		case flag == "--zone":
			if o.zone != "" {
				return o, failf("Specify --zone only once.")
			}
			value, err := requiredOptionValue(args, &i)
			if err != nil {
				return o, err
			}
			o.zone = strings.TrimSpace(value)
		case strings.HasPrefix(arg, "-"):
			return o, failf("Unknown redirect add option %q.", arg)
		default:
			positional = append(positional, arg)
		}
	}
	if o.preserveQuery && o.dropQuery {
		return o, failf("Choose either --preserve-query-string or --no-preserve-query-string.")
	}
	if template == "" {
		template, positional = redirectTemplatePhrase(positional)
	}
	if template != "" {
		if o.pattern || matchOptions != (redirectMatchOptions{}) {
			return o, failf("A template defines its own match. Omit --wildcard, --prefix, --ignore-query and --ignore-trailing-slash.")
		}
		t, err := lookupRedirectTemplate(template)
		if err != nil {
			return o, err
		}
		template = t.Name
		if len(positional) > 2 {
			return o, failf("A template replaces the source and destination. Supply only a zone and optional status.")
		}
		// Expand before the normal zone and status checks so named and
		// hand-written redirects share validation, identity and loop checks.
		at := 0
		if len(positional) > 0 {
			if _, err := strconv.Atoi(positional[0]); err != nil {
				at = 1
			}
		}
		positional = slices.Insert(positional, at, t.Source, t.Destination)
		o.pattern = true
	}
	if len(o.subdomains) > 0 && template != "subdomains-to-apex" {
		return o, failf("--subdomain and --subdomains are only available with --template subdomains-to-apex.")
	}
	if n := len(positional); n >= 3 {
		last := positional[n-1]
		if _, err := strconv.Atoi(last); err == nil || n == 4 || strings.Contains(positional[0], "://") {
			switch last {
			case "301", "302", "307", "308":
				o.status, _ = strconv.Atoi(last)
			default:
				return o, failf("Redirect type must be an HTTP status code: 301, 302, 307, or 308.")
			}
			positional = positional[:n-1]
		}
	}
	if len(positional) == 3 {
		if o.zone != "" || positional[0] == "" {
			return o, failf("Supply one zone, either before the source or with --zone.")
		}
		// Never turn a mistyped status after two hostnames into a redirect
		// from the second hostname to a relative label in the first zone.
		if o.status == 0 && !isHexID(positional[0]) {
			if _, err := normalizeCacheHost(positional[1]); err == nil {
				return o, failf("Expected a status code after the two hostnames. To give a zone separately, use --zone <name|id>.")
			}
		}
		o.zone, positional = positional[0], positional[1:]
	}
	if len(positional) != 2 {
		return o, failf("Usage: cf redirect add [<zone>] <source> <destination> [301|302|307|308] [options].")
	}
	if err := o.testURLs.validate(o.dryRun, o.zone); err != nil {
		return o, err
	}
	o.source, o.destination = positional[0], positional[1]
	sourcePath, _, _ := strings.Cut(o.source, "?")
	o.pattern = o.pattern || o.preservePath || !strings.Contains(o.source, "://") || strings.Contains(sourcePath, "*")
	if o.pattern {
		if matchOptions.prefix || matchOptions.ignoreTrailingSlash {
			return o, failf("Use a wildcard path instead of combining a pattern with --prefix or --ignore-trailing-slash.")
		}
		if o.status == 0 {
			o.status = 301
		}
		return o, nil
	}
	if o.status == 0 {
		return o, failf("Supply a status code after the destination URL: 301, 302, 307, or 308.")
	}
	src, err := parseRedirectURL(o.source, true)
	if err != nil {
		return o, err
	}
	if err := checkRedirectPath(src); err != nil {
		return o, err
	}
	dst, err := parseRedirectURL(o.destination, false)
	if err != nil {
		return o, err
	}
	if strings.Contains(o.destination, "${") || strings.Contains(dst.EscapedPath(), "*") {
		return o, failf("A destination capture needs a source wildcard. Use a source ending in /* or use --preserve-path with two origins.")
	}
	if (matchOptions.prefix || matchOptions.ignoreQuery) && (src.RawQuery != "" || src.ForceQuery) {
		return o, failf("Use a source URL without a query string with --prefix or --ignore-query.")
	}
	o.match = matchOptions.build(src)
	if utf8.RuneCountInString(o.match.expression()) > 4096 {
		return o, failf("The redirect match exceeds Cloudflare's 4096-character rule expression limit.")
	}
	// Check the URL the browser will request after Cloudflare applies the action.
	if o.preserveQuery {
		dst.RawQuery, dst.ForceQuery = src.RawQuery, src.ForceQuery
	}
	for _, request := range redirectRequests(*dst) {
		if o.match.matches(request) {
			return o, failf("The destination matches the redirect source and would cause a loop.")
		}
	}
	o.source, o.host = src.String(), src.Hostname()
	return o, nil
}

func checkRedirectPath(src *url.URL) error {
	// Don't silently change which path the operator asked us to redirect.
	if canonical := normalizedRedirectURL(*src, true).EscapedPath(); canonical != src.EscapedPath() {
		return failf("Source path %q is ambiguous under URL normalization. Use %q.", src.EscapedPath(), canonical)
	}
	return nil
}

// A zone can use no optional normalization, RFC 3986, or Cloudflare
// normalization. Fragments are never part of an incoming request.
func redirectRequests(target url.URL) [3]string {
	target.Fragment, target.RawFragment = "", ""
	return [3]string{target.String(), normalizedRedirectURL(target, false).String(), normalizedRedirectURL(target, true).String()}
}

// RFC 3986 normalizes unreserved percent escapes and dot segments. Cloudflare
// normalization additionally merges consecutive literal slashes.
func normalizedRedirectURL(u url.URL, mergeSlashes bool) *url.URL {
	path := u.EscapedPath()
	var normalized strings.Builder
	for i := 0; i < len(path); i++ {
		if path[i] == '%' { // EscapedPath always returns valid percent escapes.
			escape := path[i : i+3]
			decoded, _ := url.PathUnescape(escape)
			c := decoded[0]
			if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("-._~", rune(c)) {
				normalized.WriteByte(c)
			} else {
				normalized.WriteString(strings.ToUpper(escape))
			}
			i += 2
			continue
		}
		if !mergeSlashes || path[i] != '/' || i == 0 || path[i-1] != '/' {
			normalized.WriteByte(path[i])
		}
	}
	u.RawPath = normalized.String()
	u.Path, _ = url.PathUnescape(u.RawPath)
	return u.ResolveReference(&u)
}

// Canonicalize the authority and the root path for matching. Keep escaped
// path segments, case, query order and trailing slashes intact.
func parseRedirectURL(raw string, source bool) (*url.URL, error) {
	label := "Destination"
	if source {
		label = "Source"
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || u.User != nil || strings.Contains(raw, "\\") || !utf8.ValidString(raw) || strings.IndexFunc(raw, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) >= 0 {
		return nil, failf("%s must be an absolute HTTP or HTTPS URL without credentials or whitespace.", label)
	}
	if source && strings.Contains(raw, "#") {
		return nil, failf("Source URLs cannot include a fragment; browsers do not send fragments in requests.")
	}
	if _, err := url.QueryUnescape(u.RawQuery); err != nil {
		return nil, failf("%s URL contains an invalid percent escape in its query string.", label)
	}
	host := strings.ToLower(u.Hostname())
	if strings.ContainsAny(u.Host, "[]") && !(strings.HasPrefix(u.Host, "[") && strings.Contains(host, ":") && net.ParseIP(host) != nil) {
		return nil, failf("%s URL has an invalid bracketed host.", label)
	}
	// net/url preserves RawQuery verbatim. Encode characters browsers escape in
	// HTTP(S) queries, while keeping existing escapes, separators and order.
	var query strings.Builder
	for _, c := range u.RawQuery {
		if c > 127 || strings.ContainsRune(`"'<>`, c) {
			query.WriteString(url.QueryEscape(string(c)))
		} else {
			query.WriteRune(c)
		}
	}
	u.RawQuery = query.String()
	port := u.Port()
	if port != "" {
		n, err := strconv.ParseUint(port, 10, 16)
		if err != nil || n == 0 {
			return nil, failf("%s URL has an invalid port.", label)
		}
		port = strconv.FormatUint(n, 10)
	} else if strings.HasSuffix(u.Host, ":") {
		return nil, failf("%s URL has an empty port.", label)
	}
	if source {
		if _, err := normalizeCacheHost(host); err != nil || net.ParseIP(host) != nil {
			return nil, failf("Source must use a DNS hostname in a Cloudflare zone (use Punycode for internationalized names).")
		}
	}
	if u.Scheme == "http" && port == "80" || u.Scheme == "https" && port == "443" {
		port = ""
	}
	if port != "" {
		u.Host = net.JoinHostPort(host, port)
	} else if strings.Contains(host, ":") {
		u.Host = "[" + host + "]"
	} else {
		u.Host = host
	}
	if u.Path == "" {
		u.Path = "/"
	}
	return u, nil
}

func (a *App) resolveRedirectScope(hint string) (zoneRef, error) {
	if !isHexID(hint) {
		if _, err := normalizeCacheHost(hint); err != nil || strings.TrimSpace(hint) != hint {
			return zoneRef{}, failf("Supply a valid zone name or ID.")
		}
	}
	accountID, err := a.defaultAccountFilter()
	if err != nil {
		return zoneRef{}, err
	}
	if !isHexID(hint) {
		return a.resolveNamedZone(normalizeDNSName(hint), accountID)
	}
	id := strings.ToLower(hint)
	zone, err := a.hydrateZoneRef(a.ctx, zoneRef{ID: id, Name: id})
	if err != nil {
		return zoneRef{}, err
	}
	if _, err := normalizeCacheHost(zone.Name); err != nil || accountID != "" && !strings.EqualFold(zone.AccountID, accountID) {
		return zoneRef{}, failf("Zone %s does not match the selected account or has an invalid name.", id)
	}
	return zone, nil
}

func (a *App) resolveRedirectZone(host, hint string) (zoneRef, error) {
	if hint != "" {
		if !isHexID(hint) && !dnsNameInZone(host, hint) {
			return zoneRef{}, failf("Source host %s is outside zone %s.", host, hint)
		}
		zone, err := a.resolveRedirectScope(hint)
		if err == nil && !dnsNameInZone(host, zone.Name) {
			return zoneRef{}, failf("Source host %s is outside zone %s.", host, zone.Name)
		}
		return zone, err
	}
	accountID, err := a.defaultAccountFilter()
	if err != nil {
		return zoneRef{}, err
	}
	zones, err := a.listZoneCandidates("", accountID)
	if err != nil {
		return zoneRef{}, err
	}
	var best zoneRef
	ambiguous := false
	for _, z := range zones {
		z.Name = normalizeDNSName(z.Name)
		if !dnsNameInZone(host, z.Name) {
			continue
		}
		if accountID != "" && !strings.EqualFold(z.AccountID, accountID) {
			return zoneRef{}, failf("Cloudflare returned a matching zone outside the selected account.")
		}
		if len(z.Name) > len(best.Name) {
			best, ambiguous = z, false
		} else if z.Name == best.Name && !strings.EqualFold(z.ID, best.ID) {
			ambiguous = true
		}
	}
	if ambiguous {
		return zoneRef{}, failf("Multiple accessible zones match %s; select an account with cf use or pass --zone <zone-id>.", best.Name)
	}
	if best.ID == "" {
		return zoneRef{}, failf("No accessible zone contains source hostname %s.", host)
	}
	return best, nil
}
