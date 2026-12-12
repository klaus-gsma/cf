package app

import (
	"io"
	"net"
	"net/url"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

type redirectOptions struct {
	staticRedirect
	host, zone   string
	dryRun, json bool
}

func (a *App) runRedirect(args []string) error {
	if len(args) == 0 {
		_, err := io.WriteString(a.out, renderCommandHelp("redirect", helpCommandName))
		return err
	}
	if args[0] != "add" {
		return failf("Unknown redirect command %q; use cf redirect add.", args[0])
	}
	o, err := parseRedirectAdd(args[1:])
	if err != nil {
		return err
	}
	if o.zone == "" {
		o.zone = a.env.Get("CF_ZONE_ID")
	}
	zone, err := a.resolveRedirectZone(o.host, o.zone)
	if err != nil {
		return err
	}
	return a.addRedirectRule(zone, o.staticRedirect, o.dryRun, o.json)
}

func parseRedirectAdd(args []string) (redirectOptions, error) {
	var o redirectOptions
	var matchOptions redirectMatchOptions
	var positional []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "--dry-run" || arg == "-n":
			o.dryRun = true
		case arg == "--prefix":
			matchOptions.prefix = true
		case arg == "--ignore-trailing-slash":
			matchOptions.ignoreTrailingSlash = true
		case arg == "--ignore-query":
			matchOptions.ignoreQuery = true
		case arg == "--preserve-query-string":
			o.preserveQuery = true
		case arg == "--json":
			o.json = true
		case arg == "--zone" || strings.HasPrefix(arg, "--zone="):
			if o.zone != "" {
				return o, failf("Specify --zone only once.")
			}
			_, value, inline := strings.Cut(arg, "=")
			if !inline {
				i++
				if i == len(args) || strings.HasPrefix(args[i], "-") {
					return o, failf("--zone requires a zone name or ID.")
				}
				value = args[i]
			}
			o.zone = strings.TrimSpace(value)
			if o.zone == "" {
				return o, failf("--zone requires a zone name or ID.")
			}
		case strings.HasPrefix(arg, "-"):
			return o, failf("Unknown redirect add option %q.", arg)
		default:
			positional = append(positional, arg)
		}
	}
	if len(positional) != 3 {
		return o, failf("Usage: cf redirect add <source-url> <destination-url> <301|302|307|308> (separate arguments with ordinary spaces).")
	}
	switch positional[2] {
	case "301", "302", "307", "308":
		o.status, _ = strconv.Atoi(positional[2])
	default:
		return o, failf("Redirect type must be an HTTP status code: 301, 302, 307, or 308.")
	}
	src, err := parseRedirectURL(positional[0], true)
	if err != nil {
		return o, err
	}
	// A full_uri rule compares a literal after the zone's URL normalization.
	// Don't silently change which path the operator asked us to redirect.
	if canonical := normalizedRedirectURL(*src, true).EscapedPath(); canonical != src.EscapedPath() {
		return o, failf("Source path %q is ambiguous under URL normalization. Use %q.", src.EscapedPath(), canonical)
	}
	dst, err := parseRedirectURL(positional[1], false)
	if err != nil {
		return o, err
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
	o.source, o.destination, o.host = src.String(), positional[1], src.Hostname()
	return o, nil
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

func (a *App) resolveRedirectZone(host, hint string) (zoneRef, error) {
	accountID, err := a.defaultAccountFilter()
	if err != nil {
		return zoneRef{}, err
	}
	if hint != "" {
		var zone zoneRef
		if isHexID(hint) {
			id := strings.ToLower(hint)
			zone, err = a.hydrateZoneRef(a.ctx, zoneRef{ID: id, Name: id})
		} else {
			name := normalizeDNSName(hint)
			if !dnsNameInZone(host, name) {
				return zoneRef{}, failf("Source host %s is outside zone %s.", host, hint)
			}
			zone, err = a.resolveNamedZone(name, accountID)
		}
		if err != nil {
			return zoneRef{}, err
		}
		if !dnsNameInZone(host, zone.Name) || accountID != "" && !strings.EqualFold(zone.AccountID, accountID) {
			return zoneRef{}, failf("Zone %s does not match the source hostname and selected account.", zone.Name)
		}
		return zone, nil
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
