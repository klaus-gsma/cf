package app

import (
	"net/url"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Match the authority and path separately. Captures can never include a
// scheme, a hostname or a query, even when an asterisk spans many segments.
type redirectPattern struct {
	scheme, path string
	hosts        []string
	excluded     []string // Exact hosts excepted from a wildcard.
	pathRE       *regexp.Regexp
}

func (p *redirectPattern) source() string {
	var sources []string
	for _, host := range p.hosts {
		source := host + p.path
		if p.scheme != "" {
			source = p.scheme + "://" + source
		}
		sources = append(sources, source)
	}
	source := strings.Join(sources, ", ")
	if len(p.excluded) != 0 {
		source += " except " + strings.Join(p.excluded, ", ")
	}
	return source
}

const redirectExclusion = " and not lower(http.host) in {"

func redirectHostTerm(host string) string {
	if strings.Contains(host, "*") {
		return "http.host wildcard " + redirectLiteral(host)
	}
	return "lower(http.host) eq " + redirectLiteral(host)
}

func (p *redirectPattern) expression() string {
	var terms []string
	for _, host := range p.hosts {
		terms = append(terms, redirectHostTerm(host))
	}
	expr := strings.Join(terms, " or ")
	if len(terms) > 1 && (p.scheme != "" || p.path != "/*" || len(p.excluded) != 0) {
		expr = "(" + expr + ")"
	}
	if len(p.excluded) != 0 {
		var exceptions []string
		for _, host := range p.excluded {
			exceptions = append(exceptions, redirectLiteral(host))
		}
		expr += redirectExclusion + strings.Join(exceptions, " ") + "}"
	}
	switch p.scheme {
	case "https":
		expr += " and ssl"
	case "http":
		expr += " and not ssl"
	}
	if p.path != "/*" {
		operator := " eq "
		if strings.Contains(p.path, "*") {
			operator = " wildcard "
		}
		expr += " and http.request.uri.path" + operator + redirectLiteral(p.path)
	}
	return expr
}

func (p *redirectPattern) compile() error {
	if utf8.RuneCountInString(p.expression()) > 4096 {
		return failf("The redirect match exceeds Cloudflare's 4096-character rule expression limit.")
	}
	if strings.Contains(p.path, "**") || strings.Count(p.path, "*") > 8 {
		return failf("Use up to eight path wildcards, without adjacent asterisks.")
	}
	if strings.Contains(p.path, "*") {
		pieces := strings.Split(p.path, "*")
		for i, piece := range pieces {
			pieces[i] = regexp.QuoteMeta(piece)
		}
		re, err := regexp.Compile("(?i)^" + strings.Join(pieces, "(.*?)") + "$")
		if err != nil {
			return failf("Invalid redirect wildcard path.")
		}
		p.pathRE = re
	}
	return nil
}

func (p *redirectPattern) acceptsHost(host string) bool {
	host = strings.ToLower(host)
	return !slices.Contains(p.excluded, host) && p.includesHost(host)
}

func (p *redirectPattern) includesHost(host string) bool {
	// The only metacharacter accepted in a DNS label is '*'. Like the
	// Rules language wildcard operator it can span dots in a hostname.
	for _, pattern := range p.hosts {
		if matched, _ := path.Match(pattern, host); matched {
			return true
		}
	}
	return false
}

func (p *redirectPattern) matches(u *url.URL) bool {
	if !p.acceptsHost(u.Hostname()) || p.scheme != "" && p.scheme != u.Scheme {
		return false
	}
	path := u.EscapedPath()
	if p.pathRE != nil {
		return p.pathRE.MatchString(path)
	}
	return path == p.path
}

// Match only complete predicates. The dashboard also uses a plain http.host
// comparison for host redirects. Never treat a custom condition as host-wide.
var redirectDashboardHost = regexp.MustCompile(`^(?:http\.host|lower\(http\.host\))\s+(?:eq|==)\s+"([a-zA-Z0-9.-]+)"$`)
var redirectHostPredicate = regexp.MustCompile(`^(lower\(http\.host\) eq|http\.host wildcard) "([^"\\\s]+)"( and (?:not )?ssl)?(?: and http\.request\.uri\.path (?:wildcard|eq) "(/[^"\\\s]*)")?$`)

func parseRedirectPattern(expr string) *redirectPattern {
	hosts, excluded, hasExclusions := strings.Cut(expr, redirectExclusion)
	if hasExclusions || strings.Contains(expr, " or ") {
		// Only recognize the whole-host expressions we generate. Never
		// discard a custom condition when editing a list of hosts.
		p := &redirectPattern{path: "/*"}
		if hasExclusions {
			if strings.HasPrefix(hosts, "(") && strings.HasSuffix(hosts, ")") {
				hosts = hosts[1 : len(hosts)-1]
			}
			for literal := range strings.FieldsSeq(strings.TrimSuffix(excluded, "}")) {
				host := strings.Trim(literal, `"`)
				if strings.Contains(host, "*") || !validRedirectHostPattern(host) {
					return nil
				}
				p.excluded = append(p.excluded, host)
			}
		}
		for term := range strings.SplitSeq(hosts, " or ") {
			m := redirectHostPredicate.FindStringSubmatch(term)
			if m == nil || !validRedirectHostPattern(m[2]) {
				return nil
			}
			p.hosts = append(p.hosts, m[2])
		}
		if p.expression() != expr || p.compile() != nil {
			return nil
		}
		return p
	}
	if host := redirectDashboardHost.FindStringSubmatch(expr); host != nil {
		expr = "lower(http.host) eq " + redirectLiteral(strings.ToLower(host[1]))
	}
	m := redirectHostPredicate.FindStringSubmatch(expr)
	if m == nil {
		return nil
	}
	p := &redirectPattern{hosts: []string{m[2]}, path: m[4]}
	switch m[3] {
	case " and ssl":
		p.scheme = "https"
	case " and not ssl":
		p.scheme = "http"
	}
	if p.path == "" {
		p.path = "/*"
	}
	if !validRedirectHostPattern(m[2]) || p.expression() != expr || p.compile() != nil {
		return nil
	}
	return p
}

// A pattern retains its raw suffix for replacement references, which
// net/url would otherwise escape as %7B and %7D.
type redirectEndpoint struct {
	*url.URL
	scheme, suffix string
}

// Expand @ and bare labels only in the authority, never in a path or query.
// A leading *. selects subdomains without including the apex.
func parseRedirectEndpoint(raw, zone string, source bool) (redirectEndpoint, error) {
	var end redirectEndpoint
	scheme, rest, explicit := strings.Cut(raw, "://")
	if !explicit || strings.ContainsAny(scheme, "/?#") {
		scheme, rest = "https", raw
	} else {
		end.scheme = strings.ToLower(scheme)
	}
	authority := rest
	if i := strings.IndexAny(rest, "/?#"); i >= 0 {
		authority, end.suffix = rest[:i], rest[i:]
	}
	if authority == "" || strings.TrimSpace(authority) != authority {
		return end, failf("Supply a hostname or HTTP(S) URL for each end of the redirect.")
	}
	wild := source && (authority == "*" || strings.HasPrefix(authority, "*."))
	if wild && (authority == "*" || authority == "*.") {
		authority = "@"
	} else if wild {
		authority = authority[2:]
	}
	label := normalizeDNSName(authority)
	if label == "@" || cacheHostLabelPattern.MatchString(label) {
		if zone == "" {
			return end, failf("Use --zone <name|id> or put the zone before @ and relative hostnames.")
		}
		if label == "@" {
			authority = zone
		} else {
			authority = label + "." + zone
		}
	}
	u, err := parseRedirectURL(scheme+"://"+authority+end.suffix, source)
	if err != nil {
		return end, err
	}
	host, err := normalizeCacheHost(u.Hostname())
	if err != nil || u.Port() != "" {
		return end, failf("Use a DNS hostname without a custom port. Only a leading *. is supported on source hosts.")
	}
	u.Host = host
	if wild {
		u.Host = "*." + host
	}
	end.URL = u
	return end, nil
}

func validRedirectHostPattern(host string) bool {
	// Substitute a valid character for each wildcard to validate label
	// boundaries, length and the remaining characters as a DNS hostname.
	sample := strings.ReplaceAll(host, "*", "x")
	normalized, err := normalizeCacheHost(sample)
	return err == nil && normalized == sample && !strings.Contains(host, "**")
}

func redirectSubdomainValues(args []string, index *int, flag string) ([]string, error) {
	value, err := requiredOptionValue(args, index)
	if err != nil {
		return nil, err
	}
	if strings.HasSuffix(flag, "-subdomain") && strings.Contains(value, ",") {
		return nil, failf("%s accepts one host or pattern. Repeat it or use %ss for a comma-separated list.", flag, flag)
	}
	var names []string
	for part := range strings.SplitSeq(value, ",") {
		name := normalizeDNSName(strings.TrimSpace(part))
		if name == "" || strings.HasSuffix(name, ".") || strings.Contains(name, "**") {
			return nil, failf("Invalid %s entry %q. Use a name like www or a wildcard like '*.old'.", flag, part)
		}
		names = append(names, name)
	}
	return names, nil
}

// Resolve before sorting so a full hostname and its short spelling have
// one identity, regardless of the order or spelling of the selection flags.
func redirectSubdomainHosts(names []string, zone string) ([]string, error) {
	hosts := make([]string, 0, len(names))
	for _, name := range names {
		host := name
		if !dnsNameInZone(host, zone) {
			// Accept a bare label, a wildcard within a label, or *.label.
			// Other dotted inputs must identify a host in this exact zone.
			if strings.Contains(strings.TrimPrefix(name, "*."), ".") {
				return nil, failf("Subdomain %q must be a label, a pattern like *.old, or a hostname inside %s.", name, zone)
			}
			host = name + "." + zone
		}
		if host == zone || !validRedirectHostPattern(host) {
			return nil, failf("Invalid subdomain %q. Supply a host below %s, excluding the apex.", name, zone)
		}
		hosts = append(hosts, host)
	}
	slices.Sort(hosts)
	hosts = slices.Compact(hosts)
	if len(hosts) > 1 && slices.Contains(hosts, "*."+zone) {
		return nil, failf("A wildcard for all subdomains must stand alone.")
	}
	return hosts, nil
}

func (o *redirectOptions) buildPattern(zone string) error {
	src, err := parseRedirectEndpoint(o.source, zone, true)
	if err != nil {
		return err
	}
	if src.RawQuery != "" || src.ForceQuery {
		return failf("Use a source without a query. Host and wildcard redirects match all incoming queries.")
	}
	if err := checkRedirectPath(src.URL); err != nil {
		return err
	}
	p := &redirectPattern{hosts: []string{src.Hostname()}, scheme: src.scheme, path: src.EscapedPath()}
	if len(o.subdomains) != 0 {
		p.hosts, err = redirectSubdomainHosts(o.subdomains, zone)
		if err != nil {
			return err
		}
	}
	if p.path == "/" && (o.preservePath || src.suffix == "") {
		p.path = "/*"
	}
	if err := p.compile(); err != nil {
		return err
	}
	o.host, o.source, o.match.pattern = strings.TrimPrefix(src.Hostname(), "*."), p.source(), p

	if err := o.buildPatternDestination(zone, p); err != nil {
		return err
	}
	if o.wouldLoop(nil) {
		return failf("The destination matches the redirect source and would cause a loop.")
	}
	return nil
}

func (o *redirectOptions) buildPatternDestination(zone string, p *redirectPattern) error {
	dst, err := parseRedirectEndpoint(o.destination, zone, false)
	if err != nil {
		return err
	}
	hasQuery := dst.RawQuery != "" || dst.ForceQuery
	o.preserveQuery = o.preserveQuery || (!o.dropQuery && !hasQuery)
	hasSuffix := hasQuery || strings.Contains(dst.suffix, "#")
	origin := dst.Scheme + "://" + dst.Host
	keepPath := o.preservePath || dst.suffix == ""
	if keepPath {
		if dst.EscapedPath() != "/" || hasSuffix {
			return failf("--preserve-path requires a destination origin without a path, query, or fragment.")
		}
		o.destination = origin + "/*"
		o.targetExpression = "concat(" + redirectLiteral(origin) + ", http.request.uri.path)"
	} else {
		suffix := dst.suffix
		path, tail := suffix, ""
		if i := strings.IndexAny(suffix, "?#"); i >= 0 {
			path, tail = suffix[:i], suffix[i:]
		}
		if strings.Contains(tail, "*") || strings.Contains(tail, "${") {
			return failf("Use wildcard captures only in the destination path.")
		}
		o.destination = origin + suffix
		if strings.ContainsAny(path, "*$") {
			replacement, err := redirectReplacement(path, strings.Count(p.path, "*"))
			if err != nil {
				return err
			}
			o.destination = origin + replacement + tail
			if hasSuffix && strings.Contains(tail, "$") {
				return failf("Encode literal dollar signs in a wildcard destination as %%24.")
			}
			if p.path == "/*" && o.destination == origin+"/${1}" {
				o.targetExpression = "concat(" + redirectLiteral(origin) + ", http.request.uri.path)"
				o.destination = origin + "/*"
			} else {
				o.targetExpression = "wildcard_replace(http.request.uri.path, " + redirectLiteral(p.path) + ", " + redirectLiteral(o.destination) + ")"
			}
		}
	}
	if utf8.RuneCountInString(o.targetExpression) > 4096 {
		return failf("The redirect destination expression exceeds 4096 characters.")
	}
	return nil
}

var redirectCapture = regexp.MustCompile(`\$\{([1-8])\}`)

func redirectReplacement(path string, count int) (string, error) {
	if strings.Contains(path, "*") && strings.Contains(path, "$") {
		return "", failf("Use either * or numbered captures in the destination path.")
	}
	var result strings.Builder
	refs := 0
	for len(path) > 0 {
		i := strings.IndexAny(path, "*$")
		if i < 0 {
			result.WriteString(path)
			break
		}
		result.WriteString(path[:i])
		path = path[i:]
		refs++
		n := refs
		if path[0] == '*' {
			path = path[1:]
		} else if len(path) >= 4 && redirectCapture.MatchString(path[:4]) {
			n = int(path[2] - '0')
			path = path[4:]
		} else {
			return "", failf("Use ${1} through ${8} for path captures or %%24 for a literal dollar sign.")
		}
		if n > count || refs > 8 {
			return "", failf("Invalid path capture: the source has %d path wildcard(s). Use up to eight references.", count)
		}
		result.WriteString("${" + strconv.Itoa(n) + "}")
	}
	return result.String(), nil
}
