package app

import (
	"fmt"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

const (
	wpRequestPhase  = "http_request_cache_settings"
	wpResponsePhase = "http_response_cache_settings"
)

var wpRoleRefs = map[string][]string{
	"candidate": {
		"cf_wordpress_html_cache_candidates_v1",
		"wordpress_html_cache_candidates_v1",
		"atlas_umoja_cache_anonymous_html_v2",
	},
	"bypass": {
		"cf_wordpress_html_cache_dynamic_bypass_v1",
		"wordpress_html_cache_dynamic_bypass_v1",
		"atlas_umoja_bypass_dynamic_wordpress_v2",
	},
	"safe_response": {
		"cf_wordpress_html_cache_safe_response_v1",
		"wordpress_html_cache_safe_response_v1",
		"atlas_umoja_safe_html_cache_control_v2",
	},
	"unsafe_response": {
		"cf_wordpress_html_cache_unsafe_response_v1",
		"wordpress_html_cache_unsafe_response_v1",
		"atlas_umoja_prevent_unsafe_html_caching_v2",
	},
}

var wpCanonicalRefs = map[string]string{
	"candidate":       "cf_wordpress_html_cache_candidates_v1",
	"bypass":          "cf_wordpress_html_cache_dynamic_bypass_v1",
	"safe_response":   "cf_wordpress_html_cache_safe_response_v1",
	"unsafe_response": "cf_wordpress_html_cache_unsafe_response_v1",
}

var (
	wpDefaultBypassCookies = []string{"wordpress_", "wp-postpass_", "comment_author_", "phpsessid", "wp-resetpass-", "wp_woocommerce_session_", "woocommerce_cart_hash", "woocommerce_items_in_cart", "woocommerce_recently_viewed", "store_notice", "edd_items_in_cart", "edd_cart_token", "edd_saved_cart"}
	wpDefaultBypassPaths   = []string{"/wp-admin", "/wp-json", "/cart", "/checkout", "/my-account", "/wc-api"}
)

type wordpressOptions struct {
	zone                    string
	edgeTTL                 int
	edgeTTLRaw              string
	staleWhileRevalidate    int
	staleWhileRevalidateRaw string
	staleIfError            int
	staleIfErrorRaw         string
	json                    bool
	yes                     bool
	dryRun                  bool
	purge                   bool
	policyOptionSeen        bool
	hosts                   []string
	extraBypassCookies      []string
	extraBypassPathPrefixes []string
}

type wordpressPolicy struct {
	hosts    []string
	settings map[string]any
	request  map[string]map[string]any
	response map[string]map[string]any
}

func (p wordpressPolicy) asMap() map[string]any {
	request := make(map[string]any, len(p.request))
	for key, value := range p.request {
		request[key] = value
	}
	response := make(map[string]any, len(p.response))
	for key, value := range p.response {
		response[key] = value
	}
	return map[string]any{"hosts": stringsToAny(p.hosts), "settings": p.settings, "request": request, "response": response}
}

func stringsToAny(values []string) []any {
	result := make([]any, len(values))
	for i, value := range values {
		result[i] = value
	}
	return result
}

func (a *App) runWordPress(args []string) error {
	if len(args) == 0 {
		return plainExitf(1, "%s", strings.TrimSuffix(wordpressUsageText, "\n"))
	}
	action := args[0]
	rest := args[1:]
	switch action {
	case "plan", "preview":
		return a.runWordPressPlanOrApply("plan", rest)
	case "apply", "install", "update", "set":
		return a.runWordPressPlanOrApply("apply", rest)
	case "status", "show":
		return a.runWordPressStatus(rest)
	case "purge":
		return a.runWordPressPurge(rest)
	case "remove", "uninstall", "delete", "del", "rm":
		return a.runWordPressRemove(rest)
	default:
		return failf("Unknown WordPress cache command '%s'.", action)
	}
}

func (a *App) parseWordPressOptions(args []string) (wordpressOptions, error) {
	options := wordpressOptions{
		zone:                    a.env.Get("CF_ZONE_ID"),
		edgeTTLRaw:              a.env.Get("CF_WORDPRESS_EDGE_TTL"),
		staleWhileRevalidateRaw: a.env.Get("CF_WORDPRESS_STALE_WHILE_REVALIDATE"),
		staleIfErrorRaw:         a.env.Get("CF_WORDPRESS_STALE_IF_ERROR"),
	}
	if options.edgeTTLRaw == "" {
		options.edgeTTLRaw = "900"
	}
	if options.staleWhileRevalidateRaw == "" {
		options.staleWhileRevalidateRaw = "30"
	}
	if options.staleIfErrorRaw == "" {
		options.staleIfErrorRaw = "86400"
	}
	for len(args) > 0 {
		arg := args[0]
		args = args[1:]
		next := func(option string) (string, error) {
			if len(args) == 0 || args[0] == "" {
				return "", failf("%s requires a non-empty value.", option)
			}
			value := args[0]
			args = args[1:]
			return value, nil
		}
		switch {
		case arg == "--zone" || arg == "--zone-id":
			value, err := next(arg)
			if err != nil {
				return options, err
			}
			options.zone = value
		case strings.HasPrefix(arg, "--zone=") || strings.HasPrefix(arg, "--zone-id="):
			options.zone = strings.SplitN(arg, "=", 2)[1]
			if options.zone == "" {
				return options, failf("--zone cannot be empty.")
			}
		case arg == "--edge-ttl":
			value, err := next(arg)
			if err != nil {
				return options, err
			}
			options.edgeTTLRaw = value
			options.policyOptionSeen = true
		case strings.HasPrefix(arg, "--edge-ttl="):
			options.edgeTTLRaw = strings.TrimPrefix(arg, "--edge-ttl=")
			options.policyOptionSeen = true
		case arg == "--stale-while-revalidate":
			value, err := next(arg)
			if err != nil {
				return options, err
			}
			options.staleWhileRevalidateRaw = value
			options.policyOptionSeen = true
		case strings.HasPrefix(arg, "--stale-while-revalidate="):
			options.staleWhileRevalidateRaw = strings.TrimPrefix(arg, "--stale-while-revalidate=")
			options.policyOptionSeen = true
		case arg == "--stale-if-error":
			value, err := next(arg)
			if err != nil {
				return options, err
			}
			options.staleIfErrorRaw = value
			options.policyOptionSeen = true
		case strings.HasPrefix(arg, "--stale-if-error="):
			options.staleIfErrorRaw = strings.TrimPrefix(arg, "--stale-if-error=")
			options.policyOptionSeen = true
		case arg == "--bypass-cookie":
			value, err := next(arg)
			if err != nil {
				return options, err
			}
			options.extraBypassCookies = append(options.extraBypassCookies, value)
			options.policyOptionSeen = true
		case strings.HasPrefix(arg, "--bypass-cookie="):
			value := strings.TrimPrefix(arg, "--bypass-cookie=")
			if value == "" {
				return options, failf("--bypass-cookie cannot be empty.")
			}
			options.extraBypassCookies = append(options.extraBypassCookies, value)
			options.policyOptionSeen = true
		case arg == "--bypass-path":
			value, err := next(arg)
			if err != nil {
				return options, err
			}
			options.extraBypassPathPrefixes = append(options.extraBypassPathPrefixes, value)
			options.policyOptionSeen = true
		case strings.HasPrefix(arg, "--bypass-path="):
			value := strings.TrimPrefix(arg, "--bypass-path=")
			if value == "" {
				return options, failf("--bypass-path cannot be empty.")
			}
			options.extraBypassPathPrefixes = append(options.extraBypassPathPrefixes, value)
			options.policyOptionSeen = true
		case arg == "--purge":
			options.purge = true
		case arg == "--dry-run" || arg == "-n":
			options.dryRun = true
		case arg == "--json":
			options.json = true
		case arg == "--yes" || arg == "-y":
			options.yes = true
		case arg == "--":
			options.hosts = append(options.hosts, args...)
			args = nil
		case strings.HasPrefix(arg, "--"):
			return options, failf("Unknown WordPress cache argument: %s", arg)
		default:
			options.hosts = appendCommaValues(options.hosts, arg)
		}
	}
	for i, host := range options.hosts {
		normalized, err := normalizeWordPressHost(host)
		if err != nil {
			return options, err
		}
		options.hosts[i] = normalized
	}
	options.hosts = sortedUniqueStrings(options.hosts)
	if len(options.hosts) > 100 {
		return options, failf("A maximum of 100 WordPress cache hosts can be managed in one policy.")
	}
	for _, prefix := range options.extraBypassCookies {
		if ok, _ := regexp.MatchString(`^[A-Za-z0-9_.-]+$`, prefix); !ok {
			return options, failf("Invalid --bypass-cookie '%s': use a cookie-name prefix containing letters, numbers, dot, underscore, or hyphen.", prefix)
		}
	}
	for i, path := range options.extraBypassPathPrefixes {
		normalized, err := normalizeWordPressPath(path)
		if err != nil {
			return options, err
		}
		options.extraBypassPathPrefixes[i] = normalized
	}
	return options, nil
}

func wpPreparePolicyNumbers(options *wordpressOptions) error {
	var err error
	options.edgeTTL, err = wpParseInteger(options.edgeTTLRaw, "--edge-ttl", 1)
	if err != nil {
		return err
	}
	options.staleWhileRevalidate, err = wpParseInteger(options.staleWhileRevalidateRaw, "--stale-while-revalidate", 0)
	if err != nil {
		return err
	}
	options.staleIfError, err = wpParseInteger(options.staleIfErrorRaw, "--stale-if-error", 0)
	return err
}

func appendCommaValues(target []string, value string) []string {
	for _, part := range strings.Split(value, ",") {
		if part != "" {
			target = append(target, part)
		}
	}
	return target
}

func wpParseInteger(raw, label string, minimum int) (int, error) {
	if len(raw) > 10 {
		return 0, failf("%s is too large.", label)
	}
	value, err := strconv.ParseInt(raw, 10, 32)
	if err != nil || value < int64(minimum) {
		return 0, failf("%s must be between %d and 2147483647 seconds.", label, minimum)
	}
	return int(value), nil
}

var wpLabelPattern = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$`)

func normalizeWordPressHost(value string) (string, error) {
	host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(value), "."))
	if host == "" {
		return "", failf("WordPress cache host cannot be empty.")
	}
	if len(host) > 253 {
		return "", failf("Invalid WordPress cache host '%s': hostname is too long.", host)
	}
	if !strings.Contains(host, ".") {
		return "", failf("Invalid WordPress cache host '%s': pass a fully-qualified hostname.", host)
	}
	if strings.ContainsAny(host, "/:* \t\r\n") {
		return "", failf("Invalid WordPress cache host '%s': paths, ports, wildcards, and whitespace are not allowed.", host)
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) < 1 || len(label) > 63 || !wpLabelPattern.MatchString(label) {
			return "", failf("Invalid WordPress cache host '%s'. Use ASCII/punycode DNS labels.", host)
		}
	}
	return host, nil
}

func normalizeWordPressPath(value string) (string, error) {
	if !strings.HasPrefix(value, "/") {
		return "", failf("Invalid --bypass-path '%s': path prefixes must start with /.", value)
	}
	if strings.ContainsAny(value, "\"\\\r\n\t ") {
		return "", failf("Invalid --bypass-path '%s': quotes, backslashes, controls, and whitespace are not supported.", value)
	}
	value = strings.ToLower(value)
	if value != "/" {
		value = strings.TrimSuffix(value, "/")
	}
	return value, nil
}

func sortedUniqueStrings(values []string) []string {
	seen := make(map[string]bool, len(values))
	result := make([]string, 0, len(values))
	for _, value := range values {
		if !seen[value] {
			seen[value] = true
			result = append(result, value)
		}
	}
	sort.Strings(result)
	return result
}

func (a *App) resolveWordPressZone(options wordpressOptions, requireHosts bool) (zoneRef, error) {
	if requireHosts && len(options.hosts) == 0 {
		return zoneRef{}, failf("Pass at least one WordPress hostname.")
	}
	var zone zoneRef
	var err error
	if options.zone == "" {
		if len(options.hosts) == 0 {
			return zoneRef{}, failf("WordPress cache command requires --zone <zone-name|zone-id>.")
		}
		zone, err = a.resolveZone(a.ctx, options.hosts[0], "")
	} else if isHexID(options.zone) {
		zone.ID = strings.ToLower(options.zone)
		envelope, requestErr := a.client.requestJSON(a.ctx, http.MethodGet, a.client.base+"/zones/"+zone.ID, nil)
		if requestErr != nil {
			return zoneRef{}, requestErr
		}
		result, resultErr := envelopeResultMap(envelope)
		if resultErr != nil {
			return zoneRef{}, resultErr
		}
		zone.Name = stringValue(result["name"])
		if zone.Name == "" {
			return zoneRef{}, failf("Cloudflare did not return a name for zone ID '%s'.", zone.ID)
		}
	} else {
		normalized, normalizeErr := normalizeWordPressHost(options.zone)
		if normalizeErr != nil {
			return zoneRef{}, normalizeErr
		}
		zone, err = a.resolveZone(a.ctx, normalized, normalized)
	}
	if err != nil {
		return zoneRef{}, err
	}
	for _, host := range options.hosts {
		if host != zone.Name && !strings.HasSuffix(host, "."+zone.Name) {
			return zoneRef{}, failf("WordPress cache host '%s' is not within Cloudflare zone '%s'.", host, zone.Name)
		}
	}
	return zone, nil
}

func buildWordPressPolicy(hosts []string, options wordpressOptions) (wordpressPolicy, error) {
	cookies := sortedUniqueStrings(append(append([]string(nil), wpDefaultBypassCookies...), options.extraBypassCookies...))
	paths := sortedUniqueStrings(append(append([]string(nil), wpDefaultBypassPaths...), options.extraBypassPathPrefixes...))
	hostMatch := wordpressHostExpression(hosts)
	dynamicPaths := wordpressDynamicPathsExpression(paths)
	authCookies := wordpressCookieExpression(cookies)
	htmlLike := `(http.request.uri.path.extension eq "" or lower(http.request.uri.path.extension) in {"htm" "html"})`
	authorization := `any(http.request.headers["authorization"][*] ne "")`
	cacheExpression := fmt.Sprintf(`(
  %s
  and http.request.method in {"GET" "HEAD" "PURGE"}
  and %s
  and not %s
  and
  (
    http.request.method eq "PURGE"
    or
    (
      not %s
      and not %s
    )
  )
)`, hostMatch, htmlLike, dynamicPaths, authorization, authCookies)
	bypassExpression := fmt.Sprintf(`(
  %s
  and
  (
    not (http.request.method in {"GET" "HEAD" "PURGE"})
    or %s
    or
    (
      http.request.method in {"GET" "HEAD"}
      and %s
      and
      (
        %s
        or %s
      )
    )
  )
)`, hostMatch, dynamicPaths, htmlLike, authorization, authCookies)
	responseScope := fmt.Sprintf(`(
  %s
  and http.request.method in {"GET" "HEAD"}
  and %s
  and not %s
  and not %s
  and not %s
)`, hostMatch, htmlLike, dynamicPaths, authorization, authCookies)
	safeCondition := `(
  (
    (
      http.response.code eq 200
      and
      (
        http.response.headers["content-type"][0] wildcard "text/html"
        or http.response.headers["content-type"][0] wildcard "text/html;*"
        or http.response.headers["content-type"][0] wildcard "text/html ;*"
      )
      and not (http.response.headers["content-type"][1] ne "")
    )
    or http.response.code eq 304
  )
  and not any(http.response.headers["set-cookie"][*] ne "")
  and not any(http.response.headers["cache-control"][*] wildcard "*private*")
  and not any(http.response.headers["cache-control"][*] wildcard "*no-store*")
  and not any(http.response.headers["cdn-cache-control"][*] wildcard "*private*")
  and not any(http.response.headers["cdn-cache-control"][*] wildcard "*no-store*")
  and not any(http.response.headers["cloudflare-cdn-cache-control"][*] wildcard "*private*")
  and not any(http.response.headers["cloudflare-cdn-cache-control"][*] wildcard "*no-store*")
)`
	safeExpression := fmt.Sprintf("(\n  %s\n  and %s\n)", responseScope, safeCondition)
	unsafeExpression := fmt.Sprintf("(\n  %s\n  and not %s\n)", responseScope, safeCondition)
	policy := wordpressPolicy{
		hosts:    append([]string(nil), hosts...),
		settings: map[string]any{"edge_ttl": options.edgeTTL, "stale_while_revalidate": options.staleWhileRevalidate, "stale_if_error": options.staleIfError},
		request: map[string]map[string]any{
			"candidate": {
				"ref": wpCanonicalRefs["candidate"], "description": "Managed WordPress HTML cache - anonymous candidates", "expression": cacheExpression,
				"action": "set_cache_settings", "action_parameters": map[string]any{"cache": true, "edge_ttl": map[string]any{"mode": "bypass_by_default"}}, "enabled": true,
			},
			"bypass": {
				"ref": wpCanonicalRefs["bypass"], "description": "Managed WordPress HTML cache - dynamic bypass", "expression": bypassExpression,
				"action": "set_cache_settings", "action_parameters": map[string]any{"cache": false}, "enabled": true,
			},
		},
		response: map[string]map[string]any{
			"safe_response": {
				"ref": wpCanonicalRefs["safe_response"], "description": "Managed WordPress HTML cache - safe response TTL", "expression": safeExpression,
				"action": "set_cache_control", "action_parameters": map[string]any{
					"max-age":                map[string]any{"operation": "set", "value": options.edgeTTL, "cloudflare_only": true},
					"s-maxage":               map[string]any{"operation": "remove", "cloudflare_only": true},
					"no-cache":               map[string]any{"operation": "remove", "cloudflare_only": true},
					"must-revalidate":        map[string]any{"operation": "remove", "cloudflare_only": true},
					"proxy-revalidate":       map[string]any{"operation": "remove", "cloudflare_only": true},
					"stale-while-revalidate": map[string]any{"operation": "set", "value": options.staleWhileRevalidate, "cloudflare_only": true},
					"stale-if-error":         map[string]any{"operation": "set", "value": options.staleIfError, "cloudflare_only": true},
				}, "enabled": true,
			},
			"unsafe_response": {
				"ref": wpCanonicalRefs["unsafe_response"], "description": "Managed WordPress HTML cache - unsafe response no-store", "expression": unsafeExpression,
				"action": "set_cache_control", "action_parameters": map[string]any{"no-store": map[string]any{"operation": "set", "cloudflare_only": true}}, "enabled": true,
			},
		},
	}
	for _, rule := range []map[string]any{policy.request["candidate"], policy.request["bypass"], policy.response["safe_response"], policy.response["unsafe_response"]} {
		if len(stringValue(rule["expression"])) > 4096 {
			return wordpressPolicy{}, failf("%s has a %d-character expression; Cloudflare permits at most 4096. Reduce hosts or custom bypasses.", stringValue(rule["description"]), len(stringValue(rule["expression"])))
		}
	}
	return policy, nil
}

func wordpressHostExpression(hosts []string) string {
	if len(hosts) == 1 {
		return `http.host eq "` + hosts[0] + `"`
	}
	quoted := make([]string, len(hosts))
	for i, host := range hosts {
		quoted[i] = `"` + host + `"`
	}
	return "http.host in {" + strings.Join(quoted, " ") + "}"
}

func wordpressDynamicPathsExpression(paths []string) string {
	var builder strings.Builder
	builder.WriteString("(\n  lower(http.request.uri.path.extension) eq \"php\"\n  or lower(http.request.uri.path) contains \".php/\"")
	for _, path := range paths {
		if path == "/" {
			builder.WriteString("\n  or starts_with(lower(http.request.uri.path), \"/\")")
		} else {
			fmt.Fprintf(&builder, "\n  or lower(http.request.uri.path) eq \"%s\"\n  or starts_with(lower(http.request.uri.path), \"%s/\")", path, path)
		}
	}
	builder.WriteString("\n)")
	return builder.String()
}

func wordpressCookieExpression(cookies []string) string {
	var builder strings.Builder
	builder.WriteString("(")
	for i, cookie := range cookies {
		if i == 0 {
			builder.WriteString("\n  ")
		} else {
			builder.WriteString("\n  or\n  ")
		}
		fmt.Fprintf(&builder, `http.cookie wildcard "*%s*"`, cookie)
	}
	builder.WriteString("\n)")
	return builder.String()
}

func (a *App) wpFetchRuleset(zoneID, phase string) (map[string]any, error) {
	endpoint := fmt.Sprintf("%s/zones/%s/rulesets/phases/%s/entrypoint", a.client.base, zoneID, phase)
	envelope, missing, err := a.client.getJSONOr404(a.ctx, endpoint)
	if err != nil {
		return nil, err
	}
	if missing {
		return nil, nil
	}
	return envelopeResultMap(envelope)
}

func wpRules(ruleset map[string]any) []any {
	if ruleset == nil {
		return nil
	}
	result, _ := ruleset["rules"].([]any)
	return result
}

func wpRoleMatches(ruleset map[string]any, role string) []map[string]any {
	refs := wpRoleRefs[role]
	var matches []map[string]any
	for _, raw := range wpRules(ruleset) {
		rule, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		ref := stringValue(rule["ref"])
		for _, expected := range refs {
			if ref == expected {
				matches = append(matches, rule)
				break
			}
		}
	}
	return matches
}

func wpAssertRulesets(requestRuleset, responseRuleset map[string]any) error {
	for _, ruleset := range []map[string]any{requestRuleset, responseRuleset} {
		for _, role := range []string{"candidate", "bypass", "safe_response", "unsafe_response"} {
			if count := len(wpRoleMatches(ruleset, role)); count > 1 {
				return failf("Found %d managed WordPress cache rules for role '%s'. Run 'cf cache wordpress status --json' and remove duplicates before applying.", count, role)
			}
		}
	}
	for _, role := range []string{"safe_response", "unsafe_response"} {
		if len(wpRoleMatches(requestRuleset, role)) != 0 {
			return failf("Found managed WordPress cache role '%s' in the request cache phase. Remove the misplaced rule before applying.", role)
		}
	}
	for _, role := range []string{"candidate", "bypass"} {
		if len(wpRoleMatches(responseRuleset, role)) != 0 {
			return failf("Found managed WordPress cache role '%s' in the response cache phase. Remove the misplaced rule before applying.", role)
		}
	}
	return nil
}

var (
	wpHostEqPattern       = regexp.MustCompile(`http\.host eq "([^"]+)"`)
	wpHostInPattern       = regexp.MustCompile(`http\.host in \{([^}]*)\}`)
	wpQuotedPattern       = regexp.MustCompile(`"([^"]+)"`)
	wpBypassCookiePattern = regexp.MustCompile(`http\.cookie wildcard "\*([A-Za-z0-9_.-]+)\*"`)
	wpBypassPathPattern   = regexp.MustCompile(`lower\(http\.request\.uri\.path\) eq "([^"]+)"`)
)

func wpHostsFromExpression(expression string) []string {
	var hosts []string
	for _, match := range wpHostEqPattern.FindAllStringSubmatch(expression, -1) {
		hosts = append(hosts, match[1])
	}
	for _, group := range wpHostInPattern.FindAllStringSubmatch(expression, -1) {
		for _, match := range wpQuotedPattern.FindAllStringSubmatch(group[1], -1) {
			hosts = append(hosts, match[1])
		}
	}
	return sortedUniqueStrings(hosts)
}

func wpHostsFromRole(ruleset map[string]any, role string) []string {
	matches := wpRoleMatches(ruleset, role)
	if len(matches) != 1 {
		return nil
	}
	return wpHostsFromExpression(stringValue(matches[0]["expression"]))
}

func wpManagedHosts(ruleset map[string]any) ([]string, error) {
	matches := wpRoleMatches(ruleset, "candidate")
	if len(matches) > 1 {
		return nil, failf("Cannot determine managed hosts while duplicate candidate rules exist.")
	}
	if len(matches) == 0 {
		return nil, nil
	}
	hosts := wpHostsFromExpression(stringValue(matches[0]["expression"]))
	if len(hosts) == 0 {
		return nil, failf("Could not recover hosts from the existing managed candidate rule. Remove it or repair its expression before applying.")
	}
	for _, host := range hosts {
		if _, err := normalizeWordPressHost(host); err != nil {
			return nil, err
		}
	}
	return hosts, nil
}

func wpDesiredRule(policy wordpressPolicy, role string) map[string]any {
	if role == "candidate" || role == "bypass" {
		return policy.request[role]
	}
	return policy.response[role]
}

func (a *App) wpEnsureRuleset(zoneID, phase string, ruleset map[string]any) (map[string]any, error) {
	if ruleset != nil {
		return ruleset, nil
	}
	name, description := "Zone cache rules", "Set cache settings for incoming requests"
	if phase == wpResponsePhase {
		name, description = "Zone cache response rules", "Control response cache settings before storage"
	}
	payload := map[string]any{"name": name, "description": description, "kind": "zone", "phase": phase}
	envelope, err := a.client.requestJSON(a.ctx, http.MethodPost, fmt.Sprintf("%s/zones/%s/rulesets", a.client.base, zoneID), payload)
	if err != nil {
		return nil, err
	}
	result, err := envelopeResultMap(envelope)
	if err != nil {
		return nil, err
	}
	if stringValue(result["id"]) == "" {
		return nil, failf("Cloudflare did not return an ID for the new %s ruleset.", phase)
	}
	fmt.Fprintf(a.err, "created WordPress cache ruleset phase=%s\n", phase)
	return result, nil
}

func wpRuleProjection(rule map[string]any) map[string]any {
	result := make(map[string]any)
	for _, key := range []string{"ref", "description", "expression", "action", "action_parameters", "enabled"} {
		result[key] = rule[key]
	}
	return result
}

func wpRulesEqual(existing, desired map[string]any) bool {
	return string(compactJSON(wpRuleProjection(existing))) == string(compactJSON(wpRuleProjection(desired)))
}

func (a *App) wpUpsertRule(zoneID, phase string, ruleset map[string]any, role string, desired map[string]any) (map[string]any, error) {
	matches := wpRoleMatches(ruleset, role)
	if len(matches) > 1 {
		return nil, failf("Cannot apply WordPress cache role '%s' while duplicate managed rules exist.", role)
	}
	rulesetID := stringValue(ruleset["id"])
	if rulesetID == "" {
		return nil, failf("The %s ruleset has no ID.", phase)
	}
	method, endpoint := http.MethodPost, fmt.Sprintf("%s/zones/%s/rulesets/%s/rules", a.client.base, zoneID, rulesetID)
	if len(matches) == 1 {
		ruleID := stringValue(matches[0]["id"])
		if ruleID == "" {
			return nil, failf("The existing WordPress cache role '%s' has no rule ID.", role)
		}
		if wpRulesEqual(matches[0], desired) {
			fmt.Fprintf(a.err, "unchanged WordPress cache rule role=%s id=%s\n", role, ruleID)
			return ruleset, nil
		}
		method, endpoint = http.MethodPatch, endpoint+"/"+ruleID
	}
	envelope, err := a.client.requestJSON(a.ctx, method, endpoint, desired)
	if err != nil {
		return nil, err
	}
	if method == http.MethodPost {
		fmt.Fprintf(a.err, "created WordPress cache rule role=%s\n", role)
	} else {
		fmt.Fprintf(a.err, "updated WordPress cache rule role=%s id=%s\n", role, stringValue(matches[0]["id"]))
	}
	result, err := a.wpRulesetMutationResult(envelope, zoneID, phase)
	if err != nil {
		return nil, err
	}
	if len(wpRoleMatches(result, role)) != 1 {
		return nil, failf("Cloudflare did not return exactly one managed rule for role '%s' after mutation.", role)
	}
	return result, nil
}

func (a *App) wpRulesetMutationResult(envelope map[string]any, zoneID, phase string) (map[string]any, error) {
	if result, ok := envelope["result"].(map[string]any); ok {
		if _, rulesOK := result["rules"].([]any); rulesOK {
			return result, nil
		}
	}
	return a.wpFetchRuleset(zoneID, phase)
}

func wpPairOrdered(ruleset map[string]any, firstRole, lastRole string) bool {
	first, last := wpRoleMatches(ruleset, firstRole), wpRoleMatches(ruleset, lastRole)
	if len(first) != 1 || len(last) != 1 {
		return false
	}
	firstID, lastID := stringValue(first[0]["id"]), stringValue(last[0]["id"])
	if firstID == "" || lastID == "" {
		return false
	}
	rules := wpRules(ruleset)
	if len(rules) < 2 {
		return false
	}
	firstMap, ok1 := rules[len(rules)-2].(map[string]any)
	lastMap, ok2 := rules[len(rules)-1].(map[string]any)
	return ok1 && ok2 && stringValue(firstMap["id"]) == firstID && stringValue(lastMap["id"]) == lastID
}

func (a *App) wpMovePairToEnd(zoneID, phase string, ruleset map[string]any, firstRole, lastRole string) (map[string]any, error) {
	if wpPairOrdered(ruleset, firstRole, lastRole) {
		return ruleset, nil
	}
	rulesetID := stringValue(ruleset["id"])
	first := wpRoleMatches(ruleset, firstRole)
	last := wpRoleMatches(ruleset, lastRole)
	if rulesetID == "" || len(first) != 1 || len(last) != 1 {
		return nil, failf("Cannot position incomplete WordPress cache rule pair '%s/%s'.", firstRole, lastRole)
	}
	lastID, firstID := stringValue(last[0]["id"]), stringValue(first[0]["id"])
	endpoint := fmt.Sprintf("%s/zones/%s/rulesets/%s/rules/%s", a.client.base, zoneID, rulesetID, lastID)
	envelope, err := a.client.requestJSON(a.ctx, http.MethodPatch, endpoint, map[string]any{"position": map[string]any{"after": ""}})
	if err != nil {
		return nil, err
	}
	ruleset, err = a.wpRulesetMutationResult(envelope, zoneID, phase)
	if err != nil {
		return nil, err
	}
	endpoint = fmt.Sprintf("%s/zones/%s/rulesets/%s/rules/%s", a.client.base, zoneID, rulesetID, firstID)
	envelope, err = a.client.requestJSON(a.ctx, http.MethodPatch, endpoint, map[string]any{"position": map[string]any{"before": lastID}})
	if err != nil {
		return nil, err
	}
	return a.wpRulesetMutationResult(envelope, zoneID, phase)
}

func (a *App) runWordPressPlanOrApply(action string, args []string) error {
	options, err := a.parseWordPressOptions(args)
	if err != nil {
		return err
	}
	if options.yes {
		return failf("--yes is only supported by 'cf cache wordpress remove'.")
	}
	if action == "plan" {
		if options.purge {
			return failf("--purge is only supported by 'cf cache wordpress apply'.")
		}
		options.dryRun = true
	}
	if options.dryRun && options.purge {
		return failf("Use either --dry-run or --purge, not both.")
	}
	if err := wpPreparePolicyNumbers(&options); err != nil {
		return err
	}
	if len(options.hosts) == 0 {
		return failf("Pass at least one WordPress hostname.")
	}
	zone, err := a.resolveWordPressZone(options, true)
	if err != nil {
		return err
	}
	desiredPolicy, err := buildWordPressPolicy(options.hosts, options)
	if err != nil {
		return err
	}
	requestRuleset, err := a.wpFetchRuleset(zone.ID, wpRequestPhase)
	if err != nil {
		return err
	}
	responseRuleset, err := a.wpFetchRuleset(zone.ID, wpResponsePhase)
	if err != nil {
		return err
	}
	if err := wpAssertRulesets(requestRuleset, responseRuleset); err != nil {
		return err
	}
	oldHosts, err := wpManagedHosts(requestRuleset)
	if err != nil {
		return err
	}
	stagingHosts := sortedUniqueStrings(append(append([]string(nil), oldHosts...), options.hosts...))
	stagingPolicy, err := buildWordPressPolicy(stagingHosts, options)
	if err != nil {
		return err
	}
	if options.dryRun {
		if options.json {
			result := desiredPolicy.asMap()
			result["zone"] = map[string]any{"id": zone.ID, "name": zone.Name}
			result["current_hosts"] = stringsToAny(oldHosts)
			result["staging_hosts"] = stringsToAny(stagingHosts)
			result["deployment"] = []any{"response_guards", "request_eligibility", "response_finalize"}
			return writeJSON(a.out, result, a.terminal)
		}
		a.printWordPressPlan(zone, desiredPolicy, oldHosts)
		return nil
	}
	responseRuleset, err = a.wpEnsureRuleset(zone.ID, wpResponsePhase, responseRuleset)
	if err != nil {
		return err
	}
	responseRuleset, err = a.wpUpsertRule(zone.ID, wpResponsePhase, responseRuleset, "unsafe_response", wpDesiredRule(stagingPolicy, "unsafe_response"))
	if err != nil {
		return err
	}
	responseRuleset, err = a.wpUpsertRule(zone.ID, wpResponsePhase, responseRuleset, "safe_response", wpDesiredRule(stagingPolicy, "safe_response"))
	if err != nil {
		return err
	}
	responseRuleset, err = a.wpMovePairToEnd(zone.ID, wpResponsePhase, responseRuleset, "safe_response", "unsafe_response")
	if err != nil {
		return err
	}
	requestRuleset, err = a.wpEnsureRuleset(zone.ID, wpRequestPhase, requestRuleset)
	if err != nil {
		return err
	}
	requestRuleset, err = a.wpUpsertRule(zone.ID, wpRequestPhase, requestRuleset, "bypass", wpDesiredRule(desiredPolicy, "bypass"))
	if err != nil {
		return err
	}
	requestRuleset, err = a.wpUpsertRule(zone.ID, wpRequestPhase, requestRuleset, "candidate", wpDesiredRule(desiredPolicy, "candidate"))
	if err != nil {
		return err
	}
	requestRuleset, err = a.wpMovePairToEnd(zone.ID, wpRequestPhase, requestRuleset, "candidate", "bypass")
	if err != nil {
		return err
	}
	responseRuleset, err = a.wpUpsertRule(zone.ID, wpResponsePhase, responseRuleset, "unsafe_response", wpDesiredRule(desiredPolicy, "unsafe_response"))
	if err != nil {
		return err
	}
	responseRuleset, err = a.wpUpsertRule(zone.ID, wpResponsePhase, responseRuleset, "safe_response", wpDesiredRule(desiredPolicy, "safe_response"))
	if err != nil {
		return err
	}
	responseRuleset, err = a.wpMovePairToEnd(zone.ID, wpResponsePhase, responseRuleset, "safe_response", "unsafe_response")
	if err != nil {
		return err
	}
	purgedHosts := []string{}
	if options.purge {
		purgedHosts = stagingHosts
		if err := a.wpPurgeHosts(zone.ID, purgedHosts); err != nil {
			return err
		}
	}
	status := wpStatus(zone, requestRuleset, responseRuleset)
	status["applied"] = true
	status["purged"] = options.purge
	status["purged_hosts"] = stringsToAny(purgedHosts)
	if options.json {
		return writeJSON(a.out, status, a.terminal)
	}
	a.printWordPressStatus(status)
	if options.purge {
		a.println("Purged: %s", strings.Join(purgedHosts, ", "))
	}
	return nil
}

func (a *App) printWordPressPlan(zone zoneRef, policy wordpressPolicy, oldHosts []string) {
	a.println("Zone:  %s (%s)", zone.Name, zone.ID)
	a.println("Hosts:")
	for _, host := range policy.hosts {
		a.println("  - %s", host)
	}
	a.println("Edge TTL: %ss; stale-while-revalidate: %ss; stale-if-error: %ss", stringValue(policy.settings["edge_ttl"]), stringValue(policy.settings["stale_while_revalidate"]), stringValue(policy.settings["stale_if_error"]))
	a.println("Cache key: Cloudflare's default cache key preserves the full Worker fetch URL.")
	a.println("Deployment order: response guards (old + new hosts), request eligibility, final response scope.")
	_ = writeJSON(a.out, map[string]any{"request": policy.asMap()["request"], "response": policy.asMap()["response"]}, true)
	if len(oldHosts) > 0 {
		a.println("Currently managed hosts: %s", strings.Join(oldHosts, ", "))
	}
	a.println("Plan only; Cloudflare was not changed.")
}

func wpStatus(zone zoneRef, requestRuleset, responseRuleset map[string]any) map[string]any {
	candidate := wpRoleMatches(requestRuleset, "candidate")
	bypass := wpRoleMatches(requestRuleset, "bypass")
	safe := wpRoleMatches(responseRuleset, "safe_response")
	unsafe := wpRoleMatches(responseRuleset, "unsafe_response")
	misplaced := append(append(append(append([]map[string]any{}, wpRoleMatches(requestRuleset, "safe_response")...), wpRoleMatches(requestRuleset, "unsafe_response")...), wpRoleMatches(responseRuleset, "candidate")...), wpRoleMatches(responseRuleset, "bypass")...)
	candidateHosts := wpHostsFromRole(requestRuleset, "candidate")
	bypassHosts := wpHostsFromRole(requestRuleset, "bypass")
	safeHosts := wpHostsFromRole(responseRuleset, "safe_response")
	unsafeHosts := wpHostsFromRole(responseRuleset, "unsafe_response")
	requestOrdered := wpPairOrdered(requestRuleset, "candidate", "bypass")
	responseOrdered := wpPairOrdered(responseRuleset, "safe_response", "unsafe_response")
	consistent := len(candidateHosts) > 0 && equalStrings(candidateHosts, bypassHosts) && equalStrings(candidateHosts, safeHosts) && equalStrings(candidateHosts, unsafeHosts)
	settings := map[string]any{"edge_ttl": nil, "stale_while_revalidate": nil, "stale_if_error": nil}
	if len(safe) == 1 {
		if parameters, ok := safe[0]["action_parameters"].(map[string]any); ok {
			settings["edge_ttl"] = nestedMapValue(parameters, "max-age", "value")
			settings["stale_while_revalidate"] = nestedMapValue(parameters, "stale-while-revalidate", "value")
			settings["stale_if_error"] = nestedMapValue(parameters, "stale-if-error", "value")
		}
	}
	healthy := len(candidate) == 1 && len(bypass) == 1 && len(safe) == 1 && len(unsafe) == 1 && len(misplaced) == 0 && requestOrdered && responseOrdered && consistent && stringValue(requestRuleset["phase"]) == wpRequestPhase && stringValue(responseRuleset["phase"]) == wpResponsePhase
	if healthy {
		healthy = wpManagedRulesHealthy(candidateHosts, settings, candidate[0], bypass[0], safe[0], unsafe[0])
	}
	configured := len(candidate)+len(bypass)+len(safe)+len(unsafe)+len(misplaced) > 0
	rulesets := map[string]any{"request": nil, "response": nil}
	if requestRuleset != nil {
		rulesets["request"] = map[string]any{"id": requestRuleset["id"], "phase": requestRuleset["phase"]}
	}
	if responseRuleset != nil {
		rulesets["response"] = map[string]any{"id": responseRuleset["id"], "phase": responseRuleset["phase"]}
	}
	return map[string]any{"zone": map[string]any{"id": zone.ID, "name": zone.Name}, "configured": configured, "healthy": healthy, "hosts": stringsToAny(candidateHosts), "settings": settings, "rulesets": rulesets, "order": map[string]any{"request_pair_last": requestOrdered, "response_pair_last": responseOrdered}, "scope_hosts_consistent": consistent, "rules": map[string]any{"candidate": mapsToAny(candidate), "bypass": mapsToAny(bypass), "safe_response": mapsToAny(safe), "unsafe_response": mapsToAny(unsafe), "misplaced": mapsToAny(misplaced)}}
}

func mapsToAny(values []map[string]any) []any {
	result := make([]any, len(values))
	for i, v := range values {
		result[i] = v
	}
	return result
}
func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
func nestedMapValue(root map[string]any, first, second string) any {
	if child, ok := root[first].(map[string]any); ok {
		return child[second]
	}
	return nil
}

func wpManagedRulesHealthy(hosts []string, settings map[string]any, candidate, bypass, safe, unsafe map[string]any) bool {
	for _, host := range hosts {
		normalized, err := normalizeWordPressHost(host)
		if err != nil || normalized != host {
			return false
		}
	}
	edgeTTL, edgeOK := wpStatusInteger(settings["edge_ttl"], 1)
	staleWhileRevalidate, staleOK := wpStatusInteger(settings["stale_while_revalidate"], 0)
	staleIfError, errorOK := wpStatusInteger(settings["stale_if_error"], 0)
	if !edgeOK || !staleOK || !errorOK {
		return false
	}
	cookies, paths, ok := wpBypassesFromExpression(stringValue(candidate["expression"]))
	if !ok {
		return false
	}
	expected, err := buildWordPressPolicy(hosts, wordpressOptions{
		edgeTTL: edgeTTL, staleWhileRevalidate: staleWhileRevalidate, staleIfError: staleIfError,
		extraBypassCookies: cookies, extraBypassPathPrefixes: paths,
	})
	if err != nil {
		return false
	}
	return wpRulesEqual(candidate, expected.request["candidate"]) &&
		wpRulesEqual(bypass, expected.request["bypass"]) &&
		wpRulesEqual(safe, expected.response["safe_response"]) &&
		wpRulesEqual(unsafe, expected.response["unsafe_response"])
}

func wpStatusInteger(value any, minimum int) (int, bool) {
	number, err := strconv.Atoi(stringValue(value))
	return number, err == nil && number >= minimum
}

func wpBypassesFromExpression(expression string) ([]string, []string, bool) {
	cookies := make([]string, 0)
	for _, match := range wpBypassCookiePattern.FindAllStringSubmatch(expression, -1) {
		cookies = append(cookies, match[1])
	}
	paths := make([]string, 0)
	for _, match := range wpBypassPathPattern.FindAllStringSubmatch(expression, -1) {
		normalized, err := normalizeWordPressPath(match[1])
		if err != nil || normalized != match[1] {
			return nil, nil, false
		}
		paths = append(paths, normalized)
	}
	if strings.Contains(expression, `starts_with(lower(http.request.uri.path), "/")`) {
		paths = append(paths, "/")
	}
	return sortedUniqueStrings(cookies), sortedUniqueStrings(paths), true
}

func (a *App) runWordPressStatus(args []string) error {
	options, err := a.parseWordPressOptions(args)
	if err != nil {
		return err
	}
	if len(options.hosts) != 0 {
		return failf("WordPress cache status does not accept host arguments.")
	}
	if options.policyOptionSeen || options.yes || options.dryRun || options.purge {
		return failf("Unsupported option for WordPress cache status.")
	}
	zone, err := a.resolveWordPressZone(options, false)
	if err != nil {
		return err
	}
	requestRuleset, err := a.wpFetchRuleset(zone.ID, wpRequestPhase)
	if err != nil {
		return err
	}
	responseRuleset, err := a.wpFetchRuleset(zone.ID, wpResponsePhase)
	if err != nil {
		return err
	}
	status := wpStatus(zone, requestRuleset, responseRuleset)
	if options.json {
		return writeJSON(a.out, status, a.terminal)
	}
	a.printWordPressStatus(status)
	return nil
}

func (a *App) printWordPressStatus(status map[string]any) {
	zone, _ := status["zone"].(map[string]any)
	if status["configured"] != true {
		a.println("WordPress cache: not configured")
		a.println("Zone: %s (%s)", stringValue(zone["name"]), stringValue(zone["id"]))
		return
	}
	state := "unhealthy"
	if status["healthy"] == true {
		state = "healthy"
	}
	a.println("WordPress cache: %s", state)
	a.println("Zone: %s (%s)", stringValue(zone["name"]), stringValue(zone["id"]))
	a.println("Hosts:")
	if hosts, ok := status["hosts"].([]any); ok {
		for _, host := range hosts {
			a.println("  - %s", stringValue(host))
		}
	}
	if settings, ok := status["settings"].(map[string]any); ok && settings["edge_ttl"] != nil {
		a.println("Edge TTL: %ss; stale-while-revalidate: %ss; stale-if-error: %ss", wpHumanValue(settings["edge_ttl"]), wpHumanValue(settings["stale_while_revalidate"]), wpHumanValue(settings["stale_if_error"]))
	}
	a.println("Rules:")
	if rules, ok := status["rules"].(map[string]any); ok {
		for _, role := range []string{"candidate", "bypass", "safe_response", "unsafe_response", "misplaced"} {
			items, _ := rules[role].([]any)
			for _, raw := range items {
				rule, _ := raw.(map[string]any)
				enabled := "disabled"
				if rule["enabled"] == true {
					enabled = "enabled"
				}
				a.println("  %s: %s  id=%s  ref=%s", role, enabled, wpFallbackValue(rule["id"], "unknown"), wpFallbackValue(rule["ref"], "none"))
			}
		}
	}
	if state != "healthy" {
		fmt.Fprintln(a.err, "Run 'cf cache wordpress apply ...' to repair missing, disabled, drifted, or misordered managed rules.")
	}
}

func wpHumanValue(value any) string {
	if value == nil {
		return "null"
	}
	return stringValue(value)
}

func wpFallbackValue(value any, fallback string) string {
	if text := stringValue(value); text != "" {
		return text
	}
	return fallback
}

func (a *App) wpPurgeHosts(zoneID string, hosts []string) error {
	if len(hosts) == 0 {
		return failf("No WordPress cache hosts are available to purge.")
	}
	_, err := a.client.requestJSON(a.ctx, http.MethodPost, fmt.Sprintf("%s/zones/%s/purge_cache", a.client.base, zoneID), map[string]any{"hosts": stringsToAny(hosts)})
	return err
}

func (a *App) runWordPressPurge(args []string) error {
	options, err := a.parseWordPressOptions(args)
	if err != nil {
		return err
	}
	if options.policyOptionSeen || options.yes || options.purge {
		return failf("Unsupported option for WordPress cache purge.")
	}
	if err := wpPreparePolicyNumbers(&options); err != nil {
		return err
	}
	zone, err := a.resolveWordPressZone(options, len(options.hosts) > 0)
	if err != nil {
		return err
	}
	hosts := options.hosts
	if len(hosts) == 0 {
		ruleset, err := a.wpFetchRuleset(zone.ID, wpRequestPhase)
		if err != nil {
			return err
		}
		hosts, err = wpManagedHosts(ruleset)
		if err != nil {
			return err
		}
	}
	if len(hosts) == 0 {
		return failf("No managed WordPress cache hosts were found; pass one or more hosts explicitly.")
	}
	purged := false
	if !options.dryRun {
		if err := a.wpPurgeHosts(zone.ID, hosts); err != nil {
			return err
		}
		purged = true
	}
	if options.json {
		return writeJSON(a.out, map[string]any{"zone": map[string]any{"id": zone.ID, "name": zone.Name}, "hosts": stringsToAny(hosts), "purged": purged}, a.terminal)
	}
	if purged {
		a.println("Purged: %s", strings.Join(hosts, ", "))
	} else {
		a.println("Would purge: %s", strings.Join(hosts, ", "))
	}
	return nil
}

func (a *App) runWordPressRemove(args []string) error {
	options, err := a.parseWordPressOptions(args)
	if err != nil {
		return err
	}
	if len(options.hosts) != 0 {
		return failf("WordPress cache remove does not accept host arguments.")
	}
	if options.policyOptionSeen || options.purge {
		return failf("Unsupported option for WordPress cache remove.")
	}
	if options.dryRun && options.yes {
		return failf("Use either --dry-run or --yes, not both.")
	}
	zone, err := a.resolveWordPressZone(options, false)
	if err != nil {
		return err
	}
	requestRuleset, err := a.wpFetchRuleset(zone.ID, wpRequestPhase)
	if err != nil {
		return err
	}
	responseRuleset, err := a.wpFetchRuleset(zone.ID, wpResponsePhase)
	if err != nil {
		return err
	}
	status := wpStatus(zone, requestRuleset, responseRuleset)
	managedCount := 0
	if rules, ok := status["rules"].(map[string]any); ok {
		for _, raw := range rules {
			if items, ok := raw.([]any); ok {
				managedCount += len(items)
			}
		}
	}
	if managedCount == 0 {
		if options.json {
			status["removed"] = 0
			return writeJSON(a.out, status, a.terminal)
		}
		a.println("No managed WordPress cache rules found.")
		return nil
	}
	if options.dryRun || !options.yes {
		if options.json {
			status["would_remove"] = managedCount
			if err := writeJSON(a.out, status, a.terminal); err != nil {
				return err
			}
		} else {
			a.println("Would remove %d managed WordPress cache rule(s):", managedCount)
			if rules, ok := status["rules"].(map[string]any); ok {
				for _, role := range []string{"candidate", "bypass", "safe_response", "unsafe_response", "misplaced"} {
					items, _ := rules[role].([]any)
					for _, raw := range items {
						rule, _ := raw.(map[string]any)
						a.println("  %s: id=%s ref=%s", role, wpFallbackValue(rule["id"], "unknown"), wpFallbackValue(rule["ref"], "none"))
					}
				}
			}
		}
		if !options.dryRun {
			return plainExitf(2, "Refusing to remove managed WordPress cache rules without --yes.")
		}
		return nil
	}
	for _, phaseRuleset := range []struct {
		phase   string
		ruleset *map[string]any
	}{{wpRequestPhase, &requestRuleset}, {wpResponsePhase, &responseRuleset}} {
		for _, role := range []string{"candidate", "bypass", "safe_response", "unsafe_response"} {
			updated, err := a.wpDeleteRoleMatches(zone.ID, phaseRuleset.phase, *phaseRuleset.ruleset, role)
			if err != nil {
				return err
			}
			*phaseRuleset.ruleset = updated
		}
	}
	if options.json {
		return writeJSON(a.out, map[string]any{"zone": map[string]any{"id": zone.ID, "name": zone.Name}, "removed": managedCount}, a.terminal)
	}
	a.println("Removed %d managed WordPress cache rule(s) from %s (%s).", managedCount, zone.Name, zone.ID)
	return nil
}

func (a *App) wpDeleteRoleMatches(zoneID, phase string, ruleset map[string]any, role string) (map[string]any, error) {
	if ruleset == nil {
		return nil, nil
	}
	rulesetID := stringValue(ruleset["id"])
	for {
		matches := wpRoleMatches(ruleset, role)
		if len(matches) == 0 {
			break
		}
		ruleID := stringValue(matches[0]["id"])
		if ruleID == "" {
			break
		}
		endpoint := fmt.Sprintf("%s/zones/%s/rulesets/%s/rules/%s", a.client.base, zoneID, rulesetID, ruleID)
		envelope, err := a.client.requestJSON(a.ctx, http.MethodDelete, endpoint, nil)
		if err != nil {
			return nil, err
		}
		ruleset, err = a.wpRulesetMutationResult(envelope, zoneID, phase)
		if err != nil {
			return nil, err
		}
		fmt.Fprintf(a.err, "deleted WordPress cache rule role=%s id=%s\n", role, ruleID)
	}
	return ruleset, nil
}
