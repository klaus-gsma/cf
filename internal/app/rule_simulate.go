package app

import (
	"io"
	"net/http"
	"net/url"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Simulated request properties belong in the JSON payload. Only cf's own
// authentication and content type are sent as headers to the Cloudflare API.
type ruleSimulationOptions struct {
	url              *url.URL
	account, zone    string
	method, protocol string
	country, city    string
	headers, cookies map[string]string
	body             string
	json             bool
	ruleTraceView
}

func parseRuleSimulation(args []string) (ruleSimulationOptions, error) {
	o := ruleSimulationOptions{method: http.MethodGet, headers: make(map[string]string), cookies: make(map[string]string)}
	seen := make(map[string]bool)
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch arg {
		case "--all":
			o.all = true
			continue
		case "--explain":
			o.explain = true
			continue
		case "--json":
			o.json = true
			continue
		case "--live":
			return o, failf("Cloudflare Rules simulator skips the origin. Use cf redirect test <url> --live separately to check the website.")
		}
		if !strings.HasPrefix(arg, "-") {
			if o.url != nil {
				return o, failf("Supply one URL. Try cf rule simulate --help.")
			}
			u, err := parseRedirectURL(arg, true)
			if err != nil {
				return o, err
			}
			o.url = u
			continue
		}

		flag, _, _ := strings.Cut(arg, "=")
		switch flag {
		case "--account-id":
			flag = "--account"
		case "-H":
			flag = "--header"
		case "--account", "--zone", "--method", "--protocol", "--country", "--city", "--header", "--cookie", "--body", "--only":
		default:
			return o, failf("Unknown rule simulate option %q. Try cf rule simulate --help.", flag)
		}
		if seen[flag] && flag != "--header" && flag != "--cookie" {
			return o, failf("Specify %s only once.", flag)
		}
		seen[flag] = true
		value, err := requiredOptionValue(args, &i)
		if err != nil {
			return o, err
		}
		if !utf8.ValidString(value) || flag != "--body" && strings.IndexFunc(value, unicode.IsControl) >= 0 {
			return o, failf("Invalid value for %s.", flag)
		}
		switch flag {
		case "--only":
			o.only = strings.ToLower(value)
			if o.only != "redirects" && o.only != "cache" {
				return o, failf("Use --only redirects or --only cache.")
			}
		case "--account":
			o.account = strings.TrimSpace(value)
		case "--zone":
			o.zone = strings.TrimSpace(value)
		case "--method":
			o.method = strings.ToUpper(value)
			if !isPositionalMethod(o.method) {
				return o, failf("Use GET, HEAD, POST, PUT, PATCH, DELETE or OPTIONS with --method.")
			}
		case "--protocol":
			o.protocol = strings.ToUpper(value)
			switch o.protocol {
			case "HTTP/1.0", "HTTP/1.1", "HTTP/2", "HTTP/2.0", "HTTP/3", "HTTP/3.0":
			default:
				return o, failf("Specify an HTTP version with --protocol, for example HTTP/1.1.")
			}
		case "--country":
			o.country = strings.ToUpper(value)
			if len(o.country) != 2 || strings.Trim(o.country, "ABCDEFGHIJKLMNOPQRSTUVWXYZ") != "" {
				return o, failf("Use a two-letter country code such as GB with --country.")
			}
		case "--city":
			o.city = strings.TrimSpace(value)
		case "--header":
			h, err := parseUserHeader(value)
			if err != nil {
				return o, err
			}
			name := http.CanonicalHeaderKey(h.Name)
			if _, found := o.headers[name]; found {
				return o, failf("Specify each simulated header once.")
			}
			o.headers[name] = h.Value
		case "--cookie":
			name, data, ok := strings.Cut(value, "=")
			cookie := http.Cookie{Name: name, Value: data}
			if !ok || cookie.Valid() != nil {
				return o, failf("Specify a valid cookie as --cookie name=value.")
			}
			if _, found := o.cookies[name]; found {
				return o, failf("Specify each simulated cookie once.")
			}
			o.cookies[name] = data
		case "--body":
			o.body = value
		}
	}
	if o.url == nil {
		return o, failf("Supply one absolute HTTP or HTTPS URL. Try cf rule simulate --help.")
	}
	if o.json && (o.only != "" || o.explain) {
		return o, failf("--json prints the full Cloudflare result. Omit --json to use --only or --explain.")
	}
	if o.body != "" && o.method != http.MethodPost && o.method != http.MethodPut && o.method != http.MethodPatch {
		return o, failf("Use --body with --method POST, PUT or PATCH.")
	}
	return o, nil
}

func (o ruleSimulationOptions) payload() map[string]any {
	payload := map[string]any{
		"method": o.method, "url": o.url.String(), "skip_response": true,
	}
	if o.protocol != "" {
		payload["protocol"] = o.protocol
	}
	if len(o.headers) != 0 {
		payload["headers"] = o.headers
	}
	if len(o.cookies) != 0 {
		payload["cookies"] = o.cookies
	}
	if o.body != "" {
		payload["body"] = map[string]string{"plain_text": o.body}
	}
	if o.country != "" || o.city != "" {
		geo := make(map[string]string)
		if o.country != "" {
			geo["iso_code"] = o.country
		}
		if o.city != "" {
			geo["city"] = o.city
		}
		payload["context"] = map[string]any{"geoloc": geo}
	}
	return payload
}

// An account ID permits a direct trace with only Request Tracer Read.
// If no account is selected, infer it from the closest enclosing zone.
func (a *App) ruleSimulationAccount(o ruleSimulationOptions) (string, error) {
	host := o.url.Hostname()
	hint := o.zone
	if o.account == "" && hint == "" {
		hint = strings.TrimSpace(a.env.Get("CF_ZONE_ID"))
	}
	if hint != "" && !isHexID(hint) && !dnsNameInZone(host, hint) {
		return "", failf("The URL is outside the selected zone.")
	}
	if o.account != "" || hint == "" && strings.TrimSpace(a.env.Get("CF_ACCOUNT_ID")) != "" {
		account, err := a.resolveLocalAccount(o.account)
		if err != nil {
			return "", err
		}
		if hint != "" {
			zone, err := a.resolveAPIZone(hint, account.ID, false)
			if err != nil {
				return "", err
			}
			if !dnsNameInZone(host, zone.Name) {
				return "", failf("The URL is outside the selected zone.")
			}
		}
		return account.ID, nil
	}
	zone, err := a.resolveRedirectZone(host, hint)
	if err != nil {
		return "", err
	}
	if !isHexID(zone.AccountID) {
		return "", failf("Cloudflare returned a zone without a valid account ID.")
	}
	return strings.ToLower(zone.AccountID), nil
}

func (a *App) runRule(args []string) error {
	if len(args) == 0 {
		_, err := io.WriteString(a.out, helpText(a.out, "rule"))
		return err
	}
	if args[0] != "simulate" {
		return failf("Unknown rule command %q. Try cf rule --help.", args[0])
	}
	return a.runRuleSimulation("rule simulate", args[1:])
}

func (a *App) runRuleSimulation(command string, args []string) error {
	if len(args) == 0 {
		io.WriteString(a.out, helpText(a.out, command))
		return silentExit(1)
	}
	o, err := parseRuleSimulation(args)
	if err != nil {
		return err
	}
	account, err := a.ruleSimulationAccount(o)
	if err != nil {
		return err
	}
	endpoint := a.client.base + "/accounts/" + account + "/request-tracer/trace"
	envelope, err := a.client.requestJSON(a.ctx, http.MethodPost, endpoint, o.payload())
	if err != nil {
		// A validation error can echo any of the simulated request values.
		values := []header{{Value: o.body}}
		for name, value := range o.headers {
			values = append(values, header{Name: name, Value: value})
		}
		for _, value := range o.cookies {
			values = append(values, header{Value: value})
		}
		redacted := diagnosticRequestError(err, o.url.String(), values)
		if strings.HasPrefix(err.Error(), "Cloudflare API request failed: HTTP 403 ") {
			return kvAddHint(redacted, "Check the selected account and the Allow Request Tracer Read permission.")
		}
		return redacted
	}
	result, err := envelopeResultMap(envelope)
	if err != nil {
		return err
	}
	if o.json {
		return writeJSON(a.out, result, a.terminal)
	}
	a.println("Cloudflare Rules simulator  ·  origin skipped\n  %s  %s", o.method, safeProfileText(o.url.String()))
	if location := strings.Trim(strings.Join([]string{o.city, o.country}, ", "), ", "); location != "" {
		a.println("  Visitor location  %s", safeProfileText(location))
	}
	return a.printRuleTrace(result, o.ruleTraceView)
}
