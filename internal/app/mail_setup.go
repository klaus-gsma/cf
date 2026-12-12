package app

import (
	"bufio"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"
)

type mailSetupOptions struct {
	name, provider, zone, mx, verification string
	priority                               int
	apply, json                            bool
}

var mailSetupVerification = regexp.MustCompile("^(MS=ms[0-9]+|google-site-verification=[A-Za-z0-9_-]+)$")

func (a *App) parseMailSetup(args []string) (mailSetupOptions, error) {
	var o mailSetupOptions
	var positional []string
	var dryRun bool
	seen := map[string]bool{}
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case isDryRunFlag(arg):
			dryRun = true
		case arg == "--yes":
			o.apply = true
		case arg == "--json":
			o.json = true
		case !strings.HasPrefix(arg, "-"):
			positional = append(positional, arg)
		default:
			flag, _, _ := strings.Cut(arg, "=")
			if seen[flag] {
				return o, failf("Specify %s only once.", flag)
			}
			seen[flag] = true
			value, err := requiredOptionValue(args, &i)
			if err != nil {
				return o, err
			}
			switch flag {
			case "--zone":
				o.zone = value
			case "--mx":
				o.mx = value
			case "--priority":
				n, err := strconv.ParseUint(value, 10, 16)
				if err != nil {
					return o, failf("Specify an MX priority from 0 to 65535.")
				}
				o.priority = int(n)
			case "--verification":
				o.verification = value
			default:
				return o, failf("Unknown mail setup option %q.", flag)
			}
		}
	}
	if len(positional) != 2 {
		return o, failf("Usage: cf mail setup <domain> <microsoft365|google-workspace|cloudflare> [options]")
	}
	if o.apply && dryRun {
		return o, failf("Choose either --dry-run or --yes.")
	}
	name, err := normalizeMailDomain(positional[0])
	if err != nil {
		return o, err
	}
	o.name, o.provider = name, positional[1]
	if o.provider != "microsoft365" && (seen["--mx"] || seen["--priority"]) {
		return o, failf("--mx and --priority apply only to microsoft365.")
	}
	if o.verification != "" && (o.provider == "cloudflare" || !mailSetupVerification.MatchString(o.verification) || len(o.verification) > 255 ||
		(o.provider == "microsoft365") != strings.HasPrefix(o.verification, "MS=")) {
		return o, failf("Supply the provider's complete verification TXT value, such as MS=ms12345678 or google-site-verification=TOKEN.")
	}
	switch o.provider {
	case "microsoft365":
		if o.mx == "" && !o.json && isInputTerminal(a.in) && isTerminal(a.err) {
			fmt.Fprint(a.err, "MX mail server from Microsoft 365 admin center: ")
			line, err := bufio.NewReader(a.in).ReadString('\n')
			if err != nil {
				return o, failf("No MX mail server provided. Use --mx.")
			}
			o.mx = strings.TrimSpace(line)
		}
		o.mx, err = normalizeMailDomain(o.mx)
		if err != nil || !strings.HasSuffix(o.mx, ".mail.protection.outlook.com") {
			return o, failf("Use --mx with the exact <token>.mail.protection.outlook.com hostname from Microsoft 365.")
		}
	case "google-workspace", "cloudflare":
	default:
		return o, failf("Choose microsoft365, google-workspace or cloudflare.")
	}
	return o, nil
}

type mailSetupMX struct {
	host     string
	priority int
}

func readMailSetupMX(record map[string]any) (mailSetupMX, error) {
	data, _ := mapValue(record["data"])
	target, priority := dnsMXRecordContent(record, data)
	n, err := strconv.ParseUint(priority, 10, 16)
	if err != nil || target == "" {
		return mailSetupMX{}, failf("Cloudflare returned an incomplete mail server or priority.")
	}
	return mailSetupMX{normalizeDNSName(target), int(n)}, nil
}

// Cloudflare assigns the three MX priorities per zone. Never guess them or
// import unrelated records returned by the Email Routing settings endpoint.
func (a *App) routingSetupMX(zone zoneRef) ([]mailSetupMX, error) {
	endpoint := fmt.Sprintf("%s/zones/%s/email/routing/dns", a.client.base, zone.ID)
	reply, err := a.client.requestJSON(a.ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	items, err := envelopeResultArray(reply)
	if err != nil {
		return nil, err
	}
	hosts := map[string]bool{"route1.mx.cloudflare.net": true, "route2.mx.cloudflare.net": true, "route3.mx.cloudflare.net": true}
	var servers []mailSetupMX
	for _, raw := range items {
		r, _ := mapValue(raw)
		if !strings.EqualFold(stringValue(r["type"]), "MX") {
			continue
		}
		mx, err := readMailSetupMX(r)
		owner := normalizeDNSName(stringValue(r["name"]))
		if err != nil || !hosts[mx.host] || (owner != "@" && owner != zone.Name) {
			return nil, failf("Unexpected Email Routing MX assignment for %s. Check Email Routing settings.", zone.Name)
		}
		delete(hosts, mx.host)
		servers = append(servers, mx)
	}
	if len(hosts) > 0 {
		return nil, failf("Missing Email Routing MX assignments for %s. Check Email Routing settings.", zone.Name)
	}
	return servers, nil
}

type mailSetupTemplate struct {
	mx                []mailSetupMX
	include, fallback string
}

func (a *App) mailSetupTemplate(zone zoneRef, o mailSetupOptions, existing []mailSetupMX) (mailSetupTemplate, error) {
	switch o.provider {
	case "microsoft365":
		return mailSetupTemplate{[]mailSetupMX{{o.mx, o.priority}}, "include:spf.protection.outlook.com", "-all"}, nil
	case "google-workspace":
		// Existing legacy deployments can keep their five-record MX set.
		servers := []mailSetupMX{{"smtp.google.com", 1}}
		for _, mx := range existing {
			if mx.host == "aspmx.l.google.com" || strings.HasSuffix(mx.host, ".aspmx.l.google.com") {
				servers = []mailSetupMX{{"aspmx.l.google.com", 1}, {"alt1.aspmx.l.google.com", 5}, {"alt2.aspmx.l.google.com", 5},
					{"alt3.aspmx.l.google.com", 10}, {"alt4.aspmx.l.google.com", 10}}
				break
			}
		}
		return mailSetupTemplate{servers, "include:_spf.google.com", "~all"}, nil
	default:
		servers, err := a.routingSetupMX(zone)
		return mailSetupTemplate{servers, "include:_spf.mx.cloudflare.net", "~all"}, err
	}
}

// Keep the existing order and fallback. An include after "all", or one
// explicitly qualified to deny this sender, must not be treated as permission.
func (t mailSetupTemplate) mergeSPF(policy string) (string, error) {
	if policy == "" {
		return "v=spf1 " + t.include + " " + t.fallback, nil
	}
	if strings.ContainsFunc(policy, func(c rune) bool { return c < ' ' || c > '~' }) {
		return "", failf("Correct the existing SPF record before running setup.")
	}
	if status, reason := checkMailSPF(policy); status != "pass" {
		return "", failf("Review the existing SPF policy before setup. %s", reason)
	}
	fields := strings.Fields(policy)
	target := splitDNSSPFTerm(t.include)
	var terms []dnsSPFTerm
	var included bool
	for _, text := range fields[1:] {
		term := splitDNSSPFTerm(text)
		if term.name == "include" && strings.EqualFold(strings.TrimSuffix(term.argument, "."), target.argument) {
			if term.qualifier != '+' {
				return "", failf("The existing SPF term %q conflicts with %s.", text, t.include)
			}
			included = true
		}
		terms = append(terms, term)
	}
	if included {
		return policy, nil
	}
	updated, _, err := editDNSSPF(terms, target, "add")
	if err != nil {
		return "", err
	}
	fields = fields[:1]
	for _, term := range updated {
		fields = append(fields, term.text)
	}
	result := strings.Join(fields, " ")
	if status, reason := checkMailSPF(result); status != "pass" {
		return "", failf("Cannot add %s to the SPF policy. %s", t.include, reason)
	}
	return result, nil
}
