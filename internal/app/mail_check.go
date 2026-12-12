package app

import (
	"fmt"
	"io"
	"net/netip"
	"strconv"
	"strings"
)

type mailCheckResult struct {
	Kind    string   `json:"kind"`
	Name    string   `json:"name"`
	Status  string   `json:"status"`
	Message string   `json:"message"`
	Records []string `json:"records"` // DNS type and logical RDATA, including MX priority.
}

func normalizeMailDomain(value string) (string, error) {
	name, err := normalizeCacheHost(value)
	if _, ipErr := netip.ParseAddr(name); err != nil || ipErr == nil {
		return "", failf("Provide a fully qualified mail domain, for example example.com.")
	}
	return name, nil
}

func validMailSelector(selector string) bool {
	if len(selector) > 253 {
		return false
	}
	for label := range strings.SplitSeq(strings.ToLower(selector), ".") {
		if len(label) > 63 || !cacheHostLabelPattern.MatchString(label) {
			return false
		}
	}
	return true
}

func (a *App) runMailCheck(args []string) error {
	if len(args) == 0 {
		io.WriteString(a.out, helpText(a.out, "mail"))
		return silentExit(1)
	}
	action := args[0]
	switch action {
	case "check", "mx", "spf", "dmarc", "dkim":
	default:
		return failf("Unknown mail command %q. Try cf mail --help.", action)
	}
	var domain, selector, hint string
	var jsonOutput bool
	for i := 1; i < len(args); i++ {
		flag, _, _ := strings.Cut(args[i], "=")
		switch {
		case args[i] == "--json":
			jsonOutput = true
		case flag == "--zone" || flag == "--selector":
			value, err := requiredOptionValue(args, &i)
			if err != nil {
				return err
			}
			if flag == "--selector" {
				if selector != "" || (action != "check" && action != "dkim") || !validMailSelector(value) {
					return failf("Use one --selector with mail check or mail dkim, for example --selector selector1.")
				}
				selector = strings.ToLower(value)
			} else {
				if hint != "" {
					return failf("--zone may only be specified once.")
				}
				hint = value
			}
		case strings.HasPrefix(args[i], "-"):
			return failf("Unknown mail %s option %q.", action, flag)
		default:
			if domain != "" {
				return failf("Specify a single mail domain.")
			}
			name, err := normalizeMailDomain(args[i])
			if err != nil {
				return err
			}
			domain = name
		}
	}
	if domain == "" {
		return failf("Usage: cf mail %s <domain> [options]", action)
	}
	if action == "dkim" && selector == "" {
		return failf("Provide a DKIM selector, for example cf mail dkim %s --selector selector1.", domain)
	}
	checks, err := mailChecks(action, domain, selector)
	if err != nil {
		return err
	}
	zone, err := a.resolveDNSImportZone(domain, hint)
	if err != nil {
		return err
	}
	if !dnsNameInZone(domain, zone.Name) {
		return failf("Domain %s is outside zone %s.", domain, zone.Name)
	}
	if err := a.evaluateMailChecks(zone, checks, nil); err != nil {
		return err
	}
	if jsonOutput {
		return writeJSON(a.out, map[string]any{"domain": domain, "zone_id": zone.ID, "checks": checks}, a.terminal)
	}
	for _, check := range checks {
		a.println("%-7s %-5s  %s  %s", check.Kind, check.Status, check.Name, check.Message)
		for _, record := range check.Records {
			a.println("  %s", dnsDeletionDisplayValue(record))
		}
	}
	if action == "check" && selector == "" {
		a.println("For DKIM, supply --selector <name>.")
	}
	return nil
}

func mailChecks(action, domain, selector string) ([]mailCheckResult, error) {
	var checks []mailCheckResult
	add := func(kind, name string) {
		if action == "check" || strings.EqualFold(action, kind) {
			checks = append(checks, mailCheckResult{Kind: kind, Name: name, Records: []string{}})
		}
	}
	add("MX", domain)
	add("SPF", domain)
	add("DMARC", "_dmarc."+domain)
	if selector != "" {
		if !validMailSelector(selector) {
			return nil, failf("Invalid DKIM selector.")
		}
		add("DKIM", strings.ToLower(selector)+"._domainkey."+domain)
	}
	for _, check := range checks {
		if err := validateDNSBindResolvedName(check.Name); err != nil {
			return nil, failf("Invalid %s record name: %v", check.Kind, err)
		}
	}
	return checks, nil
}

// doctor can share a complete zone inventory. Standalone checks only retrieve
// the exact owners they need, sharing one lookup for MX and SPF.
func (a *App) checkMailRecords(zone zoneRef, domain, selector string, records []map[string]any) ([]mailCheckResult, error) {
	checks, err := mailChecks("check", normalizeDNSName(domain), selector)
	if err != nil {
		return nil, err
	}
	if err := a.evaluateMailChecks(zone, checks, records); err != nil {
		return nil, err
	}
	return checks, nil
}

func (a *App) evaluateMailChecks(zone zoneRef, checks []mailCheckResult, inventory []map[string]any) error {
	var owner string
	var records []map[string]any
	for i := range checks {
		check := &checks[i]
		if owner != check.Name {
			owner = check.Name
			if inventory != nil {
				records = matchingDNSNameRecords(inventory, owner)
			} else {
				var err error
				records, err = a.fetchDNSRecordsByExactName(a.ctx, zone.ID, owner, "")
				if err != nil {
					return err
				}
			}
		}
		if check.Kind == "MX" {
			check.Status, check.Message = check.mx(records)
		} else {
			check.Status, check.Message = check.policy(records)
		}
	}
	return nil
}

func (check *mailCheckResult) mx(records []map[string]any) (string, string) {
	var invalid, nullMX bool
	for _, record := range records {
		if !strings.EqualFold(stringValue(record["type"]), "MX") {
			continue
		}
		data, _ := mapValue(record["data"])
		target, priority := dnsMXRecordContent(record, data)
		check.Records = append(check.Records, "MX "+priority+" "+target)
		n, err := strconv.ParseUint(priority, 10, 16)
		if err != nil {
			invalid = true
		}
		if target == "." {
			nullMX = true
			invalid = invalid || n != 0
		} else if _, err := normalizeMailDomain(target); err != nil {
			invalid = true
		}
	}
	switch n := len(check.Records); {
	case n == 0:
		return "warn", "No MX records configured at this name."
	case nullMX && (invalid || n > 1):
		return "warn", "A null MX must be the only MX record and have priority 0."
	case nullMX:
		return "pass", "Null MX explicitly declines inbound mail."
	case invalid:
		return "warn", "Check the mail server names and MX priorities."
	default:
		return "pass", fmt.Sprintf("Configured mail exchangers: %d.", n)
	}
}

func (check *mailCheckResult) policy(records []map[string]any) (string, string) {
	var policy string
	var alias map[string]any
	for _, record := range records {
		content := stringValue(record["content"])
		switch strings.ToUpper(stringValue(record["type"])) {
		case "CNAME":
			// A flattened website CNAME at the zone apex can coexist with
			// the domain's SPF TXT record. Only inspect policy aliases.
			if check.Kind == "SPF" {
				continue
			}
			alias = record
			check.Records = append(check.Records, "CNAME "+content)
		case "TXT":
			kind, value := classifyDNSTXTSingleton(check.Name, content)
			if check.Kind == "SPF" && kind != dnsTXTSingletonSPF || check.Kind == "DMARC" && kind != dnsTXTSingletonDMARC {
				continue
			}
			policy = value
			check.Records = append(check.Records, "TXT "+value)
		}
	}
	if len(check.Records) == 0 {
		return "warn", "No matching TXT record configured at this name."
	}
	if len(check.Records) > 1 {
		return "warn", "Multiple matching records at this name."
	}
	if alias != nil {
		settings, _ := mapValue(alias["settings"])
		target := normalizeDNSName(stringValue(alias["content"]))
		if target == "" || target == check.Name {
			return "warn", "The policy CNAME target is empty or points to itself."
		}
		if dnsRecordIsProxied(alias) || settings["flatten_cname"] == true {
			return "warn", "Proxying or flattening may hide the CNAME from mail providers."
		}
		return "unknown", "CNAME configured. Target TXT record was not checked."
	}
	switch check.Kind {
	case "SPF":
		return checkMailSPF(policy)
	case "DKIM":
		return checkMailDKIM(policy)
	default:
		return checkMailDMARC(policy)
	}
}
