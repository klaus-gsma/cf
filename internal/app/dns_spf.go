package app

import (
	"fmt"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// SPF domain arguments can combine literal DNS labels with RFC 7208 macros.
const (
	dnsSPFMacro     = `%(?:\{[sSlLoOdDiIpPvVhH][0-9]*[rR]?[.\-+,/_=]*\}|[%_-])`
	dnsSPFTopLabel  = `(?:[a-z0-9]*[a-z][a-z0-9]*|[a-z0-9]+-[a-z0-9-]*[a-z0-9])`
	dnsSPFDomainArg = `(?i:(?:[a-z0-9_.-]|` + dnsSPFMacro + `)*(?:\.` + dnsSPFTopLabel + `\.?|` + dnsSPFMacro + `))`
)

var (
	dnsSPFDomainPattern   = regexp.MustCompile(`^` + dnsSPFDomainArg + `$`)
	dnsSPFAddressPattern  = regexp.MustCompile(`^(?::(` + dnsSPFDomainArg + `))?(?:/(0|[1-9][0-9]?))?(?://(0|[1-9][0-9]{0,2}))?$`)
	dnsSPFModifierPattern = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_.-]*$`)
	dnsSPFMacroPattern    = regexp.MustCompile(`^(?:[!-\x24\x26-~]|` + dnsSPFMacro + `)*$`)
)

type dnsSPFTerm struct {
	text      string
	name      string
	argument  string
	qualifier byte
	modifier  bool
}

func splitDNSSPFTerm(term string) dnsSPFTerm {
	parsed := dnsSPFTerm{text: term, qualifier: '+'}
	if term != "" && strings.ContainsRune("+-~?", rune(term[0])) {
		parsed.qualifier, term = term[0], term[1:]
	}
	end := strings.IndexAny(term, "=/:")
	if end < 0 {
		parsed.name = strings.ToLower(term)
		return parsed
	}
	parsed.name = strings.ToLower(term[:end])
	parsed.modifier = term[end] == '='
	parsed.argument = term[end:]
	return parsed
}

func validateDNSSPFTerm(term dnsSPFTerm) bool {
	if strings.ContainsFunc(term.text, func(character rune) bool { return character < '!' || character > '~' }) {
		return false
	}
	if term.modifier {
		if !dnsSPFModifierPattern.MatchString(term.name) || strings.ContainsRune("+-~?", rune(term.text[0])) || term.name == "v" {
			return false
		}
		if term.name == "redirect" || term.name == "exp" {
			return validDNSSPFDomain(term.argument[1:])
		}
		return dnsSPFMacroPattern.MatchString(term.argument[1:])
	}
	switch term.name {
	case "all":
		return term.argument == ""
	case "include", "exists", "ptr":
		if term.name == "ptr" && term.argument == "" {
			return true
		}
		return strings.HasPrefix(term.argument, ":") && validDNSSPFDomain(term.argument[1:])
	case "a", "mx":
		args := dnsSPFAddressPattern.FindStringSubmatch(term.argument)
		if args == nil || args[1] != "" && !validDNSSPFDomain(args[1]) {
			return false
		}
		ipv4Bits, _ := strconv.Atoi(args[2])
		ipv6Bits, _ := strconv.Atoi(args[3])
		return ipv4Bits <= 32 && ipv6Bits <= 128
	case "ip4", "ip6":
		if !strings.HasPrefix(term.argument, ":") {
			return false
		}
		address, bits, hasPrefix := strings.Cut(term.argument[1:], "/")
		ip, err := netip.ParseAddr(address)
		if err != nil || ip.Zone() != "" || ip.Is4() != (term.name == "ip4") {
			return false
		}
		if !hasPrefix {
			return true
		}
		length, err := strconv.Atoi(bits)
		return err == nil && strconv.Itoa(length) == bits && length >= 0 && length <= ip.BitLen()
	default:
		return false
	}
}

func validDNSSPFDomain(domain string) bool {
	if !dnsSPFDomainPattern.MatchString(domain) {
		return false
	}
	return strings.ContainsRune(domain, '%') || validateDNSBindResolvedName(strings.TrimSuffix(domain, ".")) == nil
}

func (term dnsSPFTerm) matches(other dnsSPFTerm) bool {
	if term.name != other.name || term.qualifier != other.qualifier || term.modifier != other.modifier {
		return false
	}
	if strings.Contains(term.argument, "%") || term.modifier && term.name != "redirect" && term.name != "exp" {
		return term.argument == other.argument
	}
	return strings.EqualFold(term.argument, other.argument)
}

func (term dnsSPFTerm) allMechanism() bool {
	return term.name == "all" && term.argument == ""
}

func editDNSSPF(terms []dnsSPFTerm, target dnsSPFTerm, action string) ([]dnsSPFTerm, bool, error) {
	firstAll := slices.IndexFunc(terms, dnsSPFTerm.allMechanism)
	if action == "remove" {
		if firstAll >= 0 && terms[firstAll].matches(target) {
			if slices.ContainsFunc(terms[firstAll+1:], func(term dnsSPFTerm) bool { return !term.modifier && !target.matches(term) }) ||
				slices.ContainsFunc(terms, func(term dnsSPFTerm) bool { return term.modifier && term.name == "redirect" }) {
				return nil, false, failf("Removing %q would activate an SPF mechanism or redirect currently bypassed by all.", target.text)
			}
		}
		remaining := slices.DeleteFunc(terms, target.matches)
		return remaining, len(remaining) != len(terms), nil
	}

	if slices.ContainsFunc(terms, target.matches) {
		return terms, false, nil
	}
	if target.allMechanism() && firstAll >= 0 {
		return nil, false, failf("An all mechanism already exists in the SPF policy as %q.", terms[firstAll].text)
	}
	if target.modifier && target.name == "redirect" && firstAll >= 0 ||
		target.allMechanism() && slices.ContainsFunc(terms, func(term dnsSPFTerm) bool { return term.modifier && term.name == "redirect" }) {
		return nil, false, failf("An all mechanism takes precedence over an SPF redirect. Keep only the fallback you intend to use.")
	}
	if target.modifier && (target.name == "redirect" || target.name == "exp") {
		for _, term := range terms {
			if term.modifier && term.name == target.name {
				return nil, false, failf("The SPF policy already has the %s modifier %q.", term.name, term.text)
			}
		}
	}
	if target.modifier {
		return append(terms, target), true, nil
	}
	// Add a mechanism after the effective mechanisms. Prefer to keep trailing
	// modifiers at the end, but leave the existing term order intact.
	insertAt := firstAll
	if insertAt < 0 {
		insertAt = len(terms)
		for insertAt > 0 && terms[insertAt-1].modifier {
			insertAt--
		}
	}
	return slices.Insert(terms, insertAt, target), true, nil
}

func (a *App) runDNSSPF(args []string) error {
	if len(args) < 3 || args[0] != "add" && args[0] != "remove" {
		return failf("Usage: cf dns spf <add|remove> <fqdn> <term> [--zone <name|id>] [--dry-run]")
	}
	action, name, target := args[0], normalizeDNSName(args[1]), splitDNSSPFTerm(args[2])
	if name == "" || name == "@" || strings.HasPrefix(name, "-") || strings.ContainsAny(name, " \t\r\n") {
		return failf("Provide a fully qualified DNS record name.")
	}
	if !validateDNSSPFTerm(target) {
		return failf("Invalid SPF term %q. Provide one SPF mechanism or modifier, such as include:_spf.example.net.", target.text)
	}

	options, err := parseDNSChangeOptions(args[3:], false)
	if err != nil {
		return err
	}
	zone, err := a.resolveZone(a.ctx, name, options.zone)
	if err != nil {
		return err
	}
	records, err := a.fetchDNSRecordsByExactName(a.ctx, zone.ID, name, "TXT")
	if err != nil {
		return err
	}
	var recordID, policy string
	for _, record := range records {
		content, ok := record["content"].(string)
		if !ok {
			return failf("Cloudflare returned a TXT record without text content at %s.", name)
		}
		kind, logical := classifyDNSTXTSingleton(name, content)
		if kind != dnsTXTSingletonSPF {
			continue
		}
		if recordID != "" {
			return failf("Multiple SPF TXT records exist at %s. Select the policy to keep before editing its terms.", name)
		}
		recordID, policy = stringValue(record["id"]), logical
	}
	if recordID == "" {
		return failf("No SPF TXT record exists at %s. Create a complete v=spf1 TXT policy before editing its terms.", name)
	}
	// The conflict check also recognizes likely policies with a tab after
	// v=spf1. Don't silently interpret malformed separators as active terms.
	if strings.ContainsAny(policy, "\t\r\n") {
		return failf("Use spaces between SPF terms at %s before editing this policy.", name)
	}

	fields := strings.FieldsFunc(policy, func(character rune) bool { return character == ' ' })
	terms := make([]dnsSPFTerm, 0, len(fields)-1)
	for _, field := range fields[1:] {
		terms = append(terms, splitDNSSPFTerm(field))
	}
	updatedTerms, changed, err := editDNSSPF(terms, target, action)
	if err != nil {
		return err
	}
	if !changed {
		a.println("unchanged SPF %s -> %s", name, policy)
		return nil
	}
	fields = fields[:1]
	for _, term := range updatedTerms {
		fields = append(fields, term.text)
	}
	updatedPolicy := strings.Join(fields, " ")
	if options.dryRun {
		_, err := fmt.Fprintf(a.out, "Dry run: would update SPF %s  id=%s  zone=%s\n  Before: %q\n  After:  %q\n", name, recordID, zone.ID, policy, updatedPolicy)
		return err
	}
	// Preserve RFC 1035 text escapes inside quoted TXT content. Cloudflare
	// splits long character-strings at the TXT wire limit.
	quotedPolicy := "\"" + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(updatedPolicy) + "\""
	endpoint := fmt.Sprintf("%s/zones/%s/dns_records/%s", a.client.base, zone.ID, recordID)
	envelope, err := a.client.requestJSON(a.ctx, http.MethodPatch, endpoint, map[string]any{"content": quotedPolicy})
	if err != nil {
		return err
	}
	updated, err := envelopeResultMap(envelope)
	if err != nil {
		return err
	}
	a.println("%s", dnsRecordLine("updated", updated))
	return nil
}
