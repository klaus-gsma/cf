package app

import (
	"encoding/base64"
	"fmt"
	"strings"
)

// Use the same SPF grammar as dns spf. This is a local policy review, not an
// evaluation of a particular sender or a recursive expansion of includes.
func checkMailSPF(policy string) (string, string) {
	if strings.ContainsAny(policy, "\t\r\n") {
		return "warn", "SPF terms must be separated by spaces."
	}
	all, redirect, exp, lookups := false, false, false, 0
	for i, field := range strings.Fields(policy) {
		if i == 0 {
			continue // Version already checked by classifyDNSTXTSingleton.
		}
		term := splitDNSSPFTerm(field)
		if !validateDNSSPFTerm(term) {
			return "warn", fmt.Sprintf("Invalid SPF term at position %d.", i)
		}
		if term.modifier {
			switch term.name {
			case "redirect":
				if redirect {
					return "warn", "Repeated SPF redirect modifier."
				}
				redirect = true
				lookups++
			case "exp":
				if exp {
					return "warn", "Repeated SPF exp modifier."
				}
				exp = true
			}
			continue
		}
		if all {
			return "warn", "An SPF mechanism after all is unreachable."
		}
		switch term.name {
		case "all":
			if term.qualifier == '+' {
				return "warn", "The all mechanism authorizes every sender."
			}
			all = true
		case "include", "a", "mx", "ptr", "exists":
			lookups++
		}
	}
	switch {
	case all && redirect:
		return "warn", "The all mechanism makes the SPF redirect ineffective."
	case lookups > 10:
		return "warn", "More than 10 DNS lookup terms before expanding includes."
	case !all && !redirect:
		return "warn", "No all or redirect fallback. Unmatched senders get a neutral result."
	default:
		return "pass", "One SPF policy. Local terms checked."
	}
}

// DMARC and DKIM use semicolon-delimited tag lists. Preserve a present but
// empty p= value to distinguish a revoked DKIM key from a missing tag.
func mailPolicyTags(policy string) (map[string]string, bool) {
	tags := make(map[string]string)
	for item := range strings.SplitSeq(strings.TrimSuffix(strings.TrimSpace(policy), ";"), ";") {
		name, value, ok := strings.Cut(item, "=")
		name = strings.TrimSpace(name)
		if _, duplicate := tags[name]; !ok || name == "" || duplicate || name == "v" && len(tags) != 0 {
			return nil, false
		}
		tags[name] = strings.TrimSpace(value)
	}
	return tags, true
}

func checkMailDMARC(policy string) (string, string) {
	tags, ok := mailPolicyTags(policy)
	if !ok || tags["v"] != "DMARC1" {
		return "warn", "Malformed or repeated DMARC tag."
	}
	switch strings.ToLower(tags["p"]) {
	case "none":
		return "pass", "DMARC p=none (monitor only)."
	case "quarantine", "reject":
		return "pass", "DMARC p=" + tags["p"] + "."
	case "":
		return "warn", "No explicit DMARC policy. Set p=none, quarantine or reject."
	default:
		return "warn", "Unrecognized DMARC policy."
	}
}

func checkMailDKIM(policy string) (string, string) {
	tags, ok := mailPolicyTags(policy)
	if version, present := tags["v"]; !ok || present && version != "DKIM1" {
		return "warn", "Check the DKIM version and tag syntax."
	}
	key, present := tags["p"]
	if !present {
		return "warn", "Missing DKIM public key tag (p=)."
	}
	key = strings.Join(strings.Fields(key), "")
	if key == "" {
		return "warn", "Empty p= marks a revoked DKIM key."
	}
	if _, err := base64.StdEncoding.DecodeString(key); err != nil {
		return "warn", "The DKIM p= value is not valid base64."
	}
	return "pass", "Encoded DKIM key present. Signatures were not verified."
}
