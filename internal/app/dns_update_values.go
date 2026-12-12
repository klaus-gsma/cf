package app

import (
	"strconv"
	"strings"
	"unicode/utf8"
)

// Use the same comparison for finding a record, avoiding duplicates,
// detecting no-ops and verifying the PATCH response.
func (o dnsUpdateOptions) newContentSelector(recordType string) (dnsRecordContentSelector, error) {
	value := *o.setContent
	var zero dnsRecordContentSelector
	if !dnsImportTypeSupported(recordType) {
		return zero, failf("--set-content is not supported for %s records.", recordType)
	}
	if !utf8.ValidString(value) || strings.ContainsAny(value, "\r\n\x00") ||
		recordType != "TXT" && strings.TrimSpace(value) == "" {
		return zero, failf("Invalid --set-content for %s. Supply a single record value.", recordType)
	}
	switch recordType {
	case "CNAME", "NS", "PTR", "MX":
		if strings.TrimSpace(value) != value || strings.ContainsAny(value, "/:@?#") || value == "." && recordType != "MX" {
			return zero, failf("Supply a valid %s target hostname.", recordType)
		}
		if recordType == "CNAME" && normalizeDNSName(value) == o.name {
			return zero, failf("A CNAME cannot target itself.")
		}
	case "TXT":
		if strings.HasPrefix(strings.TrimSpace(value), `"`) {
			if _, ok := parsePresentedDNSTXT(value); !ok {
				return zero, failf("Invalid TXT quoting or escapes in --set-content.")
			}
		}
	}
	selector, err := newDNSRecordContentSelector(recordType, value, o.setPriority)
	if err != nil {
		return zero, failf("Invalid --set-content for %s: %v", recordType, err)
	}
	if recordType == "MX" && selector.content == "." && o.setPriority != nil && *o.setPriority != 0 {
		return zero, failf("A null MX must have priority 0.")
	}
	return selector, nil
}

func (o dnsUpdateOptions) applyDNSValueChanges(record map[string]any, records []map[string]any, before, patch map[string]any) (*dnsRecordContentSelector, error) {
	if o.setContent == nil && o.setPriority == nil {
		return nil, nil
	}
	typ := strings.ToUpper(stringValue(record["type"]))
	var oldMX string
	var oldPriority uint16
	if typ == "MX" {
		data, _ := mapValue(record["data"])
		target, preference := dnsMXRecordContent(record, data)
		n, err := strconv.ParseUint(preference, 10, 16)
		if err != nil || target == "" {
			return nil, failf("Cloudflare returned an incomplete MX record for %s.", o.name)
		}
		oldMX, oldPriority = target, uint16(n)
		if o.setContent == nil {
			o.setContent = &oldMX
		}
		if o.setPriority == nil {
			o.setPriority = &oldPriority
		}
	}
	want, err := o.newContentSelector(typ)
	if err != nil || want.matches(record) {
		return nil, err
	}
	for _, other := range records {
		if record["id"] == other["id"] || !strings.EqualFold(stringValue(other["type"]), typ) {
			continue
		}
		if want.matches(other) {
			return nil, failf("This change would duplicate an existing %s record at %s.", typ, o.name)
		}
		if typ == "MX" && dnsMXAdditionConflicts(want.content, other) {
			return nil, failf("A null MX must be the only MX record at %s.", o.name)
		}
		if typ == "TXT" {
			kind := classifyCanonicalDNSTXTSingleton(o.name, want.content)
			if kind != dnsTXTSingletonNone {
				existing, ok := other["content"].(string)
				if !ok {
					return nil, failf("Cannot check the existing TXT policies at %s.", o.name)
				}
				if otherKind, _ := classifyDNSTXTSingleton(o.name, existing); otherKind == kind {
					return nil, failf("A %s TXT record already exists at %s.", strings.ToUpper(string(kind)), o.name)
				}
			}
		}
	}
	switch typ {
	case "MX":
		if normalizeDNSName(oldMX) != normalizeDNSName(want.content) {
			before["content"], patch["content"] = oldMX, want.content
		}
		if *want.priority != oldPriority {
			before["priority"], patch["priority"] = oldPriority, *want.priority
		}
	case "CAA", "SRV", "URI":
		// These records use data objects. URI stores priority separately.
		if typ == "CAA" {
			fields, err := parseDNSCAAContent(*o.setContent)
			if err != nil {
				return nil, err
			}
			patch["data"] = fields.data()
		} else {
			tokens, err := lexDNSBindStatement(*o.setContent)
			if err != nil {
				return nil, err
			}
			_, _, priority, data, err := normalizeDNSBindRData(typ, tokens, ".")
			if err != nil {
				return nil, err
			}
			patch["data"] = data
			if typ == "URI" && stringValue(record["priority"]) != strconv.Itoa(*priority) {
				before["priority"], patch["priority"] = record["priority"], *priority
			}
		}
		before["data"] = record["data"]
		if before["data"] == nil {
			before["data"] = record["content"]
		}
	default:
		// For more complex types the comparison key can contain internal
		// separators or sorted fields. Send the user's presentation instead.
		value := *o.setContent
		switch typ {
		case "A", "AAAA", "CNAME", "NS", "PTR":
			value = want.content
		case "TXT":
			// Preserve quoting, escaped octets and chunk boundaries on the
			// wire. The decoded text is only a comparison key.
			if value == "" {
				value = `""`
			}
		}
		before["content"], patch["content"] = record["content"], value
	}
	return &want, nil
}

// A proxy change touches only the selected ID, but Cloudflare serves every
// A and AAAA at this name as proxied when any one has its proxy flag set.
func (o dnsUpdateOptions) applyDNSProxyAndTTL(record map[string]any, records []map[string]any, before, patch map[string]any) (string, error) {
	if o.proxied == nil && o.ttl == 0 {
		return "", nil
	}
	typ := strings.ToUpper(stringValue(record["type"]))
	proxied, known := record["proxied"].(bool)
	if !known && dnsTypeSupportsProxy(typ) {
		return "", failf("Cloudflare did not return the proxy state of %s.", o.name)
	}
	if o.proxied != nil && *o.proxied != proxied {
		if *o.proxied && record["proxiable"] == false {
			return "", failf("Cloudflare marked this %s record at %s as ineligible for proxying.", typ, o.name)
		}
		before["proxied"], patch["proxied"] = proxied, *o.proxied
		proxied = *o.proxied
		if proxied {
			o.ttl = 1
		}
	}
	var warning string
	if dnsIsAddressType(typ) {
		var siblings, siblingProxied bool
		for _, other := range records {
			if other["id"] != record["id"] && dnsIsAddressType(stringValue(other["type"])) {
				flag, ok := other["proxied"].(bool)
				if !ok {
					return "", failf("Cloudflare did not return the proxy state of another address at %s.", o.name)
				}
				siblings = true
				siblingProxied = siblingProxied || flag
			}
		}
		if !proxied && siblingProxied {
			warning = "Another A or AAAA is proxied. All addresses at " + o.name + " remain effectively proxied."
			proxied = true
		} else if siblings && !siblingProxied && patch["proxied"] != nil {
			warning = "Changing this flag affects the effective proxy status of every A and AAAA at " + o.name + ". Other stored flags stay unchanged."
		}
	}
	if o.ttl > 1 && proxied {
		return "", failf("Proxied records at %s require --ttl auto. Disable proxying before setting a custom TTL.", o.name)
	}
	if o.ttl != 0 && stringValue(record["ttl"]) != strconv.Itoa(o.ttl) {
		before["ttl"], patch["ttl"] = record["ttl"], o.ttl
	}
	return warning, nil
}
