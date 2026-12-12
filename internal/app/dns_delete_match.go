package app

import (
	"fmt"
	"strconv"
	"strings"
)

type dnsDeletionContentSelector struct {
	recordType string
	content    string
	priority   *uint16
	data       map[string]any
}

func newDNSDeletionContentSelector(recordType, content string, priority *uint16) (dnsDeletionContentSelector, error) {
	selector := dnsDeletionContentSelector{recordType: strings.ToUpper(recordType), priority: priority}
	if priority != nil && selector.recordType != "MX" {
		return selector, fmt.Errorf("--priority can only be used with MX records")
	}
	if content == "" && selector.recordType != "TXT" {
		return selector, fmt.Errorf("--content requires a non-empty value for %s records", selector.recordType)
	}
	var err error
	selector.content, err = dnsDeletionCanonicalContent(selector.recordType, content)
	if err == nil && selector.recordType != "TXT" && strings.HasPrefix(strings.TrimSpace(content), "{") {
		// For types returned as structured data without formatted content, also
		// accept the complete JSON data object. Matching never uses a subset.
		var data map[string]any
		if decodeJSON([]byte(content), &data) == nil {
			selector.data = data
		}
	}
	return selector, err
}

func (selector dnsDeletionContentSelector) matches(record map[string]any) bool {
	if !strings.EqualFold(stringValue(record["type"]), selector.recordType) {
		return false
	}
	content, hasContent := record["content"].(string)
	data, _ := mapValue(record["data"])
	switch selector.recordType {
	case "MX":
		target, priority := dnsMXRecordContent(record, data)
		content, hasContent = target, target != ""
		if selector.priority != nil {
			value, err := strconv.ParseUint(priority, 10, 16)
			if err != nil || uint16(value) != *selector.priority {
				return false
			}
		}
	case "CNAME", "DNAME", "NS", "PTR":
		if content == "" {
			content, hasContent = data["target"].(string)
		}
	case "CAA":
		fields, ok := dnsCAAFieldsFromRecord(record)
		return ok && fields.content() == selector.content
	case "SRV", "URI":
		if identity, ok := dnsDeletionServiceIdentity(selector.recordType, data, dnsRecordPriority(record, data)); ok {
			return identity == selector.content
		}
		if !hasContent || content == "" {
			return false
		}
		if identity, err := dnsDeletionCanonicalContent(selector.recordType, content); err == nil {
			return identity == selector.content
		}
		// Cloudflare can return the priority separately from formatted RDATA.
		content = dnsRecordPriority(record, data) + " " + content
	default:
		if content == "" && len(selector.data) > 0 && len(data) > 0 {
			return jsonString(selector.data) == jsonString(data)
		}
	}
	if !hasContent {
		return false
	}
	canonical, err := dnsDeletionCanonicalContent(selector.recordType, content)
	return err == nil && canonical == selector.content
}

func dnsDeletionCanonicalContent(recordType, content string) (string, error) {
	switch recordType {
	case "A", "AAAA":
		return canonicalDNSAddress(recordType, strings.TrimSpace(content))
	case "CNAME", "DNAME", "MX", "NS", "PTR":
		return dnsDeletionTarget(content)
	case "CAA":
		fields, err := parseDNSCAAContent(content)
		if err != nil {
			return "", fmt.Errorf("invalid CAA content: %w", err)
		}
		return fields.content(), nil
	case "SRV", "URI":
		tokens, err := lexDNSBindStatement(content)
		if err != nil {
			return "", fmt.Errorf("invalid %s content: %w", recordType, err)
		}
		_, _, priority, data, err := normalizeDNSBindRData(recordType, tokens, ".")
		if err != nil {
			return "", err
		}
		if priority != nil {
			if identity, ok := dnsDeletionServiceIdentity(recordType, data, strconv.Itoa(*priority)); ok {
				return identity, nil
			}
		}
		return "", fmt.Errorf("expected complete %s content", recordType)
	default:
		return dnsImportIdentity(recordType, map[string]any{"content": content}), nil
	}
}

func dnsDeletionTarget(content string) (string, error) {
	target := strings.TrimSpace(content)
	if target != "." {
		target = normalizeDNSName(target)
	}
	if err := validateDNSBindResolvedName(target); err != nil {
		return "", fmt.Errorf("invalid DNS target %q: %w", content, err)
	}
	return target, nil
}

func dnsDeletionServiceIdentity(recordType string, data map[string]any, priority string) (string, bool) {
	preference, err := strconv.ParseUint(priority, 10, 16)
	weight, weightErr := strconv.ParseUint(stringValue(data["weight"]), 10, 16)
	target, targetOK := data["target"].(string)
	if err != nil || weightErr != nil || !targetOK {
		return "", false
	}
	if recordType == "SRV" {
		port, portErr := strconv.ParseUint(stringValue(data["port"]), 10, 16)
		name, targetErr := dnsDeletionTarget(target)
		if portErr != nil || targetErr != nil {
			return "", false
		}
		return fmt.Sprintf("%d %d %d %s", preference, weight, port, name), true
	}
	return fmt.Sprintf("%d %d %s", preference, weight, target), true
}
