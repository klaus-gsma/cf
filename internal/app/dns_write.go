package app

import (
	"bufio"
	"fmt"
	"strings"
)

// Exact duplicates have already been handled. A different TXT value can
// still be a second SPF policy, even if Cloudflare split the original text.
func validateDNSAddition(options dnsWriteOptions, existing []map[string]any) error {
	switch options.recordType {
	case "TXT":
		if kind, _ := classifyDNSTXTSingleton(options.name, options.content); kind != dnsTXTSingletonSPF {
			return nil
		}
		for _, record := range existing {
			content, ok := record["content"].(string)
			if !ok {
				return failf("Cannot check for an existing SPF policy at %s because a TXT record has no content.", options.name)
			}
			if kind, _ := classifyDNSTXTSingleton(options.name, content); kind == dnsTXTSingletonSPF {
				return failf("An SPF policy already exists at %s. Use cf dns spf add or remove to edit its terms.", options.name)
			}
		}
	case "MX":
		for _, record := range existing {
			if dnsMXAdditionConflicts(options.content, record) {
				return failf("A null MX must be the only MX record at %s. Use cf dns set to replace the MX record set.", options.name)
			}
		}
	}
	return nil
}

// Compare distinct MX records only. A null MX cannot coexist with any
// other exchange at the same owner, even one with priority zero.
func dnsMXAdditionConflicts(exchange string, existing map[string]any) bool {
	data, _ := mapValue(existing["data"])
	target, _ := dnsMXRecordContent(existing, data)
	return exchange == "." || target == "."
}

func (a *App) validateDNSReplacement(zone zoneRef, options dnsWriteOptions, records []map[string]any) error {
	if !dnsTypeSupportsProxy(options.recordType) {
		return nil
	}
	// The current RRset will be replaced. Only the other family survives,
	// so a proxied record being removed cannot block a DNS-only replacement.
	var surviving []map[string]any
	for _, record := range records {
		if !strings.EqualFold(stringValue(record["type"]), options.recordType) {
			surviving = append(surviving, record)
		}
	}
	if conflict := conflictingDNSCNAMERecord(surviving, options.recordType); conflict != nil {
		return failf("Cannot set %s at %s because this incompatible record already exists: %s", options.recordType, options.name, dnsDuplicateDescription(conflict))
	}
	if !dnsIsAddressType(options.recordType) {
		return nil
	}
	siblings := matchingDNSAddressRecords(surviving, options.name)
	switch evaluateDNSAddressProxyImpact(siblings, []bool{options.proxied}) {
	case dnsAddressProxyDNSOnlyUnachievable:
		return failf("Cannot set a DNS-only %s at %s while another address family is proxied. Change the proxied sibling first or specify --proxied true.", options.recordType, options.name)
	case dnsAddressProxyEnablesOwner:
		if dnsAddressGroupIsEffectivelyProxied(matchingDNSAddressRecords(records, options.name)) {
			return nil
		}
		fmt.Fprintf(a.err, "Setting a proxied %s at %s will also proxy these records in zone %s:\n", options.recordType, options.name, zone.Name)
		printDNSRecords(a.err, siblings)
		if options.dryRun || options.proxiedExplicit {
			return nil
		}
		fmt.Fprint(a.err, "Proxy the whole address group? [y/N] ")
		answer, err := bufio.NewReader(a.in).ReadString('\n')
		if err != nil {
			return failf("Confirmation input is unavailable. Use --proxied true to proxy the whole address group or --proxied false to keep it DNS-only.")
		}
		if answer = strings.ToLower(strings.TrimSpace(answer)); answer != "y" && answer != "yes" {
			return plainExitf(1, "Cancelled.")
		}
	}
	return nil
}

func (a *App) previewDNSWrite(action string, zone zoneRef, options dnsWriteOptions, keep map[string]any, deletes []map[string]any) error {
	payload := dnsPayload(options)
	payload["id"] = keep["id"]
	details := dnsDeletionRecordDetails(payload)
	if keep != nil {
		if old := dnsDeletionRecordValue(keep); old != dnsDeletionRecordValue(payload) {
			details += "  previous=" + old
		}
	}
	if _, err := fmt.Fprintf(a.out, "Dry run: would %s %s  zone=%s\n", action, details, zone.ID); err != nil {
		return err
	}
	for _, record := range deletes {
		if err := a.previewDNSDelete(zone.ID, record); err != nil {
			return err
		}
	}
	return nil
}

func (a *App) previewDNSDelete(zoneID string, record map[string]any) error {
	_, err := fmt.Fprintf(a.out, "Dry run: would delete %s  zone=%s\n", dnsDeletionRecordDetails(record), zoneID)
	return err
}

func (a *App) previewDNSDeletes(planned []dnsDeletion) error {
	for _, item := range planned {
		if err := a.previewDNSDelete(item.zoneID, item.record); err != nil {
			return err
		}
	}
	return nil
}
