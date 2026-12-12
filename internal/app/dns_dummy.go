package app

import "strings"

func (a *App) runDNSSetDummy(zone zoneRef, collection string, options dnsWriteOptions) error {
	records, err := a.fetchDNSRecords(a.ctx, zone.ID, options.name, "")
	if err != nil {
		return err
	}
	var replaced []map[string]any
	var keep map[string]any
	for _, record := range matchingDNSNameRecords(records, options.name) {
		recordType := strings.ToUpper(stringValue(record["type"]))
		if !dnsTypeSupportsProxy(recordType) {
			continue
		}
		replaced = append(replaced, record)
		if keep == nil && recordType == "A" {
			keep = record
		}
	}
	if len(replaced) == 0 {
		return a.createDNSRecord(zone, collection, options)
	}
	source := keep
	if source == nil && len(replaced) == 1 {
		source = replaced[0]
	}
	if source != nil {
		err = a.prepareDNSUpdateAttribution(zone, &options, source)
	} else {
		err = a.prepareDNSCreateAttribution(zone, &options)
	}
	if err != nil {
		return err
	}
	return a.replaceDNSRecordSet(zone, collection, options, replaced, keep)
}
