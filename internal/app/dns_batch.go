package app

import (
	"fmt"
	"net/http"
	"strings"
)

// Use the Free-plan ceiling on all plans. Never split a replacement across
// transactions, even when its records span multiple pages of list results.
const dnsMaxBatchOperations = 200

func (a *App) submitDNSBatch(collection string, deletes, puts, posts []map[string]any) (map[string][]any, error) {
	return a.submitDNSBatchWithPatches(collection, deletes, nil, puts, posts)
}

// Send a single non-retried request. Cloudflare can omit unused result groups
// or return null, but each requested operation needs a result.
func (a *App) submitDNSBatchWithPatches(collection string, deletes, patches, puts, posts []map[string]any) (map[string][]any, error) {
	body := map[string][]map[string]any{
		"deletes": deletes, "patches": patches, "puts": puts, "posts": posts,
	}
	for key, items := range body {
		if items == nil {
			body[key] = []map[string]any{}
		}
	}
	envelope, err := a.client.requestJSON(a.ctx, http.MethodPost, collection+"/batch", body)
	if err != nil {
		if strings.Contains(err.Error(), "Cloudflare API transport failed:") || strings.Contains(err.Error(), "invalid JSON response") {
			return nil, plainExitf(3, "%s\nThe batch outcome is uncertain. No retry was attempted. Please verify the zone's DNS records before retrying.", err)
		}
		return nil, err
	}
	result, err := envelopeResultMap(envelope)
	if err != nil {
		return nil, failf("Cloudflare returned an unexpected batch result. The DNS outcome may need verification.")
	}
	groups := make(map[string][]any)
	for _, key := range []string{"deletes", "patches", "puts", "posts"} {
		if len(body[key]) == 0 && result[key] == nil {
			continue
		}
		items, ok := arrayValue(result[key])
		if !ok || len(items) != len(body[key]) {
			return nil, failf("Cloudflare returned an unexpected %s result count. The DNS outcome may need verification.", key)
		}
		groups[key] = items
	}
	return groups, nil
}

// keep is the same-type record to overwrite. A DUMMY replacing only CNAME or
// AAAA records needs a new A instead, since a PUT cannot change record type.
func (a *App) replaceDNSRecordSet(zone zoneRef, collection string, options dnsWriteOptions, records []map[string]any, keep map[string]any) error {
	operations := len(records)
	if keep == nil {
		operations++
	}
	if operations > dnsMaxBatchOperations {
		return failf("DNS replacement needs %d batch operations, exceeding the all-plan-safe limit of %d. Nothing was changed.", operations, dnsMaxBatchOperations)
	}
	keepID := stringValue(keep["id"])
	var removed []map[string]any
	for _, record := range records {
		if stringValue(record["id"]) != keepID {
			removed = append(removed, record)
		}
	}
	if options.dryRun {
		return a.previewDNSWrite("replace", zone, options, keep, removed)
	}

	deletes := make([]map[string]any, 0, len(removed))
	expectedIDs := make(map[string]bool, len(removed))
	for _, record := range removed {
		id := stringValue(record["id"])
		expectedIDs[id] = true
		deletes = append(deletes, map[string]any{"id": id})
	}
	var puts, posts []map[string]any
	payload := dnsPayload(options)
	group, prefix := "posts", "created"
	if keep != nil {
		group, prefix = "puts", "updated"
		payload["id"] = keepID
		puts = []map[string]any{payload}
	} else {
		posts = []map[string]any{payload}
	}
	result, err := a.submitDNSBatch(collection, deletes, puts, posts)
	if err != nil {
		return err
	}
	for _, raw := range result["deletes"] {
		item, _ := mapValue(raw)
		id, _ := item["id"].(string)
		if !expectedIDs[id] {
			return failf("Cloudflare returned an unexpected deleted record ID. Verify the zone's DNS records before retrying this replacement.")
		}
		expectedIDs[id] = false
	}
	record, _ := mapValue(result[group][0])
	id, _ := record["id"].(string)
	_, wasDeleted := expectedIDs[id]
	if strings.TrimSpace(id) == "" || wasDeleted || keep != nil && id != keepID ||
		!strings.EqualFold(stringValue(record["type"]), options.recordType) ||
		normalizeDNSName(stringValue(record["name"])) != options.name ||
		duplicateDNSRecord([]map[string]any{record}, options) == nil {
		return failf("Cloudflare returned an unexpected replacement record. Verify the zone's DNS records before retrying this replacement.")
	}
	fmt.Fprintln(a.out, dnsRecordLine(prefix, record))
	if len(records) > 1 {
		fmt.Fprintf(a.err, "Replaced %d DNS records at %s in zone %s in one batch. Remaining id=%s.\n", len(records), options.name, zone.Name, id)
	}
	return nil
}
