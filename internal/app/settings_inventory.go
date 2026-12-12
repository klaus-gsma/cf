package app

import (
	"fmt"
	"net/http"
	"sort"
	"strings"
)

func settingsRoot(path string) string {
	id, _, _ := strings.Cut(path, ".")
	return id
}

// Nested rules share the same top-level read, including when they constrain
// different fields or apply several operators to the same path.
func settingsRuleIDs(baseline *settingsBaseline) []string {
	seen := make(map[string]bool)
	var ids []string
	for _, rule := range baseline.Rules {
		id := settingsRoot(rule.Path)
		if !seen[id] {
			ids = append(ids, id)
			seen[id] = true
		}
	}
	sort.Strings(ids)
	return ids
}

func settingsEndpoint(base, zoneID, settingID string) (string, error) {
	if !isHexID(zoneID) || !settingsPathPattern.MatchString(settingID) || strings.Contains(settingID, ".") {
		return "", failf("Invalid zone or setting ID for zone settings.")
	}
	return fmt.Sprintf("%s/zones/%s/settings/%s", base, zoneID, settingID), nil
}

func (entry settingsInventoryEntry) readError(path string) *settingsMessage {
	if failure := entry.SettingErrors[settingsRoot(path)]; failure != nil {
		return failure
	}
	return entry.Error
}

func (a *App) readZoneSetting(endpoint, id string) (map[string]any, int, error) {
	result, err := a.client.request(a.ctx, http.MethodGet, endpoint, nil, nil, nil, 0)
	if err != nil {
		return nil, 0, err
	}
	envelope, err := a.client.decodeJSONResponse(result, http.MethodGet, endpoint)
	if err != nil {
		return nil, result.Status, err
	}
	detail, ok := envelopeResult(envelope).(map[string]any)
	if !ok || detail["id"] != id || detail["value"] == nil {
		return nil, result.Status, failf("Cloudflare returned an invalid or mismatched setting for %q.", id)
	}
	return detail, result.Status, nil
}

// A baseline wizard can read its reference zone and preview zones in two
// passes. A rate limit or authentication failure applies to both passes.
type settingsScan struct {
	app     *App
	stopped *settingsMessage
}

func (scan *settingsScan) read(zones []settingsZoneWithAccount, ids []string) ([]settingsInventoryEntry, error) {
	a := scan.app
	entries := make([]settingsInventoryEntry, 0, len(zones))
	for _, selected := range zones {
		entry := settingsInventoryEntry{
			Account: selected.Account, Zone: selected.Zone,
			Settings: make(map[string]any), SettingDetails: make(map[string]map[string]any),
			SettingErrors: make(map[string]*settingsMessage),
		}
		for _, id := range ids {
			if scan.stopped != nil {
				entry.SettingErrors[id] = scan.stopped
				continue
			}
			endpoint, err := settingsEndpoint(a.client.base, entry.Zone.ID, id)
			if err != nil {
				return nil, err
			}
			if err := a.ctx.Err(); err != nil {
				return nil, err
			}
			detail, status, err := a.readZoneSetting(endpoint, id)
			if err != nil {
				if a.ctx.Err() != nil {
					return nil, a.ctx.Err()
				}
				entry.SettingErrors[id] = &settingsMessage{Message: settingsNormalizeError(err)}
				// A 403 can be specific to one setting. Stop the whole scan on
				// authentication failure or throttling and mark unread values.
				if status == http.StatusUnauthorized || status == http.StatusTooManyRequests {
					scan.stopped = &settingsMessage{Message: fmt.Sprintf("Setting not read after HTTP %d (%s).", status, http.StatusText(status))}
				}
				continue
			}
			entry.Settings[id] = detail["value"]
			entry.SettingDetails[id] = detail
		}
		// Keep the zone-level error for clients of the original export format.
		if len(entry.Settings) == 0 && len(ids) > 0 {
			entry.Error = entry.SettingErrors[ids[0]]
		}
		entries = append(entries, entry)
	}
	sort.SliceStable(entries, func(i, j int) bool {
		return settingsSortKey(entries[i].Account, entries[i].Zone, "") < settingsSortKey(entries[j].Account, entries[j].Zone, "")
	})
	return entries, nil
}
