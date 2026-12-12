package app

import (
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"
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

// A baseline wizard can read its reference zone and preview zones in two
// passes. A rate limit or authentication failure applies to both passes.
type settingsScan struct {
	app      *App
	stopped  *settingsMessage
	nextRead time.Time
}

// Leave room for zone discovery and other users of Cloudflare's shared
// 1,200-request budget. Small inventories only wait when the server asks.
const settingsReadBudget = 1000

func (scan *settingsScan) now() time.Time {
	if scan.app.now != nil {
		return scan.app.now()
	}
	return time.Now()
}

// Each Ratelimit item describes a quota's remaining requests (r) and
// seconds to reset (t). Use the tightest applicable quota. With no quota
// left, the next read must wait for the entire reset interval.
func settingsQuotaDelay(headers http.Header, remaining int) time.Duration {
	var delay time.Duration
	for _, line := range headers.Values("Ratelimit") {
		for _, item := range strings.Split(line, ",") {
			var reset time.Duration
			var quota uint64
			var valid bool
			for _, parameter := range strings.Split(item, ";")[1:] {
				key, value, _ := strings.Cut(strings.TrimSpace(parameter), "=")
				switch key {
				case "r":
					n, err := strconv.ParseUint(value, 10, 32)
					quota, valid = n, err == nil
				case "t":
					reset = retryAfterWait(value, 0)
				}
			}
			if valid && (quota == 0 || quota < uint64(remaining)) {
				delay = max(delay, reset/time.Duration(quota+1))
			}
		}
	}
	return delay
}

func (scan *settingsScan) readZoneSetting(endpoint, id string, remaining int, pace bool) (map[string]any, int, error) {
	a := scan.app
	for attempt := 0; ; attempt++ {
		if delay := scan.nextRead.Sub(scan.now()); delay > 0 {
			if err := a.client.waitForRetry(a.ctx, delay); err != nil {
				return nil, 0, err
			}
		}
		start := scan.now()
		result, err := a.client.request(a.ctx, http.MethodGet, endpoint, nil, nil, nil, 0)
		if pace {
			scan.nextRead = start.Add(5 * time.Minute / settingsReadBudget)
		}
		if err != nil {
			return nil, 0, err
		}
		now := scan.now()
		if resume := now.Add(settingsQuotaDelay(result.Headers, remaining)); resume.After(scan.nextRead) {
			scan.nextRead = resume
		}
		if result.Status == http.StatusTooManyRequests && attempt == 0 {
			// Do not retry early when the server asks for more than five minutes.
			seconds, err := strconv.ParseUint(strings.TrimSpace(result.Headers.Get("Retry-After")), 10, 32)
			if err == nil && seconds <= uint64(maxAPIRetryWait/time.Second) {
				delay := max(scan.nextRead.Sub(now), time.Duration(seconds)*time.Second)
				fmt.Fprintf(a.err, "Settings read throttled. Retrying once in %s.\n", delay)
				scan.nextRead = now.Add(delay)
				continue
			}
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
}

func (scan *settingsScan) read(zones []settingsZoneWithAccount, ids []string) ([]settingsInventoryEntry, error) {
	a := scan.app
	remaining := len(zones) * len(ids)
	pace := remaining > settingsReadBudget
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
			remaining--
			detail, status, err := scan.readZoneSetting(endpoint, id, remaining, pace)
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
