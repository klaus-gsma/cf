package app

import (
	"context"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

var hexIDPattern = regexp.MustCompile(`(?i)^[0-9a-f]{32}$`)

type accountRef struct {
	ID   string
	Name string
}

type zoneRef struct {
	ID          string
	Name        string
	Status      string
	Paused      bool
	AccountID   string
	AccountName string
	Plan        string
}

type namespaceRef struct {
	ID    string
	Title string
}

func isHexID(value string) bool { return hexIDPattern.MatchString(value) }

// Listings may provide total_count and per_page without total_pages.
// A partial listing cannot establish that a name identifies a unique target.
func lookupPages(envelope map[string]any, page, previousPages, fetched, pageSize, requestedPageSize int) (int, error) {
	info, ok := envelope["result_info"].(map[string]any)
	if !ok && envelope["result_info"] != nil {
		return 0, failf("Cloudflare returned invalid pagination metadata.")
	}
	if raw := info["page"]; raw != nil {
		if n, ok := parseJSONNumber(raw); !ok || n != float64(page) {
			return 0, failf("Cloudflare returned an unexpected page number.")
		}
	}
	perPage := float64(requestedPageSize)
	if raw := info["per_page"]; raw != nil {
		if perPage, ok = parseJSONNumber(raw); !ok || perPage < 1 || perPage > float64(requestedPageSize) || math.Trunc(perPage) != perPage {
			return 0, failf("Cloudflare returned an invalid page size.")
		}
	}
	pages := 1.0
	if raw := info["total_pages"]; raw != nil {
		if pages, ok = parseJSONNumber(raw); !ok || pages < 0 || pages == 0 && fetched != 0 || math.Trunc(pages) != pages {
			return 0, failf("Cloudflare returned an invalid page count.")
		}
		pages = max(1, pages)
	}
	if raw := info["total_count"]; raw != nil {
		total, ok := parseJSONNumber(raw)
		if !ok || total < float64(fetched) || math.Trunc(total) != total {
			return 0, failf("Cloudflare returned an invalid result count.")
		}
		if info["total_pages"] == nil {
			pages = max(1, math.Ceil(total/perPage))
		}
		if (float64(page) == pages) != (float64(fetched) == total) {
			return 0, failf("Cloudflare returned an incomplete or inconsistent listing.")
		}
	} else if info["total_pages"] == nil && float64(pageSize) >= perPage {
		return 0, failf("Cloudflare omitted pagination totals for a full page; cannot resolve the name unambiguously.")
	}
	if pages >= float64(math.MaxInt) || float64(pageSize) > perPage || (pageSize == 0 && pages > 1) || (page > 1 && int(pages) != previousPages) {
		return 0, failf("Cloudflare returned inconsistent pagination metadata during lookup.")
	}
	return int(pages), nil
}

func (a *App) fetchAccounts(ctx context.Context) ([]accountRef, error) {
	retries, err := configuredKVRetryCount(a.env)
	if err != nil {
		return nil, err
	}
	var accounts []accountRef
	for page, totalPages := 1, 1; page <= totalPages; page++ {
		endpoint := fmt.Sprintf("%s/accounts?per_page=50&page=%d", a.client.base, page)
		envelope, err := a.client.requestJSONRetries(ctx, http.MethodGet, endpoint, nil, retries)
		if err != nil {
			return nil, kvAddHint(err, "If this fails with 403, your credentials likely lack account-listing access. For KV commands you can instead pass --account <account-id> or set CF_ACCOUNT_ID to avoid account listing.")
		}
		items, err := envelopeResultArray(envelope)
		if err != nil {
			return nil, err
		}
		totalPages, err = lookupPages(envelope, page, totalPages, len(accounts)+len(items), len(items), 50)
		if err != nil {
			return nil, err
		}
		for _, raw := range items {
			item, ok := raw.(map[string]any)
			if !ok || stringValue(item["id"]) == "" {
				return nil, failf("Cloudflare returned an incomplete account listing.")
			}
			accounts = append(accounts, accountRef{ID: stringValue(item["id"]), Name: stringValue(item["name"])})
		}
	}
	return accounts, nil
}

// Local commands can use an ID directly, but must authenticate before looking
// up a name or discovering the only visible account.
func (a *App) resolveLocalAccount(hint string) (accountRef, error) {
	if hint == "" {
		hint = a.env.Get("CF_ACCOUNT_ID")
	}
	if isHexID(hint) {
		id := strings.ToLower(hint)
		return accountRef{ID: id, Name: id}, nil
	}
	if a.auth.mode == authNone {
		return accountRef{}, failf("Supply a 32-character Cloudflare account ID or save one with %s use <account-id>. Account names and automatic discovery require API credentials (CF_API_TOKEN or a Global API Key and email).", helpCommandName)
	}
	account, err := a.resolveAccount(a.ctx, hint)
	if err != nil {
		return accountRef{}, err
	}
	if !isHexID(account.ID) {
		return accountRef{}, failf("Cloudflare returned an invalid account ID.")
	}
	account.ID = strings.ToLower(account.ID)
	return account, nil
}

func (a *App) resolveAccount(ctx context.Context, hint string) (accountRef, error) {
	if hint == "" {
		hint = a.env.Get("CF_ACCOUNT_ID")
	}
	if hint != "" && isHexID(hint) {
		return accountRef{ID: hint, Name: hint}, nil
	}
	accounts, err := a.fetchAccounts(ctx)
	if err != nil {
		return accountRef{}, err
	}
	if len(accounts) == 0 {
		return accountRef{}, failf("No Cloudflare accounts found (or token lacks Account:Read).")
	}
	if hint != "" {
		var matches []accountRef
		for _, account := range accounts {
			if account.Name == hint {
				matches = append(matches, account)
			}
		}
		switch len(matches) {
		case 1:
			return matches[0], nil
		case 0:
			return accountRef{}, failf("Could not find account '%s' (token can see %d account(s)).", hint, len(accounts))
		default:
			return accountRef{}, failf("More than one account matches '%s'; pass --account with a specific account id.", hint)
		}
	}
	if len(accounts) == 1 {
		return accounts[0], nil
	}
	names := make([]string, 0, len(accounts))
	for _, account := range accounts {
		names = append(names, account.Name)
	}
	return accountRef{}, failf("Multiple Cloudflare accounts found; pass --account <account-id|account-name> or set CF_ACCOUNT_ID. Available accounts: %s", strings.Join(names, ", "))
}

func (a *App) fetchZones(ctx context.Context, accountID, status string) ([]zoneRef, error) {
	return a.fetchZonesWithPagination(ctx, accountID, status, false)
}

func (a *App) fetchZonesStrictPagination(ctx context.Context, accountID, status string) ([]zoneRef, error) {
	return a.fetchZonesWithPagination(ctx, accountID, status, true)
}

func (a *App) fetchZonesWithPagination(ctx context.Context, accountID, status string, strictPagination bool) ([]zoneRef, error) {
	if strictPagination && accountID != "" && !isHexID(accountID) {
		return nil, failf("Cloudflare returned an invalid account ID.")
	}
	var zones []zoneRef
	seen := make(map[string]bool)
	expectedCount := -1.0
	for page, totalPages := 1, 1; page <= totalPages; page++ {
		query := url.Values{}
		query.Set("per_page", "50")
		query.Set("page", strconv.Itoa(page))
		if accountID != "" {
			query.Set("account.id", accountID)
		}
		if status != "" {
			query.Set("status", status)
		}
		endpoint := a.client.base + "/zones?" + query.Encode()
		// Keep the request parameter ordering stable for compatibility and tests.
		endpoint = strings.ReplaceAll(endpoint, "account.id="+url.QueryEscape(accountID)+"&page="+strconv.Itoa(page)+"&per_page=50", "per_page=50&page="+strconv.Itoa(page)+"&account.id="+url.QueryEscape(accountID))
		endpoint = strings.ReplaceAll(endpoint, "page="+strconv.Itoa(page)+"&per_page=50", "per_page=50&page="+strconv.Itoa(page))
		if status != "" && !strings.Contains(endpoint, "&status=") {
			endpoint += "&status=" + url.QueryEscape(status)
		}
		envelope, err := a.client.requestJSON(ctx, http.MethodGet, endpoint, nil)
		if err != nil {
			return nil, err
		}
		items, err := envelopeResultArray(envelope)
		if err != nil {
			return nil, err
		}
		if strictPagination {
			fetched := len(zones) + len(items)
			totalPages, err = lookupPages(envelope, page, totalPages, fetched, len(items), 50)
			if err != nil {
				return nil, failf("Cloudflare returned invalid zone pagination metadata. %v", err)
			}
			info, _ := envelope["result_info"].(map[string]any)
			if raw := info["count"]; raw != nil {
				if count, ok := parseJSONNumber(raw); !ok || count != float64(len(items)) {
					return nil, failf("Cloudflare returned an inconsistent zone page count.")
				}
			}
			if total, ok := parseJSONNumber(info["total_count"]); ok {
				if expectedCount >= 0 && expectedCount != total {
					return nil, failf("Cloudflare changed the zone count during pagination.")
				}
				expectedCount = total
			}
			if expectedCount >= 0 && (page == totalPages) != (float64(fetched) == expectedCount) {
				return nil, failf("Cloudflare returned an incomplete zone listing.")
			}
		} else {
			totalPages = resultTotalPages(envelope)
		}
		for _, raw := range items {
			item, ok := raw.(map[string]any)
			if strictPagination {
				id, _ := item["id"].(string)
				name, _ := item["name"].(string)
				account, _ := item["account"].(map[string]any)
				owner, _ := account["id"].(string)
				if !isHexID(id) || strings.TrimSpace(name) == "" || !isHexID(owner) {
					return nil, failf("Cloudflare returned invalid zone listing data.")
				}
				if accountID != "" && !strings.EqualFold(owner, accountID) || status != "" && item["status"] != status {
					return nil, failf("Cloudflare returned a zone outside the requested scope.")
				}
				key := strings.ToLower(id)
				if seen[key] {
					return nil, failf("Cloudflare returned a duplicate zone ID during pagination.")
				}
				seen[key] = true
			}
			if !ok {
				continue
			}
			zone := zoneRef{ID: stringValue(item["id"]), Name: stringValue(item["name"]), Status: stringValue(item["status"])}
			zone.Paused, _ = item["paused"].(bool)
			if plan, ok := item["plan"].(map[string]any); ok {
				zone.Plan = stringValue(plan["legacy_id"])
			}
			if account, ok := item["account"].(map[string]any); ok {
				zone.AccountID = stringValue(account["id"])
				zone.AccountName = stringValue(account["name"])
			}
			zones = append(zones, zone)
		}
	}
	return zones, nil
}

func (a *App) defaultAccountFilter() (string, error) {
	if a.env == nil {
		return "", nil
	}
	hint := strings.TrimSpace(a.env.Get("CF_ACCOUNT_ID"))
	if hint == "" {
		return "", nil
	}
	if isHexID(hint) {
		return strings.ToLower(hint), nil
	}
	account, err := a.resolveAccount(a.ctx, hint)
	if err != nil {
		return "", err
	}
	if !isHexID(account.ID) {
		return "", failf("Cloudflare returned an invalid account ID.")
	}
	return strings.ToLower(account.ID), nil
}

// Resolve only an exact zone name for mutations. A name may exist in more
// than one accessible account, so consider every page before selecting it.
func (a *App) resolveNamedZone(name, accountID string) (zoneRef, error) {
	zones, err := a.listZoneCandidates(name, accountID)
	if err != nil {
		return zoneRef{}, err
	}
	var match zoneRef
	for _, zone := range zones {
		if normalizeDNSName(zone.Name) != name {
			continue
		}
		if accountID != "" && !strings.EqualFold(zone.AccountID, accountID) {
			return zoneRef{}, failf("Cloudflare returned a zone outside the selected account.")
		}
		zone.ID = strings.ToLower(zone.ID)
		if match.ID != "" && match.ID != zone.ID {
			return zoneRef{}, failf("Multiple zones match %q; pass a zone ID or select an account with cf use.", name)
		}
		match = zone
	}
	if match.ID == "" {
		return zoneRef{}, failf("No zone exactly matches %q in the selected scope.", name)
	}
	return match, nil
}

func (a *App) listZoneCandidates(name, accountID string) ([]zoneRef, error) {
	return a.fetchZoneCandidates(a.ctx, name, accountID, true)
}

func (a *App) dnsZoneCandidates(ctx context.Context, name string) ([]zoneRef, error) {
	accountID, err := a.defaultAccountFilter()
	if err != nil {
		return nil, err
	}
	zones, err := a.fetchZoneCandidates(ctx, name, accountID, accountID != "")
	if err != nil {
		return nil, err
	}
	// Enforce the requested scope locally as well as in the API query.
	matches := zones[:0]
	for _, zone := range zones {
		if accountID != "" && !strings.EqualFold(zone.AccountID, accountID) {
			continue
		}
		if name == "" || zone.Name == name {
			matches = append(matches, zone)
		}
	}
	return matches, nil
}

func (a *App) fetchZoneCandidates(ctx context.Context, name, accountID string, requireAccount bool) ([]zoneRef, error) {
	var zones []zoneRef
	for page, pages := 1, 1; page <= pages; page++ {
		endpoint := fmt.Sprintf("%s/zones?per_page=50&page=%d", a.client.base, page)
		if name != "" {
			endpoint += "&name=" + url.QueryEscape(name)
		}
		if accountID != "" {
			endpoint += "&account.id=" + url.QueryEscape(accountID)
		}
		envelope, err := a.client.requestJSON(ctx, http.MethodGet, endpoint, nil)
		if err != nil {
			return nil, err
		}
		items, err := envelopeResultArray(envelope)
		if err != nil {
			return nil, err
		}
		pages, err = lookupPages(envelope, page, pages, len(zones)+len(items), len(items), 50)
		if err != nil {
			return nil, err
		}
		for _, raw := range items {
			item, ok := raw.(map[string]any)
			id, idOK := item["id"].(string)
			zoneName, nameOK := item["name"].(string)
			account, _ := item["account"].(map[string]any)
			if !ok || !idOK || !isHexID(id) || !nameOK || normalizeDNSName(zoneName) == "" || requireAccount && !isHexID(stringValue(account["id"])) {
				return nil, failf("Cloudflare returned invalid zone listing data.")
			}
			plan, _ := item["plan"].(map[string]any)
			paused, _ := item["paused"].(bool)
			zones = append(zones, zoneRef{
				ID: strings.ToLower(id), Name: normalizeDNSName(zoneName), Status: stringValue(item["status"]), Paused: paused,
				AccountID: stringValue(account["id"]), AccountName: stringValue(account["name"]),
				Plan: stringValue(plan["legacy_id"]),
			})
		}
	}
	return zones, nil
}

func (a *App) resolveZone(ctx context.Context, subject, hint string) (zoneRef, error) {
	if hint == "" {
		hint = a.env.Get("CF_ZONE_ID")
	}
	if isHexID(hint) {
		id := strings.ToLower(hint)
		zone := zoneRef{ID: id, Name: id}
		// A saved zone can outlive a change of default account. An explicit
		// zone ID still works with credentials that cannot list zones.
		if !strings.EqualFold(hint, a.env.Get("CF_ZONE_ID")) || strings.TrimSpace(a.env.Get("CF_ACCOUNT_ID")) == "" {
			return zone, nil
		}
		accountID, err := a.defaultAccountFilter()
		if err != nil {
			return zoneRef{}, err
		}
		zone, err = a.hydrateZoneRef(ctx, zone)
		if err != nil {
			return zoneRef{}, err
		}
		if !strings.EqualFold(zone.AccountID, accountID) {
			return zoneRef{}, failf("CF_ZONE_ID does not match the selected account; update CF_ZONE_ID or pass --zone with the intended zone ID.")
		}
		return zone, nil
	}
	name := normalizeDNSName(hint)
	if hint != "" && name == "" {
		return zoneRef{}, failf("Specify a zone name or ID.")
	}
	zones, err := a.dnsZoneCandidates(ctx, name)
	if err != nil {
		return zoneRef{}, err
	}
	if name != "" {
		subject = name
	}
	return dnsZoneForName(subject, zones)
}

// A later, more specific child zone can disambiguate duplicate parent zones.
func dnsZoneForName(name string, zones []zoneRef) (zoneRef, error) {
	var matched zoneRef
	ambiguous := false
	for _, candidate := range zones {
		if !dnsNameInZone(name, candidate.Name) {
			continue
		}
		if len(candidate.Name) > len(matched.Name) {
			matched, ambiguous = candidate, false
		} else if candidate.Name == matched.Name && candidate.ID != matched.ID {
			ambiguous = true
		}
	}
	if matched.ID == "" {
		return zoneRef{}, failf("No accessible Cloudflare zone contains DNS name %s in the selected account scope (or token lacks Zone:Read).", name)
	}
	if ambiguous {
		return zoneRef{}, failf("Multiple accessible Cloudflare zones match %s; pass --zone <zone-id> or select an account with cf use.", matched.Name)
	}
	return matched, nil
}

func (a *App) hydrateZoneRef(ctx context.Context, zone zoneRef) (zoneRef, error) {
	if zone.Name != zone.ID || !isHexID(zone.ID) {
		return zone, nil
	}
	envelope, err := a.client.requestJSON(ctx, http.MethodGet, fmt.Sprintf("%s/zones/%s", a.client.base, zone.ID), nil)
	if err != nil {
		return zoneRef{}, err
	}
	result, err := envelopeResultMap(envelope)
	if err != nil {
		return zoneRef{}, failf("Cloudflare returned an unexpected zone result for %s.", zone.ID)
	}
	if id, present := result["id"]; present && !strings.EqualFold(stringValue(id), zone.ID) {
		return zoneRef{}, failf("Cloudflare returned a different zone than requested.")
	}
	zone.Name = normalizeDNSName(stringValue(result["name"]))
	if zone.Name == "" {
		return zoneRef{}, failf("Cloudflare returned zone %s without a name.", zone.ID)
	}
	zone.Status = stringValue(result["status"])
	zone.Paused, _ = result["paused"].(bool)
	if plan, ok := result["plan"].(map[string]any); ok {
		zone.Plan = stringValue(plan["legacy_id"])
	}
	if account, ok := result["account"].(map[string]any); ok {
		zone.AccountID = stringValue(account["id"])
		zone.AccountName = stringValue(account["name"])
	}
	return zone, nil
}

func (a *App) fetchKVNamespaces(ctx context.Context, accountID string) ([]namespaceRef, error) {
	retries, err := configuredKVRetryCount(a.env)
	if err != nil {
		return nil, err
	}
	var namespaces []namespaceRef
	for page, totalPages := 1, 1; page <= totalPages; page++ {
		endpoint := fmt.Sprintf("%s/accounts/%s/storage/kv/namespaces?per_page=100&page=%d", a.client.base, accountID, page)
		envelope, err := a.client.requestJSONRetries(ctx, http.MethodGet, endpoint, nil, retries)
		if err != nil {
			return nil, kvAddHint(err, "Ensure your credentials can access this account and include Workers KV permissions (read is needed to resolve namespaces; edit is needed to delete keys).")
		}
		items, err := envelopeResultArray(envelope)
		if err != nil {
			return nil, err
		}
		for _, raw := range items {
			item, ok := raw.(map[string]any)
			if ok {
				namespaces = append(namespaces, namespaceRef{ID: stringValue(item["id"]), Title: stringValue(item["title"])})
			}
		}
		totalPages = resultTotalPages(envelope)
	}
	return namespaces, nil
}

func (a *App) resolveKVNamespace(ctx context.Context, accountID, ref string) (namespaceRef, error) {
	if isHexID(ref) {
		return namespaceRef{ID: ref, Title: ref}, nil
	}
	namespaces, err := a.fetchKVNamespaces(ctx, accountID)
	if err != nil {
		return namespaceRef{}, err
	}
	var matches []namespaceRef
	for _, namespace := range namespaces {
		if namespace.Title == ref {
			matches = append(matches, namespace)
		}
	}
	switch len(matches) {
	case 1:
		return matches[0], nil
	case 0:
		return namespaceRef{}, failf("Could not find KV namespace '%s' in the selected account.", ref)
	default:
		return namespaceRef{}, failf("More than one KV namespace has title '%s'; pass the namespace id instead.", ref)
	}
}

func resultTotalPages(envelope map[string]any) int {
	info, _ := envelope["result_info"].(map[string]any)
	if info == nil {
		return 1
	}
	if number, ok := parseJSONNumber(info["total_pages"]); ok && number >= 1 {
		return int(number)
	}
	return 1
}

func strictResultTotalPages(envelope map[string]any) (int, error) {
	rawInfo, present := envelope["result_info"]
	if !present || rawInfo == nil {
		return 1, nil
	}
	info, ok := rawInfo.(map[string]any)
	if !ok {
		return 0, failf("Cloudflare returned invalid zone pagination metadata.")
	}
	rawTotal, present := info["total_pages"]
	if !present || rawTotal == nil {
		return 1, nil
	}
	total, ok := parseJSONNumber(rawTotal)
	maxInt := int(^uint(0) >> 1)
	if !ok || total < 1 || math.Trunc(total) != total || total > float64(maxInt) {
		return 0, failf("Cloudflare returned invalid zone pagination metadata.")
	}
	return int(total), nil
}

func (a *App) runUse(args []string) error {
	if len(args) == 0 {
		selected := a.env.Get("CF_ACCOUNT_ID")
		if selected == "" {
			a.println("No default Cloudflare account is selected.")
		} else if name := a.cachedAccountName(selected); name != "" {
			a.println("Default account: %s (%s)", name, selected)
		} else {
			a.println("Default account: %s", selected)
		}
		return nil
	}
	if args[0] == "--clear" {
		if len(args) != 1 {
			return failf("--clear does not accept an account argument.")
		}
		if err := updateDefaultAccount(a.env.ConfigFile(), ""); err != nil {
			return err
		}
		a.println("Cleared the default Cloudflare account in %s.", a.env.ConfigFile())
		return nil
	}
	if strings.HasPrefix(args[0], "--") {
		return failf("Unknown use argument: %s", args[0])
	}
	if len(args) != 1 || strings.TrimSpace(args[0]) == "" {
		return failf("Usage: cf use <account-id|account-name>")
	}
	account, err := a.resolveLocalAccount(args[0])
	if err != nil {
		return err
	}
	if account.Name == account.ID {
		if name := a.cachedAccountName(account.ID); name != "" {
			account.Name = name
		}
	}
	if err := updateDefaultAccount(a.env.ConfigFile(), account.ID); err != nil {
		return err
	}
	if account.Name != "" && account.Name != account.ID {
		a.println("Using account: %s (%s)", account.Name, account.ID)
	} else {
		a.println("Using account: %s", account.ID)
	}
	return nil
}

var accountLinePattern = regexp.MustCompile(`^\s*(?:export\s+)?CF_ACCOUNT_ID\s*=`)

func updateDefaultAccount(path, selectedID string) error {
	if path == "" {
		return failf("CF_CONFIG_FILE must not be empty.")
	}
	if info, err := os.Lstat(path); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return failf("Refusing to replace symlinked configuration file: %s", path)
		}
		if !info.Mode().IsRegular() {
			return failf("Configuration path is not a regular file: %s", path)
		}
	} else if !os.IsNotExist(err) {
		return failf("Unable to inspect configuration file: %s", path)
	}
	directory := filepath.Dir(path)
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return failf("Unable to create configuration directory: %s", directory)
	}
	var lines []string
	if data, err := os.ReadFile(path); err == nil {
		for _, line := range strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n") {
			if line == "" && len(lines) == 0 && len(data) == 0 {
				continue
			}
			if !accountLinePattern.MatchString(line) {
				lines = append(lines, line)
			}
		}
	} else if !os.IsNotExist(err) {
		return failf("Unable to read configuration file: %s", path)
	}
	for len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	if selectedID != "" {
		lines = append(lines, "CF_ACCOUNT_ID="+selectedID)
	}
	content := ""
	if len(lines) > 0 {
		content = strings.Join(lines, "\n") + "\n"
	}
	temporary, err := os.CreateTemp(directory, ".cf-config.*")
	if err != nil {
		return failf("Unable to create a temporary configuration file.")
	}
	temporaryPath := temporary.Name()
	defer os.Remove(temporaryPath)
	if err := temporary.Chmod(0o600); err != nil {
		temporary.Close()
		return failf("Unable to secure configuration file: %s", path)
	}
	if _, err := temporary.WriteString(content); err != nil {
		temporary.Close()
		return failf("Unable to update configuration file: %s", path)
	}
	if err := temporary.Sync(); err != nil {
		temporary.Close()
		return failf("Unable to update configuration file: %s", path)
	}
	if err := temporary.Close(); err != nil {
		return failf("Unable to update configuration file: %s", path)
	}
	if err := os.Rename(temporaryPath, path); err != nil {
		return failf("Unable to update configuration file: %s", path)
	}
	return nil
}
