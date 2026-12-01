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
	"sort"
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
	AccountID   string
	AccountName string
	Plan        string
}

type namespaceRef struct {
	ID    string
	Title string
}

func isHexID(value string) bool { return hexIDPattern.MatchString(value) }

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
		for _, raw := range items {
			item, ok := raw.(map[string]any)
			if !ok {
				continue
			}
			accounts = append(accounts, accountRef{ID: stringValue(item["id"]), Name: stringValue(item["name"])})
		}
		totalPages = resultTotalPages(envelope)
	}
	return accounts, nil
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
	var zones []zoneRef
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
		for _, raw := range items {
			item, ok := raw.(map[string]any)
			if !ok {
				continue
			}
			zone := zoneRef{ID: stringValue(item["id"]), Name: stringValue(item["name"]), Status: stringValue(item["status"])}
			if plan, ok := item["plan"].(map[string]any); ok {
				zone.Plan = stringValue(plan["legacy_id"])
			}
			if account, ok := item["account"].(map[string]any); ok {
				zone.AccountID = stringValue(account["id"])
				zone.AccountName = stringValue(account["name"])
			}
			zones = append(zones, zone)
		}
		if strictPagination {
			totalPages, err = strictResultTotalPages(envelope)
			if err != nil {
				return nil, err
			}
		} else {
			totalPages = resultTotalPages(envelope)
		}
	}
	return zones, nil
}

func (a *App) resolveZone(ctx context.Context, subject, hint string) (zoneRef, error) {
	if hint == "" {
		hint = a.env.Get("CF_ZONE_ID")
	}
	if hint != "" && isHexID(hint) {
		return zoneRef{ID: hint, Name: hint}, nil
	}
	zones, err := a.fetchZones(ctx, "", "")
	if err != nil {
		return zoneRef{}, err
	}
	if hint != "" {
		for _, zone := range zones {
			if zone.Name == hint {
				return zone, nil
			}
		}
		return zoneRef{}, failf("Could not find zone '%s' in this account (or token lacks Zone:Read).", hint)
	}
	subject = strings.TrimSuffix(strings.ToLower(subject), ".")
	var candidates []zoneRef
	for _, zone := range zones {
		name := strings.ToLower(zone.Name)
		if subject == name || strings.HasSuffix(subject, "."+name) {
			candidates = append(candidates, zone)
		}
	}
	if len(candidates) == 0 {
		return zoneRef{}, failf("Could not find a Cloudflare zone matching '%s' (or token lacks Zone:Read).", subject)
	}
	sort.SliceStable(candidates, func(i, j int) bool { return len(candidates[i].Name) > len(candidates[j].Name) })
	return candidates[0], nil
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
	zone.Name = normalizeDNSName(stringValue(result["name"]))
	if zone.Name == "" {
		return zoneRef{}, failf("Cloudflare returned zone %s without a name.", zone.ID)
	}
	zone.Status = stringValue(result["status"])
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
	if len(args) != 1 {
		return failf("Usage: cf use <account-id|account-name>")
	}
	account, err := a.resolveAccount(a.ctx, args[0])
	if err != nil {
		return err
	}
	account.ID = strings.ToLower(account.ID)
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
