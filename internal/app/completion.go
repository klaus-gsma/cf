package app

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

type completionAccount struct{ ID, Name string }
type completionList struct{ ID, Name, Kind, Description string }

type catalogEntry struct {
	Method, Path, Summary     string
	Queries, Headers          []string
	QueryValues, HeaderValues map[string][]string
	JSONBodyTemplate          string
}

type completionCandidate struct {
	Value, Description string
	Continue           bool
}

const completionLookupTimeout = 5 * time.Second

func (a *App) runCompletion(args []string) error {
	if len(args) != 1 {
		return plainExitf(1, "%s", strings.TrimSuffix(helpText(a.err, "completion"), "\n"))
	}
	switch args[0] {
	case "refresh-accounts":
		if a.auth.mode == authNone {
			return failf("Cloudflare authentication is not configured.")
		}
		_, err := a.refreshCompletionAccounts(false)
		return err
	case "refresh-lists":
		if a.auth.mode == authNone {
			return failf("Cloudflare authentication is not configured.")
		}
		return a.refreshCompletionLists(false)
	case "bash", "zsh", "fish":
		if a.auth.mode != authNone && !completionDisabled(a.env.Get("CF_COMPLETION_ACCOUNT_LOOKUP")) {
			if _, err := a.refreshCompletionAccounts(true); err == nil {
				if !completionDisabled(a.env.Get("CF_COMPLETION_LIST_LOOKUP")) {
					_ = a.refreshCompletionLists(true)
				}
			}
		}
		data, err := a.completionAsset(args[0])
		if err != nil {
			return err
		}
		_, err = a.out.Write(data)
		return err
	default:
		return failf("Unsupported shell '%s'; expected bash, zsh, or fish.", args[0])
	}
}

func (a *App) runHiddenCompletion(args []string) error {
	if len(args) == 0 {
		return silentExit(2)
	}
	kind := args[0]
	args = args[1:]
	switch kind {
	case "api-path":
		if len(args) != 2 {
			return silentExit(2)
		}
		return a.completeAPIPath(strings.ToUpper(args[0]), args[1])
	case "api-parameter":
		if len(args) != 4 {
			return silentExit(2)
		}
		return a.completeAPIParameter(strings.ToUpper(args[0]), args[1], args[2], args[3])
	case "api-body":
		if len(args) != 3 {
			return silentExit(2)
		}
		return a.completeAPIBody(strings.ToUpper(args[0]), args[1], args[2])
	case "account":
		if len(args) != 1 {
			return silentExit(2)
		}
		for _, account := range a.configuredCompletionAccounts() {
			if strings.HasPrefix(account.ID, args[0]) {
				fmt.Fprintf(a.out, "%s\t%s\n", account.ID, defaultText(account.Name, "Cloudflare account"))
			}
			if account.Name != "" && account.Name != account.ID && strings.HasPrefix(account.Name, args[0]) {
				fmt.Fprintf(a.out, "%s\t%s\n", account.Name, account.ID)
			}
		}
		return nil
	case "rules-list", "hostname-list":
		if len(args) != 2 {
			return silentExit(2)
		}
		expectedKind := ""
		if kind == "hostname-list" {
			expectedKind = "hostname"
		}
		return a.completeRulesList(args[0], args[1], expectedKind)
	default:
		return silentExit(2)
	}
}

func completionDisabled(value string) bool {
	switch strings.ToLower(value) {
	case "0", "false", "no", "off":
		return true
	default:
		return false
	}
}

func (a *App) completionAsset(kind string) ([]byte, error) {
	name := map[string]string{"bash": "cf.bash", "zsh": "_cf", "fish": "cf.fish"}[kind]
	var data []byte
	var err error
	if configured := a.env.Get("CF_COMPLETION_ASSET_DIR"); configured != "" {
		path := filepath.Join(configured, name)
		info, err := os.Stat(path)
		if err != nil || !info.Mode().IsRegular() {
			return nil, failf("Completion definition not found: %s", path)
		}
		data, err = os.ReadFile(path)
		if err != nil {
			return nil, failf("Completion definition not found: %s", path)
		}
	} else {
		data, err = embeddedAssets.ReadFile(filepath.ToSlash(filepath.Join("assets", "completions", name)))
		if err != nil {
			return nil, err
		}
	}
	return data, nil
}

func (a *App) completionCatalog() ([]byte, error) {
	const name = "cf-api.tsv"
	if configured := a.env.Get("CF_COMPLETION_ASSET_DIR"); configured != "" {
		return os.ReadFile(filepath.Join(configured, name))
	}
	return embeddedAssets.ReadFile(filepath.ToSlash(filepath.Join("assets", "completions", name)))
}

func (a *App) completionCacheDir() string {
	if value := strings.TrimSuffix(a.env.Get("CF_COMPLETION_CACHE_DIR"), "/"); value != "" {
		return value
	}
	if value := strings.TrimSuffix(a.env.Get("XDG_CACHE_HOME"), "/"); value != "" {
		return filepath.Join(value, "cf")
	}
	if value := strings.TrimSuffix(a.env.Get("HOME"), "/"); value != "" {
		return filepath.Join(value, ".cache", "cf")
	}
	return ""
}

func (a *App) credentialFingerprint() string {
	var material string
	switch a.auth.mode {
	case authToken:
		material = "token:" + a.auth.token
	case authGlobalKey:
		material = "global-key:" + a.auth.email + ":" + a.auth.key
	default:
		return ""
	}
	sum := sha256.Sum256([]byte(material))
	return hex.EncodeToString(sum[:16])
}

func (a *App) accountCacheFile() string {
	directory := a.completionCacheDir()
	if directory == "" {
		return ""
	}
	return filepath.Join(directory, "accounts.tsv")
}
func (a *App) listCacheFile(accountID string) string {
	directory := a.completionCacheDir()
	if directory == "" {
		return ""
	}
	return filepath.Join(directory, "rules-lists", strings.ToLower(accountID)+".tsv")
}

func (a *App) refreshCompletionAccounts(quiet bool) ([]completionAccount, error) {
	ctx := a.ctx
	if quiet {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, completionLookupTimeout)
		defer cancel()
	}
	accounts, err := a.fetchCompletionAccounts(ctx)
	if err != nil {
		if quiet {
			return nil, err
		}
		return nil, failf("Cloudflare account lookup failed: %v", err)
	}
	sort.SliceStable(accounts, func(i, j int) bool {
		if accounts[i].Name == accounts[j].Name {
			return accounts[i].ID < accounts[j].ID
		}
		return accounts[i].Name < accounts[j].Name
	})
	var builder strings.Builder
	fmt.Fprintf(&builder, "#cf-account-cache-v1\t%s\t%d\n", a.credentialFingerprint(), time.Now().Unix())
	seen := map[string]bool{}
	var unique []completionAccount
	for _, account := range accounts {
		account.ID = strings.ToLower(account.ID)
		account.Name = cleanTSV(account.Name)
		if !isHexID(account.ID) || seen[account.ID] {
			continue
		}
		seen[account.ID] = true
		unique = append(unique, account)
		fmt.Fprintf(&builder, "%s\t%s\n", account.ID, account.Name)
	}
	cacheFile := a.accountCacheFile()
	if cacheFile == "" {
		return nil, fmt.Errorf("unable to determine the completion cache directory")
	}
	if err := atomicWriteMode(cacheFile, []byte(builder.String()), 0o600); err != nil {
		return nil, err
	}
	if !quiet {
		fmt.Fprintf(a.out, "Cached %d accessible Cloudflare account(s):\n", len(unique))
		for _, account := range unique {
			if account.Name != "" {
				fmt.Fprintf(a.out, "  %s (%s)\n", account.Name, account.ID)
			} else {
				fmt.Fprintf(a.out, "  %s\n", account.ID)
			}
		}
	}
	return unique, nil
}

func (a *App) fetchCompletionAccounts(ctx context.Context) ([]completionAccount, error) {
	if a.auth.mode == authNone {
		return nil, fmt.Errorf("authentication is not configured")
	}
	var accounts []completionAccount
	for page, total := 1, 1; page <= total; page++ {
		endpoint := fmt.Sprintf("%s/accounts?per_page=50&page=%d", a.client.base, page)
		result, err := a.client.request(ctx, http.MethodGet, endpoint, nil, []header{{Name: "Accept", Value: "application/json"}}, nil, 0)
		if err != nil {
			return nil, err
		}
		if result.Status < 200 || result.Status >= 300 {
			return nil, fmt.Errorf("HTTP %d", result.Status)
		}
		var envelope map[string]any
		if err := decodeJSON(result.Body, &envelope); err != nil {
			return nil, err
		}
		if success, _ := envelope["success"].(bool); !success {
			return nil, fmt.Errorf("unsuccessful response")
		}
		items, ok := envelope["result"].([]any)
		if !ok {
			return nil, fmt.Errorf("unexpected response")
		}
		for _, raw := range items {
			if item, ok := raw.(map[string]any); ok {
				accounts = append(accounts, completionAccount{ID: stringValue(item["id"]), Name: stringValue(item["name"])})
			}
		}
		total = resultTotalPages(envelope)
		if total > 1000 {
			return nil, fmt.Errorf("invalid pagination")
		}
	}
	return accounts, nil
}

func (a *App) refreshCompletionLists(quiet bool) error {
	accounts := a.configuredCompletionAccounts()
	if len(accounts) == 0 {
		if quiet {
			return fmt.Errorf("no accounts")
		}
		return failf("No Cloudflare accounts are available for Rules Lists completion.")
	}
	var firstErr error
	for _, account := range accounts {
		ctx := a.ctx
		cancel := func() {}
		if quiet {
			ctx, cancel = context.WithTimeout(ctx, completionLookupTimeout)
		}
		lists, err := a.fetchCompletionLists(ctx, account.ID)
		cancel()
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		sort.SliceStable(lists, func(i, j int) bool {
			if lists[i].Name == lists[j].Name {
				return lists[i].ID < lists[j].ID
			}
			return lists[i].Name < lists[j].Name
		})
		var builder strings.Builder
		fmt.Fprintf(&builder, "#cf-rules-list-cache-v1\t%s\t%d\t%s\n", a.credentialFingerprint(), time.Now().Unix(), strings.ToLower(account.ID))
		seen := map[string]bool{}
		count := 0
		for _, list := range lists {
			list.ID = strings.ToLower(list.ID)
			if !isHexID(list.ID) || seen[list.ID] {
				continue
			}
			seen[list.ID] = true
			count++
			fmt.Fprintf(&builder, "%s\t%s\t%s\t%s\n", list.ID, cleanTSV(list.Name), cleanTSV(list.Kind), cleanTSV(list.Description))
		}
		cacheFile := a.listCacheFile(account.ID)
		if cacheFile == "" {
			if firstErr == nil {
				firstErr = fmt.Errorf("unable to determine the completion cache directory")
			}
			continue
		}
		if err := atomicWriteMode(cacheFile, []byte(builder.String()), 0o600); err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		if !quiet {
			fmt.Fprintf(a.out, "Cached %d Cloudflare Rules List(s) for %s (%s).\n", count, defaultText(account.Name, account.ID), account.ID)
		}
	}
	if firstErr != nil && !quiet {
		return failf("Cloudflare Rules Lists lookup failed: %v", firstErr)
	}
	return firstErr
}

func (a *App) fetchCompletionLists(ctx context.Context, accountID string) ([]completionList, error) {
	endpoint := fmt.Sprintf("%s/accounts/%s/rules/lists", a.client.base, accountID)
	result, err := a.client.request(ctx, http.MethodGet, endpoint, nil, []header{{Name: "Accept", Value: "application/json"}}, nil, 0)
	if err != nil {
		return nil, err
	}
	if result.Status < 200 || result.Status >= 300 {
		return nil, fmt.Errorf("HTTP %d", result.Status)
	}
	var envelope map[string]any
	if err := decodeJSON(result.Body, &envelope); err != nil {
		return nil, err
	}
	if success, _ := envelope["success"].(bool); !success {
		return nil, fmt.Errorf("unsuccessful response")
	}
	items, ok := envelope["result"].([]any)
	if !ok {
		return nil, fmt.Errorf("unexpected response")
	}
	resultLists := make([]completionList, 0, len(items))
	for _, raw := range items {
		if item, ok := raw.(map[string]any); ok {
			resultLists = append(resultLists, completionList{ID: stringValue(item["id"]), Name: stringValue(item["name"]), Kind: stringValue(item["kind"]), Description: stringValue(item["description"])})
		}
	}
	return resultLists, nil
}

func atomicWriteMode(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	file, err := os.CreateTemp(dir, ".cf-cache-*")
	if err != nil {
		return err
	}
	temp := file.Name()
	defer os.Remove(temp)
	if err := file.Chmod(mode); err != nil {
		file.Close()
		return err
	}
	if _, err := file.Write(data); err != nil {
		file.Close()
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	return os.Rename(temp, path)
}

func cleanTSV(value string) string {
	return strings.NewReplacer("\t", " ", "\r", " ", "\n", " ").Replace(value)
}

func (a *App) configuredCompletionAccounts() []completionAccount {
	var result []completionAccount
	seen := map[string]bool{}
	path := a.accountCacheFile()
	if path != "" {
		if data, err := os.ReadFile(path); err == nil {
			scanner := bufio.NewScanner(strings.NewReader(string(data)))
			first := true
			valid := false
			for scanner.Scan() {
				line := scanner.Text()
				if first {
					first = false
					fields := strings.Split(line, "\t")
					valid = len(fields) >= 2 && fields[0] == "#cf-account-cache-v1" && fields[1] == a.credentialFingerprint()
					continue
				}
				if !valid {
					break
				}
				fields := strings.SplitN(line, "\t", 2)
				if len(fields) > 0 && isHexID(fields[0]) && !seen[strings.ToLower(fields[0])] {
					id := strings.ToLower(fields[0])
					name := ""
					if len(fields) > 1 {
						name = fields[1]
					}
					seen[id] = true
					result = append(result, completionAccount{ID: id, Name: name})
				}
			}
		}
	}
	combined := a.env.Get("CF_ACCOUNT_ID")
	if extra := a.env.Get("CF_ACCOUNT_IDS"); extra != "" {
		combined += "," + extra
	}
	for _, id := range strings.FieldsFunc(combined, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' }) {
		id = strings.ToLower(id)
		if isHexID(id) && !seen[id] {
			seen[id] = true
			result = append(result, completionAccount{ID: id})
		}
	}
	return result
}

func (a *App) cachedAccountName(accountID string) string {
	for _, account := range a.configuredCompletionAccounts() {
		if strings.EqualFold(account.ID, accountID) && account.Name != "" {
			return account.Name
		}
	}
	return ""
}

func (a *App) configuredCompletionLists(accountID string) []completionList {
	path := a.listCacheFile(accountID)
	if path == "" {
		return nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	scanner := bufio.NewScanner(strings.NewReader(string(data)))
	first := true
	valid := false
	var result []completionList
	for scanner.Scan() {
		fields := strings.Split(scanner.Text(), "\t")
		if first {
			first = false
			valid = len(fields) >= 4 && fields[0] == "#cf-rules-list-cache-v1" && fields[1] == a.credentialFingerprint() && fields[3] == strings.ToLower(accountID)
			continue
		}
		if !valid || len(fields) < 1 || !isHexID(fields[0]) {
			continue
		}
		for len(fields) < 4 {
			fields = append(fields, "")
		}
		result = append(result, completionList{ID: fields[0], Name: fields[1], Kind: fields[2], Description: fields[3]})
	}
	return result
}

func (a *App) completeRulesList(accountReference, prefix, expectedKind string) error {
	if accountReference == "" {
		accountReference = a.env.Get("CF_ACCOUNT_ID")
	}
	accountID := ""
	accounts := a.configuredCompletionAccounts()
	if isHexID(accountReference) {
		accountID = strings.ToLower(accountReference)
	} else {
		for _, account := range accounts {
			if account.Name == accountReference {
				accountID = account.ID
			}
		}
		if accountReference == "" && len(accounts) == 1 {
			accountID = accounts[0].ID
		}
	}
	if accountID == "" {
		return nil
	}
	for _, list := range a.configuredCompletionLists(accountID) {
		if expectedKind != "" && list.Kind != expectedKind {
			continue
		}
		label := defaultText(list.Name, "Cloudflare Rules List")
		if list.Kind != "" {
			label += " (" + list.Kind + ")"
		}
		if strings.HasPrefix(list.ID, prefix) {
			fmt.Fprintf(a.out, "%s\t%s\n", list.ID, label)
		}
		if list.Name != "" && list.Name != list.ID && strings.HasPrefix(list.Name, prefix) {
			desc := list.ID
			if list.Kind != "" {
				desc += " (" + list.Kind + ")"
			}
			fmt.Fprintf(a.out, "%s\t%s\n", list.Name, desc)
		}
	}
	return nil
}

func defaultText(value, fallback string) string {
	if value != "" {
		return value
	}
	return fallback
}

func readCatalog(data []byte) ([]catalogEntry, error) {
	scanner := bufio.NewScanner(strings.NewReader(string(data)))
	scanner.Buffer(make([]byte, 4096), 1024*1024)
	var entries []catalogEntry
	for scanner.Scan() {
		line := scanner.Text()
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Split(line, "\t")
		for len(fields) < 8 {
			fields = append(fields, "")
		}
		entry := catalogEntry{
			Method:           fields[0],
			Path:             fields[1],
			Summary:          fields[4],
			QueryValues:      readCatalogValueHints(fields[5]),
			HeaderValues:     readCatalogValueHints(fields[6]),
			JSONBodyTemplate: validCatalogBodyTemplate(fields[7]),
		}
		if fields[2] != "" {
			entry.Queries = strings.Split(fields[2], ",")
		}
		if fields[3] != "" {
			entry.Headers = strings.Split(fields[3], ",")
		}
		entries = append(entries, entry)
	}
	return entries, scanner.Err()
}

func readCatalogValueHints(raw string) map[string][]string {
	if raw == "" || len(raw) > 64*1024 {
		return nil
	}
	var decoded map[string][]string
	if json.Unmarshal([]byte(raw), &decoded) != nil {
		return nil
	}
	result := make(map[string][]string, len(decoded))
	for name, values := range decoded {
		if name == "" || strings.ContainsAny(name, "\t\r\n") {
			continue
		}
		seen := map[string]bool{}
		for _, value := range values {
			if value == "" || len(value) > 256 || !safeCompletionScalar(value) || seen[value] {
				continue
			}
			seen[value] = true
			result[name] = append(result[name], value)
			if len(result[name]) == 12 {
				break
			}
		}
	}
	if len(result) == 0 {
		return nil
	}
	return result
}

func safeCompletionScalar(value string) bool {
	for _, character := range value {
		if (character >= 'a' && character <= 'z') || (character >= 'A' && character <= 'Z') ||
			(character >= '0' && character <= '9') || strings.ContainsRune("_./,:+@%=-", character) {
			continue
		}
		return false
	}
	return value != ""
}

func validCatalogBodyTemplate(raw string) string {
	if raw == "" || len(raw) > 4096 || strings.ContainsAny(raw, "\t\r\n") || !json.Valid([]byte(raw)) {
		return ""
	}
	return raw
}

func normalizeCompletionPath(endpoint string) string {
	endpoint = strings.SplitN(endpoint, "?", 2)[0]
	for _, prefix := range []string{cloudflareAPIBase, "/client/v4", "client/v4"} {
		if endpoint == prefix {
			return "/"
		}
		if strings.HasPrefix(endpoint, prefix+"/") {
			return "/" + strings.TrimPrefix(endpoint, prefix+"/")
		}
	}
	if endpoint == "" {
		return ""
	}
	if !strings.HasPrefix(endpoint, "/") {
		return "/" + endpoint
	}
	return endpoint
}

func (a *App) completeAPIParameter(method, endpoint, location, prefix string) error {
	catalogData, err := a.completionCatalog()
	if err != nil {
		return nil
	}
	entries, err := readCatalog(catalogData)
	if err != nil {
		return nil
	}
	endpoint = normalizeCompletionPath(endpoint)
	seen := map[string]bool{}
	for _, entry := range entries {
		if entry.Method != method || !templatePathMatches(entry.Path, endpoint) {
			continue
		}
		parameters := entry.Queries
		values := entry.QueryValues
		suffix := "="
		if location == "header" {
			parameters = entry.Headers
			values = entry.HeaderValues
			suffix = ":"
		} else if location != "query" {
			return nil
		}
		if name, valuePrefix, ok := strings.Cut(prefix, suffix); ok {
			for _, parameter := range parameters {
				if !completionParameterNameMatches(location, parameter, name) || restrictedCompletionHeader(location, parameter) ||
					sensitiveCompletionParameter(parameter) {
					continue
				}
				for _, value := range values[parameter] {
					candidate := prefix[:len(name)+len(suffix)] + value
					if !strings.HasPrefix(value, valuePrefix) || seen[candidate] {
						continue
					}
					seen[candidate] = true
					fmt.Fprintf(a.out, "%s\tvalue for %s\n", candidate, parameter)
				}
			}
			continue
		}
		for _, name := range parameters {
			if restrictedCompletionHeader(location, name) {
				continue
			}
			candidate := name + suffix
			if strings.HasPrefix(candidate, prefix) && !seen[candidate] {
				seen[candidate] = true
				fmt.Fprintf(a.out, "%s\t%s\tcontinue\n", candidate, name)
			}
		}
	}
	return nil
}

func sensitiveCompletionParameter(name string) bool {
	normalized := strings.Map(func(character rune) rune {
		if character >= 'A' && character <= 'Z' {
			return character + ('a' - 'A')
		}
		if (character >= 'a' && character <= 'z') || (character >= '0' && character <= '9') {
			return character
		}
		return -1
	}, name)
	for _, fragment := range []string{
		"accesskey", "accesstoken", "apikey", "apitoken", "authtoken", "bearertoken", "clientsecret",
		"passphrase", "password", "presharedkey", "privatekey", "refreshtoken", "secretaccesskey", "secretkey", "sessiontoken", "tunnelsecret",
	} {
		if strings.Contains(normalized, fragment) {
			return true
		}
	}
	switch normalized {
	case "apikey", "apitoken", "accesskey", "accesskeyid", "accesstoken", "authtoken", "bearertoken",
		"clientsecret", "credential", "credentials", "password", "passphrase", "privatekey", "refreshtoken",
		"psk", "ikepsk", "ipsecpsk", "presharedkey", "secret", "secretaccesskey", "secretkey", "secretvalue",
		"sessiontoken", "token", "tunnelsecret":
		return true
	default:
		return false
	}
}

func completionParameterNameMatches(location, documented, typed string) bool {
	if location == "header" {
		return strings.EqualFold(documented, typed)
	}
	return documented == typed
}

func restrictedCompletionHeader(location, name string) bool {
	if location != "header" {
		return false
	}
	switch strings.ToLower(name) {
	case "authorization", "host", "x-auth-email", "x-auth-key":
		return true
	default:
		return false
	}
}

func (a *App) completeAPIBody(method, endpoint, prefix string) error {
	catalogData, err := a.completionCatalog()
	if err != nil {
		return nil
	}
	entries, err := readCatalog(catalogData)
	if err != nil {
		return nil
	}
	endpoint = normalizeCompletionPath(endpoint)
	seen := map[string]bool{}
	for _, entry := range entries {
		candidate := entry.JSONBodyTemplate
		if entry.Method != method || candidate == "" || !templatePathMatches(entry.Path, endpoint) ||
			!strings.HasPrefix(candidate, prefix) || seen[candidate] {
			continue
		}
		seen[candidate] = true
		fmt.Fprintf(a.out, "%s\tJSON body template — edit values\n", candidate)
	}
	return nil
}

func templatePathMatches(template, actual string) bool {
	ts := splitAPIPath(template)
	as := splitAPIPath(actual)
	if len(ts) != len(as) {
		return false
	}
	for i := range ts {
		if isPlaceholder(ts[i]) {
			if as[i] == "" {
				return false
			}
		} else if ts[i] != as[i] {
			return false
		}
	}
	return true
}

func splitAPIPath(value string) []string {
	if value == "/" {
		return []string{""}
	}
	return strings.Split(strings.TrimPrefix(value, "/"), "/")
}
func joinAPIPath(parts []string) string {
	if len(parts) == 0 {
		return "/"
	}
	return "/" + strings.Join(parts, "/")
}
func isPlaceholder(value string) bool {
	return len(value) >= 3 && value[0] == '{' && value[len(value)-1] == '}' && !strings.ContainsAny(value[1:len(value)-1], "{}")
}

func (a *App) completeAPIPath(method, rawPrefix string) error {
	catalogData, err := a.completionCatalog()
	if err != nil {
		return nil
	}
	entries, err := readCatalog(catalogData)
	if err != nil {
		return nil
	}
	prefix := normalizeCompletionPath(rawPrefix)
	accounts := a.configuredCompletionAccounts()
	if isAccountBoundary(prefix) {
		hasAccountPaths := false
		for _, e := range entries {
			if e.Method == method && strings.HasPrefix(e.Path, "/accounts/{account_id}") {
				hasAccountPaths = true
				break
			}
		}
		if hasAccountPaths {
			for _, e := range entries {
				if e.Method == method && e.Path == "/accounts" && strings.HasPrefix(e.Path, prefix) {
					fmt.Fprintf(a.out, "/accounts\t%s\tcontinue\n", e.Summary)
				}
			}
			found := false
			for _, account := range accounts {
				candidate := "/accounts/" + account.ID
				if strings.HasPrefix(candidate, prefix) {
					fmt.Fprintf(a.out, "%s\t%s\tcontinue\n", candidate, defaultText(account.Name, "Cloudflare account"))
					found = true
				}
			}
			if !found && strings.HasPrefix("/accounts/{account_id}", prefix) {
				fmt.Fprintln(a.out, "/accounts/{account_id}\tCloudflare account ID\tcontinue")
			}
			return nil
		}
	}
	live := a.liveCompletionCandidates(entries, method, prefix)
	renderPrefix := prefix
	liveConcrete := false
	liveLiteral := false
	if live != nil && len(live.Items) > 0 {
		base := strings.TrimSuffix(live.Parent, "/") + "/"
		if strings.HasPrefix(prefix, base) {
			suffix := strings.TrimPrefix(prefix, base)
			if suffix != "" {
				renderPrefix = base
				liveConcrete = !isPlaceholder(suffix)
				liveLiteral = isPlaceholder(suffix)
			}
		}
	}
	rendered := a.renderCatalogPaths(entries, method, renderPrefix, accounts)
	if live != nil && len(live.Items) > 0 {
		rendered = applyLiveCandidates(rendered, live, prefix)
		if liveConcrete {
			filtered := rendered[:0]
			for _, candidate := range rendered {
				if strings.HasPrefix(candidate.Value, prefix) {
					filtered = append(filtered, candidate)
				}
			}
			rendered = filtered
		} else if liveLiteral {
			filtered := rendered[:0]
			for _, candidate := range rendered {
				if candidate.Value != live.Parent && strings.HasPrefix(candidate.Value, strings.TrimSuffix(live.Parent, "/")+"/") {
					filtered = append(filtered, candidate)
				}
			}
			rendered = filtered
		}
	}
	collapsePrefix := prefix
	prefixParts := splitAPIPath(strings.TrimSuffix(prefix, "/"))
	if len(prefixParts) > 0 && isPlaceholder(prefixParts[len(prefixParts)-1]) {
		collapsePrefix = joinAPIPath(prefixParts[:len(prefixParts)-1]) + "/"
	}
	candidates := collapseCompletionPaths(rendered, collapsePrefix)
	for _, candidate := range candidates {
		suffix := ""
		if candidate.Continue {
			suffix = "continue"
		}
		fmt.Fprintf(a.out, "%s\t%s\t%s\n", candidate.Value, candidate.Description, suffix)
	}
	return nil
}

func isAccountBoundary(prefix string) bool {
	if prefix == "/accounts" || prefix == "/accounts/" {
		return true
	}
	if !strings.HasPrefix(prefix, "/accounts/") {
		return false
	}
	rest := strings.TrimPrefix(prefix, "/accounts/")
	if strings.Contains(rest, "/") || rest == "{account_id}" || isHexID(rest) {
		return false
	}
	return true
}

func (a *App) renderCatalogPaths(entries []catalogEntry, method, prefix string, accounts []completionAccount) []completionCandidate {
	var result []completionCandidate
	seen := map[string]bool{}
	selectedAccount := ""
	segments := splitAPIPath(prefix)
	if len(segments) >= 2 && segments[0] == "accounts" && isHexID(segments[1]) {
		selectedAccount = strings.ToLower(segments[1])
	}
	lists := a.configuredCompletionLists(selectedAccount)
	for _, entry := range entries {
		if entry.Method != method {
			continue
		}
		accountOptions := []string{""}
		if strings.Contains(entry.Path, "{account_id}") && len(accounts) > 0 {
			accountOptions = nil
			for _, account := range accounts {
				accountOptions = append(accountOptions, account.ID)
			}
		}
		for _, accountID := range accountOptions {
			path := entry.Path
			if accountID != "" {
				path = strings.ReplaceAll(path, "{account_id}", accountID)
			}
			variants := []string{path}
			if selectedAccount != "" && strings.Contains(path, "{list_id}") && len(lists) > 0 {
				variants = nil
				for _, list := range lists {
					variants = append(variants, strings.ReplaceAll(path, "{list_id}", list.ID))
				}
			}
			for _, variant := range variants {
				rendered, ok := renderTemplateAgainstPrefix(variant, prefix)
				if !ok || seen[rendered] {
					continue
				}
				seen[rendered] = true
				description := entry.Summary
				if strings.HasPrefix(rendered, "/accounts/") {
					parts := splitAPIPath(rendered)
					if len(parts) == 2 {
						for _, acc := range accounts {
							if parts[1] == acc.ID && acc.Name != "" {
								description = acc.Name
							}
						}
					}
					if len(parts) >= 4 && parts[2] == "rules" && parts[3] == "lists" && len(parts) == 5 {
						for _, list := range lists {
							if parts[4] == list.ID {
								description = defaultText(list.Name, "Cloudflare Rules List")
								if list.Kind != "" {
									description += " (" + list.Kind + ")"
								}
							}
						}
					}
				}
				result = append(result, completionCandidate{Value: rendered, Description: description})
			}
		}
	}
	return result
}

func renderTemplateAgainstPrefix(template, prefix string) (string, bool) {
	if prefix == "" {
		return template, true
	}
	ts := splitAPIPath(template)
	ps := splitAPIPath(strings.TrimSuffix(prefix, "/"))
	trailing := strings.HasSuffix(prefix, "/")
	if len(ps) > len(ts) {
		return "", false
	}
	rendered := append([]string(nil), ts...)
	for i := 0; i < len(ps); i++ {
		typed := ps[i]
		expected := ts[i]
		partial := i == len(ps)-1 && !trailing
		if isPlaceholder(expected) {
			if typed == "" {
				continue
			}
			if strings.HasPrefix(typed, "{") {
				if typed != expected && !(partial && strings.HasPrefix(expected, typed)) {
					return "", false
				}
			} else {
				rendered[i] = typed
			}
		} else if isPlaceholder(typed) && isHexID(expected) {
			// A configured account or cached resource may already have replaced
			// the template placeholder. Keep that concrete segment when the
			// shell is still presenting the literal placeholder token.
			continue
		} else if partial {
			if !strings.HasPrefix(expected, typed) {
				return "", false
			}
		} else if typed != expected {
			return "", false
		}
	}
	return joinAPIPath(rendered), true
}

func collapseCompletionPaths(paths []completionCandidate, prefix string) []completionCandidate {
	if len(paths) == 0 {
		return nil
	}
	normalized := strings.TrimSuffix(prefix, "/")
	trailing := strings.HasSuffix(prefix, "/")
	typed := splitAPIPath(normalized)
	if normalized == "" {
		typed = []string{}
	}
	node := false
	if !trailing {
		for _, path := range paths {
			parts := splitAPIPath(path.Value)
			if len(typed) <= len(parts) && len(typed) > 0 && (typed[len(typed)-1] == parts[len(typed)-1] || isPlaceholder(typed[len(typed)-1])) {
				node = true
				break
			}
		}
	}
	target := len(typed)
	if trailing || node {
		target++
	}
	if target < 1 {
		target = 1
	}
	type info struct {
		candidate completionCandidate
		exact     bool
		children  bool
		order     int
	}
	infos := map[string]*info{}
	var order []string
	for _, path := range paths {
		parts := splitAPIPath(path.Value)
		count := target
		if count > len(parts) {
			count = len(parts)
		}
		candidate := joinAPIPath(parts[:count])
		entry := infos[candidate]
		if entry == nil {
			entry = &info{candidate: completionCandidate{Value: candidate, Description: "More endpoints"}, order: len(order)}
			infos[candidate] = entry
			order = append(order, candidate)
		}
		if candidate == path.Value {
			entry.candidate.Description = path.Description
			entry.exact = true
		} else {
			entry.children = true
		}
		parentParts := splitAPIPath(candidate)
		if len(parentParts) > 1 {
			parent := joinAPIPath(parentParts[:len(parentParts)-1])
			if p := infos[parent]; p != nil {
				p.children = true
			}
		}
	}
	var result []completionCandidate
	for _, key := range order {
		item := infos[key]
		item.candidate.Continue = item.children || hasChild(paths, key)
		if item.candidate.Description == "" {
			item.candidate.Description = "Cloudflare API endpoint"
		}
		result = append(result, item.candidate)
	}
	return result
}
func hasChild(paths []completionCandidate, parent string) bool {
	for _, p := range paths {
		if p.Value != parent && strings.HasPrefix(p.Value, strings.TrimSuffix(parent, "/")+"/") {
			return true
		}
	}
	return false
}

type liveSet struct {
	Parent, Placeholder string
	Items               []completionCandidate
}

func (a *App) liveCompletionCandidates(entries []catalogEntry, method, prefix string) *liveSet {
	if completionDisabled(a.env.Get("CF_COMPLETION_LIVE_LOOKUP")) || a.auth.mode == authNone {
		return nil
	}
	trimmed := strings.TrimSuffix(prefix, "/")
	typed := splitAPIPath(trimmed)
	trailing := strings.HasSuffix(prefix, "/")
	var best *catalogEntry
	targetIndex := -1
	modeScore := -1
	getPaths := map[string]catalogEntry{}
	for _, e := range entries {
		if e.Method == http.MethodGet {
			getPaths[e.Path] = e
		}
	}
	for i := range entries {
		e := &entries[i]
		if e.Method != method {
			continue
		}
		ts := splitAPIPath(e.Path)
		index := -1
		score := 0
		if !trailing && len(typed) <= len(ts) && len(typed) > 0 && isPlaceholder(ts[len(typed)-1]) && segmentsBeforeMatch(ts, typed, len(typed)-1) {
			actual := typed[len(typed)-1]
			if !strings.HasPrefix(actual, "{") || strings.HasPrefix(ts[len(typed)-1], actual) {
				index = len(typed) - 1
				score = 300000 + index
			}
		}
		if index < 0 && len(typed) < len(ts) && isPlaceholder(ts[len(typed)]) && segmentsBeforeMatch(ts, typed, len(typed)) {
			index = len(typed)
			score = 200000 + index
		}
		if index < 0 {
			continue
		}
		parentTemplate := joinAPIPath(ts[:index])
		collection, ok := getPaths[parentTemplate]
		if !ok {
			continue
		}
		if score > modeScore {
			copyEntry := collection
			best = &copyEntry
			targetIndex = index
			modeScore = score
		}
	}
	if best == nil {
		return nil
	}
	targetTemplate := ""
	for _, e := range entries {
		if e.Method == method {
			ts := splitAPIPath(e.Path)
			if targetIndex < len(ts) && isPlaceholder(ts[targetIndex]) && segmentsBeforeMatch(ts, typed, minInt(targetIndex, len(typed))) {
				targetTemplate = ts[targetIndex]
				break
			}
		}
	}
	if targetTemplate == "" {
		return nil
	}
	parentParts := splitAPIPath(best.Path)
	renderedParent := append([]string(nil), parentParts...)
	for i := range renderedParent {
		if isPlaceholder(renderedParent[i]) {
			if i >= len(typed) || strings.HasPrefix(typed[i], "{") {
				return nil
			}
			renderedParent[i] = typed[i]
		}
	}
	parent := joinAPIPath(renderedParent)
	endpoint := a.client.base + parent
	if containsString(best.Queries, "per_page") {
		endpoint = appendQuery(endpoint, "per_page", "100")
	}
	ctx, cancel := context.WithTimeout(a.ctx, completionLookupTimeout)
	defer cancel()
	result, err := a.client.request(ctx, http.MethodGet, endpoint, nil, []header{{Name: "Accept", Value: "application/json"}}, nil, 0)
	if err != nil || result.Status < 200 || result.Status >= 300 {
		return nil
	}
	var envelope map[string]any
	if decodeJSON(result.Body, &envelope) != nil {
		return nil
	}
	if success, _ := envelope["success"].(bool); !success {
		return nil
	}
	items, ok := envelope["result"].([]any)
	if !ok {
		return nil
	}
	field := strings.TrimSuffix(strings.TrimPrefix(targetTemplate, "{"), "}")
	live := &liveSet{Parent: parent, Placeholder: targetTemplate}
	for index, raw := range items {
		if index >= 200 {
			break
		}
		id, description := completionResource(raw, field)
		if id == "" || len(id) > 512 {
			continue
		}
		live.Items = append(live.Items, completionCandidate{Value: url.PathEscape(id), Description: description})
	}
	if len(live.Items) == 0 {
		return nil
	}
	return live
}

func segmentsBeforeMatch(template, typed []string, count int) bool {
	if count > len(typed) || count > len(template) {
		return false
	}
	for i := 0; i < count; i++ {
		if isPlaceholder(template[i]) {
			if typed[i] == "" || strings.HasPrefix(typed[i], "{") {
				return false
			}
		} else if template[i] != typed[i] {
			return false
		}
	}
	return true
}
func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
func containsString(values []string, target string) bool {
	for _, v := range values {
		if v == target {
			return true
		}
	}
	return false
}
func completionResource(raw any, field string) (string, string) {
	if item, ok := raw.(map[string]any); ok {
		id := stringValue(item[field])
		if id == "" && strings.HasSuffix(field, "_id") {
			id = stringValue(item["id"])
		}
		if id == "" {
			id = stringValue(item["id"])
		}
		if id == "" {
			id = stringValue(item["name"])
		}
		label := ""
		for _, key := range []string{"name", "title"} {
			if label == "" {
				label = stringValue(item[key])
			}
		}
		if label == "" {
			if host, ok := item["hostname"].(map[string]any); ok {
				label = stringValue(host["url_hostname"])
			} else {
				label = stringValue(item["hostname"])
			}
		}
		for _, key := range []string{"ip", "asn", "value", "email"} {
			if label == "" {
				label = stringValue(item[key])
			}
		}
		if label == "" {
			if redirect, ok := item["redirect"].(map[string]any); ok {
				label = stringValue(redirect["source_url"])
			}
		}
		if label == "" {
			label = "Cloudflare " + strings.ReplaceAll(field, "_", " ")
		}
		kind := stringValue(item["kind"])
		if kind == "" {
			kind = stringValue(item["type"])
		}
		if kind != "" && kind != label {
			label += " (" + kind + ")"
		}
		detail := stringValue(item["comment"])
		if detail == "" {
			detail = stringValue(item["description"])
		}
		if detail != "" && detail != label {
			label += " - " + detail
		}
		return id, cleanTSV(label)
	}
	return stringValue(raw), "Cloudflare " + strings.ReplaceAll(field, "_", " ")
}

func applyLiveCandidates(paths []completionCandidate, live *liveSet, prefix string) []completionCandidate {
	base := strings.TrimSuffix(live.Parent, "/") + "/"
	var result []completionCandidate
	for _, path := range paths {
		if strings.Contains(path.Value, base+live.Placeholder) {
			for _, item := range live.Items {
				candidate := path
				candidate.Value = strings.ReplaceAll(candidate.Value, live.Placeholder, item.Value)
				if candidate.Value == base+item.Value {
					candidate.Description = item.Description
				}
				result = append(result, candidate)
			}
		} else {
			result = append(result, path)
		}
	}
	return result
}
