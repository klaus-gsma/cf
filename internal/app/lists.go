package app

import (
	"bufio"
	"fmt"
	"io"
	"math"
	"net/http"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	maxRulesListItems      = 1000000
	rulesListItemsPerPage  = 500
	maxRulesListPages      = (maxRulesListItems + rulesListItemsPerPage - 1) / rulesListItemsPerPage
	maxRulesListInputBytes = 100 * 1000 * 1000
)

var (
	rulesListNamePattern = regexp.MustCompile(`^[A-Za-z0-9_]{1,50}$`)
	rulesListASNPattern  = regexp.MustCompile(`(?i)^(?:AS)?([0-9]+)$`)
)

type rulesListOptions struct {
	account             string
	jsonOutput          bool
	force               bool
	description         string
	descriptionSet      bool
	comment             string
	commentSet          bool
	file                string
	search              string
	includeRoot         bool
	includeRootSet      bool
	statusCode          string
	statusCodeSet       bool
	includeSubdomains   bool
	subpathMatching     bool
	preserveQueryString bool
	preservePathSuffix  bool
	rest                []string
}

func (a *App) runLists(args []string) error {
	if len(args) == 0 {
		return a.runRulesListList(nil)
	}
	action := args[0]
	rest := args[1:]
	if strings.HasPrefix(action, "--") {
		return a.runRulesListList(args)
	}
	switch action {
	case "list", "ls":
		return a.runRulesListList(rest)
	case "get", "show":
		return a.runRulesListGet(rest)
	case "create", "add":
		return a.runRulesListCreate(rest)
	case "update", "set":
		return a.runRulesListUpdate(rest)
	case "delete", "del", "rm":
		return a.runRulesListDelete(rest)
	case "items", "item":
		return a.runRulesListItems(rest)
	case "status", "operation":
		return a.runRulesListStatus(rest)
	default:
		io.WriteString(a.err, helpText(a.err, "list"))
		return failf("Unknown list command '%s'.", firstOr(args, "<missing>"))
	}
}

func (a *App) runRulesListItems(args []string) error {
	if len(args) == 0 {
		io.WriteString(a.err, helpText(a.err, "list items"))
		return silentExit(1)
	}
	action := args[0]
	rest := args[1:]
	switch action {
	case "list", "ls":
		return a.runRulesListItemsList(rest)
	case "get", "show":
		return a.runRulesListItemsGet(rest)
	case "add", "create":
		return a.runRulesListItemsWrite("add", rest)
	case "replace", "set":
		return a.runRulesListItemsWrite("replace", rest)
	case "delete", "del", "rm":
		return a.runRulesListItemsDelete(rest)
	case "clear":
		return a.runRulesListItemsClear(rest)
	default:
		io.WriteString(a.err, helpText(a.err, "list items"))
		return failf("Unknown list items command '%s'.", firstOr(args, "<missing>"))
	}
}

func parseRulesListOptions(args []string, defaultAccount string) (rulesListOptions, error) {
	options := rulesListOptions{account: defaultAccount, statusCode: "301"}
	next := func(option string) (string, error) {
		if len(args) == 0 {
			return "", failf("%s requires a value.", option)
		}
		value := args[0]
		args = args[1:]
		return value, nil
	}
	for len(args) > 0 {
		arg := args[0]
		args = args[1:]
		switch {
		case arg == "--account" || arg == "--account-id":
			value, err := next(arg)
			if err != nil {
				return options, err
			}
			options.account = value
		case strings.HasPrefix(arg, "--account=") || strings.HasPrefix(arg, "--account-id="):
			options.account = strings.SplitN(arg, "=", 2)[1]
		case arg == "--json":
			options.jsonOutput = true
		case arg == "--force" || arg == "-f" || arg == "--yes" || arg == "-y":
			options.force = true
		case arg == "--description" || arg == "--desc":
			value, err := next(arg)
			if err != nil {
				return options, err
			}
			options.description, options.descriptionSet = value, true
		case strings.HasPrefix(arg, "--description=") || strings.HasPrefix(arg, "--desc="):
			options.description, options.descriptionSet = strings.SplitN(arg, "=", 2)[1], true
		case arg == "--comment":
			value, err := next(arg)
			if err != nil {
				return options, err
			}
			options.comment, options.commentSet = value, true
		case strings.HasPrefix(arg, "--comment="):
			options.comment, options.commentSet = strings.TrimPrefix(arg, "--comment="), true
		case arg == "--file":
			value, err := next(arg)
			if err != nil {
				return options, err
			}
			options.file = value
		case strings.HasPrefix(arg, "--file="):
			options.file = strings.TrimPrefix(arg, "--file=")
		case arg == "--search":
			value, err := next(arg)
			if err != nil {
				return options, err
			}
			options.search = value
		case strings.HasPrefix(arg, "--search="):
			options.search = strings.TrimPrefix(arg, "--search=")
		case arg == "--include-root":
			options.includeRoot, options.includeRootSet = true, true
		case arg == "--status-code":
			value, err := next(arg)
			if err != nil {
				return options, err
			}
			options.statusCode, options.statusCodeSet = value, true
		case strings.HasPrefix(arg, "--status-code="):
			options.statusCode, options.statusCodeSet = strings.TrimPrefix(arg, "--status-code="), true
		case arg == "--include-subdomains":
			options.includeSubdomains = true
		case arg == "--subpath-matching":
			options.subpathMatching = true
		case arg == "--preserve-query-string":
			options.preserveQueryString = true
		case arg == "--preserve-path-suffix":
			options.preservePathSuffix = true
		case arg == "--":
			options.rest = append(options.rest, args...)
			args = nil
		case strings.HasPrefix(arg, "--"):
			return options, failf("Unknown list argument: %s", arg)
		default:
			options.rest = append(options.rest, arg)
		}
	}
	return options, nil
}

func (options rulesListOptions) hasItemOptions() bool {
	return options.commentSet || options.file != "" || options.search != "" ||
		options.includeRootSet || options.statusCodeSet || options.includeSubdomains ||
		options.subpathMatching || options.preserveQueryString || options.preservePathSuffix
}

func (a *App) listUsageError() error {
	io.WriteString(a.out, helpText(a.out, "list"))
	return silentExit(1)
}

func (a *App) selectedRulesListAccount(options rulesListOptions) (accountRef, error) {
	return a.resolveAccount(a.ctx, options.account)
}

func (a *App) fetchRulesLists(accountID string) ([]any, error) {
	envelope, err := a.client.requestJSON(a.ctx, http.MethodGet,
		fmt.Sprintf("%s/accounts/%s/rules/lists", a.client.base, accountID), nil)
	if err != nil {
		return nil, err
	}
	return envelopeResultArray(envelope)
}

func (a *App) resolveRulesList(accountID, ref string) (map[string]any, error) {
	if isHexID(ref) {
		envelope, err := a.client.requestJSON(a.ctx, http.MethodGet,
			fmt.Sprintf("%s/accounts/%s/rules/lists/%s", a.client.base, accountID, ref), nil)
		if err != nil {
			return nil, err
		}
		return envelopeResultMap(envelope)
	}
	lists, err := a.fetchRulesLists(accountID)
	if err != nil {
		return nil, err
	}
	var matches []map[string]any
	for _, raw := range lists {
		list, ok := raw.(map[string]any)
		if ok && stringValue(list["name"]) == ref {
			matches = append(matches, list)
		}
	}
	switch len(matches) {
	case 1:
		return matches[0], nil
	case 0:
		return nil, failf("Could not find Rules List '%s' in the selected account.", ref)
	default:
		return nil, failf("More than one Rules List is named '%s'; pass its ID.", ref)
	}
}

func rulesListSummary(prefix string, list map[string]any) string {
	name := stringValue(list["name"])
	if name == "" {
		name = stringValue(list["id"])
	}
	if name == "" {
		name = "<unnamed>"
	}
	kind := stringValue(list["kind"])
	if kind == "" {
		kind = "unknown"
	}
	id := stringValue(list["id"])
	if id == "" {
		id = "unknown"
	}
	items := stringValue(list["num_items"])
	if items == "" {
		items = "0"
	}
	line := fmt.Sprintf("%s %s (%s)  id=%s  items=%s", prefix, name, kind, id, items)
	if description := stringValue(list["description"]); description != "" {
		line += "  description=" + description
	}
	return line
}

func (a *App) runRulesListList(args []string) error {
	options, err := parseRulesListOptions(args, a.env.Get("CF_ACCOUNT_ID"))
	if err != nil {
		return err
	}
	if len(options.rest) != 0 {
		return a.listUsageError()
	}
	if options.force || options.descriptionSet || options.hasItemOptions() {
		return failf("Unsupported flag(s) for list list.")
	}
	account, err := a.selectedRulesListAccount(options)
	if err != nil {
		return err
	}
	lists, err := a.fetchRulesLists(account.ID)
	if err != nil {
		return err
	}
	if options.jsonOutput {
		return writeJSON(a.out, lists, a.terminal)
	}
	sort.SliceStable(lists, func(i, j int) bool {
		left, _ := lists[i].(map[string]any)
		right, _ := lists[j].(map[string]any)
		leftKey := stringValue(left["name"]) + "\x00" + stringValue(left["id"])
		rightKey := stringValue(right["name"]) + "\x00" + stringValue(right["id"])
		return leftKey < rightKey
	})
	for _, raw := range lists {
		if list, ok := raw.(map[string]any); ok {
			a.println("%s", rulesListSummary("list", list))
		}
	}
	return nil
}

func (a *App) runRulesListGet(args []string) error {
	options, err := parseRulesListOptions(args, a.env.Get("CF_ACCOUNT_ID"))
	if err != nil {
		return err
	}
	if len(options.rest) != 1 {
		return a.listUsageError()
	}
	if options.force || options.descriptionSet || options.hasItemOptions() {
		return failf("Unsupported flag(s) for list get.")
	}
	account, err := a.selectedRulesListAccount(options)
	if err != nil {
		return err
	}
	list, err := a.resolveRulesList(account.ID, options.rest[0])
	if err != nil {
		return err
	}
	if options.jsonOutput {
		return writeJSON(a.out, list, a.terminal)
	}
	a.println("%s", rulesListSummary("list", list))
	return nil
}

func (a *App) runRulesListCreate(args []string) error {
	options, err := parseRulesListOptions(args, a.env.Get("CF_ACCOUNT_ID"))
	if err != nil {
		return err
	}
	if len(options.rest) != 2 {
		return a.listUsageError()
	}
	if options.force {
		return failf("--force is not supported for list create.")
	}
	if options.hasItemOptions() {
		return failf("Unsupported flag(s) for list create.")
	}
	name, kind := options.rest[0], strings.ToLower(options.rest[1])
	if !rulesListNamePattern.MatchString(name) {
		return failf("List names must be 1-50 letters, numbers, or underscores.")
	}
	switch kind {
	case "ip", "hostname", "asn", "redirect":
	default:
		return failf("List kind must be one of: ip, hostname, asn, redirect.")
	}
	if utf8.RuneCountInString(options.description) > 500 {
		return failf("List descriptions are limited to 500 characters.")
	}
	account, err := a.selectedRulesListAccount(options)
	if err != nil {
		return err
	}
	payload := map[string]any{"name": name, "kind": kind}
	if options.description != "" {
		payload["description"] = options.description
	}
	envelope, err := a.client.requestJSON(a.ctx, http.MethodPost,
		fmt.Sprintf("%s/accounts/%s/rules/lists", a.client.base, account.ID), payload)
	if err != nil {
		return err
	}
	result, err := envelopeResultMap(envelope)
	if err != nil {
		return err
	}
	if options.jsonOutput {
		return writeJSON(a.out, result, a.terminal)
	}
	a.println("%s", rulesListSummary("created", result))
	return nil
}

func (a *App) runRulesListUpdate(args []string) error {
	options, err := parseRulesListOptions(args, a.env.Get("CF_ACCOUNT_ID"))
	if err != nil {
		return err
	}
	if len(options.rest) != 1 {
		return a.listUsageError()
	}
	if !options.descriptionSet {
		return failf("list update requires --description.")
	}
	if options.force {
		return failf("--force is not supported for list update.")
	}
	if options.hasItemOptions() {
		return failf("Unsupported flag(s) for list update.")
	}
	if utf8.RuneCountInString(options.description) > 500 {
		return failf("List descriptions are limited to 500 characters.")
	}
	account, err := a.selectedRulesListAccount(options)
	if err != nil {
		return err
	}
	existing, err := a.resolveRulesList(account.ID, options.rest[0])
	if err != nil {
		return err
	}
	envelope, err := a.client.requestJSON(a.ctx, http.MethodPut,
		fmt.Sprintf("%s/accounts/%s/rules/lists/%s", a.client.base, account.ID, stringValue(existing["id"])),
		map[string]any{"description": options.description})
	if err != nil {
		return err
	}
	result, err := envelopeResultMap(envelope)
	if err != nil {
		return err
	}
	if options.jsonOutput {
		return writeJSON(a.out, result, a.terminal)
	}
	a.println("%s", rulesListSummary("updated", result))
	return nil
}

func (a *App) runRulesListDelete(args []string) error {
	options, err := parseRulesListOptions(args, a.env.Get("CF_ACCOUNT_ID"))
	if err != nil {
		return err
	}
	if len(options.rest) != 1 {
		return a.listUsageError()
	}
	if options.descriptionSet {
		return failf("--description is not supported for list delete.")
	}
	if options.hasItemOptions() {
		return failf("Unsupported flag(s) for list delete.")
	}
	account, err := a.selectedRulesListAccount(options)
	if err != nil {
		return err
	}
	existing, err := a.resolveRulesList(account.ID, options.rest[0])
	if err != nil {
		return err
	}
	listID := stringValue(existing["id"])
	listName := stringValue(existing["name"])
	if listName == "" {
		listName = listID
	}
	if !options.force {
		fmt.Fprintln(a.err, rulesListSummary("delete", existing))
		confirmed, err := a.confirmRulesList(fmt.Sprintf("Permanently delete Rules List '%s'?", listName))
		if err != nil {
			return err
		}
		if !confirmed {
			return silentExit(1)
		}
	}
	envelope, err := a.client.requestJSON(a.ctx, http.MethodDelete,
		fmt.Sprintf("%s/accounts/%s/rules/lists/%s", a.client.base, account.ID, listID), map[string]any{})
	if err != nil {
		return err
	}
	if options.jsonOutput {
		return writeJSON(a.out, envelopeResult(envelope), a.terminal)
	}
	a.println("Deleted list %s  id=%s", listName, listID)
	return nil
}

func (a *App) confirmRulesList(prompt string) (bool, error) {
	fmt.Fprintf(a.err, "%s [y/N] ", prompt)
	answer, err := bufio.NewReader(a.in).ReadString('\n')
	if err != nil {
		fmt.Fprintln(a.err)
		return false, failf("Confirmation input is unavailable; rerun with --force for non-interactive use.")
	}
	answer = strings.TrimSuffix(strings.TrimSuffix(answer, "\n"), "\r")
	switch answer {
	case "y", "Y", "yes", "Yes", "YES":
		return true, nil
	default:
		fmt.Fprintln(a.err, "Cancelled.")
		return false, nil
	}
}

func (a *App) walkRulesListItems(accountID, listID, search string, visit func(any) error) error {
	cursor := ""
	seenCursors := make(map[string]struct{})
	total := 0
	for page := 1; ; page++ {
		if page > maxRulesListPages {
			return failf("Rules List item pagination exceeded %d pages.", maxRulesListPages)
		}
		endpoint := fmt.Sprintf("%s/accounts/%s/rules/lists/%s/items?per_page=%d", a.client.base, accountID, listID, rulesListItemsPerPage)
		if search != "" {
			endpoint = appendQuery(endpoint, "search", search)
		}
		if cursor != "" {
			endpoint = appendQuery(endpoint, "cursor", cursor)
		}
		envelope, err := a.client.requestJSON(a.ctx, http.MethodGet, endpoint, nil)
		if err != nil {
			return err
		}
		pageItems, err := envelopeResultArray(envelope)
		if err != nil {
			return err
		}
		if len(pageItems) > rulesListItemsPerPage {
			return failf("Cloudflare returned more than the requested %d Rules List items in one page.", rulesListItemsPerPage)
		}
		if total > maxRulesListItems-len(pageItems) {
			return failf("Rules List output exceeds Cloudflare's documented maximum of %d supported list items.", maxRulesListItems)
		}
		total += len(pageItems)
		for _, item := range pageItems {
			if err := visit(item); err != nil {
				return err
			}
		}
		cursor = rulesListCursor(envelope)
		if cursor == "" {
			break
		}
		if _, duplicate := seenCursors[cursor]; duplicate {
			return failf("Cloudflare repeated a Rules List pagination cursor; output was not published.")
		}
		seenCursors[cursor] = struct{}{}
	}
	return nil
}

func rulesListCursor(envelope map[string]any) string {
	info, _ := envelope["result_info"].(map[string]any)
	if info == nil {
		return ""
	}
	cursors, _ := info["cursors"].(map[string]any)
	if cursors == nil {
		return ""
	}
	return stringValue(cursors["after"])
}

func (a *App) runRulesListItemsList(args []string) error {
	options, err := parseRulesListOptions(args, a.env.Get("CF_ACCOUNT_ID"))
	if err != nil {
		return err
	}
	if len(options.rest) != 1 {
		return a.listUsageError()
	}
	if options.force || options.descriptionSet || options.commentSet || options.file != "" ||
		options.includeRootSet || options.statusCodeSet || options.includeSubdomains ||
		options.subpathMatching || options.preserveQueryString || options.preservePathSuffix {
		return failf("Unsupported flag(s) for list items list.")
	}
	account, err := a.selectedRulesListAccount(options)
	if err != nil {
		return err
	}
	list, err := a.resolveRulesList(account.ID, options.rest[0])
	if err != nil {
		return err
	}
	return a.writeRulesListItems(account.ID, stringValue(list["id"]), options.search, options.jsonOutput)
}

func (a *App) writeRulesListItems(accountID, listID, search string, jsonOutput bool) error {
	spool, err := os.CreateTemp("", "cf-rules-list-items-*")
	if err != nil {
		return fmt.Errorf("create Rules List output spool: %w", err)
	}
	spoolPath := spool.Name()
	defer func() {
		_ = spool.Close()
		_ = os.Remove(spoolPath)
	}()
	if err := spool.Chmod(0o600); err != nil {
		return fmt.Errorf("secure Rules List output spool: %w", err)
	}
	buffered := bufio.NewWriter(spool)
	first := true
	if jsonOutput {
		if _, err := io.WriteString(buffered, "["); err != nil {
			return err
		}
	}
	err = a.walkRulesListItems(accountID, listID, search, func(raw any) error {
		if !jsonOutput {
			if item, ok := raw.(map[string]any); ok {
				_, err := fmt.Fprintln(buffered, rulesListItemLine(item))
				return err
			}
			return nil
		}
		if !first {
			if _, err := io.WriteString(buffered, ","); err != nil {
				return err
			}
		}
		if a.terminal {
			data := strings.TrimSuffix(string(indentedJSON(raw)), "\n")
			data = "  " + strings.ReplaceAll(data, "\n", "\n  ")
			if _, err := io.WriteString(buffered, "\n"+data); err != nil {
				return err
			}
		} else if _, err := buffered.Write(compactJSON(raw)); err != nil {
			return err
		}
		first = false
		return nil
	})
	if err != nil {
		return err
	}
	if jsonOutput {
		closing := "]\n"
		if a.terminal && !first {
			closing = "\n]\n"
		}
		if _, err := io.WriteString(buffered, closing); err != nil {
			return err
		}
	}
	if err := buffered.Flush(); err != nil {
		return err
	}
	if err := spool.Sync(); err != nil {
		return err
	}
	if err := spool.Close(); err != nil {
		return err
	}
	ready, err := os.Open(spoolPath)
	if err != nil {
		return err
	}
	defer ready.Close()
	_, err = io.Copy(a.out, ready)
	return err
}

func (a *App) runRulesListItemsGet(args []string) error {
	options, err := parseRulesListOptions(args, a.env.Get("CF_ACCOUNT_ID"))
	if err != nil {
		return err
	}
	if len(options.rest) != 2 {
		return a.listUsageError()
	}
	if options.force || options.descriptionSet || options.hasItemOptions() {
		return failf("Unsupported flag(s) for list items get.")
	}
	if !isHexID(options.rest[1]) {
		return failf("List item IDs must be 32 hexadecimal characters.")
	}
	account, err := a.selectedRulesListAccount(options)
	if err != nil {
		return err
	}
	list, err := a.resolveRulesList(account.ID, options.rest[0])
	if err != nil {
		return err
	}
	envelope, err := a.client.requestJSON(a.ctx, http.MethodGet,
		fmt.Sprintf("%s/accounts/%s/rules/lists/%s/items/%s", a.client.base, account.ID, stringValue(list["id"]), options.rest[1]), nil)
	if err != nil {
		return err
	}
	item, err := envelopeResultMap(envelope)
	if err != nil {
		return err
	}
	if options.jsonOutput {
		return writeJSON(a.out, item, a.terminal)
	}
	a.println("%s", rulesListItemLine(item))
	return nil
}

func rulesListItemLine(item map[string]any) string {
	value := "<unknown item>"
	if ip, ok := item["ip"].(string); ok {
		value = ip
	} else if hostname, ok := item["hostname"].(map[string]any); ok && stringValue(hostname["url_hostname"]) != "" {
		value = stringValue(hostname["url_hostname"])
		if excluded, exists := hostname["exclude_exact_hostname"].(bool); exists && !excluded {
			value += " (includes root)"
		}
	} else if asn, exists := item["asn"]; exists && asn != nil {
		value = "AS" + stringValue(asn)
	} else if redirect, ok := item["redirect"].(map[string]any); ok && stringValue(redirect["source_url"]) != "" {
		status := stringValue(redirect["status_code"])
		if status == "" {
			status = "301"
		}
		value = fmt.Sprintf("%s -> %s (%s)", stringValue(redirect["source_url"]), stringValue(redirect["target_url"]), status)
	}
	id := stringValue(item["id"])
	if id == "" {
		id = "unknown"
	}
	line := value + "  id=" + id
	if comment := stringValue(item["comment"]); comment != "" {
		line += "  comment=" + comment
	}
	return line
}

func (a *App) runRulesListItemsWrite(mode string, args []string) error {
	options, err := parseRulesListOptions(args, a.env.Get("CF_ACCOUNT_ID"))
	if err != nil {
		return err
	}
	if len(options.rest) < 1 {
		return a.listUsageError()
	}
	if options.descriptionSet || options.search != "" {
		return failf("Unsupported flag(s) for list items %s.", mode)
	}
	if mode == "add" && options.force {
		return failf("--force is not supported for list items add.")
	}
	account, err := a.selectedRulesListAccount(options)
	if err != nil {
		return err
	}
	list, err := a.resolveRulesList(account.ID, options.rest[0])
	if err != nil {
		return err
	}
	kind := stringValue(list["kind"])
	if kind == "" {
		return failf("Cloudflare did not return the Rules List kind.")
	}
	payload, err := a.prepareRulesListItems(kind, options, options.rest[1:])
	if err != nil {
		return err
	}
	if mode == "add" && len(payload) == 0 {
		return failf("list items add requires at least one item.")
	}
	listName := stringValue(list["name"])
	if listName == "" {
		listName = stringValue(list["id"])
	}
	if mode == "replace" && !options.force {
		existing := stringValue(list["num_items"])
		if existing == "" {
			existing = "0"
		}
		confirmed, err := a.confirmRulesList(fmt.Sprintf("Replace all %s item(s) in '%s' with %d item(s)?", existing, listName, len(payload)))
		if err != nil {
			return err
		}
		if !confirmed {
			return silentExit(1)
		}
	}
	method, action := http.MethodPost, "addition"
	if mode == "replace" {
		method, action = http.MethodPut, "replacement"
	}
	envelope, err := a.client.requestJSON(a.ctx, method,
		fmt.Sprintf("%s/accounts/%s/rules/lists/%s/items", a.client.base, account.ID, stringValue(list["id"])), payload)
	if err != nil {
		return err
	}
	return a.emitRulesListOperation(action, len(payload), envelope, options.jsonOutput)
}

func (a *App) prepareRulesListItems(kind string, options rulesListOptions, values []string) ([]any, error) {
	if options.file != "" {
		if len(values) != 0 {
			return nil, failf("Do not combine --file with positional item values.")
		}
		if options.commentSet || options.includeRootSet || options.statusCodeSet || options.includeSubdomains ||
			options.subpathMatching || options.preserveQueryString || options.preservePathSuffix {
			return nil, failf("Put item options directly in the JSON when using --file.")
		}
		payload, err := a.readRulesListItems(kind, options.file)
		if err != nil {
			return nil, err
		}
		if !validateRulesListItems(kind, payload) {
			return nil, failf("Item JSON does not match the '%s' Rules List schema.", kind)
		}
		if err := validateRulesListPayloadBounds(payload); err != nil {
			return nil, err
		}
		return payload, nil
	}
	if kind != "hostname" && options.includeRootSet {
		return nil, failf("--include-root is supported only for hostname lists.")
	}
	if kind != "redirect" && (options.statusCodeSet || options.includeSubdomains || options.subpathMatching || options.preserveQueryString || options.preservePathSuffix) {
		return nil, failf("Redirect options are supported only for redirect lists.")
	}
	payload, err := buildRulesListItems(kind, options, values)
	if err != nil {
		return nil, err
	}
	if !validateRulesListItems(kind, payload) {
		return nil, failf("Item JSON does not match the '%s' Rules List schema.", kind)
	}
	if err := validateRulesListPayloadBounds(payload); err != nil {
		return nil, err
	}
	return payload, nil
}

func (a *App) readRulesListItems(kind, path string) ([]any, error) {
	var reader io.Reader
	var closeReader io.Closer
	if path == "-" {
		reader = a.in
	} else {
		file, err := os.Open(path)
		if err != nil {
			return nil, failf("List item file not found: %s", path)
		}
		info, err := file.Stat()
		if err != nil || !info.Mode().IsRegular() {
			file.Close()
			return nil, failf("List item file must be a regular file: %s", path)
		}
		reader, closeReader = file, file
	}
	if closeReader != nil {
		defer closeReader.Close()
	}
	data, err := io.ReadAll(io.LimitReader(reader, maxRulesListInputBytes+1))
	if err != nil {
		if path == "-" {
			return nil, failf("Standard input must contain valid JSON.")
		}
		return nil, failf("Unable to read List item file: %s", path)
	}
	if len(data) > maxRulesListInputBytes {
		if path == "-" {
			return nil, failf("Standard input exceeds the %d MB Rules List JSON limit.", maxRulesListInputBytes/(1000*1000))
		}
		return nil, failf("List item file exceeds the %d MB Rules List JSON limit: %s", maxRulesListInputBytes/(1000*1000), path)
	}
	value, err := decodeAny(data)
	if err != nil {
		if path == "-" {
			return nil, failf("Standard input must contain valid JSON.")
		}
		return nil, failf("List item file must contain valid JSON: %s", path)
	}
	payload, ok := value.([]any)
	if !ok {
		return nil, failf("Item JSON does not match the '%s' Rules List schema.", kind)
	}
	return payload, nil
}

func validateRulesListPayloadBounds(payload []any) error {
	if len(payload) > maxRulesListItems {
		return failf("Rules List payload exceeds Cloudflare's documented maximum of %d supported list items.", maxRulesListItems)
	}
	if len(compactJSON(payload)) > maxRulesListInputBytes {
		return failf("Rules List payload exceeds the %d MB request safety limit.", maxRulesListInputBytes/(1000*1000))
	}
	return nil
}

func buildRulesListItems(kind string, options rulesListOptions, values []string) ([]any, error) {
	withComment := func(item map[string]any) map[string]any {
		if options.comment != "" {
			item["comment"] = options.comment
		}
		return item
	}
	payload := []any{}
	switch kind {
	case "ip":
		if len(values) == 0 {
			return nil, failf("Pass at least one IP address or CIDR.")
		}
		for _, value := range values {
			if value == "" {
				return nil, failf("IP list items cannot be empty.")
			}
			payload = append(payload, withComment(map[string]any{"ip": value}))
		}
	case "hostname":
		if len(values) == 0 {
			return nil, failf("Pass at least one hostname.")
		}
		for _, value := range values {
			if value == "" {
				return nil, failf("Hostname list items cannot be empty.")
			}
			hostname := map[string]any{"url_hostname": value}
			if options.includeRoot {
				hostname["exclude_exact_hostname"] = false
			}
			payload = append(payload, withComment(map[string]any{"hostname": hostname}))
		}
	case "asn":
		if len(values) == 0 {
			return nil, failf("Pass at least one ASN.")
		}
		for _, value := range values {
			match := rulesListASNPattern.FindStringSubmatch(value)
			if match == nil {
				return nil, failf("Invalid ASN '%s'; use a number such as 13335 or AS13335.", value)
			}
			number, err := strconv.ParseUint(match[1], 10, 32)
			if err != nil {
				return nil, failf("ASN '%s' exceeds the unsigned 32-bit range.", value)
			}
			payload = append(payload, withComment(map[string]any{"asn": number}))
		}
	case "redirect":
		if len(values) == 0 || len(values)%2 != 0 {
			return nil, failf("Redirect items require SOURCE_URL TARGET_URL pairs.")
		}
		switch options.statusCode {
		case "301", "302", "307", "308":
		default:
			return nil, failf("--status-code must be 301, 302, 307, or 308.")
		}
		status, _ := strconv.Atoi(options.statusCode)
		for index := 0; index < len(values); index += 2 {
			source, target := values[index], values[index+1]
			if source == "" || target == "" {
				return nil, failf("Redirect URLs cannot be empty.")
			}
			redirect := map[string]any{
				"source_url": source, "target_url": target, "status_code": status,
				"include_subdomains": options.includeSubdomains, "subpath_matching": options.subpathMatching,
				"preserve_query_string": options.preserveQueryString, "preserve_path_suffix": options.preservePathSuffix,
			}
			payload = append(payload, withComment(map[string]any{"redirect": redirect}))
		}
	default:
		return nil, failf("Unsupported Rules List kind: %s", kind)
	}
	return payload, nil
}

func validateRulesListItems(kind string, payload []any) bool {
	for _, raw := range payload {
		item, ok := raw.(map[string]any)
		if !ok {
			return false
		}
		if comment, exists := item["comment"]; exists && comment != nil {
			if _, ok := comment.(string); !ok {
				return false
			}
		}
		switch kind {
		case "ip":
			value, ok := item["ip"].(string)
			if !ok || value == "" {
				return false
			}
		case "hostname":
			hostname, ok := item["hostname"].(map[string]any)
			if !ok {
				return false
			}
			value, ok := hostname["url_hostname"].(string)
			if !ok || value == "" {
				return false
			}
		case "asn":
			value, ok := parseJSONNumber(item["asn"])
			if !ok || math.Trunc(value) != value || value < 0 || value > 4294967295 {
				return false
			}
		case "redirect":
			redirect, ok := item["redirect"].(map[string]any)
			if !ok {
				return false
			}
			source, sourceOK := redirect["source_url"].(string)
			target, targetOK := redirect["target_url"].(string)
			if !sourceOK || !targetOK || source == "" || target == "" {
				return false
			}
		default:
			return false
		}
	}
	return true
}

func (a *App) runRulesListItemsDelete(args []string) error {
	options, err := parseRulesListOptions(args, a.env.Get("CF_ACCOUNT_ID"))
	if err != nil {
		return err
	}
	if len(options.rest) < 2 {
		return a.listUsageError()
	}
	if options.descriptionSet {
		return failf("--description is not supported for list items delete.")
	}
	if options.hasItemOptions() {
		return failf("Unsupported flag(s) for list items delete.")
	}
	for _, itemID := range options.rest[1:] {
		if !isHexID(itemID) {
			return failf("List item IDs must be 32 hexadecimal characters: %s", itemID)
		}
	}
	account, err := a.selectedRulesListAccount(options)
	if err != nil {
		return err
	}
	list, err := a.resolveRulesList(account.ID, options.rest[0])
	if err != nil {
		return err
	}
	listName := stringValue(list["name"])
	if listName == "" {
		listName = stringValue(list["id"])
	}
	count := len(options.rest) - 1
	if !options.force {
		confirmed, err := a.confirmRulesList(fmt.Sprintf("Delete %d item(s) from '%s'?", count, listName))
		if err != nil {
			return err
		}
		if !confirmed {
			return silentExit(1)
		}
	}
	items := make([]any, 0, count)
	for _, itemID := range options.rest[1:] {
		items = append(items, map[string]any{"id": itemID})
	}
	envelope, err := a.client.requestJSON(a.ctx, http.MethodDelete,
		fmt.Sprintf("%s/accounts/%s/rules/lists/%s/items", a.client.base, account.ID, stringValue(list["id"])),
		map[string]any{"items": items})
	if err != nil {
		return err
	}
	return a.emitRulesListOperation("deletion", count, envelope, options.jsonOutput)
}

func (a *App) runRulesListItemsClear(args []string) error {
	options, err := parseRulesListOptions(args, a.env.Get("CF_ACCOUNT_ID"))
	if err != nil {
		return err
	}
	if len(options.rest) != 1 {
		return a.listUsageError()
	}
	if options.descriptionSet {
		return failf("--description is not supported for list items clear.")
	}
	if options.hasItemOptions() {
		return failf("Unsupported flag(s) for list items clear.")
	}
	account, err := a.selectedRulesListAccount(options)
	if err != nil {
		return err
	}
	list, err := a.resolveRulesList(account.ID, options.rest[0])
	if err != nil {
		return err
	}
	listName := stringValue(list["name"])
	if listName == "" {
		listName = stringValue(list["id"])
	}
	existing := stringValue(list["num_items"])
	if existing == "" {
		existing = "0"
	}
	if !options.force {
		confirmed, err := a.confirmRulesList(fmt.Sprintf("Delete all %s item(s) from '%s'?", existing, listName))
		if err != nil {
			return err
		}
		if !confirmed {
			return silentExit(1)
		}
	}
	envelope, err := a.client.requestJSON(a.ctx, http.MethodPut,
		fmt.Sprintf("%s/accounts/%s/rules/lists/%s/items", a.client.base, account.ID, stringValue(list["id"])), []any{})
	if err != nil {
		return err
	}
	count, _ := strconv.Atoi(existing)
	return a.emitRulesListOperation("clear", count, envelope, options.jsonOutput)
}

func (a *App) emitRulesListOperation(action string, count int, envelope map[string]any, jsonOutput bool) error {
	result := envelopeResult(envelope)
	if jsonOutput {
		return writeJSON(a.out, result, a.terminal)
	}
	operation, ok := result.(map[string]any)
	if !ok || stringValue(operation["operation_id"]) == "" {
		return failf("Cloudflare did not return a bulk operation ID.")
	}
	a.println("Queued %s for %d item(s). operation=%s", action, count, stringValue(operation["operation_id"]))
	return nil
}

func (a *App) runRulesListStatus(args []string) error {
	options, err := parseRulesListOptions(args, a.env.Get("CF_ACCOUNT_ID"))
	if err != nil {
		return err
	}
	if len(options.rest) != 1 {
		return a.listUsageError()
	}
	if options.force || options.descriptionSet || options.hasItemOptions() {
		return failf("Unsupported flag(s) for list status.")
	}
	operationID := options.rest[0]
	if !isHexID(operationID) {
		return failf("Bulk operation IDs must be 32 hexadecimal characters.")
	}
	account, err := a.selectedRulesListAccount(options)
	if err != nil {
		return err
	}
	envelope, err := a.client.requestJSON(a.ctx, http.MethodGet,
		fmt.Sprintf("%s/accounts/%s/rules/lists/bulk_operations/%s", a.client.base, account.ID, operationID), nil)
	if err != nil {
		return err
	}
	operation, err := envelopeResultMap(envelope)
	if err != nil {
		return err
	}
	if options.jsonOutput {
		return writeJSON(a.out, operation, a.terminal)
	}
	id := stringValue(operation["id"])
	if id == "" {
		id = "unknown"
	}
	status := stringValue(operation["status"])
	if status == "" {
		status = "unknown"
	}
	line := fmt.Sprintf("operation %s  status=%s", id, status)
	if completed, exists := operation["completed"]; exists && completed != nil {
		line += "  completed=" + stringValue(completed)
	}
	if operationError := stringValue(operation["error"]); operationError != "" {
		line += "  error=" + operationError
	}
	a.println("%s", line)
	return nil
}
