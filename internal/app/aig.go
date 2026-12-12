package app

import (
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Largest safe integer for JSON consumers using IEEE 754 doubles.
const aigMaxSafeInteger = 1<<53 - 1

var aigIDPattern = regexp.MustCompile(`^[a-z0-9_]+(?:-[a-z0-9_]+)*$`)

type aigOptions struct {
	account    string
	jsonOutput bool
	yes        bool
	values     map[string]string
	args       []string
}

func parseAIGOptions(args []string, valueFlags, confirmationFlags string) (aigOptions, error) {
	o := aigOptions{values: make(map[string]string)}
	allowed := " " + valueFlags + " "
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			o.args = append(o.args, args[i+1:]...)
			break
		}
		if !strings.HasPrefix(arg, "-") {
			o.args = append(o.args, arg)
			continue
		}
		if arg == "--json" {
			o.jsonOutput = true
			continue
		}
		if strings.Contains(" "+confirmationFlags+" ", " "+arg+" ") {
			o.yes = true
			continue
		}
		name, value, hasValue := strings.Cut(arg, "=")
		if name == "--account-id" {
			name = "--account"
		}
		if name != "--account" && !strings.Contains(allowed, " "+name+" ") {
			return o, failf("Unknown aig option: %s", arg)
		}
		if !hasValue {
			if i+1 >= len(args) || strings.HasPrefix(args[i+1], "--") {
				return o, failf("%s requires a value.", name)
			}
			i++
			value = args[i]
		}
		if strings.TrimSpace(value) == "" {
			return o, failf("%s requires a non-empty value.", name)
		}
		if _, exists := o.values[name]; exists {
			return o, failf("%s was specified more than once.", name)
		}
		o.values[name] = value
		if name == "--account" {
			o.account = value
		}
	}
	return o, nil
}

func (a *App) runAIG(args []string) error {
	if len(args) == 0 {
		_, err := io.WriteString(a.out, aigUsageText)
		return err
	}
	action, rest := args[0], args[1:]
	if action == "billing" {
		if len(rest) == 0 || strings.HasPrefix(rest[0], "--") {
			action = "balance"
		} else {
			action, rest = rest[0], rest[1:]
		}
		if !isAIGBillingAction(action) {
			return failf("Unknown aig billing command '%s'. See %s aig --help.", action, helpCommandName)
		}
	}
	switch action {
	case "list", "ls", "get", "show", "create", "add", "update", "set", "delete", "del", "rm", "url":
		return a.runAIGGateway(action, rest)
	case "topup":
		return a.runAIGTopup(rest)
	default:
		if isAIGBillingAction(action) {
			return a.runAIGBilling(action, rest)
		}
		return failf("Unknown aig command '%s'. See %s aig --help.", action, helpCommandName)
	}
}

func isAIGBillingAction(action string) bool {
	switch action {
	case "balance", "credits", "topup", "topup-status", "topup-limits", "invoices", "invoice-preview", "usage", "auto-topup":
		return true
	}
	return false
}

func (a *App) aigAccountURL(account string) (string, accountRef, error) {
	ref, err := a.resolveAccount(a.ctx, account)
	if err != nil {
		return "", ref, err
	}
	return a.client.base + "/accounts/" + url.PathEscape(ref.ID) + "/ai-gateway", ref, nil
}

func (a *App) runAIGTopup(args []string) error {
	// Accept the historical payment flags while checkout takes place in the dashboard.
	o, err := parseAIGOptions(args, "--payment-method", "--yes -y")
	if err != nil {
		return err
	}
	if len(o.args) != 0 {
		return failf("Run %s aig topup without positional arguments. Enter the amount on the AI Gateway credits page.", helpCommandName)
	}
	account, err := a.resolveAccount(a.ctx, o.account)
	if err != nil {
		return err
	}
	if !isHexID(account.ID) {
		return failf("Cloudflare returned an invalid account ID for the AI Gateway dashboard.")
	}
	target := aigDashboardURL(account.ID) + "/credits"
	const steps = "Select Top-up credits.\nEnter the amount, review the payment method and 5% fee, then select Confirm and pay."
	if err := a.openDashboard(target); err != nil {
		return failf("%v\n%s", err, steps)
	}
	// An opened browser does not confirm a purchase. Preserve the exit status for scripts.
	return plainExitf(1, "Opened %s\n%s", target, steps)
}

func (a *App) runAIGBilling(action string, args []string) error {
	flags := ""
	switch action {
	case "invoices":
		flags = "--type"
	case "usage":
		flags = "--group --start --end"
	}
	o, err := parseAIGOptions(args, flags, "")
	if err != nil {
		return err
	}
	method, path := http.MethodGet, ""
	var body any
	query := url.Values{}
	expected := 0
	if action == "topup-status" {
		expected = 1
	}
	if len(o.args) != expected {
		return failf("aig %s requires %d positional argument(s). See %s aig --help.", action, expected, helpCommandName)
	}
	switch action {
	case "balance", "credits":
		path = "/credit-balance"
	case "topup-status":
		if strings.TrimSpace(o.args[0]) == "" {
			return failf("aig topup-status requires a non-empty payment intent ID.")
		}
		method, path = http.MethodPost, "/topup/status"
		body = map[string]any{"payment_intent_id": o.args[0]}
	case "topup-limits":
		path = "/topup/limits"
	case "auto-topup":
		path = "/topup/config"
	case "invoices":
		path = "/invoice-history"
		kind := o.values["--type"]
		if kind == "" {
			kind = "all"
		}
		if kind != "all" && kind != "auto" && kind != "manual" {
			return failf("--type must be all, auto, or manual.")
		}
		query.Set("type", kind)
	case "invoice-preview":
		path = "/invoice-preview"
	case "usage":
		path = "/usage-history"
		group := o.values["--group"]
		if group == "" {
			group = "day"
		}
		if group != "day" && group != "hour" {
			return failf("--group must be day or hour.")
		}
		query.Set("value_grouping_window", group)
		times := make(map[string]int64)
		for _, name := range []string{"start", "end"} {
			if value := o.values["--"+name]; value != "" {
				millis, err := parseAIGTime(value)
				if err != nil {
					return err
				}
				times[name] = millis
				query.Set(name+"_time", strconv.FormatInt(millis, 10))
			}
		}
		if len(times) == 0 {
			end := a.now()
			query.Set("start_time", strconv.FormatInt(end.Add(-7*24*time.Hour).UnixMilli(), 10))
			query.Set("end_time", strconv.FormatInt(end.UnixMilli(), 10))
		}
		if start, ok := times["start"]; ok {
			if end, ok := times["end"]; ok && end <= start {
				return failf("--end must be after --start.")
			}
		}
	}
	base, account, err := a.aigAccountURL(o.account)
	if err != nil {
		return err
	}
	endpoint := base + "/billing" + path
	if len(query) > 0 {
		endpoint += "?" + query.Encode()
	}
	envelope, err := a.client.requestJSON(a.ctx, method, endpoint, body)
	if err != nil {
		return err
	}
	result, err := envelopeResultMap(envelope)
	if err != nil {
		return err
	}
	if action == "auto-topup" && !o.jsonOutput {
		fmt.Fprintf(a.err, "Change auto-top-up in the Cloudflare dashboard: %s (API-token changes are not supported).\n", aigDashboardURL(account.ID))
	}
	return writeJSON(a.out, result, a.terminal)
}

func aigDashboardURL(accountID string) string {
	return cloudflareDashboardBase + "/" + url.PathEscape(accountID) + "/ai/ai-gateway"
}

func parseAIGTime(value string) (int64, error) {
	if millis, err := strconv.ParseInt(value, 10, 64); err == nil && millis >= 0 && millis <= aigMaxSafeInteger {
		return millis, nil
	}
	if parsed, err := time.Parse(time.RFC3339, value); err == nil && parsed.UnixMilli() >= 0 {
		return parsed.UnixMilli(), nil
	}
	return 0, failf("Invalid time %q; use RFC3339 or non-negative Unix milliseconds.", value)
}

func (a *App) runAIGGateway(action string, args []string) error {
	switch action {
	case "ls":
		action = "list"
	case "show":
		action = "get"
	case "add":
		action = "create"
	case "set":
		action = "update"
	case "del", "rm":
		action = "delete"
	}
	flags := ""
	confirmationFlags := ""
	if action == "list" {
		flags = "--search --page --per-page"
	} else if action == "delete" {
		confirmationFlags = "--yes --force -f -y"
	}
	o, err := parseAIGOptions(args, flags, confirmationFlags)
	if err != nil {
		return err
	}
	wanted := 1
	if action == "list" {
		wanted = 0
	} else if action == "url" {
		wanted = 2
	}
	if action == "create" || action == "update" {
		if len(o.args) < 1 {
			return failf("aig %s requires a gateway ID.", action)
		}
		if action == "update" && len(o.args) < 2 {
			return failf("aig update requires at least one field=value assignment.")
		}
	} else if len(o.args) != wanted {
		return failf("aig %s requires %d positional argument(s).", action, wanted)
	}
	id := ""
	if action != "list" {
		id = o.args[0]
		if len(id) > 64 || !aigIDPattern.MatchString(id) {
			return failf("Invalid gateway ID %q; use 1-64 lowercase letters, digits, or underscores, separated by single hyphens.", id)
		}
	}
	query := url.Values{}
	if action == "list" {
		for _, option := range []struct {
			flag, parameter       string
			defaultValue, maximum int64
		}{{"--page", "page", 1, 1<<31 - 1}, {"--per-page", "per_page", 20, 100}} {
			number := option.defaultValue
			if raw := o.values[option.flag]; raw != "" {
				number, err = strconv.ParseInt(raw, 10, 64)
				if err != nil || number < 1 || number > option.maximum {
					return failf("%s must be an integer between 1 and %d.", option.flag, option.maximum)
				}
			}
			query.Set(option.parameter, strconv.FormatInt(number, 10))
		}
		if search := o.values["--search"]; search != "" {
			query.Set("search", search)
		}
	}
	var updates map[string]any
	if action == "create" || action == "update" {
		updates, err = parseAIGSettings(o.args[1:], action == "create")
		if err != nil {
			return err
		}
	}
	if action == "url" && (strings.TrimSpace(o.args[1]) == "" || o.args[1] == "." || o.args[1] == "..") {
		return failf("aig url requires a provider name.")
	}
	base, account, err := a.aigAccountURL(o.account)
	if err != nil {
		return err
	}
	endpoint, method := base+"/gateways", http.MethodGet
	var body any
	switch action {
	case "list":
		endpoint += "?" + query.Encode()
	case "create":
		body = map[string]any{
			"id": id, "collect_logs": true, "cache_ttl": 0,
			"cache_invalidate_on_update": false, "rate_limiting_interval": 0, "rate_limiting_limit": 0,
		}
		for key, value := range updates {
			body.(map[string]any)[key] = value
		}
		method = http.MethodPost
	default:
		endpoint += "/" + url.PathEscape(id)
	}
	if action == "update" {
		envelope, err := a.client.requestJSON(a.ctx, http.MethodGet, endpoint, nil)
		if err != nil {
			return err
		}
		current, err := envelopeResultMap(envelope)
		if err != nil {
			return err
		}
		payload := make(map[string]any)
		// PUT requires all core fields. Preserve every documented writable field,
		// but never send response-only IDs, timestamps, or is_default back.
		for key := range aigSettings {
			if value, exists := current[key]; exists {
				payload[key] = value
			}
		}
		for key, value := range updates {
			payload[key] = value
		}
		for _, key := range []string{"rate_limiting_interval", "rate_limiting_limit", "collect_logs", "cache_ttl", "cache_invalidate_on_update"} {
			if _, exists := payload[key]; !exists {
				return failf("Gateway response is missing required setting %s; update was not sent.", key)
			}
		}
		method, body = http.MethodPut, payload
	}
	if action == "delete" {
		if !o.yes {
			confirmed, err := a.confirmRulesList(fmt.Sprintf("Permanently delete AI Gateway '%s' and its logs from account '%s'?", id, safeProfileText(account.Name)))
			if err != nil {
				return err
			}
			if !confirmed {
				return silentExit(1)
			}
		}
		method = http.MethodDelete
	}
	if action == "url" {
		endpoint += "/url/" + url.PathEscape(o.args[1])
	}
	envelope, err := a.client.requestJSON(a.ctx, method, endpoint, body)
	if err != nil {
		return err
	}
	result, exists := envelope["result"]
	if !exists {
		return failf("Cloudflare API returned no result.")
	}
	if action == "url" && !o.jsonOutput {
		value, ok := result.(string)
		if !ok {
			return failf("Cloudflare API returned an unexpected gateway URL.")
		}
		a.println("%s", safeProfileText(value))
		return nil
	}
	return writeJSON(a.out, result, a.terminal)
}

type aigSetting struct {
	kind       string
	nullable   bool
	updateOnly bool
	minimum    int64
	maximum    int64
	choices    string
}

// From Cloudflare's AI Gateway create/update schemas. Advanced object fields
// are passed as JSON; Cloudflare validates their nested schema.
var aigSettings = map[string]aigSetting{
	"authentication":             {kind: "boolean"},
	"byok_only":                  {kind: "boolean"},
	"cache_invalidate_on_update": {kind: "boolean"},
	"collect_logs":               {kind: "boolean"},
	"logpush":                    {kind: "boolean"},
	"zdr":                        {kind: "boolean"},
	"cache_ttl":                  {kind: "integer", nullable: true},
	"rate_limiting_interval":     {kind: "integer", nullable: true},
	"rate_limiting_limit":        {kind: "integer", nullable: true},
	"retry_delay":                {kind: "integer", nullable: true, maximum: 60000},
	"retry_max_attempts":         {kind: "integer", nullable: true, minimum: 1, maximum: 5},
	"log_management":             {kind: "integer", nullable: true, minimum: 10000, maximum: 10000000},
	"workers_ai_billing_mode":    {kind: "string", choices: "postpaid unified"},
	"rate_limiting_technique":    {kind: "string", nullable: true, choices: "fixed sliding"},
	"retry_backoff":              {kind: "string", nullable: true, choices: "constant linear exponential"},
	"log_management_strategy":    {kind: "string", nullable: true, choices: "STOP_INSERTING DELETE_OLDEST"},
	"logpush_public_key":         {kind: "string", nullable: true},
	"store_id":                   {kind: "string", nullable: true},
	"log_classification":         {kind: "boolean", updateOnly: true},
	"dlp":                        {kind: "object", updateOnly: true},
	"guardrails":                 {kind: "object", nullable: true, updateOnly: true},
	"otel":                       {kind: "array", nullable: true, updateOnly: true},
	"spend_limits":               {kind: "object", nullable: true, updateOnly: true},
	"stripe":                     {kind: "object", nullable: true, updateOnly: true},
}

func parseAIGSettings(args []string, creating bool) (map[string]any, error) {
	updates := make(map[string]any)
	for _, arg := range args {
		key, raw, ok := strings.Cut(arg, "=")
		field, known := aigSettings[key]
		if !ok || !known || (creating && field.updateOnly) {
			return nil, failf("Invalid gateway assignment %q. See %s aig --help for writable settings.", arg, helpCommandName)
		}
		if _, exists := updates[key]; exists {
			return nil, failf("Gateway setting %s was specified more than once.", key)
		}
		if raw == "null" && field.nullable {
			updates[key] = nil
			continue
		}
		var value any
		valid := true
		switch field.kind {
		case "string":
			value = raw
			if field.choices != "" {
				valid = false
				for _, choice := range strings.Fields(field.choices) {
					valid = valid || raw == choice
				}
			}
		case "boolean":
			valid, value = raw == "true" || raw == "false", raw == "true"
		case "integer":
			number, err := strconv.ParseInt(raw, 10, 64)
			maximum := field.maximum
			if maximum == 0 {
				maximum = aigMaxSafeInteger
			}
			valid, value = err == nil && number >= field.minimum && number <= maximum, number
		case "object", "array":
			parsed, err := decodeAny([]byte(raw))
			_, object := parsed.(map[string]any)
			_, array := parsed.([]any)
			valid, value = err == nil && ((field.kind == "object" && object) || (field.kind == "array" && array)), parsed
		}
		if !valid {
			return nil, failf("Invalid value for gateway setting %s; see %s aig --help.", key, helpCommandName)
		}
		updates[key] = value
	}
	return updates, nil
}
