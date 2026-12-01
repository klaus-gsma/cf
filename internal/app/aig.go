package app

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Keep money within the exact integer range of JSON number consumers. Parse
// decimal dollars as digits, never through floating point or rounding.
const aigMaxCents uint64 = 1<<53 - 1

var (
	aigDollarPattern = regexp.MustCompile(`^[0-9]+(?:\.[0-9]{1,2})?$`)
	aigIDPattern     = regexp.MustCompile(`^[a-z0-9_]+(?:-[a-z0-9_]+)*$`)
	aigLast4Pattern  = regexp.MustCompile(`^[0-9]{4}$`)
)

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

func parseAIGDollars(value string) (uint64, error) {
	if !aigDollarPattern.MatchString(value) {
		return 0, failf("Invalid USD amount %q; use dollars with at most two decimal places, for example 10.00.", value)
	}
	dollars, fraction, _ := strings.Cut(value, ".")
	whole, err := strconv.ParseUint(dollars, 10, 64)
	if err != nil || whole > aigMaxCents/100 {
		return 0, failf("USD amount %q is too large.", value)
	}
	fraction += strings.Repeat("0", 2-len(fraction))
	minor, _ := strconv.ParseUint(fraction, 10, 64)
	cents := whole*100 + minor
	if cents > aigMaxCents {
		return 0, failf("USD amount %q is too large.", value)
	}
	if cents < 1000 {
		return 0, failf("AI Gateway top-ups require at least $10.00 (1000 cents).")
	}
	return cents, nil
}

func (a *App) aigAccountURL(account string) (string, accountRef, error) {
	ref, err := a.resolveAccount(a.ctx, account)
	if err != nil {
		return "", ref, err
	}
	return a.client.base + "/accounts/" + url.PathEscape(ref.ID) + "/ai-gateway", ref, nil
}

func (a *App) runAIGBilling(action string, args []string) error {
	flags := ""
	confirmationFlags := ""
	switch action {
	case "topup":
		flags = "--payment-method"
		confirmationFlags = "--yes -y"
	case "invoices":
		flags = "--type"
	case "usage":
		flags = "--group --start --end"
	}
	o, err := parseAIGOptions(args, flags, confirmationFlags)
	if err != nil {
		return err
	}
	method, path := http.MethodGet, ""
	var body any
	var cents uint64
	query := url.Values{}
	expected := 0
	if action == "topup" || action == "topup-status" {
		expected = 1
	}
	if len(o.args) != expected {
		return failf("aig %s requires %d positional argument(s). See %s aig --help.", action, expected, helpCommandName)
	}
	switch action {
	case "balance", "credits":
		path = "/credit-balance"
	case "topup":
		cents, err = parseAIGDollars(o.args[0])
		if err != nil {
			return err
		}
		payload := map[string]any{"amount": cents}
		if paymentMethod := o.values["--payment-method"]; paymentMethod != "" {
			payload["payment_method_id"] = paymentMethod
		}
		method, path, body = http.MethodPost, "/topup", payload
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
	if action == "topup" && !o.yes {
		if err := a.confirmAIGTopup(cents, account, o.values["--payment-method"]); err != nil {
			return err
		}
	}
	// requestJSON explicitly uses zero retries, including when CF_API_RETRIES
	// is set. A lost payment response must never cause a duplicate charge.
	envelope, err := a.client.requestJSON(a.ctx, method, endpoint, body)
	if err != nil {
		if action == "topup" {
			fmt.Fprintln(a.err, "Top-up was not confirmed. Check AI Gateway billing before submitting another payment; this request was not retried.")
		}
		return err
	}
	result, err := envelopeResultMap(envelope)
	if err != nil {
		if action == "topup" {
			fmt.Fprintln(a.err, "Top-up response could not be read. Check AI Gateway billing before submitting another payment.")
		}
		return err
	}
	if action == "topup" {
		id := stringValue(result["payment_intent_id"])
		if id == "" {
			return failf("Top-up response has no payment_intent_id. Check AI Gateway billing before submitting another payment.")
		}
		if o.jsonOutput {
			return writeJSON(a.out, result, a.terminal)
		}
		a.println("Top-up initiated: $%d.%02d (%d cents).", cents/100, cents%100, cents)
		a.println("Payment intent: %s", safeProfileText(id))
		a.println("Check status: %s aig topup-status %s --account %s", helpCommandName, safeProfileText(id), safeProfileText(account.ID))
		if stringValue(result["client_secret"]) != "" {
			a.println("Payment authentication may be required in the Cloudflare dashboard: https://dash.cloudflare.com/%s/ai/ai-gateway", url.PathEscape(account.ID))
		}
		return nil
	}
	if action == "auto-topup" && !o.jsonOutput {
		fmt.Fprintf(a.err, "Change auto-top-up in the Cloudflare dashboard: https://dash.cloudflare.com/%s/ai/ai-gateway (API-token changes are not supported).\n", url.PathEscape(account.ID))
	}
	return writeJSON(a.out, result, a.terminal)
}

func (a *App) confirmAIGTopup(cents uint64, account accountRef, paymentMethod string) error {
	balanceLabel, cardLabel, err := a.aigTopupDetails(account.ID, paymentMethod)
	if err != nil {
		return err
	}
	accountLabel := account.ID
	if account.Name != "" && account.Name != account.ID {
		accountLabel = account.Name + " (" + account.ID + ")"
	}
	fmt.Fprintf(a.err, "Top up $%d.%02d (%d cents) of AI Gateway credits for account %s.\n", cents/100, cents%100, cents, safeProfileText(accountLabel))
	fmt.Fprintf(a.err, "Current balance: %s\n", balanceLabel)
	fmt.Fprintf(a.err, "Card to be charged: %s\n", cardLabel)
	fmt.Fprintln(a.err, "Cloudflare adds a 5% credit-purchase fee.")
	fmt.Fprint(a.err, "Are you sure? [y/N] ")
	answer, err := bufio.NewReader(a.in).ReadString('\n')
	if err != nil {
		fmt.Fprintln(a.err)
		return failf("Confirmation input is unavailable; rerun with --yes for non-interactive use.")
	}
	switch strings.ToLower(strings.TrimSpace(answer)) {
	case "y", "yes":
		return nil
	default:
		fmt.Fprintln(a.err, "Cancelled.")
		return silentExit(1)
	}
}

func (a *App) aigTopupDetails(accountID, paymentMethod string) (string, string, error) {
	accountURL := a.client.base + "/accounts/" + url.PathEscape(accountID)
	envelope, err := a.client.requestJSON(a.ctx, http.MethodGet, accountURL+"/ai-gateway/billing/credit-balance", nil)
	if err != nil {
		return "", "", failf("Could not load AI Gateway billing details; top-up was not sent: %v", err)
	}
	result, err := envelopeResultMap(envelope)
	if err != nil {
		return "", "", err
	}
	balanceLabel, err := formatAIGBalance(result["balance"])
	if err != nil {
		return "", "", err
	}
	card, _ := result["payment_method"].(map[string]any)
	last4Key, methodLabel := "last4", "default payment method"
	if paymentMethod == "" {
		hasDefault, ok := result["has_default_payment_method"].(bool)
		if !ok {
			return "", "", failf("Could not determine the default payment method; top-up was not sent.")
		}
		if !hasDefault {
			return "", "", failf("No default payment method is available; add one in the Cloudflare AI Gateway dashboard or select --payment-method. Top-up was not sent.")
		}
	} else {
		// The credit-balance card is the default, never the explicitly selected
		// method. Resolve that exact ID and never fall back to the default card.
		envelope, err := a.client.requestJSON(a.ctx, http.MethodGet, accountURL+"/payment-methods/"+url.PathEscape(paymentMethod), nil)
		if err != nil {
			return "", "", failf("Could not load the selected payment method (requires Billing Read or Write); top-up was not sent: %v", err)
		}
		card, err = envelopeResultMap(envelope)
		if err != nil {
			return "", "", err
		}
		if id, ok := card["id"].(string); ok && id != paymentMethod {
			return "", "", failf("Cloudflare returned a different payment method; top-up was not sent.")
		}
		if kind, ok := card["type"].(string); ok && kind != "CREDIT_CARD" {
			return "", "", failf("The selected payment method is not a card; card details cannot be confirmed. Top-up was not sent.")
		}
		last4Key, methodLabel = "last_four", "payment method "+paymentMethod
	}
	last4, _ := card[last4Key].(string)
	if !aigLast4Pattern.MatchString(last4) {
		return "", "", failf("Cloudflare did not return the card's last four digits; top-up was not sent.")
	}
	brand, _ := card["brand"].(string)
	if strings.TrimSpace(brand) == "" {
		brand = "Card"
	}
	cardLabel := fmt.Sprintf("%s ending in %s (%s)", safeProfileText(brand), last4, safeProfileText(methodLabel))
	return balanceLabel, cardLabel, nil
}

func formatAIGBalance(value any) (string, error) {
	number, ok := value.(json.Number)
	if !ok {
		return "", failf("Cloudflare returned a missing or invalid credit balance; top-up was not sent.")
	}
	// Cloudflare reports cents. Use decimal arithmetic to display USD to the
	// nearest cent, including negative balances, without binary rounding errors.
	balance, ok := new(big.Rat).SetString(number.String())
	if !ok {
		return "", failf("Cloudflare returned an invalid credit balance; top-up was not sent.")
	}
	amount := balance.Quo(balance, big.NewRat(100, 1)).FloatString(2)
	if strings.HasPrefix(amount, "-") {
		return "-$" + strings.TrimPrefix(amount, "-") + " USD", nil
	}
	return "$" + amount + " USD", nil
}

func parseAIGTime(value string) (int64, error) {
	if millis, err := strconv.ParseInt(value, 10, 64); err == nil && millis >= 0 && uint64(millis) <= aigMaxCents {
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
				maximum = int64(aigMaxCents)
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
