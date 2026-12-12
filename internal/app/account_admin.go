package app

import (
	"cmp"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"math/big"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"
)

type accountAdminOptions struct {
	account, from, to string
	json, zones       bool
}

func parseAccountAdmin(action string, args []string) (accountAdminOptions, error) {
	var o accountAdminOptions
	switch action {
	case "list", "info", "usage":
	default:
		return o, failf("Unknown account command %q. Try cf account --help.", action)
	}
	for i := 0; i < len(args); i++ {
		flag, _, _ := strings.Cut(args[i], "=")
		switch {
		case args[i] == "--json":
			o.json = true
		case action == "usage" && args[i] == "--zones":
			o.zones = true
		case action != "list" && flag == "--account":
			if o.account != "" {
				return o, failf("Specify --account only once.")
			}
			account, err := requiredOptionValue(args, &i)
			if err != nil {
				return o, err
			}
			o.account = account
		case action == "usage" && (flag == "--from" || flag == "--to"):
			date, err := requiredOptionValue(args, &i)
			if err != nil {
				return o, err
			}
			if _, err := time.Parse(time.DateOnly, date); err != nil {
				return o, failf("%s requires a date in YYYY-MM-DD format.", flag)
			}
			if flag == "--from" && o.from == "" {
				o.from = date
			} else if flag == "--to" && o.to == "" {
				o.to = date
			} else {
				return o, failf("Specify %s only once.", flag)
			}
		default:
			return o, failf("Unexpected argument %q. Try cf account %s --help.", flag, action)
		}
	}
	if o.zones && (o.from != "" || o.to != "") {
		return o, failf("--zones shows current zone counts and cannot be combined with billing dates.")
	}
	if (o.from == "") != (o.to == "") || o.from > o.to {
		return o, failf("Provide both --from and --to in chronological order, or omit both for the current billing period.")
	}
	return o, nil
}

func (a *App) runAccountAdmin(args []string) error {
	if len(args) == 0 {
		_, err := io.WriteString(a.out, helpText(a.out, "account"))
		return err
	}
	o, err := parseAccountAdmin(args[0], args[1:])
	if err != nil {
		return err
	}
	if args[0] == "list" {
		return a.accountList(o.json)
	}
	account, err := a.resolveLocalAccount(o.account)
	if err != nil {
		return err
	}
	switch {
	case args[0] == "info":
		return a.accountInfo(account.ID, o.json)
	case o.zones:
		return a.accountZoneUsage(account.ID, o.json)
	default:
		return a.accountBillableUsage(account.ID, o)
	}
}

// Preserve printable Unicode names while keeping terminal output on one line.
func accountDisplay(value string) string {
	quoted := strconv.Quote(value)
	return quoted[1 : len(quoted)-1]
}

func (a *App) accountList(asJSON bool) error {
	accounts, err := a.fetchAccounts(a.ctx)
	if err != nil {
		return err
	}
	rows := make([]map[string]string, 0, len(accounts))
	seen := make(map[string]bool)
	for _, account := range accounts {
		id := strings.ToLower(account.ID)
		if !isHexID(id) || seen[id] {
			return failf("Cloudflare returned an invalid or duplicate account ID.")
		}
		seen[id] = true
		rows = append(rows, map[string]string{"id": id, "name": account.Name})
	}
	if asJSON {
		return writeJSON(a.out, rows, a.terminal)
	}
	if len(rows) == 0 {
		a.println("No accounts visible.")
		return nil
	}
	w := tabwriter.NewWriter(a.out, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, "ACCOUNT ID\tNAME")
	for _, account := range rows {
		fmt.Fprintf(w, "%s\t%s\n", account["id"], accountDisplay(account["name"]))
	}
	return w.Flush()
}

func (a *App) accountInfo(id string, asJSON bool) error {
	envelope, err := a.client.requestJSON(a.ctx, http.MethodGet, a.client.base+"/accounts/"+id, nil)
	if err != nil {
		return err
	}
	account, err := envelopeResultMap(envelope)
	if err != nil || !strings.EqualFold(stringValue(account["id"]), id) {
		return failf("Cloudflare did not return the selected account.")
	}
	if asJSON {
		return writeJSON(a.out, account, a.terminal)
	}
	a.println("Account    %s", accountDisplay(stringValue(account["name"])))
	a.println("ID         %s", id)
	if kind, ok := account["type"].(string); ok {
		a.println("Type       %s", accountDisplay(kind))
	}
	if created, ok := account["created_on"].(string); ok {
		a.println("Created    %s", accountDisplay(created))
	}
	settings, _ := mapValue(account["settings"])
	if required, ok := settings["enforce_twofactor"].(bool); ok {
		a.println("Needs 2FA  %t", required)
	}
	return nil
}

func (a *App) accountZoneUsage(id string, asJSON bool) error {
	zones, err := a.fetchZonesStrictPagination(a.ctx, id, "")
	if err != nil {
		return err
	}
	plans, states := map[string]int{}, map[string]int{}
	for _, zone := range zones {
		plans[defaultString(zone.Plan, "unknown")]++
		states[defaultString(zone.Status, "unknown")]++
	}
	if asJSON {
		return writeJSON(a.out, map[string]any{
			"account_id": id, "visible_zones": len(zones), "by_plan": plans, "by_status": states,
		}, a.terminal)
	}
	a.println("Account %s · %d visible zones", id, len(zones))
	for _, group := range []struct {
		label  string
		counts map[string]int
	}{{"Plan", plans}, {"Status", states}} {
		for _, key := range slices.Sorted(maps.Keys(group.counts)) {
			a.println("  %-7s %-16s %d", group.label, accountDisplay(key), group.counts[key])
		}
	}
	return nil
}

type accountUsageKey struct {
	period, service, unit, currency string
}

type accountUsageTotals struct {
	quantity, cost big.Rat
}

// Cloudflare gives per-charge decimal numbers. Add them exactly, never adding
// running totals or combining different units, currencies or billing cycles.
func addAccountUsage(amount *big.Rat, raw any) bool {
	value, ok := raw.(json.Number)
	if !ok || len(value) > 128 {
		return false
	}
	// Keep unusually large exponents from expanding to unbounded decimal text.
	if i := strings.IndexAny(value.String(), "eE"); i >= 0 {
		power, err := strconv.Atoi(value.String()[i+1:])
		if err != nil || power < -308 || power > 308 {
			return false
		}
	}
	n, ok := new(big.Rat).SetString(value.String())
	if !ok {
		return false
	}
	amount.Add(amount, n)
	return true
}

func accountUsageDecimal(n *big.Rat) string {
	places, _ := n.FloatPrec()
	return n.FloatString(places)
}

func (a *App) accountBillableUsage(id string, o accountAdminOptions) error {
	endpoint := a.client.base + "/accounts/" + id + "/billable-usage"
	if o.from != "" {
		endpoint += "?" + url.Values{"from": {o.from}, "to": {o.to}}.Encode()
	}
	envelope, err := a.client.requestJSON(a.ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return kvAddHint(err, "Metered usage requires Billing Read. Use cf account usage --zones for zone counts.")
	}
	rows, err := envelopeResultArray(envelope)
	if err != nil {
		return err
	}
	totals := make(map[accountUsageKey]*accountUsageTotals)
	for _, raw := range rows {
		row, _ := mapValue(raw)
		if !strings.EqualFold(stringValue(row["BillingAccountId"]), id) {
			return failf("Cloudflare returned usage outside the selected account.")
		}
		var key accountUsageKey
		key.period, _ = row["BillingPeriodStart"].(string)
		key.service, _ = row["ServiceName"].(string)
		key.currency, _ = row["BillingCurrency"].(string)
		unit, ok := row["ConsumedUnit"].(string)
		if key.period == "" || key.service == "" || key.currency == "" || !ok {
			return failf("Cloudflare returned incomplete usage data.")
		}
		key.unit = unit
		if totals[key] == nil {
			totals[key] = &accountUsageTotals{}
		}
		if !addAccountUsage(&totals[key].quantity, row["ConsumedQuantity"]) || !addAccountUsage(&totals[key].cost, row["BilledCost"]) {
			return failf("Cloudflare returned invalid usage quantities or charges.")
		}
	}
	if o.json {
		return writeJSON(a.out, rows, a.terminal)
	}
	a.println("Account %s · Metered usage only", id)
	if len(rows) == 0 {
		a.println("No usage rows returned.")
		if o.from != "" {
			a.println("The range must include your subscription's billing cycle start date.")
		}
		return nil
	}
	keys := slices.SortedFunc(maps.Keys(totals), func(x, y accountUsageKey) int {
		return cmp.Or(cmp.Compare(x.period, y.period), cmp.Compare(x.service, y.service), cmp.Compare(x.unit, y.unit), cmp.Compare(x.currency, y.currency))
	})
	w := tabwriter.NewWriter(a.out, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, "PERIOD START\tSERVICE\tCONSUMED\tBILLED COST")
	for _, key := range keys {
		total := totals[key]
		period := strings.TrimSuffix(key.period, "T00:00:00Z")
		fmt.Fprintf(w, "%s\t%s\t%s\t%s %s\n", accountDisplay(period), accountDisplay(key.service),
			strings.TrimSpace(accountUsageDecimal(&total.quantity)+" "+accountDisplay(key.unit)),
			accountDisplay(key.currency), accountUsageDecimal(&total.cost))
	}
	return w.Flush()
}
