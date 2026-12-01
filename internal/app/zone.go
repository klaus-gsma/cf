package app

import (
	"bufio"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

var zoneRateIDPattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,127}$`)

type zoneRateOptions struct {
	zone, action, rate, account string
	yes, dryRun, jsonOutput     bool
}

type zoneRatePlan struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type zoneRateReport struct {
	ZoneID       string         `json:"zone_id"`
	ZoneName     string         `json:"zone_name"`
	AccountID    string         `json:"account_id"`
	AccountName  string         `json:"account_name"`
	Current      zoneRatePlan   `json:"current_plan"`
	Requested    zoneRatePlan   `json:"requested_plan"`
	Status       string         `json:"status"`
	DryRun       bool           `json:"dry_run"`
	Subscription map[string]any `json:"subscription,omitempty"`
}

func parseZoneRateOptions(args []string) (zoneRateOptions, error) {
	var o zoneRateOptions
	var positional []string
	accountSeen := false
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch arg {
		case "--":
			positional = append(positional, args[i+1:]...)
			i = len(args)
			continue
		case "--yes", "-y":
			o.yes = true
			continue
		case "--dry-run", "-n":
			o.dryRun = true
			continue
		case "--json":
			o.jsonOutput = true
			continue
		}
		if !strings.HasPrefix(arg, "-") {
			positional = append(positional, arg)
			continue
		}
		name, value, inline := strings.Cut(arg, "=")
		if name != "--account" && name != "--account-id" {
			return o, failf("Unknown zone option: %s", arg)
		}
		if accountSeen {
			return o, failf("--account was specified more than once.")
		}
		if !inline {
			if i+1 >= len(args) || strings.HasPrefix(args[i+1], "-") {
				return o, failf("%s requires a value.", name)
			}
			i++
			value = args[i]
		}
		o.account = strings.TrimSpace(value)
		if o.account == "" {
			return o, failf("%s requires a non-empty value.", name)
		}
		accountSeen = true
	}
	if len(positional) < 3 || positional[2] != "rate" && positional[2] != "plan" ||
		!(positional[1] == "get" && len(positional) == 3 || positional[1] == "set" && len(positional) == 4) {
		return o, failf("Usage: %s zone <zone-name|id> get rate [--account <name|id>] [--json]\n       %s zone <zone-name|id> set rate <plan-id> [--account <name|id>] [--dry-run] [--yes] [--json]", helpCommandName, helpCommandName)
	}
	o.action = positional[1]
	o.zone = normalizeDNSName(strings.TrimSpace(positional[0]))
	if o.zone == "" || strings.ContainsAny(o.zone, " /\\:?*\t\r\n") {
		return o, failf("Use an exact zone name or zone ID, not a URL or pattern.")
	}
	if o.action == "get" {
		if o.yes || o.dryRun {
			return o, failf("--yes and --dry-run apply only to zone set rate; get rate is read-only.")
		}
	} else {
		o.rate = strings.ToLower(positional[3])
		if !zoneRateIDPattern.MatchString(o.rate) {
			return o, failf("Invalid rate plan ID %q; use an available ID such as free, pro, business, or enterprise.", positional[3])
		}
	}
	return o, nil
}

func (a *App) runZone(args []string) error {
	if len(args) == 0 {
		_, err := io.WriteString(a.out, zoneUsageText)
		return err
	}
	o, err := parseZoneRateOptions(args)
	if err != nil {
		return err
	}
	zone, err := a.resolveZoneRateTarget(o)
	if err != nil {
		return err
	}
	endpoint := a.client.base + "/zones/" + zone.ID + "/subscription"
	current, err := a.readZoneRateSubscription(endpoint)
	if err != nil {
		return err
	}
	if o.action == "get" {
		return a.writeCurrentZoneRate(zone, current, o.jsonOutput)
	}
	currentPlan, _ := zoneRateSubscriptionPlan(current)
	report := zoneRateReport{
		ZoneID: zone.ID, ZoneName: zone.Name, AccountID: zone.AccountID, AccountName: zone.AccountName,
		Current: currentPlan, Requested: zoneRatePlan{ID: o.rate}, Status: "planned", DryRun: o.dryRun,
	}
	if strings.EqualFold(currentPlan.ID, o.rate) {
		report.Requested, report.Status = currentPlan, "unchanged"
		return a.writeZoneRateReport(a.out, report, o.jsonOutput)
	}
	requested, err := a.availableZoneRatePlan(zone.ID, o.rate)
	if err != nil {
		return err
	}
	report.Requested = requested
	if o.dryRun {
		return a.writeZoneRateReport(a.out, report, o.jsonOutput)
	}
	if err := a.writeZoneRateReport(a.err, report, false); err != nil {
		return err
	}
	if !o.yes {
		if _, err := fmt.Fprint(a.err, "Are you sure? [y/N] "); err != nil {
			return err
		}
		answer, readErr := bufio.NewReader(a.in).ReadString('\n')
		answer = strings.ToLower(strings.TrimSpace(answer))
		if readErr != nil || answer != "yes" && answer != "y" {
			report.Status = "cancelled"
			if err := a.writeZoneRateReport(a.out, report, o.jsonOutput); err != nil {
				return err
			}
			return failf("Cancelled; no plan change sent. Use --yes for non-interactive use.")
		}
	}
	latest, err := a.readZoneRateSubscription(endpoint)
	if err != nil {
		return err
	}
	if !jsonEqual(current, latest) {
		return failf("The zone subscription changed since the preview; rerun to review the current plan. No plan change sent.")
	}
	// Only change the selected plan. Cloudflare owns renewal scheduling and the
	// existing billing frequency; availability's frequency is not a request.
	body := map[string]any{"rate_plan": map[string]any{"id": requested.ID}}
	envelope, err := a.client.requestJSON(a.ctx, http.MethodPut, endpoint, body)
	if err != nil {
		return failf("Plan change request failed; inspect the subscription before retrying because the outcome may be uncertain: %v", err)
	}
	result, err := envelopeResultMap(envelope)
	if err != nil {
		return failf("Plan change returned an unexpected response; inspect the subscription before retrying: %v", err)
	}
	returnedPlan, err := zoneRateSubscriptionPlan(result)
	if err != nil {
		return failf("Plan change returned an invalid subscription; inspect it before retrying: %v", err)
	}
	// Downgrades can be scheduled for the end of the current billing period.
	if returnedPlan.ID != currentPlan.ID && returnedPlan.ID != requested.ID {
		return failf("Plan change returned unexpected plan %q; inspect the subscription before retrying.", returnedPlan.ID)
	}
	report.Status, report.Subscription = "submitted", result
	state := stringValue(result["state"])
	switch state {
	case "AwaitingPayment":
		report.Status = "pending_payment"
	case "Failed", "Cancelled", "Expired":
		report.Status = "failed"
	}
	if err := a.writeZoneRateReport(a.out, report, o.jsonOutput); err != nil {
		return err
	}
	if report.Status != "submitted" {
		return failf("Cloudflare returned subscription state %s; review its billing status before retrying.", state)
	}
	return nil
}

func (a *App) writeCurrentZoneRate(zone zoneRef, subscription map[string]any, jsonOutput bool) error {
	plan, err := zoneRateSubscriptionPlan(subscription)
	if err != nil {
		return err
	}
	if jsonOutput {
		return writeJSON(a.out, map[string]any{
			"zone_id": zone.ID, "zone_name": zone.Name,
			"account_id": zone.AccountID, "account_name": zone.AccountName,
			"current_plan": plan, "subscription": subscription,
		}, a.terminal)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Zone: %s (%s)\nAccount: %s (%s)\nCurrent rate: %s\n",
		safeProfileText(zone.Name), zone.ID, safeProfileText(zone.AccountName), zone.AccountID, zoneRatePlanLabel(plan))
	if state := stringValue(subscription["state"]); state != "" {
		fmt.Fprintf(&b, "Subscription state: %s\n", safeProfileText(state))
	}
	if frequency := stringValue(subscription["frequency"]); frequency != "" {
		fmt.Fprintf(&b, "Billing frequency: %s\n", safeProfileText(frequency))
	}
	_, err = io.WriteString(a.out, b.String())
	return err
}

func (a *App) resolveZoneRateTarget(o zoneRateOptions) (zoneRef, error) {
	accountHint := o.account
	if accountHint == "" {
		accountHint = a.env.Get("CF_ACCOUNT_ID")
	}
	accountID := ""
	if accountHint != "" {
		account, err := a.resolveAccount(a.ctx, accountHint)
		if err != nil {
			return zoneRef{}, err
		}
		if !isHexID(account.ID) {
			return zoneRef{}, failf("Cloudflare returned an invalid account ID.")
		}
		accountID = strings.ToLower(account.ID)
	}
	id := o.zone
	if !isHexID(id) {
		zones, err := a.listZoneRateTargets(o.zone, accountID)
		if err != nil {
			return zoneRef{}, err
		}
		matches := make(map[string]bool)
		for _, zone := range zones {
			if normalizeDNSName(zone.Name) != o.zone {
				continue
			}
			if !isHexID(zone.ID) || accountID != "" && !strings.EqualFold(zone.AccountID, accountID) {
				return zoneRef{}, failf("Cloudflare returned an invalid zone or a zone outside the selected account.")
			}
			id = strings.ToLower(zone.ID)
			matches[id] = true
		}
		if len(matches) == 0 {
			return zoneRef{}, failf("No zone exactly matches %q in the selected scope.", o.zone)
		}
		if len(matches) != 1 {
			return zoneRef{}, failf("Multiple zones match %q; select --account or use a zone ID.", o.zone)
		}
	}
	envelope, err := a.client.requestJSON(a.ctx, http.MethodGet, a.client.base+"/zones/"+id, nil)
	if err != nil {
		return zoneRef{}, err
	}
	result, err := envelopeResultMap(envelope)
	if err != nil {
		return zoneRef{}, err
	}
	name, nameOK := result["name"].(string)
	account, _ := result["account"].(map[string]any)
	if result["id"] != id || !nameOK || name == "" || !isHexID(stringValue(account["id"])) {
		return zoneRef{}, failf("Cloudflare returned unexpected zone details.")
	}
	if !isHexID(o.zone) && normalizeDNSName(name) != o.zone {
		return zoneRef{}, failf("The resolved zone name changed; no plan change sent.")
	}
	if accountID != "" && !strings.EqualFold(stringValue(account["id"]), accountID) {
		return zoneRef{}, failf("Zone %s does not belong to the selected account.", safeProfileText(name))
	}
	return zoneRef{ID: id, Name: name, AccountID: stringValue(account["id"]), AccountName: stringValue(account["name"])}, nil
}

func (a *App) listZoneRateTargets(name, accountID string) ([]zoneRef, error) {
	var zones []zoneRef
	for page, pages := 1, 1; page <= pages; page++ {
		query := url.Values{"name": {name}, "per_page": {"50"}, "page": {strconv.Itoa(page)}}
		if accountID != "" {
			query.Set("account.id", accountID)
		}
		envelope, err := a.client.requestJSON(a.ctx, http.MethodGet, a.client.base+"/zones?"+query.Encode(), nil)
		if err != nil {
			return nil, err
		}
		items, err := envelopeResultArray(envelope)
		if err != nil {
			return nil, err
		}
		info, _ := envelope["result_info"].(map[string]any)
		if info["total_pages"] == nil && len(items) >= 50 {
			return nil, failf("Cloudflare omitted pagination information for a full zone page; cannot resolve the zone unambiguously.")
		}
		if raw, exists := info["total_count"]; exists && info["total_pages"] == nil {
			count, valid := parseJSONNumber(raw)
			if !valid || count != float64(len(items)) {
				return nil, failf("Cloudflare returned an incomplete or inconsistent zone list; cannot resolve the zone unambiguously.")
			}
		}
		totalPages, err := strictResultTotalPages(envelope)
		if err != nil {
			return nil, err
		}
		if raw, exists := info["page"]; exists {
			got, valid := parseJSONNumber(raw)
			if !valid || got != float64(page) {
				return nil, failf("Cloudflare returned an unexpected zone page.")
			}
		}
		if page > 1 && totalPages != pages {
			return nil, failf("Zone pagination changed during lookup; rerun before changing the plan.")
		}
		pages = totalPages
		for _, raw := range items {
			item, ok := raw.(map[string]any)
			id, idOK := item["id"].(string)
			zoneName, nameOK := item["name"].(string)
			account, _ := item["account"].(map[string]any)
			if !ok || !idOK || !isHexID(id) || !nameOK || zoneName == "" || !isHexID(stringValue(account["id"])) {
				return nil, failf("Cloudflare returned invalid zone listing data.")
			}
			zones = append(zones, zoneRef{ID: id, Name: zoneName, AccountID: stringValue(account["id"])})
		}
	}
	return zones, nil
}

func zoneRateSubscriptionPlan(subscription map[string]any) (zoneRatePlan, error) {
	plan, ok := subscription["rate_plan"].(map[string]any)
	id, idOK := plan["id"].(string)
	if !ok || !idOK || !zoneRateIDPattern.MatchString(id) {
		return zoneRatePlan{}, failf("Cloudflare returned a subscription without a valid rate plan.")
	}
	name, _ := plan["public_name"].(string)
	return zoneRatePlan{ID: id, Name: name}, nil
}

func (a *App) readZoneRateSubscription(endpoint string) (map[string]any, error) {
	envelope, err := a.client.requestJSON(a.ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	result, err := envelopeResultMap(envelope)
	if err != nil {
		return nil, err
	}
	if _, err := zoneRateSubscriptionPlan(result); err != nil {
		return nil, err
	}
	return result, nil
}

func (a *App) availableZoneRatePlan(zoneID, requested string) (zoneRatePlan, error) {
	envelope, err := a.client.requestJSON(a.ctx, http.MethodGet, a.client.base+"/zones/"+zoneID+"/available_rate_plans", nil)
	if err != nil {
		return zoneRatePlan{}, err
	}
	items, err := envelopeResultArray(envelope)
	if err != nil {
		return zoneRatePlan{}, err
	}
	if raw, exists := envelope["result_info"]; exists && raw != nil {
		info, ok := raw.(map[string]any)
		if !ok {
			return zoneRatePlan{}, failf("Cloudflare returned invalid rate plan pagination metadata.")
		}
		for _, field := range []string{"page", "total_pages"} {
			if raw, exists := info[field]; exists {
				number, valid := parseJSONNumber(raw)
				if !valid || number != 1 {
					return zoneRatePlan{}, failf("Cloudflare returned an incomplete available rate plan list.")
				}
			}
		}
		for _, field := range []string{"total_count", "count"} {
			if raw, exists := info[field]; exists {
				number, valid := parseJSONNumber(raw)
				if !valid || number != float64(len(items)) {
					return zoneRatePlan{}, failf("Cloudflare returned an incomplete or inconsistent available rate plan list.")
				}
			}
		}
	}
	var found *zoneRatePlan
	var available []string
	for _, raw := range items {
		item, ok := raw.(map[string]any)
		id, idOK := item["id"].(string)
		if !ok || !idOK || !zoneRateIDPattern.MatchString(id) {
			return zoneRatePlan{}, failf("Cloudflare returned an invalid available rate plan.")
		}
		available = append(available, id)
		if strings.EqualFold(id, requested) {
			if found != nil {
				return zoneRatePlan{}, failf("Cloudflare returned multiple matching rate plans for %q.", requested)
			}
			name, _ := item["name"].(string)
			found = &zoneRatePlan{ID: id, Name: name}
		}
	}
	if found == nil {
		return zoneRatePlan{}, failf("Rate plan %q is unavailable for this zone. Available IDs: %s", requested, strings.Join(available, ", "))
	}
	return *found, nil
}

func zoneRatePlanLabel(plan zoneRatePlan) string {
	if plan.Name != "" {
		return safeProfileText(plan.Name) + " (" + plan.ID + ")"
	}
	return plan.ID
}

func (a *App) writeZoneRateReport(out io.Writer, report zoneRateReport, jsonOutput bool) error {
	if jsonOutput {
		return writeJSON(out, report, a.terminal)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Zone: %s (%s)\nAccount: %s (%s)\nCurrent rate: %s\nRequested rate: %s\n",
		safeProfileText(report.ZoneName), report.ZoneID, safeProfileText(report.AccountName), report.AccountID, zoneRatePlanLabel(report.Current), zoneRatePlanLabel(report.Requested))
	switch report.Status {
	case "submitted":
		b.WriteString("Plan change request accepted. Cloudflare determines when the new plan takes effect.\n")
		if plan, err := zoneRateSubscriptionPlan(report.Subscription); err == nil {
			fmt.Fprintf(&b, "Returned subscription rate: %s\n", zoneRatePlanLabel(plan))
		}
	case "pending_payment":
		b.WriteString("Plan change is awaiting payment; review Cloudflare billing.\n")
	case "failed":
		b.WriteString("Plan change was not confirmed; review Cloudflare billing before retrying.\n")
	case "unchanged":
		b.WriteString("Already on the requested rate plan; no change needed.\n")
	case "cancelled":
		b.WriteString("Cancelled; no plan change sent.\n")
	default:
		if report.DryRun {
			b.WriteString("Dry run; no plan change sent.\n")
		} else {
			b.WriteString("This changes the zone's billing subscription.\n")
		}
		fmt.Fprintf(&b, "Request: PUT /zones/%s/subscription %s\n", report.ZoneID, `{"rate_plan":{"id":`+strconv.Quote(report.Requested.ID)+`}}`)
	}
	if state := stringValue(report.Subscription["state"]); state != "" {
		fmt.Fprintf(&b, "Subscription state: %s\n", safeProfileText(state))
	}
	_, err := io.WriteString(out, b.String())
	return err
}
