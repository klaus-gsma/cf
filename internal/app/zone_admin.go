package app

import (
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"text/tabwriter"
)

type zoneAdminOptions struct {
	action, zone, account, status string
	json, dryRun                  bool
}

func parseZoneAdmin(args []string) (zoneAdminOptions, error) {
	var o zoneAdminOptions
	if len(args) == 0 || !slices.Contains([]string{"list", "add", "info", "nameservers", "status"}, args[0]) {
		return o, failf("Choose a zone action. Try cf zone --help.")
	}
	o.action = args[0]
	var positional []string
	for i := 1; i < len(args); i++ {
		arg := args[i]
		flag, _, _ := strings.Cut(arg, "=")
		switch {
		case arg == "--json":
			o.json = true
		case isDryRunFlag(arg) && o.action == "add":
			o.dryRun = true
		case flag == "--account" || flag == "--account-id":
			if o.account != "" {
				return o, failf("Select a single account with --account.")
			}
			value, err := requiredOptionValue(args, &i)
			if err != nil {
				return o, err
			}
			o.account = strings.TrimSpace(value)
		case flag == "--status" && o.action == "list":
			if o.status != "" {
				return o, failf("Specify --status only once.")
			}
			value, err := requiredOptionValue(args, &i)
			if err != nil {
				return o, err
			}
			o.status = strings.ToLower(value)
			switch o.status {
			case "initializing", "pending", "active", "moved":
			default:
				return o, failf("Use --status initializing, pending, active or moved.")
			}
		case strings.HasPrefix(arg, "-"):
			return o, failf("Unknown zone %s option %q.", o.action, flag)
		default:
			positional = append(positional, arg)
		}
	}
	if o.action == "list" {
		if len(positional) != 0 {
			return o, failf("Usage: cf zone list [--account name|id] [--status status] [--json]")
		}
		return o, nil
	}
	if len(positional) != 1 {
		return o, failf("Provide one zone. Try cf zone %s --help.", o.action)
	}
	if isHexID(positional[0]) && o.action != "add" {
		o.zone = strings.ToLower(positional[0])
		return o, nil
	}
	name, err := normalizeCacheHost(positional[0])
	if _, ipErr := netip.ParseAddr(name); err != nil || ipErr == nil {
		return o, failf("Use an exact DNS zone name such as example.com. Use Punycode for internationalized names.")
	}
	o.zone = name
	return o, nil
}

// A zone listing already includes account, status and plan. Fetch extra
// details only for the single-zone views, never once per row of a listing.
type zoneOverview struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	AccountID   string   `json:"account_id"`
	AccountName string   `json:"account_name,omitempty"`
	Status      string   `json:"status,omitempty"`
	Plan        string   `json:"plan,omitempty"`
	Type        string   `json:"type,omitempty"`
	Paused      *bool    `json:"paused,omitempty"`
	NameServers []string `json:"name_servers,omitempty"`
	CreatedOn   string   `json:"created_on,omitempty"`
	ActivatedOn string   `json:"activated_on,omitempty"`
	ModifiedOn  string   `json:"modified_on,omitempty"`
}

func (a *App) runZoneAdmin(args []string) error {
	o, err := parseZoneAdmin(args)
	if err != nil {
		return err
	}
	// With no default account, reads can span all visible accounts. Creation
	// always needs an unambiguous destination, even for a preview.
	accountID := ""
	if o.account != "" || a.env.Get("CF_ACCOUNT_ID") != "" || o.action == "add" {
		account, err := a.resolveAccount(a.ctx, o.account)
		if err != nil {
			return err
		}
		if !isHexID(account.ID) {
			return failf("Cloudflare returned an invalid account ID.")
		}
		accountID = strings.ToLower(account.ID)
	}
	if o.action == "list" {
		return a.listAdminZones(accountID, o)
	}
	target := zoneRef{ID: o.zone, AccountID: accountID}
	if o.action == "add" {
		matches, err := a.listZoneCandidates(o.zone, accountID)
		if err != nil {
			return err
		}
		if len(matches) == 0 {
			return a.createFullZone(accountID, o)
		}
		if len(matches) != 1 || matches[0].Name != o.zone || !strings.EqualFold(accountID, matches[0].AccountID) {
			return failf("Could not confirm a unique zone in the selected account. No zone created.")
		}
		target = matches[0]
	} else if !isHexID(o.zone) {
		target, err = a.resolveNamedZone(o.zone, accountID)
		if err != nil {
			return err
		}
	}
	envelope, err := a.client.requestJSON(a.ctx, http.MethodGet, a.client.base+"/zones/"+target.ID, nil)
	if err != nil {
		return err
	}
	z, err := verifyAdminZone(envelope, target)
	if err != nil {
		return err
	}
	if o.action == "add" {
		return a.writeZoneCreation(z, "unchanged", o)
	}
	return a.writeAdminZone(z, o)
}

func (a *App) listAdminZones(accountID string, o zoneAdminOptions) error {
	zones, err := a.fetchZonesStrictPagination(a.ctx, accountID, o.status)
	if err != nil {
		return err
	}
	slices.SortFunc(zones, func(a, b zoneRef) int {
		if byName := strings.Compare(a.Name, b.Name); byName != 0 {
			return byName
		}
		return strings.Compare(a.ID, b.ID)
	})
	if o.json {
		rows := make([]zoneOverview, 0, len(zones))
		for _, z := range zones {
			rows = append(rows, zoneOverview{ID: z.ID, Name: z.Name, AccountID: z.AccountID, AccountName: z.AccountName, Status: z.Status, Plan: z.Plan})
		}
		return writeJSON(a.out, rows, a.terminal)
	}
	if len(zones) == 0 {
		a.println("No matching zones.")
		return nil
	}
	w := tabwriter.NewWriter(a.out, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "ZONE\tSTATUS\tPLAN\tACCOUNT\tZONE ID")
	for _, z := range zones {
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", safeProfileText(z.Name), safeProfileText(defaultText(z.Status, "-")),
			safeProfileText(defaultText(z.Plan, "-")), safeProfileText(defaultText(z.AccountName, z.AccountID)), z.ID)
	}
	return w.Flush()
}

func verifyAdminZone(envelope map[string]any, target zoneRef) (zoneOverview, error) {
	var z zoneOverview
	result, err := envelopeResultMap(envelope)
	if err != nil {
		return z, err
	}
	account, _ := mapValue(result["account"])
	plan, _ := mapValue(result["plan"])
	z.ID, _ = result["id"].(string)
	z.Name, _ = result["name"].(string)
	z.AccountID, _ = account["id"].(string)
	if !isHexID(z.ID) || !isHexID(z.AccountID) || z.Name == "" ||
		target.ID != "" && !strings.EqualFold(target.ID, z.ID) ||
		target.Name != "" && normalizeDNSName(z.Name) != normalizeDNSName(target.Name) ||
		target.AccountID != "" && !strings.EqualFold(target.AccountID, z.AccountID) {
		return z, failf("Cloudflare returned unexpected zone or account details.")
	}
	z.AccountName, _ = account["name"].(string)
	z.Status, _ = result["status"].(string)
	z.Plan = defaultText(stringValue(plan["name"]), stringValue(plan["legacy_id"]))
	z.Type, _ = result["type"].(string)
	if paused, ok := result["paused"].(bool); ok {
		z.Paused = &paused
	}
	z.CreatedOn, _ = result["created_on"].(string)
	z.ActivatedOn, _ = result["activated_on"].(string)
	z.ModifiedOn, _ = result["modified_on"].(string)
	// original_name_servers describe the old provider, not the assigned pair.
	servers, ok := arrayValue(result["name_servers"])
	if !ok && result["name_servers"] != nil {
		return z, failf("Cloudflare returned an invalid nameserver list.")
	}
	z.NameServers = make([]string, 0, len(servers))
	for _, raw := range servers {
		server, _ := raw.(string)
		if _, err := normalizeCacheHost(server); err != nil {
			return z, failf("Cloudflare returned an invalid nameserver.")
		}
		z.NameServers = append(z.NameServers, server)
	}
	return z, nil
}

func (a *App) createFullZone(accountID string, o zoneAdminOptions) error {
	if o.dryRun {
		return a.writeZoneCreation(zoneOverview{Name: o.zone, AccountID: accountID, Type: "full"}, "planned", o)
	}
	body := map[string]any{"name": o.zone, "account": map[string]string{"id": accountID}, "type": "full"}
	envelope, err := a.client.requestJSON(a.ctx, http.MethodPost, a.client.base+"/zones", body)
	if err != nil {
		return failf("Zone creation failed. Check cf zone info %s --account %s before retrying. %v", o.zone, accountID, err)
	}
	z, err := verifyAdminZone(envelope, zoneRef{Name: o.zone, AccountID: accountID})
	if err != nil || z.Type != "" && z.Type != "full" {
		return failf("Cloudflare did not confirm creation of the expected zone. Check cf zone info %s --account %s before retrying.", o.zone, accountID)
	}
	return a.writeZoneCreation(z, "created", o)
}

func (a *App) writeZoneCreation(z zoneOverview, action string, o zoneAdminOptions) error {
	if o.json {
		return writeJSON(a.out, map[string]any{"action": action, "dry_run": o.dryRun, "zone": z}, a.terminal)
	}
	switch action {
	case "planned":
		a.println("Dry run: would create full zone %s in account %s.", z.Name, z.AccountID)
		return nil
	case "unchanged":
		a.println("Zone already exists. No changes made.")
	default:
		a.println("Created zone. Review DNS records before changing delegation at your registrar.")
	}
	return a.writeAdminZone(z, o)
}

func (a *App) writeAdminZone(z zoneOverview, o zoneAdminOptions) error {
	if o.action == "nameservers" {
		if o.json {
			return writeJSON(a.out, map[string]any{"id": z.ID, "name": z.Name, "name_servers": z.NameServers}, a.terminal)
		}
		if len(z.NameServers) == 0 {
			a.println("No assigned nameservers returned for %s.", safeProfileText(z.Name))
		}
		for _, ns := range z.NameServers {
			a.println("%s", safeProfileText(ns))
		}
		return nil
	}
	if o.action == "status" {
		if z.Status == "" {
			return failf("Cloudflare did not return a zone status.")
		}
		if o.json {
			return writeJSON(a.out, map[string]any{"id": z.ID, "name": z.Name, "status": z.Status, "paused": z.Paused}, a.terminal)
		}
		extra := ""
		if z.Paused != nil && *z.Paused {
			extra = " (paused)"
		}
		a.println("%s  %s%s", safeProfileText(z.Name), safeProfileText(z.Status), extra)
		return nil
	}
	if o.json {
		return writeJSON(a.out, z, a.terminal)
	}
	a.println("Zone         %s (%s)", safeProfileText(z.Name), z.ID)
	a.println("Account      %s (%s)", safeProfileText(defaultText(z.AccountName, "-")), z.AccountID)
	a.println("Status       %s", safeProfileText(defaultText(z.Status, "unknown")))
	if z.Paused != nil {
		a.println("Paused       %t", *z.Paused)
	}
	a.println("Plan         %s", safeProfileText(defaultText(z.Plan, "unknown")))
	a.println("Setup        %s", safeProfileText(defaultText(z.Type, "unknown")))
	a.println("Nameservers  %s", safeProfileText(defaultText(strings.Join(z.NameServers, ", "), "none returned")))
	for _, item := range [][2]string{{"Created", z.CreatedOn}, {"Activated", z.ActivatedOn}, {"Modified", z.ModifiedOn}} {
		if item[1] != "" {
			a.println("%-12s %s", item[0], safeProfileText(item[1]))
		}
	}
	return nil
}
