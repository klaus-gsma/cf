package app

import (
	"net/url"
	"os/exec"
	"runtime"
	"sort"
	"strings"
)

const cloudflareDashboardBase = "https://dash.cloudflare.com"

func (a *App) runOpen(args []string) error {
	if len(args) < 1 || len(args) > 2 {
		return failf("Usage: cf open <zone-name|zone-id> [dns]")
	}
	destination := ""
	if len(args) == 2 {
		destination = strings.ToLower(strings.TrimSpace(args[1]))
		if destination != "dns" {
			return failf("Unknown Cloudflare dashboard destination '%s'; expected dns.", args[1])
		}
	}
	zone, err := a.resolveOpenZone(strings.TrimSpace(args[0]))
	if err != nil {
		return err
	}
	target, err := cloudflareZoneDashboardURL(zone, destination)
	if err != nil {
		return err
	}
	opener := a.openURL
	if opener == nil {
		opener = openDefaultBrowser
	}
	if err := opener(target); err != nil {
		return failf("Unable to open the default browser: %v\nDashboard URL: %s", err, target)
	}
	a.println("Opened %s", target)
	return nil
}

func (a *App) resolveOpenZone(reference string) (zoneRef, error) {
	if reference == "" {
		return zoneRef{}, failf("Zone name or ID cannot be empty.")
	}
	if isHexID(reference) {
		zone, err := a.hydrateZoneRef(a.ctx, zoneRef{ID: strings.ToLower(reference), Name: strings.ToLower(reference)})
		if err != nil {
			return zoneRef{}, err
		}
		return validateOpenZone(zone)
	}

	name := normalizeDNSName(reference)
	if err := validateDNSBindResolvedName(name); err != nil {
		return zoneRef{}, failf("Invalid zone name '%s': %v", reference, err)
	}
	accountID, err := a.openAccountFilter()
	if err != nil {
		return zoneRef{}, err
	}
	zones, err := a.fetchZones(a.ctx, accountID, "")
	if err != nil {
		return zoneRef{}, err
	}
	matches := make([]zoneRef, 0, 1)
	for _, zone := range zones {
		if normalizeDNSName(zone.Name) == name {
			matches = append(matches, zone)
		}
	}
	switch len(matches) {
	case 0:
		if accountID != "" {
			return zoneRef{}, failf("Could not find zone '%s' in the selected Cloudflare account (or token lacks Zone Read).", name)
		}
		return zoneRef{}, failf("Could not find Cloudflare zone '%s' (or token lacks Zone Read).", name)
	case 1:
		return validateOpenZone(matches[0])
	default:
		accounts := make([]string, 0, len(matches))
		for _, zone := range matches {
			label := zone.AccountID
			if zone.AccountName != "" {
				label = zone.AccountName + " (" + zone.AccountID + ")"
			}
			accounts = append(accounts, label)
		}
		sort.Strings(accounts)
		return zoneRef{}, failf("Zone '%s' exists in more than one accessible account; select one with 'cf use <account-id>' and retry. Matches: %s", name, strings.Join(accounts, ", "))
	}
}

func (a *App) openAccountFilter() (string, error) {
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
	return strings.ToLower(account.ID), nil
}

func validateOpenZone(zone zoneRef) (zoneRef, error) {
	zone.ID = strings.ToLower(strings.TrimSpace(zone.ID))
	zone.Name = normalizeDNSName(strings.TrimSpace(zone.Name))
	zone.AccountID = strings.ToLower(strings.TrimSpace(zone.AccountID))
	if !isHexID(zone.ID) {
		return zoneRef{}, failf("Cloudflare returned a zone without a valid zone ID.")
	}
	if zone.Name == "" || isHexID(zone.Name) {
		return zoneRef{}, failf("Cloudflare returned zone %s without a valid name.", zone.ID)
	}
	if !isHexID(zone.AccountID) {
		return zoneRef{}, failf("Cloudflare returned zone '%s' without a valid account ID.", zone.Name)
	}
	return zone, nil
}

func cloudflareZoneDashboardURL(zone zoneRef, destination string) (string, error) {
	zone, err := validateOpenZone(zone)
	if err != nil {
		return "", err
	}
	target := cloudflareDashboardBase + "/" + zone.AccountID + "/" + url.PathEscape(zone.Name)
	if destination == "dns" {
		target += "/dns/records"
	}
	return target, nil
}

func openDefaultBrowser(target string) error {
	var command *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		command = sanitizedCommand("open", target)
	case "windows":
		command = sanitizedCommand("rundll32", "url.dll,FileProtocolHandler", target)
	default:
		command = sanitizedCommand("xdg-open", target)
	}
	return command.Run()
}
