package app

import "strings"

// Keep writes scoped to one explicit zone. A named zone must resolve exactly,
// even if the account also contains its parent or delegated child zones.
func (a *App) settingsSetZone(ref, account string) (zoneRef, error) {
	if account == "" {
		account = a.env.Get("CF_ACCOUNT_ID")
	}
	var accountID string
	if account != "" {
		selected, err := a.resolveAccount(a.ctx, account)
		if err != nil {
			return zoneRef{}, err
		}
		if !isHexID(selected.ID) {
			return zoneRef{}, failf("Cloudflare returned an invalid account ID.")
		}
		accountID = selected.ID
	}
	if accountID == "" && !isHexID(ref) {
		return a.resolveNamedZone(ref, accountID)
	}
	return a.resolveAPIZone(ref, accountID, false)
}

func (a *App) runSettingsSet(args []string) error {
	var zoneHint, account string
	var dryRun, asJSON bool
	var positional []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		flag, _, _ := strings.Cut(arg, "=")
		switch {
		case arg == "--json":
			asJSON = true
		case isDryRunFlag(arg):
			dryRun = true
		case flag == "--zone" || flag == "--zone-id" || flag == "--account" || flag == "--account-id":
			target := &zoneHint
			if strings.HasPrefix(flag, "--account") {
				target = &account
			}
			if *target != "" {
				return failf("Specify %s only once.", flag)
			}
			v, err := requiredOptionValue(args, &i)
			if err != nil {
				return err
			}
			*target = strings.TrimSpace(v)
		case strings.HasPrefix(arg, "-"):
			return failf("Unknown settings set option %q.", flag)
		default:
			positional = append(positional, arg)
		}
	}
	zoneHint = normalizeDNSName(zoneHint)
	if len(positional) != 2 || !settingsValidZoneSelector(zoneHint) || strings.Contains(zoneHint, "*") || strings.TrimSpace(positional[1]) == "" {
		return failf("Usage: cf settings set <setting.path> <value> --zone <name|id> [--dry-run] [--json]")
	}
	path, raw := positional[0], positional[1]
	if err := settingsValidatePath(path); err != nil {
		return err
	}
	zone, err := a.settingsSetZone(zoneHint, account)
	if err != nil {
		return err
	}
	id := settingsRoot(path)
	endpoint, err := settingsEndpoint(a.client.base, zone.ID, id)
	if err != nil {
		return err
	}
	scan := settingsScan{app: a}
	detail, _, err := scan.readZoneSetting(endpoint, id, 1, false)
	if err != nil {
		return err
	}
	values := map[string]any{id: detail["value"]}
	before, found := settingsLookup(values, path)
	if !found || before == nil {
		return failf("Setting %q is absent or has no current value on %s.", path, zone.Name)
	}
	kind := settingsValueType(before)
	var after any = raw
	switch kind {
	case "object":
		return failf("Choose a field within %s. Try cf settings get '%s.*' --zone %s.", path, path, zone.Name)
	case "string":
		// A value like min_tls_version 1.2 must stay a JSON string.
		if s, ok := settingsParseValue(raw).(string); ok {
			after = s
		}
	default:
		after = settingsParseValue(raw)
		if settingsValueType(after) != kind {
			return failf("Setting %q requires a JSON %s.", path, kind)
		}
	}
	action := "unchanged"
	if !settingsJSONEqual(before, after) {
		if detail["editable"] != true {
			return failf("Cloudflare did not mark %q as editable for %s.", id, zone.Name)
		}
		action = "planned"
		if !dryRun {
			settingsSetPath(values, path, after)
			if err := a.settingsPatch(zone.ID, id, values[id]); err != nil {
				uncertain, cause := settingsPatchFailureDetails(err)
				if uncertain {
					return plainExitf(3, "Could not confirm the change. Check cf settings get %s --zone %s before retrying. %v", path, zone.ID, cause)
				}
				return cause
			}
			action = "updated"
		}
	}
	if asJSON {
		return writeJSON(a.out, map[string]any{
			"action": action, "dry_run": dryRun, "zone": zone.Name, "zone_id": zone.ID,
			"path": path, "before": before, "after": after,
		}, a.terminal)
	}
	if action == "planned" {
		action = "Dry run: would update"
	}
	a.println("%s %s  %s  %s -> %s", action, safeProfileText(zone.Name), path, jsonString(before), jsonString(after))
	return nil
}
