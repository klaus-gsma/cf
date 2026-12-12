package app

import (
	"fmt"
	"io"
	"strings"
	"time"
)

const snapshotFormat = "cf.zone-snapshot/v1"

type zoneSnapshot struct {
	Format      string           `json:"format"`
	Zone        string           `json:"zone"`
	ZoneID      string           `json:"zone_id"`
	CreatedAt   time.Time        `json:"created_at"`
	DNS         []map[string]any `json:"dns"`
	Redirects   []map[string]any `json:"redirects"`
	Cache       []map[string]any `json:"cache"`
	TLS         map[string]any   `json:"tls"`
	Settings    map[string]any   `json:"settings"`
	Unavailable []string         `json:"unavailable_settings"`
}

type snapshotOptions struct {
	zones []string
	file  string
	json  bool
}

func parseSnapshotOptions(action string, args []string) (snapshotOptions, error) {
	var o snapshotOptions
	for i := 0; i < len(args); i++ {
		arg := args[i]
		flag, _, _ := strings.Cut(arg, "=")
		switch {
		case arg == "--json":
			o.json = true
		case action == "create" && flag == "--output", action == "diff" && flag == "--file":
			if o.file != "" {
				return o, failf("Specify %s only once.", flag)
			}
			path, err := requiredOptionValue(args, &i)
			if err != nil {
				return o, err
			}
			if path == "-" {
				return o, failf("Specify a regular JSON file for %s.", flag)
			}
			o.file = path
		case strings.HasPrefix(arg, "-"):
			return o, failf("Unknown snapshot %s option %q.", action, arg)
		default:
			if !isHexID(arg) {
				if _, err := normalizeCacheHost(arg); err != nil || strings.TrimSpace(arg) != arg {
					return o, failf("Supply a valid zone name or ID.")
				}
			}
			o.zones = append(o.zones, arg)
		}
	}
	want := 1
	if action == "compare" {
		want = 2
	}
	if len(o.zones) != want {
		return o, failf("Invalid arguments. Try cf snapshot %s --help.", action)
	}
	return o, nil
}

func (a *App) runSnapshot(args []string) error {
	if len(args) == 0 {
		_, err := io.WriteString(a.out, helpText(a.out, "snapshot"))
		return err
	}
	action := args[0]
	if action != "create" && action != "diff" && action != "compare" {
		return failf("Unknown snapshot command %q. Try cf snapshot --help.", action)
	}
	if len(args) == 1 {
		io.WriteString(a.out, helpText(a.out, "snapshot "+action))
		return silentExit(1)
	}
	o, err := parseSnapshotOptions(action, args[1:])
	if err != nil {
		return err
	}
	zone, err := a.resolveRedirectScope(o.zones[0])
	if err != nil {
		return err
	}
	zone.Name = normalizeDNSName(zone.Name)
	path := o.file
	if action != "compare" && path == "" {
		path, err = a.defaultSnapshotPath(zone.ID)
		if err != nil {
			return err
		}
	}

	var before zoneSnapshot
	switch action {
	case "diff":
		before, err = readZoneSnapshot(path, zone)
		if err != nil {
			return err
		}
	case "compare":
		other, err := a.resolveRedirectScope(o.zones[1])
		if err != nil {
			return err
		}
		other.Name = normalizeDNSName(other.Name)
		if strings.EqualFold(zone.ID, other.ID) {
			return failf("Choose two different zones for snapshot compare.")
		}
		before, err = a.captureSnapshot(zone)
		if err != nil {
			return fmt.Errorf("capture %s: %w", zone.Name, err)
		}
		zone = other
	}
	after, err := a.captureSnapshot(zone)
	if err != nil {
		return fmt.Errorf("capture %s: %w", zone.Name, err)
	}
	if action == "create" {
		if err := saveZoneSnapshot(path, after, o.file == ""); err != nil {
			return fmt.Errorf("save snapshot: %w", err)
		}
		summary := after.summary(path)
		if o.json {
			return writeJSON(a.out, summary, a.terminal)
		}
		a.println("Saved snapshot of %s  ·  %s", zone.Name, safeProfileText(path))
		for _, section := range snapshotSections {
			a.println("  %-20s %d", section.title, summary.Counts[section.key])
		}
		a.printSnapshotWarnings(after.Unavailable)
		return nil
	}
	report := compareSnapshots(before, after, path)
	if o.json {
		return writeJSON(a.out, report, a.terminal)
	}
	a.printSnapshotDiff(report)
	return nil
}

type snapshotSummary struct {
	Zone        string         `json:"zone"`
	ZoneID      string         `json:"zone_id"`
	CreatedAt   time.Time      `json:"created_at"`
	File        string         `json:"file,omitempty"`
	Counts      map[string]int `json:"counts"`
	Unavailable []string       `json:"unavailable_settings"`
}

func (s zoneSnapshot) summary(path string) snapshotSummary {
	return snapshotSummary{
		Zone: s.Zone, ZoneID: s.ZoneID, CreatedAt: s.CreatedAt, File: path,
		Unavailable: s.Unavailable,
		Counts: map[string]int{
			"dns": len(s.DNS), "redirects": len(s.Redirects), "tls": len(s.TLS),
			"settings": len(s.Settings), "cache": len(s.Cache),
		},
	}
}
