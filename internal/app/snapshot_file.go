package app

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"
)

const snapshotMaxSize = 128 << 20

func (a *App) defaultSnapshotPath(id string) (string, error) {
	if !isHexID(id) {
		return "", failf("Invalid zone ID for snapshot.")
	}
	root := a.env.Get("XDG_STATE_HOME")
	if root == "" {
		root = filepath.Join(a.env.Get("HOME"), ".local", "state")
	}
	if !filepath.IsAbs(root) {
		return "", failf("Set an absolute XDG_STATE_HOME or HOME, or supply a snapshot file path.")
	}
	return filepath.Join(root, "cf", "snapshots", strings.ToLower(id)+".json"), nil
}

func saveZoneSnapshot(path string, s zoneSnapshot, useDefault bool) error {
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	if len(data)+1 > snapshotMaxSize {
		return failf("Snapshot exceeds the 128 MiB file limit.")
	}
	if useDefault {
		dir := filepath.Dir(path)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
		if info, err := os.Lstat(dir); err != nil || !info.IsDir() || info.Mode().Perm()&0o077 != 0 {
			return failf("Use a private snapshot directory (0700) at %q or specify --output.", dir)
		}
		// A plan change or a narrower token can make previously captured
		// settings unavailable. Keep the old baseline in that case.
		if _, err := os.Lstat(path); err == nil {
			old, err := readZoneSnapshot(path, zoneRef{ID: s.ZoneID, Name: s.Zone})
			if err != nil {
				return fmt.Errorf("cannot safely replace the existing baseline, use --output: %w", err)
			}
			for _, key := range s.Unavailable {
				if old.Settings[key] != nil || old.TLS[key] != nil {
					return failf("Previously recorded setting %q is unavailable. The baseline is unchanged. Use --output to save a separate snapshot.", key)
				}
			}
		}
	}
	return writeAtomicFile(path, 0o600, func(w io.Writer) error {
		_, err := w.Write(append(data, '\n'))
		return err
	})
}

func readZoneSnapshot(path string, zone zoneRef) (zoneSnapshot, error) {
	var s zoneSnapshot
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return s, failf("No snapshot at %q. Run cf snapshot create %s or supply --file.", path, zone.Name)
	}
	if err != nil {
		return s, err
	}
	if !info.Mode().IsRegular() || info.Size() > snapshotMaxSize {
		return s, failf("Specify a regular snapshot file of at most 128 MiB.")
	}
	data, err := readFilePrefix(path, snapshotMaxSize+1)
	if err != nil {
		return s, err
	}
	if len(data) > snapshotMaxSize || !utf8.Valid(data) || decodeJSON(data, &s) != nil ||
		s.Format != snapshotFormat || s.CreatedAt.IsZero() || s.DNS == nil || s.Redirects == nil ||
		s.Cache == nil || s.Settings == nil || s.TLS == nil || s.Unavailable == nil ||
		len(s.Settings)+len(s.TLS) == 0 {
		return s, failf("Expected a valid %s document from cf snapshot create.", snapshotFormat)
	}
	if !strings.EqualFold(s.ZoneID, zone.ID) || s.Zone != zone.Name {
		return s, failf("Snapshot does not belong to %s (%s).", zone.Name, zone.ID)
	}
	for i, record := range s.DNS {
		if s.DNS[i], err = snapshotDNSRecord(record, zone.Name); err != nil {
			return s, failf("Invalid DNS record %d in snapshot: %v", i+1, err)
		}
	}
	for action, rules := range map[string][]map[string]any{"redirect": s.Redirects, "set_cache_settings": s.Cache} {
		for i, rule := range rules {
			expr, _ := rule["expression"].(string)
			_, valid := rule["enabled"].(bool)
			params, _ := mapValue(rule["action_parameters"])
			if rule["action"] != action || !valid || strings.TrimSpace(expr) == "" || params == nil ||
				action == "redirect" && validateRedirectTarget(rule) != nil {
				return s, failf("Invalid %s rule %d in snapshot.", action, i+1)
			}
		}
	}
	for _, id := range s.Unavailable {
		if id == "" || s.TLS[id] != nil || s.Settings[id] != nil {
			return s, failf("Inconsistent setting coverage in snapshot.")
		}
	}
	return s, nil
}
