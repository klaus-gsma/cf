package app

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"
)

// Restrict the short fields printed verbatim in tables to API identifiers.
var tlsIdentifier = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)

// Keep the public projection small. In particular, a pack can also contain
// domain validation tokens that have no place in an inventory or diagnosis.
type tlsCertificatePack struct {
	ID        string     `json:"id"`
	Type      string     `json:"type"`
	Status    string     `json:"status"`
	Authority string     `json:"certificate_authority,omitempty"`
	Hosts     []string   `json:"hosts"`
	ExpiresOn *time.Time `json:"expires_on,omitempty"`
}

type tlsStatusReport struct {
	Zone        string   `json:"zone"`
	Hostname    string   `json:"hostname"`
	Paused      bool     `json:"paused"`
	Mode        string   `json:"ssl"`
	MinVersion  string   `json:"min_tls_version"`
	AlwaysHTTPS string   `json:"always_use_https"`
	HSTS        string   `json:"hsts"`
	Covered     bool     `json:"covered"`
	ActivePacks []string `json:"matching_active_packs"`
	ExpiresOn   string   `json:"expires_on,omitempty"`
	Warnings    []string `json:"warnings"`
}

func (a *App) runTLS(args []string) error {
	if len(args) == 0 {
		_, err := io.WriteString(a.out, helpText(a.out, "tls"))
		return err
	}
	action := args[0]
	if action != "status" && action != "certificates" && action != "check" {
		return failf("Unknown TLS command %q. Try cf tls --help.", action)
	}
	var target, hint string
	var asJSON bool
	for i := 1; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "--json":
			asJSON = true
		case action == "check" && (arg == "--zone" || strings.HasPrefix(arg, "--zone=")):
			if hint != "" {
				return failf("Specify --zone only once.")
			}
			value, err := requiredOptionValue(args, &i)
			if err != nil {
				return err
			}
			hint = value
		case strings.HasPrefix(arg, "-"):
			return failf("Unknown tls %s option %q.", action, arg)
		default:
			if target != "" || strings.TrimSpace(arg) == "" {
				return failf("Specify exactly one target. Try cf tls %s --help.", action)
			}
			target = arg
		}
	}
	if target == "" {
		return failf("Missing target. Try cf tls %s --help.", action)
	}
	var zone zoneRef
	var host string
	var err error
	if action == "check" {
		host, err = normalizeCacheHost(target)
		if err != nil || net.ParseIP(host) != nil || strings.TrimSpace(target) != target {
			return failf("Provide a fully qualified hostname, for example www.example.com.")
		}
		zone, err = a.resolveRedirectZone(host, defaultString(hint, a.env.Get("CF_ZONE_ID")))
	} else {
		zone, err = a.resolveRedirectScope(target)
		host = zone.Name
	}
	if err != nil {
		return err
	}
	if action == "certificates" {
		packs, err := a.tlsCertificatePacks(zone.ID)
		if err != nil {
			return err
		}
		if asJSON {
			return writeJSON(a.out, packs, a.terminal)
		}
		a.println("Edge certificate packs for %s (%d)", zone.Name, len(packs))
		for _, pack := range packs {
			expiry := "unknown"
			if pack.ExpiresOn != nil {
				expiry = pack.ExpiresOn.UTC().Format(time.RFC3339)
			}
			a.println("  %s  %s  %s  expires %s  id=%s", pack.Status, defaultString(pack.Type, "-"), defaultString(pack.Authority, "-"), expiry, pack.ID)
			a.println("    %s", strings.Join(pack.Hosts, ", "))
		}
		return nil
	}
	report, err := a.tlsReport(zone, host)
	if err != nil {
		return err
	}
	if report.Paused {
		report.Warnings = append(report.Warnings, "Cloudflare is paused. TLS settings and certificate coverage describe configuration only. Web traffic goes directly to the origin.")
	}
	if asJSON {
		return writeJSON(a.out, report, a.terminal)
	}
	coverage := "no active pack matches"
	if report.Covered {
		coverage = "covered by " + strings.Join(report.ActivePacks, ", ")
	}
	mode := report.Mode
	if mode == "strict" {
		mode = "Full (strict)"
	}
	if host == zone.Name {
		a.println("TLS settings for %s", zone.Name)
	} else {
		a.println("%s · TLS settings for %s", host, zone.Name)
	}
	a.println("  Encryption         %s", mode)
	a.println("  Minimum TLS        %s", report.MinVersion)
	a.println("  Always Use HTTPS   %s", report.AlwaysHTTPS)
	a.println("  HSTS               %s", report.HSTS)
	a.println("  Edge certificate   %s", coverage)
	if report.ExpiresOn != "" {
		a.println("  Next expiry        %s", report.ExpiresOn)
	}
	for _, warning := range report.Warnings {
		a.println("  ! %s", warning)
	}
	a.println("Edge coverage requires proxied traffic. No TLS connection was made.")
	return nil
}

func (a *App) tlsCertificatePacks(zoneID string) ([]tlsCertificatePack, error) {
	base := a.client.base + "/zones/" + zoneID + "/ssl/certificate_packs?status=all"
	endpoint := base
	packs := []tlsCertificatePack{}
	seen := make(map[string]bool)
	var pagination apiPagination
	for number := 1; number <= 1000; number++ {
		result, err := a.client.request(a.ctx, http.MethodGet, endpoint, nil, nil, nil, 0)
		if err != nil {
			return nil, err
		}
		var page apiPage
		if err := decodeJSON(result.Body, &page); result.Status < 200 || result.Status >= 300 ||
			err != nil || page.Success == nil || !*page.Success || page.Result == nil {
			if _, err := a.client.decodeJSONResponse(result, http.MethodGet, endpoint); err != nil {
				return nil, err
			}
			return nil, failf("Cloudflare returned an invalid certificate pack listing.")
		}
		for _, raw := range page.Result {
			pack, err := decodeTLSPack(raw)
			if err != nil {
				return nil, err
			}
			if seen[pack.ID] {
				return nil, failf("Cloudflare repeated a certificate pack during pagination.")
			}
			seen[pack.ID] = true
			packs = append(packs, pack)
		}
		endpoint, err = pagination.next(base, &page, number, len(packs))
		if err != nil {
			return nil, err
		}
		if endpoint == "" {
			return packs, nil
		}
	}
	return nil, failf("Certificate pack listing exceeded 1000 pages.")
}

func decodeTLSPack(raw any) (tlsCertificatePack, error) {
	var wire struct {
		tlsCertificatePack
		Certificates []struct {
			ExpiresOn *time.Time `json:"expires_on"`
		} `json:"certificates"`
	}
	err := decodeJSON(compactJSON(raw), &wire)
	pack := wire.tlsCertificatePack
	if err != nil || !tlsIdentifier.MatchString(pack.ID) || !tlsIdentifier.MatchString(pack.Status) ||
		pack.Type != "" && !tlsIdentifier.MatchString(pack.Type) || pack.Authority != "" && !tlsIdentifier.MatchString(pack.Authority) ||
		pack.Status == "active" && len(pack.Hosts) == 0 {
		return tlsCertificatePack{}, failf("Cloudflare returned an invalid certificate pack.")
	}
	for _, host := range pack.Hosts {
		if _, err := normalizeCacheHost(strings.TrimPrefix(host, "*.")); err != nil || strings.TrimSpace(host) != host {
			return tlsCertificatePack{}, failf("Cloudflare returned an invalid certificate hostname.")
		}
	}
	// A pack expires with the first of its constituent certificates.
	for _, cert := range wire.Certificates {
		if expiry := cert.ExpiresOn; expiry != nil && (pack.ExpiresOn == nil || expiry.Before(*pack.ExpiresOn)) {
			pack.ExpiresOn = expiry
		}
	}
	return pack, nil
}

// Both the HSTS object and its enabled bit are optional. A malformed
// object or a present, non-boolean value is not an omitted setting.
func tlsHSTSSetting(value any) (string, bool) {
	header, ok := value.(map[string]any)
	if !ok {
		return "", false
	}
	raw, exists := header["strict_transport_security"]
	if !exists {
		return "unknown", true
	}
	hsts, ok := raw.(map[string]any)
	if !ok {
		return "", false
	}
	raw, exists = hsts["enabled"]
	if !exists {
		return "unknown", true
	}
	enabled, ok := raw.(bool)
	if !ok {
		return "", false
	}
	if enabled {
		return "on", true
	}
	return "off", true
}

func (a *App) tlsReport(zone zoneRef, host string) (tlsStatusReport, error) {
	r := tlsStatusReport{Zone: zone.Name, Hostname: host, Paused: zone.Paused, ActivePacks: []string{}, Warnings: []string{}}
	scan := settingsScan{app: a}
	ids := []string{"ssl", "min_tls_version", "always_use_https", "security_header"}
	zones := []settingsZoneWithAccount{{Zone: settingsZone{ID: zone.ID, Name: zone.Name}}}
	rows, err := scan.read(zones, ids)
	if err != nil {
		return r, err
	}
	for _, id := range ids {
		if failure := rows[0].readError(id); failure != nil {
			return r, plainExitf(3, "Cannot read TLS setting %s. %s", id, failure.Message)
		}
	}
	settings := rows[0].Settings
	r.Mode, _ = settings["ssl"].(string)
	r.MinVersion, _ = settings["min_tls_version"].(string)
	r.AlwaysHTTPS, _ = settings["always_use_https"].(string)
	hsts, valid := tlsHSTSSetting(settings["security_header"])
	if !valid || !tlsIdentifier.MatchString(r.Mode) || !tlsIdentifier.MatchString(r.MinVersion) ||
		(r.AlwaysHTTPS != "on" && r.AlwaysHTTPS != "off") {
		return r, failf("Cloudflare returned incomplete TLS settings for %s.", zone.Name)
	}
	r.HSTS = hsts
	if hsts == "unknown" {
		r.Warnings = append(r.Warnings, "Cloudflare did not report whether HSTS is enabled.")
	}
	packs, err := a.tlsCertificatePacks(zone.ID)
	if err != nil {
		return r, err
	}
	r.coverage(packs, scan.now())
	return r, nil
}

func (r *tlsStatusReport) coverage(packs []tlsCertificatePack, now time.Time) {
	// A TLS wildcard replaces exactly one leftmost hostname label.
	host := normalizeDNSName(r.Hostname)
	_, suffix, _ := strings.Cut(host, ".")
	matches := func(name string) bool {
		name = normalizeDNSName(name)
		return name == host || name == "*."+suffix
	}
	var next *time.Time
	for _, pack := range packs {
		if pack.Status != "active" || !slices.ContainsFunc(pack.Hosts, matches) {
			continue
		}
		if pack.ExpiresOn != nil && !pack.ExpiresOn.After(now) {
			continue
		}
		r.ActivePacks = append(r.ActivePacks, pack.ID)
		if pack.ExpiresOn == nil {
			r.Warnings = append(r.Warnings, fmt.Sprintf("No expiry reported for active pack %s.", pack.ID))
		} else if next == nil || pack.ExpiresOn.Before(*next) {
			next = pack.ExpiresOn
		}
	}
	r.Covered = len(r.ActivePacks) > 0
	if next != nil {
		r.ExpiresOn = next.UTC().Format(time.RFC3339)
		if next.Sub(now) <= 14*24*time.Hour {
			r.Warnings = append(r.Warnings, "A matching certificate pack expires within 14 days.")
		}
	}
}
