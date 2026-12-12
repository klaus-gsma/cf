package app

import (
	"fmt"
	"strings"
)

// Collect checks independently so a missing permission does not suppress
// findings from unrelated endpoints. The status comes from Cloudflare, not
// a separate guess at delegation based on nameserver suffixes.
func (a *App) checkDoctorZone(zone zoneRef, o doctorOptions, z *doctorZone) {
	switch z.Status {
	case "active":
		if o.dns && !zone.Paused {
			z.add("dns", "pass", "Cloudflare reports an active zone.")
		}
	case "pending":
		z.add("zone", "warn", "Activation pending. Check delegation or CNAME setup.")
	case "unknown":
		z.add("zone", "unknown", "Cloudflare did not report zone status.")
	default:
		z.add("zone", "warn", "The zone is not active.")
	}

	// Use one validated inventory for combined checks, including an empty
	// zone. Standalone checks can fetch only the records they need.
	var records []map[string]any
	var dnsErr error
	if o.dns || (o.mail && o.redirects) {
		records, dnsErr = a.fetchDNSRecords(a.ctx, zone.ID, "", "")
		if records == nil && dnsErr == nil {
			records = []map[string]any{}
		}
	}
	if o.dns {
		if dnsErr != nil {
			z.add("dns", "unknown", dnsErr.Error())
		} else {
			a.checkDoctorDNS(zone, records, z)
		}
	}
	if o.tls {
		r, err := a.tlsReport(zone, zone.Name)
		if err != nil {
			z.add("tls", "unknown", err.Error())
		} else {
			z.addTLS(r)
		}
	}
	if o.redirects {
		if dnsErr != nil {
			z.add("redirects", "unknown", "Cannot check redirect sources. "+dnsErr.Error())
		} else if r, err := a.auditRedirects(zone, records); err != nil {
			z.add("redirects", "unknown", err.Error())
		} else {
			z.addRedirects(r)
		}
	}
	if o.mail {
		if dnsErr != nil {
			z.add("mail", "unknown", "Cannot check mail records. "+dnsErr.Error())
		} else if checks, err := a.checkMailRecords(zone, zone.Name, o.selector, records); err != nil {
			z.add("mail", "unknown", err.Error())
		} else {
			for _, c := range checks {
				z.add("mail", c.Status, c.Kind+" · "+c.Message)
			}
		}
	}
}

func (a *App) checkDoctorDNS(zone zoneRef, records []map[string]any, z *doctorZone) {
	// NS visibility through a resolver is not authoritative delegation.
	// Partial setups may deliberately use a different nameserver provider.
	ns, err := dnsCheckLookup(a.ctx, zone.Name, "NS", false)
	switch {
	case err != nil:
		z.add("dns", "unknown", "Nameserver lookup failed. "+err.Error())
	case len(ns) == 0:
		z.add("dns", "warn", "No public NS answer at the zone apex. Check setup and delegation.")
	default:
		z.add("dns", "pass", "Public nameservers · "+strings.Join(ns, ", "))
	}
	for _, name := range []string{zone.Name, "www." + zone.Name} {
		if err := validateDNSBindResolvedName(name); err != nil {
			z.add("dns", "unknown", err.Error())
			continue
		}
		checks, err := a.checkDNSRecords(zone, name, "ADDRESS", records)
		if err != nil {
			z.add("dns", "unknown", err.Error())
			continue
		}
		for _, check := range checks {
			kind := check.Type
			if kind == "ADDRESS" {
				kind = "web records"
			}
			z.add("dns", check.Status, fmt.Sprintf("%s %s · %s", name, kind, check.Message))
		}
		if owner := matchingDNSNameRecords(records, name); !zone.Paused && !dnsAddressGroupIsEffectivelyProxied(owner) {
			for _, r := range owner {
				if dnsTypeSupportsProxy(stringValue(r["type"])) && r["proxied"] == false {
					z.add("dns", "warn", name+" is DNS-only. Check whether it should use the proxy.")
					break
				}
			}
		}
	}
}

func (z *doctorZone) addRedirects(r redirectAuditReport) {
	if r.ApexToWWW != "" {
		z.add("redirects", "pass", "Apex rule points to "+r.ApexToWWW)
	}
	if len(r.Findings) == 0 {
		message := fmt.Sprintf("No issues found in samples across %d enabled %s.", r.Enabled, settingsPlural(r.Enabled, "rule", "rules"))
		if r.Enabled == 0 {
			message = "No enabled Single Redirects."
		}
		z.add("redirects", "pass", message)
	}
	for _, f := range r.Findings {
		status := "warn"
		if f.Kind == "unknown" || f.Kind == "limit" {
			status = "unknown"
		}
		z.add("redirects", status, fmt.Sprintf("Rule %d (%s) · %s", f.Position, f.Kind, f.Message))
	}
}

func (z *doctorZone) addTLS(r tlsStatusReport) {
	switch r.Mode {
	case "strict":
		z.add("tls", "pass", "Full (strict) encryption.")
	case "origin_pull":
		z.add("tls", "pass", "Strict (SSL-Only Origin Pull) encryption.")
	case "off", "flexible", "full":
		z.add("tls", "warn", "Encryption mode "+r.Mode+" does not verify the origin certificate.")
	default:
		z.add("tls", "unknown", "Unknown encryption mode "+r.Mode+".")
	}
	if r.AlwaysHTTPS == "on" {
		z.add("tls", "pass", "Always Use HTTPS is on.")
	} else if r.AlwaysHTTPS == "off" {
		z.add("tls", "warn", "Always Use HTTPS is off. Check how HTTP is handled.")
	} else {
		z.add("tls", "unknown", "Unexpected Always Use HTTPS setting.")
	}
	if r.Covered {
		message := "Active edge certificate covers the apex."
		if r.ExpiresOn != "" {
			message += " Next expiry " + r.ExpiresOn + "."
		}
		z.add("tls", "pass", message)
	} else {
		z.add("tls", "warn", "No active edge certificate covers the apex.")
	}
	for _, warning := range r.Warnings {
		z.add("tls", "warn", warning)
	}
}
