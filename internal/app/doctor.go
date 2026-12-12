package app

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
	"time"
)

type doctorOptions struct {
	zone, account, selector      string
	dns, tls, redirects, mail    bool
	allZones, warningsOnly, json bool
}

func parseDoctor(args []string) (doctorOptions, error) {
	var o doctorOptions
	for i := 0; i < len(args); i++ {
		arg := args[i]
		flag, _, _ := strings.Cut(arg, "=")
		switch {
		case arg == "--dns":
			o.dns = true
		case arg == "--tls":
			o.tls = true
		case arg == "--redirects":
			o.redirects = true
		case arg == "--mail":
			o.mail = true
		case arg == "--json":
			o.json = true
		case arg == "--all-zones":
			o.allZones = true
		case arg == "--warnings-only":
			o.warningsOnly = true
		case flag == "--account" || flag == "--account-id":
			if o.account != "" {
				return o, failf("Pass --account only once.")
			}
			account, err := requiredOptionValue(args, &i)
			if err != nil {
				return o, err
			}
			o.account = strings.TrimSpace(account)
		case flag == "--selector":
			selector, err := requiredOptionValue(args, &i)
			if err != nil {
				return o, err
			}
			if o.selector != "" || !validMailSelector(selector) {
				return o, failf("Supply one valid DKIM selector with --selector.")
			}
			o.selector = selector
		case strings.HasPrefix(arg, "-"):
			return o, failf("Unknown doctor option %q. Try cf doctor --help.", flag)
		default:
			_, err := normalizeCacheHost(arg)
			if o.zone != "" || strings.TrimSpace(arg) != arg || (!isHexID(arg) && (err != nil || net.ParseIP(normalizeDNSName(arg)) != nil)) {
				return o, failf("Supply one zone name or ID, or use --all-zones.")
			}
			o.zone = normalizeDNSName(arg)
		}
	}
	if (o.zone != "") == o.allZones {
		return o, failf("Choose one zone or --all-zones. Try cf doctor --help.")
	}
	if !o.dns && !o.mail && !o.tls && !o.redirects {
		o.dns, o.mail, o.tls, o.redirects = true, true, true, true
	}
	if !o.mail && o.selector != "" {
		return o, failf("--selector requires mail checks. Include --mail or run all checks.")
	}
	return o, nil
}

func (a *App) doctorZones(o doctorOptions) ([]zoneRef, error) {
	if o.account == "" && !o.allZones {
		zone, err := a.resolveRedirectScope(o.zone)
		if err != nil {
			return nil, err
		}
		return []zoneRef{zone}, nil
	}
	account, err := a.resolveAccount(a.ctx, o.account)
	if err != nil {
		return nil, err
	}
	if !isHexID(account.ID) {
		return nil, failf("Cloudflare returned an invalid account ID.")
	}
	if !o.allZones {
		zone, err := a.resolveAPIZone(o.zone, account.ID, false)
		if err != nil {
			return nil, err
		}
		return []zoneRef{zone}, nil
	}
	zones, err := a.fetchZonesStrictPagination(a.ctx, account.ID, "")
	if err != nil {
		return nil, err
	}
	if len(zones) == 0 {
		return nil, plainExitf(3, "No zones found in the selected account.")
	}
	slices.SortFunc(zones, func(x, y zoneRef) int {
		if byName := strings.Compare(x.Name, y.Name); byName != 0 {
			return byName
		}
		return strings.Compare(x.ID, y.ID)
	})
	return zones, nil
}

// Share the API quota across all requested checks. Account scans can involve
// several reads per zone plus paginated DNS. Do not continue issuing requests
// after account-wide throttling or authentication failure.
type doctorReader struct {
	app       *App
	remaining int
	pace      bool
	next      time.Time
	stopped   error
}

func (r *doctorReader) Do(ctx context.Context, req request) (response, error) {
	if r.stopped != nil {
		return response{}, r.stopped
	}
	if req.Method != http.MethodGet {
		return response{}, fmt.Errorf("doctor only supports reads")
	}
	if delay := time.Until(r.next); delay > 0 {
		if err := r.app.client.waitForRetry(ctx, delay); err != nil {
			return response{}, err
		}
	}
	start := time.Now()
	resp, err := r.app.client.transport.Do(ctx, req)
	if err != nil {
		return response{}, err
	}
	if resp.Status == http.StatusTooManyRequests || resp.Status == http.StatusUnauthorized {
		r.stopped = fmt.Errorf("checks stopped after HTTP %d (%s)", resp.Status, http.StatusText(resp.Status))
	}
	if r.pace {
		r.next = start.Add(5 * time.Minute / settingsReadBudget)
	}
	r.remaining = max(0, r.remaining-1)
	if delay := settingsQuotaDelay(resp.Headers, r.remaining); delay > 0 {
		if until := time.Now().Add(delay); until.After(r.next) {
			r.next = until
		}
	}
	return resp, nil
}

type doctorCheck struct {
	Group   string `json:"group"`
	Status  string `json:"status"`
	Message string `json:"message"`
}

type doctorZone struct {
	Name      string        `json:"name"`
	ID        string        `json:"zone_id"`
	AccountID string        `json:"account_id"`
	Plan      string        `json:"plan,omitempty"`
	Status    string        `json:"status"`
	Paused    bool          `json:"paused"`
	Checks    []doctorCheck `json:"checks"`
}

type doctorSummary struct {
	Zones    int `json:"zones"`
	Passed   int `json:"passed"`
	Warnings int `json:"warnings"`
	Unknown  int `json:"unknown"`
}

type doctorReport struct {
	Summary doctorSummary `json:"summary"`
	Zones   []doctorZone  `json:"zones"`
}

func (z *doctorZone) add(group, status, message string) {
	if status != "pass" && status != "warn" {
		status = "unknown"
	}
	z.Checks = append(z.Checks, doctorCheck{Group: group, Status: status, Message: strings.Join(strings.Fields(message), " ")})
}

func (report *doctorReport) appendZone(z doctorZone, warningsOnly bool) {
	report.Summary.Zones++
	for _, c := range z.Checks {
		switch c.Status {
		case "pass":
			report.Summary.Passed++
		case "warn":
			report.Summary.Warnings++
		default:
			report.Summary.Unknown++
		}
	}
	if warningsOnly {
		z.Checks = slices.DeleteFunc(z.Checks, func(c doctorCheck) bool { return c.Status == "pass" })
		if len(z.Checks) == 0 {
			return
		}
	}
	report.Zones = append(report.Zones, z)
}

func (a *App) runDoctor(args []string) error {
	if len(args) == 0 {
		io.WriteString(a.out, helpText(a.out, "doctor"))
		return silentExit(1)
	}
	o, err := parseDoctor(args)
	if err != nil {
		return err
	}
	zones, err := a.doctorZones(o)
	if err != nil {
		return err
	}
	perZone := 0
	if o.dns || o.mail || o.redirects {
		perZone++ // Shared DNS snapshot.
	}
	if o.mail && !o.dns && !o.redirects {
		perZone = 3 // Exact mail owners.
	}
	if o.redirects {
		perZone++
	}
	if o.tls {
		perZone += 5 // Four settings and certificate packs.
	}
	reads := len(zones) * perZone
	reader := &doctorReader{app: a, remaining: reads, pace: reads > settingsReadBudget}
	worker, client := *a, *a.client
	worker.client, client.transport = &client, reader
	report := doctorReport{Zones: []doctorZone{}}
	for _, zone := range zones {
		if err := a.ctx.Err(); err != nil {
			return err
		}
		z := doctorZone{ID: zone.ID, Name: normalizeDNSName(zone.Name), AccountID: zone.AccountID, Plan: zone.Plan, Status: defaultString(zone.Status, "unknown"), Paused: zone.Paused}
		if z.Paused {
			z.add("zone", "warn", "Cloudflare is paused. Web traffic bypasses the proxy. Edge TLS and redirects describe configuration only.")
		}
		if reader.stopped != nil {
			z.add("zone", "unknown", "Skipped, "+reader.stopped.Error())
		} else if name, err := normalizeCacheHost(zone.Name); err != nil || name != z.Name || net.ParseIP(z.Name) != nil {
			z.add("zone", "unknown", "Invalid zone name returned by Cloudflare.")
		} else {
			zone.Name = z.Name
			worker.checkDoctorZone(zone, o, &z)
		}
		report.appendZone(z, o.warningsOnly)
	}
	if err := a.ctx.Err(); err != nil {
		return err
	}
	if o.json {
		if err := writeJSON(a.out, report, a.terminal); err != nil {
			return err
		}
	} else {
		a.printDoctor(report)
	}
	if report.Summary.Unknown > 0 {
		return plainExitf(3, "Incomplete diagnosis. Unverified checks: %d.", report.Summary.Unknown)
	}
	return nil
}

func (a *App) printDoctor(report doctorReport) {
	marks := map[string]string{"pass": "✓", "warn": "!", "unknown": "?"}
	groups := map[string]string{"zone": "Zone", "dns": "DNS", "tls": "SSL/TLS", "mail": "Email", "redirects": "Redirects"}
	for _, z := range report.Zones {
		a.println("%s  ·  %s  ·  %s", safeProfileText(z.Name), safeProfileText(defaultString(z.Plan, "plan unknown")), safeProfileText(z.Status))
		last := ""
		for _, c := range z.Checks {
			if c.Group != last {
				a.println("  %s", groups[c.Group])
				last = c.Group
			}
			a.println("    %s %s", marks[c.Status], safeProfileText(c.Message))
		}
		a.println("")
	}
	s := report.Summary
	a.println("Summary  %d passed · %d %s · %d unknown · %d %s", s.Passed, s.Warnings, settingsPlural(s.Warnings, "warning", "warnings"), s.Unknown, s.Zones, settingsPlural(s.Zones, "zone", "zones"))
}
