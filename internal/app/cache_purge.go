package app

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Cloudflare applies the same request limit to hostname, tag and prefix purges.
const cachePurgeBatchSize = 100

type cachePurgeOptions struct {
	zone       string
	savedZone  bool
	selector   string
	values     []string
	dryRun     bool
	jsonOutput bool
}

func parseCachePurge(args []string, defaultZone string) (cachePurgeOptions, error) {
	var o cachePurgeOptions
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch arg {
		case "--dry-run", "-n":
			o.dryRun = true
			continue
		case "--json":
			o.jsonOutput = true
			continue
		}

		flag, value := "--zone", arg // A positional argument selects the zone.
		if strings.HasPrefix(arg, "-") {
			flag, _, _ = strings.Cut(arg, "=")
			switch flag {
			case "--zone", "--host", "--tag", "--prefix", "--url":
			default:
				return o, failf("Unknown cache purge option %q.", flag)
			}
			var err error
			value, err = requiredOptionValue(args, &i)
			if err != nil {
				return o, err
			}
		} else if strings.TrimSpace(value) == "" {
			return o, failf("%s requires a non-empty value.", flag)
		}
		if flag == "--zone" {
			if o.zone != "" {
				return o, failf("Specify the zone once, either positionally or with --zone.")
			}
			o.zone = value
			continue
		}
		if o.selector != "" && o.selector != flag {
			return o, failf("Use one cache purge selector per command; %s and %s cannot be combined.", o.selector, flag)
		}
		if err := validateCachePurgeValue(flag, value); err != nil {
			return o, err
		}
		o.selector = flag
		o.values = append(o.values, value)
	}
	if o.zone == "" {
		// A saved zone can outlive a change of account. Never infer the target
		// of a full-zone write from that default.
		if o.selector == "" && !o.dryRun {
			return o, failf("A full cache purge requires an explicit zone. Pass a zone name or ID, or use --zone. Use --dry-run to preview.")
		}
		o.zone = defaultZone
		o.savedZone = true
	}
	if o.zone == "" {
		return o, failf("Specify a zone name or ID, use --zone, or set CF_ZONE_ID.")
	}
	limit := cachePurgeBatchSize
	if o.selector == "--url" {
		limit = 500 // Cloudflare applies the zone plan's lower limit if appropriate.
	}
	if len(o.values) > limit {
		return o, failf("Too many %s values for a single purge request (maximum %d).", o.selector, limit)
	}
	return o, nil
}

func validateCachePurgeValue(flag, value string) error {
	if !utf8.ValidString(value) || strings.IndexFunc(value, func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r)
	}) >= 0 {
		return failf("%s requires a UTF-8 value without spaces or control characters.", flag)
	}
	switch flag {
	case "--host":
		_, err := normalizeCacheHost(value)
		return err
	case "--tag":
		if len(value) > 1024 || strings.Contains(value, ",") || strings.IndexFunc(value, func(r rune) bool { return r > '~' }) >= 0 {
			return failf("Pass one printable ASCII cache tag of up to 1024 characters per --tag.")
		}
	case "--prefix":
		host, _, _ := strings.Cut(value, "/")
		if _, err := normalizeCacheHost(host); err != nil || strings.ContainsAny(value, "?#\\") || strings.Count(value, "/") > 31 {
			return failf("--prefix requires a hostname or hostname/path with at most 31 path separators, without a scheme, query, or fragment.")
		}
	case "--url":
		u, err := url.Parse(value)
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Hostname() == "" || u.User != nil || strings.ContainsAny(value, "#*\\") {
			return failf("--url requires an absolute HTTP or HTTPS URL without credentials, wildcards, or a fragment.")
		}
	}
	return nil
}

func (o cachePurgeOptions) body() map[string]any {
	if o.selector == "" {
		return map[string]any{"purge_everything": true}
	}
	field := map[string]string{"--url": "files", "--prefix": "prefixes", "--host": "hosts", "--tag": "tags"}[o.selector]
	return map[string]any{field: o.values}
}

func (a *App) submitCachePurge(zoneID string, body map[string]any) (map[string]any, error) {
	return a.client.requestJSON(a.ctx, http.MethodPost, a.client.base+"/zones/"+zoneID+"/purge_cache", body)
}

func (a *App) runCachePurge(args []string) error {
	o, err := parseCachePurge(args, a.env.Get("CF_ZONE_ID"))
	if err != nil {
		return err
	}
	zone := zoneRef{ID: strings.ToLower(o.zone), Name: o.zone}
	if !isHexID(o.zone) {
		name, err := normalizeCacheHost(o.zone)
		if err != nil {
			return failf("Supply an exact zone name or a 32-character zone ID.")
		}
		accountID, err := a.defaultAccountFilter()
		if err != nil {
			return err
		}
		zone, err = a.resolveNamedZone(name, accountID)
		if err != nil {
			return err
		}
	} else if o.savedZone {
		// Verify a saved ID against the selected account. An explicit ID
		// continues to work with a token that has only Cache Purge.
		zone, err = a.resolveZone(a.ctx, "", "")
		if err != nil {
			return err
		}
	}

	body := o.body()
	report := map[string]any{"zone": map[string]string{"id": zone.ID, "name": zone.Name}, "dry_run": o.dryRun, "request": body}
	if !o.dryRun {
		envelope, err := a.submitCachePurge(zone.ID, body)
		if err != nil {
			return err
		}
		report["result"] = envelopeResult(envelope)
	}
	if o.jsonOutput {
		return writeJSON(a.out, report, a.terminal)
	}
	status := "Purge accepted"
	if o.dryRun {
		status = "Dry run"
	}
	_, err = fmt.Fprintf(a.out, "%s for zone %s: %s\n", status, zone.Name, jsonString(body))
	return err
}
