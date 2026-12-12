package app

import (
	"fmt"
	"math"
	"net/http"
	"strings"
)

func (a *App) tokenList(base string, includeExpired bool) ([]map[string]any, error) {
	if includeExpired {
		base = appendQuery(base, "include_expired", "true")
	}
	return a.tokenObjects(base, true)
}

// Token lists use page pagination; the permission catalogue is unpaginated.
// If a catalogue response supplies page totals, follow them rather than silently
// using only its first page. Every collection is read completely before writes.
func (a *App) tokenObjects(endpoint string, paginated bool) ([]map[string]any, error) {
	items := []map[string]any{}
	seen := map[string]bool{}
	totals := map[string]float64{}
	pageSize := 50.0
	for page := 1; page <= 1000; page++ {
		url := endpoint
		if paginated || page > 1 {
			url = appendQuery(appendQuery(url, "page", fmt.Sprint(page)), "per_page", fmt.Sprint(int(pageSize)))
		}
		envelope, err := a.client.requestJSON(a.ctx, http.MethodGet, url, nil)
		if err != nil {
			return nil, err
		}
		raw, err := envelopeResultArray(envelope)
		if err != nil {
			return nil, err
		}
		for _, entry := range raw {
			item, ok := entry.(map[string]any)
			id, idOK := item["id"].(string)
			if !ok || !idOK || !isHexID(id) || seen[strings.ToLower(id)] {
				return nil, failf("Cloudflare returned an invalid or repeated token/permission ID.")
			}
			seen[strings.ToLower(id)] = true
			items = append(items, item)
		}
		info, ok := envelope["result_info"].(map[string]any)
		if envelope["result_info"] != nil && !ok {
			return nil, failf("Cloudflare returned invalid token pagination metadata.")
		}
		for key := range totals {
			if info[key] == nil {
				return nil, failf("Cloudflare omitted token pagination totals on a later page.")
			}
		}
		for _, key := range []string{"page", "per_page", "total_count", "total_pages"} {
			if value := info[key]; value != nil {
				n, valid := parseJSONNumber(value)
				if !valid || n < 0 || math.IsInf(n, 0) || math.IsNaN(n) || math.Trunc(n) != n || key == "page" && n != float64(page) || key == "per_page" && n == 0 {
					return nil, failf("Cloudflare returned invalid token pagination %s.", key)
				}
				if key == "total_count" || key == "total_pages" {
					if previous, found := totals[key]; found && previous != n {
						return nil, failf("Cloudflare token pagination changed while reading; rerun to obtain a complete list.")
					}
					totals[key] = n
				}
			}
		}
		if size, present := parseJSONNumber(info["per_page"]); present {
			if size > 1000 || page > 1 && size != pageSize {
				return nil, failf("Cloudflare returned an unsupported or changing token page size.")
			}
			pageSize = size
		}
		total, hasTotal := parseJSONNumber(info["total_count"])
		pages, hasPages := parseJSONNumber(info["total_pages"])
		if hasPages && (pages == 0 && len(items) != 0 || pages > 0 && float64(page) > pages) {
			return nil, failf("Cloudflare returned inconsistent token page counts.")
		}
		if hasTotal {
			if float64(len(items)) > total || len(raw) == 0 && float64(len(items)) < total {
				return nil, failf("Cloudflare returned an incomplete token list.")
			}
			if float64(len(items)) == total {
				if hasPages && float64(page) < pages {
					return nil, failf("Cloudflare returned inconsistent token pagination totals.")
				}
				return items, nil
			}
			if hasPages && float64(page) >= pages {
				return nil, failf("Cloudflare returned an incomplete token list.")
			}
		} else if hasPages {
			if float64(page) >= pages {
				return items, nil
			}
			if len(raw) == 0 {
				return nil, failf("Cloudflare returned an incomplete token page.")
			}
		} else if !paginated {
			return items, nil
		} else {
			if float64(len(raw)) < pageSize {
				return items, nil
			}
		}
		if !paginated && page == 1 && info["per_page"] == nil {
			return nil, failf("Cloudflare returned a paginated token permission catalogue without a page size; cannot continue safely.")
		}
	}
	return nil, failf("Token pagination exceeded 1000 pages; no changes were made.")
}

func (a *App) tokenPermissionCatalog(accountID string) ([]map[string]any, error) {
	return a.tokenObjects(a.client.base+"/accounts/"+accountID+"/tokens/permission_groups", false)
}

func tokenFindPermission(catalog []map[string]any, hint string) (map[string]any, error) {
	for _, item := range catalog {
		if strings.EqualFold(stringValue(item["id"]), hint) {
			return item, nil
		}
	}
	var found map[string]any
	for _, item := range catalog {
		if strings.EqualFold(stringValue(item["name"]), hint) {
			if found != nil {
				return nil, failf("Token permission name %q is ambiguous; select its ID from cf token permissions list.", hint)
			}
			found = item
		}
	}
	if found == nil {
		return nil, failf("Token permission %q was not found in this account's token catalogue; use cf token permissions list.", hint)
	}
	return found, nil
}

func tokenPermissionScopes(permission map[string]any) []string {
	var scopes []string
	switch raw := permission["scopes"].(type) {
	case []any:
		for _, scope := range raw {
			if text, ok := scope.(string); ok && text != "" {
				scopes = append(scopes, text)
			}
		}
	case []string:
		scopes = append(scopes, raw...)
	case string:
		scopes = strings.FieldsFunc(raw, func(r rune) bool { return r == ',' || r == ' ' })
	}
	return scopes
}

func (a *App) showTokenPermissions(account accountRef, o tokenOptions) error {
	catalog, err := a.tokenPermissionCatalog(account.ID)
	if err != nil {
		return err
	}
	if o.action == "permissions get" {
		item, err := tokenFindPermission(catalog, o.positional[0])
		if err != nil {
			return err
		}
		catalog = []map[string]any{item}
	} else if len(o.positional) == 1 {
		query := strings.ToLower(o.positional[0])
		filtered := []map[string]any{}
		for _, item := range catalog {
			text := stringValue(item["id"]) + " " + stringValue(item["name"]) + " " + stringValue(item["description"]) + " " + strings.Join(tokenPermissionScopes(item), " ")
			if strings.Contains(strings.ToLower(text), query) {
				filtered = append(filtered, item)
			}
		}
		catalog = filtered
	}
	if o.jsonOutput {
		return writeJSON(a.out, map[string]any{"account_id": account.ID, "permissions": tokenMetadata(catalog)}, true)
	}
	var b strings.Builder
	for _, item := range catalog {
		selectable := "Unknown"
		if allowed, ok := item["is_selectable"].(bool); ok {
			selectable = "No"
			if allowed {
				selectable = "Yes"
			}
		}
		fmt.Fprintf(&b, "%s (%s)\n  Selectable: %s\n  Scopes: %s\n  %s\n", stringValue(item["name"]), stringValue(item["id"]), selectable, strings.Join(tokenPermissionScopes(item), ", "), userPermissionDescription(item))
	}
	if len(catalog) == 0 {
		b.WriteString("No matching token permissions.\n")
	}
	_, err = fmt.Fprint(a.out, b.String())
	return err
}
