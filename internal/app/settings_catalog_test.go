package app

import (
	"regexp"
	"slices"
	"strings"
	"testing"
)

func TestSettingsCatalog(t *testing.T) {
	idPattern := regexp.MustCompile(`^[a-z0-9_]+$`)
	for i, id := range settingsCatalog {
		if !idPattern.MatchString(id) {
			t.Errorf("invalid zone setting ID %q", id)
		}
		if i > 0 && settingsCatalog[i-1] >= id {
			t.Errorf("expected unique sorted IDs, got %q followed by %q", settingsCatalog[i-1], id)
		}
	}
	for _, id := range []string{"0rtt", "always_use_https", "browser_cache_ttl", "ciphers", "min_tls_version", "security_header", "ssl", "tls_1_3"} {
		if !slices.Contains(settingsCatalog, id) {
			t.Errorf("missing standard zone setting %q", id)
		}
	}
	for _, id := range []string{"brotli", "cname_flattening", "minify", "mirage", "mobile_redirect", "privacy_pass", "server_side_exclude", "ssl_recommender"} {
		if slices.Contains(settingsCatalog, id) {
			t.Errorf("unexpected deprecated or specialized zone setting %q", id)
		}
	}
}

// Flag new single-setting routes when refreshing the pinned Cloudflare schema.
// Generic /settings/{setting_id} variants are reviewed separately.
func TestSettingsCatalogDedicatedEndpoints(t *testing.T) {
	catalog, err := embeddedAssets.ReadFile("assets/completions/cf-api.tsv")
	if err != nil {
		t.Fatal(err)
	}
	for line := range strings.Lines(string(catalog)) {
		path, ok := strings.CutPrefix(line, "GET\t/zones/{zone_id}/settings/")
		if !ok {
			continue
		}
		id, _, _ := strings.Cut(path, "\t")
		if strings.Contains(id, "/") || id == "{setting_id}" {
			continue
		}
		// These endpoints use specialized data, omit the ID in the
		// documented response, or return a differently named setting.
		switch id {
		case "auto_origin_tls_kex", "csam_scanner_third_party", "speed_brain", "transformations_allowed_origins", "transformations_c2pa":
			if slices.Contains(settingsCatalog, id) {
				t.Errorf("unexpected specialized setting %q", id)
			}
		default:
			if !slices.Contains(settingsCatalog, id) {
				t.Errorf("review Cloudflare setting %q for the inventory catalog", id)
			}
		}
	}
}
