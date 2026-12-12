package app

import (
	"strings"
	"testing"
)

func TestRedirectHelpDiscovery(t *testing.T) {
	t.Setenv("CF_CONFIG_FILE", t.TempDir())
	for query, path := range map[string]string{
		"apex to www":                    "redirect add",
		"redirect wildcard":              "redirect add",
		"list redirects":                 "redirect list",
		"pause a redirect":               "redirect disable",
		"remove subdomain from redirect": "redirect update",
		"edit existing redirect":         "redirect update",
	} {
		if got := searchHelp(query); len(got) == 0 || got[0] != path {
			t.Errorf("search for %q returned %v, want %s first", query, got, path)
		}
	}
	if out := runOfflineHelp(t, "help", "redirect", "add", "--name"); !strings.Contains(out, "--name 'Apex to www'") || !strings.Contains(out, "301: example.com/*") {
		t.Errorf("expected custom and default names in flag help, got %s", out)
	}
	if out := runOfflineHelp(t, "help", "redirect", "add", "--subdomain"); !strings.Contains(out, "--subdomain www --subdomain '*.old' --dry-run") {
		t.Errorf("missing repeated --subdomain example in flag help: %s", out)
	}
}

func TestRedirectUpdateHelp(t *testing.T) {
	guide := runOfflineHelp(t, "redirect", "update", "--help")
	if !strings.Contains(guide, "subdomains-to-apex") || !strings.Contains(guide, "exception") {
		t.Errorf("missing template or wildcard guidance: %s", guide)
	}
	for _, flag := range []string{"--add-subdomain", "--remove-subdomain", "--add-subdomains", "--remove-subdomains"} {
		option := runOfflineHelp(t, "help", "search", flag)
		if !strings.Contains(option, "cf redirect update example.com") || !strings.Contains(option, flag+" ") || !strings.Contains(option, "--dry-run") {
			t.Errorf("missing preview for %s: %s", flag, option)
		}
	}
}

func TestRedirectPreviewHelp(t *testing.T) {
	for _, action := range []string{"add", "move", "update", "enable", "disable"} {
		guide := runOfflineHelp(t, "help", "redirect", action, "--test-url")
		for _, want := range []string{"--dry-run", "--test-url", "cf redirect " + action, "No site requests"} {
			if !strings.Contains(guide, want) {
				t.Errorf("missing %q in %s", want, guide)
			}
		}
	}
}

func TestRedirectCompactHelpExamplesArePreviews(t *testing.T) {
	guide := runOfflineHelp(t, "redirect", "add", "--help")
	for _, example := range []string{
		"cf redirect add example.com @ www --dry-run",
		"cf redirect add 'example.com/old/*' 'https://example.com/new/${1}' --dry-run",
		"cf redirect add https://example.com/a https://example.com/b 301 --dry-run",
	} {
		if !strings.Contains(guide, example) {
			t.Errorf("missing preview %q in %s", example, guide)
		}
		// The single quotes protect wildcard tokens from shell expansion.
		args := strings.Fields(strings.ReplaceAll(example, "'", ""))[1:]
		a, out, f := newRedirectFixture(t, zoneRateTestZoneID)
		if err := a.dispatch(args); err != nil {
			t.Fatalf("preview %q: %v", example, err)
		}
		if len(f.zoneAPI.writes()) != 0 || out.Len() == 0 {
			t.Errorf("expected a read-only preview for %q, got %s", example, out)
		}
	}
}
