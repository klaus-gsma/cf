package app

import (
	"context"
	"slices"
	"strings"
	"testing"
)

func TestMissingOptionValuesFailBeforeIO(t *testing.T) {
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"api", "POST", "--dry-run"}, "Missing API endpoint"},
		{[]string{"api", "POST", "/zones", "--jq", "--dry-run"}, "--jq requires"},
		{[]string{"api", "PUT", "/zones", "--data-binary", "--dry-run"}, "--data-binary requires"},
		{[]string{"api", "DELETE", "/zones", "-o", "--dry-run"}, "-o requires"},
		{[]string{"dns", "import", "-", "--yes", "--comment", "--dry-run"}, "--comment requires"},
		{[]string{"dns", "import", "-", "--yes", "--tag", "--dry-run"}, "--tag requires"},
		{[]string{"dns", "import", "-", "--yes", "--zone="}, "--zone requires"},
		{[]string{"dns", "import", "-", "--yes", "--zone", "  "}, "--zone requires"},
		{[]string{"r2", "put", "media", "file.png", "--stdin", "--overwrite", "--content-type", "--dry-run"}, "--content-type requires"},
		{[]string{"r2", "put", "media", "file.png", "--stdin", "--content-type", "-n"}, "--content-type requires"},
		{[]string{"r2", "delete", "media", "file.png", "--yes", "--if-match", "--dry-run"}, "--if-match requires"},
		{[]string{"kv", "set", "ns", "key", "--file", "-n"}, "--file requires"},
		{[]string{"settings", "baseline", "apply", "test.json", "--account", "--dry-run"}, "--account requires"},
		{[]string{"settings", "audit", "test.json", "--zone", "--fail-on-findings"}, "--zone requires"},
		{[]string{"settings", "list", "--account=  "}, "--account requires"},
		{[]string{"settings", "baseline", "create", "test.json", "--name", "--force"}, "--name requires"},
		{[]string{"cache", "purge", "--tag", "--dry-run"}, "--tag requires"},
		{[]string{"cache", "wordpress", "apply", "example.com", "--yes", "--bypass-cookie", "-n"}, "--bypass-cookie requires"},
	} {
		t.Run(strings.Join(tc.args, " "), func(t *testing.T) {
			a, _, _, factoryCalls, _ := newR2TestApp(r2TestValues(), panicReader{}, &fakeR2Store{})
			a.client = &Client{
				base: cloudflareAPIBase,
				transport: transportFunc(func(_ context.Context, r request) (response, error) {
					t.Fatalf("unexpected request: %s %s", r.Method, r.URL)
					return response{}, nil
				}),
			}
			if err := a.dispatch(tc.args); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v, want %q", err, tc.want)
			}
			if *factoryCalls != 0 {
				t.Fatal("constructed an R2 store for invalid input")
			}
		})
	}
}

func TestDryRunLiteralsRemainAvailable(t *testing.T) {
	a := &App{env: &Environment{values: map[string]string{}}}
	settings, err := a.parseSettingsOptions([]string{"--name=--dry-run", "--zone-id=example.org", "--scope", "*.example.org"})
	if err != nil || settings.baselineName != "--dry-run" || settings.zoneRef != "example.org" || !slices.Equal(settings.scopeTargets, []string{"*.example.org"}) || settings.dryRun {
		t.Fatalf("settings options = %+v, err = %v", settings, err)
	}
	api, err := a.parseAPIOptions([]string{"POST", "/zones", "--data-binary=--dry-run", "--jq", "-n"})
	if err != nil || api.bodyValue != "--dry-run" || api.jqFilter != "-n" || api.dryRun {
		t.Fatalf("api options = %+v, err = %v", api, err)
	}
	dns, err := a.parseDNSImportOptions([]string{"-", "--comment=--dry-run", "--tag=-n", "--tags=--dry-run,example", "--dry-run"})
	if err != nil || dns.file != "-" || dns.comment != "--dry-run" || !slices.Equal(dns.tags, []string{"-n", "--dry-run", "example"}) || !dns.dryRun {
		t.Fatalf("dns import options = %+v, err = %v", dns, err)
	}
	r2, err := a.parseR2Options([]string{"--prefix=--dry-run", "--delimiter=-n", "--", "--dry-run"})
	if err != nil || r2.prefix != "--dry-run" || r2.delimiter != "-n" || r2.dryRun || !slices.Equal(r2.rest, []string{"--dry-run"}) {
		t.Fatalf("r2 options = %+v, err = %v", r2, err)
	}
}
