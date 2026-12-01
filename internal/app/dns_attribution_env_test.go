package app

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDNSAddUsesConfiguredIdentityWithoutUserLookup(t *testing.T) {
	application, transport, _, _ := newDNSAddTestApp(t, nil, nil)
	application.env.values = map[string]string{
		"CF_FIRST_NAME": "Klaus",
		"CF_LAST_NAME":  "Dudas",
		"CF_API_EMAIL":  "klaus@example.com",
	}

	if err := application.runDNSWrite("add", dnsAddArgs("www.example.com", "A", "192.0.2.10")); err != nil {
		t.Fatalf("dns add: %v", err)
	}

	if index := dnsAddTestRequestIndex(transport.requests, http.MethodGet, "/user"); index >= 0 {
		t.Fatalf("requests = %#v, configured identity must skip GET /user", transport.requests)
	}
	postIndex := dnsAddTestRequestIndex(transport.requests, http.MethodPost, "/dns_records")
	if postIndex < 0 {
		t.Fatalf("requests = %#v, want DNS POST", transport.requests)
	}
	if got, want := stringValue(transport.requests[postIndex].body["comment"]), "Added by: Klaus Dudas <klaus@example.com>"; got != want {
		t.Fatalf("created comment = %q, want %q", got, want)
	}
}

func TestDNSSetUsesConfiguredIdentityWithoutUserLookup(t *testing.T) {
	application, transport := newDNSSetAttributionTestApp(t, "Provisioned by migration")
	application.env.values = map[string]string{
		"CF_FIRST_NAME": "Klaus",
		"CF_LAST_NAME":  "Dudas",
		"CF_API_EMAIL":  "klaus@example.com",
	}

	if err := application.runDNSWrite("set", dnsAddArgs("www.example.com", "A", "192.0.2.2")); err != nil {
		t.Fatalf("dns set: %v", err)
	}

	for _, request := range transport.requests {
		if request.method == http.MethodGet && strings.HasSuffix(request.url, "/user") {
			t.Fatalf("requests = %#v, configured identity must skip GET /user", transport.requests)
		}
	}
	put := dnsSetAttributionPut(t, transport.requests)
	if got, want := stringValue(put.body["comment"]), "Provisioned by migration; Edited by: Klaus Dudas <klaus@example.com>"; got != want {
		t.Fatalf("updated comment = %q, want %q", got, want)
	}
}

func TestDNSConfiguredIdentityRejectsPartialOrInvalidValuesWithoutUserLookup(t *testing.T) {
	tests := []struct {
		name   string
		values map[string]string
	}{
		{
			name: "first name only",
			values: map[string]string{
				"CF_FIRST_NAME": "Klaus", "CF_API_EMAIL": "klaus@example.com",
			},
		},
		{
			name: "last name only",
			values: map[string]string{
				"CF_LAST_NAME": "Dudas", "CF_API_EMAIL": "klaus@example.com",
			},
		},
		{
			name: "missing email",
			values: map[string]string{
				"CF_FIRST_NAME": "Klaus", "CF_LAST_NAME": "Dudas",
			},
		},
		{
			name: "whitespace-only names",
			values: map[string]string{
				"CF_FIRST_NAME": "   ", "CF_LAST_NAME": "\t", "CF_API_EMAIL": "klaus@example.com",
			},
		},
		{
			name: "invalid name",
			values: map[string]string{
				"CF_FIRST_NAME": "Klaus; Edited by", "CF_LAST_NAME": "Dudas", "CF_API_EMAIL": "klaus@example.com",
			},
		},
		{
			name: "invalid email",
			values: map[string]string{
				"CF_FIRST_NAME": "Klaus", "CF_LAST_NAME": "Dudas", "CF_API_EMAIL": "not-an-email",
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			application, transport, _, _ := newDNSAddTestApp(t, nil, nil)
			application.env.values = test.values

			if err := application.runDNSWrite("add", dnsAddArgs("www.example.com", "A", "192.0.2.10")); err == nil {
				t.Fatal("dns add unexpectedly succeeded with invalid configured identity")
			}
			if index := dnsAddTestRequestIndex(transport.requests, http.MethodGet, "/user"); index >= 0 {
				t.Fatalf("requests = %#v, invalid local identity must not fall back to GET /user", transport.requests)
			}
			if got := dnsAddMutationCount(transport.requests); got != 0 {
				t.Fatalf("invalid local identity made %d DNS mutation(s): %#v", got, transport.requests)
			}
		})
	}
}

func TestDNSAttributionFallsBackToUserWhenConfiguredNamesAreAbsent(t *testing.T) {
	application, transport, _, _ := newDNSAddTestApp(t, nil, nil)
	// CF_API_EMAIL commonly exists for Global API Key authentication. It must not
	// select local attribution unless at least one of the local name fields is set.
	application.env.values = map[string]string{"CF_API_EMAIL": "auth-only@example.com"}

	if err := application.runDNSWrite("add", dnsAddArgs("www.example.com", "A", "192.0.2.10")); err != nil {
		t.Fatalf("dns add: %v", err)
	}

	userIndex := dnsAddTestRequestIndex(transport.requests, http.MethodGet, "/user")
	postIndex := dnsAddTestRequestIndex(transport.requests, http.MethodPost, "/dns_records")
	if userIndex < 0 || postIndex < 0 || userIndex > postIndex {
		t.Fatalf("requests = %#v, want GET /user before DNS POST", transport.requests)
	}
	if got, want := stringValue(transport.requests[postIndex].body["comment"]), "Added by: Ada Lovelace <ada@example.com>"; got != want {
		t.Fatalf("created comment = %q, want API profile attribution %q", got, want)
	}
}

func TestDNSAttributionEnvironmentLoadsEmailAliasAndHonorsNamePrecedence(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), ".env")
	contents := strings.Join([]string{
		"CF_FIRST_NAME=DotenvFirst",
		"CF_LAST_NAME=DotenvLast",
		"CLOUDFLARE_EMAIL=dotenv@example.com",
	}, "\n") + "\n"
	if err := os.WriteFile(configPath, []byte(contents), 0o600); err != nil {
		t.Fatalf("write dotenv fixture: %v", err)
	}

	dnsAttributionUnsetEnvironment(t,
		"CF_FIRST_NAME", "CF_LAST_NAME", "CF_API_EMAIL", "CLOUDFLARE_EMAIL",
	)
	t.Setenv("CF_CONFIG_FILE", configPath)
	t.Setenv("CF_FIRST_NAME", "ProcessFirst")

	environment, err := loadEnvironment()
	if err != nil {
		t.Fatalf("load environment: %v", err)
	}
	if got, want := environment.Get("CF_FIRST_NAME"), "ProcessFirst"; got != want {
		t.Errorf("CF_FIRST_NAME = %q, want process value %q", got, want)
	}
	if got, want := environment.Get("CF_LAST_NAME"), "DotenvLast"; got != want {
		t.Errorf("CF_LAST_NAME = %q, want dotenv value %q", got, want)
	}
	if got, want := environment.Get("CF_API_EMAIL"), "dotenv@example.com"; got != want {
		t.Errorf("CF_API_EMAIL = %q, want CLOUDFLARE_EMAIL alias %q", got, want)
	}
}

func TestDNSAttributionExplicitEmptyEmailSuppressesDotenvAlias(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), ".env")
	contents := strings.Join([]string{
		"CF_FIRST_NAME=DotenvFirst",
		"CF_LAST_NAME=DotenvLast",
		"CLOUDFLARE_EMAIL=stale@example.com",
	}, "\n") + "\n"
	if err := os.WriteFile(configPath, []byte(contents), 0o600); err != nil {
		t.Fatalf("write dotenv fixture: %v", err)
	}

	dnsAttributionUnsetEnvironment(t,
		"CF_FIRST_NAME", "CF_LAST_NAME", "CF_API_EMAIL", "CLOUDFLARE_EMAIL",
	)
	t.Setenv("CF_CONFIG_FILE", configPath)
	// An explicit empty short-form value is intentional and must win over an
	// obsolete long-form value left in the config file.
	t.Setenv("CF_API_EMAIL", "")

	environment, err := loadEnvironment()
	if err != nil {
		t.Fatalf("load environment: %v", err)
	}
	if got := environment.Get("CF_API_EMAIL"); got != "" {
		t.Fatalf("CF_API_EMAIL = %q, want explicit empty value", got)
	}

	application, transport, _, _ := newDNSAddTestApp(t, nil, nil)
	application.env = environment
	if err := application.runDNSWrite("add", dnsAddArgs("www.example.com", "A", "192.0.2.10")); err == nil {
		t.Fatal("dns add unexpectedly used stale CLOUDFLARE_EMAIL")
	}
	if index := dnsAddTestRequestIndex(transport.requests, http.MethodGet, "/user"); index >= 0 {
		t.Fatalf("requests = %#v, incomplete explicit identity must not fall back to GET /user", transport.requests)
	}
	if got := dnsAddMutationCount(transport.requests); got != 0 {
		t.Fatalf("incomplete explicit identity made %d mutation(s): %#v", got, transport.requests)
	}
}

func dnsAttributionUnsetEnvironment(t *testing.T, names ...string) {
	t.Helper()
	for _, name := range names {
		name := name
		original, existed := os.LookupEnv(name)
		if err := os.Unsetenv(name); err != nil {
			t.Fatalf("unset %s: %v", name, err)
		}
		t.Cleanup(func() {
			if existed {
				_ = os.Setenv(name, original)
			} else {
				_ = os.Unsetenv(name)
			}
		})
	}
}
