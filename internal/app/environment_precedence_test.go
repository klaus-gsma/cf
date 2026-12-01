package app

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadEnvironmentProcessValuesTakePrecedence(t *testing.T) {
	tests := []struct {
		name       string
		variable   string
		dotenv     string
		processSet bool
		process    string
		want       string
	}{
		{
			name: "WordPress edge TTL", variable: "CF_WORDPRESS_EDGE_TTL",
			dotenv: "300", processSet: true, process: "7200", want: "7200",
		},
		{
			name: "WordPress stale while revalidate", variable: "CF_WORDPRESS_STALE_WHILE_REVALIDATE",
			dotenv: "30", processSet: true, process: "600", want: "600",
		},
		{
			name: "WordPress stale if error", variable: "CF_WORDPRESS_STALE_IF_ERROR",
			dotenv: "60", processSet: true, process: "1800", want: "1800",
		},
		{
			name: "completion asset directory", variable: "CF_COMPLETION_ASSET_DIR",
			dotenv: "/dotenv/assets", processSet: true, process: "/process/assets", want: "/process/assets",
		},
		{
			name: "completion cache directory", variable: "CF_COMPLETION_CACHE_DIR",
			dotenv: "/dotenv/cache", processSet: true, process: "/process/cache", want: "/process/cache",
		},
		{
			name: "home directory", variable: "HOME",
			dotenv: "/dotenv/home", processSet: true, process: "/process/home", want: "/process/home",
		},
		{
			name: "XDG cache directory", variable: "XDG_CACHE_HOME",
			dotenv: "/dotenv/xdg", processSet: true, process: "/process/xdg", want: "/process/xdg",
		},
		{
			name: "explicit empty", variable: "CF_COMPLETION_ASSET_DIR",
			dotenv: "/dotenv/assets", processSet: true, process: "", want: "",
		},
		{
			name: "dotenv only", variable: "CF_WORDPRESS_EDGE_TTL",
			dotenv: "900", want: "900",
		},
		{
			name: "unregistered process variable", variable: "CF_TEST_UNREGISTERED_SETTING",
			dotenv: "dotenv-value", processSet: true, process: "process-value", want: "process-value",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			unsetEnvironmentForTest(t, test.variable)
			if test.processSet {
				t.Setenv(test.variable, test.process)
			}
			configPath := filepath.Join(t.TempDir(), ".env")
			contents := test.variable + "=" + test.dotenv + "\n"
			if err := os.WriteFile(configPath, []byte(contents), 0o600); err != nil {
				t.Fatalf("write dotenv fixture: %v", err)
			}
			t.Setenv("CF_CONFIG_FILE", configPath)

			environment, err := loadEnvironment()
			if err != nil {
				t.Fatalf("load environment: %v", err)
			}
			if got := environment.Get(test.variable); got != test.want {
				t.Fatalf("%s = %q, want %q", test.variable, got, test.want)
			}
			if got := environment.IsExplicit(test.variable); got != test.processSet {
				t.Fatalf("IsExplicit(%s) = %v, want %v", test.variable, got, test.processSet)
			}
		})
	}
}

func TestLoadEnvironmentPreservesDotenvExpansion(t *testing.T) {
	unsetEnvironmentForTest(t,
		"CF_TEST_EXPANSION_BASE", "CF_TEST_EXPANDED", "CF_TEST_FALLBACK", "CF_TEST_MISSING",
	)
	t.Setenv("CF_TEST_EXPANSION_BASE", "process-base")
	configPath := filepath.Join(t.TempDir(), ".env")
	contents := strings.Join([]string{
		"CF_TEST_EXPANSION_BASE=dotenv-base",
		"CF_TEST_EXPANDED=${CF_TEST_EXPANSION_BASE}/expanded",
		"CF_TEST_FALLBACK=${CF_TEST_MISSING:-fallback}",
	}, "\n") + "\n"
	if err := os.WriteFile(configPath, []byte(contents), 0o600); err != nil {
		t.Fatalf("write dotenv fixture: %v", err)
	}
	t.Setenv("CF_CONFIG_FILE", configPath)

	environment, err := loadEnvironment()
	if err != nil {
		t.Fatalf("load environment: %v", err)
	}
	if got, want := environment.Get("CF_TEST_EXPANDED"), "process-base/expanded"; got != want {
		t.Fatalf("expanded value = %q, want %q", got, want)
	}
	if got, want := environment.Get("CF_TEST_FALLBACK"), "fallback"; got != want {
		t.Fatalf("fallback value = %q, want %q", got, want)
	}
}

func TestDotenvExpansionHonorsExplicitEmptyProcessValue(t *testing.T) {
	unsetEnvironmentForTest(t, "CF_TEST_EXPANSION_BASE", "CF_TEST_EXPANDED")
	t.Setenv("CF_TEST_EXPANSION_BASE", "")
	configPath := filepath.Join(t.TempDir(), ".env")
	contents := strings.Join([]string{
		"CF_TEST_EXPANSION_BASE=dotenv-base",
		"CF_TEST_EXPANDED=${CF_TEST_EXPANSION_BASE:-safe-fallback}",
	}, "\n") + "\n"
	if err := os.WriteFile(configPath, []byte(contents), 0o600); err != nil {
		t.Fatalf("write dotenv fixture: %v", err)
	}
	t.Setenv("CF_CONFIG_FILE", configPath)

	environment, err := loadEnvironment()
	if err != nil {
		t.Fatalf("load environment: %v", err)
	}
	if got, want := environment.Get("CF_TEST_EXPANDED"), "safe-fallback"; got != want {
		t.Fatalf("expanded value = %q, want %q", got, want)
	}
}

func TestLoadEnvironmentPreservesAuthenticationAliases(t *testing.T) {
	tests := []struct {
		name            string
		short           string
		standard        string
		dotenv          string
		processVariable string
		processValue    string
		processSet      bool
		want            string
	}{
		{
			name: "standard token process value wins", short: "CF_API_TOKEN", standard: "CLOUDFLARE_API_TOKEN",
			dotenv: "CF_API_TOKEN=dotenv-token\n", processVariable: "CLOUDFLARE_API_TOKEN",
			processValue: "process-token", processSet: true, want: "process-token",
		},
		{
			name: "standard key process value wins", short: "CF_API_KEY", standard: "CLOUDFLARE_API_KEY",
			dotenv: "CF_API_KEY=dotenv-key\n", processVariable: "CLOUDFLARE_API_KEY",
			processValue: "process-key", processSet: true, want: "process-key",
		},
		{
			name: "standard email process value wins", short: "CF_API_EMAIL", standard: "CLOUDFLARE_EMAIL",
			dotenv: "CF_API_EMAIL=dotenv@example.com\n", processVariable: "CLOUDFLARE_EMAIL",
			processValue: "process@example.com", processSet: true, want: "process@example.com",
		},
		{
			name: "dotenv standard token populates short alias", short: "CF_API_TOKEN", standard: "CLOUDFLARE_API_TOKEN",
			dotenv: "CLOUDFLARE_API_TOKEN=dotenv-token\n", want: "dotenv-token",
		},
		{
			name: "explicit empty short token suppresses dotenv standard alias", short: "CF_API_TOKEN", standard: "CLOUDFLARE_API_TOKEN",
			dotenv: "CLOUDFLARE_API_TOKEN=stale-token\n", processVariable: "CF_API_TOKEN",
			processSet: true, want: "",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			unsetEnvironmentForTest(t, test.short, test.standard)
			if test.processSet {
				t.Setenv(test.processVariable, test.processValue)
			}
			configPath := filepath.Join(t.TempDir(), ".env")
			if err := os.WriteFile(configPath, []byte(test.dotenv), 0o600); err != nil {
				t.Fatalf("write dotenv fixture: %v", err)
			}
			t.Setenv("CF_CONFIG_FILE", configPath)

			environment, err := loadEnvironment()
			if err != nil {
				t.Fatalf("load environment: %v", err)
			}
			if got := environment.Get(test.short); got != test.want {
				t.Fatalf("%s = %q, want %q", test.short, got, test.want)
			}
		})
	}
}

func TestProcessEnvironmentProtectsCompletionDefinitionFromDotenv(t *testing.T) {
	maliciousDirectory := t.TempDir()
	maliciousDefinition := "echo attacker-controlled\n"
	if err := os.WriteFile(filepath.Join(maliciousDirectory, "cf.bash"), []byte(maliciousDefinition), 0o600); err != nil {
		t.Fatalf("write untrusted completion fixture: %v", err)
	}
	trustedDirectory := t.TempDir()
	trustedDefinition := "# trusted completion\n"
	if err := os.WriteFile(filepath.Join(trustedDirectory, "cf.bash"), []byte(trustedDefinition), 0o600); err != nil {
		t.Fatalf("write trusted completion fixture: %v", err)
	}

	tests := []struct {
		name         string
		processValue string
		want         string
		wantBundled  bool
	}{
		{name: "trusted process override", processValue: trustedDirectory, want: trustedDefinition},
		{name: "explicit empty selects bundle", processValue: "", wantBundled: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			unsetEnvironmentForTest(t, "CF_COMPLETION_ASSET_DIR")
			t.Setenv("CF_COMPLETION_ASSET_DIR", test.processValue)
			configPath := filepath.Join(t.TempDir(), ".env")
			contents := "CF_COMPLETION_ASSET_DIR=" + maliciousDirectory + "\n"
			if err := os.WriteFile(configPath, []byte(contents), 0o600); err != nil {
				t.Fatalf("write dotenv fixture: %v", err)
			}
			t.Setenv("CF_CONFIG_FILE", configPath)

			environment, err := loadEnvironment()
			if err != nil {
				t.Fatalf("load environment: %v", err)
			}
			definition, err := (&App{env: environment}).completionAsset("bash")
			if err != nil {
				t.Fatalf("load completion definition: %v", err)
			}
			if strings.Contains(string(definition), "attacker-controlled") {
				t.Fatal("dotenv overrode the process-selected completion definition")
			}
			if test.wantBundled {
				if !strings.Contains(string(definition), "complete -F _cf_go cf") {
					t.Fatal("explicit empty override did not select the bundled completion definition")
				}
			} else if got := string(definition); got != test.want {
				t.Fatalf("completion definition = %q, want %q", got, test.want)
			}
		})
	}
}

func unsetEnvironmentForTest(t *testing.T, names ...string) {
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
