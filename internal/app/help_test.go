package app

import (
	"bytes"
	"strings"
	"testing"
)

func TestHelpMatchesMaintainedDetailedContent(t *testing.T) {
	tests := []struct {
		name      string
		text      string
		fragments []string
	}{
		{
			name: "global",
			text: usageText,
			fragments: []string{
				"cf completion refresh-accounts",
				"CF_COMPLETION_LIVE_LOOKUP=off",
				"DNS write defaults:",
				"[--requested-by 'Full Name <email>'] [--rrset|--force]",
				"Distinct TXT values are added directly",
				"cf dns add <fqdn> [[<ttl>] IN] CAA <flags> <tag> <value>",
				"cf dns set <fqdn> [[<ttl>] IN] CAA <flags> <tag> <value>",
				"cf dns remove <fqdn> [[<ttl>] IN] CAA <flags> <tag> <value>",
				"dns add, dns set, and dns import use CF_FIRST_NAME + CF_LAST_NAME with",
				"A partial local identity is rejected",
				"GET /user. These local values do not update the Cloudflare profile",
				"API tokens using GET /user require User Details Read",
				"CF_FIRST_NAME + CF_LAST_NAME + CF_API_EMAIL/CLOUDFLARE_EMAIL",
				"optional local DNS attribution identity; overrides GET /user, not the profile",
				"Free zones use compact R:<email>, A:<email>, and E:<email> markers",
				"A:<email> on Free zones. Import --comment",
				"hard-truncated to 100 characters, even within an",
				"paid comments retain full names and are limited to 500",
				"incomplete compact segment is not treated as an identity",
				"cf dns delete <fqdn> [<fqdn> ...] [<type>] [--zone <zone>] [--include-subdomains] [--yes|--force|-f]",
				"descendant owners in the same zone, but never sibling owners",
				"dns del,\n  dns rm, and dns remove are aliases; --yes, --force, and -f all skip confirmation",
				"CNAME records targeting view.ceros.com default to DNS-only for dns add, dns",
				"Explicit proxy flags override this default",
				"per-record ; --proxy annotation takes precedence over command-wide flags",
				"Without --zone or $ORIGIN, dns import treats omitted trailing dots as absolute",
				"With --zone or $ORIGIN, names without a trailing dot are relative to that origin",
				"Direct add and set accept targets with or without a trailing dot",
				"cf dns import [file|-]",
				"[--proxy|--no-proxy|--proxied true|false]",
				"[--comment <text>] [--requested-by 'Full Name <email>']",
				"[--tag <tag>] [--tags <a,b,c>]",
				"[--rrset|--force|--replace-rrset] [--dry-run] [--yes]",
				"cf dns backup <zone-or-host> [--zone <zone>] [--file [path]]",
				"host requests include only that exact owner name",
				"Use --file to write <zone-or-host>.zone",
				"plans changes by RRset",
				"Omit file (or use -) to read the zone text from stdin",
				"final confirmation use the controlling terminal, not stdin",
				"Without one, use --yes plus --rrset, --force, or --replace-rrset as needed",
				"Planned additions preserve BIND human comments and append Added by attribution",
				"an exact match or sole safe",
				"one-to-one pairing preserves prior attribution and uses Edited by (E:<email>",
				"ambiguous and new posts use Added by",
				"The plan displays the final comment before the batch write",
				"--tags apply to every incoming record after preserving per-record metadata",
				"pbpaste | cf dns import",
				"cf kv truncate <namespace-name|namespace-id> [--dry-run] [--yes]",
			},
		},
		{
			name: "dns",
			text: dnsUsageText,
			fragments: []string{
				"cf dns caa add <fqdn>",
				"cf dns backup <zone-or-host>",
				"cf dns import [file|-]",
			},
		},
		{
			name: "kv",
			text: kvUsageText,
			fragments: []string{
				"cf kv namespaces",
				"cf kv truncate <namespace-name|namespace-id>",
			},
		},
		{
			name: "cache",
			text: cacheUsageText,
			fragments: []string{
				"cf cache rules list",
				"cf cache wordpress plan",
			},
		},
		{
			name: "api",
			text: apiUsageText,
			fragments: []string{
				"Endpoint:",
				"--max-pages <count>    Limit --paginate requests (default: 1000)",
				"Valid JSON is pretty-printed when stdout is a terminal.",
				"API reference and full OpenAPI schema:",
			},
		},
		{
			name: "profile",
			text: profileUsageText,
			fragments: []string{
				"cf profile [get|show] [--json]",
				"cf profile set <field=value>... [--json]",
				"first_name   Given name (maximum 60 characters)",
				"last_name    Family name (maximum 60 characters)",
				"country      Country (maximum 30 characters)",
				"telephone    Telephone number (maximum 20 characters)",
				"zipcode      Postal or ZIP code (maximum 20 characters)",
				"telephone= sends an empty string",
				"text null is treated as a literal value",
				"Reading requires User Details Read or User Details Write",
				"Updating requires\n  User Details Write",
			},
		},
		{
			name: "open",
			text: openUsageText,
			fragments: []string{
				"cf open <zone-name|zone-id> [dns]",
				"system's default browser",
				"resolves\nthe zone and its account",
				"https://dash.cloudflare.com/<account-id>/<zone-name>",
				"https://dash.cloudflare.com/<account-id>/<zone-name>/dns/records",
			},
		},
		{
			name: "settings",
			text: settingsUsageText,
			fragments: []string{
				"Inventory and audit Cloudflare-managed zone settings.",
				"Stored apply scope:",
				"Baseline format:",
				"https://developers.cloudflare.com/api/resources/zones/subresources/settings/",
			},
		},
		{
			name: "lists",
			text: listsUsageText,
			fragments: []string{
				"Friendly item values:",
				"Bulk JSON files use Cloudflare's native array format.",
				"Account Filter Lists Edit.",
			},
		},
		{
			name: "wordpress",
			text: wordpressUsageText,
			fragments: []string{
				"Policy options for plan/apply:",
				"CF_WORDPRESS_STALE_IF_ERROR",
				"Safety model:",
			},
		},
		{
			name: "completion",
			text: completionUsageText,
			fragments: []string{
				"source <(cf completion bash)",
				"Account and Rules Lists path completion:",
				"Live resource path completion:",
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			for _, fragment := range test.fragments {
				if !strings.Contains(test.text, fragment) {
					t.Errorf("help is missing %q", fragment)
				}
			}
		})
	}
	if strings.Contains(apiUsageText, "json_pp") {
		t.Fatal("API help advertises the unsupported json_pp formatter")
	}
}

func TestGlobalHelpIncludesProfileSuite(t *testing.T) {
	for _, fragment := range []string{
		"cf profile [get|show] [--json]",
		"cf profile set <field=value>... [--json]",
		"cf profile set first_name=Jamie last_name=Smith",
	} {
		if !strings.Contains(usageText, fragment) {
			t.Errorf("global help is missing %q", fragment)
		}
	}
}

func TestGlobalHelpIncludesOpen(t *testing.T) {
	for _, fragment := range []string{
		"cf open <zone-name|zone-id> [dns]",
		"cf open example.com dns",
	} {
		if !strings.Contains(usageText, fragment) {
			t.Errorf("global help is missing %q", fragment)
		}
	}
}

func TestDNSHelpScopesIncludeSubdomainsToDelete(t *testing.T) {
	var containing []string
	for _, line := range strings.Split(usageText, "\n") {
		if strings.HasPrefix(line, "  cf dns ") && strings.Contains(line, "--include-subdomains") {
			containing = append(containing, line)
		}
	}
	if len(containing) != 1 {
		t.Fatalf("help lines containing --include-subdomains = %q, want only dns delete usage", containing)
	}
	if !strings.Contains(containing[0], "cf dns delete <fqdn>") {
		t.Fatalf("--include-subdomains help line = %q, want dns delete usage", containing[0])
	}
}

func TestRenderHelpCommandReplacesOnlyStandaloneCommandTokens(t *testing.T) {
	input := "cf api /zones\nsource <(cf completion bash)\nnext to cf)\nhttps://cfargotunnel.com\nhttps://developers.cloudflare.com/api/\nhttps://cf.example/path\ncf-api.tsv\n"
	want := "cloudctl api /zones\nsource <(cloudctl completion bash)\nnext to cloudctl)\nhttps://cfargotunnel.com\nhttps://developers.cloudflare.com/api/\nhttps://cf.example/path\ncf-api.tsv\n"
	if got := renderHelpCommand(input, "cloudctl"); got != want {
		t.Fatalf("rendered help:\n%s\nwant:\n%s", got, want)
	}
}

func TestFocusedHelpRoutingUsesCommandTopics(t *testing.T) {
	tests := []struct {
		args []string
		path string
	}{
		{args: []string{"api", "--help"}, path: "api"},
		{args: []string{"auth", "verify", "--help"}, path: "auth verify"},
		{args: []string{"profile", "--help"}, path: "profile"},
		{args: []string{"profile", "get", "--help"}, path: "profile get"},
		{args: []string{"profile", "show", "--help"}, path: "profile get"},
		{args: []string{"profile", "set", "--help"}, path: "profile set"},
		{args: []string{"open", "--help"}, path: "open"},
		{args: []string{"open", "example.com", "--help"}, path: "open"},
		{args: []string{"open", "example.com", "dns", "--help"}, path: "open"},
		{args: []string{"use", "--help"}, path: "use"},
		{args: []string{"list", "items", "--help"}, path: "list items"},
		{args: []string{"settings", "baseline", "--help"}, path: "settings baseline"},
		{args: []string{"cache", "wordpress", "apply", "--help"}, path: "cache wordpress apply"},
		{args: []string{"completion", "--help"}, path: "completion"},
		{args: []string{"dns", "--help"}, path: "dns"},
		{args: []string{"dns", "import", "--help"}, path: "dns import"},
		{args: []string{"dns", "caa", "--help"}, path: "dns caa"},
		{args: []string{"kv", "--help"}, path: "kv"},
		{args: []string{"cache", "--help"}, path: "cache"},
		{args: []string{"cache", "rules", "--help"}, path: "cache rules"},
		{args: []string{"r2", "get", "bucket", "key", "--help"}, path: "r2 get"},
		{args: []string{"r2", "presign", "put", "--help"}, path: "r2 presign put"},
	}
	for _, test := range tests {
		var output bytes.Buffer
		application := &App{out: &output}
		handled, code := application.handleHelp(test.args)
		if !handled || code != 0 {
			t.Fatalf("help %v: handled=%v code=%d", test.args, handled, code)
		}
		if output.String() != renderCommandHelp(test.path, helpCommandName) {
			t.Fatalf("help %v did not use its command topic", test.args)
		}
	}
}

func TestIncompleteCommandFamiliesPrintOnlyScopedUsage(t *testing.T) {
	tests := []struct {
		name string
		want string
		run  func(*App) error
	}{
		{name: "dns", want: dnsUsageText, run: func(app *App) error { return app.runDNS(nil) }},
		{name: "kv", want: kvUsageText, run: func(app *App) error { return app.runKV(nil) }},
		{name: "cache", want: cacheUsageText, run: func(app *App) error { return app.runCache(nil) }},
		{name: "cache rules", want: cacheRulesUsageText, run: func(app *App) error { return app.runCacheRules(nil) }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var output bytes.Buffer
			app := &App{out: &output, err: &bytes.Buffer{}}
			if err := test.run(app); err == nil {
				t.Fatal("incomplete command returned success")
			}
			if output.String() != test.want {
				t.Fatalf("scoped output = %q, want %q", output.String(), test.want)
			}
			if strings.Contains(output.String(), "cf api") || strings.Contains(output.String(), "Examples:") {
				t.Fatalf("scoped output contains unrelated global help: %q", output.String())
			}
		})
	}
}

func TestR2HelpScanningStopsAtOptionTerminator(t *testing.T) {
	var output bytes.Buffer
	application := &App{out: &output}
	handled, code := application.handleHelp([]string{"r2", "get", "bucket", "--", "--help"})
	if handled || code != 0 || output.Len() != 0 {
		t.Fatalf("literal R2 --help key was treated as help: handled=%v code=%d output=%q", handled, code, output.String())
	}
}

func TestLeadingHelpIgnoresTrailingTopics(t *testing.T) {
	for _, args := range [][]string{
		{"help", "kv"},
		{"help", "unknown"},
		{"-h", "kv"},
		{"--help", "kv"},
	} {
		var output bytes.Buffer
		application := &App{out: &output}
		handled, code := application.handleHelp(args)
		if !handled || code != 0 {
			t.Fatalf("help %v: handled=%v code=%d", args, handled, code)
		}
		if output.String() != usageText {
			t.Fatalf("help %v did not use global help", args)
		}
	}
}
