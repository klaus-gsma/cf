package app

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestFullCommandHelpScopesAndDetails(t *testing.T) {
	tests := []struct {
		args    []string
		include []string
		exclude []string
	}{
		{
			args:    []string{"user", "create", "--help=full"},
			include: []string{"cf user create <email>", "--copy-permissions", "--account-id", "--dry-run", "--skip-email", "--json", "Enterprise", "existing Cloudflare user", "SCIM-managed", "separate requests"},
			exclude: []string{"cf profile", "cf dns", "--yes"},
		},
		{
			args:    []string{"user", "copy-permissions", "--help=full"},
			include: []string{"<src-email> <dst-email>", "--replace", "--dry-run", "--account-id", "preserving", "removes extras"},
			exclude: []string{"--skip-email", "cf user create", "--yes"},
		},
		{
			args:    []string{"user", "compare", "--help=full"},
			include: []string{"cf user compare <email> <email>", "assignment differences", "group-derived", "--json"},
			exclude: []string{"--dry-run", "--replace", "--skip-email"},
		},
		{
			args:    []string{"user", "permissions", "list", "--help=full"},
			include: []string{"[search]", "name or description", "supported scopes", "--account-id"},
			exclude: []string{"--permission", "--scope", "--dry-run", "cf user permissions add"},
		},
		{
			args:    []string{"user", "permissions", "add", "--help=full"},
			include: []string{"--permission", "--scope", "--zone", "--resource-group", "--dry-run", "explicit scope is required", "preserves"},
			exclude: []string{"--replace", "--skip-email", "--yes"},
		},
		{
			args:    []string{"dns", "add", "--help=full"},
			include: []string{"cf dns add <fqdn>", "DUMMY", "--proxied", "--ttl", "--comment", "--tag", "--tags", "--zone", "--requested-by", "--rrset", "--force", "default", "Examples:"},
			exclude: []string{"cf dns delete", "cf dns get", "cf dns import", "cf kv", "--include-subdomains"},
		},
		{
			args:    []string{"dns", "--help=full"},
			include: []string{"cf dns add", "cf dns set", "cf dns get", "cf dns import", "cf dns backup", "cf dns delete", "cf dns caa add", "cf dns caa get", "cf dns caa delete", "cf dns spf add", "cf dns spf remove", "--requested-by", "--replace-rrset", "--include-subdomains", "--content", "--bundle"},
			exclude: []string{"cf kv", "cf cache", "cf r2"},
		},
		{
			args:    []string{"dns", "spf", "remove", "--help=full"},
			include: []string{"cf dns spf remove <fqdn> <term>", "--zone", "qualifier"},
			exclude: []string{"cf dns spf add", "cf dns delete", "--content"},
		},
		{
			args:    []string{"dns", "caa", "--help=full"},
			include: []string{"cf dns caa add", "cf dns caa get", "cf dns caa delete", "--all", "--bundle"},
			exclude: []string{"cf dns import", "cf dns backup"},
		},
		{
			args:    []string{"lists", "item", "create", "--help=full"},
			include: []string{"cf list items add", "--file", "--comment", "--status-code", "--account-id", "Examples:"},
			exclude: []string{"cf list items delete", "cf list items replace"},
		},
		{
			args:    []string{"settings", "baseline", "apply", "--help=full"},
			include: []string{"cf settings baseline apply", "--dry-run", "--all-zones", "--yes", "--json"},
			exclude: []string{"cf settings baseline create", "--from-consensus"},
		},
		{
			args:    []string{"r2", "presign", "put", "--help=full"},
			include: []string{"cf r2 presign put", "--expires", "--content-type", "--if-match"},
			exclude: []string{"cf r2 get", "cf r2 presign get", "--retry"},
		},
		{
			args:    []string{"zone", "example.com", "get", "plan", "--help=full"},
			include: []string{"get rate", "--account", "--json"},
			exclude: []string{"set rate", "--yes", "--dry-run"},
		},
	}
	for _, test := range tests {
		t.Run(strings.Join(test.args, " "), func(t *testing.T) {
			var output bytes.Buffer
			if handled, code := (&App{out: &output}).handleHelp(test.args); !handled || code != 0 {
				t.Fatalf("handled=%v code=%d", handled, code)
			}
			for _, text := range test.include {
				if !strings.Contains(output.String(), text) {
					t.Errorf("missing %q in help:\n%s", text, &output)
				}
			}
			for _, text := range test.exclude {
				if strings.Contains(output.String(), text) {
					t.Errorf("unrelated %q in help", text)
				}
			}
		})
	}
}

func commandHelpRequest(args []string) (string, bool) {
	path, flag, _ := scanCommandHelp(args)
	return path, flag != ""
}

func TestCommandHelpAfterArgumentsAndOptions(t *testing.T) {
	tests := []struct {
		args []string
		path string
	}{
		{[]string{"dns", "add", "example.com", "A", "192.0.2.1", "--help"}, "dns add"},
		{[]string{"user", "copy-permissions", "source@example.com", "destination@example.com", "--replace", "--help"}, "user copy-permissions"},
		{[]string{"user", "permissions", "add", "member@example.com", "--permission", "DNS", "--zone", "example.com", "--help"}, "user permissions add"},
		{[]string{"dns", "backup", "example.com", "--file", "--help"}, "dns backup"},
		{[]string{"dns", "add", "example.com", "TXT", "text", "--comment", "--help", "-h"}, "dns add"},
		{[]string{"api", "PATCH", "/zones/123", "--data", "{}", "--help"}, "api"},
		{[]string{"kv", "namespace", "ls", "--account", "123", "-h"}, "kv namespaces list"},
		{[]string{"cache", "wp", "install", "www.example.com", "--edge-ttl=3600", "-h"}, "cache wordpress apply"},
		{[]string{"zone", "--account", "My Account", "example.com", "--json", "get", "plan", "-h"}, "zone <zone> get rate"},
		{[]string{"aig", "billing", "topup", "--account", "Other account", "--help"}, "aig billing topup"},
		{[]string{"r2", "GET", "bucket", "key", "--help"}, "r2 get"},
		{[]string{"r2", "presign", "PUT", "--help"}, "r2 presign put"},
		{[]string{"completion", "bash", "--help"}, "completion bash"},
	}
	for _, test := range tests {
		path, requested := commandHelpRequest(test.args)
		if !requested || path != test.path {
			t.Errorf("%v: path=%q requested=%v, want %q", test.args, path, requested, test.path)
		}
	}
}

func TestCommandHelpPreservesLiteralArguments(t *testing.T) {
	for _, args := range [][]string{
		{"dns", "add", "example.com", "TXT", "text", "--comment", "--help"},
		{"dns", "add", "example.com", "TXT", "text", "--comment=--help"},
		{"api", "/zones", "--data-binary", "--help"},
		{"list", "items", "add", "example", "192.0.2.1", "--comment", "--help"},
		{"r2", "get", "bucket", "--", "--help"},
		{"dns", "add", "example.com", "TXT", "text", "--comment", "--help=full"},
		{"r2", "get", "bucket", "--", "--help=full"},
		{"dns", "import", "--", "--help"},
		{"zone", "--", "--help", "get", "rate"},
		{"aig", "get", "help"},
		{"aig", "url", "help", "openai"},
		{"r2", "get", "help", "key"},
	} {
		var output bytes.Buffer
		if handled, _ := (&App{out: &output}).handleHelp(args); handled || output.Len() != 0 {
			t.Errorf("literal argument triggered help: %v", args)
		}
	}
}

func TestEveryCommandHelpIsOfflineAndIgnoresInvalidConfiguration(t *testing.T) {
	config := filepath.Join(t.TempDir(), "invalid.env")
	if err := os.WriteFile(config, []byte("not a dotenv assignment\n"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CF_CONFIG_FILE", config)
	for _, key := range []string{"CF_API_TOKEN", "CLOUDFLARE_API_TOKEN", "CF_API_KEY", "CLOUDFLARE_API_KEY", "CF_API_EMAIL", "CLOUDFLARE_EMAIL"} {
		t.Setenv(key, "")
	}
	for path := range commandHelpTopics {
		topic := strings.ReplaceAll(path, "<zone>", "example.com")
		for _, command := range []string{topic + " --help", topic + " -h", "help " + topic, "--help " + topic, "-h " + topic} {
			args := strings.Fields(command)
			var output, stderr bytes.Buffer
			if code := Run(context.Background(), args, nil, &output, &stderr); code != 0 || stderr.Len() != 0 {
				t.Fatalf("%v: code=%d stderr=%s", args, code, &stderr)
			}
			if !strings.HasPrefix(output.String(), "cf "+path) || !strings.Contains(output.String(), "Full guide") {
				t.Fatalf("wrong help for %v: %s", args, &output)
			}
		}
	}
}

func TestHelpAliasesAndUnknownTopics(t *testing.T) {
	t.Setenv("CF_CONFIG_FILE", t.TempDir())
	for _, test := range []struct{ command, path string }{
		{"help dns rm", "dns delete"},
		{"help lists item add", "list items add"},
		{"help r2 GET", "r2 get"},
		{"help aig billing topup", "aig billing topup"},
	} {
		var output, stderr bytes.Buffer
		code := Run(context.Background(), strings.Fields(test.command), nil, &output, &stderr)
		if code != 0 || stderr.Len() != 0 || output.String() != helpText(nil, test.path) {
			t.Errorf("%s: code=%d stderr=%s, wanted help for %s", test.command, code, &stderr, test.path)
		}
	}
	for _, test := range []struct{ command, diagnostic, hint string }{
		{"dsn --help", "Unknown command", "cf --help"},
		{"help unknown", "Unknown help topic", "cf --help"},
		{"help dns delte", "Unknown help topic", "Did you mean cf dns delete?"},
		{"dns delte private-value --help", "Unknown command", "Did you mean cf dns delete?"},
		{"help search", "Usage", "cf help search"},
		{"help search no-such-command-here", "No matching commands", "cf help --all"},
		{"help dns typo private-value", "Unknown help topic", "cf dns --help"},
		{"help lists item --bad=private-value", "Unknown help topic", "cf list items --help"},
	} {
		var output, stderr bytes.Buffer
		code := Run(context.Background(), strings.Fields(test.command), nil, &output, &stderr)
		if code != 1 || output.Len() != 0 || !strings.Contains(stderr.String(), test.diagnostic) ||
			!strings.Contains(stderr.String(), test.hint) || strings.Contains(stderr.String(), "private-value") {
			t.Errorf("%s: code=%d stdout=%q stderr=%q", test.command, code, &output, &stderr)
		}
	}
}

func TestIncompleteCommandsShowUsageBeforeReadingConfiguration(t *testing.T) {
	t.Setenv("CF_CONFIG_FILE", t.TempDir())
	for _, test := range []struct{ command, want string }{
		{"", "Usage:"}, {"api", "cf api"}, {"request", "cf api"}, {"api GET", "Missing API endpoint"},
		{"open", "cf open"}, {"auth", "cf auth verify"}, {"dns get", "cf dns get"}, {"r2", "cf r2"},
		{"dns add", "cf dns"}, {"dns set", "cf dns"}, {"dns rm", "cf dns delete"}, {"dns backup", "dns backup requires"},
		{"cache wordpress", "cf cache wordpress"}, {"cache wp", "cf cache wordpress"},
		{"list items", "cf list items"}, {"lists item", "cf list items"},
		{"settings baseline", "cf settings baseline"}, {"setting baseline", "cf settings baseline"},
	} {
		var output, stderr bytes.Buffer
		code := Run(context.Background(), strings.Fields(test.command), nil, &output, &stderr)
		if code != 1 || !strings.Contains(output.String()+stderr.String(), test.want) {
			t.Errorf("%s: code=%d stdout=%q stderr=%q, want %q", test.command, code, &output, &stderr, test.want)
		}
	}
}

func TestCommandsWithDefaultActionsStillRequireAuthentication(t *testing.T) {
	t.Setenv("CF_CONFIG_FILE", filepath.Join(t.TempDir(), "missing.env"))
	for _, key := range []string{"CF_API_TOKEN", "CF_API_KEY", "CF_API_EMAIL"} {
		t.Setenv(key, "")
	}
	for _, command := range []string{"list", "settings", "profile", "kv namespaces", "dns import", "aig billing", "aig topup-limits", "aig url gateway openai", "open example.com"} {
		var output, stderr bytes.Buffer
		code := Run(context.Background(), strings.Fields(command), nil, &output, &stderr)
		if code != 1 || output.Len() != 0 || !strings.Contains(stderr.String(), "CF_API_TOKEN") {
			t.Errorf("%s: code=%d stdout=%q stderr=%q", command, code, &output, &stderr)
		}
	}
}

func TestCommandHelpAliasesAndRenamedExecutable(t *testing.T) {
	for path, topic := range commandHelpTopics {
		for _, alias := range topic.Aliases {
			aliasPath := strings.TrimSpace(helpParent(path) + " " + alias)
			args := append(strings.Fields(strings.ReplaceAll(aliasPath, "<zone>", "example.com")), "--help")
			if got, requested := commandHelpRequest(args); !requested || got != path {
				t.Errorf("alias %v resolved to %q, want %q", args, got, path)
			}
		}
	}
	output := renderFullHelp("dns", "cloudctl")
	if !strings.Contains(output, "cloudctl dns add") || strings.Contains(output, "cf dns") || !strings.Contains(output, "https://developers.cloudflare.com/dns/") {
		t.Fatalf("renamed help corrupted command names or documentation URLs:\n%s", output)
	}
}
