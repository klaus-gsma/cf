package app

import (
	"bytes"
	"strings"
	"testing"
)

func TestTokenCommandHelpDescribesScopeAndSecretHandling(t *testing.T) {
	tests := []struct {
		args    []string
		include []string
		exclude []string
	}{
		{
			args:    []string{"token", "create", "--help=full"},
			include: []string{"--permission", "--scope", "--resources-file", "--secret-file", "--expires", "--not-before", "--dry-run", "--account-id", "explicit scope", "0600", "sent unchanged", "does not establish support", "never", "Account API Tokens Write"},
			exclude: []string{"--access-policy", "--show-secret", "cf token revoke"},
		},
		{
			args:    []string{"token", "list", "--help=full"},
			include: []string{"--include-expired", "--account", "--json"},
			exclude: []string{"--dry-run", "--secret-file", "--permission", "--resources-file"},
		},
		{
			args:    []string{"token", "get", "--help=full"},
			include: []string{"<token-id>", "--account-id", "secrets cannot be retrieved"},
			exclude: []string{"--dry-run", "--include-expired", "--secret-file"},
		},
		{
			args:    []string{"token", "revoke", "--help=full"},
			include: []string{"<token-id>", "--dry-run", "immediately deletes", "not retried"},
			exclude: []string{"--secret-file", "--permission", "--scope"},
		},
		{
			args:    []string{"token", "rotate", "--help=full"},
			include: []string{"--secret-file", "--dry-run", "0600", "changes the token secret immediately", "never retried", "cf token get <token-id>"},
			exclude: []string{"--resources-file", "--expires", "--show-secret"},
		},
		{
			args:    []string{"token", "verify", "--help=full"},
			include: []string{"--token-file", "32-character account ID", "/accounts/{account_id}/tokens/verify", "does not prove", "does not change saved credentials"},
			exclude: []string{"--dry-run", "--secret-file", "--permission"},
		},
		{
			args:    []string{"token", "permissions", "list", "--help=full"},
			include: []string{"[search]", "selectability", "Account API Tokens Read"},
			exclude: []string{"--scope", "--permission ", "--dry-run"},
		},
		{
			args:    []string{"token", "permissions", "get", "--help=full"},
			include: []string{"<name|id>", "is_selectable", "authoritative permission check"},
			exclude: []string{"--scope", "--resources-file", "--dry-run"},
		},
	}
	for _, test := range tests {
		t.Run(strings.Join(test.args, " "), func(t *testing.T) {
			var output bytes.Buffer
			if handled, code := (&App{out: &output}).handleHelp(test.args); !handled || code != 0 {
				t.Fatalf("handled=%v code=%d", handled, code)
			}
			for _, expected := range test.include {
				if !strings.Contains(output.String(), expected) {
					t.Errorf("help lacks %q: %s", expected, &output)
				}
			}
			for _, unexpected := range test.exclude {
				if strings.Contains(output.String(), unexpected) {
					t.Errorf("help contains unrelated %q: %s", unexpected, &output)
				}
			}
		})
	}
}

func TestTokenCommandHelpSkipsOptionValues(t *testing.T) {
	for _, args := range [][]string{
		{"token", "create", "Example", "--permission", "Access: Policies Write", "--scope", "account", "--help"},
		{"token", "create", "Example", "--resources-file", "resources.json", "--secret-file", "secret.token", "--help"},
		{"token", "create", "Example", "--expires", "2027-01-01T00:00:00Z", "--not-before", "2026-12-03T00:00:00Z", "--help"},
	} {
		if path, requested := commandHelpRequest(args); !requested || path != "token create" {
			t.Fatalf("%v: path=%q requested=%v", args, path, requested)
		}
	}
	if _, requested := commandHelpRequest([]string{"token", "create", "Example", "--permission", "--help"}); requested {
		t.Fatal("permission value was interpreted as a help request")
	}
	if path, requested := commandHelpRequest([]string{"token", "verify", "--token-file", "secret.token", "--help"}); !requested || path != "token verify" {
		t.Fatalf("verify help: path=%q requested=%v", path, requested)
	}
}
