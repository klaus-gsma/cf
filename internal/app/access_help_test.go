package app

import (
	"bytes"
	"strings"
	"testing"
)

func TestAccessHelpDescribesDefinitionsAndReplacement(t *testing.T) {
	tests := []struct {
		action  string
		include []string
		exclude []string
	}{
		{"add", []string{"--file", "stdin", "--dry-run", "--account", "--name", "--hostname", "--host", "--allow-email", "--policy-name", "Allow approved emails", "--session-duration", "cannot be mixed", "reusable", "Access: Apps and Policies Write", "new policy IDs", "self_hosted", "public", "precedence"}, []string{"--yes", "--zone", "cf token"}},
		{"wizard", []string{"comma-separated", "confirmation", "--dry-run", "without a write confirmation", "Allow approved emails", "--account", "--json"}, []string{"--yes", "--file", "--hostname", "--allow-email"}},
		{"list", []string{"--account", "--json", "applications"}, []string{"--file", "--dry-run", "--yes", "--hostname", "--allow-email"}},
		{"get", []string{"<app-name|id>", "exact name", "ambiguous", "--json"}, []string{"--file", "--dry-run", "--yes", "--hostname", "--allow-email"}},
		{"set", []string{"--file", "full replacement", "Omitted settings", "Existing reusable policies are not edited", "--dry-run", "--name", "--hostname", "--allow-email", "name is retained"}, []string{"--yes", "--zone"}},
		{"delete", []string{"--yes", "-y", "confirmation", "--dry-run", "reusable policies remain", "not retried"}, []string{"--file", "--zone"}},
	}
	for _, test := range tests {
		t.Run(test.action, func(t *testing.T) {
			var output bytes.Buffer
			if handled, code := (&App{out: &output}).handleHelp([]string{"access", test.action, "--help=full"}); !handled || code != 0 {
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
	if !strings.Contains(renderFullHelp("access", "cf"), "cf access add --file <path|->") || !strings.Contains(renderFullHelp("access", "cf"), "cf access set <app-name|id>") {
		t.Fatal("expanded guide lacks Access application commands")
	}
	if !strings.Contains(renderFullHelp("access", "cf"), "cf access wizard") || !strings.Contains(renderFullHelp("access", "cf"), "cf access add [<name>] --hostname") {
		t.Fatal("expanded guide lacks Access flags and wizard")
	}
}

func TestAccessHelpAliasesAndFileValues(t *testing.T) {
	for alias, action := range map[string]string{
		"create": "add", "ls": "list", "show": "get", "update": "set",
		"del": "delete", "rm": "delete", "remove": "delete",
	} {
		path, requested := commandHelpRequest([]string{"access", alias, "--help"})
		if !requested || path != "access "+action {
			t.Fatalf("%s: path=%q requested=%v", alias, path, requested)
		}
	}
	for _, action := range []string{"add", "set"} {
		if _, requested := commandHelpRequest([]string{"access", action, "--file", "--help"}); requested {
			t.Fatalf("%s interpreted a filename as help", action)
		}
		path, requested := commandHelpRequest([]string{"access", action, "--file", "definition.json", "--account", "Example", "--help"})
		if !requested || path != "access "+action {
			t.Fatalf("%s: path=%q requested=%v", action, path, requested)
		}
		for _, flag := range []string{"--name", "--hostname", "--host", "--allow-email", "--policy-name", "--session-duration"} {
			if _, requested := commandHelpRequest([]string{"access", action, flag, "--help"}); requested {
				t.Fatalf("%s interpreted %s value as help", action, flag)
			}
		}
	}
}
