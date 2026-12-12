package app

import (
	"bytes"
	"strings"
	"testing"
)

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
		if output.String() != helpText(nil, test.path) {
			t.Fatalf("help %v did not use its command topic", test.args)
		}
	}
}

func TestIncompleteCommandFamiliesPrintOnlyScopedUsage(t *testing.T) {
	tests := []struct {
		name string
		run  func(*App) error
	}{
		{name: "dns", run: func(app *App) error { return app.runDNS(nil) }},
		{name: "kv", run: func(app *App) error { return app.runKV(nil) }},
		{name: "cache", run: func(app *App) error { return app.runCache(nil) }},
		{name: "cache rules", run: func(app *App) error { return app.runCacheRules(nil) }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var output bytes.Buffer
			app := &App{out: &output, err: &bytes.Buffer{}}
			if err := test.run(app); err == nil {
				t.Fatal("incomplete command returned success")
			}
			if want := helpText(nil, test.name); output.String() != want {
				t.Fatalf("scoped output = %q, want %q", output.String(), want)
			}
			if strings.Contains(output.String(), "cf api") || strings.Contains(output.String(), "cf settings") {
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

func TestGlobalHelpAndLeadingFlags(t *testing.T) {
	for _, args := range [][]string{
		{"help"},
		{"help", "--help"},
		{"-h"},
		{"--help"},
	} {
		var output bytes.Buffer
		application := &App{out: &output}
		handled, code := application.handleHelp(args)
		if !handled || code != 0 {
			t.Fatalf("help %v: handled=%v code=%d", args, handled, code)
		}
		if output.String() != helpText(nil, "") {
			t.Fatalf("help %v did not use global help", args)
		}
	}
}
