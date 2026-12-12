package app

import (
	"bytes"
	"context"
	"regexp"
	"strings"
	"testing"
	"unicode/utf8"
)

func runOfflineHelp(t *testing.T, args ...string) string {
	t.Helper()
	var stdout, stderr bytes.Buffer
	if code := Run(context.Background(), args, dnsPanicReader{}, &stdout, &stderr); code != 0 || stderr.Len() != 0 {
		t.Fatalf("%v: code=%d stderr=%q", args, code, &stderr)
	}
	return stdout.String()
}

func TestHelpHomeCoversEveryFamilyOnce(t *testing.T) {
	t.Setenv("CF_CONFIG_FILE", t.TempDir()) // A directory cannot be a dotenv file.
	seen := make(map[string]bool)
	for _, section := range helpSections {
		for _, row := range section.items {
			if _, ok := commandHelpTopics[row.label]; !ok || seen[row.label] {
				t.Errorf("unregistered or repeated family %q", row.label)
			}
			seen[row.label] = true
		}
	}
	for _, root := range helpChildren("") {
		if !seen[root] {
			t.Errorf("%q missing from the home page", root)
		}
	}
	home := runOfflineHelp(t, "--help")
	if strings.Count(home, "\n") > 24 || strings.Contains(home, "CF_API_TOKEN") || strings.Contains(home, "--requested-by") {
		t.Errorf("root should fit one 80x24 screen:\n%s", home)
	}
	index := runOfflineHelp(t, "help", "--all")
	for path := range commandHelpTopics {
		if !strings.Contains(index, "cf "+path) {
			t.Errorf("index missing %q", path)
		}
	}
	if got := runOfflineHelp(t, "--help=full"); got != index {
		t.Error("two different indexes")
	}
}

func TestHelpStaysReadableInTerminalsAndPipes(t *testing.T) {
	ansi := regexp.MustCompile("\x1b\\[[0-9;]*m")
	for _, width := range []int{42, 64, 79, 80, 100, 110} {
		plain := &helpPage{name: "cloudctl", width: width}
		plain.home(false)
		colored := &helpPage{name: "cloudctl", width: width, color: true}
		colored.home(false)
		if !ansi.MatchString(colored.String()) || ansi.ReplaceAllString(colored.String(), "") != plain.String() {
			t.Fatalf("color changed the layout at %d columns", width)
		}
		for _, line := range strings.Split(plain.String(), "\n") {
			if utf8.RuneCountInString(line) > width || strings.HasSuffix(line, " ") {
				t.Errorf("bad layout at width %d: %q", width, line)
			}
		}
	}
	t.Setenv("COLUMNS", "40")
	t.Setenv("TERM", "xterm-256color")
	if out := runOfflineHelp(t, "--help"); ansi.MatchString(out) || strings.Count(out, "\n") > 24 {
		t.Fatalf("redirected output inherited terminal settings: %q", out)
	}
}

func TestCompactHelpKeepsEveryOptionAndFullGuide(t *testing.T) {
	t.Setenv("CF_CONFIG_FILE", t.TempDir())
	for path, topic := range commandHelpTopics {
		args := strings.Fields(strings.ReplaceAll(path, "<zone>", "example.com"))
		short := runOfflineHelp(t, append(args, "--help")...)
		full := runOfflineHelp(t, append(args, "--help=full")...)
		if other := runOfflineHelp(t, append([]string{"help", "--all"}, args...)...); other != full {
			t.Errorf("%s: full help forms disagree", path)
		}
		if strings.Contains(short, "----------") || strings.Contains(short, "Cloudflare documentation:") {
			t.Errorf("%s: expanded material leaked into short guide", path)
		}
		normalized := strings.Join(strings.Fields(short), " ")
		for _, option := range topic.Options {
			if !strings.Contains(normalized, option.label()) || !strings.Contains(full, option.Description) {
				t.Errorf("%s: missing %s or its full description", path, option.label())
			}
			for _, form := range option.Forms {
				request := append([]string{"help"}, args...)
				page := runOfflineHelp(t, append(request, form)...)
				if !strings.Contains(page, option.label()) || !strings.Contains(page, "All options") {
					t.Errorf("%s: %s did not open the individual option guide", path, form)
				}
			}
		}
		for _, example := range topic.Examples {
			if !strings.Contains(full, example) {
				t.Errorf("%s missing example %q", path, example)
			}
		}
		for _, note := range topic.Notes {
			if !strings.Contains(normalized, note) || !strings.Contains(full, note) {
				t.Errorf("%s missing warning %q", path, note)
			}
		}
		for _, child := range helpChildren(path) {
			if !strings.Contains(short, "cf "+child) {
				t.Errorf("%s missing child %q", path, child)
			}
		}
	}
}

func TestHelpFindsDNSExamplesAndIndividualFlags(t *testing.T) {
	t.Setenv("CF_CONFIG_FILE", t.TempDir())
	group := runOfflineHelp(t, "dns", "--help")
	leaf := runOfflineHelp(t, "help", "dns", "rm")
	if strings.Count(group, "\n") > 24 || strings.Contains(group, "--requested-by") || !strings.Contains(group, "cf dns spf") {
		t.Fatalf("DNS index:\n%s", group)
	}
	if !strings.Contains(leaf, "--priority 0 --dry-run") || !strings.Contains(leaf, "--yes skips the picker") || strings.Count(leaf, "\n") > 26 {
		t.Fatalf("DNS delete should show safety guidance and a copyable priority-zero example:\n%s", leaf)
	}
	specific := runOfflineHelp(t, "help", "dns", "delete", "--priority")
	if got := runOfflineHelp(t, "help", "search", "dns", "delete", "--priority=0"); got != specific ||
		!strings.Contains(got, "--content") || !strings.Contains(got, "--priority 0 --dry-run") || strings.Contains(got, "--include-subdomains") {
		t.Errorf("unexpected flag guide: %s", got)
	}
	if a, b := runOfflineHelp(t, "help", "search", "delete", "mx"), runOfflineHelp(t, "help", "search", "delete mx"); a != b || !strings.Contains(a, "cf dns delete --help") {
		t.Fatalf("search difference: %q vs %q", a, b)
	}
}

func TestDNSUpdateHelp(t *testing.T) {
	t.Setenv("CF_CONFIG_FILE", t.TempDir())
	guide := runOfflineHelp(t, "dns", "update", "--help")
	for _, preview := range []string{
		"--requested-by 'Jo Li <jo@example.com>' --dry-run",
		"--tag team:web --dry-run",
		"--comment 'Inbound mail' --tag env:prod --dry-run",
	} {
		if !strings.Contains(guide, preview) {
			t.Errorf("missing metadata preview %q in %s", preview, guide)
		}
	}
	for flag, example := range map[string]string{
		"--priority":     "--content mx.example.net --priority 0",
		"--add-tag":      "--tag team:web",
		"--remove-tag":   "--remove-tag env:test",
		"--requested-by": "--requested-by 'Jo Li <jo@example.com>'",
	} {
		out := runOfflineHelp(t, "help", "dns", "update", flag)
		if !strings.Contains(out, example) || !strings.Contains(out, "--dry-run") {
			t.Errorf("missing preview for %s: %s", flag, out)
		}
	}
}

func TestHelpFindsReferenceMaterial(t *testing.T) {
	t.Setenv("CF_CONFIG_FILE", t.TempDir())
	t.Setenv("CF_API_TOKEN", "never-print-this")
	for _, tc := range []struct {
		path  string
		terms []string
	}{
		{"config", []string{"CF_CONFIG_FILE", "CF_ACCOUNT_ID", "CF_API_TOKEN", "CF_COMPLETION_LIVE_LOOKUP=off", "CF_R2_ACCESS_KEY_ID", "CF_FIRST_NAME"}},
		{"dns add", []string{"--requested-by", "--rrset", "view.ceros.com", "GET /user", "100 characters", "500 comment characters", "MX 0 ."}},
		{"dns update", []string{"--clear-comment", "--clear-requested-by", "--clear-tags", "GET /user", "Tag-only changes", "100 characters", "500 on paid zones"}},
		{"dns delete", []string{"--include-subdomains", "--priority", "--content", "Space", "Esc"}},
		{"dns import", []string{"$ORIGIN", "stdin", "controlling terminal", "--replace-rrset", "--no-proxy", "attribution"}},
		{"profile set", []string{"first_name", "last_name", "country", "telephone=", "zipcode", "User Details Write"}},
		{"open", []string{"Zone Read", "dns/records"}},
		{"settings baseline", []string{"schema_version", "remediation", "production_sites", "--all-zones"}},
		{"cache wordpress", []string{"CF_WORDPRESS_STALE_IF_ERROR", "--bypass-cookie"}},
		{"api", []string{"--max-pages", "--paginate", "--output", "--form", "api-schemas"}},
		{"completion", []string{"CF_COMPLETION_LIVE_LOOKUP", "source <(cf completion bash)"}},
	} {
		out := runOfflineHelp(t, append([]string{"help", "--all"}, strings.Fields(tc.path)...)...)
		if strings.Contains(out, "never-print-this") {
			t.Fatal("help included configured values")
		}
		for _, term := range tc.terms {
			if !strings.Contains(out, term) {
				t.Errorf("%s: missing %q", tc.path, term)
			}
		}
	}
}
