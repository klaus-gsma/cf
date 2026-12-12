package app

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// Ask each shell for long options at the same cursor positions. Zsh's
// _describe normally hands the option array to an interactive line editor.
func TestCommandOptionCompletionPositions(t *testing.T) {
	cases := []struct{ line, want, omit string }{
		{"version", "--json --verbose", "--version --zone"},
		{"--version", "--json --verbose", "--zone --version"},
		{"-v version", "--json", "--verbose --version"},
		{"snapshot create example.com", "--output --json --verbose", "--file --dry-run"},
		{"snapshot --verbose diff example.com", "--file --json", "--output --verbose"},
		{"snapshot compare example.com example.net", "--json --verbose", "--output --file"},
		{"-v dns update example.com MX", "--set-priority --content", "--verbose --proxied"},
		{"dns get example.com", "--verbose --resolve", "--test-url"},
		{"r2 get bucket key", "--verbose", "--version"},
		{"dns caa add", "", "--bundle --zone --ttl"},
		{"dns caa get example.com", "--zone", "--bundle --all"},
		{"dns caa create example.com", "--bundle", "--all --ttl --force"},
		{"dns caa add example.com 0 issue", "", "--bundle --ttl --zone"},
		{"dns caa add example.com 0 issue ca.example", "--ttl --dry-run", "--bundle --all"},
		{"dns caa add example.com --bundle aws --rrset", "--bundle --dry-run", "--all --force"},
		{"dns caa delete example.com", "--bundle --all", "--yes --dry-run"},
		{"dns caa del example.com 0", "", "--yes --bundle --all"},
		{"dns caa rm example.com --all", "--yes --dry-run", "--bundle --all"},
		{"dns caa remove example.com --bundle=aws", "--bundle --yes", "--all"},
		{"dns add example.com CAA 0", "", "--zone --ttl"},
		{"dns set example.com 300 IN caa 0 issue", "", "--ttl --zone"},
		{"dns set example.com IN CAA 0 issue ca.example", "--ttl --dry-run", "--rrset"},
		{"dns update", "", "--id --content --comment --tag --zone"},
		{"dns update example.com", "--id --comment --clear-comment --requested-by --clear-requested-by --tag --tags --add-tag --add-tags --remove-tag --remove-tags --clear-tags --zone --dry-run --json --help --set-content --set-priority --ttl --proxied", "--content --priority --yes"},
		{"dns update example.com mx", "--id --content --comment --set-priority --set-content --ttl", "--priority --proxied"},
		{"dns update example.com A", "--set-content --ttl --proxied", "--set-priority"},
		{"dns update example.com MX --content mail.example.com", "--priority --remove-tag", "--id --content"},
		{"dns update example.com MX --content=mail.example.com --priority 0 --add-tag owner:team", "--tag --add-tag --remove-tags", "--id --content --priority --clear-tags"},
		{"dns update example.com TXT --content=test --clear-comment --clear-tags", "--requested-by --dry-run", "--id --priority --comment --tag --tags --add-tag --remove-tags"},
		{"dns update example.com A --id=record --clear-requested-by", "--comment --clear-tags", "--content --priority --requested-by"},
		{"dns list example.com", "--type --name --hostname --ip --content --tag --proxied --account --json", "--all-zones --zone --dry-run"},
		{"dns search --all-zones --ip 192.0.2.2", "--account --type --name --comment --json", "--zone --content --dry-run"},
		{"dns proxy example.com on", "--id --dry-run --json", "--content --priority"},
		{"dns proxy example.com AAAA off", "--id --content --zone", "--priority --ttl"},
		{"dns copy a.example.com b.example.com MX --content mx.example.com", "--priority --zone --target-zone --dry-run", "--id"},
		{"dns copy a.example.com b.example.com TXT --id record", "--zone --target-zone --json", "--content --priority"},
		{"dns check example.com TXT", "--zone --json", "--type --dry-run"},
		{"dns diff example.com backup.zone", "--zone --json", "--dry-run"},
		{"dns delete example.com CAA", "--content --include-subdomains", "--priority"},
		{"dns delete example.com IN CAA 0 issue", "", "--yes --zone --dry-run"},
		{"dns delete example.com 300 IN CAA 0 issue ca.example", "--yes --dry-run", "--include-subdomains --content"},
		{"cache purge --tag release", "--tag --zone --dry-run", "--prefix --host --url"},
		{"cache purge example.com --url=https://example.com/", "--url --json", "--prefix --tag --host --zone"},
		{"cache purge --zone example.com --host www.example.com", "--host --dry-run", "--prefix --tag --url --zone"},
		{"cache purge example.com --prefix example.com/css", "--prefix --json", "--host --url --tag --zone"},
		{"redirect templates", "--json --help", "--template --zone --name --dry-run --subdomain --subdomains"},
		{"redirect template apex-to-www", "--json --help", "--template --zone --name --dry-run"},
		{"redirect add example.com", "--template --wildcard --name --dry-run --test-url", "--yes"},
		{"redirect add example.com --dry-run --test-url https://example.com", "--test-url --template", "--yes"},
		{"redirect add example.com --template apex-to-www", "--name --disabled --preserve-query-string --no-preserve-query-string --json --dry-run", "--template --wildcard --prefix --ignore-query --yes --subdomain --subdomains"},
		{"redirect add --template=www-to-apex", "--zone --name --disabled --dry-run", "--template --wildcard --prefix --ignore-trailing-slash --subdomain --subdomains"},
		{"redirect add example.com --template subdomains-to-apex", "--subdomain --subdomains --name --dry-run", "--template --wildcard --prefix --add-subdomain --remove-subdomains"},
		{"redirect add --subdomains blog,docs --template=subdomains-to-apex", "--subdomain --subdomains --zone --disabled", "--template --prefix"},
		{"redirect add example.com --template subdomains-to-apex --subdomain www --subdomain=blog", "--subdomain --subdomains --dry-run", "--template --prefix"},
		{"redirect add example.com www to @", "--name --dry-run", "--subdomain --subdomains --template"},
		{"redirect add example.com @ www", "--name --disabled --wildcard --preserve-path --no-preserve-query-string --dry-run", "--yes --force"},
		{"redirect list example.com", "--zone --json --help", "--dry-run --name --yes --subdomain --subdomains"},
		{"redirect show --zone example.com rule", "--json", "--dry-run --wildcard --yes"},
		{"redirect disable example.com rule", "--dry-run --json --test-url", "--yes --name --disabled"},
		{"redirect enable example.com rule", "--dry-run --json --test-url", "--yes --name --disabled"},
		{"redirect rename example.com rule new", "--dry-run --json", "--name --force --test-url"},
		{"redirect update example.com rule --test-url=https://example.com", "--test-url --dry-run", "--yes"},
		{"redirect update example.com rule", "--add-subdomain --add-subdomains --remove-subdomain --remove-subdomains --zone --dry-run --json --help --destination --status-code --preserve-query-string --no-preserve-query-string", "--subdomain --subdomains --template --yes --disabled --name --force"},
		{"redirect update --zone example.com rule --add-subdomain www --remove-subdomains=docs,blog", "--add-subdomain --add-subdomains --remove-subdomain --remove-subdomains --dry-run", "--template --preserve-path --yes"},
		{"redirect rm example.com rule", "--zone --dry-run --json --yes --force", "--name --prefix"},
		{"redirect move example.com rule", "--before --after --first --last --dry-run", "--rule --yes"},
		{"redirect move example.com rule --before other", "--zone --json", "--after --first --last"},
		{"redirect move example.com rule --first --dry-run --test-url https://example.com", "--test-url --json", "--after --last"},
		{"rule simulate https://example.com --only cache", "--explain --all", "--json"},
		{"redirect simulate https://example.com --explain", "--only --all", "--json"},
		{"rule simulate --json", "--method --all", "--only --explain"},
		{"rule simulate https://example.com --body -v", "--explain --only --json", "--trace"},
		{"--verbose redirect simulate https://example.com", "--explain --only --json", "--verbose"},
		{"rule simulate", "--zone --account --account-id --method --country --city --protocol --header --cookie --body --all --json", "--dry-run --trace --live"},
		{"rule simulate https://example.com --header X:1 --cookie theme=dark", "--method --header --cookie --json", "--live --trace"},
		{"redirect simulate https://example.com --header X:1 --cookie theme=dark", "--zone --account --account-id --method --country --city --protocol --header --cookie --body --all --json", "--dry-run --trace --live"},
		{"redirect test https://example.com/foo", "--zone --json --live", "--trace --method --country --all --account --dry-run --yes"},
		{"redirect audit", "--zone --json", "--live --rule --dry-run"},
		{"redirect copy example.com example.net --rule one", "--rule --dry-run --json", "--zone --output"},
		{"redirect export example.com", "--output --rule --dry-run", "--zone"},
		{"redirect import example.com redirects.json", "--rule --dry-run --json", "--output"},
		{"settings set min_tls_version 1.2", "--zone --zone-id --account --dry-run --json", "--all-zones --all-accounts"},
		{"mail setup example.com microsoft365", "--mx --verification --priority --yes --dry-run", "--selector"},
		{"mail setup example.com google-workspace", "--verification --yes --dry-run", "--mx --priority"},
		{"mail setup example.com cloudflare", "--zone --yes --dry-run", "--mx --priority --verification"},
		{"mail check example.com", "--zone --selector --json", "--yes --dry-run"},
		{"mail dkim example.com", "--selector --zone", "--verification"},
		{"mail spf example.com", "--zone --json", "--selector"},
		{"tls status example.com", "--json", "--zone --dry-run"},
		{"tls check example.com", "--zone --json", "--live --dry-run"},
		{"zone list", "--account --account-id --status --json", "--dry-run --yes"},
		{"zone add example.com", "--account --dry-run --json", "--status --yes"},
		{"account info", "--account --json", "--zones --from --to"},
		{"account usage --zones", "--account --json", "--from --to"},
		{"account usage --from 2025-12-01", "--to --json", "--zones"},
		{"doctor", "--all-zones --account --dns --tls --redirects --mail --selector --warnings-only --json", "--dry-run"},
		{"doctor example.com", "--dns --warnings-only", "--all-zones"},
	}
	var input strings.Builder
	for _, tc := range cases {
		input.WriteString(tc.line + "\n")
	}
	for _, shell := range []struct{ name, file, probe string }{
		{"bash", "cf.bash", `
compopt() { return 0; }
while read -r -a tokens; do
  COMP_WORDS=(cf "${tokens[@]}" --)
  COMP_CWORD=$((${#COMP_WORDS[@]} - 1))
  _cf_go
  printf '%s\n' "${COMPREPLY[*]}"
done`},
		{"zsh", "_cf", `
_describe() { reply+=("${(@P)4}"); }
_arguments() { return 0; }
while read -r -A tokens; do
  words=(cf "${tokens[@]}" --)
  CURRENT=$#words
  reply=()
  _cf_go
  echo "${reply[@]%%:*}"
done`},
		{"fish", "cf.fish", `
while read -l line
    echo (complete -C "cf $line --" | string replace -r '\t.*' '')
end`},
	} {
		t.Run(shell.name, func(t *testing.T) {
			if _, err := exec.LookPath(shell.name); err != nil {
				t.Skipf("%s is unavailable", shell.name)
			}
			data, err := embeddedAssets.ReadFile("assets/completions/" + shell.file)
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(t.TempDir(), "probe")
			if err := os.WriteFile(path, append(data, shell.probe...), 0600); err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command(shell.name, path)
			cmd.Stdin = strings.NewReader(input.String())
			cmd.Env = append(os.Environ(), "CF_COMPLETION_ACCOUNT_LOOKUP=off", "CF_COMPLETION_LIVE_LOOKUP=off", "CF_ZONE_ID=")
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("%v\n%s", err, out)
			}
			lines := strings.Split(strings.TrimSuffix(string(out), "\n"), "\n")
			if len(lines) != len(cases) {
				t.Fatalf("expected one completion line per case, got %d:\n%s", len(lines), out)
			}
			for i, tc := range cases {
				options := " " + lines[i] + " "
				for _, flag := range strings.Fields(tc.want) {
					if !strings.Contains(options, " "+flag+" ") {
						t.Errorf("%s: missing %s in %q", tc.line, flag, lines[i])
					}
				}
				for _, flag := range strings.Fields(tc.omit) {
					if strings.Contains(options, " "+flag+" ") {
						t.Errorf("%s: unexpected %s in %q", tc.line, flag, lines[i])
					}
				}
			}
		})
	}
}
