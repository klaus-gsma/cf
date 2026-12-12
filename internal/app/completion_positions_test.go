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
func TestCAAAndCachePurgeCompletionPositions(t *testing.T) {
	cases := []struct{ line, want, omit string }{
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
		{"dns delete example.com CAA", "--content --include-subdomains", "--priority"},
		{"dns delete example.com IN CAA 0 issue", "", "--yes --zone --dry-run"},
		{"dns delete example.com 300 IN CAA 0 issue ca.example", "--yes --dry-run", "--include-subdomains --content"},
		{"cache purge --tag release", "--tag --zone --dry-run", "--prefix --host --url"},
		{"cache purge example.com --url=https://example.com/", "--url --json", "--prefix --tag --host --zone"},
		{"cache purge --zone example.com --host www.example.com", "--host --dry-run", "--prefix --tag --url --zone"},
		{"cache purge example.com --prefix example.com/css", "--prefix --json", "--host --url --tag --zone"},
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
_describe() { reply=("${(@P)4}"); }
while read -r -A tokens; do
  words=(cf "${tokens[@]}" --)
  CURRENT=$#words
  reply=()
  _cf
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
