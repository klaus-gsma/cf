package app

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestBashAccessCompletionScopesOptionsAndJSONFiles(t *testing.T) {
	definition, err := embeddedAssets.ReadFile("assets/completions/cf.bash")
	if err != nil {
		t.Fatal(err)
	}
	script := string(definition) + `
has_reply() {
  local wanted="$1" reply
  for reply in "${COMPREPLY[@]}"; do
    [[ "$reply" == "$wanted" ]] && return 0
  done
  return 1
}
require_reply() { has_reply "$1" || { echo "Missing completion: $1"; exit 1; }; }
reject_reply() { ! has_reply "$1" || { echo "Unexpected completion: $1"; exit 1; }; }
compopt() { return 0; }
_cf_complete_resource_values() { COMPREPLY=(fixture-account); }
check_completion() {
  COMP_WORDS=("$@")
  COMP_CWORD=$((${#COMP_WORDS[@]} - 1))
  _cf_go
}
check_completion cf ''
require_reply access
check_completion cf access ''
for action in add create wizard list ls get show set update delete del rm remove; do require_reply "$action"; done
reject_reply apps
reject_reply policies
for action in list ls get show; do
  check_completion cf access "$action" --
  require_reply --account
  require_reply --account-id
  require_reply --json
  reject_reply --file
  reject_reply --dry-run
  reject_reply --yes
  for option in --name --hostname --host --allow-email --policy-name --session-duration; do reject_reply "$option"; done
done
for action in add create set update; do
  check_completion cf access "$action" --
  for option in --account --account-id --json --file --dry-run --name --hostname --host --allow-email --policy-name --session-duration; do require_reply "$option"; done
  reject_reply --yes
done
check_completion cf access wizard -
for option in --account --account-id --json --dry-run -n; do require_reply "$option"; done
for option in --file --name --hostname --host --allow-email --policy-name --session-duration --yes -y; do reject_reply "$option"; done
check_completion cf access add 'Example app' --hostname one.example.com --hostname two.example.com --allow-email first@example.com --
require_reply --hostname
require_reply --allow-email
for option in --name --hostname --host --allow-email --policy-name --session-duration; do
  check_completion cf access add 'Example app' "$option" ''
  [[ ${#COMPREPLY[@]} -eq 0 ]] || { echo "Options suggested for $option value"; exit 1; }
  check_completion cf access set 'Example app' "$option="
  [[ ${#COMPREPLY[@]} -eq 0 ]] || { echo "Options suggested for $option= value"; exit 1; }
done
for action in delete del rm remove; do
  check_completion cf access "$action" 'Example app' -
  for option in --account --json --dry-run --yes -y; do require_reply "$option"; done
  reject_reply --file
done
check_completion cf access add --file ''
require_reply -
require_reply access-fixture.json
reject_reply --dry-run
check_completion cf access set 'Example app' --file access-fixt
require_reply access-fixture.json
check_completion cf access add --file=access-fixt
require_reply --file=access-fixture.json
check_completion cf access set 'Example app' --file=-
require_reply --file=-
check_completion cf access list --account ''
require_reply fixture-account
check_completion cf access get 'Example app' --account=fixture
require_reply --account=fixture-account
check_completion cf access wizard --account-id=fixture
require_reply --account-id=fixture-account
`
	dir := t.TempDir()
	path := filepath.Join(dir, "access-completion.bash")
	if err := os.WriteFile(path, []byte(script), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "access-fixture.json"), []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("bash", path)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "PATH="+dir)
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("Bash Access completion behavior: %v\n%s", err, output)
	}
}
