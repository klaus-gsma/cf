package app

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestBashTokenCompletionScopesOptions(t *testing.T) {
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
require_reply token
check_completion cf token ''
for action in list get create revoke rotate verify permissions; do require_reply "$action"; done
check_completion cf token permissions ''
require_reply list
require_reply get
reject_reply add
for action in list get verify; do
  check_completion cf token "$action" --
  require_reply --account
  require_reply --account-id
  require_reply --json
  for option in --dry-run --secret-file --permission --scope --resources-file --expires --not-before; do reject_reply "$option"; done
done
check_completion cf token list --
require_reply --include-expired
reject_reply --token-file
check_completion cf token verify --
require_reply --token-file
reject_reply --include-expired
for action in list get; do
  check_completion cf token permissions "$action" --
  require_reply --account
  require_reply --json
  for option in --dry-run --permission --scope --token-file --include-expired; do reject_reply "$option"; done
done
check_completion cf token create 'Example token' --
for option in --permission --scope --resources-file --expires --not-before --secret-file --dry-run; do require_reply "$option"; done
reject_reply --include-expired
reject_reply --token-file
check_completion cf token rotate token-id --
require_reply --secret-file
require_reply --dry-run
reject_reply --permission
reject_reply --scope
check_completion cf token revoke token-id --
require_reply --dry-run
reject_reply --secret-file
check_completion cf token create 'Example token' -
require_reply -n
check_completion cf token create 'Example token' --scope ''
require_reply account
check_completion cf token create 'Example token' --scope=acc
require_reply --scope=account
for option in --permission --expires --not-before; do
  check_completion cf token create 'Example token' "$option" ''
  [[ ${#COMPREPLY[@]} -eq 0 ]] || { echo "Options suggested for $option value"; exit 1; }
  check_completion cf token create 'Example token' "$option="
  [[ ${#COMPREPLY[@]} -eq 0 ]] || { echo "Options suggested for $option= value"; exit 1; }
done
for option in --secret-file --resources-file; do
  check_completion cf token create 'Example token' "$option" token-fixt
  require_reply token-fixture.txt
  check_completion cf token create 'Example token' "$option=token-fixt"
  require_reply "$option=token-fixture.txt"
done
for command in token auth; do
  check_completion cf "$command" verify --
  for option in --account --account-id --token-file --json; do require_reply "$option"; done
  check_completion cf "$command" verify --token-file token-fixt
  require_reply token-fixture.txt
  check_completion cf "$command" verify --token-file=token-fixt
  require_reply --token-file=token-fixture.txt
  check_completion cf "$command" verify --account ''
  require_reply fixture-account
done
`
	dir := t.TempDir()
	path := filepath.Join(dir, "token-completion.bash")
	if err := os.WriteFile(path, []byte(script), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "token-fixture.txt"), []byte("completion fixture\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("bash", path)
	cmd.Dir = dir
	// Completion tests must not execute an installed cf binary or access the API.
	cmd.Env = append(os.Environ(), "PATH="+dir)
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("Bash token completion behavior: %v\n%s", err, output)
	}
}
