package app

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestBashUserCompletionScopesOptions(t *testing.T) {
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
compopt() { return 0; }
check_completion() {
  COMP_WORDS=("$@")
  COMP_CWORD=$((${#COMP_WORDS[@]} - 1))
  _cf_go
}
check_completion cf user ''
for action in list get compare create copy-permissions permissions; do
  has_reply "$action" || exit 1
done
check_completion cf user permissions ''
for action in list get add; do
  has_reply "$action" || exit 2
done
for action in list get compare; do
  check_completion cf user "$action" --
  has_reply --json || exit 3
  ! has_reply --dry-run && ! has_reply --replace && ! has_reply --skip-email || exit 4
done
for action in list get; do
  check_completion cf user permissions "$action" --
  has_reply --json || exit 5
  ! has_reply --permission && ! has_reply --dry-run || exit 6
done
check_completion cf user copy-permissions source@example.com target@example.com --
has_reply --replace && has_reply --dry-run || exit 7
! has_reply --skip-email || exit 8
check_completion cf user permissions add target@example.com --
for option in --permission --scope --zone --resource-group --dry-run; do
  has_reply "$option" || exit 9
done
check_completion cf user permissions add target@example.com --scope ''
has_reply account || exit 10
for option in --permission --zone --resource-group; do
  check_completion cf user permissions add target@example.com "$option" ''
  [[ ${#COMPREPLY[@]} -eq 0 ]] || exit 11
done
check_completion cf user create target@example.com --
has_reply --copy-permissions && has_reply --skip-email && has_reply --dry-run || exit 12
`
	path := filepath.Join(t.TempDir(), "user-completion.bash")
	if err := os.WriteFile(path, []byte(script), 0o600); err != nil {
		t.Fatal(err)
	}
	if output, err := exec.Command("bash", path).CombinedOutput(); err != nil {
		t.Fatalf("Bash user completion behavior: %v\n%s", err, output)
	}
}
