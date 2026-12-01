package app

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestBashDNSDummyCompletionIsAddOnlyAndOmitsContent(t *testing.T) {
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

COMP_WORDS=(cf dns add example.com DU)
COMP_CWORD=4
_cf_go
has_reply DUMMY || exit 1

for action in get set delete del rm remove; do
  COMP_WORDS=(cf dns "$action" example.com DU)
  COMP_CWORD=4
  _cf_go
  ! has_reply DUMMY || exit 1
done

COMP_WORDS=(cf dns add example.com IN DU)
COMP_CWORD=5
_cf_go
! has_reply DUMMY || exit 1

COMP_WORDS=(cf dns add example.com 300 IN DU)
COMP_CWORD=6
_cf_go
! has_reply DUMMY || exit 1

for record_type in DUMMY dummy; do
  COMP_WORDS=(cf dns add example.com "$record_type" '')
  COMP_CWORD=5
  _cf_go
  for option in --proxied --ttl --zone --comment --requested-by --rrset --force; do
    has_reply "$option" || exit 1
  done
done

COMP_WORDS=(cf dns add example.com DUMMY --proxied '')
COMP_CWORD=6
_cf_go
has_reply true && has_reply false
`
	path := filepath.Join(t.TempDir(), "dns-dummy-completion.bash")
	if err := os.WriteFile(path, []byte(script), 0o600); err != nil {
		t.Fatal(err)
	}
	if output, err := exec.Command("bash", path).CombinedOutput(); err != nil {
		t.Fatalf("Bash DNS DUMMY completion behavior: %v\n%s", err, output)
	}
}
