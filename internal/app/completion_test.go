package app

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const testAccountID = "abcdef0123456789abcdef0123456789"

func newCompletionTestApp(values map[string]string, requestTransport transport) (*App, *bytes.Buffer) {
	output := &bytes.Buffer{}
	auth := authConfig{mode: authToken, token: "test-token", headers: []header{{Name: "Authorization", Value: "Bearer test-token"}}}
	application := &App{
		ctx:  context.Background(),
		out:  output,
		err:  &bytes.Buffer{},
		env:  &Environment{values: values},
		auth: auth,
	}
	application.client = &Client{
		base:        cloudflareAPIBase,
		auth:        auth,
		transport:   requestTransport,
		debug:       func(string, ...any) {},
		sleep:       func(time.Duration) {},
		retryWriter: application.err,
	}
	return application, output
}

func assertShortCompletionDeadline(t *testing.T, ctx context.Context) {
	t.Helper()
	deadline, ok := ctx.Deadline()
	if !ok {
		t.Fatal("completion request has no deadline")
	}
	remaining := time.Until(deadline)
	if remaining <= 0 || remaining > completionLookupTimeout+100*time.Millisecond {
		t.Fatalf("completion deadline remaining = %s, want at most %s", remaining, completionLookupTimeout)
	}
}

func TestCompletionGenerationHonorsListOptOutAndRefreshesCanonicalAccountCache(t *testing.T) {
	assetDirectory := t.TempDir()
	if err := os.WriteFile(filepath.Join(assetDirectory, "cf.bash"), []byte("# completion\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cacheDirectory := t.TempDir()
	accountCache := filepath.Join(cacheDirectory, "accounts.tsv")
	if err := os.WriteFile(accountCache, []byte("stale\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	listCache := filepath.Join(cacheDirectory, "rules-lists", testAccountID+".tsv")
	if err := os.MkdirAll(filepath.Dir(listCache), 0o700); err != nil {
		t.Fatal(err)
	}
	listData := []byte("#cf-rules-list-cache-v1\tunchanged\t1\t" + testAccountID + "\n")
	if err := os.WriteFile(listCache, listData, 0o600); err != nil {
		t.Fatal(err)
	}

	requests := 0
	application, output := newCompletionTestApp(map[string]string{
		"CF_COMPLETION_ACCOUNT_LOOKUP": "auto",
		"CF_COMPLETION_LIST_LOOKUP":    "off",
		"CF_COMPLETION_ASSET_DIR":      assetDirectory,
		"CF_COMPLETION_CACHE_DIR":      cacheDirectory,
	}, transportFunc(func(ctx context.Context, input request) (response, error) {
		requests++
		assertShortCompletionDeadline(t, ctx)
		if !strings.Contains(input.URL, "/accounts?per_page=50&page=1") {
			t.Fatalf("unexpected completion request: %s", input.URL)
		}
		return response{
			Status:  http.StatusOK,
			Headers: make(http.Header),
			Body:    []byte(`{"success":true,"result":[{"id":"` + testAccountID + `","name":"Primary"}],"result_info":{"total_pages":1}}`),
		}, nil
	}))

	if err := application.runCompletion([]string{"bash"}); err != nil {
		t.Fatalf("completion generation failed: %v", err)
	}
	if requests != 1 {
		t.Fatalf("completion made %d requests, want only the account request", requests)
	}
	if output.String() != "# completion\n" {
		t.Fatalf("completion output = %q", output.String())
	}
	accountData, err := os.ReadFile(accountCache)
	if err != nil {
		t.Fatalf("read canonical account cache: %v", err)
	}
	if !strings.HasPrefix(string(accountData), "#cf-account-cache-v1\t"+application.credentialFingerprint()+"\t") ||
		!strings.Contains(string(accountData), testAccountID+"\tPrimary\n") {
		t.Fatalf("canonical account cache = %q", accountData)
	}
	if data, err := os.ReadFile(listCache); err != nil || !bytes.Equal(data, listData) {
		t.Fatalf("Rules List cache changed despite opt-out: data=%q err=%v", data, err)
	}
	if _, err := os.Stat(filepath.Join(cacheDirectory, "go", "accounts.tsv")); !os.IsNotExist(err) {
		t.Fatalf("legacy nested account cache unexpectedly exists: %v", err)
	}
}

func TestBundledCompletionIgnoresWorkingDirectoryAssets(t *testing.T) {
	untrusted := t.TempDir()
	untrustedAssets := filepath.Join(untrusted, "completions")
	if err := os.MkdirAll(untrustedAssets, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(untrustedAssets, "cf.bash"), []byte("echo attacker-controlled\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(untrustedAssets, "cf-api.tsv"), []byte("GET\t/zones/{zone_id}/dns_records\towned\t\tUntrusted\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	previousDirectory, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(untrusted); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.Chdir(previousDirectory); err != nil {
			t.Errorf("restore working directory: %v", err)
		}
	})

	application, output := newCompletionTestApp(map[string]string{
		"CF_COMPLETION_ACCOUNT_LOOKUP": "off",
	}, transportFunc(func(context.Context, request) (response, error) {
		t.Fatal("completion generation made an unexpected request")
		return response{}, nil
	}))
	if err := application.runCompletion([]string{"bash"}); err != nil {
		t.Fatalf("completion generation failed: %v", err)
	}
	if strings.Contains(output.String(), "attacker-controlled") {
		t.Fatal("completion generation trusted an asset from the working directory")
	}
	if !strings.Contains(output.String(), "complete -F _cf_go cf") {
		t.Fatal("completion generation did not use the bundled Bash definition")
	}
	if strings.Contains(output.String(), "cf-go") {
		t.Fatal("completion generation still mentions the retired cf-go command")
	}

	output.Reset()
	if err := application.completeAPIParameter(http.MethodGet, "/zones/literal-zone/dns_records", "query", "na"); err != nil {
		t.Fatalf("API parameter completion failed: %v", err)
	}
	if strings.Contains(output.String(), "owned=") || !strings.Contains(output.String(), "name=\tname") {
		t.Fatalf("API completion did not use the bundled catalog: %q", output.String())
	}
}

func TestCompletionAssetDirectoryExplicitlyOverridesBundle(t *testing.T) {
	assetDirectory := t.TempDir()
	if err := os.WriteFile(filepath.Join(assetDirectory, "cf.bash"), []byte("# explicit completion\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(assetDirectory, "cf-api.tsv"), []byte("GET\t/widgets\tpresent\t\tCustom widgets\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	application, output := newCompletionTestApp(map[string]string{
		"CF_COMPLETION_ACCOUNT_LOOKUP": "off",
		"CF_COMPLETION_ASSET_DIR":      assetDirectory,
	}, transportFunc(func(context.Context, request) (response, error) {
		t.Fatal("completion generation made an unexpected request")
		return response{}, nil
	}))

	if err := application.runCompletion([]string{"bash"}); err != nil {
		t.Fatalf("completion generation failed: %v", err)
	}
	if output.String() != "# explicit completion\n" {
		t.Fatalf("explicit completion output = %q", output.String())
	}
	output.Reset()
	if err := application.completeAPIParameter(http.MethodGet, "/widgets", "query", "pre"); err != nil {
		t.Fatalf("API parameter completion failed: %v", err)
	}
	if output.String() != "present=\tpresent\tcontinue\n" {
		t.Fatalf("explicit catalog output = %q", output.String())
	}
}

func TestBundledCompletionDefinitionsRegisterOnlyCompleteCFCommand(t *testing.T) {
	application, _ := newCompletionTestApp(map[string]string{
		"CF_COMPLETION_ACCOUNT_LOOKUP": "off",
	}, transportFunc(func(context.Context, request) (response, error) {
		t.Fatal("completion generation made an unexpected request")
		return response{}, nil
	}))

	for _, shell := range []struct {
		kind         string
		executable   string
		registration string
	}{
		{"bash", "bash", "complete -F _cf_go cf"},
		{"zsh", "zsh", "compdef _cf_go cf"},
		{"fish", "fish", "complete -c cf -f"},
	} {
		definition, err := application.completionAsset(shell.kind)
		if err != nil {
			t.Fatalf("%s completion: %v", shell.kind, err)
		}
		text := string(definition)
		if strings.Contains(text, "cf-go") {
			t.Fatalf("%s completion mentions the retired cf-go command", shell.kind)
		}
		if !strings.Contains(text, shell.registration) {
			t.Fatalf("%s completion does not register the complete cf command with %q", shell.kind, shell.registration)
		}
		if !strings.Contains(text, "r2") || !strings.Contains(text, "profile") || !strings.Contains(text, "open") {
			t.Fatalf("%s completion is missing a command implemented by cf", shell.kind)
		}
		path := filepath.Join(t.TempDir(), "completion."+shell.kind)
		if err := os.WriteFile(path, definition, 0o600); err != nil {
			t.Fatal(err)
		}
		executable, err := exec.LookPath(shell.executable)
		if err != nil {
			continue
		}
		command := exec.Command(executable, "-n", path)
		if output, err := command.CombinedOutput(); err != nil {
			t.Fatalf("%s completion syntax: %v\n%s", shell.kind, err, output)
		}
	}
}

func TestDNSCompletionIncludesAddAttributionAndImportExtensions(t *testing.T) {
	application, _ := newCompletionTestApp(map[string]string{
		"CF_COMPLETION_ACCOUNT_LOOKUP": "off",
	}, transportFunc(func(context.Context, request) (response, error) {
		t.Fatal("completion generation made an unexpected request")
		return response{}, nil
	}))

	checks := map[string][]string{
		"bash": {
			`if [[ "$subcommand" == "add" ]]`,
			`dns_flags="$dns_flags --requested-by --rrset --force"`,
			`dns_delete_flags="--zone --yes --force -f --include-subdomains --dry-run"`,
			`dns_commands="add get caa spf backup import set update list search proxy check diff copy del"`,
			`dns_import_flags="--zone --proxy --no-proxy --proxied --comment --requested-by --tag --tags --rrset --force --replace-rrset --dry-run --yes"`,
			`dns_backup_flags="--zone --file"`,
			`dns_caa_bundles="aws digicert google letsencrypt sectigo"`,
			`dns_caa_delete_flags="--zone --bundle --all --yes --force -f --dry-run"`,
			`if [[ "$subcommand" == "import" ]]`,
			`if [[ "$subcommand" == "backup" ]]`,
			`if [[ "$subcommand" == "caa" ]]`,
			`_cf_complete_files "$current"`,
			`compgen -W "- $dns_import_flags"`,
		},
		"zsh": {
			`if [[ "$subcommand" == add ]]`,
			`_describe -t commands 'DNS command' dns_commands`,
			`_describe -t commands 'CAA command' dns_caa_actions`,
			`'--dry-run:Preview DNS changes without writing'`,
			`'--requested-by:Requester as Full Name <email>'`,
			`'--rrset:Add a distinct RRset member without prompting'`,
			`'--force:Add without prompting; skip duplicates'`,
			`'import:Import DNS records from a zone file or stdin'`,
			`'update:Edit one DNS record'`,
			`'backup:Export a zone or host as BIND'`,
			`'--file:Output file; defaults to <zone-or-host>.zone'`,
			`'--all:Delete every CAA record at the owner'`,
			`if [[ "$subcommand" == import ]]`,
			`'-:Read zone text from stdin'`,
			`_describe -t values 'DNS import source' dns_import_sources`,
			`_files`,
			`'--requested-by:Requester applied to every imported record'`,
			`'--replace-rrset:Replace existing RRsets'`,
			`'--yes:Delete without confirmation'`,
			`'--include-subdomains:Also delete descendant owner names'`,
		},
		"fish": {
			"__fish_seen_subcommand_from add' -l requested-by -r -d 'Requester as Full Name <email>'",
			"__fish_seen_subcommand_from add' -l rrset",
			"__fish_seen_subcommand_from add' -l force",
			"__cf_go_dns_import_file_position' -F",
			"-a '-' -d 'Read zone text from stdin'",
			"-a 'import' -d 'Import DNS records from a zone file or stdin'",
			"__cf_dns_update_position --tag' -l add-tag -r",
			"__cf_dns_update_position --priority' -l priority -r",
			`test (count $tokens) -ge 3; and test "$tokens[2]" = dns; and test "$tokens[3]" = import`,
			"__cf_go_dns_import_options_position' -l replace-rrset",
			"__cf_go_dns_import_options_position' -l requested-by -r -d 'Requester applied to every imported record'",
			"__cf_dns_delete_subdomains_position' -l include-subdomains",
			"__cf_dns_spf_position options' -l dry-run",
			"__cf_go_dns_caa_action_is add create delete del rm remove' -l dry-run",
			"__cf_go_dns_delete_options_position' -l yes",
			"__cf_go_dns_backup_options_position' -l file -r -F",
			"__cf_go_dns_caa_selector all delete del rm remove' -l all",
		},
	}
	for kind, fragments := range checks {
		definition, err := application.completionAsset(kind)
		if err != nil {
			t.Fatalf("%s completion: %v", kind, err)
		}
		for _, fragment := range fragments {
			if !strings.Contains(string(definition), fragment) {
				t.Errorf("%s completion is missing %q", kind, fragment)
			}
		}
	}
}

func TestProfileCompletionIncludesCommandsFieldsAndJSON(t *testing.T) {
	application, _ := newCompletionTestApp(map[string]string{
		"CF_COMPLETION_ACCOUNT_LOOKUP": "off",
	}, transportFunc(func(context.Context, request) (response, error) {
		t.Fatal("completion generation made an unexpected request")
		return response{}, nil
	}))

	checks := map[string][]string{
		"bash": {
			`if [[ "${COMP_WORDS[1]:-}" == profile ]]`,
			`"get show set $flags"`,
			`fields="first_name= last_name= country= telephone= zipcode="`,
			`flags="--json --help -h"`,
		},
		"zsh": {
			`'profile:View or update the authenticated user profile'`,
			`'get:Show the authenticated user profile'`,
			`'show:Alias for get'`,
			`'set:Update profile fields'`,
			`'first_name=:Given name'`,
			`'last_name=:Family name'`,
			`'country=:Country'`,
			`'telephone=:Telephone number'`,
			`'zipcode=:Postal or ZIP code'`,
			`'--json:Print JSON'`,
		},
		"fish": {
			"-a profile -d 'View or update the authenticated user profile'",
			"__cf_go_profile_needs_action -a get",
			"__cf_go_profile_needs_action -a show",
			"__cf_go_profile_needs_action -a set",
			"-a 'first_name=' -d 'Given name'",
			"-a 'last_name=' -d 'Family name'",
			"-a 'country=' -d 'Country'",
			"-a 'telephone=' -d 'Telephone number'",
			"-a 'zipcode=' -d 'Postal or ZIP code'",
			"__cf_go_profile_is -l json",
		},
	}
	for kind, fragments := range checks {
		definition, err := application.completionAsset(kind)
		if err != nil {
			t.Fatalf("%s completion: %v", kind, err)
		}
		for _, fragment := range fragments {
			if !strings.Contains(string(definition), fragment) {
				t.Errorf("%s profile completion is missing %q", kind, fragment)
			}
		}
	}
}

func TestBashProfileCompletionOffersActionsFieldsAndFlags(t *testing.T) {
	application, _ := newCompletionTestApp(map[string]string{
		"CF_COMPLETION_ACCOUNT_LOOKUP": "off",
	}, transportFunc(func(context.Context, request) (response, error) {
		t.Fatal("completion generation made an unexpected request")
		return response{}, nil
	}))
	definition, err := application.completionAsset("bash")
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

COMP_WORDS=(cf "")
COMP_CWORD=1
_cf_go
has_reply profile

COMP_WORDS=(cf profile "")
COMP_CWORD=2
_cf_go
has_reply get
has_reply show
has_reply set
has_reply --json

COMP_WORDS=(cf profile set first_)
COMP_CWORD=3
_cf_go
has_reply first_name=
! has_reply last_name=

COMP_WORDS=(cf profile set "")
COMP_CWORD=3
_cf_go
has_reply first_name=
has_reply last_name=
has_reply country=
has_reply telephone=
has_reply zipcode=

COMP_WORDS=(cf profile get --j)
COMP_CWORD=3
_cf_go
has_reply --json
`
	path := filepath.Join(t.TempDir(), "profile-completion.bash")
	if err := os.WriteFile(path, []byte(script), 0o600); err != nil {
		t.Fatal(err)
	}
	if output, err := exec.Command("bash", path).CombinedOutput(); err != nil {
		t.Fatalf("Bash profile completion behavior: %v\n%s", err, output)
	}
}

func TestOpenCompletionIncludesCommandZoneHintAndDNSDestination(t *testing.T) {
	application, _ := newCompletionTestApp(map[string]string{
		"CF_COMPLETION_ACCOUNT_LOOKUP": "off",
	}, transportFunc(func(context.Context, request) (response, error) {
		t.Fatal("completion generation made an unexpected request")
		return response{}, nil
	}))

	checks := map[string][]string{
		"bash": {
			`if [[ "${COMP_WORDS[1]:-}" == open ]]`,
			`zone_hint="${CF_ZONE_ID:-}"`,
			`_cf_go_open_complete_words "dns --help -h"`,
		},
		"zsh": {
			`'open:Open a zone in the Cloudflare dashboard'`,
			`"${CF_ZONE_ID}:Configured default zone"`,
			`'dns:Open DNS records'`,
		},
		"fish": {
			"-a open -d 'Open a zone in the Cloudflare dashboard'",
			"__cf_go_open_zone_position; and set -q CF_ZONE_ID",
			"__cf_go_open_destination_position -a dns",
		},
	}
	for kind, fragments := range checks {
		definition, err := application.completionAsset(kind)
		if err != nil {
			t.Fatalf("%s completion: %v", kind, err)
		}
		for _, fragment := range fragments {
			if !strings.Contains(string(definition), fragment) {
				t.Errorf("%s open completion is missing %q", kind, fragment)
			}
		}
	}
}

func TestBashOpenCompletionOffersZoneHintAndDNSDestination(t *testing.T) {
	application, _ := newCompletionTestApp(map[string]string{
		"CF_COMPLETION_ACCOUNT_LOOKUP": "off",
	}, transportFunc(func(context.Context, request) (response, error) {
		t.Fatal("completion generation made an unexpected request")
		return response{}, nil
	}))
	definition, err := application.completionAsset("bash")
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
CF_ZONE_ID=example.com

COMP_WORDS=(cf "")
COMP_CWORD=1
_cf_go
has_reply open

COMP_WORDS=(cf open "")
COMP_CWORD=2
_cf_go
has_reply example.com
has_reply --help

COMP_WORDS=(cf open example.com "")
COMP_CWORD=3
_cf_go
has_reply dns
has_reply --help
`
	path := filepath.Join(t.TempDir(), "open-completion.bash")
	if err := os.WriteFile(path, []byte(script), 0o600); err != nil {
		t.Fatal(err)
	}
	if output, err := exec.Command("bash", path).CombinedOutput(); err != nil {
		t.Fatalf("Bash open completion behavior: %v\n%s", err, output)
	}
}

func TestBashDNSIncludeSubdomainsCompletionIsDeleteOnly(t *testing.T) {
	application, _ := newCompletionTestApp(map[string]string{
		"CF_COMPLETION_ACCOUNT_LOOKUP": "off",
	}, transportFunc(func(context.Context, request) (response, error) {
		t.Fatal("completion generation made an unexpected request")
		return response{}, nil
	}))
	definition, err := application.completionAsset("bash")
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

for action in delete del rm; do
  COMP_WORDS=(cf dns "$action" a.example.com --inc)
  COMP_CWORD=4
  _cf_go
  has_reply --include-subdomains || exit 1

  COMP_WORDS=(cf dns "$action" a.example.com --y)
  COMP_CWORD=4
  _cf_go
  has_reply --yes || exit 1
done

COMP_WORDS=(cf dns get a.example.com --inc)
COMP_CWORD=4
_cf_go
! has_reply --include-subdomains || exit 1

COMP_WORDS=(cf dns get a.example.com --y)
COMP_CWORD=4
_cf_go
! has_reply --yes || exit 1

for action in add set; do
  COMP_WORDS=(cf dns "$action" a.example.com A 192.0.2.1 --inc)
  COMP_CWORD=6
  _cf_go
  ! has_reply --include-subdomains || exit 1

  COMP_WORDS=(cf dns "$action" a.example.com A 192.0.2.1 --y)
  COMP_CWORD=6
  _cf_go
  ! has_reply --yes || exit 1
done
`
	path := filepath.Join(t.TempDir(), "dns-delete-include-subdomains-completion.bash")
	if err := os.WriteFile(path, []byte(script), 0o600); err != nil {
		t.Fatal(err)
	}
	if output, err := exec.Command("bash", path).CombinedOutput(); err != nil {
		t.Fatalf("Bash DNS delete --include-subdomains completion behavior: %v\n%s", err, output)
	}
}

func TestBashDNSAddCompletionOffersRequestedBy(t *testing.T) {
	application, _ := newCompletionTestApp(map[string]string{
		"CF_COMPLETION_ACCOUNT_LOOKUP": "off",
	}, transportFunc(func(context.Context, request) (response, error) {
		t.Fatal("completion generation made an unexpected request")
		return response{}, nil
	}))
	definition, err := application.completionAsset("bash")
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

COMP_WORDS=(cf dns add www.example.com A 192.0.2.10 --req)
COMP_CWORD=6
_cf_go
has_reply --requested-by

COMP_WORDS=(cf dns set www.example.com A 192.0.2.10 --req)
COMP_CWORD=6
_cf_go
! has_reply --requested-by
`
	path := filepath.Join(t.TempDir(), "dns-add-attribution-completion.bash")
	if err := os.WriteFile(path, []byte(script), 0o600); err != nil {
		t.Fatal(err)
	}
	if output, err := exec.Command("bash", path).CombinedOutput(); err != nil {
		t.Fatalf("Bash DNS add attribution completion behavior: %v\n%s", err, output)
	}
}

func TestBashDNSImportCompletionOffersCommandFileAndFlags(t *testing.T) {
	application, _ := newCompletionTestApp(map[string]string{
		"CF_COMPLETION_ACCOUNT_LOOKUP": "off",
	}, transportFunc(func(context.Context, request) (response, error) {
		t.Fatal("completion generation made an unexpected request")
		return response{}, nil
	}))
	definition, err := application.completionAsset("bash")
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

COMP_WORDS=(cf dns "")
COMP_CWORD=2
_cf_go
has_reply import

COMP_WORDS=(cf dns import rec)
COMP_CWORD=3
_cf_go
has_reply records.zone

COMP_WORDS=(cf dns import "")
COMP_CWORD=3
_cf_go
has_reply records.zone
has_reply -
has_reply --dry-run

COMP_WORDS=(cf dns import --rep)
COMP_CWORD=3
_cf_go
has_reply --replace-rrset

COMP_WORDS=(cf dns import --req)
COMP_CWORD=3
_cf_go
has_reply --requested-by

COMP_WORDS=(cf dns import records.zone --rep)
COMP_CWORD=4
_cf_go
has_reply --replace-rrset
`
	path := filepath.Join(t.TempDir(), "dns-import-completion.bash")
	if err := os.WriteFile(path, []byte(script), 0o600); err != nil {
		t.Fatal(err)
	}
	workingDirectory := t.TempDir()
	if err := os.WriteFile(filepath.Join(workingDirectory, "records.zone"), []byte("example.com. IN A 192.0.2.1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	command := exec.Command("bash", path)
	command.Dir = workingDirectory
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("Bash DNS import completion behavior: %v\n%s", err, output)
	}
}

func TestBashDNSCAAAndBackupCompletionBehavior(t *testing.T) {
	application, _ := newCompletionTestApp(map[string]string{
		"CF_COMPLETION_ACCOUNT_LOOKUP": "off",
	}, transportFunc(func(context.Context, request) (response, error) {
		t.Fatal("completion generation made an unexpected request")
		return response{}, nil
	}))
	definition, err := application.completionAsset("bash")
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

COMP_WORDS=(cf dns "")
COMP_CWORD=2
_cf_go
for wanted in caa backup import del; do has_reply "$wanted" || exit 1; done

COMP_WORDS=(cf dns backup example.com --f)
COMP_CWORD=4
_cf_go
has_reply --file || exit 1

COMP_WORDS=(cf dns caa "")
COMP_CWORD=3
_cf_go
has_reply add || exit 1
has_reply delete || exit 1

COMP_WORDS=(cf dns caa delete example.com --a)
COMP_CWORD=5
_cf_go
has_reply --all || exit 1

COMP_WORDS=(cf dns caa add example.com --bundle a)
COMP_CWORD=6
_cf_go
has_reply aws || exit 1

COMP_WORDS=(cf dns remove example.com IN "")
COMP_CWORD=5
_cf_go
has_reply CAA || exit 1
`
	path := filepath.Join(t.TempDir(), "dns-caa-backup-completion.bash")
	if err := os.WriteFile(path, []byte(script), 0o600); err != nil {
		t.Fatal(err)
	}
	if output, err := exec.Command("bash", path).CombinedOutput(); err != nil {
		t.Fatalf("Bash DNS CAA/backup completion behavior: %v\n%s", err, output)
	}
}

func TestBashR2CompletionCommandsAliasesValuesAndFlags(t *testing.T) {
	application, _ := newCompletionTestApp(map[string]string{
		"CF_COMPLETION_ACCOUNT_LOOKUP": "off",
	}, transportFunc(func(context.Context, request) (response, error) {
		t.Fatal("completion generation made an unexpected request")
		return response{}, nil
	}))
	definition, err := application.completionAsset("bash")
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

filename_mode=0
noquote_mode=0
compopt() {
  [[ "$*" == *"+o filenames"* ]] && filename_mode=1
  [[ "$*" == *"-o noquote"* ]] && noquote_mode=1
  return 0
}

COMP_WORDS=(cf "")
COMP_CWORD=1
_cf_go
has_reply r2
[[ "$(complete -p cf)" == *"_cf_go cf" ]]

COMP_WORDS=(cf r2 "")
COMP_CWORD=2
_cf_go
has_reply buckets
has_reply bucket
has_reply list
has_reply ls
has_reply delete
has_reply del
has_reply rm
has_reply presign

COMP_WORDS=(cf r2 put bucket key --storage-class "")
COMP_CWORD=6
_cf_go
has_reply standard
has_reply infrequent-access

COMP_WORDS=(cf r2 put bucket key --jurisdiction e)
COMP_CWORD=6
_cf_go
has_reply eu

COMP_WORDS=(cf r2 put bucket key --file pay)
COMP_CWORD=6
_cf_go
has_reply payload.bin
has_reply 'payload\ spaced.bin'
[[ "$filename_mode" -eq 1 ]]
[[ "$noquote_mode" -eq 1 ]]

filename_mode=0
noquote_mode=0
COMP_WORDS=(cf r2 put bucket key --file=pay)
COMP_CWORD=5
_cf_go
has_reply --file=payload.bin
has_reply '--file=payload\ spaced.bin'
[[ "$filename_mode" -eq 1 ]]
[[ "$noquote_mode" -eq 1 ]]

filename_mode=0
noquote_mode=0
COMP_WORDS=(cf r2 put bucket key --file = pay)
COMP_CWORD=7
_cf_go
has_reply payload.bin
has_reply 'payload\ spaced.bin'
! has_reply --file=payload.bin
[[ "$filename_mode" -eq 1 ]]
[[ "$noquote_mode" -eq 1 ]]

COMP_WORDS=(cf r2 put bucket key --file =)
COMP_CWORD=6
_cf_go
has_reply payload.bin

COMP_WORDS=(cf r2 put bucket key --jurisdiction = e)
COMP_CWORD=7
_cf_go
has_reply eu
! has_reply --jurisdiction=eu

COMP_WORDS=(cf r2 list bucket --limit "")
COMP_CWORD=5
_cf_go
has_reply 1000

COMP_WORDS=(cf r2 buckets --retry "")
COMP_CWORD=4
_cf_go
has_reply 0
has_reply 20

COMP_WORDS=(cf r2 presign get bucket key --expires "")
COMP_CWORD=7
_cf_go
has_reply 3600
has_reply 604800

COMP_WORDS=(cf r2 presign put bucket key --over)
COMP_CWORD=6
_cf_go
has_reply --overwrite

COMP_WORDS=(cf r2 presign delete bucket key --over)
COMP_CWORD=6
_cf_go
! has_reply --overwrite

COMP_WORDS=(cf r2 get bucket key --json)
COMP_CWORD=5
_cf_go
! has_reply --json

COMP_WORDS=(cf r2 head bucket key --json)
COMP_CWORD=5
_cf_go
has_reply --json
`
	path := filepath.Join(t.TempDir(), "r2-completion.bash")
	if err := os.WriteFile(path, []byte(script), 0o600); err != nil {
		t.Fatal(err)
	}
	workingDirectory := t.TempDir()
	if err := os.WriteFile(filepath.Join(workingDirectory, "payload.bin"), []byte("test"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(workingDirectory, "payload spaced.bin"), []byte("test"), 0o600); err != nil {
		t.Fatal(err)
	}
	command := exec.Command("bash", path)
	command.Dir = workingDirectory
	output, err := command.CombinedOutput()
	if err != nil {
		t.Fatalf("Bash R2 completion behavior: %v\n%s", err, output)
	}
}

func TestRichAPIParameterAndBodyCompletionStaysOffline(t *testing.T) {
	assetDirectory := t.TempDir()
	catalog := strings.Join([]string{
		"# test catalog",
		"POST\t/widgets/{widget_id}\tapi_token,enabled,my_api_token,oauth_access_token,pre_shared_key,psk,r2_secret_access_key,status,unsafe,x-api-key\tAuthorization,Host,X-Auth-Key,X-Mode\tUpdate widget\t" +
			`{"api_token":["must-not-be-suggested"],"enabled":["false","true"],"my_api_token":["must-not-be-suggested"],"oauth_access_token":["must-not-be-suggested"],"pre_shared_key":["must-not-be-suggested"],"psk":["must-not-be-suggested"],"r2_secret_access_key":["must-not-be-suggested"],"status":["active","paused"],"unsafe":["safe","line\nbreak","$(touch should-not-run)"],"x-api-key":["must-not-be-suggested"]}` + "\t" +
			`{"Authorization":["Bearer example"],"X-Mode":["fast","safe"]}` + "\t" +
			`{"enabled":false,"name":"line\nbreak"}`,
	}, "\n") + "\n"
	if err := os.WriteFile(filepath.Join(assetDirectory, "cf-api.tsv"), []byte(catalog), 0o600); err != nil {
		t.Fatal(err)
	}
	application, output := newCompletionTestApp(map[string]string{
		"CF_COMPLETION_ASSET_DIR": assetDirectory,
	}, transportFunc(func(context.Context, request) (response, error) {
		t.Fatal("offline catalog completion made an unexpected request")
		return response{}, nil
	}))

	if err := application.completeAPIParameter(http.MethodPost, "/widgets/example", "query", "sta"); err != nil {
		t.Fatal(err)
	}
	if output.String() != "status=\tstatus\tcontinue\n" {
		t.Fatalf("query name completion = %q", output.String())
	}

	output.Reset()
	if err := application.completeAPIParameter(http.MethodPost, "/widgets/example", "query", "status=a"); err != nil {
		t.Fatal(err)
	}
	if output.String() != "status=active\tvalue for status\n" {
		t.Fatalf("query value completion = %q", output.String())
	}

	output.Reset()
	if err := application.completeAPIParameter(http.MethodPost, "/widgets/example", "query", "enabled="); err != nil {
		t.Fatal(err)
	}
	if output.String() != "enabled=false\tvalue for enabled\nenabled=true\tvalue for enabled\n" {
		t.Fatalf("boolean query completion = %q", output.String())
	}

	for _, sensitive := range []string{"api_token", "my_api_token", "oauth_access_token", "pre_shared_key", "psk", "r2_secret_access_key", "x-api-key"} {
		output.Reset()
		if err := application.completeAPIParameter(http.MethodPost, "/widgets/example", "query", sensitive+"="); err != nil {
			t.Fatal(err)
		}
		if output.Len() != 0 {
			t.Fatalf("sensitive parameter value %q was suggested: %q", sensitive, output.String())
		}
	}

	output.Reset()
	if err := application.completeAPIParameter(http.MethodPost, "/widgets/example", "query", "unsafe=s"); err != nil {
		t.Fatal(err)
	}
	if output.String() != "unsafe=safe\tvalue for unsafe\n" {
		t.Fatalf("control-character filtering or literal shell data handling = %q", output.String())
	}
	output.Reset()
	if err := application.completeAPIParameter(http.MethodPost, "/widgets/example", "query", "unsafe=$"); err != nil {
		t.Fatal(err)
	}
	if output.Len() != 0 {
		t.Fatalf("shell metacharacter hint was retained: %q", output.String())
	}

	output.Reset()
	if err := application.completeAPIParameter(http.MethodPost, "/widgets/example", "header", "x-mode:f"); err != nil {
		t.Fatal(err)
	}
	if output.String() != "x-mode:fast\tvalue for X-Mode\n" {
		t.Fatalf("case-insensitive header value completion = %q", output.String())
	}

	output.Reset()
	if err := application.completeAPIParameter(http.MethodPost, "/widgets/example", "header", "Authorization"); err != nil {
		t.Fatal(err)
	}
	if output.Len() != 0 {
		t.Fatalf("managed header was suggested: %q", output.String())
	}

	output.Reset()
	if err := application.runHiddenCompletion([]string{"api-body", http.MethodPost, "/widgets/example", "{"}); err != nil {
		t.Fatal(err)
	}
	if output.String() != "{\"enabled\":false,\"name\":\"line\\nbreak\"}\tJSON body template — edit values\n" {
		t.Fatalf("JSON body completion = %q", output.String())
	}
}

func TestRichCatalogFieldsFailClosed(t *testing.T) {
	data := []byte("POST\t/widgets\tstatus\tX-Mode\tWidgets\t{bad-json}\t{}\tnot-json\n")
	entries, err := readCatalog(data)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Fatalf("catalog entries = %d, want 1", len(entries))
	}
	if entries[0].QueryValues != nil || entries[0].JSONBodyTemplate != "" {
		t.Fatalf("invalid rich fields were trusted: %#v", entries[0])
	}
	if entries[0].HeaderValues != nil {
		t.Fatalf("empty hint object should not retain an allocation: %#v", entries[0].HeaderValues)
	}
}

func TestQuietRulesListLookupHasShortDeadline(t *testing.T) {
	cacheDirectory := t.TempDir()
	called := false
	application, _ := newCompletionTestApp(map[string]string{
		"CF_ACCOUNT_ID":           testAccountID,
		"CF_COMPLETION_CACHE_DIR": cacheDirectory,
	}, transportFunc(func(ctx context.Context, input request) (response, error) {
		called = true
		assertShortCompletionDeadline(t, ctx)
		if !strings.HasSuffix(input.URL, "/accounts/"+testAccountID+"/rules/lists") {
			t.Fatalf("unexpected Rules List request: %s", input.URL)
		}
		return response{Status: http.StatusOK, Headers: make(http.Header), Body: []byte(`{"success":true,"result":[]}`)}, nil
	}))

	if err := application.refreshCompletionLists(true); err != nil {
		t.Fatalf("quiet Rules List refresh failed: %v", err)
	}
	if !called {
		t.Fatal("quiet Rules List refresh made no request")
	}
}

func TestCompletionRefreshRejectsMissingCacheRoot(t *testing.T) {
	application, _ := newCompletionTestApp(map[string]string{}, transportFunc(func(context.Context, request) (response, error) {
		return response{
			Status:  http.StatusOK,
			Headers: make(http.Header),
			Body:    []byte(`{"success":true,"result":[],"result_info":{"total_pages":1}}`),
		}, nil
	}))

	if got := application.accountCacheFile(); got != "" {
		t.Fatalf("account cache path = %q, want empty without a cache root", got)
	}
	if got := application.listCacheFile(testAccountID); got != "" {
		t.Fatalf("Rules List cache path = %q, want empty without a cache root", got)
	}
	if _, err := application.refreshCompletionAccounts(false); err == nil || !strings.Contains(err.Error(), "unable to determine the completion cache directory") {
		t.Fatalf("account refresh error = %v, want missing cache directory error", err)
	}
}

func TestLiveCompletionLookupHasShortDeadline(t *testing.T) {
	called := false
	application, _ := newCompletionTestApp(map[string]string{
		"CF_COMPLETION_LIVE_LOOKUP": "auto",
	}, transportFunc(func(ctx context.Context, _ request) (response, error) {
		called = true
		assertShortCompletionDeadline(t, ctx)
		return response{}, errors.New("offline")
	}))
	entries := []catalogEntry{
		{Method: http.MethodGet, Path: "/zones", Queries: []string{"per_page"}},
		{Method: http.MethodGet, Path: "/zones/{zone_id}"},
	}

	if live := application.liveCompletionCandidates(entries, http.MethodGet, "/zones/a"); live != nil {
		t.Fatalf("live candidates = %#v, want nil after transport failure", live)
	}
	if !called {
		t.Fatal("live completion made no request")
	}
}
