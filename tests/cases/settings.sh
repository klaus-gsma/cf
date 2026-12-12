# Cloudflare-only zone settings inventory, queries, audits, and baseline wizard.

settings_account_id='abcdef0123456789abcdef0123456789'
settings_baseline="$repo_dir/tests/fixtures/settings-baseline.json"
settings_apply_baseline="$repo_dir/tests/fixtures/settings-apply-baseline.json"
settings_scoped_apply_baseline="$repo_dir/tests/fixtures/settings-scoped-apply-baseline.json"

assert_settings_reads() {
  local zones="$1" setting_id
  shift
  ! grep -Eq '^URL=.*/settings([?]|$)' "$MOCK_CURL_LOG" || fail "used retired batch settings endpoint"
  [[ "$(grep -c '^URL=.*/settings/' "$MOCK_CURL_LOG")" -eq $((zones * $#)) ]] \
    || fail "expected one setting read per ID and zone for $*"
  for setting_id in "$@"; do
    [[ "$(grep -E "^URL=.*/settings/$setting_id$" "$MOCK_CURL_LOG" | sort -u | wc -l)" -eq "$zones" ]] \
      || fail "expected $zones distinct zone reads for $setting_id"
  done
  ! grep -Eq '^METHOD=(POST|PUT|PATCH|DELETE)$' "$MOCK_CURL_LOG" || fail "setting reads made a mutation request"
}

reset_mock settings
output="$(CF_ACCOUNT_ID="$settings_account_id" "$cf" settings get min_tls_version --json)"
printf '%s' "$output" | jq -e '
  length == 4
  and ([.[] | select(.zone.name == "modern.example")][0].value == "1.2")
  and ([.[] | select(.zone.name == "legacy.example")][0].value == "1.0")
  and ([.[] | select(.zone.name == "denied.example")][0].error.message | contains("zone settings denied"))
' >/dev/null || fail "settings get normalized output"
grep -Fq "/zones?per_page=50&page=1&account.id=$settings_account_id&status=active" \
  "$MOCK_CURL_LOG" || fail "settings selected-account zone scope"
assert_settings_reads 4 min_tls_version
pass "settings get inventories active zones and preserves inaccessible zones"

reset_mock settings
output="$(CF_ACCOUNT_ID="$settings_account_id" "$cf" settings get \
  'security_header.strict_transport_security.*' --json)"
printf '%s' "$output" | jq -e '
  length == 16
  and ([.[] | select(.zone.name == "modern.example" and .found)] | length) == 5
  and ([.[] | select(
    .zone.name == "modern.example"
    and .path == "security_header.strict_transport_security.enabled"
  )][0].value == true)
  and ([.[] | select(
    .zone.name == "legacy.example"
    and .path == "security_header.strict_transport_security.max_age"
  )][0].value == 0)
  and ([.[] | select(.found and (.value | type) == "object")] | length) == 0
  and ([.[] | select(
    .zone.name == "denied.example"
    and .path == "security_header.strict_transport_security.*"
    and (.error.message | contains("zone settings denied"))
  )] | length) == 1
' >/dev/null || fail "settings descendant selector JSON output"
assert_settings_reads 4 security_header
output="$(CF_ACCOUNT_ID="$settings_account_id" "$cf" settings get \
  'min_tls_version.*' --zone modern.example)"
[[ "$output" == 'modern.example  min_tls_version.*=<no sub-keys>' ]] \
  || fail "settings scalar descendant selector output"
reset_mock settings
if CF_ACCOUNT_ID="$settings_account_id" "$cf" settings get 'security_header.*.enabled' \
  >"$test_dir/stdout" 2>"$test_dir/stderr"; then
  fail "non-terminal settings wildcard must fail"
fi
grep -Fq "Invalid setting selector 'security_header.*.enabled'" "$test_dir/stderr" \
  || fail "invalid settings wildcard details"
[[ ! -s "$MOCK_CURL_LOG" ]] || fail "invalid settings wildcard reached Cloudflare"
pass "settings get recursively expands a terminal wildcard"

reset_mock settings
output="$(CF_ACCOUNT_ID="$settings_account_id" "$cf" settings list)"
[[ "$output" == *'modern.example  security_header.strict_transport_security.enabled=true'* \
  && "$output" == *'legacy.example  min_tls_version="1.0"'* \
  && "$output" == *'denied.example  UNKNOWN'* ]] || fail "settings flattened list output"
! grep -Eq '^URL=.*/settings([?]|$)' "$MOCK_CURL_LOG" || fail "settings list used retired batch endpoint"
pass "settings list exposes nested Cloudflare setting paths"

reset_mock settings
output="$(CF_ACCOUNT_ID="$settings_account_id" "$cf" settings find \
  security_header.strict_transport_security.enabled eq true)"
[[ "$output" == *'modern.example  security_header.strict_transport_security.enabled=true'* \
  && "$output" == *'modern-two.example  security_header.strict_transport_security.enabled=true'* \
  && "$output" != *'legacy.example  security_header'* \
  && "$output" == *'denied.example  UNKNOWN'* ]] || fail "settings boolean find"
output="$(CF_ACCOUNT_ID="$settings_account_id" "$cf" settings find \
  ciphers not-contains-any DES-CBC3-SHA)"
[[ "$output" == *'modern.example  ciphers='* \
  && "$output" != *'legacy.example  ciphers='* ]] || fail "settings array find"
output="$(CF_ACCOUNT_ID="$settings_account_id" "$cf" settings find \
  min_tls_version in '["1.2","1.3"]' --json)"
printf '%s' "$output" | jq -e '
  ([.[] | select(.status == "PASS") | .zone.name] | sort) == ["modern-two.example", "modern.example"]
  and ([.[] | select(.status == "UNKNOWN")] | length) == 1
' >/dev/null || fail "settings allow-list find JSON"
assert_settings_reads 4 security_header ciphers min_tls_version
pass "settings find supports booleans, arrays, comma lists, and hyphenated operators"

reset_mock settings
if CF_ACCOUNT_ID="$settings_account_id" "$cf" settings find min_tls_version min nope \
  >"$test_dir/stdout" 2>"$test_dir/stderr"; then
  fail "invalid numeric settings query must fail"
fi
grep -Fq 'value must be a number for min' "$test_dir/stderr" \
  || fail "invalid numeric settings query details"
[[ ! -s "$MOCK_CURL_LOG" ]] || fail "invalid numeric settings query reached Cloudflare"
if CF_ACCOUNT_ID="$settings_account_id" "$cf" settings list --force \
  >"$test_dir/stdout" 2>"$test_dir/stderr"; then
  fail "irrelevant settings option must fail"
fi
grep -Fq 'Apply options are not supported by settings list' "$test_dir/stderr" \
  || fail "irrelevant settings option details"
[[ ! -s "$MOCK_CURL_LOG" ]] || fail "irrelevant settings option reached Cloudflare"
pass "settings commands reject invalid values and irrelevant options before API access"

reset_mock settings
if output="$(CF_ACCOUNT_ID="$settings_account_id" "$cf" settings export --all-accounts 2>"$test_dir/stderr")"; then
  fail "incomplete settings export reported success"
else
  [[ "$?" -eq 3 ]] || fail "incomplete export exit code"
fi
grep -Fq 'Incomplete export' "$test_dir/stderr" || fail "incomplete export warning"
printf '%s' "$output" | jq -e '
  length == 5
  and ([.[] | select(.account.name == "Second Account" and .zone.name == "secondary.example")] | length) == 1
  and ([.[] | select(.zone.name == "modern.example")][0].setting_details.min_tls_version.editable == true)
  and ([.[] | select(.zone.name == "denied.example")][0].setting_errors.min_tls_version.message | length > 0)
' >/dev/null || fail "settings all-account export"
grep -Fq '/zones?per_page=50&page=1&status=active' "$MOCK_CURL_LOG" \
  || fail "settings all-account request"
! grep -Fq 'account.id=' "$MOCK_CURL_LOG" || fail "settings all-account request retained default account"
! grep -Eq '^URL=.*/settings([?]|$)' "$MOCK_CURL_LOG" || fail "settings export used retired batch endpoint"
pass "settings export can inventory every accessible account"

reset_mock settings
output="$(CF_ACCOUNT_ID="$settings_account_id" "$cf" settings get min_tls_version \
  --include-inactive --zone pending.example --json)"
printf '%s' "$output" | jq -e '
  length == 1 and .[0].zone.name == "pending.example" and .[0].zone.status == "pending"
' >/dev/null || fail "settings inactive zone filter"
! grep -Fq 'status=active' "$MOCK_CURL_LOG" || fail "settings inactive scope sent active filter"
assert_settings_reads 1 min_tls_version
pass "settings scope can include inactive zones and select one zone"

reset_mock settings
output="$(CF_API_TOKEN='' CLOUDFLARE_API_TOKEN='' CF_API_KEY='' CLOUDFLARE_API_KEY='' \
  CF_API_EMAIL='' CLOUDFLARE_EMAIL='' "$cf" settings baseline validate "$settings_baseline")"
[[ "$output" == "Valid baseline: $settings_baseline" ]] || fail "offline baseline validation output"
[[ ! -s "$MOCK_CURL_LOG" ]] || fail "offline baseline validation reached Cloudflare"
output="$(CF_API_TOKEN='' CLOUDFLARE_API_TOKEN='' CF_API_KEY='' CLOUDFLARE_API_KEY='' \
  CF_API_EMAIL='' CLOUDFLARE_EMAIL='' "$cf" settings baseline show "$settings_baseline")"
printf '%s' "$output" | jq -e '.schema_version == 1 and (.rules | length) == 3' >/dev/null \
  || fail "offline baseline show"
[[ ! -s "$MOCK_CURL_LOG" ]] || fail "offline baseline show reached Cloudflare"
pass "baseline validation and display work without credentials or API access"

reset_mock settings
output="$(CF_API_TOKEN='' CLOUDFLARE_API_TOKEN='' CF_API_KEY='incomplete' CLOUDFLARE_API_KEY='' \
  CF_API_EMAIL='' CLOUDFLARE_EMAIL='' "$cf" settings baseline validate "$settings_baseline")"
[[ "$output" == "Valid baseline: $settings_baseline" ]] \
  || fail "offline baseline validation with malformed unused credentials"
[[ ! -s "$MOCK_CURL_LOG" ]] || fail "offline baseline validation with malformed credentials reached Cloudflare"
pass "offline baseline commands ignore malformed unused credentials"

invalid_baseline="$test_dir/invalid-settings-baseline.json"
printf '%s\n' '{"schema_version":1,"name":"Broken","rules":[{"path":"min_tls_version","operator":"min","value":"1.2"}]}' \
  >"$invalid_baseline"
reset_mock settings
if CF_ACCOUNT_ID="$settings_account_id" "$cf" settings audit "$invalid_baseline" \
  >"$test_dir/stdout" 2>"$test_dir/stderr"; then
  fail "invalid settings baseline must fail"
fi
grep -Fq 'value must be a number for min' "$test_dir/stderr" || fail "invalid baseline details"
[[ ! -s "$MOCK_CURL_LOG" ]] || fail "invalid settings baseline reached Cloudflare"
invalid_remediation_baseline="$test_dir/invalid-settings-remediation-baseline.json"
printf '%s\n' '{"schema_version":1,"name":"Broken remediation","rules":[{"path":"min_tls_version","operator":"in","value":["1.2","1.3"],"remediation":"1.0"}]}' \
  >"$invalid_remediation_baseline"
if CF_ACCOUNT_ID="$settings_account_id" "$cf" settings baseline apply \
  "$invalid_remediation_baseline" legacy.example --force \
  >"$test_dir/stdout" 2>"$test_dir/stderr"; then
  fail "invalid settings remediation must fail"
fi
grep -Fq 'remediation does not satisfy its rule' "$test_dir/stderr" \
  || fail "invalid settings remediation details"
[[ ! -s "$MOCK_CURL_LOG" ]] || fail "invalid settings remediation reached Cloudflare"
pass "audit validates its baseline before any API request"

reset_mock settings
output="$(CF_ACCOUNT_ID="$settings_account_id" "$cf" settings audit "$settings_baseline" 2>"$test_dir/stderr")"
[[ "$(printf '%s\n' "$output" | grep -c '^legacy.example  FAIL')" -eq 3 \
  && "$(printf '%s\n' "$output" | grep -c '^denied.example  UNKNOWN')" -eq 3 \
  && "$output" != *'modern.example  PASS'* ]] || fail "settings audit default findings"
grep -Fq 'Incomplete audit' "$test_dir/stderr" || fail "report-only audit omitted incomplete warning"
assert_settings_reads 4 ciphers min_tls_version security_header
output="$(CF_ACCOUNT_ID="$settings_account_id" "$cf" settings audit "$settings_baseline" --all --json 2>"$test_dir/stderr")"
printf '%s' "$output" | jq -e '
  length == 12
  and ([.[] | select(.status == "PASS")] | length) == 6
  and ([.[] | select(.status == "FAIL")] | length) == 3
  and ([.[] | select(.status == "UNKNOWN")] | length) == 3
' >/dev/null || fail "settings audit complete JSON"
if CF_ACCOUNT_ID="$settings_account_id" "$cf" settings audit "$settings_baseline" \
  --fail-on-findings >"$test_dir/stdout" 2>"$test_dir/stderr"; then
  fail "settings audit findings status"
else
  audit_status=$?
fi
[[ "$audit_status" -eq 2 ]] || fail "settings audit findings exit code"
grep -Fq 'Incomplete audit' "$test_dir/stderr" || fail "audit hid unknowns alongside confirmed failures"
pass "settings audit reports PASS, FAIL, and UNKNOWN with an optional findings exit status"

reset_mock settings
if CF_ACCOUNT_ID="$settings_account_id" "$cf" settings audit "$settings_baseline" \
  --zone denied.example --fail-on-findings --json >"$test_dir/stdout" 2>"$test_dir/stderr"; then
  fail "all-denied audit reported success"
else
  [[ "$?" -eq 3 ]] || fail "all-denied audit exit code"
fi
jq -e 'length == 3 and all(.[]; .status == "UNKNOWN")' "$test_dir/stdout" >/dev/null \
  || fail "all-denied audit lost unknown rows"
grep -Fq 'Incomplete audit' "$test_dir/stderr" || fail "all-denied audit warning"
assert_settings_reads 1 ciphers min_tls_version security_header
reset_mock settings
if CF_ACCOUNT_ID=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa "$cf" settings audit "$settings_baseline" \
  --fail-on-findings --json >"$test_dir/stdout" 2>"$test_dir/stderr"; then
  fail "empty audit reported success"
else
  [[ "$?" -eq 3 ]] || fail "empty audit exit code"
fi
jq -e '. == []' "$test_dir/stdout" >/dev/null || fail "empty audit JSON"
grep -Fq 'Incomplete audit' "$test_dir/stderr" || fail "empty audit warning"
! grep -Fq '/settings' "$MOCK_CURL_LOG" || fail "empty audit attempted a setting request"
pass "audits with no usable results distinguish incomplete coverage from compliance"

reset_mock settings-incomplete
partial_baseline="$test_dir/partial-settings-baseline.json"
jq '.rules += [{path:"security_header.strict_transport_security.max_age",operator:"min",value:3600}]' \
  "$settings_baseline" >"$partial_baseline"
if CF_ACCOUNT_ID="$settings_account_id" "$cf" settings audit "$partial_baseline" \
  --zone modern.example --all --fail-on-findings --json >"$test_dir/stdout" 2>"$test_dir/stderr"; then
  fail "incomplete audit reported success"
else
  [[ "$?" -eq 3 ]] || fail "incomplete audit exit code"
fi
jq -e '
  length == 4
  and ([.[] | select(.status == "PASS") | .rule.path] | sort) == ["ciphers","min_tls_version"]
  and ([.[] | select(.status == "UNKNOWN" and (.rule.path | startswith("security_header.")))] | length) == 2
' "$test_dir/stdout" >/dev/null || fail "partial audit did not preserve unrelated settings"
grep -Fq 'Incomplete audit' "$test_dir/stderr" || fail "incomplete audit warning"
assert_settings_reads 1 ciphers min_tls_version security_header
reset_mock settings
CF_ACCOUNT_ID="$settings_account_id" "$cf" settings audit "$partial_baseline" \
  --zone modern.example --fail-on-findings --json >"$test_dir/stdout" 2>"$test_dir/stderr" \
  || fail "passing audit reported findings"
jq -e '. == []' "$test_dir/stdout" >/dev/null || fail "passing audit default output"
[[ ! -s "$test_dir/stderr" ]] || fail "passing audit warned about incomplete results"
assert_settings_reads 1 ciphers min_tls_version security_header
pass "audits read each top-level setting once and preserve results across partial failures"

reset_mock settings
output="$(CF_ACCOUNT_ID="$settings_account_id" "$cf" settings baseline apply \
  "$settings_apply_baseline" legacy.example --dry-run)"
[[ ( "$output" == *'Targets: 1 zone(s); updates: 2'* \
    || "$output" == *'Zones tested: 1; zone to update: 1; setting changes: 2'* ) \
  && "$output" == *'legacy.example  min_tls_version  "1.0" -> "1.2"'* \
  && "$output" == *'legacy.example  security_header.strict_transport_security.enabled  false -> true'* \
  && "$output" == *'Dry run; Cloudflare was not changed.'* ]] \
  || fail "settings baseline direct-target dry run"
assert_settings_reads 1 min_tls_version security_header
pass "baseline apply previews exact-zone changes without mutation"

reset_mock settings
if CF_ACCOUNT_ID="$settings_account_id" "$cf" settings baseline apply \
  "$settings_apply_baseline" --dry-run >"$test_dir/stdout" 2>"$test_dir/stderr"; then
  fail "unscoped baseline apply without targets must fail"
fi
grep -Fq "Pass at least one zone, wildcard, or '\$LIST'" "$test_dir/stderr" \
  || fail "unscoped baseline target requirement details"
[[ ! -s "$MOCK_CURL_LOG" ]] || fail "missing baseline targets reached Cloudflare"
pass "baseline apply requires an explicit or embedded scope"

reset_mock settings
if output="$(printf 'n\n' | CF_ACCOUNT_ID="$settings_account_id" "$cf" \
  settings baseline apply "$settings_apply_baseline" legacy.example \
  2>"$test_dir/stderr")"; then
  fail "declined settings baseline apply must not succeed"
fi
[[ ( "$output" == *'Targets: 1 zone(s); updates: 2'* \
    || "$output" == *'Zones tested: 1; zone to update: 1; setting changes: 2'* ) \
  && "$output" == *'legacy.example  min_tls_version  "1.0" -> "1.2"'* ]] \
  || fail "settings baseline default preview"
if ! grep -Fq 'Proceed with 2 Cloudflare setting update(s) across 1 zone(s)? [y/N]' \
  "$test_dir/stderr"; then
  grep -Fq 'Proceed with 2 Cloudflare setting updates across 1 of 1 targeted zone? [y/N]' \
    "$test_dir/stderr" || fail "settings baseline confirmation prompt"
fi
! grep -q '^METHOD=PATCH$' "$MOCK_CURL_LOG" \
  || fail "declined settings baseline apply mutated Cloudflare"

reset_mock settings
output="$(CF_ACCOUNT_ID="$settings_account_id" "$cf" settings baseline apply \
  "$settings_apply_baseline" legacy.example --yes 2>"$test_dir/stderr")"
[[ "$output" == *'Applied 2 setting update(s) across 1 zone(s).'* \
  || "$output" == *'Applied 2 Cloudflare setting updates across 1 of 1 targeted zone.'* ]] \
  || fail "settings baseline apply completion output"
[[ ! -s "$test_dir/stderr" ]] || fail "--yes settings baseline apply prompted"
[[ "$(grep -c '^METHOD=PATCH$' "$MOCK_CURL_LOG")" -eq 2 ]] \
  || fail "settings baseline grouped PATCH count"
grep -Fq '/zones/44444444444444444444444444444444/settings/min_tls_version' \
  "$MOCK_CURL_LOG" || fail "settings baseline scalar PATCH endpoint"
grep -Fq 'BODY={"value":"1.2"}' "$MOCK_CURL_LOG" \
  || fail "settings baseline scalar PATCH body"
grep -Fq '/zones/44444444444444444444444444444444/settings/security_header' \
  "$MOCK_CURL_LOG" || fail "settings baseline nested PATCH endpoint"
grep -Fq 'BODY={"value":{"strict_transport_security":{"enabled":true,"max_age":0,"include_subdomains":false,"preload":false,"nosniff":false}}}' \
  "$MOCK_CURL_LOG" || fail "settings baseline nested PATCH preservation"
pass "baseline apply previews and confirms by default while --yes applies directly"

reset_mock settings
output="$(CF_ACCOUNT_ID="$settings_account_id" "$cf" settings baseline apply \
  "$settings_apply_baseline" 'modern*.example' --dry-run)"
[[ ( "$output" == *'Targets: 2 zone(s); updates: 0'* \
    || "$output" == *'Zones tested: 2; zones to update: 0; setting changes: 0'* ) \
  && "$output" == *'No changes required.'* ]] \
  || fail "settings baseline wildcard target"
reset_mock settings
output="$(CF_ACCOUNT_ID="$settings_account_id" "$cf" settings baseline apply \
  "$settings_apply_baseline" '$events' --dry-run --json)"
printf '%s' "$output" | jq -e '
  .status == "dry_run"
  and (.zones | map(.name) | sort) == ["legacy.example", "modern.example"]
  and (.updates | length) == 2
  and all(.updates[]; .zone.name == "legacy.example")
' >/dev/null || fail "settings baseline Rules List target JSON plan"
grep -Fq "/accounts/$settings_account_id/rules/lists/88888888888888888888888888888888/items?per_page=500" \
  "$MOCK_CURL_LOG" || fail "settings baseline Rules List item resolution"
reset_mock settings
if CF_ACCOUNT_ID="$settings_account_id" "$cf" settings baseline apply \
  "$settings_apply_baseline" '$foreign' --force >"$test_dir/stdout" 2>"$test_dir/stderr"; then
  fail "partially resolvable Rules List target must fail"
fi
grep -Fq 'do not map to accessible zones in this account: external.invalid' "$test_dir/stderr" \
  || fail "partially resolvable Rules List target details"
! grep -q '^METHOD=PATCH$' "$MOCK_CURL_LOG" \
  || fail "partially resolvable Rules List caused a mutation"
reset_mock settings
if CF_ACCOUNT_ID="$settings_account_id" "$cf" settings baseline apply \
  "$settings_apply_baseline" '$event*' --dry-run >"$test_dir/stdout" 2>"$test_dir/stderr"; then
  fail "wildcard Rules List target must fail"
fi
grep -Fq "Invalid Rules List target '\$event*'" "$test_dir/stderr" \
  || fail "wildcard Rules List target details"
[[ ! -s "$MOCK_CURL_LOG" ]] || fail "invalid Rules List target reached Cloudflare"
pass "baseline apply resolves zone wildcards and exact hostname lists"

reset_mock settings
output="$(CF_ACCOUNT_ID='' "$cf" settings baseline apply \
  "$settings_scoped_apply_baseline" --dry-run --json)"
printf '%s' "$output" | jq -e '
  .status == "dry_run"
  and (.zones | map(.name) | sort) == ["legacy.example", "modern-two.example", "modern.example"]
  and (.updates | length) == 2
' >/dev/null || fail "embedded settings baseline scope"
reset_mock settings
output="$(CF_ACCOUNT_ID='' "$cf" settings baseline apply \
  "$settings_scoped_apply_baseline" legacy.example --dry-run --json)"
printf '%s' "$output" | jq -e '
  (.zones | map(.name)) == ["legacy.example"] and (.updates | length) == 2
' >/dev/null || fail "embedded settings baseline scope restriction"
reset_mock settings
if CF_ACCOUNT_ID='' "$cf" settings baseline apply "$settings_scoped_apply_baseline" \
  denied.example --dry-run >"$test_dir/stdout" 2>"$test_dir/stderr"; then
  fail "command-line targets must not broaden embedded baseline scope"
fi
grep -Fq 'cannot select zones outside the embedded baseline scope: denied.example' \
  "$test_dir/stderr" || fail "embedded settings scope boundary details"
! grep -q '^METHOD=PATCH$' "$MOCK_CURL_LOG" || fail "scope boundary failure mutated Cloudflare"
reset_mock settings
if CF_ACCOUNT_ID='' "$cf" settings baseline apply "$settings_scoped_apply_baseline" \
  --account 11111111111111111111111111111111 --dry-run \
  >"$test_dir/stdout" 2>"$test_dir/stderr"; then
  fail "embedded baseline account mismatch must fail"
fi
grep -Fq 'selected account does not match baseline scope account' "$test_dir/stderr" \
  || fail "embedded baseline account mismatch details"
[[ ! -s "$MOCK_CURL_LOG" ]] || fail "embedded baseline account mismatch reached Cloudflare"
pass "embedded baseline scopes bind accounts and can only be narrowed"

reset_mock settings
if CF_ACCOUNT_ID="$settings_account_id" "$cf" settings baseline apply \
  "$settings_baseline" legacy.example --force >"$test_dir/stdout" 2>"$test_dir/stderr"; then
  fail "ambiguous settings remediation must fail"
fi
grep -Fq 'failing rule has no remediation value' "$test_dir/stderr" \
  || fail "ambiguous settings remediation details"
! grep -q '^METHOD=PATCH$' "$MOCK_CURL_LOG" \
  || fail "ambiguous settings remediation caused a partial mutation"
reset_mock settings
if CF_ACCOUNT_ID="$settings_account_id" "$cf" settings baseline apply \
  "$settings_apply_baseline" --all-zones --force >"$test_dir/stdout" 2>"$test_dir/stderr"; then
  fail "inaccessible apply target must fail preflight"
fi
grep -Fq 'denied.example' "$test_dir/stderr" || fail "inaccessible apply preflight details"
! grep -q '^METHOD=PATCH$' "$MOCK_CURL_LOG" \
  || fail "failed settings preflight caused a partial mutation"
reset_mock settings-incomplete
if CF_ACCOUNT_ID="$settings_account_id" "$cf" settings baseline apply \
  "$settings_apply_baseline" legacy.example --yes >"$test_dir/stdout" 2>"$test_dir/stderr"; then
  fail "partial settings read allowed apply"
fi
grep -Fq 'security_header' "$test_dir/stderr" || fail "partial preflight missing failed setting"
assert_settings_reads 1 min_tls_version security_header
pass "baseline apply completes preflight before any Cloudflare mutation"

wizard_baseline="$test_dir/wizard-settings-baseline.json"
reset_mock settings
output="$(printf 'min_tls_version\n\n\ny\n' | CF_ACCOUNT_ID="$settings_account_id" \
  "$cf" settings baseline create "$wizard_baseline" --from-zone modern.example \
    --name 'Reference policy' 2>"$test_dir/stderr")"
[[ "$output" == "Created baseline: $wizard_baseline" ]] || fail "settings wizard completion output"
jq -e '
  .schema_version == 1
  and .name == "Reference policy"
  and .source == {mode:"zone",zone:"modern.example"}
  and .rules == [{path:"min_tls_version",operator:"eq",value:"1.2",remediation:"1.2"}]
' "$wizard_baseline" >/dev/null || fail "settings wizard baseline contents"
grep -Fq 'Preview:' "$test_dir/stderr" || fail "settings wizard preview"
grep -Fq 'min_tls_version: PASS=2 FAIL=1 UNKNOWN=1' "$test_dir/stderr" \
  || fail "settings wizard preview counts"
[[ "$(grep -c '/settings/min_tls_version$' "$MOCK_CURL_LOG")" -eq 4 \
  && "$(grep -c '/settings/security_header$' "$MOCK_CURL_LOG")" -eq 1 ]] \
  || fail "reference wizard should only read chosen settings in preview zones"
pass "baseline wizard can derive and preview a policy from a reference zone"

scoped_wizard_baseline="$test_dir/scoped-wizard-settings-baseline.json"
reset_mock settings
output="$(printf 'min_tls_version\n\n\n' | CF_ACCOUNT_ID='' \
  "$cf" settings baseline create "$scoped_wizard_baseline" \
    --account "$settings_account_id" --from-zone modern.example --name 'Development policy' \
    --scope 'modern*.example' --scope '$events' --force 2>"$test_dir/stderr")"
[[ "$output" == "Created baseline: $scoped_wizard_baseline" ]] \
  || fail "scoped settings wizard completion output"
jq -e --arg account "$settings_account_id" '
  .scope == {
    account:{id:$account},
    zones:["modern*.example"],
    lists:["events"]
  }
  and .rules[0].remediation == "1.2"
' "$scoped_wizard_baseline" >/dev/null || fail "scoped settings wizard contents"
reset_mock settings
if printf 'min_tls_version\n\n\n' | CF_ACCOUNT_ID="$settings_account_id" \
  "$cf" settings baseline create "$test_dir/missing-account-scope.json" \
    --from-zone modern.example --scope '*.example' --force \
    >"$test_dir/stdout" 2>"$test_dir/stderr"; then
  fail "scoped baseline without explicit account must fail"
fi
grep -Fq 'scoped baseline requires an explicit --account' "$test_dir/stderr" \
  || fail "scoped baseline account requirement details"
[[ ! -s "$MOCK_CURL_LOG" ]] || fail "invalid scoped baseline creation reached Cloudflare"
pass "baseline wizard stores account-bound zone and Rules List scopes"

wizard_checksum="$(shasum -a 256 "$wizard_baseline" | awk '{print $1}')"
reset_mock settings
if printf 'y\nmin_tls_version\n\n\n\nn\n' | CF_ACCOUNT_ID="$settings_account_id" \
  "$cf" settings baseline create "$wizard_baseline" --from-consensus \
  >"$test_dir/stdout" 2>"$test_dir/stderr"; then
  fail "declined settings baseline replacement must fail"
fi
[[ "$(shasum -a 256 "$wizard_baseline" | awk '{print $1}')" == "$wizard_checksum" ]] \
  || fail "declined settings baseline replacement changed the file"
grep -Fq 'Use this incomplete inventory' "$test_dir/stderr" || fail "settings wizard incomplete source prompt"
grep -Fq 'Replace existing baseline' "$test_dir/stderr" || fail "settings wizard overwrite prompt"
pass "baseline wizard preserves an existing file when replacement is declined"
