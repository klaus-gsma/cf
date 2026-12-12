# OpenAPI catalog generation and shell completion behavior.

reset_mock json

"$repo_dir/scripts/generate-completions" --check >/dev/null
pass "shell completions match the declarative command specification"

catalog_count="$(grep -vc '^#' "$repo_dir/internal/app/assets/completions/cf-api.tsv")"
[[ "$catalog_count" -gt 3000 ]] || fail "Cloudflare API completion catalog coverage"
generator_output="$("$repo_dir/scripts/update-api-completions" \
  "$repo_dir/tests/fixtures/openapi-completion.json" \
  "$test_dir/generated-api.tsv")"
[[ "$generator_output" == *'with 8 API operations.'* ]] || fail "OpenAPI completion generator output"
"$repo_dir/scripts/update-api-completions" \
  "$repo_dir/tests/fixtures/openapi-completion.json" \
  "$test_dir/generated-api-second.tsv" >/dev/null
cmp -s "$test_dir/generated-api.tsv" "$test_dir/generated-api-second.tsv" \
  || fail "OpenAPI completion generator determinism"
grep -Fq $'GET\t/accounts/{account_id}/widgets\tapi_token,name,page,unsafe\tX-Widget\tList widgets' "$test_dir/generated-api.tsv" \
  || fail "OpenAPI parameter refs and account placeholder normalization"
grep -Fq $'GET\t/zones/{zone_id}/widgets/{widget_id}\tcursor\t\tgetWidget' "$test_dir/generated-api.tsv" \
  || fail "OpenAPI zone placeholder and operation ID fallback"
grep -Fq $'POST\t/accounts/{account_id}/widgets\tpage\t\tCreate widget' "$test_dir/generated-api.tsv" \
  || fail "OpenAPI method-specific operation generation"
generated_query_hints="$(awk -F '\t' '$1 == "GET" && $2 == "/accounts/{account_id}/widgets" { print $6 }' \
  "$test_dir/generated-api.tsv")"
printf '%s' "$generated_query_hints" | jq -e '
  .name == ["active", "paused"]
  and .page == ["1"]
  and .unsafe == ["safe"]
  and (has("api_token") | not)
' >/dev/null || fail "OpenAPI safe enum/default hints and sensitive parameter filtering"
generated_header_hints="$(awk -F '\t' '$1 == "GET" && $2 == "/accounts/{account_id}/widgets" { print $7 }' \
  "$test_dir/generated-api.tsv")"
printf '%s' "$generated_header_hints" | jq -e '."X-Widget" == ["false", "true"]' >/dev/null \
  || fail "OpenAPI boolean header value hints"
generated_body_template="$(awk -F '\t' '$1 == "POST" && $2 == "/accounts/{account_id}/widgets" { print $8 }' \
  "$test_dir/generated-api.tsv")"
printf '%s' "$generated_body_template" | jq -e '
  .access_key_id == ""
  and .api_token == ""
  and .client_secret == ""
  and ."secret-key" == ""
  and ."x-api-key" == ""
  and .my_api_token == ""
  and .oauth_access_token == ""
  and .r2_secret_access_key == ""
  and .key == "ordinary-key-name"
  and .label == "line\nbreak"
  and .mode == "active"
  and .name == "demo"
  and (has("read_only_id") | not)
' >/dev/null || fail "OpenAPI JSON body secret sanitization and control-character escaping"
generated_unwrapped_object="$(awk -F '\t' '$1 == "POST" && $2 == "/accounts/{account_id}/example-object" { print $8 }' \
  "$test_dir/generated-api.tsv")"
[[ "$generated_unwrapped_object" == '{"name":"unwrapped"}' ]] \
  || fail "serialized JSON object example unwrapping"
generated_unwrapped_array="$(awk -F '\t' '$1 == "POST" && $2 == "/accounts/{account_id}/example-array" { print $8 }' \
  "$test_dir/generated-api.tsv")"
[[ "$generated_unwrapped_array" == '[1,2]' ]] \
  || fail "serialized JSON array schema example unwrapping"
generated_mismatch_fallback="$(awk -F '\t' '$1 == "POST" && $2 == "/accounts/{account_id}/mismatched-object" { print $8 }' \
  "$test_dir/generated-api.tsv")"
[[ "$generated_mismatch_fallback" == '{"name":"fallback"}' ]] \
  || fail "mismatched JSON object example schema fallback"
generated_scalar_body="$(awk -F '\t' '$1 == "POST" && $2 == "/accounts/{account_id}/scalar-body" { print $8 }' \
  "$test_dir/generated-api.tsv")"
[[ "$generated_scalar_body" == '"literal scalar"' ]] \
  || fail "legitimate scalar JSON body example preservation"
generated_authorization_body="$(awk -F '\t' '$1 == "POST" && $2 == "/accounts/{account_id}/authorization-body" { print $8 }' \
  "$test_dir/generated-api.tsv")"
printf '%s' "$generated_authorization_body" | jq -e '
  .bearer == ""
  and .basic == ""
  and .ordinary == "Bearer is a job title"
  and .credentials == {}
  and .api_tokens == []
  and .psk == ""
  and .psks[0].id == "tunnel-id"
  and .psks[0].psk == ""
  and .secret == false
  and .password == 0
' >/dev/null || fail "authorization-shaped JSON body value sanitization"
awk -F '\t' '$0 !~ /^#/ && NF != 8 { exit 1 }' "$test_dir/generated-api.tsv" \
  || fail "OpenAPI rich catalog TSV field safety"
pass "Cloudflare OpenAPI generates a compact deterministic rich completion catalog"

output="$(CF_API_TOKEN='' "$cf" __complete api-path GET '/zones/{zone_id}/dns_rec')"
[[ "$output" == *$'/zones/{zone_id}/dns_records\tList DNS Records'* ]] \
  || fail "OpenAPI endpoint completion"
output="$(CF_API_TOKEN='' "$cf" __complete api-path GET '/zones/literal-zone-id/dns_rec')"
[[ "$output" == *$'/zones/literal-zone-id/dns_records\tList DNS Records'* ]] \
  || fail "OpenAPI endpoint completion with literal ID"
output="$(CF_API_TOKEN='' "$cf" __complete api-path GET '/zones/{zo')"
[[ "$output" == $'/zones/{zone_id}\tZone Details\tcontinue' \
  && "$output" != *$'/zones/{zo/dns_records\t'* ]] \
  || fail "OpenAPI endpoint completion for a partial placeholder"
output="$(CF_API_TOKEN='' "$cf" __complete api-path GET '/zones')"
[[ "$output" == $'/zones\tList Zones\tcontinue\n/zones/{zone_id}\tZone Details\tcontinue' \
  && "$output" != *'/dns_records'* ]] \
  || fail "OpenAPI completion advances one path level at a time"
additional_account_id="11111111111111111111111111111111"
output="$(CF_API_TOKEN='' CF_ACCOUNT_ID="$account_id" "$cf" \
  __complete api-path GET '/accounts/{account_id}/zerotrust/subn')"
[[ "$output" == *"/accounts/$account_id/zerotrust/subnets"$'\tList Subnets'* \
  && "$output" != *'/accounts/{account_id}/zerotrust/subnets'* ]] \
  || fail "OpenAPI endpoint completion with the configured account ID"
output="$(CF_API_TOKEN='' CF_ACCOUNT_ID="$account_id" CF_ACCOUNT_IDS="$account_id,$additional_account_id" "$cf" \
  __complete api-path GET '/accounts/{account_id}/zerotrust/subn')"
[[ "$output" == *"/accounts/$account_id/zerotrust/subnets"* \
  && "$output" == *"/accounts/$additional_account_id/zerotrust/subnets"* \
  && "$output" != *'/accounts/{account_id}/zerotrust/subnets'* ]] \
  || fail "OpenAPI endpoint completion with multiple configured account IDs"
output="$(CF_API_TOKEN='' "$cf" __complete api-parameter GET '/zones/literal-zone-id/dns_records' query na)"
[[ "$output" == *$'name=\tname'* && "$output" == *$'name.exact=\tname.exact'* ]] \
  || fail "OpenAPI query parameter completion"
output="$(CF_API_TOKEN='' "$cf" __complete api-parameter DELETE \
  '/accounts/literal-account-id/r2/buckets/example' header cf-r2)"
[[ "$output" == *$'cf-r2-jurisdiction:\tcf-r2-jurisdiction'* ]] \
  || fail "OpenAPI header parameter completion"
output="$(CF_API_TOKEN='' "$cf" __complete api-parameter GET \
  '/accounts/literal-account-id/r2/buckets' query direction=a)"
[[ "$output" == $'direction=asc\tvalue for direction' ]] \
  || fail "OpenAPI query parameter value completion"
output="$(CF_API_TOKEN='' "$cf" __complete api-parameter GET \
  '/accounts/literal-account-id/r2/buckets' header cf-r2-jurisdiction:e)"
[[ "$output" == $'cf-r2-jurisdiction:eu\tvalue for cf-r2-jurisdiction' ]] \
  || fail "OpenAPI header parameter value completion"
output="$(CF_API_TOKEN='' "$cf" __complete api-body POST \
  '/accounts/literal-account-id/storage/kv/namespaces' '{')"
[[ "$output" == $'{"title":"My Own Namespace"}\tJSON body template — edit values' ]] \
  || fail "OpenAPI JSON request body completion"
[[ ! -s "$MOCK_CURL_LOG" ]] || fail "offline API completion reached curl"
pass "API endpoint, parameter value, and JSON body completion is method-aware and offline"

rm -rf "$XDG_CACHE_HOME"
reset_mock error
CF_API_TOKEN='denied-token' CF_COMPLETION_ACCOUNT_LOOKUP=auto \
  "$cf" completion zsh >"$test_dir/denied.zsh"
[[ -s "$test_dir/denied.zsh" ]] || fail "completion output after failed account lookup"
[[ "$(grep -c '^METHOD=GET$' "$MOCK_CURL_LOG")" -eq 1 ]] || fail "initial failed account lookup"
continue_mock error
output="$(CF_API_TOKEN='denied-token' CF_COMPLETION_ACCOUNT_LOOKUP=auto "$cf" \
  __complete api-path GET '/accounts/{account_id}/zerotrust/subn')"
[[ "$output" == *'/accounts/{account_id}/zerotrust/subnets'* \
  && ! -s "$MOCK_CURL_LOG" ]] || fail "Tab completion after failed account lookup"

rm -rf "$XDG_CACHE_HOME"
reset_mock accounts
CF_COMPLETION_ACCOUNT_LOOKUP=auto "$cf" completion zsh >"$test_dir/discovered.zsh"
[[ -s "$test_dir/discovered.zsh" ]] || fail "completion output after account lookup"
[[ "$(grep -c '^METHOD=GET$' "$MOCK_CURL_LOG")" -eq 4 ]] \
  || fail "paginated account and Rules Lists completion lookup"
[[ "$(grep -c '/rules/lists$' "$MOCK_CURL_LOG")" -eq 2 ]] \
  || fail "Rules Lists completion lookup for every account"

continue_mock accounts
CF_COMPLETION_ACCOUNT_LOOKUP=auto "$cf" completion bash >"$test_dir/refreshed.bash"
[[ "$(grep -c '^METHOD=GET$' "$MOCK_CURL_LOG")" -eq 4 ]] \
  || fail "each completion generation refreshes accounts and Rules Lists"

continue_mock transport-error
CF_COMPLETION_ACCOUNT_LOOKUP=auto "$cf" completion fish >"$test_dir/offline.fish"
[[ -s "$test_dir/offline.fish" ]] || fail "completion output while Cloudflare is unavailable"
[[ "$(grep -c '^METHOD=GET$' "$MOCK_CURL_LOG")" -eq 1 ]] || fail "offline account refresh attempt"

continue_mock error
output="$(CF_COMPLETION_ACCOUNT_LOOKUP=auto "$cf" \
  __complete api-path GET '/accounts/{account_id}/zerotrust/subn')"
[[ "$output" == *'/accounts/abcdef0123456789abcdef0123456789/zerotrust/subnets'* \
  && "$output" == *'/accounts/11111111111111111111111111111111/zerotrust/subnets'* \
  && ! -s "$MOCK_CURL_LOG" ]] || fail "offline completion uses the previous account cache"

output="$(CF_COMPLETION_ACCOUNT_LOOKUP=auto "$cf" __complete api-path GET '/accounts')"
expected_account_choices=$'/accounts\tList Accounts\tcontinue\n'
expected_account_choices+=$'/accounts/abcdef0123456789abcdef0123456789\tPrimary Account\tcontinue\n'
expected_account_choices+=$'/accounts/11111111111111111111111111111111\tSecond Account\tcontinue'
[[ "$output" == "$expected_account_choices" \
  && "$output" != *'/abuse-reports'* \
  && ! -s "$MOCK_CURL_LOG" ]] || fail "account boundary lists only named accounts"

output="$(CF_COMPLETION_ACCOUNT_LOOKUP=auto "$cf" __complete api-path GET '/accounts/abc')"
[[ "$output" == $'/accounts/abcdef0123456789abcdef0123456789\tPrimary Account\tcontinue' \
  && ! -s "$MOCK_CURL_LOG" ]] || fail "partial account ID stays at the account boundary"

output="$(CF_COMPLETION_ACCOUNT_LOOKUP=auto "$cf" __complete api-path GET \
  '/accounts/abcdef0123456789abcdef0123456789')"
[[ "$output" == /accounts/abcdef0123456789abcdef0123456789$'\tPrimary Account'* \
  && "$output" == *$'/accounts/abcdef0123456789abcdef0123456789/abuse-reports\tList abuse reports'* \
  && "$output" == *$'/accounts/abcdef0123456789abcdef0123456789/access\tMore endpoints\tcontinue'* \
  && "$output" != *'/abuse-reports/{report_id}'* \
  && "$output" != *'/accounts/11111111111111111111111111111111/'* \
  && ! -s "$MOCK_CURL_LOG" ]] || fail "selected account expands its API endpoints"

output="$(CF_COMPLETION_ACCOUNT_LOOKUP=auto "$cf" __complete api-path GET \
  '/accounts/abcdef0123456789abcdef0123456789/rules/lists')"
[[ "$output" == *$'/accounts/abcdef0123456789abcdef0123456789/rules/lists\tGet lists\tcontinue'* \
  && "$output" == *$'/accounts/abcdef0123456789abcdef0123456789/rules/lists/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\toffice_networks (ip)\tcontinue'* \
  && "$output" == *$'/accounts/abcdef0123456789abcdef0123456789/rules/lists/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\tredirect_rules (redirect)\tcontinue'* \
  && "$output" == *$'/accounts/abcdef0123456789abcdef0123456789/rules/lists/bulk_operations\tMore endpoints\tcontinue'* \
  && "$output" != *'{list_id}'* \
  && ! -s "$MOCK_CURL_LOG" ]] || fail "Rules List boundary expands cached IDs with names"

output="$(CF_COMPLETION_ACCOUNT_LOOKUP=auto "$cf" __complete api-path GET \
  '/accounts/abcdef0123456789abcdef0123456789/rules/lists/a')"
[[ "$output" == $'/accounts/abcdef0123456789abcdef0123456789/rules/lists/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\toffice_networks (ip)\tcontinue' \
  && ! -s "$MOCK_CURL_LOG" ]] || fail "partial Rules List ID completion"

output="$(CF_COMPLETION_ACCOUNT_LOOKUP=auto "$cf" __complete api-path GET \
  '/accounts/abcdef0123456789abcdef0123456789/rules/lists/{list_id}')"
[[ "$output" == *$'/accounts/abcdef0123456789abcdef0123456789/rules/lists/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\toffice_networks (ip)\tcontinue'* \
  && "$output" == *$'/accounts/abcdef0123456789abcdef0123456789/rules/lists/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\tredirect_rules (redirect)\tcontinue'* \
  && "$output" != *'{list_id}'* \
  && "$output" != *'/items'* \
  && ! -s "$MOCK_CURL_LOG" ]] || fail "literal Rules List placeholder is replaceable from the cache"

output="$(CF_COMPLETION_ACCOUNT_LOOKUP=auto "$cf" __complete api-path GET \
  '/accounts/abcdef0123456789abcdef0123456789/rules/lists/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa')"
[[ "$output" == /accounts/abcdef0123456789abcdef0123456789/rules/lists/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa$'\toffice_networks (ip)'* \
  && "$output" == *$'/accounts/abcdef0123456789abcdef0123456789/rules/lists/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/items\tGet list items\tcontinue'* \
  && ! -s "$MOCK_CURL_LOG" ]] || fail "selected Rules List expands subsequent endpoint segments"

output="$(CF_COMPLETION_ACCOUNT_LOOKUP=auto "$cf" __complete account Pri)"
[[ "$output" == $'Primary Account\tabcdef0123456789abcdef0123456789' \
  && ! -s "$MOCK_CURL_LOG" ]] || fail "account-name command completion"
output="$(CF_ACCOUNT_ID=abcdef0123456789abcdef0123456789 \
  CF_COMPLETION_ACCOUNT_LOOKUP=auto "$cf" __complete rules-list '' office)"
[[ "$output" == $'office_networks\taaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa (ip)' \
  && ! -s "$MOCK_CURL_LOG" ]] || fail "Rules List name command completion"

reset_mock accounts
output="$("$cf" completion refresh-accounts)"
[[ "$output" == *'Cached 2 accessible Cloudflare account(s):'* \
  && "$output" == *'Primary Account (abcdef0123456789abcdef0123456789)'* \
  && "$output" == *'Second Account (11111111111111111111111111111111)'* ]] \
  || fail "explicit completion account refresh"
[[ "$(grep -c '^METHOD=GET$' "$MOCK_CURL_LOG")" -eq 2 ]] || fail "explicit account refresh pagination"
continue_mock accounts
output="$("$cf" completion refresh-lists)"
[[ "$output" == *'Cached 3 Cloudflare Rules List(s) for Primary Account (abcdef0123456789abcdef0123456789).'* \
  && "$output" == *'Cached 1 Cloudflare Rules List(s) for Second Account (11111111111111111111111111111111).'* ]] \
  || fail "explicit Rules Lists completion refresh"
[[ "$(grep -c '^METHOD=GET$' "$MOCK_CURL_LOG")" -eq 2 ]] || fail "explicit Rules Lists refresh requests"
continue_mock json
pass "completion generation refreshes accounts and Rules Lists while Tab uses the offline cache"

live_item_base='/accounts/abcdef0123456789abcdef0123456789/rules/lists/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/items'
reset_mock live-completion
output="$(CF_COMPLETION_LIVE_LOOKUP=auto "$cf" __complete api-path GET "$live_item_base")"
[[ "$output" == *"$live_item_base"$'\tGet list items\tcontinue'* \
  && "$output" == *"$live_item_base/dddddddddddddddddddddddddddddddd"$'\t192.0.2.10 - Office network'* \
  && "$output" == *"$live_item_base/eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"$'\t*.example.com - Public sites'* \
  && "$output" != *'{item_id}'* ]] || fail "live collection resource completion"
[[ "$(grep -c '^METHOD=GET$' "$MOCK_CURL_LOG")" -eq 1 \
  && "$(grep -cF "$live_item_base?per_page=100" "$MOCK_CURL_LOG")" -eq 1 ]] \
  || fail "live completion read-only collection request"

reset_mock live-completion
output="$(CF_COMPLETION_LIVE_LOOKUP=auto "$cf" __complete api-path GET "$live_item_base/{item_id}")"
[[ "$output" == *"$live_item_base/dddddddddddddddddddddddddddddddd"* \
  && "$output" == *"$live_item_base/eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"* \
  && "$output" != *'{item_id}'* \
  && "$output" != *$'\tGet list items\t'* ]] || fail "literal placeholder live replacement"

reset_mock live-completion
output="$(CF_COMPLETION_LIVE_LOOKUP=auto "$cf" __complete api-path GET "$live_item_base/d")"
[[ "$output" == "$live_item_base/dddddddddddddddddddddddddddddddd"$'\t192.0.2.10 - Office network\t' ]] \
  || fail "partial live resource ID completion"

reset_mock live-completion
output="$(CF_COMPLETION_LIVE_LOOKUP=auto "$cf" __complete api-path GET '/zones/{zone_id}')"
[[ "$output" == *$'/zones/22222222222222222222222222222222\texample.com\tcontinue'* \
  && "$output" == *$'/zones/33333333333333333333333333333333\texample.net\tcontinue'* \
  && "$output" != *'{zone_id}'* ]] || fail "generic live placeholder completion"

reset_mock live-completion
output="$(CF_COMPLETION_LIVE_LOOKUP=auto "$cf" __complete api-path GET \
  '/zones/22222222222222222222222222222222')"
[[ "$output" == /zones/22222222222222222222222222222222$'\texample.com\tcontinue'* \
  && "$output" == *$'/zones/22222222222222222222222222222222/access\tMore endpoints\tcontinue'* ]] \
  || fail "exact live resource continues to child endpoints"

reset_mock transport-error
output="$(CF_COMPLETION_LIVE_LOOKUP=auto "$cf" __complete api-path GET "$live_item_base/{item_id}")"
[[ "$output" == "$live_item_base/{item_id}"$'\tGet a list item\t' \
  && "$(grep -c '^METHOD=GET$' "$MOCK_CURL_LOG")" -eq 1 ]] \
  || fail "live completion transport fallback"
continue_mock json
pass "Tab completion resolves documented resource placeholders with safe offline fallback"

for completion_shell in bash zsh fish; do
  CF_API_TOKEN='' "$cf" completion "$completion_shell" >"$test_dir/cf.$completion_shell"
  [[ -s "$test_dir/cf.$completion_shell" ]] || fail "$completion_shell completion output"
done
[[ ! -s "$MOCK_CURL_LOG" ]] || fail "completion generation reached curl"
grep -Fq "_describe -t path-prefixes 'API path' api_dynamic_continue -S ''" "$test_dir/cf.zsh" \
  || fail "Zsh expandable API paths suppress the completion space"
grep -Fq 'compopt -o nospace' "$test_dir/cf.bash" \
  || fail "Bash account boundary suppresses the completion space"
if grep -Fq 'cf-go' "$test_dir/cf.bash" "$test_dir/cf.zsh" "$test_dir/cf.fish"; then
  fail "completion definitions must not mention the retired cf-go command"
fi
grep -Fq 'complete -F _cf_go cf' "$test_dir/cf.bash" \
  || fail "Bash completion registers the complete cf command"
grep -Fq '#compdef cf' "$test_dir/cf.zsh" \
  || fail "Zsh completion header registers cf"
grep -Fq 'compdef _cf_go cf' "$test_dir/cf.zsh" \
  || fail "Zsh completion registers the complete cf command"
grep -Fq 'complete -c cf -f' "$test_dir/cf.fish" \
  || fail "Fish completion disables file fallback for cf"
grep -Fq "complete -c cf -n '__cf_needs_command'" "$test_dir/cf.fish" \
  || fail "Fish completion natively registers cf"
bash -n "$test_dir/cf.bash"
zsh -n "$test_dir/cf.zsh"
zsh -fc 'source "$1"; [[ "${_comps[cf]-}" == _cf_go ]]' \
  -- "$test_dir/cf.zsh" \
  || fail "Zsh completion activates the complete cf command"
output="$(zsh -fc '
  source "$1"
  _describe() { print -rl -- "${dns_delete_options[@]}"; }
  words=(cf dns remove example.com mx --)
  CURRENT=6
  _cf
' -- "$test_dir/cf.zsh")"
[[ "$output" == *'--content:Exact record content'* && "$output" == *'--priority:Exact MX priority'* ]] \
  || fail "Zsh targeted MX deletion completion"
output="$(zsh -fc '
  source "$1"
  _describe() { print -rl -- "${dns_delete_options[@]}"; }
  words=(cf dns delete example.com MX --content=mail.example.com --)
  CURRENT=$#words
  _cf
' -- "$test_dir/cf.zsh")"
[[ "$output" == *'--dry-run:'* && "$output" == *'--priority:'* && "$output" != *'--include-subdomains:'* ]] \
  || fail "Zsh MX deletion options after --content"
output="$(zsh -fc '
  source "$1"
  _describe() { print -rl -- "${dns_delete_options[@]}"; }
  words=(cf dns delete example.com MX --include-subdomains --)
  CURRENT=$#words
  _cf
' -- "$test_dir/cf.zsh")"
[[ "$output" == *'--dry-run:'* && "$output" != *'--content:'* && "$output" != *'--priority:'* ]] \
  || fail "Zsh MX deletion options after --include-subdomains"
for mx_action in add set; do
  output="$(zsh -fc '
    source "$1"
    _describe() { (( CURRENT == 10 )) || exit 1; print -rl -- "${dns_options[@]}"; }
    words=(cf dns "$2" example.com 3600 IN mx 0 --)
    CURRENT=9
    _cf
    words=(cf dns "$2" example.com 3600 IN mx 0 mail.example.com --)
    CURRENT=10
    _cf
  ' -- "$test_dir/cf.zsh" "$mx_action")" || fail "Zsh offered $mx_action flags before the MX exchange"
  [[ "$output" == *'--ttl:'* && "$output" == *'--dry-run:'* ]] || fail "Zsh MX $mx_action flags after the exchange"
  if [[ "$mx_action" == add ]]; then
    [[ "$output" == *'--rrset:'* ]] || fail "Zsh MX add missing --rrset"
  else
    [[ "$output" != *'--rrset:'* ]] || fail "Zsh MX set offered --rrset"
  fi
  output="$(zsh -fc '
    source "$1"
    _values() { shift; print -rl -- "$@"; }
    words=(cf dns "$2" example.com 3600 IN mx 0 mail.example.com --proxied "")
    CURRENT=$#words
    _cf
  ' -- "$test_dir/cf.zsh" "$mx_action")"
  [[ "$output" == false ]] || fail "Zsh MX $mx_action proxy values"
done
output="$(zsh -fc '
  source "$1"
  _describe() { :; }
  _values() { shift; print -r -- "$*"; }
  words=(cf redirect add example.com @ www --name "Use www" 30)
  CURRENT=$#words
  _cf
' -- "$test_dir/cf.zsh")"
[[ "$output" == '301 302 307 308' ]] || fail "Zsh redirect status after zone, apex and rule name"
output="$(zsh -fc '
  source "$1"
  _describe() { :; }
  _values() { shift; print -r -- "$*"; }
  words=(cf redirect add example.com --template "")
  CURRENT=$#words
  _cf
  words=(cf redirect add --template=subdomains-to-apex --zone example.com --subdomains docs,blog --subdomain shop --subdomain=www 30)
  CURRENT=$#words
  _cf
' -- "$test_dir/cf.zsh")"
[[ "$output" == *'apex-to-www'* && "$output" == *'301 302 307 308' ]] || fail "Zsh redirect template and status completion"
output="$(zsh -fc '
  source "$1"
  _values() { shift; print -r -- "$*"; }
  words=(cf -v rule simulate https://example.com --only "")
  CURRENT=$#words
  _cf_go
  [[ "$words[2]" == -v && "$CURRENT" == 7 ]]
' -- "$test_dir/cf.zsh")" || fail "Zsh completion mutated the command"
[[ "$output" == 'redirects cache' ]] || fail "Zsh rule simulator filters with -v"
if command -v fish >/dev/null 2>&1; then
  fish -n "$test_dir/cf.fish"
  output="$(fish -C "source \"$test_dir/cf.fish\"" -c 'complete -C "cf -v redirect simulate https://example.com --only "')"
  [[ "$output" == *'redirects'* && "$output" == *'cache'* ]] || fail "Fish rule simulator filters"
  output="$(fish -C "source \"$test_dir/cf.fish\"" -c 'complete -C "cf redirect add example.com --template "')"
  [[ "$output" == *'apex-to-www'* && "$output" == *'subdomains-to-apex'* ]] || fail "Fish redirect template completion"
  output="$(fish -C "source \"$test_dir/cf.fish\"" -c 'complete -C "cf redirect add example.com --template=subdomains-to-apex --subdomains docs,blog --subdomain shop --subdomain=www 30"')"
  [[ "$output" == *'301'* && "$output" == *'308'* ]] || fail "Fish redirect status after template"
  output="$(fish -C "source \"$test_dir/cf.fish\"" -c 'complete -C "cf redirect add example.com @ www --name use-www 30"')"
  [[ "$output" == *'301'* && "$output" == *'308'* ]] || fail "Fish redirect status after zone, apex and rule name"
  output="$(fish \
    -C "source \"$test_dir/cf.fish\"" \
    -c 'complete -C "cf api GET /zones/{zone_id}/dns_records --query=na"')"
  [[ "$output" == *$'--query=name=\tname'* ]] || fail "Fish attached API query completion"
  output="$(fish -C "source \"$test_dir/cf.fish\"" -c 'complete -C "cf dns spf "')"
  [[ "$output" == *$'add\tAdd an SPF term'* && "$output" == *$'remove\tRemove an SPF term'* ]] \
    || fail "Fish SPF action completion"
  output="$(fish -C "source \"$test_dir/cf.fish\"" -c 'complete -C "cf dns remove example.com A --con"')"
  [[ "$output" == *$'--content\tExact record content'* ]] || fail "Fish targeted A deletion completion"
  output="$(fish -C "source \"$test_dir/cf.fish\"" -c 'complete -C "cf dns remove example.com mx --content mail.example.com --pri"')"
  [[ "$output" == *$'--priority\tExact MX priority'* ]] || fail "Fish targeted MX deletion completion"
  output="$(fish -C "source \"$test_dir/cf.fish\"" -c 'complete -C "cf dns remove example.com mx --content mail.example.com --"')"
  [[ "$output" == *'--dry-run'* && "$output" != *'--include-subdomains'* ]] || fail "Fish deletion options after --content"
  output="$(fish -C "source \"$test_dir/cf.fish\"" -c 'complete -C "cf dns remove example.com mx --include-subdomains --"')"
  [[ "$output" == *'--dry-run'* && "$output" != *'--content'* && "$output" != *'--priority'* ]] || fail "Fish deletion options after --include-subdomains"
  output="$(fish -C "source \"$test_dir/cf.fish\"" -c 'complete -C "cf dns remove example.com A --pri"')"
  [[ "$output" != *'--priority'* ]] || fail "Fish offered MX priority for A deletion"
  output="$(fish -C "source \"$test_dir/cf.fish\"" -c 'complete -C "cf dns add example.com 3600 IN mx 0 --r"')"
  [[ "$output" != *'--rrset'* ]] || fail "Fish offered write flags before the MX exchange"
  output="$(fish -C "source \"$test_dir/cf.fish\"" -c 'complete -C "cf dns add example.com 3600 IN mx 0 mail.example.com --r"')"
  [[ "$output" == *'--rrset'* ]] || fail "Fish MX add flags after the exchange"
  output="$(fish -C "source \"$test_dir/cf.fish\"" -c 'complete -C "cf dns set example.com 3600 IN mx 0 --t"')"
  [[ "$output" != *'--ttl'* ]] || fail "Fish offered set flags before the MX exchange"
  output="$(fish -C "source \"$test_dir/cf.fish\"" -c 'complete -C "cf dns set example.com 3600 IN mx 0 mail.example.com --"')"
  [[ "$output" == *'--ttl'* && "$output" == *'--dry-run'* && "$output" != *'--rrset'* ]] || fail "Fish MX set flags after the exchange"
  output="$(fish -C "source \"$test_dir/cf.fish\"" -c 'complete -C "cf dns set example.com 3600 IN mx 0 mail.example.com --proxied "')"
  [[ "$output" == *'false'* && "$output" != *'true'* ]] || fail "Fish MX proxy values"
  pass "Fish runtime completion"
else
  echo "Fish not found, skipping Fish runtime completion tests." >&2
fi
pass "Bash, Zsh, and Fish completion generation"

# shellcheck disable=SC1090 # Generated definition path is known at test runtime.
source "$test_dir/cf.bash"
[[ "$(complete -p cf)" == *'_cf_go cf' ]] || fail "Bash completion activates the complete cf command"
completion_compopt_modes=""
compopt() {
  completion_compopt_modes="$completion_compopt_modes $*"
  return 0
}
COMP_WORDS=(cf "")
COMP_CWORD=1
_cf_go
[[ " ${COMPREPLY[*]} " == *' auth '* \
  && " ${COMPREPLY[*]} " == *' api '* \
  && " ${COMPREPLY[*]} " == *' cache '* \
  && " ${COMPREPLY[*]} " == *' settings '* \
  && " ${COMPREPLY[*]} " == *' use '* \
  && " ${COMPREPLY[*]} " == *' list '* \
  && " ${COMPREPLY[*]} " == *' r2 '* \
  && " ${COMPREPLY[*]} " == *' profile '* \
  && " ${COMPREPLY[*]} " == *' open '* ]] || fail "top-level completion"
for added_command in mail tls doctor zone account rule snapshot version; do
  [[ " ${COMPREPLY[*]} " == *" $added_command "* ]] || fail "missing top-level command $added_command"
done
[[ " ${COMPREPLY[*]} " != *' trace '* && " ${COMPREPLY[*]} " != *' simulate '* ]] || fail "unexpected top-level simulator alias"
COMP_WORDS=(cf -)
COMP_CWORD=1
_cf_go
[[ " ${COMPREPLY[*]} " == *' --version '* && " ${COMPREPLY[*]} " == *' -v '* && " ${COMPREPLY[*]} " == *' --verbose '* ]] \
  || fail "global option completion"
COMP_WORDS=(cf --verbose snapshot '')
COMP_CWORD=3
_cf_go
[[ "${COMPREPLY[*]}" == 'create diff compare' ]] || fail "snapshot subcommands after --verbose"
COMP_WORDS=(cf -v redirect simulate https://example.com --only ca)
COMP_CWORD=6
_cf_go
[[ "${COMPREPLY[*]}" == cache ]] || fail "redirect simulator filter with -v"
COMP_WORDS=(cf rule simulate https://example.com --only=re)
COMP_CWORD=4
_cf_go
[[ "${COMPREPLY[*]}" == '--only=redirects' ]] || fail "rule simulator filter completion"
COMP_WORDS=(cf rule '')
COMP_CWORD=2
_cf_go
[[ "${COMPREPLY[*]}" == simulate ]] || fail "rule subcommand completion"
COMP_WORDS=(cf rule simulate https://example.com --method PO)
COMP_CWORD=5
_cf_go
[[ "${COMPREPLY[*]}" == POST ]] || fail "rule simulator method completion"
COMP_WORDS=(cf rule simulate https://example.com --protocol=HTTP/2)
COMP_CWORD=4
_cf_go
[[ "${COMPREPLY[*]}" == '--protocol=HTTP/2' ]] || fail "rule simulator protocol completion"
COMP_WORDS=(cf zone list --status pen)
COMP_CWORD=4
_cf_go
[[ "${COMPREPLY[*]}" == pending ]] || fail "zone status filter completion"
COMP_WORDS=(cf zone example.com set plan pro)
COMP_CWORD=5
_cf_go
[[ " ${COMPREPLY[*]} " == *' pro '* ]] || fail "zone plan completion after adding zone actions"
COMP_WORDS=(cf settings set always_use_https o)
COMP_CWORD=4
_cf_go
[[ "${COMPREPLY[*]}" == 'on off' ]] || fail "setting value completion"
COMP_WORDS=(cf mail setup example.com '')
COMP_CWORD=4
_cf_go
[[ "${COMPREPLY[*]}" == 'microsoft365 google-workspace cloudflare' ]] || fail "mail provider completion"
COMP_WORDS=(cf dns search --type=MX)
COMP_CWORD=3
_cf_go
[[ "${COMPREPLY[*]}" == '--type=MX' ]] || fail "DNS search type completion"
COMP_WORDS=(cf dns proxy www.example.com A '')
COMP_CWORD=5
_cf_go
[[ "${COMPREPLY[*]}" == 'on off' ]] || fail "DNS proxy value completion"
COMP_WORDS=(cf redirect update example.com rule --status-code 30)
COMP_CWORD=6
_cf_go
[[ "${COMPREPLY[*]}" == '301 302 307 308' ]] || fail "redirect update status code completion"
COMP_WORDS=(cf profile set first_)
COMP_CWORD=3
_cf_go
[[ " ${COMPREPLY[*]} " == *' first_name= '* \
  && " ${COMPREPLY[*]} " != *' last_name= '* ]] || fail "profile field completion"
COMP_WORDS=(cf open example.com "")
COMP_CWORD=3
_cf_go
[[ " ${COMPREPLY[*]} " == *' dns '* ]] || fail "dashboard destination completion"
COMP_WORDS=(cf r2 "")
COMP_CWORD=2
_cf_go
[[ " ${COMPREPLY[*]} " == *' buckets '* \
  && " ${COMPREPLY[*]} " == *' put '* \
  && " ${COMPREPLY[*]} " == *' presign '* ]] || fail "R2 action completion"
COMP_WORDS=(cf use "")
COMP_CWORD=2
_cf
[[ " ${COMPREPLY[*]} " == *' Primary\ Account '* \
  && " ${COMPREPLY[*]} " == *' --clear '* ]] || fail "default account selection completion"
CF_ACCOUNT_ID="$account_id"
COMP_WORDS=(cf list "")
COMP_CWORD=2
_cf
[[ " ${COMPREPLY[*]} " == *' create '* \
  && " ${COMPREPLY[*]} " == *' items '* \
  && " ${COMPREPLY[*]} " == *' status '* ]] || fail "Rules Lists action completion"
COMP_WORDS=(cf list get "")
COMP_CWORD=3
_cf
[[ " ${COMPREPLY[*]} " == *' office_networks '* \
  && " ${COMPREPLY[*]} " == *' aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa '* ]] \
  || fail "Rules List reference completion"
COMP_WORDS=(cf list create new_list "")
COMP_CWORD=4
_cf
[[ " ${COMPREPLY[*]} " == *' ip '* \
  && " ${COMPREPLY[*]} " == *' hostname '* \
  && " ${COMPREPLY[*]} " == *' redirect '* ]] || fail "Rules List kind completion"
COMP_WORDS=(cf list items "")
COMP_CWORD=3
_cf
[[ " ${COMPREPLY[*]} " == *' add '* \
  && " ${COMPREPLY[*]} " == *' replace '* \
  && " ${COMPREPLY[*]} " == *' clear '* ]] || fail "Rules List item action completion"
COMP_WORDS=(cf list items add office_networks 192.0.2.1 --)
COMP_CWORD=6
_cf
[[ " ${COMPREPLY[*]} " == *' --comment '* \
  && " ${COMPREPLY[*]} " == *' --file '* \
  && " ${COMPREPLY[*]} " == *' --status-code '* ]] || fail "Rules List item option completion"
CF_ACCOUNT_ID=""
COMP_WORDS=(cf auth "")
COMP_CWORD=2
_cf
[[ " ${COMPREPLY[*]} " == *' verify '* ]] || fail "authentication completion"
COMP_WORDS=(cf settings "")
COMP_CWORD=2
_cf
[[ " ${COMPREPLY[*]} " == *' list '* \
  && " ${COMPREPLY[*]} " == *' find '* \
  && " ${COMPREPLY[*]} " == *' audit '* \
  && " ${COMPREPLY[*]} " == *' baseline '* ]] || fail "settings action completion"
COMP_WORDS=(cf settings get min)
COMP_CWORD=3
_cf
[[ " ${COMPREPLY[*]} " == *' min_tls_version '* ]] || fail "settings path completion"
COMP_WORDS=(cf settings get security_header.strict_transport_security.)
COMP_CWORD=3
_cf
[[ " ${COMPREPLY[*]} " == *' security_header.strict_transport_security.* '* ]] \
  || fail "settings descendant selector completion"
COMP_WORDS=(cf settings find security_header.strict_transport_security.)
COMP_CWORD=3
_cf
[[ " ${COMPREPLY[*]} " != *' security_header.strict_transport_security.* '* ]] \
  || fail "settings find must not suggest descendant selectors"
COMP_WORDS=(cf settings find min_tls_version not)
COMP_CWORD=4
_cf
[[ " ${COMPREPLY[*]} " == *' not_in '* \
  && " ${COMPREPLY[*]} " == *' not_contains_any '* ]] || fail "settings operator completion"
COMP_WORDS=(cf settings baseline "")
COMP_CWORD=3
_cf
[[ " ${COMPREPLY[*]} " == *' create '* \
  && " ${COMPREPLY[*]} " == *' apply '* \
  && " ${COMPREPLY[*]} " == *' validate '* \
  && " ${COMPREPLY[*]} " == *' show '* ]] || fail "settings baseline action completion"
COMP_WORDS=(cf settings baseline create baseline.json --)
COMP_CWORD=5
_cf
[[ " ${COMPREPLY[*]} " == *' --from-zone '* \
  && " ${COMPREPLY[*]} " == *' --from-consensus '* \
  && " ${COMPREPLY[*]} " == *' --scope '* \
  && " ${COMPREPLY[*]} " == *' --force '* ]] || fail "settings baseline creation option completion"
COMP_WORDS=(cf settings baseline apply baseline.json --)
COMP_CWORD=5
_cf
[[ " ${COMPREPLY[*]} " == *' --dry-run '* \
  && " ${COMPREPLY[*]} " == *' --all-zones '* \
  && " ${COMPREPLY[*]} " == *' --force '* ]] || fail "settings baseline apply option completion"
CF_ACCOUNT_ID="$account_id"
COMP_WORDS=(cf settings baseline apply baseline.json '$ev')
COMP_CWORD=5
_cf
[[ " ${COMPREPLY[*]} " == *' \$events '* \
  && " ${COMPREPLY[*]} " != *' \$office_networks '* ]] \
  || fail "settings baseline hostname-list target completion"
CF_ACCOUNT_ID=""
COMP_WORDS=(cf dns "")
COMP_CWORD=2
_cf_go
[[ " ${COMPREPLY[*]} " == *' del '* \
  && " ${COMPREPLY[*]} " == *' import '* \
  && " ${COMPREPLY[*]} " == *' spf '* \
  && " ${COMPREPLY[*]} " == *' update '* \
  && " ${COMPREPLY[*]} " != *' delete '* \
  && " ${COMPREPLY[*]} " != *' rm '* ]] || fail "canonical DNS deletion command completion"
COMP_WORDS=(cf dns update example.com M)
COMP_CWORD=4
_cf_go
[[ "${COMPREPLY[*]}" == MX ]] || fail "DNS update type completion"
for selector in --id --content --priority --set-content --set-priority --comment --requested-by --tag --tags --add-tag --add-tags --remove-tag --remove-tags --zone; do
  COMP_WORDS=(cf dns update example.com MX "$selector" '')
  COMP_CWORD=$((${#COMP_WORDS[@]} - 1))
  _cf_go
  [[ -z "${COMPREPLY[*]}" ]] || fail "DNS update suggested flags for $selector value"
done
COMP_WORDS=(cf dns spf "")
COMP_CWORD=3
_cf_go
[[ " ${COMPREPLY[*]} " == *' add '* && " ${COMPREPLY[*]} " == *' remove '* ]] || fail "SPF action completion"
COMP_WORDS=(cf dns spf add example.com ip4:192.0.2.1 --z)
COMP_CWORD=6
_cf_go
[[ " ${COMPREPLY[*]} " == *' --zone '* ]] || fail "SPF zone option completion"
for spf_action in add remove; do
  COMP_WORDS=(cf dns spf "$spf_action" example.com ip4:192.0.2.1 --d)
  COMP_CWORD=6
  _cf_go
  [[ " ${COMPREPLY[*]} " == *' --dry-run '* ]] || fail "SPF $spf_action dry-run completion"
done
for caa_action in add create delete del rm remove; do
  COMP_WORDS=(cf dns caa "$caa_action" example.com --bundle letsencrypt --d)
  COMP_CWORD=7
  _cf_go
  [[ " ${COMPREPLY[*]} " == *' --dry-run '* ]] || fail "CAA $caa_action bundle dry-run completion"
done
COMP_WORDS=(cf dns import --rep)
COMP_CWORD=3
_cf_go
[[ " ${COMPREPLY[*]} " == *' --replace-rrset '* ]] || fail "DNS import option completion"
COMP_WORDS=(cf dns add www.example.com "")
COMP_CWORD=4
_cf
[[ " ${COMPREPLY[*]} " == *' A '* && " ${COMPREPLY[*]} " == *' HTTPS '* ]] || fail "DNS type completion"
COMP_WORDS=(cf dns add selector._domainkey.example.com 300 IN "")
COMP_CWORD=6
_cf
[[ " ${COMPREPLY[*]} " == *' CNAME '* && " ${COMPREPLY[*]} " == *' TXT '* ]] \
  || fail "BIND-style DNS type completion after TTL and IN"
COMP_WORDS=(cf dns set selector._domainkey.example.com IN "")
COMP_CWORD=5
_cf
[[ " ${COMPREPLY[*]} " == *' CNAME '* && " ${COMPREPLY[*]} " == *' TXT '* ]] \
  || fail "BIND-style DNS type completion after IN"
for mx_action in add set; do
  for mx_form in bare class ttl; do
    COMP_WORDS=(cf dns "$mx_action" example.com)
    case "$mx_form" in
      class) COMP_WORDS+=(IN);;
      ttl) COMP_WORDS+=(3600 IN);;
    esac
    COMP_WORDS+=(mx 0 --)
    COMP_CWORD=$((${#COMP_WORDS[@]} - 1))
    _cf
    [[ " ${COMPREPLY[*]} " != *' --ttl '* ]] || fail "Bash offered $mx_action flags before the MX exchange ($mx_form)"
    COMP_WORDS[COMP_CWORD]=mail.example.com
    COMP_WORDS+=(--)
    COMP_CWORD=$((${#COMP_WORDS[@]} - 1))
    _cf
    [[ " ${COMPREPLY[*]} " == *' --ttl '* ]] || fail "Bash MX $mx_action flags after the exchange ($mx_form)"
    [[ " ${COMPREPLY[*]} " == *' --dry-run '* ]] || fail "Bash MX $mx_action dry-run ($mx_form)"
    if [[ "$mx_action" == add ]]; then
      [[ " ${COMPREPLY[*]} " == *' --rrset '* ]] || fail "Bash MX add missing --rrset"
    else
      [[ " ${COMPREPLY[*]} " != *' --rrset '* ]] || fail "Bash MX set offered --rrset"
    fi
    COMP_WORDS[COMP_CWORD]=--proxied
    COMP_WORDS+=("")
    COMP_CWORD=$((${#COMP_WORDS[@]} - 1))
    _cf_go
    [[ "${COMPREPLY[*]}" == false ]] || fail "Bash MX $mx_action proxy values ($mx_form)"
  done
done
COMP_WORDS=(cf dns get www.example.com --)
COMP_CWORD=4
_cf_go
[[ " ${COMPREPLY[*]} " == *' --resolve '* \
  && " ${COMPREPLY[*]} " == *' --no-resolve '* \
  && " ${COMPREPLY[*]} " == *' --verbose '* ]] \
  || fail "DNS CNAME resolution completion"
[[ " ${COMPREPLY[*]} " != *' --proxied '* && " ${COMPREPLY[*]} " != *' --ttl '* && " ${COMPREPLY[*]} " != *' --dry-run '* ]] \
  || fail "DNS get offered mutation flags"
for dns_delete_alias in del delete rm remove; do
  COMP_WORDS=(cf dns "$dns_delete_alias" www.example.com A --)
  COMP_CWORD=5
  _cf
  [[ " ${COMPREPLY[*]} " == *' --force '* \
    && " ${COMPREPLY[*]} " == *' --dry-run '* \
    && " ${COMPREPLY[*]} " == *' --zone '* \
    && " ${COMPREPLY[*]} " == *' --content '* ]] \
    || fail "DNS deletion flag completion after $dns_delete_alias"
  [[ " ${COMPREPLY[*]} " != *' --proxied '* && " ${COMPREPLY[*]} " != *' --resolve '* \
    && " ${COMPREPLY[*]} " != *' --priority '* ]] \
    || fail "DNS deletion offered unrelated flags after $dns_delete_alias"
  COMP_WORDS=(cf dns "$dns_delete_alias" www.example.com txt --con)
  COMP_CWORD=5
  _cf
  [[ " ${COMPREPLY[*]} " == *' --content '* ]] || fail "targeted TXT deletion completion after $dns_delete_alias"
  COMP_WORDS=(cf dns "$dns_delete_alias" www.example.com mx --content mail.example.com --)
  COMP_CWORD=7
  _cf
  [[ " ${COMPREPLY[*]} " == *' --priority '* ]] || fail "targeted MX priority completion after $dns_delete_alias"
  [[ " ${COMPREPLY[*]} " == *' --dry-run '* && " ${COMPREPLY[*]} " != *' --include-subdomains '* ]] \
    || fail "targeted deletion options after $dns_delete_alias --content"
done
COMP_WORDS=(cf dns delete example.com MX --include-subdomains --)
COMP_CWORD=6
_cf_go
[[ " ${COMPREPLY[*]} " == *' --dry-run '* && " ${COMPREPLY[*]} " != *' --content '* && " ${COMPREPLY[*]} " != *' --priority '* ]] \
  || fail "Bash MX deletion options after --include-subdomains"
COMP_WORDS=(cf dns delete example.com MX --priority=0 --)
COMP_CWORD=6
_cf_go
[[ " ${COMPREPLY[*]} " == *' --content '* && " ${COMPREPLY[*]} " != *' --include-subdomains '* ]] \
  || fail "Bash MX deletion options after --priority"
COMP_WORDS=(cf dns delete www.example.com --con)
COMP_CWORD=4
_cf
[[ " ${COMPREPLY[*]} " != *' --content '* ]] || fail "DNS deletion offered content without a record type"
COMP_WORDS=(cf dns delete www.example.com CAA 0 issue ca.example.com --con)
COMP_CWORD=8
_cf
[[ " ${COMPREPLY[*]} " != *' --content '* ]] || fail "CAA deletion offered content after a BIND tuple"
COMP_WORDS=(cf dns delete www.example.com MX --priority = '')
COMP_CWORD=7
_cf
[[ -z "${COMPREPLY[*]}" ]] || fail "MX deletion offered flags in the priority value position"
COMP_WORDS=(cf redirect '')
COMP_CWORD=2
_cf_go
for redirect_action in add templates template list ls get show enable disable rename update move test simulate audit export import copy delete del rm remove; do
  [[ " ${COMPREPLY[*]} " == *" $redirect_action "* ]] || fail "missing redirect action: $redirect_action"
done
for selector in --add-subdomain --add-subdomains --remove-subdomain --remove-subdomains --test-url; do
  COMP_WORDS=(cf redirect update example.com rule "$selector" '')
  COMP_CWORD=$((${#COMP_WORDS[@]} - 1))
  _cf_go
  [[ -z "${COMPREPLY[*]}" ]] || fail "redirect update offered flags for $selector value"
done
COMP_WORDS=(cf redirect templates '')
COMP_CWORD=3
_cf_go
[[ "${#COMPREPLY[@]}" -eq 3 ]] || fail "unexpected redirect template count"
for redirect_template in apex-to-www www-to-apex subdomains-to-apex; do
  [[ " ${COMPREPLY[*]} " == *" $redirect_template "* ]] || fail "missing redirect template: $redirect_template"
done
COMP_WORDS=(cf redirect add example.com --template apex-t)
COMP_CWORD=5
_cf_go
[[ "${COMPREPLY[*]}" == 'apex-to-www' ]] || fail "redirect template value"
COMP_WORDS=(cf redirect add --template = www-t)
COMP_CWORD=5
_cf_go
[[ "${COMPREPLY[*]}" == 'www-to-apex' ]] || fail "redirect template value after ="
COMP_WORDS=(cf redirect add example.com --template=apex-to-www 30)
COMP_CWORD=5
_cf_go
[[ "${COMPREPLY[*]}" == '301 302 307 308' ]] || fail "redirect status after template"
for selector in --subdomain --subdomains; do
  COMP_WORDS=(cf redirect add example.com --template = subdomains-to-apex "$selector" '')
  COMP_CWORD=$((${#COMP_WORDS[@]} - 1))
  _cf_go
  [[ -z "${COMPREPLY[*]}" ]] || fail "redirect status offered for $selector value"
done
COMP_WORDS=(cf redirect add example.com --template subdomains-to-apex --subdomains docs,blog --subdomains = shop --subdomain www --subdomain = app 30)
COMP_CWORD=$((${#COMP_WORDS[@]} - 1))
_cf_go
[[ "${COMPREPLY[*]}" == '301 302 307 308' ]] || fail "redirect status after repeated subdomains"
COMP_WORDS=(cf redirect add example.com '*' to @ --sub)
COMP_CWORD=$((${#COMP_WORDS[@]} - 1))
_cf_go
[[ "${COMPREPLY[*]}" == '--subdomain --subdomains' ]] || fail "redirect subdomains after template phrase"
COMP_WORDS=(cf redirect add example.com @ to www 30)
COMP_CWORD=7
_cf_go
[[ "${COMPREPLY[*]}" == '301 302 307 308' ]] || fail "redirect status after template phrase"
COMP_WORDS=(cf redirect add example.com @ www --name 'Use www' 30)
COMP_CWORD=$((${#COMP_WORDS[@]} - 1))
_cf_go
[[ "${COMPREPLY[*]}" == '301 302 307 308' ]] || fail "redirect status after positional zone and rule name"
COMP_WORDS=(cf redirect add --zone example.com --name = use-www @ www 30)
COMP_CWORD=$((${#COMP_WORDS[@]} - 1))
_cf_go
[[ "${COMPREPLY[*]}" == '301 302 307 308' ]] || fail "redirect status after --zone and --name="
COMP_WORDS=(cf redirect add @ www --name '')
COMP_CWORD=$((${#COMP_WORDS[@]} - 1))
_cf_go
[[ -z "${COMPREPLY[*]}" ]] || fail "redirect status offered in rule name position"
# Bash can split unquoted URLs at colons and equal signs.
COMP_WORDS=(cf redirect add --zone = example.com https : //example.com/from?q = old --dry-run --ignore-trailing-slash https : //example.net/to 30)
COMP_CWORD=$((${#COMP_WORDS[@]} - 1))
_cf_go
[[ "${COMPREPLY[*]}" == '301 302 307 308' ]] || fail "redirect status completion after URLs"
COMP_WORDS=(cf redirect add https://example.com/from 30)
COMP_CWORD=4
_cf_go
[[ " ${COMPREPLY[*]} " != *' 308 '* ]] || fail "redirect status offered in destination position"
COMP_WORDS=(cf redirect add https://example.com/from https://example.net/to 308 --)
COMP_CWORD=6
_cf_go
for redirect_flag in --prefix --ignore-trailing-slash --ignore-query --preserve-query-string --dry-run --zone --json; do
  [[ " ${COMPREPLY[*]} " == *" $redirect_flag "* ]] || fail "missing redirect flag: $redirect_flag"
done
[[ " ${COMPREPLY[*]} " != *' --preserve_query_string '* ]] || fail "unexpected underscore spelling for redirect flag"
COMP_WORDS=(cf cache pu)
COMP_CWORD=2
_cf_go
[[ " ${COMPREPLY[*]} " == *' purge '* ]] || fail "cache purge command completion"
COMP_WORDS=(cf cache purge --)
COMP_CWORD=3
_cf_go
[[ " ${COMPREPLY[*]} " == *' --zone '* ]] || fail "cache purge zone flag completion"
COMP_WORDS=(cf cache purge example.com --)
COMP_CWORD=4
_cf_go
for purge_flag in --prefix --tag --host --url --dry-run --json; do
  [[ " ${COMPREPLY[*]} " == *" $purge_flag "* ]] || fail "missing cache purge completion: $purge_flag"
done
[[ " ${COMPREPLY[*]} " != *' --expression '* ]] || fail "cache purge offered cache rule flags"
COMP_WORDS=(cf cache purge --url = https : //example.com/ --)
COMP_CWORD=8
_cf_go
[[ " ${COMPREPLY[*]} " == *' --zone '* && " ${COMPREPLY[*]} " == *' --url '* && " ${COMPREPLY[*]} " != *' --host '* ]] \
  || fail "cache purge mistook a split URL for a zone"
for purge_flag in --prefix --tag; do
  COMP_WORDS=(cf cache purge example.com "$purge_flag" "")
  COMP_CWORD=5
  _cf_go
  [[ " ${COMPREPLY[*]} " != *' --'* ]] || fail "cache purge offered flags as a $purge_flag value"
done
COMP_WORDS=(cf cache wordpress purge --)
COMP_CWORD=4
_cf_go
[[ " ${COMPREPLY[*]} " == *' --dry-run '* && " ${COMPREPLY[*]} " != *' --prefix '* ]] \
  || fail "WordPress purge completion must use its own flags"
COMP_WORDS=(cf cache rules add "")
COMP_CWORD=4
_cf
[[ " ${COMPREPLY[*]} " == *' --expression '* && " ${COMPREPLY[*]} " == *' --zone '* ]] || fail "cache flag completion"
[[ " ${COMPREPLY[*]} " != *' --yes '* ]] || fail "cache add offered a deletion confirmation flag"
COMP_WORDS=(cf cache rules delete rule-id --)
COMP_CWORD=5
_cf
[[ " ${COMPREPLY[*]} " == *' --yes '* ]] || fail "cache deletion confirmation completion"
COMP_WORDS=(cf kv set namespace key value --)
COMP_CWORD=6
_cf
[[ " ${COMPREPLY[*]} " == *' --dry-run '* \
  && " ${COMPREPLY[*]} " != *' --yes '* ]] || fail "KV set completion safety flags"
COMP_WORDS=(cf kv delete namespace key --)
COMP_CWORD=5
_cf
[[ " ${COMPREPLY[*]} " == *' --yes '* ]] || fail "KV deletion confirmation completion"
COMP_WORDS=(cf cache wordpress "")
COMP_CWORD=3
_cf
[[ " ${COMPREPLY[*]} " == *' plan '* && " ${COMPREPLY[*]} " == *' apply '* && " ${COMPREPLY[*]} " == *' remove '* ]] || fail "WordPress action completion"
COMP_WORDS=(cf cache wordpress apply --b)
COMP_CWORD=4
_cf
[[ " ${COMPREPLY[*]} " == *' --bypass-cookie '* && " ${COMPREPLY[*]} " == *' --bypass-path '* ]] || fail "WordPress flag completion"
[[ " ${COMPREPLY[*]} " != *' --ignore-query-param '* && " ${COMPREPLY[*]} " != *' --ignore-query-string '* ]] || fail "retired WordPress query flag completion"
COMP_WORDS=(cf api GET "")
COMP_CWORD=3
_cf
[[ " ${COMPREPLY[*]} " == *' /accounts/{account_id}/ '* && " ${COMPREPLY[*]} " == *' /zones/{zone_id}/ '* ]] || fail "API path completion"
COMP_WORDS=(cf api GET "/zones/{zone_id}/dns_rec")
COMP_CWORD=3
_cf
printf -v quoted_api_path '%q' '/zones/{zone_id}/dns_records'
[[ " ${COMPREPLY[*]} " == *" $quoted_api_path "* ]] || fail "full API endpoint completion"
CF_ACCOUNT_ID="$account_id"
COMP_WORDS=(cf api GET "/accounts/{account_id}/zerotrust/subn")
COMP_CWORD=3
_cf
[[ " ${COMPREPLY[*]} " == *" /accounts/$account_id/zerotrust/subnets "* ]] || fail "configured account API endpoint completion"
CF_ACCOUNT_ID=""
COMP_WORDS=(cf api GET "/zones/{zone_id}/dns_records" --query na)
COMP_CWORD=5
_cf
[[ " ${COMPREPLY[*]} " == *' name= '* && " ${COMPREPLY[*]} " == *' name.exact= '* ]] || fail "API query parameter completion"
printf -v quoted_parameter_name '%q' 'meta.<field>[<operator>]='
COMP_WORDS=(cf api GET "/accounts/literal-account-id/images/v2" --query met)
COMP_CWORD=5
_cf
[[ " ${COMPREPLY[*]} " == *" $quoted_parameter_name "* ]] \
  || fail "API parameter names are shell-quoted"
COMP_WORDS=(cf api GET "/accounts/literal-account-id/r2/buckets" --query direction=a)
COMP_CWORD=5
_cf
[[ " ${COMPREPLY[*]} " == *' direction=asc '* ]] || fail "API query parameter value completion"
COMP_WORDS=(cf api GET "/accounts/literal-account-id/r2/buckets" --query direction = a)
COMP_CWORD=7
_cf
[[ " ${COMPREPLY[*]} " == *' asc '* && " ${COMPREPLY[*]} " != *' direction=asc '* ]] \
  || fail "API query value completion across Bash equals wordbreak"
COMP_WORDS=(cf api GET "/accounts/literal-account-id/r2/buckets/example" --header cf-r2-jurisdiction : e)
COMP_CWORD=7
_cf
[[ " ${COMPREPLY[*]} " == *' eu '* && " ${COMPREPLY[*]} " != *' cf-r2-jurisdiction:eu '* ]] \
  || fail "API header value completion across Bash colon wordbreak"
completion_compopt_modes=""
COMP_WORDS=(cf api POST "/accounts/literal-account-id/storage/kv/namespaces" --data "{")
COMP_CWORD=5
_cf
printf -v quoted_json_body '%q' '{"title":"My Own Namespace"}'
[[ " ${COMPREPLY[*]} " == *" $quoted_json_body "* \
  && "$completion_compopt_modes" == *'+o filenames'* \
  && "$completion_compopt_modes" == *'-o noquote'* ]] \
  || fail "API JSON body template completion and shell quoting mode"
completion_compopt_modes=""
COMP_WORDS=(cf api POST "/accounts/literal-account-id/storage/kv/namespaces" --data = "{")
COMP_CWORD=6
_cf
[[ " ${COMPREPLY[*]} " == *" $quoted_json_body "* \
  && "$completion_compopt_modes" == *'+o filenames'* \
  && "$completion_compopt_modes" == *'-o noquote'* ]] \
  || fail "attached API JSON body completion across Bash equals wordbreak"
body_completion_file="body completion.json"
printf '{}\n' >"$test_dir/$body_completion_file"
printf -v quoted_at_body_file '%q' "@$body_completion_file"
pushd "$test_dir" >/dev/null
COMP_WORDS=(cf --verbose snapshot diff example.com --file body)
COMP_CWORD=6
_cf_go
printf -v quoted_snapshot_file '%q' "$body_completion_file"
[[ " ${COMPREPLY[*]} " == *" $quoted_snapshot_file "* && "${COMP_WORDS[1]}" == --verbose && "$COMP_CWORD" == 6 ]] \
  || fail "snapshot file completion and original command after --verbose"
completion_compopt_modes=""
COMP_WORDS=(cf api POST /zones --data @ body)
COMP_CWORD=6
_cf
[[ " ${COMPREPLY[*]} " == *" $quoted_at_body_file "* \
  && "$completion_compopt_modes" == *'+o filenames'* \
  && "$completion_compopt_modes" == *'-o noquote'* ]] \
  || fail "API @file completion across Bash at-sign wordbreak"
COMP_WORDS=(cf api POST /zones --data @)
COMP_CWORD=5
_cf
[[ " ${COMPREPLY[*]} " == *" $quoted_at_body_file "* ]] \
  || fail "API @file completion immediately after Bash at-sign wordbreak"
COMP_WORDS=(cf api POST /zones --data = @ body)
COMP_CWORD=7
_cf
[[ " ${COMPREPLY[*]} " == *" $quoted_at_body_file "* ]] \
  || fail "attached API @file completion across Bash wordbreaks"
COMP_WORDS=(cf api POST /zones --data '=@' body)
COMP_CWORD=6
_cf
[[ " ${COMPREPLY[*]} " == *" $quoted_at_body_file "* ]] \
  || fail "attached API @file completion across Bash grouped equals-at wordbreak"
COMP_WORDS=(cf api POST /zones --form upload = @ body)
COMP_CWORD=8
_cf
[[ " ${COMPREPLY[*]} " == *" $quoted_at_body_file "* ]] \
  || fail "multipart @file completion across Bash wordbreaks"
popd >/dev/null
COMP_WORDS=(cf api "/zones/{zone_id}/hold" --data '{}' --query in)
COMP_CWORD=6
_cf
[[ " ${COMPREPLY[*]} " == *' include_subdomains= '* ]] || fail "API inferred POST parameter completion"

completion_probe="$test_dir/completion-injection-probe"
completion_injection_marker="$test_dir/completion-injection-ran"
cat >"$completion_probe" <<'EOF'
#!/usr/bin/env bash
if [[ "${1:-}" == __complete && "${2:-}" == api-parameter ]]; then
  printf 'mode=$(touch %s)\tprobe value\n' "$COMPLETION_INJECTION_MARKER"
elif [[ "${1:-}" == __complete && "${2:-}" == api-body ]]; then
  printf '{"value":"$(touch %s)"}\tprobe body\n' "$COMPLETION_INJECTION_MARKER"
elif [[ "${1:-}" == __complete && "${2:-}" == account ]]; then
  printf '$(touch %s) Account\tprobe account\n' "$COMPLETION_INJECTION_MARKER"
elif [[ "${1:-}" == __complete && "${2:-}" == hostname-list ]]; then
  printf 'danger $(touch %s)\tprobe list\n' "$COMPLETION_INJECTION_MARKER"
fi
EOF
chmod 0700 "$completion_probe"
COMPLETION_INJECTION_MARKER="$completion_injection_marker"
export COMPLETION_INJECTION_MARKER
printf -v quoted_resource '%q' "\$(touch $completion_injection_marker) Account"
COMP_WORDS=("$completion_probe" use "")
COMP_CWORD=2
_cf
[[ "${COMPREPLY[0]:-}" == "$quoted_resource" \
  && ! -e "$completion_injection_marker" ]] || fail "resource names are shell-quoted"
printf -v quoted_target '%q' "\$danger \$(touch $completion_injection_marker)"
COMP_WORDS=("$completion_probe" settings baseline apply baseline.json)
_cf_complete_settings_targets '$'
[[ "${COMPREPLY[0]:-}" == "$quoted_target" \
  && ! -e "$completion_injection_marker" ]] || fail "settings targets are shell-quoted"
COMP_WORDS=("$completion_probe" api GET /widgets --query mode=)
COMP_CWORD=5
_cf
printf -v quoted_parameter '%q' "mode=\$(touch $completion_injection_marker)"
[[ "${COMPREPLY[0]:-}" == "$quoted_parameter" \
  && ! -e "$completion_injection_marker" ]] || fail "parameter completion data is never shell-evaluated"
COMP_WORDS=("$completion_probe" api POST /widgets --data "{")
COMP_CWORD=5
_cf
dangerous_json_body="{\"value\":\"\$(touch $completion_injection_marker)\"}"
printf -v quoted_json_injection '%q' "$dangerous_json_body"
[[ "${COMPREPLY[0]:-}" == "$quoted_json_injection" \
  && "$completion_compopt_modes" == *'-o noquote'* \
  && ! -e "$completion_injection_marker" ]] || fail "JSON body completion data is shell-quoted"
parsed_json_body="$(bash -c "set -- ${COMPREPLY[0]}; printf '%s' \"\$1\"")"
[[ "$parsed_json_body" == "$dangerous_json_body" \
  && ! -e "$completion_injection_marker" ]] || fail "completed JSON remains inert when parsed by Bash"
dangerous_completion_file='danger $(touch completion-file-injection-ran).json'
completion_file_injection_marker="$test_dir/completion-file-injection-ran"
printf '{}\n' >"$test_dir/$dangerous_completion_file"
pushd "$test_dir" >/dev/null
completion_compopt_modes=""
_cf_complete_files 'danger'
printf -v quoted_completion_file '%q' "$dangerous_completion_file"
[[ "${COMPREPLY[0]:-}" == "$quoted_completion_file" \
  && "$completion_compopt_modes" == *'+o filenames'* \
  && "$completion_compopt_modes" == *'-o noquote'* ]] || fail "file completion candidates are shell-quoted"
parsed_completion_file="$(bash -c "set -- ${COMPREPLY[0]}; printf '%s' \"\$1\"")"
[[ "$parsed_completion_file" == "$dangerous_completion_file" \
  && ! -e "$completion_file_injection_marker" ]] || fail "completed filenames remain inert when parsed by Bash"
popd >/dev/null
unset COMPLETION_INJECTION_MARKER
if grep -Eq '(^|[[:space:]])eval([[:space:]]|$)' \
  "$test_dir/cf.bash" "$test_dir/cf.zsh" "$test_dir/cf.fish"; then
  fail "generated completion definitions must not eval dynamic catalog values"
fi
pass "Bash completion is context-aware"
