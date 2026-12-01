# Persistent account selection and Rules Lists management.

rules_account_id='abcdef0123456789abcdef0123456789'
ip_list_id='aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
hostname_list_id='bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb'
asn_list_id='cccccccccccccccccccccccccccccccc'
redirect_list_id='ffffffffffffffffffffffffffffffff'
item_id='dddddddddddddddddddddddddddddddd'
operation_id='99999999999999999999999999999999'

rm -f "$CF_CONFIG_FILE"
reset_mock accounts
output="$(env -u CF_ACCOUNT_ID "$cf" use 'Primary Account')"
[[ "$output" == "Using account: Primary Account ($rules_account_id)" ]] \
  || fail "select default account by name"
[[ "$(grep -c '^METHOD=GET$' "$MOCK_CURL_LOG")" -eq 2 \
  && "$(grep -cFx "CF_ACCOUNT_ID=$rules_account_id" "$CF_CONFIG_FILE")" -eq 1 ]] \
  || fail "persist selected account"

continue_mock json
output="$(env -u CF_ACCOUNT_ID "$cf" api GET '/accounts/{account_id}' --dry-run)"
[[ "$output" == "GET https://api.cloudflare.com/client/v4/accounts/$rules_account_id"$'\nAuthorization: Bearer <redacted>' \
  && ! -s "$MOCK_CURL_LOG" ]] || fail "stored account is used by generic API placeholders"

printf 'CF_API_RETRIES=4\nCF_ACCOUNT_ID=%s\n' "$rules_account_id" >"$CF_CONFIG_FILE"
output="$(env -u CF_ACCOUNT_ID "$cf" use --clear)"
[[ "$output" == "Cleared the default Cloudflare account in $CF_CONFIG_FILE." \
  && "$(grep -c '^CF_API_RETRIES=4$' "$CF_CONFIG_FILE")" -eq 1 \
  && "$(grep -c '^CF_ACCOUNT_ID=' "$CF_CONFIG_FILE" || true)" -eq 0 ]] \
  || fail "clear selected account without changing other configuration"
pass "cf use persists and clears the default account safely"

reset_mock rules-lists
output="$(CF_ACCOUNT_ID="$rules_account_id" "$cf" list)"
[[ "$output" == *"list trusted_networks (ip)  id=$ip_list_id  items=2"* \
  && "$output" == *"list blocked_hosts (hostname)  id=$hostname_list_id  items=1"* \
  && "$(grep -c '^METHOD=GET$' "$MOCK_CURL_LOG")" -eq 1 ]] \
  || fail "list Rules Lists"

reset_mock rules-lists
output="$(CF_ACCOUNT_ID="$rules_account_id" "$cf" list get trusted_networks)"
[[ "$output" == "list trusted_networks (ip)  id=$ip_list_id  items=2  description=Trusted networks" ]] \
  || fail "resolve Rules List by name"

reset_mock rules-lists
output="$(CF_ACCOUNT_ID="$rules_account_id" "$cf" list create office_ips ip \
  --description 'Office networks')"
[[ "$output" == *'created office_ips (ip)'* \
  && "$(grep -c '^METHOD=POST$' "$MOCK_CURL_LOG")" -eq 1 ]] \
  || fail "create Rules List"
jq -e '. == {name:"office_ips",kind:"ip",description:"Office networks"}' \
  "$MOCK_CURL_BODY_LOG" >/dev/null || fail "create Rules List payload"

reset_mock rules-lists
output="$(CF_ACCOUNT_ID="$rules_account_id" "$cf" list update "$ip_list_id" \
  --description 'Updated networks')"
[[ "$output" == *'updated trusted_networks (ip)'* \
  && "$(grep -c '^METHOD=PUT$' "$MOCK_CURL_LOG")" -eq 1 ]] \
  || fail "update Rules List"
jq -e '. == {description:"Updated networks"}' "$MOCK_CURL_BODY_LOG" >/dev/null \
  || fail "update Rules List payload"

reset_mock rules-lists
set +e
output="$(printf 'n\n' | CF_ACCOUNT_ID="$rules_account_id" "$cf" \
  list delete "$ip_list_id" 2>&1)"
status=$?
set -e
[[ "$status" -eq 1 && "$output" == *'Cancelled.'* \
  && "$(grep -c '^METHOD=DELETE$' "$MOCK_CURL_LOG" || true)" -eq 0 ]] \
  || fail "cancel Rules List deletion"

reset_mock rules-lists
output="$(CF_ACCOUNT_ID="$rules_account_id" "$cf" list delete "$ip_list_id" --force)"
[[ "$output" == "Deleted list trusted_networks  id=$ip_list_id" \
  && "$(grep -c '^METHOD=DELETE$' "$MOCK_CURL_LOG")" -eq 1 ]] \
  || fail "force Rules List deletion"
pass "Rules Lists can be listed, resolved, created, updated, and safely deleted"

reset_mock rules-lists
output="$(CF_ACCOUNT_ID="$rules_account_id" "$cf" list items list "$ip_list_id")"
[[ "$output" == *"192.0.2.10  id=$item_id  comment=Office network"* \
  && "$output" == *'198.51.100.0/24  id=eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee'* \
  && "$(grep -cFx "URL=https://api.cloudflare.com/client/v4/accounts/$rules_account_id/rules/lists/$ip_list_id/items?per_page=500" "$MOCK_CURL_LOG")" -eq 1 \
  && "$(grep -cFx "URL=https://api.cloudflare.com/client/v4/accounts/$rules_account_id/rules/lists/$ip_list_id/items?per_page=500&cursor=next" "$MOCK_CURL_LOG")" -eq 1 ]] \
  || fail "paginated Rules List items"

reset_mock rules-lists
output="$(CF_ACCOUNT_ID="$rules_account_id" "$cf" list items get "$ip_list_id" "$item_id")"
[[ "$output" == "192.0.2.10  id=$item_id  comment=Office network" ]] \
  || fail "get Rules List item"

reset_mock rules-lists
output="$(CF_ACCOUNT_ID="$rules_account_id" "$cf" list items add "$ip_list_id" \
  203.0.113.0/24 --comment 'Branch office')"
[[ "$output" == "Queued addition for 1 item(s). operation=$operation_id" ]] \
  || fail "add IP Rules List item"
jq -e '. == [{ip:"203.0.113.0/24",comment:"Branch office"}]' \
  "$MOCK_CURL_BODY_LOG" >/dev/null || fail "IP item payload"

reset_mock rules-lists
CF_ACCOUNT_ID="$rules_account_id" "$cf" list items add "$hostname_list_id" \
  '*.example.com' --include-root >/dev/null
jq -e '. == [{hostname:{url_hostname:"*.example.com",exclude_exact_hostname:false}}]' \
  "$MOCK_CURL_BODY_LOG" >/dev/null || fail "hostname item payload"

reset_mock rules-lists
CF_ACCOUNT_ID="$rules_account_id" "$cf" list items add "$asn_list_id" AS0013335 >/dev/null
jq -e '. == [{asn:13335}]' "$MOCK_CURL_BODY_LOG" >/dev/null || fail "ASN item payload"

reset_mock rules-lists
CF_ACCOUNT_ID="$rules_account_id" "$cf" list items add "$redirect_list_id" \
  example.com/old https://example.com/new --status-code 308 --preserve-query-string >/dev/null
jq -e '. == [{redirect:{source_url:"example.com/old",target_url:"https://example.com/new",status_code:308,include_subdomains:false,subpath_matching:false,preserve_query_string:true,preserve_path_suffix:false}}]' \
  "$MOCK_CURL_BODY_LOG" >/dev/null || fail "redirect item payload"

printf '[{"ip":"203.0.113.10","comment":"Replacement"}]\n' >"$test_dir/list-items.json"
reset_mock rules-lists
set +e
output="$(printf 'n\n' | CF_ACCOUNT_ID="$rules_account_id" "$cf" list items replace \
  "$ip_list_id" --file "$test_dir/list-items.json" 2>&1)"
status=$?
set -e
[[ "$status" -eq 1 && "$output" == *'Cancelled.'* \
  && "$(grep -c '^METHOD=PUT$' "$MOCK_CURL_LOG" || true)" -eq 0 ]] \
  || fail "cancel Rules List item replacement"

reset_mock rules-lists
CF_ACCOUNT_ID="$rules_account_id" "$cf" list items replace "$ip_list_id" \
  --file "$test_dir/list-items.json" --force >/dev/null
jq -e '. == [{ip:"203.0.113.10",comment:"Replacement"}]' \
  "$MOCK_CURL_BODY_LOG" >/dev/null || fail "replace Rules List items"

reset_mock rules-lists
CF_ACCOUNT_ID="$rules_account_id" "$cf" list items delete "$ip_list_id" \
  "$item_id" --force >/dev/null
jq -e --arg id "$item_id" '. == {items:[{id:$id}]}' "$MOCK_CURL_BODY_LOG" >/dev/null \
  || fail "delete Rules List items payload"

reset_mock rules-lists
CF_ACCOUNT_ID="$rules_account_id" "$cf" list items clear "$ip_list_id" --force >/dev/null
jq -e '. == []' "$MOCK_CURL_BODY_LOG" >/dev/null || fail "clear Rules List items payload"

reset_mock rules-lists
output="$(CF_ACCOUNT_ID="$rules_account_id" "$cf" list status "$operation_id")"
[[ "$output" == "operation $operation_id  status=completed  completed=2" ]] \
  || fail "Rules List bulk operation status"
pass "Rules List items support every kind, bulk replacement, deletion, clearing, and status"

rm -f "$CF_CONFIG_FILE"
continue_mock json
