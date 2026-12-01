# Workers KV value reads and writes.

reset_mock kv
account_id="abcdef0123456789abcdef0123456789"
namespace_id="fedcba9876543210fedcba9876543210"
output="$("$cf" kv get "$namespace_id" greeting --account "$account_id")"
[[ "$output" == "raw-kv-value" ]] || fail "KV raw value"
pass "KV raw value retrieval"

reset_mock kv
output="$("$cf" kv set "$namespace_id" greeting 'hello world' --account "$account_id")"
[[ "$output" == "set 'greeting'" ]] || fail "KV set output"
[[ "$(<"$MOCK_CURL_BODY_LOG")" == "hello world" ]] || fail "KV set body"
pass "KV value writes"
