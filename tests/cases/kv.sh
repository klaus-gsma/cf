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

reset_mock kv-bulk-partial
if "$cf" kv delete "$namespace_id" '*' --account "$account_id" --yes >"$test_dir/stdout" 2>"$test_dir/stderr"; then
  fail "KV partial deletion reported success"
fi
grep -Fq 'Delete incomplete. Confirmed 1' "$test_dir/stderr" || fail "missing partial count"
! grep -q '^deleted' "$test_dir/stdout" || fail "unexpected KV completion message"
[[ "$(grep -c '^METHOD=POST$' "$MOCK_CURL_LOG")" -eq 1 ]] || fail "retried unknown KV failures"
pass "KV deletion reports short counts without guessing which keys to retry"
