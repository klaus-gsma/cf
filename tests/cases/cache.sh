# Cache Rules behavior outside the managed WordPress policy.

reset_mock cache-forbidden
zone_id="0123456789abcdef0123456789abcdef"
if "$cf" cache rules list --zone "$zone_id" >"$test_dir/stdout" 2>"$test_dir/stderr"; then
  fail "cache authorization errors must fail"
fi
grep -Fq 'cache access denied' "$test_dir/stderr" || fail "cache authorization details"
if grep -Fq 'METHOD=POST' "$MOCK_CURL_LOG"; then
  fail "cache authorization failure attempted ruleset creation"
fi
pass "cache errors are not mistaken for a missing ruleset"

reset_mock cache-forbidden
if "$cf" cache rules add --zone "$zone_id" --expression 'true' >"$test_dir/stdout" 2>"$test_dir/stderr"; then
  fail "cache add authorization errors must fail"
fi
if grep -Fq 'METHOD=POST' "$MOCK_CURL_LOG"; then
  fail "cache authorization failure attempted ruleset creation"
fi
pass "cache add never creates after a failed ruleset lookup"

reset_mock cache-missing
[[ "$("$cf" cache rules list --zone "$zone_id")" == "no cache rules found" ]] || fail "missing cache ruleset"
pass "a genuine missing cache ruleset remains an empty list"
