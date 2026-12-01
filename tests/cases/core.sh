# Cross-command security, placeholder, and help behavior.

reset_mock json
if "$cf" api https://example.com/steal >"$test_dir/stdout" 2>"$test_dir/stderr"; then
  fail "external URL must be rejected"
fi
[[ ! -s "$MOCK_CURL_LOG" ]] || fail "external URL reached curl"
pass "API tokens cannot be sent to another origin"

reset_mock json
dry_run="$("$cf" api /zones --dry-run)"
[[ "$dry_run" == *'Authorization: Bearer <redacted>'* ]] || fail "dry-run token redaction"
[[ ! -s "$MOCK_CURL_LOG" ]] || fail "dry run reached curl"
pass "dry-run output redacts the token and sends no request"

reset_mock json
dry_run="$("$cf" api '/accounts/{account_id}/zones/{zone_id}' --account "$account_id" --zone "$zone_id" --dry-run)"
[[ "$dry_run" == *"/accounts/$account_id/zones/$zone_id"* ]] || fail "ID placeholder expansion"
[[ ! -s "$MOCK_CURL_LOG" ]] || fail "ID placeholder dry run reached curl"
pass "account and zone ID placeholders"

CF_API_TOKEN='' "$cf" --help >/dev/null
CF_API_TOKEN='' "$cf" auth --help >/dev/null
CF_API_TOKEN='' "$cf" auth verify --help >/dev/null
CF_API_TOKEN='' "$cf" api --help >/dev/null
CF_API_TOKEN='' "$cf" cache wordpress --help >/dev/null
CF_API_TOKEN='' "$cf" cache wordpress apply --help >/dev/null
pass "help works without credentials"

reset_mock json
if env -u CF_RUN_LIVE_SMOKE "$repo_dir/tests/smoke-readonly.sh" \
  >"$test_dir/stdout" 2>"$test_dir/stderr"; then
  fail "live smoke tests must require explicit opt-in"
fi
grep -Fq 'Live Cloudflare smoke tests are disabled' "$test_dir/stderr" \
  || fail "live smoke opt-in diagnostic"
[[ ! -s "$MOCK_CURL_LOG" ]] || fail "disabled live smoke tests reached curl"
pass "live Cloudflare smoke tests are disabled by default"
