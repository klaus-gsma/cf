# Generic API transport and authentication behavior.

reset_mock json
output="$("$cf" api /zones --query 'name=a b' --result)"
[[ "$(printf '%s' "$output" | jq -r '.ok')" == "true" ]] || fail "result extraction"
grep -Fq 'URL=https://api.cloudflare.com/client/v4/zones?name=a%20b' "$MOCK_CURL_LOG" || fail "query encoding"
grep -Fq 'HEADER=Authorization: Bearer test-token' "$MOCK_CURL_LOG" || fail "bearer authentication"
pass "GET, query encoding, authentication, and result extraction"

reset_mock json
expected='{"success":true,"errors":[],"messages":[],"result":{"ok":true}}'
output="$("$cf" api /zones)"
[[ "$output" == "$expected" ]] || fail "redirected JSON response changed"
tty_output="$(run_in_tty "$cf" api /zones | clean_tty_capture)"
printf '%s' "$tty_output" | jq -e '.success == true and .result.ok == true' >/dev/null \
  || fail "terminal JSON response"
[[ "$tty_output" == *$'\n'* ]] || fail "terminal JSON response was not pretty-printed"
pass "terminal API JSON is pretty-printed while redirected JSON stays unchanged"

reset_mock binary
tty_output="$(run_in_tty "$cf" api /download | clean_tty_capture)"
[[ "$tty_output" == "binary-response" ]] || fail "terminal raw response changed"
pass "terminal non-JSON API responses remain unchanged"

reset_mock json
env -u CF_API_TOKEN CLOUDFLARE_API_TOKEN='alias-token' \
  "$cf" api /user/tokens/verify >/dev/null
grep -Fq 'HEADER=Authorization: Bearer alias-token' "$MOCK_CURL_LOG" || fail "standard token alias"
pass "standard CLOUDFLARE_API_TOKEN authentication"

reset_mock json
dotenv_file="$test_dir/safe-dotenv.env"
printf '%s\n' \
  'BASE_TOKEN=dotenv-token' \
  'CF_API_TOKEN="${BASE_TOKEN:-fallback-token}" # safe trailing comment' \
  >"$dotenv_file"
env -u CF_API_TOKEN -u CLOUDFLARE_API_TOKEN \
  CF_CONFIG_FILE="$dotenv_file" "$cf" api /zones >/dev/null
grep -Fq 'HEADER=Authorization: Bearer dotenv-token' "$MOCK_CURL_LOG" \
  || fail "safe dotenv fallback and quoted comment"
pass "configuration supports safe shell-style fallbacks and quoted trailing comments"

reset_mock json
env -u CLOUDFLARE_API_TOKEN -u CF_API_KEY -u CF_API_EMAIL \
  CF_API_TOKEN='' \
  CLOUDFLARE_API_KEY='global-api-key' \
  CLOUDFLARE_EMAIL='admin@example.com' \
  "$cf" api /zones >/dev/null
grep -Fq 'HEADER=X-Auth-Email: admin@example.com' "$MOCK_CURL_LOG" \
  || fail "Global API Key email header"
grep -Fq 'HEADER=X-Auth-Key: global-api-key' "$MOCK_CURL_LOG" \
  || fail "Global API Key header"
! grep -Fq 'HEADER=Authorization:' "$MOCK_CURL_LOG" \
  || fail "Global API Key request also sent bearer authentication"
pass "Global API Key authentication uses Cloudflare's email and key headers"

reset_mock json
CLOUDFLARE_API_KEY='ignored-global-key' CLOUDFLARE_EMAIL='ignored@example.com' \
  "$cf" api /zones >/dev/null
grep -Fq 'HEADER=Authorization: Bearer test-token' "$MOCK_CURL_LOG" \
  || fail "API token precedence"
! grep -Fq 'HEADER=X-Auth-' "$MOCK_CURL_LOG" \
  || fail "Global API Key headers were sent alongside an API token"
pass "API tokens take precedence over Global API Keys"

reset_mock json
if env -u CLOUDFLARE_API_TOKEN -u CF_API_KEY -u CF_API_EMAIL \
  CF_API_TOKEN='' \
  CLOUDFLARE_API_KEY='incomplete-global-key' \
  CLOUDFLARE_EMAIL='' \
  "$cf" api /zones >"$test_dir/stdout" 2>"$test_dir/stderr"; then
  fail "incomplete Global API Key credentials must fail"
fi
grep -Fq 'requires both CLOUDFLARE_API_KEY and CLOUDFLARE_EMAIL' "$test_dir/stderr" \
  || fail "incomplete Global API Key error"
[[ ! -s "$MOCK_CURL_LOG" ]] || fail "incomplete Global API Key credentials reached curl"
pass "Global API Key authentication requires both values"

reset_mock json
dry_run="$(env -u CLOUDFLARE_API_TOKEN -u CF_API_KEY -u CF_API_EMAIL \
  CF_API_TOKEN='' \
  CLOUDFLARE_API_KEY='dry-run-global-key' \
  CLOUDFLARE_EMAIL='dry-run@example.com' \
  "$cf" api /zones --dry-run)"
[[ "$dry_run" == *'X-Auth-Email: <redacted>'* \
  && "$dry_run" == *'X-Auth-Key: <redacted>'* \
  && "$dry_run" != *'dry-run-global-key'* \
  && "$dry_run" != *'dry-run@example.com'* ]] \
  || fail "Global API Key dry-run redaction"
[[ ! -s "$MOCK_CURL_LOG" ]] || fail "Global API Key dry run reached curl"
pass "dry-run output redacts Global API Key credentials"

for managed_header in Authorization X-Auth-Email X-Auth-Key; do
  reset_mock json
  if "$cf" api /zones --header "$managed_header: attacker-controlled" \
    >"$test_dir/stdout" 2>"$test_dir/stderr"; then
    fail "$managed_header override must fail"
  fi
  grep -Fq 'is managed by cf and cannot be overridden' "$test_dir/stderr" \
    || fail "$managed_header override error"
  [[ ! -s "$MOCK_CURL_LOG" ]] || fail "$managed_header override reached curl"
done
pass "generic headers cannot override either authentication scheme"

reset_mock accounts
env -u CLOUDFLARE_API_TOKEN -u CF_API_KEY -u CF_API_EMAIL \
  CF_API_TOKEN='' \
  CLOUDFLARE_API_KEY='completion-global-key' \
  CLOUDFLARE_EMAIL='completion@example.com' \
  "$cf" completion refresh-accounts >/dev/null
grep -Fq 'HEADER=X-Auth-Email: completion@example.com' "$MOCK_CURL_LOG" \
  || fail "completion Global API Key email header"
grep -Fq 'HEADER=X-Auth-Key: completion-global-key' "$MOCK_CURL_LOG" \
  || fail "completion Global API Key header"
pass "completion account refresh supports Global API Key authentication"

reset_mock auth
output="$("$cf" auth verify)"
[[ "$output" == 'API token: active  id=0123456789abcdef0123456789abcdef  expires=2030-01-01T00:00:00Z' ]] \
  || fail "API token verification output"
grep -Fq 'URL=https://api.cloudflare.com/client/v4/user/tokens/verify' "$MOCK_CURL_LOG" \
  || fail "API token verification endpoint"
pass "auth verify uses the token verification endpoint for API tokens"

reset_mock auth
output="$(env -u CLOUDFLARE_API_TOKEN -u CF_API_KEY -u CF_API_EMAIL \
  CF_API_TOKEN='' \
  CLOUDFLARE_API_KEY='global-api-key' \
  CLOUDFLARE_EMAIL='admin@example.com' \
  "$cf" auth verify)"
[[ "$output" == 'Global API Key: active  user=admin@example.com  id=fedcba9876543210fedcba9876543210' ]] \
  || fail "Global API Key verification output"
grep -Fq 'URL=https://api.cloudflare.com/client/v4/user' "$MOCK_CURL_LOG" \
  || fail "Global API Key verification endpoint"
grep -Fq 'HEADER=X-Auth-Key: global-api-key' "$MOCK_CURL_LOG" \
  || fail "Global API Key verification authentication"
pass "auth verify uses the user endpoint for Global API Keys"

reset_mock auth
output="$(env -u CLOUDFLARE_API_TOKEN -u CF_API_KEY -u CF_API_EMAIL \
  CF_API_TOKEN='' \
  CLOUDFLARE_API_KEY='global-api-key' \
  CLOUDFLARE_EMAIL='admin@example.com' \
  "$cf" auth verify --json)"
printf '%s' "$output" | jq -e '.success == true and .result.email == "admin@example.com"' >/dev/null \
  || fail "Global API Key verification JSON"
pass "auth verify can return Cloudflare's complete JSON response"

reset_mock auth
if env -u CLOUDFLARE_API_TOKEN -u CF_API_KEY -u CF_API_EMAIL \
  CF_API_TOKEN='' \
  CLOUDFLARE_API_KEY='global-api-key' \
  CLOUDFLARE_EMAIL='admin@example.com' \
  "$cf" api /user/tokens/verify >"$test_dir/stdout" 2>"$test_dir/stderr"; then
  fail "Global API Key token verification endpoint must fail locally"
fi
grep -Fq '/user/tokens/verify accepts API Token authentication only' "$test_dir/stderr" \
  || fail "Global API Key token verification diagnostic"
grep -Fq "use 'cf auth verify'" "$test_dir/stderr" \
  || fail "Global API Key verification replacement command"
[[ ! -s "$MOCK_CURL_LOG" ]] || fail "invalid Global API Key verification reached curl"
pass "token-only verification produces an authentication-aware diagnostic"

reset_mock json
output="$("$cf" api /example --data '{"answer":42}' --result)"
[[ "$(jq -r '.answer' "$MOCK_CURL_BODY_LOG")" == "42" ]] || fail "JSON request body"
grep -Fq 'METHOD=POST' "$MOCK_CURL_LOG" || fail "POST inference"
grep -Fq 'HEADER=Content-Type: application/json' "$MOCK_CURL_LOG" || fail "JSON content type"
pass "JSON requests infer POST and set the content type"

reset_mock json
printf '{"stdin":true}' | "$cf" api /example --data - >/dev/null
jq -e '.stdin == true' "$MOCK_CURL_BODY_LOG" >/dev/null || fail "JSON stdin body"
pass "JSON request bodies from stdin"

reset_mock json
"$cf" api POST /upload --form 'file=@image.png' >/dev/null
grep -Fq 'FORM=file=@image.png' "$MOCK_CURL_LOG" || fail "multipart form"
pass "multipart form requests"

reset_mock binary
"$cf" api /download --output "$test_dir/download.bin"
[[ "$(<"$test_dir/download.bin")" == "binary-response" ]] || fail "binary output"
pass "raw and binary responses"

reset_mock page
output="$("$cf" api /items --paginate)"
printf '%s' "$output" | jq -e 'map(.id) == [1, 2]' >/dev/null || fail "page pagination"
[[ "$(grep -c '^METHOD=GET$' "$MOCK_CURL_LOG")" -eq 2 ]] || fail "page request count"
pass "page-number pagination"

reset_mock cursor
output="$("$cf" api /items --paginate)"
printf '%s' "$output" | jq -e '. == ["a", "b"]' >/dev/null || fail "cursor pagination"
grep -Fq 'cursor=next' "$MOCK_CURL_LOG" || fail "cursor query"
pass "cursor pagination"

reset_mock count-only
output="$("$cf" api /items --paginate --jq 'length')"
[[ "$output" == 2 && "$(grep -c '^METHOD=GET$' "$MOCK_CURL_LOG")" -eq 2 ]] \
  || fail "count-only pagination should combine both pages before jq"
pass "total_count pagination without total_pages"

reset_mock repeated-cursor
if "$cf" api /items --paginate --max-pages 3 >"$test_dir/stdout" 2>"$test_dir/stderr"; then
  fail "repeated cursor accepted"
fi
[[ ! -s "$test_dir/stdout" && "$(grep -c '^METHOD=GET$' "$MOCK_CURL_LOG")" -eq 2 ]] \
  || fail "repeated cursor produced partial output or extra requests"
grep -Fq 'repeated a pagination cursor' "$test_dir/stderr" || fail "missing cursor error"
pass "repeated cursors fail before publishing results"

reset_mock retry
output="$("$cf" api /retry --result)"
[[ "$(printf '%s' "$output" | jq -r '.ok')" == "true" ]] || fail "retry result"
[[ "$(<"$MOCK_CURL_COUNT_FILE")" -eq 2 ]] || fail "retry count"
pass "GET retries honor Retry-After after HTTP 429"

reset_mock error
if "$cf" api /forbidden >"$test_dir/stdout" 2>"$test_dir/stderr"; then
  fail "HTTP errors must fail"
fi
grep -Fq 'HTTP 403' "$test_dir/stderr" || fail "HTTP status error"
grep -Fq '[10000] denied' "$test_dir/stderr" || fail "Cloudflare error details"
if grep -Fq 'unbound variable' "$test_dir/stderr"; then fail "error cleanup referenced an unset variable"; fi
pass "HTTP errors preserve Cloudflare error details"

reset_mock error
printf 'keep-existing' >"$test_dir/existing.out"
if "$cf" api /forbidden --output "$test_dir/existing.out" 2>"$test_dir/stderr"; then
  fail "HTTP error with output must fail"
fi
[[ "$(<"$test_dir/existing.out")" == "keep-existing" ]] || fail "failed request replaced output"
pass "failed downloads do not overwrite the requested output"

reset_mock false-envelope
if "$cf" api /logical-failure >"$test_dir/stdout" 2>"$test_dir/stderr"; then
  fail "false success envelope must fail"
fi
grep -Fq '[9000] logical failure' "$test_dir/stderr" || fail "logical error details"
pass "unsuccessful 2xx envelopes fail"
