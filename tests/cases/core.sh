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
(
  unset CF_ACCOUNT_ID
  export CF_CONFIG_FILE="$test_dir/dashboard.env" CF_API_TOKEN=""
  saved_id=abcdef0123456789abcdef0123456789
  other_id=0123456789abcdef0123456789abcdef
  "$cf" use "$saved_id" >/dev/null
  [[ "$("$cf" use)" == *"$saved_id"* ]] || fail "show saved account without credentials"
  if "$cf" use '' >"$test_dir/stdout" 2>"$test_dir/stderr"; then
    fail "blank account must not silently reuse the default"
  fi

  # Restrict browser discovery to the fake opener, even on a desktop machine.
  mkdir "$test_dir/browser"
  export MOCK_BROWSER_LOG="$test_dir/browser/opened"
  cat >"$test_dir/browser/open" <<'EOF'
#!/bin/sh
echo "$1" >> "$MOCK_BROWSER_LOG"
EOF
  chmod +x "$test_dir/browser/open"
  ln -s open "$test_dir/browser/xdg-open"
  check_dashboard() {
    local id="$1" status=0
    shift
    : >"$MOCK_BROWSER_LOG"
    PATH="$test_dir/browser" "$cf" aig "$@" >"$test_dir/stdout" 2>"$test_dir/stderr" || status=$?
    [[ "$status" == 1 && ! -s "$test_dir/stdout" &&
       "$(cat "$MOCK_BROWSER_LOG")" == "https://dash.cloudflare.com/$id/ai/ai-gateway/credits" ]] \
      || fail "dashboard handoff for $*"
    grep -Fq 'Confirm and pay' "$test_dir/stderr" || fail "missing dashboard instructions"
  }
  check_dashboard "$saved_id" topup --json
  CF_ACCOUNT_ID="$other_id" check_dashboard "$other_id" topup
  check_dashboard "$other_id" billing topup --account-id="$other_id"
  "$cf" use --clear >/dev/null
  [[ "$("$cf" use)" == "No default Cloudflare account is selected." ]] || fail "clear saved account"
  check_dashboard "$other_id" topup --account "$other_id"
  if CF_ACCOUNT_ID="$saved_id" "$cf" aig billing >"$test_dir/stdout" 2>"$test_dir/stderr"; then
    fail "billing balance requires credentials"
  fi
  grep -Fq 'CF_API_TOKEN' "$test_dir/stderr" || fail "billing balance authentication diagnostic"
  [[ ! -s "$MOCK_CURL_LOG" ]] || fail "local account selection or dashboard handoff reached curl"
)
pass "saved and explicit account IDs work without credentials for dashboard top-ups"

reset_mock json
if env -u CF_RUN_LIVE_SMOKE "$repo_dir/tests/smoke-readonly.sh" \
  >"$test_dir/stdout" 2>"$test_dir/stderr"; then
  fail "live smoke tests must require explicit opt-in"
fi
grep -Fq 'Live Cloudflare smoke tests are disabled' "$test_dir/stderr" \
  || fail "live smoke opt-in diagnostic"
[[ ! -s "$MOCK_CURL_LOG" ]] || fail "disabled live smoke tests reached curl"
pass "live Cloudflare smoke tests are disabled by default"
