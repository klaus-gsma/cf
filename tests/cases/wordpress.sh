# Managed WordPress HTML cache policy behavior.

reset_mock wordpress
output="$("$cf" cache wordpress status --zone "$zone_id" --json)"
printf '%s' "$output" | jq -e '
  .configured == false
  and .healthy == false
  and .hosts == []
  and .zone.name == "example.com"
' >/dev/null || fail "unconfigured WordPress status"
tty_output="$(run_in_tty "$cf" cache wordpress status --zone "$zone_id" --json | clean_tty_capture)"
printf '%s' "$tty_output" | jq -e '.configured == false and .zone.name == "example.com"' >/dev/null \
  || fail "terminal WordPress JSON status"
[[ "$tty_output" == *$'\n'* ]] || fail "terminal WordPress JSON status was not pretty-printed"
if grep -Eq '^METHOD=(POST|PUT|PATCH|DELETE)$' "$MOCK_CURL_LOG"; then
  fail "unconfigured WordPress status mutated Cloudflare"
fi
pass "WordPress status handles an unconfigured zone without mutation and formats terminal JSON"

reset_mock wordpress
output="$("$cf" cache wordpress plan www.example.com --zone "$zone_id" --json)"
printf '%s' "$output" | jq -e '
  .zone.name == "example.com"
  and .hosts == ["www.example.com"]
  and .settings == {
    edge_ttl:900,
    stale_while_revalidate:30,
    stale_if_error:86400
  }
  and ([.request[].ref, .response[].ref] | sort) == ([
    "cf_wordpress_html_cache_candidates_v1",
    "cf_wordpress_html_cache_dynamic_bypass_v1",
    "cf_wordpress_html_cache_safe_response_v1",
    "cf_wordpress_html_cache_unsafe_response_v1"
  ] | sort)
  and ([.request[].expression, .response[].expression] | all(length <= 4096))
  and ([.request[].expression, .response[].expression] | all(contains(" matches ") | not))
  and .request.candidate.action_parameters == {
    cache:true,
    edge_ttl:{mode:"bypass_by_default"}
  }
  and (.request.candidate.action_parameters | has("cache_key") | not)
  and (.request.candidate.action_parameters | has("vary") | not)
  and (.request.candidate.action_parameters | has("browser_ttl") | not)
  and (.request.candidate.action_parameters | has("serve_stale") | not)
  and (.request.candidate.action_parameters | has("origin_cache_control") | not)
  and ([.request[].expression, .response[].expression] | all(contains("http.request.uri.query") | not))
  and ([.request[].expression, .response[].expression] | all(contains("http.request.uri.args") | not))
  and ([.request[].expression, .response[].expression] | all(contains("utm_source") | not))
  and (.request.bypass.expression | contains("/checkout"))
  and (.request.bypass.expression | contains("woocommerce_items_in_cart"))
  and .response.unsafe_response.action_parameters["no-store"].cloudflare_only == true
' >/dev/null || fail "WordPress plan policy"
if grep -Eq '^METHOD=(POST|PUT|PATCH|DELETE)$' "$MOCK_CURL_LOG"; then
  fail "WordPress plan mutated Cloudflare"
fi
pass "WordPress plan builds a Free-plan-compatible fail-closed policy without mutation"

reset_mock wordpress
output="$(CF_ZONE_ID='' "$cf" cache wordpress plan www.example.com --json)"
printf '%s' "$output" | jq -e '
  .zone == {id:"0123456789abcdef0123456789abcdef",name:"example.com"}
  and .hosts == ["www.example.com"]
' >/dev/null || fail "WordPress automatic zone detection"
grep -Fq '/zones?per_page=50&page=1' "$MOCK_CURL_LOG" || fail "WordPress zone-list lookup"
if grep -Eq '^METHOD=(POST|PUT|PATCH|DELETE)$' "$MOCK_CURL_LOG"; then
  fail "WordPress automatic zone detection mutated Cloudflare"
fi
pass "WordPress plan auto-detects the best matching zone from its hosts"

reset_mock wordpress
output="$("$cf" cache wordpress plan www.example.com --zone "$zone_id" \
  --edge-ttl 1200 \
  --bypass-cookie member_session_ \
  --bypass-path /members \
  --json)"
printf '%s' "$output" | jq -e '
  .settings.edge_ttl == 1200
  and (.request.candidate.action_parameters | keys | sort) == ["cache", "edge_ttl"]
  and (.request.bypass.expression | contains("member_session_"))
  and (.request.bypass.expression | contains("/members"))
' >/dev/null || fail "custom WordPress policy options"
pass "WordPress plans support custom bypasses and TTLs with the default full-URL cache key"

reset_mock wordpress
if "$cf" cache wordpress plan www.example.com --zone "$zone_id" --ignore-query-param ref >"$test_dir/stdout" 2>"$test_dir/stderr"; then
  fail "WordPress tracking parameters must not be managed by Cache Rules"
fi
grep -Fq 'Unknown WordPress cache argument: --ignore-query-param' "$test_dir/stderr" \
  || fail "removed WordPress query option error"
if grep -Eq '^METHOD=(POST|PUT|PATCH|DELETE)$' "$MOCK_CURL_LOG"; then
  fail "removed WordPress query option mutated Cloudflare"
fi
pass "WordPress Cache Rules reject query-parameter policy options owned by the Worker"

reset_mock wordpress
if "$cf" cache wordpress apply www.example.com --zone "$zone_id" --dry-run --purge >"$test_dir/stdout" 2>"$test_dir/stderr"; then
  fail "WordPress dry-run and purge must conflict"
fi
grep -Fq 'either --dry-run or --purge' "$test_dir/stderr" || fail "WordPress dry-run purge conflict details"
if grep -Eq '^METHOD=(POST|PUT|PATCH|DELETE)$' "$MOCK_CURL_LOG"; then
  fail "invalid WordPress dry-run purge combination mutated Cloudflare"
fi
pass "WordPress apply rejects conflicting dry-run and purge options"

reset_mock wordpress
if "$cf" cache wordpress apply www.other.example --zone "$zone_id" >"$test_dir/stdout" 2>"$test_dir/stderr"; then
  fail "WordPress host outside the zone must fail"
fi
grep -Fq "is not within Cloudflare zone 'example.com'" "$test_dir/stderr" || fail "WordPress zone mismatch details"
if grep -Eq '^METHOD=(POST|PUT|PATCH|DELETE)$' "$MOCK_CURL_LOG"; then
  fail "WordPress zone mismatch mutated Cloudflare"
fi
pass "WordPress apply verifies zone IDs against every hostname before mutation"

reset_mock wordpress
output="$("$cf" cache wordpress apply www.example.com --zone "$zone_id" --purge --json)"
printf '%s' "$output" | jq -e '
  .healthy == true
  and .hosts == ["www.example.com"]
  and .settings == {
    edge_ttl:900,
    stale_while_revalidate:30,
    stale_if_error:86400
  }
  and .order.request_pair_last == true
  and .order.response_pair_last == true
  and .applied == true
  and .purged == true
  and .purged_hosts == ["www.example.com"]
' >/dev/null || fail "WordPress apply status"
jq -e '
  [.request.rules[].ref] == [
    "cf_wordpress_html_cache_candidates_v1",
    "cf_wordpress_html_cache_dynamic_bypass_v1"
  ]
  and [.response.rules[].ref] == [
    "cf_wordpress_html_cache_safe_response_v1",
    "cf_wordpress_html_cache_unsafe_response_v1"
  ]
' "$MOCK_CURL_STATE_FILE" >/dev/null || fail "WordPress managed rule ordering"
first_mutation_url="$(awk '/^METHOD=(POST|PUT|PATCH|DELETE)$/{mutation=1; next} mutation && /^URL=/{sub(/^URL=/, ""); print; exit}' "$MOCK_CURL_LOG")"
[[ "$first_mutation_url" == *'/rulesets' ]] || fail "WordPress first mutation URL"
first_mutation_body="$(awk '/^METHOD=(POST|PUT|PATCH|DELETE)$/{mutation=1; next} mutation && /^BODY=/{sub(/^BODY=/, ""); print; exit}' "$MOCK_CURL_LOG")"
[[ "$(printf '%s' "$first_mutation_body" | jq -r '.phase // empty')" == "http_response_cache_settings" ]] \
  || fail "WordPress response guards were not deployed first"
pass "WordPress apply deploys response guards first, orders rules, and optionally purges"

continue_mock wordpress
output="$("$cf" cache wordpress status --zone "$zone_id" --json)"
printf '%s' "$output" | jq -e '
  .zone.name == "example.com"
  and .healthy == true
  and .scope_hosts_consistent == true
  and .hosts == ["www.example.com"]
' >/dev/null \
  || fail "WordPress status"
if grep -Eq '^METHOD=(POST|PUT|PATCH|DELETE)$' "$MOCK_CURL_LOG"; then
  fail "WordPress status mutated Cloudflare"
fi
pass "WordPress status reports managed-rule health without mutation"

continue_mock wordpress
jq -c '
  .request.rules |= map(
    if .ref=="cf_wordpress_html_cache_candidates_v1"
    then .expression = "(" + .expression + " and http.request.uri.query eq \"\")"
    else . end
  )
' "$MOCK_CURL_STATE_FILE" >"$MOCK_CURL_STATE_FILE.tmp"
mv "$MOCK_CURL_STATE_FILE.tmp" "$MOCK_CURL_STATE_FILE"
output="$("$cf" cache wordpress status --zone "$zone_id" --json)"
printf '%s' "$output" | jq -e '.configured == true and .healthy == false' >/dev/null \
  || fail "WordPress drift health"
continue_mock wordpress
output="$("$cf" cache wordpress apply www.example.com --zone "$zone_id" --json)"
printf '%s' "$output" | jq -e '.healthy == true' >/dev/null || fail "WordPress drift repair"
[[ "$(grep -c '^METHOD=PATCH$' "$MOCK_CURL_LOG")" -eq 1 ]] || fail "WordPress drift repair mutation count"
pass "WordPress status detects legacy query filtering and apply repairs it in place"

continue_mock wordpress
output="$("$cf" cache wp apply www.example.com --zone "$zone_id" --json)"
printf '%s' "$output" | jq -e '.healthy == true and .purged == false' >/dev/null || fail "idempotent WordPress apply output"
if grep -Eq '^METHOD=(POST|PUT|PATCH|DELETE)$' "$MOCK_CURL_LOG"; then
  fail "unchanged WordPress apply performed a mutation"
fi
pass "WordPress apply is idempotent and the wp alias is supported"

continue_mock wordpress
output="$("$cf" cache wordpress apply events.example.com --zone "$zone_id" --json)"
printf '%s' "$output" | jq -e '.healthy == true and .hosts == ["events.example.com"]' >/dev/null \
  || fail "WordPress authoritative host update"
jq -e '
  ([.request.rules[], .response.rules[]] | all(.expression | contains("events.example.com")))
  and ([.request.rules[], .response.rules[]] | all(.expression | contains("www.example.com") | not))
' "$MOCK_CURL_STATE_FILE" >/dev/null || fail "WordPress old host removal"
if grep -Fq 'METHOD=POST' "$MOCK_CURL_LOG"; then
  fail "WordPress host update recreated managed rules"
fi
pass "WordPress updates preserve rule IDs and replace the authoritative host list"

continue_mock wordpress
output="$("$cf" cache wordpress purge --zone "$zone_id" --json)"
printf '%s' "$output" | jq -e '.hosts == ["events.example.com"] and .purged == true' >/dev/null \
  || fail "WordPress managed-host purge"
grep -Fq '/purge_cache' "$MOCK_CURL_LOG" || fail "WordPress purge endpoint"
pass "WordPress purge discovers and purges the currently managed hosts"

continue_mock wordpress
output="$("$cf" cache wordpress remove --zone "$zone_id" --dry-run --json)"
printf '%s' "$output" | jq -e '.would_remove == 4' >/dev/null || fail "WordPress removal preview"
if grep -Fq 'METHOD=DELETE' "$MOCK_CURL_LOG"; then fail "WordPress dry-run removed rules"; fi
continue_mock wordpress
if "$cf" cache wordpress remove --zone "$zone_id" >"$test_dir/stdout" 2>"$test_dir/stderr"; then
  fail "WordPress removal without confirmation must fail"
fi
grep -Fq 'without --yes' "$test_dir/stderr" || fail "WordPress removal confirmation message"
continue_mock wordpress
output="$("$cf" cache wordpress remove --zone "$zone_id" --yes --json)"
printf '%s' "$output" | jq -e '.removed == 4' >/dev/null || fail "WordPress removal"
jq -e '(.request.rules | length)==0 and (.response.rules | length)==0' "$MOCK_CURL_STATE_FILE" >/dev/null \
  || fail "WordPress managed rules remain after removal"
[[ "$(grep -c '^METHOD=DELETE$' "$MOCK_CURL_LOG")" -eq 4 ]] || fail "WordPress removal delete count"
pass "WordPress removal previews by default and deletes only managed rules with confirmation"

reset_mock wordpress
wp_hosts=()
for ((wp_i = 0; wp_i < 101; wp_i++)); do
  wp_hosts+=("host$wp_i.example.com")
done
output="$("$cf" cache wordpress purge --zone "$zone_id" --json "${wp_hosts[@]}" host0.example.com)"
printf '%s' "$output" | jq -e '.purged and (.purged_hosts | length == 101) and (.purged_hosts == .hosts)' >/dev/null \
  || fail "WordPress batched purge report"
sed -n 's/^BODY=//p' "$MOCK_CURL_LOG" | jq -se 'map(.hosts | length) == [100,1] and ([.[].hosts[]] | unique | length == 101)' >/dev/null \
  || fail "WordPress purge request sizes or repeated hosts"
pass "WordPress purge splits large host lists and visits each host once"
