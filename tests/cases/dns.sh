# DNS reads, writes, deletion safeguards, and CNAME resolution.

reset_mock dns
output="$("$cf" dns get www.example.com A --zone "$zone_id")"
[[ "$output" == *'A www.example.com -> 192.0.2.1'* ]] || fail "DNS get output"
pass "DNS record lookup"

for picker_response in decline confirm; do
  reset_mock dns-delete
  TERM=xterm python3 "$repo_dir/tests/dns-delete-picker.py" address "$picker_response" "$cf" \
    dns delete www.example.com A --zone "$zone_id" \
    || fail "A record picker $picker_response"
  if [[ "$picker_response" == confirm ]]; then
    [[ "$(grep -c '^METHOD=DELETE$' "$MOCK_CURL_LOG")" -eq 1 ]] || fail "A record picker deletion count"
    grep -Fq '/dns_records/a-record-2' "$MOCK_CURL_LOG" || fail "A record picker missed the selected address"
  else
    ! grep -Fq 'METHOD=DELETE' "$MOCK_CURL_LOG" || fail "declined DNS deletion mutated records"
  fi
done
pass "A record deletion lets you select a specific address and requires confirmation"

reset_mock dns-delete
output="$("$cf" dns rm WWW.EXAMPLE.COM a --zone "$zone_id" -f 2>"$test_dir/stderr")"
[[ "$(printf '%s\n' "$output" | grep -c '^deleted A ')" -eq 2 ]] \
  || fail "forced DNS deletion output count"
grep -Fq '/dns_records/a-record-1' "$MOCK_CURL_LOG" || fail "first DNS record deletion"
grep -Fq '/dns_records/a-record-2' "$MOCK_CURL_LOG" || fail "second DNS record deletion"
! grep -Fq '/dns_records/txt-record' "$MOCK_CURL_LOG" || fail "type-filtered DNS deletion removed TXT"
! grep -Fq '/dns_records/other-record' "$MOCK_CURL_LOG" || fail "DNS deletion removed another hostname"
[[ "$(grep -c '^METHOD=DELETE$' "$MOCK_CURL_LOG")" -eq 2 ]] || fail "forced DNS deletion count"
[[ ! -s "$test_dir/stderr" ]] || fail "forced DNS deletion prompted for confirmation"
pass "dns rm -f deletes every exact hostname and type match"

reset_mock dns-delete
TERM=xterm python3 "$repo_dir/tests/dns-delete-picker.py" mixed confirm "$cf" \
  dns del www.example.com --zone "$zone_id" \
  || fail "untyped DNS picker"
[[ "$(grep -c '^METHOD=DELETE$' "$MOCK_CURL_LOG")" -eq 3 ]] \
  || fail "untyped DNS deletion count"
grep -Fq '/dns_records/txt-record' "$MOCK_CURL_LOG" || fail "untyped DNS deletion omitted TXT"
! grep -Fq '/dns_records/other-record' "$MOCK_CURL_LOG" || fail "untyped DNS deletion removed another hostname"
pass "untyped DNS deletion opens the picker for repeated records and can select multiple types"

reset_mock dns-delete
output="$(printf 'yes\n' | "$cf" dns delete other.example.com A --zone "$zone_id" 2>"$test_dir/stderr")"
[[ "$output" == *'id=other-record'* ]] || fail "single A deletion result"
grep -Fq 'Delete 1 DNS record? [y/N]' "$test_dir/stderr" || fail "single A record confirmation"
[[ "$(grep -c '^METHOD=DELETE$' "$MOCK_CURL_LOG")" -eq 1 ]] || fail "single A record deletion count"

reset_mock dns-delete
if printf 'n\n' | "$cf" dns delete child.www.example.com other.example.com A --zone "$zone_id" \
  >"$test_dir/stdout" 2>"$test_dir/stderr"; then
  fail "declined deletion at distinct owners must fail"
fi
grep -Fq 'Delete 2 DNS records? [y/N]' "$test_dir/stderr" || fail "distinct owner records did not use confirmation"
! grep -Fq 'METHOD=DELETE' "$MOCK_CURL_LOG" || fail "declined distinct owner deletion mutated records"
pass "single records and records of one type at separate owners use normal confirmation"

reset_mock dns-delete-mx-picker
TERM=xterm python3 "$repo_dir/tests/dns-delete-picker.py" mail confirm "$cf" \
  dns delete mail.example.com MX --zone "$zone_id" \
  || fail "MX record picker"
[[ "$(grep -c '^METHOD=GET$' "$MOCK_CURL_LOG")" -eq 2 ]] || fail "MX picker did not fetch both pages"
[[ "$(grep -c '^METHOD=DELETE$' "$MOCK_CURL_LOG")" -eq 1 ]] || fail "MX picker deletion count"
grep -Fq '/dns_records/mx-secondary' "$MOCK_CURL_LOG" || fail "MX picker missed the selected priority"
pass "MX deletion distinguishes priorities and can select records on later pages"

reset_mock dns-delete-mx-picker
if printf 'yes\n' | "$cf" dns delete mail.example.com MX --zone "$zone_id" \
  >"$test_dir/stdout" 2>"$test_dir/stderr"; then
  fail "MX deletion treated piped input as a selection"
fi
grep -Fq 'interactive terminal' "$test_dir/stderr" || fail "MX deletion missing non-interactive guidance"
! grep -Fq 'METHOD=DELETE' "$MOCK_CURL_LOG" || fail "piped MX deletion mutated records"

reset_mock dns-delete-mx-picker
"$cf" dns delete mail.example.com MX --zone "$zone_id" --yes >"$test_dir/stdout" 2>"$test_dir/stderr"
[[ "$(grep -c '^METHOD=DELETE$' "$MOCK_CURL_LOG")" -eq 2 ]] || fail "explicit bulk MX deletion count"
grep -Fq 'priority=0 mx.example.net' "$test_dir/stdout" || fail "missing primary MX priority"
grep -Fq 'priority=20 mx.example.net' "$test_dir/stdout" || fail "missing secondary MX priority"
[[ ! -s "$test_dir/stderr" ]] || fail "explicit bulk MX deletion prompted"
pass "repeated MX deletion uses a terminal picker or explicit bulk confirmation"

reset_mock dns-delete-mx-picker
output="$("$cf" dns delete mail.example.com MX --zone "$zone_id" --dry-run </dev/null)"
[[ "$output" == *"id=mx-primary"* && "$output" == *"id=mx-secondary"* ]] || fail "missing MX preview candidates"
output="$("$cf" dns delete mail.example.com MX --zone "$zone_id" --content mx.example.net --priority 0 --yes --dry-run)"
[[ "$output" == *"id=mx-primary"* && "$output" != *"id=mx-secondary"* ]] || fail "targeted MX preview"
! grep -Fq 'METHOD=DELETE' "$MOCK_CURL_LOG" || fail "MX preview deleted records"
pass "DNS deletion previews all matching IDs and respects exact MX priority zero"

reset_mock dns-delete
empty_type=""
if "$cf" dns delete www.example.com "$empty_type" --include-subdomains --zone "$zone_id" --yes \
  >"$test_dir/stdout" 2>"$test_dir/stderr"; then
  fail "empty type silently broadened deletion"
fi
grep -Fq 'cannot be empty' "$test_dir/stderr" || fail "empty type diagnostic"
if "$cf" dns import - --zone "$zone_id" --yes --comment --dry-run </dev/null \
  >"$test_dir/stdout" 2>"$test_dir/stderr"; then
  fail "missing DNS import comment accepted"
fi
grep -Fq -- '--comment requires' "$test_dir/stderr" || fail "missing comment diagnostic"
[[ ! -s "$MOCK_CURL_LOG" ]] || fail "invalid DNS arguments reached the API"
pass "empty deletion types and missing import comments stop before any lookup"

reset_mock dns
if CF_API_TOKEN="" "$cf" dns spf >"$test_dir/stdout" 2>"$test_dir/stderr"; then
  fail "bare SPF should return usage status"
fi
grep -Fq 'dns spf <add|remove>' "$test_dir/stdout" || fail "missing offline SPF usage"
[[ ! -s "$test_dir/stderr" && ! -s "$MOCK_CURL_LOG" ]] || fail "bare SPF requested credentials"
pass "bare SPF displays usage without credentials"

reset_mock dns-delete
output="$("$cf" dns delete www.example.com --zone "$zone_id" --include-subdomains --force)"
[[ "$(printf '%s\n' "$output" | grep -c '^deleted ')" -eq 5 ]] \
  || fail "hierarchical DNS deletion output count"
[[ "$(grep -c '^METHOD=DELETE$' "$MOCK_CURL_LOG")" -eq 5 ]] \
  || fail "hierarchical DNS deletion count"
grep -Fq 'name.endswith=www.example.com' "$MOCK_CURL_LOG" \
  || fail "hierarchical DNS deletion did not use the suffix filter"
grep -Fq '/dns_records/child-record' "$MOCK_CURL_LOG" \
  || fail "hierarchical DNS deletion omitted a child record"
grep -Fq '/dns_records/deep-record' "$MOCK_CURL_LOG" \
  || fail "hierarchical DNS deletion omitted a nested record"
! grep -Fq '/dns_records/suffix-confusion' "$MOCK_CURL_LOG" \
  || fail "hierarchical DNS deletion matched a lexical suffix"
! grep -Fq '/dns_records/other-record' "$MOCK_CURL_LOG" \
  || fail "hierarchical DNS deletion removed a sibling"
pass "dns delete --include-subdomains selects only the owner and descendant labels"

reset_mock dns-delete
if "$cf" dns delete www.example.com MX --zone "$zone_id" --force \
  >"$test_dir/stdout" 2>"$test_dir/stderr"; then
  fail "DNS deletion with no matches must fail"
fi
grep -Fq 'No MX record(s) found' "$test_dir/stderr" || fail "DNS deletion no-match error"
! grep -Fq 'METHOD=DELETE' "$MOCK_CURL_LOG" || fail "DNS no-match lookup mutated records"
pass "DNS deletion fails safely when no exact records match"

for picker_response in confirm decline escape; do
  reset_mock dns-delete-txt-picker
  TERM=xterm python3 "$repo_dir/tests/dns-delete-picker.py" txt "$picker_response" "$cf" \
    dns delete example.com TXT --zone "$zone_id" \
    || fail "TXT picker $picker_response"
  grep -Fq 'name.exact=example.com' "$MOCK_CURL_LOG" || fail "TXT picker exact-owner lookup"
  if [[ "$picker_response" == confirm ]]; then
    [[ "$(grep -c '^METHOD=DELETE$' "$MOCK_CURL_LOG")" -eq 2 ]] || fail "TXT picker deletion count"
    grep -Fq '/dns_records/txt-a' "$MOCK_CURL_LOG" || fail "TXT picker skipped first selected record"
    grep -Fq '/dns_records/txt-c' "$MOCK_CURL_LOG" || fail "TXT picker skipped third selected record"
  else
    ! grep -Fq 'METHOD=DELETE' "$MOCK_CURL_LOG" || fail "cancelled TXT picker mutated records"
  fi
done
pass "TXT deletion selects records interactively and confirms only those selected"

reset_mock dns-delete-txt-picker
if printf 'yes\n' | "$cf" dns delete example.com TXT --zone "$zone_id" \
  >"$test_dir/stdout" 2>"$test_dir/stderr"; then
  fail "TXT deletion treated piped input as a selection"
fi
grep -Fq -- '--content' "$test_dir/stderr" || fail "TXT deletion missing targeted non-interactive guidance"
! grep -Fq 'METHOD=DELETE' "$MOCK_CURL_LOG" || fail "piped TXT deletion mutated records"

reset_mock dns-delete-txt-picker
"$cf" dns delete example.com TXT --zone "$zone_id" --content=verification=b --yes \
  >"$test_dir/stdout" 2>"$test_dir/stderr"
[[ "$(grep -c '^METHOD=DELETE$' "$MOCK_CURL_LOG")" -eq 1 ]] || fail "targeted non-interactive TXT deletion count"
grep -Fq '/dns_records/txt-b' "$MOCK_CURL_LOG" || fail "targeted non-interactive TXT deletion missed exact content"
[[ ! -s "$test_dir/stderr" ]] || fail "exact-content TXT deletion prompted with --yes"

reset_mock dns-delete-txt-picker
"$cf" dns delete example.com TXT --zone "$zone_id" --yes >"$test_dir/stdout" 2>"$test_dir/stderr"
[[ "$(grep -c '^METHOD=DELETE$' "$MOCK_CURL_LOG")" -eq 3 ]] || fail "explicit bulk TXT deletion count"
[[ ! -s "$test_dir/stderr" ]] || fail "explicit bulk TXT deletion prompted"
pass "TXT deletion requires explicit scope without an interactive terminal"

reset_mock dns-cname-owned
output="$("$cf" dns get www.example.com --zone "$zone_id")"
[[ "$output" == *'CNAME www.example.com -> internal.example.com'* ]] || fail "owned CNAME source"
[[ "$output" == *'CNAME internal.example.com -> app.other.test'* ]] || fail "owned CNAME chain"
[[ "$output" == *'A app.other.test -> 192.0.2.80'* ]] || fail "owned CNAME final address"
[[ "$output" != *'Resolved '* ]] || fail "default CNAME output included narrative headings"
[[ ! -s "$MOCK_DIG_LOG" ]] || fail "owned CNAME unexpectedly used system DNS"
grep -Fq '/zones?per_page=50&page=1' "$MOCK_CURL_LOG" || fail "cross-zone lookup did not list accessible zones"
pass "DNS get quietly follows CNAME chains through accessible Cloudflare zones"

reset_mock dns-cname-owned
output="$("$cf" dns get www.example.com --zone "$zone_id" --verbose)"
[[ "$output" == *'Resolved internal.example.com via Cloudflare API (zone example.com):'* ]] \
  || fail "verbose same-zone CNAME narrative"
[[ "$output" == *'Resolved app.other.test via Cloudflare API (zone other.test):'* ]] \
  || fail "verbose cross-zone CNAME narrative"
pass "DNS verbose output identifies each CNAME resolution source"

reset_mock dns-cname-owned
output="$("$cf" dns get www.example.com --zone "$zone_id" --no-resolve)"
[[ "$output" == *'CNAME www.example.com -> internal.example.com'* ]] || fail "no-resolve CNAME source"
[[ "$output" != *'Resolved '* ]] || fail "--no-resolve followed the CNAME"
[[ "$(grep -c '^METHOD=GET$' "$MOCK_CURL_LOG")" -eq 1 ]] || fail "--no-resolve made additional API requests"
[[ ! -s "$MOCK_DIG_LOG" ]] || fail "--no-resolve used system DNS"
pass "DNS CNAME resolution can be disabled"

reset_mock dns-cname-external
export MOCK_DIG_SCENARIO="external"
output="$("$cf" dns get www.example.com --zone "$zone_id")"
[[ "$output" != *'Resolved '* ]] || fail "external CNAME output included narrative headings"
[[ "$output" == *'CNAME origin.external.test -> edge.external.test  source=dns  ttl=300'* ]] \
  || fail "external CNAME answer"
[[ "$output" == *'A edge.external.test -> 203.0.113.10  source=dns  ttl=60'* ]] \
  || fail "external CNAME IPv4 answer"
[[ "$output" == *'AAAA edge.external.test -> 2001:db8::10  source=dns  ttl=60'* ]] \
  || fail "external CNAME IPv6 answer"
[[ "$(grep -c 'NAME=origin.external.test' "$MOCK_DIG_LOG")" -eq 2 ]] || fail "external DNS query count"
[[ "$(printf '%s' "$output" | grep -c '^CNAME origin.external.test ->')" -eq 1 ]] \
  || fail "external CNAME answer was duplicated"
pass "DNS get falls back to the system resolver for external CNAME targets"

reset_mock dns-cname-tunnel
export MOCK_DIG_SCENARIO="tunnel"
output="$("$cf" dns get www.example.com --zone "$zone_id")"
[[ "$output" == *'AAAA 11111111-2222-4333-8444-555555555555.cfargotunnel.com -> fd10:aec2:5dae::  source=dns  ttl=86400  tunnel_name=office-tunnel  tunnel_status=healthy  tunnel_config=cloudflare  account=Primary Account'* ]] \
  || fail "Cloudflare Tunnel DNS annotation"
grep -Fq '/accounts/abcdef0123456789abcdef0123456789/cfd_tunnel/11111111-2222-4333-8444-555555555555' \
  "$MOCK_CURL_LOG" || fail "Cloudflare Tunnel details request"

reset_mock dns-cname-tunnel-denied
export MOCK_DIG_SCENARIO="tunnel"
output="$("$cf" dns get www.example.com --zone "$zone_id")"
[[ "$output" == *'AAAA 11111111-2222-4333-8444-555555555555.cfargotunnel.com -> fd10:aec2:5dae::  source=dns  ttl=86400'* \
  && "$output" != *'tunnel_name='* ]] || fail "Cloudflare Tunnel annotation permission fallback"
pass "DNS get annotates Tunnel addresses without depending on Tunnel Read access"

reset_mock dns-cname-loop
output="$("$cf" dns get www.example.com --zone "$zone_id" 2>"$test_dir/stderr")"
[[ "$output" == *'CNAME loop.example.com -> www.example.com'* ]] || fail "looping CNAME chain output"
grep -Fq 'loop detected' "$test_dir/stderr" || fail "CNAME loop warning"
[[ "$(grep -c '^METHOD=GET$' "$MOCK_CURL_LOG")" -eq 2 ]] || fail "CNAME loop request bound"
pass "DNS get stops CNAME loops"

reset_mock dns
output="$("$cf" dns add new.example.com A 192.0.2.10 --zone "$zone_id")"
[[ "$output" == *'created A new.example.com -> 192.0.2.10'* ]] || fail "DNS add output"
grep -Fq 'METHOD=POST' "$MOCK_CURL_LOG" || fail "DNS add method"
printf '%s' "$(<"$MOCK_CURL_BODY_LOG")" | jq -e \
  '.name == "new.example.com" and .content == "192.0.2.10"
    and .type == "A" and .proxied == true and .ttl == 1
    and .comment == "Added by: Ada Lovelace <ada@example.com>"' \
  >/dev/null || fail "DNS add web defaults"
pass "DNS record creation"

reset_mock dns
for dns_action in add set; do
  output="$("$cf" dns "$dns_action" example.com 3600 IN MX 0 mx.example.net --zone "$zone_id" --dry-run)"
  [[ "$output" == *'would create MX example.com -> priority=0 mx.example.net'* && "$output" == *'ttl=3600'* ]] \
    || fail "DNS $dns_action MX preview"
  if "$cf" dns "$dns_action" example.com 3600 IN MX 0 @ --zone "$zone_id" >"$test_dir/stdout" 2>"$test_dir/stderr"; then
    fail "DNS $dns_action accepted an implicit null MX"
  fi
  grep -Fq 'null MX' "$test_dir/stderr" || fail "DNS $dns_action null MX guidance"
done
! grep -Eq '^METHOD=(POST|PUT|PATCH|DELETE)$' "$MOCK_CURL_LOG" || fail "MX preview or invalid exchange made a write"
pass "DNS add and set both preview BIND-style MX priority zero and reject an implicit null MX"

dkim_name='selector20260806._domainkey.example.org'
dkim_target='selector20260806.tenant.dkim.example.net'
reset_mock dns
output="$("$cf" dns add "$dkim_name." 300 IN CNAME "$dkim_target." --zone "$zone_id")"
[[ "$output" == *"created CNAME $dkim_name -> $dkim_target"* \
  && "$output" == *'proxied=false  ttl=300'* ]] || fail "BIND-style DNS add output"
printf '%s' "$(<"$MOCK_CURL_BODY_LOG")" | jq -e \
  --arg name "$dkim_name" --arg target "$dkim_target" '
    .name == $name and .type == "CNAME" and .content == $target
    and .ttl == 300 and .proxied == false
  ' >/dev/null || fail "BIND-style DNS add payload"

reset_mock dns
output="$("$cf" dns set "$dkim_name." IN cname "$dkim_target." --zone "$zone_id")"
[[ "$output" == *"created CNAME $dkim_name -> $dkim_target"* \
  && "$output" == *'proxied=false  ttl=1'* ]] || fail "BIND-style DNS set output"
printf '%s' "$(<"$MOCK_CURL_BODY_LOG")" | jq -e \
  --arg name "$dkim_name" --arg target "$dkim_target" '
    .name == $name and .type == "CNAME" and .content == $target
    and .ttl == 1 and .proxied == false
  ' >/dev/null || fail "BIND-style DNS set payload"
[[ "$(grep -c '^METHOD=GET$' "$MOCK_CURL_LOG")" -eq 3 \
  && "$(grep -c '^METHOD=POST$' "$MOCK_CURL_LOG")" -eq 1 ]] \
  || fail "BIND-style DNS set upsert requests"
reset_mock dns
"$cf" dns add "$dkim_name." 300 IN CNAME "$dkim_target." --ttl 600 \
  --zone "$zone_id" >/dev/null
printf '%s' "$(<"$MOCK_CURL_BODY_LOG")" | jq -e '.ttl == 600' >/dev/null \
  || fail "explicit DNS TTL did not override BIND-style TTL"
pass "DNS writes accept BIND-style records with optional TTL and terminal dots"

reset_mock dns
"$cf" dns add _acme-challenge.example.com CNAME validation.example.net \
  --zone "$zone_id" >/dev/null
printf '%s' "$(<"$MOCK_CURL_BODY_LOG")" | jq -e '.proxied == false' >/dev/null \
  || fail "ACME validation record DNS-only default"
reset_mock dns
"$cf" dns add _dmarc.example.com CNAME dmarc.provider.example \
  --zone "$zone_id" >/dev/null
printf '%s' "$(<"$MOCK_CURL_BODY_LOG")" | jq -e '.proxied == false' >/dev/null \
  || fail "DMARC delegation DNS-only default"
reset_mock dns
"$cf" dns add _example_wordpress._dev._alb._infra.example.org CNAME origin.example.net \
  --zone "$zone_id" >/dev/null
printf '%s' "$(<"$MOCK_CURL_BODY_LOG")" | jq -e '.proxied == true' >/dev/null \
  || fail "infrastructure pointer proxy default"
reset_mock dns
"$cf" dns add mail.example.com A 192.0.2.25 --zone "$zone_id" >/dev/null
printf '%s' "$(<"$MOCK_CURL_BODY_LOG")" | jq -e '.proxied == false' >/dev/null \
  || fail "mail hostname DNS-only default"
reset_mock dns
"$cf" dns add verify.example.com TXT verification=value --zone "$zone_id" >/dev/null
printf '%s' "$(<"$MOCK_CURL_BODY_LOG")" | jq -e '.proxied == false' >/dev/null \
  || fail "non-proxyable record type DNS-only default"
reset_mock dns
"$cf" dns add "$dkim_name" CNAME "$dkim_target" --proxied true \
  --zone "$zone_id" >/dev/null
printf '%s' "$(<"$MOCK_CURL_BODY_LOG")" | jq -e '.proxied == true' >/dev/null \
  || fail "explicit proxy override"
reset_mock dns
if "$cf" dns add example.com MX 0 mail.example.com --proxied true --zone "$zone_id" \
  >"$test_dir/stdout" 2>"$test_dir/stderr"; then
  fail "non-proxyable DNS type accepted --proxied true"
fi
grep -Fq 'DNS record type MX cannot be proxied by Cloudflare' "$test_dir/stderr" \
  || fail "non-proxyable DNS type diagnostic"
[[ ! -s "$MOCK_CURL_LOG" ]] || fail "invalid proxy override reached Cloudflare"
pass "DNS writes choose safe proxy defaults and honor supported explicit overrides"

reset_mock json
if "$cf" dns add www.example.com A 192.0.2.1 --zone "$zone_id" --proxied maybe >"$test_dir/stdout" 2>"$test_dir/stderr"; then
  fail "invalid DNS boolean must fail"
fi
[[ ! -s "$MOCK_CURL_LOG" ]] || fail "invalid DNS boolean reached curl"
pass "DNS option validation happens before mutation"
