# DNS reads, writes, deletion safeguards, and CNAME resolution.

reset_mock dns
output="$("$cf" dns get www.example.com A --zone "$zone_id")"
[[ "$output" == *'A www.example.com -> 192.0.2.1'* ]] || fail "DNS get output"
pass "DNS record lookup"

reset_mock dns-delete
if printf 'n\n' | "$cf" dns delete www.example.com A --zone "$zone_id" \
  >"$test_dir/stdout" 2>"$test_dir/stderr"; then
  fail "declined DNS deletion must return a failure"
fi
grep -Fq 'A www.example.com -> 192.0.2.1' "$test_dir/stderr" \
  || fail "DNS deletion confirmation record list"
grep -Fq 'Delete 2 DNS records? [y/N]' "$test_dir/stderr" \
  || fail "DNS deletion confirmation prompt"
grep -Fq 'Cancelled.' "$test_dir/stderr" || fail "DNS deletion cancellation output"
! grep -Fq 'METHOD=DELETE' "$MOCK_CURL_LOG" || fail "declined DNS deletion mutated records"
pass "DNS deletion lists exact matches and requires confirmation"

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
output="$(printf 'yes\n' | "$cf" dns del www.example.com --zone "$zone_id" 2>"$test_dir/stderr")"
[[ "$(printf '%s\n' "$output" | grep -c '^deleted ')" -eq 3 ]] \
  || fail "untyped DNS deletion output count"
[[ "$(grep -c '^METHOD=DELETE$' "$MOCK_CURL_LOG")" -eq 3 ]] \
  || fail "untyped DNS deletion count"
grep -Fq '/dns_records/txt-record' "$MOCK_CURL_LOG" || fail "untyped DNS deletion omitted TXT"
! grep -Fq '/dns_records/other-record' "$MOCK_CURL_LOG" || fail "untyped DNS deletion removed another hostname"
pass "dns del confirmation can delete all records at an exact hostname"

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

dkim_name='sfdcfcmwcs20260806._domainkey.mwcshanghai.com'
dkim_target='sfdcfcmwcs20260806.2a338h.custdkim.salesforce.com'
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
"$cf" dns add _gsma_wordpress._dev._alb._infra.gsma.dev CNAME origin.example.net \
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
if "$cf" dns add example.com MX mail.example.com --proxied true --zone "$zone_id" \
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
