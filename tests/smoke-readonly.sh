#!/usr/bin/env bash

set -euo pipefail

repo_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
cf="$repo_dir/cf"

if [[ "${CF_RUN_LIVE_SMOKE:-}" != "1" ]]; then
  cat >&2 <<'EOF'
Live Cloudflare smoke tests are disabled.

Run them explicitly with:
  CF_RUN_LIVE_SMOKE=1 tests/smoke-readonly.sh

The suite verifies credentials with GET requests only. Optional 32-character
CF_SMOKE_ACCOUNT_ID and CF_SMOKE_ZONE_ID values add read-only resource checks.
EOF
  exit 2
fi

for id_name in CF_SMOKE_ACCOUNT_ID CF_SMOKE_ZONE_ID; do
  id_value="${!id_name:-}"
  if [[ -n "$id_value" && ! "$id_value" =~ ^[0-9A-Fa-f]{32}$ ]]; then
    echo "$id_name must be a 32-character Cloudflare ID." >&2
    exit 2
  fi
done

tests=0
pass() {
  tests=$((tests + 1))
  echo "ok $tests - $1"
}

readonly_api() {
  local method="$1"
  shift
  case "$method" in
    GET|HEAD) ;;
    *)
      echo "Refusing non-read-only smoke request method: $method" >&2
      return 2
      ;;
  esac
  "$cf" api "$method" "$@"
}

export CF_COMPLETION_ACCOUNT_LOOKUP=off
export CF_DEBUG=0

auth_json="$("$cf" auth verify --json)"
printf '%s' "$auth_json" | jq -e '.success == true' >/dev/null
pass "configured Cloudflare credentials verify successfully"

if [[ -n "${CF_SMOKE_ACCOUNT_ID:-}" ]]; then
  account_json="$(readonly_api GET "/accounts/$CF_SMOKE_ACCOUNT_ID" --result)"
  printf '%s' "$account_json" | jq -e --arg id "$CF_SMOKE_ACCOUNT_ID" '.id == $id' >/dev/null
  pass "configured account is readable"
fi

if [[ -n "${CF_SMOKE_ZONE_ID:-}" ]]; then
  zone_json="$(readonly_api GET "/zones/$CF_SMOKE_ZONE_ID" --result)"
  printf '%s' "$zone_json" | jq -e --arg id "$CF_SMOKE_ZONE_ID" '.id == $id' >/dev/null
  pass "configured zone is readable"

  records_json="$(readonly_api GET "/zones/$CF_SMOKE_ZONE_ID/dns_records" --query per_page=1 --result)"
  printf '%s' "$records_json" | jq -e 'type == "array"' >/dev/null
  pass "configured zone DNS records are readable"
fi

echo "1..$tests"
