#!/usr/bin/env bash
set -euo pipefail

repo_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cf="${CF_TEST_BIN:-}"
# The production build uses native HTTP, even with a mock curl on PATH.
if [[ -z "$cf" ]] || ! go version -m "$cf" | grep -Fx $'\tbuild\t-tags=cftest' >/dev/null; then
  echo "Offline tests require the cftest binary. Run ./scripts/check." >&2
  exit 2
fi
export CF_TEST_MOCK="$repo_dir/tests/mock-curl"
test_dir="$(mktemp -d)"
trap 'rm -rf "$test_dir"' EXIT
mkdir -p "$test_dir/bin"
mkdir -p "$test_dir/tmp"
ln -s "$repo_dir/tests/mock-curl" "$test_dir/bin/curl"
ln -s "$repo_dir/tests/mock-dig" "$test_dir/bin/dig"
ln -s "$cf" "$test_dir/bin/cf"

export PATH="$test_dir/bin:$PATH"
export TMPDIR="$test_dir/tmp/"
export CF_API_TOKEN="test-token"
export CLOUDFLARE_API_TOKEN=""
export CF_API_KEY=""
export CLOUDFLARE_API_KEY=""
export CF_API_EMAIL=""
export CLOUDFLARE_EMAIL=""
export CF_ACCOUNT_ID=""
export CF_ACCOUNT_IDS=""
export CF_ZONE_ID=""
export CF_COMPLETION_ACCOUNT_LOOKUP="off"
export CF_COMPLETION_LIVE_LOOKUP="off"
export CF_CONFIG_FILE="$test_dir/cf.env"
export XDG_CACHE_HOME="$test_dir/cache"
export MOCK_CURL_LOG="$test_dir/curl.log"
export MOCK_CURL_BODY_LOG="$test_dir/request.body"
export MOCK_CURL_COUNT_FILE="$test_dir/curl.count"
export MOCK_CURL_STATE_FILE="$test_dir/wordpress-state.json"
export MOCK_DIG_LOG="$test_dir/dig.log"
export MOCK_DIG_SCENARIO="empty"

tests=0

fail() {
  echo "not ok - $*" >&2
  exit 1
}

pass() {
  tests=$((tests + 1))
  echo "ok $tests - $1"
}

run_in_tty() {
  local command_string="" argument quoted

  case "$(uname -s)" in
    Darwin|FreeBSD|OpenBSD|NetBSD)
      script -q /dev/null "$@"
      ;;
    *)
      for argument in "$@"; do
        printf -v quoted '%q' "$argument"
        command_string="${command_string}${command_string:+ }${quoted}"
      done
      script -q -c "$command_string" /dev/null
      ;;
  esac
}

clean_tty_capture() {
  LC_ALL=C tr -d '\004\010\015' | sed '1s/^\^D//'
}

reset_mock() {
  : >"$MOCK_CURL_LOG"
  : >"$MOCK_CURL_BODY_LOG"
  : >"$MOCK_DIG_LOG"
  rm -f "$MOCK_CURL_COUNT_FILE" "$MOCK_CURL_STATE_FILE"
  export MOCK_CURL_SCENARIO="$1"
  export MOCK_DIG_SCENARIO="empty"
}

continue_mock() {
  : >"$MOCK_CURL_LOG"
  : >"$MOCK_CURL_BODY_LOG"
  rm -f "$MOCK_CURL_COUNT_FILE"
  export MOCK_CURL_SCENARIO="$1"
}

# shellcheck source=cases/api-auth.sh
source "$repo_dir/tests/cases/api-auth.sh"
# shellcheck source=cases/cache.sh
source "$repo_dir/tests/cases/cache.sh"
# shellcheck source=cases/wordpress.sh
source "$repo_dir/tests/cases/wordpress.sh"
# shellcheck source=cases/dns.sh
source "$repo_dir/tests/cases/dns.sh"
# shellcheck source=cases/kv.sh
source "$repo_dir/tests/cases/kv.sh"
# shellcheck source=cases/lists.sh
source "$repo_dir/tests/cases/lists.sh"
# shellcheck source=cases/settings.sh
source "$repo_dir/tests/cases/settings.sh"
# shellcheck source=cases/core.sh
source "$repo_dir/tests/cases/core.sh"
# shellcheck source=cases/completion.sh
source "$repo_dir/tests/cases/completion.sh"
# shellcheck source=cases/hygiene.sh
source "$repo_dir/tests/cases/hygiene.sh"

echo "1..$tests"
