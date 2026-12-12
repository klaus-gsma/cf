_cf_prepare_shell_quoted_replies() {
  # `filenames` can place a candidate containing $(...) inside double quotes,
  # which is unsafe when the completed command is parsed. Quote candidates
  # ourselves and ask newer Bash versions not to quote them a second time.
  # Bash 3 lacks compopt; its default completion mode accepts the same %q form.
  compopt +o filenames 2>/dev/null || true
  compopt -o noquote 2>/dev/null || true
}

_cf_complete_words() {
  local words="$1" current="$2" candidate
  COMPREPLY=()
  while IFS= read -r candidate; do
    COMPREPLY+=("$candidate")
  done < <(compgen -W "$words" -- "$current")
}

_cf_complete_files() {
  local current="$1" candidate
  local has_directory=0
  COMPREPLY=()
  _cf_prepare_shell_quoted_replies
  while IFS= read -r candidate; do
    if [[ -d "$candidate" ]]; then
      candidate="${candidate%/}/"
      has_directory=1
    fi
    printf -v candidate '%q' "$candidate"
    COMPREPLY+=("$candidate")
  done < <(compgen -f -- "$current")
  if [[ "$has_directory" -eq 1 ]]; then
    compopt -o nospace 2>/dev/null || true
  fi
}

_cf_complete_at_files() {
  local current="$1" fragment candidate
  local has_directory=0
  [[ "$current" == @* ]] || return 0
  fragment="${current#@}"
  COMPREPLY=()
  _cf_prepare_shell_quoted_replies
  while IFS= read -r candidate; do
    if [[ -d "$candidate" ]]; then
      candidate="${candidate%/}/"
      has_directory=1
    fi
    candidate="@$candidate"
    printf -v candidate '%q' "$candidate"
    COMPREPLY+=("$candidate")
  done < <(compgen -f -- "$fragment")
  if [[ "$has_directory" -eq 1 ]]; then
    compopt -o nospace 2>/dev/null || true
  fi
}

_cf_complete_resource_values() {
  local kind="$1" current="$2" account_ref="${3:-}" candidate

  _cf_prepare_shell_quoted_replies
  if [[ "$kind" == account ]]; then
    while IFS=$'\t' read -r candidate _; do
      if [[ -n "$candidate" ]]; then
        printf -v candidate '%q' "$candidate"
        COMPREPLY+=("$candidate")
      fi
    done < <(command "${COMP_WORDS[0]}" __complete account "$current" 2>/dev/null)
  else
    while IFS=$'\t' read -r candidate _; do
      if [[ -n "$candidate" ]]; then
        printf -v candidate '%q' "$candidate"
        COMPREPLY+=("$candidate")
      fi
    done < <(command "${COMP_WORDS[0]}" __complete rules-list "$account_ref" "$current" 2>/dev/null)
  fi
}

_cf_complete_settings_targets() {
  local current="$1" account_ref candidate prefix

  [[ "$current" == '$'* ]] || return 0
  account_ref="$(_cf_command_account_ref)"
  prefix="${current#\$}"
  COMPREPLY=()
  _cf_prepare_shell_quoted_replies
  while IFS=$'\t' read -r candidate _; do
    if [[ -n "$candidate" ]]; then
      printf -v candidate '%q' "\$$candidate"
      COMPREPLY+=("$candidate")
    fi
  done < <(command "${COMP_WORDS[0]}" __complete hostname-list "$account_ref" "$prefix" 2>/dev/null)
}

_cf_command_account_ref() {
  local index value_index word

  for ((index = 2; index < ${#COMP_WORDS[@]}; index++)); do
    word="${COMP_WORDS[index]}"
    case "$word" in
      --account|--account-id)
        value_index=$((index + 1))
        [[ "${COMP_WORDS[value_index]:-}" != "=" ]] || value_index=$((value_index + 1))
        ((value_index < ${#COMP_WORDS[@]})) && printf '%s\n' "${COMP_WORDS[value_index]}"
        return
        ;;
      --account=*|--account-id=*) printf '%s\n' "${word#*=}"; return;;
    esac
  done
}

_cf_api_context() {
  local first_upper index value_index word explicit_method=0 has_body=0

  _cf_api_method="GET"
  _cf_api_endpoint=""
  first_upper="$(printf '%s' "${COMP_WORDS[2]:-}" | tr '[:lower:]' '[:upper:]')"
  case "$first_upper" in
    GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)
      _cf_api_method="$first_upper"
      _cf_api_endpoint="${COMP_WORDS[3]:-}"
      explicit_method=1
      ;;
    *) _cf_api_endpoint="${COMP_WORDS[2]:-}";;
  esac

  for ((index = 2; index < ${#COMP_WORDS[@]}; index++)); do
    word="${COMP_WORDS[index]}"
    case "$word" in
      -X|--method)
        value_index=$((index + 1))
        [[ "${COMP_WORDS[value_index]:-}" != "=" ]] || value_index=$((value_index + 1))
        if ((value_index < ${#COMP_WORDS[@]})); then
          _cf_api_method="$(printf '%s' "${COMP_WORDS[value_index]}" | tr '[:lower:]' '[:upper:]')"
          explicit_method=1
        fi
        ;;
      --method=*)
        _cf_api_method="$(printf '%s' "${word#*=}" | tr '[:lower:]' '[:upper:]')"
        explicit_method=1
        ;;
      -d|--data|--data=*|--data-binary|--data-binary=*|-F|--form|--form=*) has_body=1;;
    esac
  done

  if [[ "$explicit_method" -eq 0 && "$has_body" -eq 1 ]]; then
    _cf_api_method="POST"
  fi
}

_cf_complete_api_paths() {
  local method="$1" current="$2" candidate continuation
  local has_continuation=0

  COMPREPLY=()
  _cf_prepare_shell_quoted_replies
  while IFS=$'\t' read -r candidate _ continuation; do
    [[ -n "$candidate" ]] || continue
    [[ "$continuation" != continue ]] || has_continuation=1
    printf -v candidate '%q' "$candidate"
    COMPREPLY+=("$candidate")
  done < <(command "${COMP_WORDS[0]}" __complete api-path "$method" "$current" 2>/dev/null)
  if [[ "$has_continuation" -eq 1 ]]; then
    compopt -o nospace 2>/dev/null || true
  fi
}

_cf_complete_api_parameters() {
  local location="$1" current="$2" candidate continuation
  local has_continuation=0

  _cf_api_context
  [[ -n "$_cf_api_endpoint" ]] || return 0
  COMPREPLY=()
  while IFS=$'\t' read -r candidate _ continuation; do
    [[ -n "$candidate" ]] && COMPREPLY+=("$candidate")
    [[ "$continuation" != continue ]] || has_continuation=1
  done < <(command "${COMP_WORDS[0]}" __complete api-parameter \
    "$_cf_api_method" "$_cf_api_endpoint" "$location" "$current" 2>/dev/null)
  if [[ "$has_continuation" -eq 1 ]]; then
    compopt -o nospace 2>/dev/null || true
  fi
}

_cf_complete_api_body() {
  local current="$1" candidate

  if [[ "$current" == @* ]]; then
    _cf_complete_at_files "$current"
    return
  fi
  _cf_api_context
  [[ -n "$_cf_api_endpoint" ]] || return 0
  COMPREPLY=()
  while IFS=$'\t' read -r candidate _; do
    [[ -n "$candidate" ]] && COMPREPLY+=("$candidate")
  done < <(command "${COMP_WORDS[0]}" __complete api-body \
    "$_cf_api_method" "$_cf_api_endpoint" "$current" 2>/dev/null)
  _cf_shell_quote_replies
}

_cf_strip_completion_prefix() {
  local prefix="$1" candidate
  local stripped=()

  [[ -n "$prefix" ]] || return 0
  for candidate in "${COMPREPLY[@]}"; do
    [[ "$candidate" == "$prefix"* ]] && stripped+=("${candidate#"$prefix"}")
  done
  COMPREPLY=("${stripped[@]}")
}

_cf_shell_quote_replies() {
  local candidate index

  _cf_prepare_shell_quoted_replies
  for ((index = 0; index < ${#COMPREPLY[@]}; index++)); do
    candidate="${COMPREPLY[index]}"
    printf -v candidate '%q' "$candidate"
    COMPREPLY[index]="$candidate"
  done
}

_cf() {
  local current previous command subcommand action candidate dns_option_start
  local _cf_api_method _cf_api_endpoint option_prefix
  local wordbreak_delimiter wordbreak_left wordbreak_owner wordbreak_index
  local _cf_wordbreak_prefix=""
  local methods api_paths api_flags dns_flags dns_get_flags dns_delete_flags
  local dns_delete_exact_flags dns_delete_mx_flags dns_update_flags
  local cache_flags cache_read_flags cache_delete_flags cache_purge_flags
  local list_flags list_common_flags list_create_flags list_delete_flags
  local list_items_read_flags list_items_write_flags list_items_replace_flags list_items_delete_flags list_account_ref
  local settings_flags settings_common_flags settings_audit_flags settings_baseline_create_flags settings_baseline_apply_flags settings_baseline_read_flags
  local wordpress_flags wordpress_status_flags wordpress_purge_flags wordpress_remove_flags wordpress_plan_flags
  local kv_flags kv_account_flags kv_delete_flags record_types
  local top_commands auth_commands auth_verify_flags completion_targets dns_commands list_actions list_item_actions
  local settings_actions settings_baseline_actions settings_get_path_values settings_path_values settings_operator_values
  local cache_resources cache_rule_actions wordpress_actions kv_actions kv_namespace_actions
  local boolean_values dns_ttl_values ttl_values retry_values max_pages_values wordpress_seconds_values
  local list_kind_values redirect_status_values redirect_template_values redirect_actions
  local redirect_flags redirect_zone_flags redirect_write_flags redirect_add_flags redirect_match_flags redirect_delete_flags
  local redirect_subdomain_flags redirect_update_flags redirect_preview_flags

  COMPREPLY=()
  current="${COMP_WORDS[COMP_CWORD]:-}"
  previous=""
  [[ "$COMP_CWORD" -gt 0 ]] && previous="${COMP_WORDS[COMP_CWORD-1]}"

  # Bash splits '=' and ':' into separate COMP_WORDS entries. Reconstruct the
  # semantic value for rich option completion, but return only the suffix that
  # Readline is replacing so an already typed prefix is not duplicated.
  if [[ "$current" == "=" || "$current" == ":" ]]; then
    wordbreak_delimiter="$current"
    if [[ "$wordbreak_delimiter" == "=" && "$previous" == -* ]]; then
      current=""
    else
      wordbreak_left="$previous"
      wordbreak_owner=""
      for ((wordbreak_index = COMP_CWORD - 2; wordbreak_index >= 1 && wordbreak_index >= COMP_CWORD - 3; wordbreak_index--)); do
        case "${COMP_WORDS[wordbreak_index]:-}" in
          -q|--query|-H|--header) wordbreak_owner="${COMP_WORDS[wordbreak_index]}"; break;;
          =) ;;
          *) break;;
        esac
      done
      if [[ -n "$wordbreak_owner" ]]; then
        current="${wordbreak_left}${wordbreak_delimiter}"
        previous="$wordbreak_owner"
        _cf_wordbreak_prefix="$current"
      fi
    fi
  elif [[ "$previous" == "=" || "$previous" == ":" ]]; then
    wordbreak_delimiter="$previous"
    wordbreak_left="${COMP_WORDS[COMP_CWORD-2]:-}"
    if [[ "$wordbreak_delimiter" == "=" && "$wordbreak_left" == -* ]]; then
      previous="$wordbreak_left"
    else
      wordbreak_owner=""
      for ((wordbreak_index = COMP_CWORD - 3; wordbreak_index >= 1 && wordbreak_index >= COMP_CWORD - 4; wordbreak_index--)); do
        case "${COMP_WORDS[wordbreak_index]:-}" in
          -q|--query|-H|--header) wordbreak_owner="${COMP_WORDS[wordbreak_index]}"; break;;
          =) ;;
          *) break;;
        esac
      done
      if [[ -n "$wordbreak_owner" ]]; then
        current="${wordbreak_left}${wordbreak_delimiter}${current}"
        previous="$wordbreak_owner"
        _cf_wordbreak_prefix="${wordbreak_left}${wordbreak_delimiter}"
      fi
    fi
  fi
  # With an attached option (`--data=@path`), Bash can group the `=` and `@`
  # into one preceding COMP_WORDS entry. Readline still replaces from the `@`,
  # so return the full @file candidate for both forms.
  if [[ "$previous" == "@" || "$previous" == "=@" ]]; then
    wordbreak_owner=""
    for ((wordbreak_index = COMP_CWORD - 2; wordbreak_index >= 1 && wordbreak_index >= COMP_CWORD - 6; wordbreak_index--)); do
      case "${COMP_WORDS[wordbreak_index]:-}" in
        -d|--data|--data-binary|--params|--parameters|--action-parameters|-F|--form)
          wordbreak_owner="${COMP_WORDS[wordbreak_index]}"
          break
          ;;
      esac
    done
    if [[ -n "$wordbreak_owner" ]]; then
      current="@${current}"
      previous="$wordbreak_owner"
    fi
  elif [[ "$current" == "@" || "$current" == "=@" ]]; then
    [[ "$current" != "=@" ]] || current="@"
    wordbreak_owner=""
    for ((wordbreak_index = COMP_CWORD - 1; wordbreak_index >= 1 && wordbreak_index >= COMP_CWORD - 6; wordbreak_index--)); do
      case "${COMP_WORDS[wordbreak_index]:-}" in
        -d|--data|--data-binary|--params|--parameters|--action-parameters|-F|--form)
          wordbreak_owner="${COMP_WORDS[wordbreak_index]}"
          break
          ;;
      esac
    done
    [[ -z "$wordbreak_owner" ]] || previous="$wordbreak_owner"
  fi
  command="${COMP_WORDS[1]:-}"

  methods="GET POST PUT PATCH DELETE HEAD OPTIONS"
  api_paths="/accounts /accounts/{account_id}/ /zones /zones/{zone_id}/ /user/ /memberships /graphql"
  api_flags="-X --method -q --query -d --data --data-binary -F --form -H --header --account --account-id --zone --zone-id --retry --result --jq --paginate --max-pages -i --include -o --output --dry-run --help"
  dns_flags="--proxied --ttl --comment --tag --tags --zone --dry-run"
  dns_import_flags="--zone --proxy --no-proxy --proxied --comment --requested-by --tag --tags --rrset --force --replace-rrset --dry-run --yes"
  dns_get_flags="--zone --resolve --no-resolve"
  dns_update_flags="--id --content --priority --set-content --set-priority --ttl --proxied --comment --clear-comment --requested-by --clear-requested-by --tag --add-tag --tags --add-tags --remove-tag --remove-tags --clear-tags --zone --dry-run -n --json --help -h"
  dns_delete_flags="--zone --yes --force -f --include-subdomains --dry-run"
  dns_delete_exact_flags="--content"
  dns_delete_mx_flags="--priority"
  cache_flags="--zone --json --expression --expr --description --desc --params --parameters --action-parameters --cache --ref --enabled --before --after --first --last --index"
  cache_read_flags="--zone --json"
  redirect_flags="--json --help -h"
  redirect_zone_flags="--zone"
  redirect_subdomain_flags="--subdomain --subdomains"
  redirect_match_flags="--template --wildcard --preserve-path --prefix --ignore-trailing-slash --ignore-query"
  redirect_write_flags="--dry-run -n"
  redirect_preview_flags="--test-url"
  redirect_add_flags="--name --disabled --preserve-query-string --no-preserve-query-string"
  redirect_update_flags="--destination --status-code --preserve-query-string --no-preserve-query-string --add-subdomain --add-subdomains --remove-subdomain --remove-subdomains"
  redirect_delete_flags="--yes --force -f"
  cache_purge_flags="--zone --prefix --host --tag --url --dry-run -n --json --help -h"
  cache_delete_flags="--zone --json --yes -y"
  list_common_flags="--account --account-id --json"
  list_create_flags="--account --account-id --description --desc --json"
  list_delete_flags="--account --account-id --force -f --yes -y --json"
  list_items_read_flags="--account --account-id --search --json"
  list_items_write_flags="--account --account-id --comment --file --include-root --status-code --include-subdomains --subpath-matching --preserve-query-string --preserve-path-suffix --json"
  list_items_replace_flags="--account --account-id --comment --file --include-root --status-code --include-subdomains --subpath-matching --preserve-query-string --preserve-path-suffix --force -f --yes -y --json"
  list_items_delete_flags="--account --account-id --force -f --yes -y --json"
  settings_common_flags="--account --account-id --all-accounts --zone --zone-id --include-inactive --json"
  settings_audit_flags="--account --account-id --all-accounts --zone --zone-id --include-inactive --all --fail-on-findings --json"
  settings_baseline_create_flags="--account --account-id --all-accounts --zone --zone-id --include-inactive --from-zone --from-consensus --empty --name --scope --target --force -f"
  settings_baseline_apply_flags="--account --account-id --zone --zone-id --include-inactive --all-zones --dry-run -n --yes -y --force -f --json"
  settings_baseline_read_flags="--json"
  wordpress_flags="--zone --zone-id --edge-ttl --stale-while-revalidate --stale-if-error --bypass-cookie --bypass-path --purge --dry-run -n --json"
  wordpress_status_flags="--zone --zone-id --json"
  wordpress_purge_flags="--zone --zone-id --dry-run -n --json"
  wordpress_remove_flags="--zone --zone-id --dry-run -n --yes -y --json"
  wordpress_plan_flags="--zone --zone-id --edge-ttl --stale-while-revalidate --stale-if-error --bypass-cookie --bypass-path --dry-run -n --json"
  kv_flags="--account --account-id --dry-run -n --ttl --expiration --metadata --file --path --stdin"
  kv_account_flags="--account --account-id"
  kv_delete_flags="--account --account-id --yes -y --dry-run -n"
  record_types="A AAAA CAA CERT CNAME DNSKEY DS HTTPS LOC MX NAPTR NS PTR SMIMEA SRV SSHFP SVCB TLSA TXT URI"
  top_commands="access token user auth api request use list lists settings setting dns mail tls zone account doctor snapshot rule redirect cache kv completion version help"
  auth_commands="verify help"
  list_actions="list ls get show create add update set delete del rm items item status"
  list_item_actions="list ls get show add create replace set delete del rm clear"
  settings_actions="list ls get set show find export audit baseline"
  settings_baseline_actions="create apply validate show"
  auth_verify_flags="--account --account-id --token-file --json --help"
  completion_targets="bash zsh fish refresh-accounts refresh-lists"
  dns_commands="add get caa spf backup import set update list search proxy check diff copy del"
  redirect_actions="add templates template list ls get show enable disable rename update move test simulate audit export import copy delete del rm remove"
  cache_resources="purge rules rule wordpress wp"
  cache_rule_actions="list ls get show add create update set enable disable delete del rm"
  wordpress_actions="plan preview apply install update set status show purge remove uninstall delete del rm"
  kv_actions="namespaces namespace ns list ls get set delete del rm trunc truncate"
  kv_namespace_actions="list ls"
  boolean_values="true false"
  dns_ttl_values="auto 60 120 300 600 1800 3600"
  ttl_values="60 300 600 1800 3600 86400"
  retry_values="0 1 2 3 5"
  max_pages_values="10 50 100 500 1000"
  wordpress_seconds_values="0 30 60 300 600 900 1800 3600 86400"
  list_kind_values="ip hostname asn redirect"
  redirect_status_values="301 302 307 308"
  redirect_template_values="apex-to-www www-to-apex subdomains-to-apex"
  settings_get_path_values="always_use_https ciphers min_tls_version security_header.strict_transport_security.enabled security_header.strict_transport_security.include_subdomains security_header.strict_transport_security.max_age security_header.strict_transport_security.preload ssl tls_1_3 security_header.strict_transport_security.*"
  settings_path_values="always_use_https ciphers min_tls_version security_header.strict_transport_security.enabled security_header.strict_transport_security.include_subdomains security_header.strict_transport_security.max_age security_header.strict_transport_security.preload ssl tls_1_3"
  settings_operator_values="eq ne in not_in contains not_contains contains_all not_contains_any min max exists missing"

  case "$previous" in
    -X|--method) _cf_complete_words "$methods" "$current"; return;;
    -q|--query)
      if [[ "$command" == api || "$command" == request ]]; then
        _cf_complete_api_parameters query "$current"
        _cf_strip_completion_prefix "$_cf_wordbreak_prefix"
        _cf_shell_quote_replies
        return
      fi
      ;;
    -H|--header)
      if [[ "$command" == api || "$command" == request ]]; then
        _cf_complete_api_parameters header "$current"
        _cf_strip_completion_prefix "$_cf_wordbreak_prefix"
        _cf_shell_quote_replies
        return
      fi
      ;;
    --proxied)
      # Direct DNS writes choose allowed values after locating the record type.
      if [[ "$command" != dns || ( "${COMP_WORDS[2]:-}" != add && "${COMP_WORDS[2]:-}" != set ) ]]; then
        _cf_complete_words "$boolean_values" "$current"
        return
      fi
      ;;
    --cache|--enabled) _cf_complete_words "$boolean_values" "$current"; return;;
    --ttl)
      if [[ "${COMP_WORDS[1]:-}" == "dns" ]]; then
        _cf_complete_words "$dns_ttl_values" "$current"
      else
        _cf_complete_words "$ttl_values" "$current"
      fi
      return
      ;;
    --retry) _cf_complete_words "$retry_values" "$current"; return;;
    --status-code) _cf_complete_words "$redirect_status_values" "$current"; return;;
    --account|--account-id)
      _cf_complete_resource_values account "$current"
      return
      ;;
    --scope|--target)
      if [[ "$command" == settings || "$command" == setting ]]; then
        _cf_complete_settings_targets "$current"
        return
      fi
      ;;
    --max-pages) _cf_complete_words "$max_pages_values" "$current"; return;;
    --edge-ttl|--stale-while-revalidate|--stale-if-error)
      _cf_complete_words "$wordpress_seconds_values" "$current"
      return
      ;;
    --file)
      _cf_complete_files "$current"
      [[ "$command" == access && '-' == "$current"* ]] && COMPREPLY+=('-')
      return 0
      ;;
    -o|--output|--path) _cf_complete_files "$current"; return;;
    -d|--data)
      if [[ "$command" == api || "$command" == request ]]; then
        _cf_complete_api_body "$current"
      else
        _cf_complete_at_files "$current"
      fi
      _cf_strip_completion_prefix "$_cf_wordbreak_prefix"
      return
      ;;
    --data-binary|--params|--parameters|--action-parameters|-F|--form)
      _cf_complete_at_files "$current"
      _cf_strip_completion_prefix "$_cf_wordbreak_prefix"
      return
      ;;
  esac

  if [[ "$command" == api || "$command" == request ]]; then
    case "$current" in
      --query=*)
        option_prefix="--query="
        _cf_complete_api_parameters query "${current#*=}"
        COMPREPLY=("${COMPREPLY[@]/#/$option_prefix}")
        _cf_shell_quote_replies
        return
        ;;
      --header=*)
        option_prefix="--header="
        _cf_complete_api_parameters header "${current#*=}"
        COMPREPLY=("${COMPREPLY[@]/#/$option_prefix}")
        _cf_shell_quote_replies
        return
        ;;
      --data=*)
        option_prefix="--data="
        _cf_complete_api_body "${current#*=}"
        COMPREPLY=("${COMPREPLY[@]/#/$option_prefix}")
        return
        ;;
    esac
  fi

  if [[ "$COMP_CWORD" -eq 1 ]]; then
    _cf_complete_words "$top_commands" "$current"
    return
  fi

  local action_key="" action_start=3
  if (( COMP_CWORD == 2 )); then
    case "$command" in
      mail) _cf_complete_words "check mx spf dmarc dkim setup" "$current"; return;;
      tls) _cf_complete_words "status certificates check" "$current"; return;;
      zone) _cf_complete_words "list info status nameservers add" "$current"; return;;
      account) _cf_complete_words "list info usage" "$current"; return;;
      snapshot) _cf_complete_words "create diff compare" "$current"; return;;
      rule) _cf_complete_words "simulate" "$current"; return;;
    esac
  fi
  case "$command" in doctor|version) action_start=2;; esac
  if (( COMP_CWORD >= action_start )); then action_key="${command}:${COMP_WORDS[2]:-}"; fi
  # Shared positional and option handling for commands with an action table.
  local action_mode="" action_arguments=""
  local -a action_options=()
  case "$action_key" in
    dns:list)
      action_options=(--zone --account --type --name --hostname --ip --content --tag --comment --proxied --json --help -h)
      action_arguments=' --zone --account --type --name --hostname --ip --content --tag --comment --proxied '
      ;;
    dns:search)
      action_options=(--zone --account --all-zones --type --name --hostname --ip --content --tag --comment --proxied --json --help -h)
      action_arguments=' --zone --account --type --name --hostname --ip --content --tag --comment --proxied '
      ;;
    dns:proxy)
      action_options=(--zone --id --content --dry-run -n --json --help -h)
      action_arguments=' --zone --id --content '
      ;;
    dns:check|dns:diff|redirect:audit|mail:mx|mail:spf|mail:dmarc|tls:check)
      action_options=(--zone --json --help -h)
      action_arguments=' --zone '
      ;;
    dns:copy)
      action_options=(--zone --id --content --priority --target-zone --dry-run -n --json --help -h)
      action_arguments=' --zone --id --content --priority --target-zone '
      ;;
    rule:simulate|redirect:simulate)
      action_options=(--zone --account --account-id --all --only --explain --method --country --city --header -H --cookie --body --protocol --json --help -h)
      action_arguments=' --zone --account --account-id --only --method --country --city --header -H --cookie --body --protocol '
      ;;
    redirect:test)
      action_options=(--zone --live --json --help -h)
      action_arguments=' --zone '
      ;;
    redirect:move)
      action_options=(--zone --first --last --before --after --dry-run -n --test-url --json --help -h)
      action_arguments=' --zone --before --after --test-url '
      ;;
    redirect:export)
      action_options=(--rule --output --dry-run -n --json --help -h)
      action_arguments=' --rule --output '
      ;;
    redirect:import|redirect:copy)
      action_options=(--rule --dry-run -n --json --help -h)
      action_arguments=' --rule '
      ;;
    mail:check|mail:dkim)
      action_options=(--zone --selector --json --help -h)
      action_arguments=' --zone --selector '
      ;;
    mail:setup)
      action_options=(--zone --mx --priority --verification --yes --dry-run -n --json --help -h)
      action_arguments=' --zone --mx --priority --verification '
      ;;
    settings:set|setting:set)
      action_options=(--zone --zone-id --account --account-id --dry-run -n --json --help -h)
      action_arguments=' --zone --zone-id --account --account-id '
      ;;
    tls:status|tls:certificates|account:list|snapshot:compare|version:*)
      action_options=(--json --help -h)
      ;;
    zone:list)
      action_options=(--account --account-id --status --json --help -h)
      action_arguments=' --account --account-id --status '
      ;;
    zone:info|zone:status|zone:nameservers)
      action_options=(--account --account-id --json --help -h)
      action_arguments=' --account --account-id '
      ;;
    zone:add)
      action_options=(--account --account-id --dry-run -n --json --help -h)
      action_arguments=' --account --account-id '
      ;;
    account:info)
      action_options=(--account --json --help -h)
      action_arguments=' --account '
      ;;
    account:usage)
      action_options=(--account --from --to --zones --json --help -h)
      action_arguments=' --account --from --to '
      ;;
    doctor:*)
      action_options=(--account --account-id --all-zones --dns --tls --mail --redirects --warnings-only --selector --json --help -h)
      action_arguments=' --account --account-id --selector '
      ;;
    snapshot:create)
      action_options=(--output --json --help -h)
      action_arguments=' --output '
      ;;
    snapshot:diff)
      action_options=(--file --json --help -h)
      action_arguments=' --file '
      ;;
  esac
  if (( ${#action_options[@]} )); then
    local action_word action_flag action_seen=" " action_skip=" " action_value=0
    local action_pos=0 action_type="" first_arg="" second_arg=""
    local -a action_values=() action_result=()
    for action_word in "${COMP_WORDS[@]:action_start:COMP_CWORD-action_start}"; do
      if (( action_value )); then
        [[ "$action_word" == "=" ]] || action_value=0
        continue
      fi
      if [[ "$action_word" == -* ]]; then
        action_flag="${action_word%%=*}"
        action_seen+="$action_flag "
        if [[ "$action_flag" == "$action_word" && "$action_arguments" == *" $action_flag "* ]]; then
          action_value=1
        fi
        continue
      fi
      action_pos=$((action_pos + 1))
      case "$action_pos" in
        1) first_arg="$action_word";;
        2) second_arg="$action_word";;
      esac
      case "${action_key}:$action_pos" in
        dns:copy:3|dns:proxy:2) action_type="$(printf '%s' "$action_word" | tr '[:lower:]' '[:upper:]')";;
      esac
    done

    # An option value never receives flags or positional suggestions.
    local value_flag="$previous" value_prefix=""
    if [[ "$current" == --*=* ]]; then
      value_flag="${current%%=*}"
      value_prefix="$value_flag="
      current="${current#*=}"
    fi
    if [[ "$value_flag" == -* && "$action_arguments" == *" $value_flag "* ]]; then
      case "${action_key}:$value_flag" in
        *:--method) action_values=(GET POST PUT PATCH DELETE HEAD OPTIONS);;
        *:--protocol) action_values=(HTTP/1.0 HTTP/1.1 HTTP/2 HTTP/3);;
        *:--only) action_values=(redirects cache);;
        snapshot:*:--output|snapshot:*:--file) action_mode=path;;
        zone:list:--status) action_values=(initializing pending active moved);;
        dns:*:--type) action_values=(A AAAA CAA CERT CNAME DNSKEY DS HTTPS LOC MX NAPTR NS PTR SMIMEA SRV SSHFP SVCB TLSA TXT URI);;
        dns:*:--proxied) action_values=(true false);;
        *:--zone|*:--zone-id) action_mode=zone;;
        *) return 0;;
      esac
    elif [[ -n "$value_prefix" ]]; then
      return 0
    elif [[ "$current" != -* ]]; then
      case "${action_key}:$action_pos" in
        dns:proxy:1) action_values=(A AAAA CNAME on off);;
        dns:proxy:2)
          if [[ " A AAAA CNAME " == *" $action_type "* ]]; then action_values=(on off); fi;;
        dns:copy:2|dns:check:1) action_values=(A AAAA CAA CERT CNAME DNSKEY DS HTTPS LOC MX NAPTR NS PTR SMIMEA SRV SSHFP SVCB TLSA TXT URI);;
        dns:diff:1|redirect:import:1) action_mode="file";;
        mail:setup:1) action_values=(microsoft365 google-workspace cloudflare);;
        settings:set:0|setting:set:0) action_values=(always_use_https ciphers min_tls_version security_header.strict_transport_security.enabled security_header.strict_transport_security.include_subdomains security_header.strict_transport_security.max_age security_header.strict_transport_security.preload ssl tls_1_3);;
        settings:set:1|setting:set:1)
          case "$first_arg" in
            always_use_https) action_values=(on off);;
            min_tls_version) action_values=(1.0 1.1 1.2 1.3);;
          esac;;
      esac
    fi
    if (( ${#action_values[@]} )); then
      action_mode=values
    fi

    if [[ -z "$action_mode" ]]; then
      action_mode=flags
      case "$action_key" in
        dns:proxy|dns:copy)
          if [[ "$action_key" == dns:proxy ]]; then
            [[ " A AAAA CNAME " == *" $action_type "* ]] || action_skip+="--content "
          else
            [[ " A AAAA CAA CERT CNAME DNSKEY DS HTTPS LOC MX NAPTR NS PTR SMIMEA SRV SSHFP SVCB TLSA TXT URI " == *" $action_type "* ]] || action_skip+="--content "
            [[ "$action_type" == MX && "$action_seen" == *" --content "* ]] || action_skip+="--priority "
          fi
          [[ "$action_seen" != *" --id "* ]] || action_skip+="--content --priority "
          [[ "$action_seen" != *" --content "* ]] || action_skip+="--id ";;
        dns:search|dns:list)
          [[ "$action_seen" != *" --all-zones "* ]] || action_skip+="--zone "
          [[ "$action_seen" != *" --zone "* ]] || action_skip+="--all-zones "
          [[ "$action_seen" != *" --ip "* ]] || action_skip+="--content "
          [[ "$action_seen" != *" --content "* ]] || action_skip+="--ip "
          [[ "$action_key" != dns:list || "$action_pos" == 0 ]] || action_skip+="--zone ";;
        redirect:move)
          case "$action_seen" in
            *" --before "*|*" --after "*|*" --first "*|*" --last "*) action_skip+="--before --after --first --last ";;
          esac;;
        redirect:audit) (( action_pos == 0 )) || action_skip+="--zone ";;
        rule:simulate|redirect:simulate)
          [[ "$action_seen" != *" --json "* ]] || action_skip+="--only --explain "
          [[ "$action_seen" != *" --only "* && "$action_seen" != *" --explain "* ]] || action_skip+="--json ";;
        doctor:*) (( action_pos == 0 )) || action_skip+="--all-zones ";;
        account:usage)
          [[ "$action_seen" != *" --zones "* ]] || action_skip+="--from --to "
          [[ "$action_seen" != *" --from "* && "$action_seen" != *" --to "* ]] || action_skip+="--zones ";;
        mail:setup)
          [[ -z "$second_arg" || "$second_arg" == microsoft365 ]] || action_skip+="--mx --priority "
          [[ "$second_arg" != cloudflare ]] || action_skip+="--verification ";;
      esac
      for action_word in "${action_options[@]}"; do
        action_flag="${action_word%%:*}"
        [[ "$action_skip" != *" $action_flag "* ]] || continue
        case "$action_flag" in
          --rule|--header|-H|--cookie|--test-url) ;;
          *) [[ "$action_seen" != *" $action_flag "* ]] || continue;;
        esac
        action_result+=("$action_word")
      done
    fi
  fi
  case "$action_mode" in
    zone)
      if [[ -n "${CF_ZONE_ID:-}" && "$CF_ZONE_ID" == "$current"* ]]; then
        _cf_prepare_shell_quoted_replies
        printf -v candidate '%q' "$value_prefix$CF_ZONE_ID"
        COMPREPLY+=("$candidate")
      fi
      return 0;;
    path)
      _cf_complete_files "$current"
      if [[ -n "$value_prefix" ]]; then
        COMPREPLY=("${COMPREPLY[@]/#/$value_prefix}")
      fi
      return 0;;
    file)
      _cf_complete_files "$current"
      [[ -n "$current" ]] || COMPREPLY+=('-')
      return 0;;
    values)
      _cf_complete_words "${action_values[*]}" "$current"
      if [[ -n "$value_prefix" ]]; then
        COMPREPLY=("${COMPREPLY[@]/#/$value_prefix}")
      fi
      return 0;;
    flags) _cf_complete_words "${action_result[*]}" "$current"; return;;
  esac

  case "$command" in
    access)
      if [[ "$COMP_CWORD" -eq 2 ]]; then
        _cf_complete_words 'add create wizard list ls get show set update delete del rm remove --help -h' "$current"
        return
      fi
      local access_action="${COMP_WORDS[2]:-}" access_flags='--account --account-id --json --help -h'
      case "$access_action" in
        add|create|set|update) access_flags="$access_flags --file --name --hostname --host --allow-email --policy-name --session-duration --dry-run -n";;
        wizard) access_flags="$access_flags --dry-run -n";;
        delete|del|rm|remove) access_flags="$access_flags --yes -y --dry-run -n";;
        list|ls|get|show) ;;
        *) return;;
      esac
      case "$previous" in
        --name|--hostname|--host|--allow-email|--policy-name|--session-duration) return;;
      esac
      case "$current" in
        --name=*|--hostname=*|--host=*|--allow-email=*|--policy-name=*|--session-duration=*) return;;
        --file=*)
          option_prefix='--file='
          _cf_complete_files "${current#*=}"
          [[ '-' == "${current#*=}"* ]] && COMPREPLY+=('-')
          COMPREPLY=("${COMPREPLY[@]/#/$option_prefix}")
          return
          ;;
        --account=*|--account-id=*)
          option_prefix="${current%%=*}="
          _cf_complete_resource_values account "${current#*=}"
          COMPREPLY=("${COMPREPLY[@]/#/$option_prefix}")
          return
          ;;
      esac
      _cf_complete_words "$access_flags" "$current"
      ;;
    token)
      if [[ "$COMP_CWORD" -eq 2 ]]; then
        _cf_complete_words 'list get create revoke rotate verify permissions --help -h' "$current"
        return
      fi
      local token_action="${COMP_WORDS[2]:-}" token_flags='--account --account-id --json --help -h'
      if [[ "$token_action" == permissions ]]; then
        if [[ "$COMP_CWORD" -eq 3 ]]; then
          _cf_complete_words 'list get --help -h' "$current"
          return
        fi
        token_action="permissions ${COMP_WORDS[3]:-}"
      fi
      case "$previous" in
        --permission|--expires|--not-before) return;;
        --scope) _cf_complete_words 'account' "$current"; return;;
        --secret-file|--resources-file|--token-file) _cf_complete_files "$current"; return;;
      esac
      case "$current" in
        --permission=*|--expires=*|--not-before=*) return;;
        --scope=*)
          [[ account == "${current#*=}"* ]] && COMPREPLY=(--scope=account)
          return
          ;;
        --secret-file=*|--resources-file=*|--token-file=*)
          option_prefix="${current%%=*}="
          _cf_complete_files "${current#*=}"
          COMPREPLY=("${COMPREPLY[@]/#/$option_prefix}")
          return
          ;;
      esac
      case "$token_action" in
        create) token_flags="$token_flags --permission --scope --resources-file --expires --not-before --secret-file --dry-run -n";;
        list) token_flags="$token_flags --include-expired";;
        revoke) token_flags="$token_flags --dry-run -n";;
        rotate) token_flags="$token_flags --secret-file --dry-run -n";;
        verify) token_flags="$token_flags --token-file";;
        get|'permissions list'|'permissions get') ;;
        *) return;;
      esac
      _cf_complete_words "$token_flags" "$current"
      ;;
    user)
      if [[ "$COMP_CWORD" -eq 2 ]]; then
        _cf_complete_words 'list get compare create copy-permissions permissions --help -h' "$current"
        return
      fi
      local user_action="${COMP_WORDS[2]:-}" user_flags='--account --account-id --json --help -h'
      if [[ "$user_action" == permissions ]]; then
        if [[ "$COMP_CWORD" -eq 3 ]]; then
          _cf_complete_words 'list get add --help -h' "$current"
          return
        fi
        user_action="permissions ${COMP_WORDS[3]:-}"
      fi
      case "$previous" in
        --copy-permissions|--permission|--zone|--resource-group) return;;
        --scope) _cf_complete_words 'account' "$current"; return;;
      esac
      case "$current" in
        --copy-permissions=*|--permission=*|--zone=*|--resource-group=*) return;;
        --scope=*)
          [[ account == "${current#*=}"* ]] && COMPREPLY=(--scope=account)
          return
          ;;
      esac
      case "$user_action" in
        create) user_flags="$user_flags --copy-permissions --dry-run -n --skip-email";;
        copy-permissions) user_flags="$user_flags --replace --dry-run -n";;
        'permissions add') user_flags="$user_flags --permission --scope --zone --resource-group --dry-run -n";;
        list|get|compare|'permissions list'|'permissions get') ;;
        *) return;;
      esac
      _cf_complete_words "$user_flags" "$current"
      ;;
    auth)
      if [[ "$COMP_CWORD" -eq 2 ]]; then
        _cf_complete_words "$auth_commands" "$current"
      elif [[ "${COMP_WORDS[2]:-}" == "verify" ]]; then
        case "$previous" in --token-file) _cf_complete_files "$current"; return;; esac
        case "$current" in
          --token-file=*)
            _cf_complete_files "${current#*=}"
            COMPREPLY=("${COMPREPLY[@]/#/--token-file=}")
            return
            ;;
        esac
        _cf_complete_words "$auth_verify_flags" "$current"
      fi
      ;;
    use)
      if [[ "$COMP_CWORD" -eq 2 ]]; then
        _cf_complete_resource_values account "$current"
        while IFS= read -r candidate; do COMPREPLY+=("$candidate"); done \
          < <(compgen -W '--clear --help' -- "$current")
      fi
      ;;
    list|lists)
      if [[ "$COMP_CWORD" -eq 2 ]]; then
        _cf_complete_words "$list_actions $list_common_flags" "$current"
        return
      fi
      action="${COMP_WORDS[2]:-}"
      list_account_ref="$(_cf_command_account_ref)"
      if [[ "$action" == items || "$action" == item ]]; then
        if [[ "$COMP_CWORD" -eq 3 ]]; then
          _cf_complete_words "$list_item_actions" "$current"
          return
        fi
        subcommand="${COMP_WORDS[3]:-}"
        if [[ "$COMP_CWORD" -eq 4 && "$current" != -* ]]; then
          _cf_complete_resource_values rules-list "$current" "$list_account_ref"
          return
        fi
        case "$subcommand" in
          list|ls) list_flags="$list_items_read_flags";;
          get|show) list_flags="$list_common_flags";;
          add|create) list_flags="$list_items_write_flags";;
          replace|set) list_flags="$list_items_replace_flags";;
          delete|del|rm|clear) list_flags="$list_items_delete_flags";;
        esac
        [[ "$current" != -* ]] || _cf_complete_words "$list_flags" "$current"
        return
      fi
      case "$action" in
        get|show|update|set|delete|del|rm)
          if [[ "$COMP_CWORD" -eq 3 && "$current" != -* ]]; then
            _cf_complete_resource_values rules-list "$current" "$list_account_ref"
            return
          fi
          ;;
      esac
      case "$action" in
        list|ls|get|show|status) list_flags="$list_common_flags";;
        create|add|update|set) list_flags="$list_create_flags";;
        delete|del|rm) list_flags="$list_delete_flags";;
      esac
      if [[ ( "$action" == create || "$action" == add ) && "$COMP_CWORD" -eq 4 \
        && "$current" != -* ]]; then
        _cf_complete_words "$list_kind_values" "$current"
      elif [[ "$current" == -* ]]; then
        _cf_complete_words "$list_flags" "$current"
      fi
      ;;
    settings|setting)
      if [[ "$COMP_CWORD" -eq 2 ]]; then
        _cf_complete_words "$settings_actions" "$current"
        return
      fi
      action="${COMP_WORDS[2]:-}"
      if [[ "$action" == baseline ]]; then
        if [[ "$COMP_CWORD" -eq 3 ]]; then
          _cf_complete_words "$settings_baseline_actions" "$current"
          return
        fi
        subcommand="${COMP_WORDS[3]:-}"
        if [[ "$COMP_CWORD" -eq 4 && "$current" != -* ]]; then
          _cf_complete_files "$current"
          return
        fi
        case "$subcommand" in
          create) settings_flags="$settings_baseline_create_flags";;
          apply) settings_flags="$settings_baseline_apply_flags";;
          validate|show) settings_flags="$settings_baseline_read_flags";;
        esac
        if [[ "$subcommand" == apply && "$COMP_CWORD" -ge 5 && "$current" != -* ]]; then
          _cf_complete_settings_targets "$current"
          return
        fi
        [[ "$current" != -* ]] || _cf_complete_words "$settings_flags" "$current"
        return
      fi
      case "$action" in
        get|show)
          if [[ "$COMP_CWORD" -eq 3 && "$current" != -* ]]; then
            _cf_complete_words "$settings_get_path_values" "$current"
            return
          fi
          ;;
        find)
          if [[ "$COMP_CWORD" -eq 3 && "$current" != -* ]]; then
            _cf_complete_words "$settings_path_values" "$current"
            return
          fi
          ;;
      esac
      if [[ "$action" == find && "$COMP_CWORD" -eq 4 ]]; then
        _cf_complete_words "$settings_operator_values" "$current"
        return
      fi
      if [[ "$action" == audit && "$COMP_CWORD" -eq 3 && "$current" != -* ]]; then
        _cf_complete_files "$current"
        return
      fi
      case "$action" in
        audit) settings_flags="$settings_audit_flags";;
        *) settings_flags="$settings_common_flags";;
      esac
      [[ "$current" != -* ]] || _cf_complete_words "$settings_flags" "$current"
      ;;
    completion|completions)
      [[ "$COMP_CWORD" -eq 2 ]] && _cf_complete_words "$completion_targets" "$current"
      ;;
    api|request)
      if [[ "$current" == -* ]]; then
        _cf_complete_words "$api_flags" "$current"
        return
      fi
      if [[ "$COMP_CWORD" -eq 2 ]]; then
        if [[ -z "$current" || "$current" != /* ]]; then
          _cf_complete_words "$methods $api_paths" "$current"
        else
          _cf_complete_api_paths GET "$current"
        fi
        return
      fi
      subcommand="$(printf '%s' "${COMP_WORDS[2]:-}" | tr '[:lower:]' '[:upper:]')"
      case "$subcommand" in
        GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)
          if [[ "$COMP_CWORD" -eq 3 ]]; then
            if [[ -z "$current" ]]; then
              _cf_complete_words "$api_paths" "$current"
            else
              _cf_complete_api_paths "$subcommand" "$current"
            fi
          else
            _cf_complete_words "$api_flags" "$current"
          fi
          ;;
        *) _cf_complete_words "$api_flags" "$current";;
      esac
      ;;
    dns)
	  local dns_import_flags="--zone --proxy --no-proxy --proxied --comment --requested-by --tag --tags --rrset --force --replace-rrset --dry-run --yes"
	  local dns_backup_flags="--zone --file"
	  local dns_caa_actions="add create get list ls show delete del rm remove"
	  local dns_caa_bundles="aws digicert google letsencrypt sectigo"
	  local dns_caa_add_flags="--zone --ttl --comment --tag --tags --requested-by --bundle --rrset --force --dry-run"
	  local dns_caa_get_flags="--zone"
	  local dns_caa_delete_flags="--zone --bundle --all --yes --force -f --dry-run"
      if [[ "$COMP_CWORD" -eq 2 ]]; then
        _cf_complete_words "$dns_commands" "$current"
        return
      fi
      subcommand="${COMP_WORDS[2]:-}"
      if [[ "$subcommand" == update ]]; then
        (( COMP_CWORD >= 4 )) || return 0
        case "$previous" in
          --zone|--id|--content|--priority|--set-content|--set-priority|--comment|--requested-by|--tag|--tags|--add-tag|--add-tags|--remove-tag|--remove-tags) return 0;;
        esac
        [[ "$current" != --*=* ]] || return 0
        local update_type="" update_skip=" " update_content=0 update_word
        if (( COMP_CWORD == 4 )); then
          dns_flags="$record_types"
        else
          dns_flags=""
          update_type="$(printf '%s' "${COMP_WORDS[4]}" | tr '[:lower:]' '[:upper:]')"
        fi
        for update_word in "${COMP_WORDS[@]:4:COMP_CWORD-4}"; do
          case "${update_word%%=*}" in
            --id) update_skip+="--id --content --priority ";;
            --content) update_skip+="--id --content "; update_content=1;;
            --priority) update_skip+="--id --priority ";;
            --set-content|--set-priority|--proxied|--ttl) update_skip+="${update_word%%=*} ";;
            --comment|--clear-comment) update_skip+="--comment --clear-comment ";;
            --requested-by|--clear-requested-by) update_skip+="--requested-by --clear-requested-by ";;
            --tag|--tags|--add-tag|--add-tags|--remove-tag|--remove-tags) update_skip+="--clear-tags ";;
            --clear-tags) update_skip+="--tag --tags --add-tag --add-tags --remove-tag --remove-tags --clear-tags ";;
            --zone) update_skip+="--zone ";;
          esac
        done
        [[ " $record_types " == *" $update_type "* ]] || update_skip+="--content "
        [[ "$update_type" == MX && "$update_content" == 1 ]] || update_skip+="--priority "
        [[ -z "$update_type" || "$update_type" == -* || "$update_type" == MX ]] || update_skip+="--set-priority "
        case "$update_type" in ""|-*|A|AAAA|CNAME) ;; *) update_skip+="--proxied ";; esac
        for update_word in $dns_update_flags; do
          [[ "$update_skip" == *" $update_word "* ]] || dns_flags+=" $update_word"
        done
        _cf_complete_words "$dns_flags" "$current"
        return
      fi
      if [[ "$subcommand" == "add" ]]; then
        dns_flags="$dns_flags --requested-by --rrset --force"
      fi
      if [[ "$subcommand" == "import" ]]; then
        if [[ "$COMP_CWORD" -eq 3 ]]; then
          if [[ -z "$current" ]]; then
            _cf_complete_files "$current"
            while IFS= read -r candidate; do
              COMPREPLY+=("$candidate")
            done < <(compgen -W "- $dns_import_flags" -- "$current")
          elif [[ "$current" == -* ]]; then
            _cf_complete_words "- $dns_import_flags" "$current"
          else
            _cf_complete_files "$current"
          fi
        else
          _cf_complete_words "$dns_import_flags" "$current"
        fi
        return
      fi
	  if [[ "$subcommand" == "backup" ]]; then
		if [[ "$current" == -* || "$COMP_CWORD" -ge 4 ]]; then
		  _cf_complete_words "$dns_backup_flags" "$current"
		fi
		return
	  fi
      if [[ "$subcommand" == "spf" ]]; then
        if [[ "$COMP_CWORD" -eq 3 ]]; then
          _cf_complete_words "add remove" "$current"
        elif [[ "$previous" != --zone && ( "$current" == --* || "$COMP_CWORD" -ge 6 ) ]]; then
          case "${COMP_WORDS[3]:-}" in
            add|remove) _cf_complete_words "--zone --dry-run" "$current";;
          esac
        fi
        return
      fi
	  if [[ "$subcommand" == "caa" ]]; then
		if [[ "$COMP_CWORD" -eq 3 ]]; then
		  _cf_complete_words "$dns_caa_actions" "$current"
		  return
		fi
        # The owner must precede options. A literal CAA tuple, --bundle
        # and --all are alternative ways to choose the records.
        (( COMP_CWORD >= 5 )) || return 0
        action="${COMP_WORDS[3]:-}"
        case "$action" in
          add|create) dns_flags="$dns_caa_add_flags";;
          get|list|ls|show) dns_flags="$dns_caa_get_flags";;
          delete|del|rm|remove) dns_flags="$dns_caa_delete_flags";;
          *) return 0;;
        esac
        local caa_mode="" caa_word
        if [[ "$dns_flags" != "$dns_caa_get_flags" ]]; then
          if [[ "${COMP_WORDS[5]:-}" =~ ^[0-9]+$ ]]; then
            (( COMP_CWORD >= 8 )) || return 0
            caa_mode=tuple
          else
            for caa_word in "${COMP_WORDS[@]:5:COMP_CWORD-5}"; do
              case "$caa_word" in
                --bundle|--bundle=*) caa_mode=bundle;;
                --all) caa_mode=all;;
              esac
            done
          fi
          if [[ "$caa_mode" == bundle && "$previous" == --bundle ]]; then
            _cf_complete_words "$dns_caa_bundles" "$current"
            return
          fi
          if [[ -z "$caa_mode" ]]; then
            dns_flags="--bundle"
            case "$action" in delete|del|rm|remove) dns_flags="$dns_flags --all";; esac
          else
            dns_flags="${dns_flags/ --all/}"
            [[ "$caa_mode" == bundle ]] || dns_flags="${dns_flags/ --bundle/}"
          fi
        fi
        case "$previous" in --zone|--comment|--tag|--tags|--requested-by|--bundle) return 0;; esac
        for caa_word in "${COMP_WORDS[@]:5:COMP_CWORD-5}"; do
          case "$caa_word" in
            --zone|--zone=*) dns_flags="${dns_flags/--zone/}";;
            --rrset|--force) dns_flags="${dns_flags/ --rrset/}"; dns_flags="${dns_flags/ --force/}";;
          esac
        done
        _cf_complete_words "$dns_flags" "$current"
		return
	  fi
      if [[ "$COMP_CWORD" -eq 4 ]]; then
        case "$subcommand" in
          add|set) _cf_complete_words "$record_types DUMMY" "$current"; return;;
          get) _cf_complete_words "$record_types $dns_get_flags" "$current"; return;;
          delete|del|rm|remove) _cf_complete_words "$record_types $dns_delete_flags" "$current"; return;;
        esac
      fi
      if [[ "$subcommand" == "add" || "$subcommand" == "set" ]]; then
        local dns_type_position=4 dns_write_type
        if [[ "${COMP_WORDS[4]:-}" == [Ii][Nn] ]]; then
          dns_type_position=5
        elif [[ "${COMP_WORDS[4]:-}" =~ ^[0-9]+$ && "${COMP_WORDS[5]:-}" == [Ii][Nn] ]]; then
          dns_type_position=6
        fi
        if (( COMP_CWORD == dns_type_position )); then
          _cf_complete_words "$record_types" "$current"
          return
        fi
        dns_write_type="$(printf '%s' "${COMP_WORDS[dns_type_position]:-}" | tr '[:lower:]' '[:upper:]')"
        dns_option_start=$((dns_type_position + 2))
        case "$dns_write_type" in
          DUMMY) dns_option_start=5;;
          MX) dns_option_start=$((dns_type_position + 3)); boolean_values=false;;
          CAA)
            boolean_values=false
            # A quoted presentation string is already a complete value.
            if [[ "${COMP_WORDS[dns_type_position+1]:-}" =~ ^[0-9]+$ ]]; then
              dns_option_start=$((dns_type_position + 4))
            fi
            ;;
          A|AAAA|CNAME) ;;
          *) boolean_values=false;;
        esac
        if (( COMP_CWORD < dns_option_start )); then
          return 0
        elif [[ "$previous" == --proxied ]]; then
          _cf_complete_words "$boolean_values" "$current"
        else
          _cf_complete_words "$dns_flags" "$current"
        fi
        return
      fi
	  if [[ "$subcommand" == "delete" || "$subcommand" == "del" || "$subcommand" == "rm" || "$subcommand" == "remove" ]]; then
		if [[ "$COMP_CWORD" -eq 5 \
		  && "$(printf '%s' "${COMP_WORDS[4]:-}" | tr '[:lower:]' '[:upper:]')" == "IN" ]]; then
		  _cf_complete_words "CAA" "$current"
		  return
		fi
		if [[ "$COMP_CWORD" -eq 6 && "${COMP_WORDS[4]:-}" =~ ^[0-9]+$ \
		  && "$(printf '%s' "${COMP_WORDS[5]:-}" | tr '[:lower:]' '[:upper:]')" == "IN" ]]; then
		  _cf_complete_words "CAA" "$current"
		  return
		fi
	  fi
      if [[ "$subcommand" == "get" && ( "$current" == -* || "$COMP_CWORD" -ge 5 ) ]]; then
        _cf_complete_words "$dns_get_flags" "$current"
      elif [[ ( "$subcommand" == "delete" || "$subcommand" == "del" || "$subcommand" == "rm" || "$subcommand" == "remove" ) \
        && ( "$current" == -* || "$COMP_CWORD" -ge 5 ) ]]; then
        local caa_type=4
        if [[ "${COMP_WORDS[4]:-}" == [Ii][Nn] ]]; then
          caa_type=5
        elif [[ "${COMP_WORDS[4]:-}" =~ ^[0-9]+$ && "${COMP_WORDS[5]:-}" == [Ii][Nn] ]]; then
          caa_type=6
        fi
        if [[ "${COMP_WORDS[caa_type]:-}" == [Cc][Aa][Aa] ]] && { (( caa_type > 4 )) || [[ "${COMP_WORDS[caa_type+1]:-}" =~ ^[0-9]+$ ]]; }; then
          (( COMP_CWORD >= caa_type + 4 )) || return 0
          dns_delete_flags="${dns_delete_flags/ --include-subdomains/}"
        elif [[ "$COMP_CWORD" -eq 5 || "${COMP_WORDS[5]:-}" == -* ]]; then
          local dns_delete_type i
          dns_delete_type="$(printf '%s' "${COMP_WORDS[4]:-}" | tr '[:lower:]' '[:upper:]')"
          [[ "$previous" != --content && "$current" != --content=* ]] || return 0
          [[ "$previous" != --priority && "$current" != --priority=* ]] || return 0
          for ((i = 5; i < COMP_CWORD; i++)); do
            case "${COMP_WORDS[i]}" in
              --include-subdomains) dns_delete_exact_flags=""; dns_delete_mx_flags="";;
              --content|--content=*) dns_delete_exact_flags="";;
              --priority|--priority=*) dns_delete_mx_flags="";;
              *) continue;;
            esac
            dns_delete_flags="${dns_delete_flags/ --include-subdomains/}"
          done
          if [[ " $record_types " == *" $dns_delete_type "* ]]; then
            dns_delete_flags="$dns_delete_flags $dns_delete_exact_flags"
          fi
          if [[ "$dns_delete_type" == MX ]]; then
            dns_delete_flags="$dns_delete_flags $dns_delete_mx_flags"
          fi
        fi
        _cf_complete_words "$dns_delete_flags" "$current"
      fi
      ;;
    redirect)
      if [[ "$COMP_CWORD" -eq 2 ]]; then
        _cf_complete_words "$redirect_actions" "$current"
        return
      fi
      action="${COMP_WORDS[2]:-}"
      local i positional=0 last="" redirect_template="" route=""
      case "$action" in
        templates|template)
          for ((i=3; i<COMP_CWORD; i++)); do
            [[ "${COMP_WORDS[i]}" == -* ]] || positional=1
          done
          if [[ "$positional" -eq 0 && "$current" != -* ]]; then
            _cf_complete_words "$redirect_template_values" "$current"
          else
            _cf_complete_words "$redirect_flags" "$current"
          fi
          return 0;;
        add) redirect_flags+=" $redirect_write_flags $redirect_add_flags";;
        update) redirect_flags+=" $redirect_write_flags $redirect_update_flags";;
        list|ls|get|show) ;;
        enable|disable|rename) redirect_flags+=" $redirect_write_flags";;
        delete|del|rm|remove) redirect_flags+=" $redirect_write_flags $redirect_delete_flags";;
        *) return 0;;
      esac
      redirect_flags+=" $redirect_zone_flags"
      case "$action" in
        add|update|enable|disable) redirect_flags+=" $redirect_preview_flags";;
      esac
      case "$previous" in
        --test-url|--destination|--name|--subdomain|--subdomains|--add-subdomain|--add-subdomains|--remove-subdomain|--remove-subdomains) return 0;;
      esac
      case "$current" in
        --test-url=*|--name=*|--subdomain=*|--subdomains=*|--add-subdomain=*|--add-subdomains=*|--remove-subdomain=*|--remove-subdomains=*) return 0;;
      esac
      if [[ "$previous" == --zone || "$current" == --zone=* ]]; then
        local zone_candidate="${CF_ZONE_ID:-}"
        if [[ -n "$zone_candidate" ]]; then
          [[ "$current" != --zone=* ]] || zone_candidate="--zone=$zone_candidate"
          if [[ "$zone_candidate" == "$current"* ]]; then
            _cf_prepare_shell_quoted_replies
            printf -v candidate '%q' "$zone_candidate"
            COMPREPLY+=("$candidate")
          fi
        fi
      elif [[ "$action" != add ]]; then
        _cf_complete_words "$redirect_flags" "$current"
      elif [[ "$previous" == --template || "$current" == --template=* ]]; then
        _cf_complete_words "$redirect_template_values" "${current#--template=}"
        if [[ "$current" == --template=* ]]; then
          for ((i=0; i<${#COMPREPLY[@]}; i++)); do
            COMPREPLY[i]="--template=${COMPREPLY[i]}"
          done
        fi
      else
        for ((i=3; i<COMP_CWORD; i++)); do
          case "${COMP_WORDS[i]}" in
            --template=*) redirect_template="${COMP_WORDS[i]#--template=}";;
            --zone|--name|--template|--subdomain|--subdomains|--test-url)
              local redirect_option="${COMP_WORDS[i]}"
              [[ "${COMP_WORDS[i+1]:-}" != '=' ]] || i=$((i + 1))
              i=$((i + 1))
              [[ "$redirect_option" != --template ]] || redirect_template="${COMP_WORDS[i]:-}";;
            -*) ;;
            # Readline splits URLs on ':' and '='. A standalone @ means the apex.
            :|=) i=$((i + 1));;
            *) positional=$((positional + 1)); last="${COMP_WORDS[i]}"; route+=" $last";;
          esac
        done
        # Recognize the same route with or without shell quotes.
        route="${route//\'/}"
        case "${route//\"/} " in
          *" @ to www "*|*" www to @ "*) redirect_template=www;;
          *" * to @ "*) redirect_template=subdomains-to-apex;;
        esac
        case "$redirect_template" in
          "") redirect_flags+=" $redirect_match_flags";;
          subdomains-to-apex|"* to @") redirect_flags+=" $redirect_subdomain_flags";;
        esac
        if [[ "$current" == -* ]]; then
          _cf_complete_words "$redirect_flags" "$current"
        elif [[ -n "$redirect_template" || "$positional" -ge 2 ]]; then
          if [[ " $redirect_status_values " == *" $last "* ]]; then
            _cf_complete_words "$redirect_flags" "$current"
          else
            _cf_complete_words "$redirect_status_values" "$current"
          fi
        fi
      fi
      ;;
    cache)
      if [[ "$COMP_CWORD" -eq 2 ]]; then
        _cf_complete_words "$cache_resources" "$current"
        return
      fi
      subcommand="${COMP_WORDS[2]:-}"
      if [[ "$subcommand" == "purge" ]]; then
        case "$previous" in --prefix|--host|--tag|--url) return 0;; esac
        case "$current" in --prefix=*|--host=*|--tag=*|--url=*) return 0;; esac
        local zone_prefix="" zone_value="$current"
        if [[ "$current" == --zone=* ]]; then
          zone_prefix="--zone="
          zone_value="${current#*=}"
        elif [[ "$previous" != --zone ]]; then
          local purge_selector="" purge_zone="" purge_skip=0 purge_i purge_word
          for ((purge_i = 3; purge_i < COMP_CWORD; purge_i++)); do
            purge_word="${COMP_WORDS[purge_i]}"
            if (( purge_skip )); then
              [[ "$purge_word" == = ]] || purge_skip=0
              continue
            fi
            # Readline can split a single URL at colons and equals signs.
            case "$purge_word" in :|=|'@') purge_skip=1; continue;; esac
            case "${purge_word%%=*}" in
              --prefix|--host|--tag|--url) purge_selector="${purge_word%%=*}";;
              --zone) purge_zone=1;;
              -*) continue;;
              *) purge_zone=1; continue;;
            esac
            [[ "$purge_word" == *=* ]] || purge_skip=1
          done
          [[ -z "$purge_zone" ]] || cache_purge_flags="${cache_purge_flags/--zone/}"
          if [[ -n "$purge_selector" ]]; then
            for candidate in --prefix --host --tag --url; do
              [[ "$candidate" == "$purge_selector" ]] || cache_purge_flags="${cache_purge_flags/$candidate/}"
            done
          fi
          _cf_complete_words "$cache_purge_flags" "$current"
          [[ "$COMP_CWORD" -eq 3 ]] || return 0
        fi
        if [[ -n "${CF_ZONE_ID:-}" && "$CF_ZONE_ID" == "$zone_value"* ]]; then
          _cf_prepare_shell_quoted_replies
          printf -v candidate '%q' "$zone_prefix$CF_ZONE_ID"
          COMPREPLY+=("$candidate")
        fi
      elif [[ "$subcommand" == "rules" || "$subcommand" == "rule" ]]; then
        if [[ "$COMP_CWORD" -eq 3 ]]; then
          _cf_complete_words "$cache_rule_actions" "$current"
          return
        fi
        action="${COMP_WORDS[3]:-}"
        case "$action" in
          list|ls|get|show) cache_flags="$cache_read_flags";;
          delete|del|rm) cache_flags="$cache_delete_flags";;
        esac
        if [[ "$current" == -* || "$action" == "add" || "$action" == "create" || "$COMP_CWORD" -ge 5 ]]; then
          _cf_complete_words "$cache_flags" "$current"
        fi
      elif [[ "$subcommand" == "wordpress" || "$subcommand" == "wp" ]]; then
        if [[ "$COMP_CWORD" -eq 3 ]]; then
          _cf_complete_words "$wordpress_actions" "$current"
          return
        fi
        action="${COMP_WORDS[3]:-}"
        case "$action" in
          status|show) wordpress_flags="$wordpress_status_flags";;
          purge) wordpress_flags="$wordpress_purge_flags";;
          remove|uninstall|delete|del|rm) wordpress_flags="$wordpress_remove_flags";;
          plan|preview) wordpress_flags="$wordpress_plan_flags";;
        esac
        if [[ "$current" == -* || "$COMP_CWORD" -ge 4 ]]; then
          _cf_complete_words "$wordpress_flags" "$current"
        fi
      fi
      ;;
    kv)
      if [[ "$COMP_CWORD" -eq 2 ]]; then
        _cf_complete_words "$kv_actions" "$current"
        return
      fi
      subcommand="${COMP_WORDS[2]:-}"
      case "$subcommand" in
        namespaces|namespace|ns)
          if [[ "$COMP_CWORD" -eq 3 ]]; then
            _cf_complete_words "$kv_namespace_actions $kv_account_flags" "$current"
          elif [[ "$current" == -* ]]; then
            _cf_complete_words "$kv_account_flags" "$current"
          fi
          ;;
        list|ls)
          if [[ "$current" == -* || "$COMP_CWORD" -ge 4 ]]; then
            _cf_complete_words "$kv_account_flags" "$current"
          fi
          ;;
        get)
          if [[ "$current" == -* || "$COMP_CWORD" -ge 5 ]]; then
            _cf_complete_words "$kv_account_flags" "$current"
          fi
          ;;
        set)
          if [[ "$current" == -* || "$COMP_CWORD" -ge 6 ]]; then
            _cf_complete_words "$kv_flags" "$current"
          fi
          ;;
        delete|del|rm|trunc|truncate)
          if [[ "$current" == -* || "$COMP_CWORD" -ge 5 || ( "$subcommand" == "trunc" && "$COMP_CWORD" -ge 4 ) || ( "$subcommand" == "truncate" && "$COMP_CWORD" -ge 4 ) ]]; then
            _cf_complete_words "$kv_delete_flags" "$current"
          fi
          ;;
      esac
      ;;
  esac
}

_cf_go() {
  local -a cf_args=("${COMP_WORDS[0]}")
  local cf_current="${COMP_WORDS[COMP_CWORD]:-}" cf_flag
  COMPREPLY=()
  # Only adjust the completion function's view of the command line. Leave
  # option values, including literal -v and --verbose, in their original slots.
  local cf_word cf_value=0 cf_verbose=0
  for cf_word in "${COMP_WORDS[@]:1:COMP_CWORD-1}"; do
    if (( cf_value )); then
      [[ "$cf_word" == "=" ]] || cf_value=0
    else
      case "$cf_word" in
        --) return 0;;
        -v|--verbose) cf_verbose=1; continue;;
        --version) (( ${#cf_args[@]} != 1 )) || cf_word=version;;
        --prefix) [[ " ${cf_args[*]} " != *" cache purge "* ]] || cf_value=1;;
        -*) [[ " --account --account-id --action-parameters --add-subdomain --add-subdomains --add-tag --add-tags --after --allow-email --before --body --bundle --bypass-cookie --bypass-path --cache --cache-control --city --comment --content --content-disposition --content-encoding --content-language --content-type --cookie --copy-permissions --country --data --data-binary --delimiter --desc --description --destination --edge-ttl --enabled --end --exclude --expiration --expires --expr --expression --file --form --from --from-zone --group --header --host --hostname --id --if-match --if-none-match --index --ip --jq --jurisdiction --limit --max-pages --metadata --method --mx --name --not-before --only --output --parameters --params --path --permission --policy-name --priority --protocol --proxied --query --range --ref --remove-subdomain --remove-subdomains --remove-tag --remove-tags --requested-by --resource-group --resources-file --retry --rule --scope --search --secret-file --selector --session-duration --set-content --set-priority --stale-if-error --stale-while-revalidate --start --start-after --status --status-code --storage-class --subdomain --subdomains --tag --tags --target --target-zone --template --test-url --to --token-file --ttl --type --url --verification --zone --zone-id -F -H -X -d -o -q " != *" $cf_word "* ]] || cf_value=1;;
      esac
    fi
    cf_args+=("$cf_word")
  done
  local COMP_CWORD=${#cf_args[@]}
  local -a COMP_WORDS=("${cf_args[@]}" "$cf_current")
  _cf_go_dispatch
  if [[ "$cf_current" == -* ]] && (( !cf_value )); then
    if (( !cf_verbose )); then
      for cf_flag in -v --verbose; do
        [[ "$cf_flag" != "$cf_current"* ]] || COMPREPLY+=("$cf_flag")
      done
    fi
    if (( COMP_CWORD == 1 )) && [[ --version == "$cf_current"* ]]; then
      COMPREPLY+=(--version)
    fi
  fi
}

complete -F _cf_go cf
# Go R2 completion. The shared generated definition above remains the
# source of truth for commands in cf.

_cf_go_r2_complete_words() {
  local choices="$1" current="$2" candidate
  while IFS= read -r candidate; do
    [[ -n "$candidate" ]] && COMPREPLY+=("$candidate")
  done < <(compgen -W "$choices" -- "$current")
}

_cf_go_r2_complete_attached() {
  local prefix="$1" choices="$2" current="$3" candidate
  current="${current#"$prefix"}"
  while IFS= read -r candidate; do
    [[ -n "$candidate" ]] && COMPREPLY+=("${prefix}${candidate}")
  done < <(compgen -W "$choices" -- "$current")
}

_cf_go_r2_prepare_shell_quoted_replies() {
  compopt +o filenames 2>/dev/null || true
  compopt -o noquote 2>/dev/null || true
}

_cf_go_r2_complete_files() {
  local current="$1" candidate
  local has_directory=0
  _cf_go_r2_prepare_shell_quoted_replies
  while IFS= read -r candidate; do
    [[ -n "$candidate" ]] || continue
    if [[ -d "$candidate" ]]; then
      candidate="${candidate%/}/"
      has_directory=1
    fi
    printf -v candidate '%q' "$candidate"
    COMPREPLY+=("$candidate")
  done < <(compgen -f -- "$current")
  if [[ "$has_directory" -eq 1 ]]; then
    compopt -o nospace 2>/dev/null || true
  fi
}

_cf_go_r2_complete_attached_files() {
  local prefix="$1" current="$2" candidate
  local has_directory=0
  _cf_go_r2_prepare_shell_quoted_replies
  current="${current#"$prefix"}"
  while IFS= read -r candidate; do
    [[ -n "$candidate" ]] || continue
    if [[ -d "$candidate" ]]; then
      candidate="${candidate%/}/"
      has_directory=1
    fi
    candidate="${prefix}${candidate}"
    printf -v candidate '%q' "$candidate"
    COMPREPLY+=("$candidate")
  done < <(compgen -f -- "$current")
  if [[ "$has_directory" -eq 1 ]]; then
    compopt -o nospace 2>/dev/null || true
  fi
}

_cf_go_base() {
  local current previous action operation option_prefix flags
  local r2_actions r2_operations jurisdictions storage_classes retries limits expiries

  current="${COMP_WORDS[COMP_CWORD]:-}"
  previous=""
  (( COMP_CWORD > 0 )) && previous="${COMP_WORDS[COMP_CWORD-1]:-}"
  if [[ "$current" == "=" && "$previous" == --* ]]; then
    current=""
  elif [[ "$previous" == "=" && "$COMP_CWORD" -ge 2 && "${COMP_WORDS[COMP_CWORD-2]:-}" == --* ]]; then
    previous="${COMP_WORDS[COMP_CWORD-2]}"
  fi

  if [[ "${COMP_WORDS[1]:-}" != "r2" ]]; then
    COMPREPLY=()
    if declare -F _cf >/dev/null 2>&1; then
      _cf
    fi
    if [[ "$COMP_CWORD" -eq 1 ]]; then
      _cf_go_r2_complete_words "r2" "$current"
    fi
    return
  fi

  COMPREPLY=()
  r2_actions="buckets bucket list ls head get put delete del rm presign help --help -h"
  r2_operations="get put head delete"
  jurisdictions="default eu fedramp"
  storage_classes="standard infrequent-access"
  retries="0 1 2 3 5 10 20"
  limits="1 10 100 500 1000 10000"
  expiries="60 300 900 3600 21600 86400 604800"

  if [[ "$COMP_CWORD" -eq 2 ]]; then
    _cf_go_r2_complete_words "$r2_actions" "$current"
    return
  fi

  action="$(printf '%s' "${COMP_WORDS[2]:-}" | tr '[:upper:]' '[:lower:]')"
  operation=""
  [[ "$action" == "presign" ]] \
    && operation="$(printf '%s' "${COMP_WORDS[3]:-}" | tr '[:upper:]' '[:lower:]')"

  case "$previous" in
    --jurisdiction) _cf_go_r2_complete_words "$jurisdictions" "$current"; return;;
    --storage-class) _cf_go_r2_complete_words "$storage_classes" "$current"; return;;
    --retry) _cf_go_r2_complete_words "$retries" "$current"; return;;
    --limit) _cf_go_r2_complete_words "$limits" "$current"; return;;
    --expires) _cf_go_r2_complete_words "$expiries" "$current"; return;;
    -o|--output)
      _cf_go_r2_complete_words "-" "$current"
      _cf_go_r2_complete_files "$current"
      return
      ;;
    --file|--path) _cf_go_r2_complete_files "$current"; return;;
  esac

  case "$current" in
    --jurisdiction=*) _cf_go_r2_complete_attached "--jurisdiction=" "$jurisdictions" "$current"; return;;
    --storage-class=*) _cf_go_r2_complete_attached "--storage-class=" "$storage_classes" "$current"; return;;
    --retry=*) _cf_go_r2_complete_attached "--retry=" "$retries" "$current"; return;;
    --limit=*) _cf_go_r2_complete_attached "--limit=" "$limits" "$current"; return;;
    --expires=*) _cf_go_r2_complete_attached "--expires=" "$expiries" "$current"; return;;
    --output=*)
      option_prefix="--output="
      _cf_go_r2_complete_attached "$option_prefix" "-" "$current"
      _cf_go_r2_complete_attached_files "$option_prefix" "$current"
      return
      ;;
    --file=*) _cf_go_r2_complete_attached_files "--file=" "$current"; return;;
    --path=*) _cf_go_r2_complete_attached_files "--path=" "$current"; return;;
  esac

  if [[ "$action" == "presign" && "$COMP_CWORD" -eq 3 ]]; then
    _cf_go_r2_complete_words "$r2_operations" "$current"
    return
  fi

  case "$action" in
    buckets|bucket)
      flags="--account --account-id --jurisdiction --retry --json --help -h"
      ;;
    list|ls)
      flags="--account --account-id --jurisdiction --retry --prefix --delimiter --start-after --limit --json --help -h"
      ;;
    head)
      flags="--account --account-id --jurisdiction --retry --if-match --if-none-match --json --help -h"
      ;;
    get)
      flags="--account --account-id --jurisdiction --retry --output -o --range --if-match --if-none-match --help -h"
      ;;
    put)
      flags="--account --account-id --jurisdiction --retry --file --path --stdin --content-type --cache-control --content-disposition --content-encoding --content-language --metadata --storage-class --overwrite --if-match --dry-run -n --json --help -h"
      ;;
    delete|del|rm)
      flags="--account --account-id --jurisdiction --retry --dry-run -n --yes -y --json --help -h"
      ;;
    presign)
      flags="--account --account-id --jurisdiction --expires --json --help -h"
      if [[ "$operation" == "put" ]]; then
        flags="$flags --content-type --overwrite --if-match"
      fi
      ;;
    *)
      return
      ;;
  esac
  _cf_go_r2_complete_words "$flags" "$current"
}

# The final registration enables the complete cf command set.
complete -F _cf_go cf
# Go Cloudflare user profile completion. The shared generated definition
# remains the source of truth for commands in cf.

_cf_go_profile_complete_words() {
  local choices="$1" current="$2" candidate
  while IFS= read -r candidate; do
    [[ -n "$candidate" ]] && COMPREPLY+=("$candidate")
  done < <(compgen -W "$choices" -- "$current")
}

_cf_go_profile() {
  local current action fields flags
  current="${COMP_WORDS[COMP_CWORD]:-}"
  action="$(printf '%s' "${COMP_WORDS[2]:-}" | tr '[:upper:]' '[:lower:]')"
  fields="first_name= last_name= country= telephone= zipcode="
  flags="--json --help -h"
  COMPREPLY=()

  if [[ "$COMP_CWORD" -eq 2 ]]; then
    _cf_go_profile_complete_words "get show set $flags" "$current"
    return
  fi

  if [[ "$action" == set ]]; then
    if [[ "$current" == -* ]]; then
      _cf_go_profile_complete_words "$flags" "$current"
    elif [[ "$current" != *=* ]]; then
      _cf_go_profile_complete_words "$fields" "$current"
      compopt -o nospace 2>/dev/null || true
    fi
    return
  fi

  case "$action" in
    get|show) _cf_go_profile_complete_words "$flags" "$current";;
  esac
}

_cf_go_before_open() {
  local current="${COMP_WORDS[COMP_CWORD]:-}"
  if [[ "${COMP_WORDS[1]:-}" == profile ]]; then
    _cf_go_profile
    return
  fi
  _cf_go_base
  if [[ "$COMP_CWORD" -eq 1 ]]; then
    _cf_go_profile_complete_words "profile" "$current"
  fi
}

# The final registration enables the complete cf command set.
complete -F _cf_go cf
# Go Cloudflare dashboard completion. The shared generated definition
# remains the source of truth for commands in cf.

_cf_go_open_complete_words() {
  local choices="$1" current="$2" candidate
  while IFS= read -r candidate; do
    [[ -n "$candidate" ]] && COMPREPLY+=("$candidate")
  done < <(compgen -W "$choices" -- "$current")
}

_cf_go_open() {
  local current zone_hint
  current="${COMP_WORDS[COMP_CWORD]:-}"
  zone_hint="${CF_ZONE_ID:-}"
  COMPREPLY=()

  if [[ "$COMP_CWORD" -eq 2 ]]; then
    _cf_go_open_complete_words "$zone_hint --help -h" "$current"
    return
  fi
  if [[ "$COMP_CWORD" -eq 3 ]]; then
    _cf_go_open_complete_words "dns --help -h" "$current"
  fi
}

_cf_go_dispatch() {
  local current="${COMP_WORDS[COMP_CWORD]:-}"
  if [[ "${COMP_WORDS[1]:-}" == zone && "$COMP_CWORD" -gt 2 && ! "${COMP_WORDS[2]:-}" =~ ^(list|info|status|nameservers|add)$ ]]; then
    _cf_go_zone
    return
  fi
  if [[ "${COMP_WORDS[1]:-}" == waf ]]; then
    _cf_go_waf
    return
  fi
  if [[ "${COMP_WORDS[1]:-}" == aig ]]; then
    _cf_go_aig
    return
  fi
  if [[ "${COMP_WORDS[1]:-}" == open ]]; then
    _cf_go_open
    return
  fi
  _cf_go_before_open
  if [[ "$COMP_CWORD" -eq 1 ]]; then
    _cf_go_open_complete_words "open aig waf" "$current"
  fi
}

# The final registration enables the complete cf command set.
complete -F _cf_go cf

# AI Gateway management and account billing.
_cf_go_aig() {
  local current="${COMP_WORDS[COMP_CWORD]:-}" previous="${COMP_WORDS[COMP_CWORD-1]:-}"
  local action_index=2 action flags choices
  local billing_actions="balance credits topup topup-status topup-limits invoices invoice-preview usage auto-topup"
  COMPREPLY=()
  flags="--account --account-id --json --help -h"
  choices="list ls get show create add update set delete del rm url billing $billing_actions"
  if [[ "${COMP_WORDS[2]:-}" == billing ]]; then
    action_index=3
    choices="$billing_actions"
  fi
  if [[ "$COMP_CWORD" -eq "$action_index" ]]; then
    _cf_complete_words "$choices $flags" "$current"
    return
  fi
  action="${COMP_WORDS[action_index]:-}"
  case "$previous" in
    --account|--account-id) _cf_complete_resource_values account "$current"; return;;
    --type) _cf_complete_words 'all auto manual' "$current"; return;;
    --group) _cf_complete_words 'day hour' "$current"; return;;
    --payment-method|--start|--end|--search|--page|--per-page) return;;
  esac
  case "$action" in
    list|ls) flags="$flags --search --page --per-page";;
    delete|del|rm) flags="$flags --yes --force -f -y";;
    invoices) flags="$flags --type";;
    usage) flags="$flags --group --start --end";;
    create|add|update|set)
      if [[ "$COMP_CWORD" -gt "$((action_index+1))" && "$current" != -* ]]; then
        _cf_complete_words 'authentication= byok_only= collect_logs= cache_ttl= cache_invalidate_on_update= rate_limiting_interval= rate_limiting_limit= rate_limiting_technique= workers_ai_billing_mode=unified workers_ai_billing_mode=postpaid retry_backoff= retry_delay= retry_max_attempts= log_management= log_management_strategy= logpush= logpush_public_key= store_id= zdr=' "$current"
        if [[ "$action" == update || "$action" == set ]]; then
          local extra
          while IFS= read -r extra; do COMPREPLY+=("$extra"); done < <(compgen -W 'dlp= guardrails= otel= spend_limits= stripe= log_classification=' -- "$current")
        fi
        return
      fi
      ;;
  esac
  _cf_complete_words "$flags" "$current"
}

# Inspect or deploy managed WAF rules across an account.
_cf_go_waf() {
  local current="${COMP_WORDS[COMP_CWORD]:-}" previous="${COMP_WORDS[COMP_CWORD-1]:-}"
  local choices token i skip_value=0 has_ruleset=0
  COMPREPLY=()
  if [[ "$COMP_CWORD" -eq 2 ]]; then
    _cf_complete_words 'managed --help -h' "$current"
    return
  fi
  [[ "${COMP_WORDS[2]:-}" == managed ]] || return
  if [[ "$COMP_CWORD" -eq 3 ]]; then
    _cf_complete_words 'get add --help -h' "$current"
    return
  fi
  [[ "${COMP_WORDS[3]:-}" == add || "${COMP_WORDS[3]:-}" == get ]] || return
  case "$previous" in
    --account|--account-id) _cf_complete_resource_values account "$current"; return;;
    --rule|--exclude) return;;
  esac
  for ((i=4; i<COMP_CWORD; i++)); do
    token="${COMP_WORDS[i]}"
    if [[ "$skip_value" -eq 1 ]]; then
      skip_value=0
      continue
    fi
    case "$token" in
      --account|--account-id|--rule|--exclude) skip_value=1;;
      -*) ;;
      *) has_ruleset=1;;
    esac
  done
  choices='--account --account-id --exclude --json --help -h'
  if [[ "${COMP_WORDS[3]}" == add ]]; then
    choices="$choices --rule --dry-run -n --yes -y"
  fi
  if [[ "$has_ruleset" -eq 0 ]]; then
    choices="cloudflare owasp $choices"
  fi
  _cf_complete_words "$choices" "$current"
}

# Read or change a zone's subscription plan; rate IDs are suggested offline.
_cf_go_zone() {
  local current="${COMP_WORDS[COMP_CWORD]:-}" previous="${COMP_WORDS[COMP_CWORD-1]:-}"
  local token i skip_value=0 after_separator=0 choices
  local -a positionals=()
  COMPREPLY=()
  for ((i=2; i<COMP_CWORD; i++)); do
    token="${COMP_WORDS[i]}"
    if [[ "$skip_value" -eq 1 ]]; then
      skip_value=0
      continue
    fi
    if [[ "$after_separator" -eq 1 ]]; then
      positionals+=("$token")
      continue
    fi
    case "$token" in
      --) after_separator=1;;
      --account|--account-id) skip_value=1;;
      -*) ;;
      *) positionals+=("$token");;
    esac
  done
  if [[ "$skip_value" -eq 1 ]]; then
    _cf_complete_resource_values account "$current"
    return
  fi
  choices=''
  if [[ "$after_separator" -eq 0 ]]; then
    choices='--account --account-id --json --help -h'
    if [[ "${positionals[1]:-}" != get ]]; then
      choices="$choices --dry-run -n --yes -y"
    fi
  fi
  case "${#positionals[@]}" in
    1) choices="get set $choices";;
    2) [[ "${positionals[1]}" == get || "${positionals[1]}" == set ]] && choices="rate plan $choices";;
    3)
      if [[ "${positionals[1]}" == set && ( "${positionals[2]}" == rate || "${positionals[2]}" == plan ) ]]; then
        choices="free lite pro pro_plus business enterprise partners_free partners_pro partners_business partners_enterprise $choices"
      fi
      ;;
  esac
  _cf_complete_words "$choices" "$current"
}
