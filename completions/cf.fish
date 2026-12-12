complete -c cf -f

function __cf_needs_action
    set -l tokens (commandline -opc)
    test (count $tokens) -eq 2; and test "$tokens[2]" = "$argv[1]"
end

# Compare command paths positionally. A host, redirect name or tag can also
# happen to be a command name such as "list".
function __cf_action_is
    set -l tokens (commandline -opc)
    test "$tokens[2]" = "$argv[1]"; or return 1
    set -l option "$argv[-1]"
    if test "$argv[1]" != doctor
        contains -- "$tokens[3]" $argv[2..-2]; or return 1
    end
    set -l count (count $tokens)
    switch "$option"
        case '@type'
            if test "$tokens[3]" = copy
                test $count -eq 5
            else
                test $count -eq 4
            end
            return
        case '@file' '@provider'
            test $count -eq 4
            return
        case '@proxy'
            test $count -eq 4; or begin
                test $count -eq 5; and contains -- (string upper -- "$tokens[5]") A AAAA CNAME
            end
            return
        case '@setting'
            test $count -eq 3; or test $count -eq 4
            return
    end
    switch "$tokens[2]:$tokens[3]:$option"
        case dns:proxy:--content
            test $count -ge 5; and contains -- (string upper -- "$tokens[5]") A AAAA CNAME; or return 1
            not __fish_seen_argument -l id
        case dns:copy:--content
            test $count -ge 6; and contains -- (string upper -- "$tokens[6]") A AAAA CAA CERT CNAME DNSKEY DS HTTPS LOC MX NAPTR NS PTR SMIMEA SRV SSHFP SVCB TLSA TXT URI; or return 1
            not __fish_seen_argument -l id
        case dns:copy:--priority
            test $count -ge 6; and test (string upper -- "$tokens[6]") = MX; or return 1
            __fish_seen_argument -l content; and not __fish_seen_argument -l id
        case dns:copy:--id dns:proxy:--id
            not __fish_seen_argument -l content -l priority
        case dns:search:--zone
            not __fish_seen_argument -l all-zones
        case dns:search:--all-zones
            not __fish_seen_argument -l zone
        case dns:search:--ip dns:list:--ip
            not __fish_seen_argument -l content
        case dns:search:--content dns:list:--content
            not __fish_seen_argument -l ip
        case dns:list:--zone redirect:audit:--zone
            test $count -eq 3; or string match -q -- '-*' "$tokens[4]"
        case 'doctor:*:--all-zones'
            test $count -eq 2; or string match -q -- '-*' "$tokens[3]"
        case account:usage:--from account:usage:--to
            not __fish_seen_argument -l zones
        case account:usage:--zones
            not __fish_seen_argument -l from -l to
        case redirect:move:--before redirect:move:--after redirect:move:--first redirect:move:--last
            not __fish_seen_argument -l before -l after -l first -l last
        case mail:setup:--mx mail:setup:--priority
            not contains -- "$tokens[5]" google-workspace cloudflare
        case mail:setup:--verification
            test "$tokens[5]" != cloudflare
        case '*'
            return 0
    end
end

function __cf_action_values
    set -l tokens (commandline -opc)
    switch "$tokens[2]:$tokens[3]"
        case dns:proxy
            test (count $tokens) -ne 4; or printf '%s\n' A AAAA CNAME
            printf '%s\n' on off
        case dns:copy dns:check
            printf '%s\n' A AAAA CAA CERT CNAME DNSKEY DS HTTPS LOC MX NAPTR NS PTR SMIMEA SRV SSHFP SVCB TLSA TXT URI
        case mail:setup
            printf '%s\n' microsoft365 google-workspace cloudflare
        case settings:set setting:set
            if test (count $tokens) -eq 3
                printf '%s\n' always_use_https ciphers min_tls_version security_header.strict_transport_security.enabled security_header.strict_transport_security.include_subdomains security_header.strict_transport_security.max_age security_header.strict_transport_security.preload ssl tls_1_3
            else if test "$tokens[4]" = always_use_https
                printf '%s\n' on off
            else if test "$tokens[4]" = min_tls_version
                printf '%s\n' 1.0 1.1 1.2 1.3
            end
    end
end

function __cf_redirect_position
    set -l tokens (commandline -opc)
    test "$tokens[2]" = redirect; or return 1
    if test "$argv[1]" = action
        test (count $tokens) -eq 2
        return
    end
    if test "$argv[1]" = catalog
        contains -- "$tokens[3]" templates template; or return 1
        for word in $tokens[4..-1]
            string match -q -- '-*' "$word"; or return 1
        end
        return 0
    end
    if not contains -- "$argv[1]" status match subdomains
        contains -- "$tokens[3]" $argv
        return
    end
    test "$tokens[3]" = add; or return 1
    set -l positional
    set -l value ''
    set -l template ''
    for word in $tokens[4..-1]
        if test -n "$value"
            test "$value" != --template; or set template "$word"
            set value ''
        else if string match -q -- '--template=*' "$word"
            set template (string split -m1 -- = "$word")[2]
        else if contains -- "$word" --zone --name --template --subdomain --subdomains
            set value "$word"
        else if not string match -q -- '-*' "$word"
            set -a positional "$word"
        end
    end
    set -l route (string join ' ' -- $positional)
    if string match -qr -- '(^| )\* to @( |$)' "$route"
        set template subdomains-to-apex
    else if string match -qr -- '(^| )(@ to www|www to @)( |$)' "$route"
        set template www
    end
    if test "$argv[1]" = subdomains
        contains -- "$template" subdomains-to-apex '* to @'
        return
    end
    if test "$argv[1]" = match
        test -z "$template"
        return
    end
    test -z "$value"; or return 1
    test -n "$template"; or test (count $positional) -ge 2; or return 1
    not contains -- "$positional[-1]" $argv[2..-1]
end

function __cf_cache_purge
    set -l tokens (commandline -opc)
    test "$tokens[2]" = cache; and test "$tokens[3]" = purge; or return 1
    test (count $argv) -gt 0; or return 0
    set -l value 0
    for word in $tokens[4..-1]
        if test "$value" -eq 1
            set value 0
            continue
        end
        set -l flag (string split -m1 -- = "$word")[1]
        switch "$flag"
            case --prefix --host --tag --url
                test "$argv[1]" = --zone; or test "$argv[1]" = "$flag"; or return 1
            case --zone
                if test "$argv[1]" = --zone; and test "$tokens[-1]" != --zone
                    return 1
                end
            case '-*'
                continue
            case '*'
                test "$argv[1]" != --zone; or return 1
                continue
        end
        test "$word" != "$flag"; or set value 1
    end
    return 0
end

function __cf_api_target_position
    set -l tokens (commandline -opc)
    set -l token_count (count $tokens)
    if test "$token_count" -eq 2
        return 0
    end
    if test "$token_count" -eq 3; and contains -- (string upper -- "$tokens[3]") GET POST PUT PATCH DELETE HEAD OPTIONS
        return 0
    end
    return 1
end

function __cf_api_method
    set -l tokens (commandline -opc)
    set -l token_count (count $tokens)
    set -l method GET
    set -l explicit_method 0
    set -l has_body 0
    if test "$token_count" -ge 3; and contains -- (string upper -- "$tokens[3]") GET POST PUT PATCH DELETE HEAD OPTIONS
        set method (string upper -- "$tokens[3]")
        set explicit_method 1
    end
    if test "$token_count" -ge 3
        for index in (seq 3 $token_count)
            switch "$tokens[$index]"
                case '-X' '--method'
                    set -l next_index (math $index + 1)
                    if test "$next_index" -le "$token_count"
                        set method $tokens[$next_index]
                        set explicit_method 1
                    end
                case '--method=*'
                    set method (string replace -- '--method=' '' "$tokens[$index]")
                    set explicit_method 1
                case '-d' '--data' '--data=*' '--data-binary' '--data-binary=*' '-F' '--form' '--form=*'
                    set has_body 1
            end
        end
    end
    if test "$explicit_method" -eq 0; and test "$has_body" -eq 1
        set method POST
    end
    string upper -- "$method"
end

function __cf_api_endpoint
    set -l tokens (commandline -opc)
    set -l token_count (count $tokens)
    if test "$token_count" -ge 4; and contains -- (string upper -- "$tokens[3]") GET POST PUT PATCH DELETE HEAD OPTIONS
        printf '%s\n' "$tokens[4]"
    else if test "$token_count" -ge 3
        printf '%s\n' "$tokens[3]"
    end
end

function __cf_api_targets
    set -l tokens (commandline -opc)
    set -l current (commandline -ct)
    set -l token_count (count $tokens)
    set -l explicit_method 0
    if test "$token_count" -ge 3; and contains -- (string upper -- "$tokens[3]") GET POST PUT PATCH DELETE HEAD OPTIONS
        set explicit_method 1
    end

    if not string match -q '/*' -- "$current"
        if test "$explicit_method" -eq 0
            printf '%s\tHTTP method\n' GET POST PUT PATCH DELETE HEAD OPTIONS
        end
        printf '%s\t%s\n' \
            '/accounts' 'Account collection' \
            '/accounts/{account_id}/' 'Account-scoped endpoints' \
            '/zones' 'Zone collection' \
            '/zones/{zone_id}/' 'Zone-scoped endpoints' \
            '/user/' 'User-scoped endpoints' \
            '/memberships' 'Memberships' \
            '/graphql' 'GraphQL Analytics API'
        return
    end

    command "$tokens[1]" __complete api-path (__cf_api_method) "$current" 2>/dev/null \
        | command cut -f 1,2
end

function __cf_api_parameters
    set -l location $argv[1]
    set -l tokens (commandline -opc)
    set -l endpoint (__cf_api_endpoint)
    set -l current (string replace -- "--$location=" '' (commandline -ct))
    test -n "$endpoint"; or return
    command "$tokens[1]" __complete api-parameter (__cf_api_method) "$endpoint" "$location" "$current" 2>/dev/null \
        | command cut -f 1,2
end

function __cf_api_bodies
    set -l tokens (commandline -opc)
    set -l endpoint (__cf_api_endpoint)
    set -l current (string replace -- '--data=' '' (commandline -ct))
    test -n "$endpoint"; or return
    string match -q '@*' -- "$current"; and return
    command "$tokens[1]" __complete api-body (__cf_api_method) "$endpoint" "$current" 2>/dev/null \
        | command cut -f 1,2
end

function __cf_accounts
    set -l tokens (commandline -opc)
    command "$tokens[1]" __complete account (commandline -ct) 2>/dev/null
end

function __cf_command_account_ref
    set -l tokens (commandline -opc)
    set -l token_count (count $tokens)
    if test "$token_count" -ge 3
        for index in (seq 3 $token_count)
            switch "$tokens[$index]"
                case '--account' '--account-id'
                    set -l next_index (math $index + 1)
                    if test "$next_index" -le "$token_count"
                        printf '%s\n' "$tokens[$next_index]"
                        return
                    end
                case '--account=*' '--account-id=*'
                    string replace -r '^--account(-id)?=' '' -- "$tokens[$index]"
                    return
            end
        end
    end
end

function __cf_rules_lists
    set -l tokens (commandline -opc)
    set -l account_ref (__cf_command_account_ref)
    if not set -q account_ref[1]
        set account_ref ''
    end
    command "$tokens[1]" __complete rules-list "$account_ref" (commandline -ct) 2>/dev/null
end

function __cf_settings_scope_targets
    set -l current (commandline -ct)
    string match -q '$*' -- "$current"; or return
    set -l tokens (commandline -opc)
    set -l account_ref (__cf_command_account_ref)
    if not set -q account_ref[1]
        set account_ref ''
    end
    set -l prefix (string sub -s 2 -- "$current")
    command "$tokens[1]" __complete hostname-list "$account_ref" "$prefix" 2>/dev/null \
        | while read -l candidate description
            printf '$%s\t%s\n' "$candidate" "$description"
        end
end

function __cf_use_account_position
    set -l tokens (commandline -opc)
    test (count $tokens) -eq 2; and test "$tokens[2]" = use
end

function __cf_list_ref_position
    set -l tokens (commandline -opc)
    set -l token_count (count $tokens)
    test "$token_count" -ge 3; or return 1
    contains -- "$tokens[2]" list lists; or return 1
    if test "$token_count" -eq 3; and contains -- "$tokens[3]" get show update set delete del rm
        return 0
    end
    if test "$token_count" -eq 4; and contains -- "$tokens[3]" items item; and contains -- "$tokens[4]" list ls get show add create replace set delete del rm clear
        return 0
    end
    return 1
end

function __cf_list_action_position
    set -l tokens (commandline -opc)
    test (count $tokens) -eq 2; and contains -- "$tokens[2]" list lists
end

function __cf_list_item_action_position
    set -l tokens (commandline -opc)
    test (count $tokens) -eq 3; and contains -- "$tokens[2]" list lists; and contains -- "$tokens[3]" items item
end

function __cf_list_action_is
    set -l tokens (commandline -opc)
    test (count $tokens) -ge 3; and contains -- "$tokens[2]" list lists; and contains -- "$tokens[3]" $argv
end

function __cf_list_item_action_is
    set -l tokens (commandline -opc)
    test (count $tokens) -ge 4; and contains -- "$tokens[2]" list lists; and contains -- "$tokens[3]" items item; and contains -- "$tokens[4]" $argv
end

function __cf_list_kind_position
    set -l tokens (commandline -opc)
    test (count $tokens) -eq 4; and contains -- "$tokens[2]" list lists; and contains -- "$tokens[3]" create add
end

function __cf_settings_action_position
    set -l tokens (commandline -opc)
    test (count $tokens) -eq 2; and contains -- "$tokens[2]" settings setting
end

function __cf_settings_action_is
    set -l tokens (commandline -opc)
    test (count $tokens) -ge 3; and contains -- "$tokens[2]" settings setting; and contains -- "$tokens[3]" $argv
end

function __cf_settings_baseline_action_position
    set -l tokens (commandline -opc)
    test (count $tokens) -eq 3; and contains -- "$tokens[2]" settings setting; and test "$tokens[3]" = baseline
end

function __cf_settings_baseline_action_is
    set -l tokens (commandline -opc)
    test (count $tokens) -ge 4; and contains -- "$tokens[2]" settings setting; and test "$tokens[3]" = baseline; and contains -- "$tokens[4]" $argv
end

function __cf_settings_get_path_position
    set -l tokens (commandline -opc)
    test (count $tokens) -eq 3; and contains -- "$tokens[2]" settings setting; and contains -- "$tokens[3]" get show
end

function __cf_settings_find_path_position
    set -l tokens (commandline -opc)
    test (count $tokens) -eq 3; and contains -- "$tokens[2]" settings setting; and test "$tokens[3]" = find
end

function __cf_settings_operator_position
    set -l tokens (commandline -opc)
    test (count $tokens) -eq 4; and contains -- "$tokens[2]" settings setting; and test "$tokens[3]" = find
end

function __cf_settings_audit_file_position
    set -l tokens (commandline -opc)
    test (count $tokens) -eq 3; and contains -- "$tokens[2]" settings setting; and test "$tokens[3]" = audit
end

function __cf_settings_baseline_file_position
    set -l tokens (commandline -opc)
    test (count $tokens) -eq 4; and contains -- "$tokens[2]" settings setting; and test "$tokens[3]" = baseline; and contains -- "$tokens[4]" create apply validate show
end

function __cf_settings_baseline_apply_target_position
    set -l tokens (commandline -opc)
    test (count $tokens) -ge 5; and contains -- "$tokens[2]" settings setting; and test "$tokens[3]" = baseline; and test "$tokens[4]" = apply
end

function __cf_dns_type_position
    set -l tokens (commandline -opc)
    test "$tokens[2]" = dns; and contains -- "$tokens[3]" add get set update delete del rm remove; or return 1
    set -l token_count (count $tokens)
    if test "$token_count" -eq 4
        return 0
    end
    test "$tokens[3]" != update; or return 1
    if test "$token_count" -eq 5; and test (string upper -- "$tokens[5]") = IN
        return 0
    end
    test "$token_count" -eq 6; and string match -qr '^[0-9]+$' -- "$tokens[5]"; and test (string upper -- "$tokens[6]") = IN
end

function __cf_dns_update_position
    set -l tokens (commandline -opc)
    test (count $tokens) -ge 4; and test "$tokens[2]" = dns; and test "$tokens[3]" = update; or return 1
    switch "$argv[1]"
        case --id
            not __fish_seen_argument -l id -l content -l priority
        case --content
            test (count $tokens) -ge 5; and contains -- (string upper -- "$tokens[5]") $argv[2..-1]; or return 1
            not __fish_seen_argument -l id -l content
        case --priority
            test (count $tokens) -ge 5; and test (string upper -- "$tokens[5]") = MX; or return 1
            __fish_seen_argument -l content; or return 1
            not __fish_seen_argument -l id -l priority
        case --set-priority
            test (count $tokens) -eq 4; or string match -q -- '-*' "$tokens[5]"; or test (string upper -- "$tokens[5]") = MX
        case --proxied
            test (count $tokens) -eq 4; or string match -q -- '-*' "$tokens[5]"; or contains -- (string upper -- "$tokens[5]") A AAAA CNAME
        case --comment --clear-comment
            not __fish_seen_argument -l comment -l clear-comment
        case --requested-by --clear-requested-by
            not __fish_seen_argument -l requested-by -l clear-requested-by
        case --tag --tags --remove-tag --remove-tags
            not __fish_seen_argument -l clear-tags
        case --clear-tags
            not __fish_seen_argument -l tag -l tags -l add-tag -l add-tags -l remove-tag -l remove-tags -l clear-tags
        case --zone
            not __fish_seen_argument -l zone
        case '*'
            return 0
    end
end

function __cf_dns_dummy_type_position
    set -l tokens (commandline -opc)
    test (count $tokens) -eq 4; and test "$tokens[2]" = dns; and contains -- "$tokens[3]" add set
end

complete -c cf -n __cf_dns_dummy_type_position -a DUMMY -d 'Shorthand for A 192.0.2.1'

function __cf_dns_write_type_position
    if test (count $argv) -ge 5; and test (string upper -- "$argv[5]") = IN
        echo 6
    else if test (count $argv) -ge 6; and string match -qr '^[0-9]+$' -- "$argv[5]"; and test (string upper -- "$argv[6]") = IN
        echo 7
    else
        echo 5
    end
end

function __cf_dns_proxy_values
    set -l tokens (commandline -opc)
    set -l type_position (__cf_dns_write_type_position $tokens)
    if contains -- (string upper -- "$tokens[$type_position]") A AAAA CNAME DUMMY
        echo true
    end
    echo false
end

function __cf_dns_options_position
    set -l tokens (commandline -opc)
    set -l token_count (count $tokens)
    test "$token_count" -ge 3; or return 1
    test "$tokens[2]" = dns; or return 1
    switch "$tokens[3]"
        case add set
            if test "$token_count" -ge 5; and test (string upper -- "$tokens[5]") = DUMMY
                return 0
            end
            set -l type_position (__cf_dns_write_type_position $tokens)
            set -l last_content_position (math $type_position + 1)
            if test "$token_count" -ge "$type_position"; and test (string upper -- "$tokens[$type_position]") = MX
                set last_content_position (math $type_position + 2)
            else if test "$token_count" -ge "$last_content_position"; and test (string upper -- "$tokens[$type_position]") = CAA; and string match -qr '^[0-9]+$' -- "$tokens[$last_content_position]"
                set last_content_position (math $type_position + 3)
            end
            test "$token_count" -ge "$last_content_position"
        case get
            test "$token_count" -ge 4
        case delete del rm remove
            test "$token_count" -ge 4; or return 1
            set -l type_position (__cf_dns_write_type_position $tokens)
            set -l first (math $type_position + 1)
            if test "$token_count" -ge "$type_position"; and test (string upper -- "$tokens[$type_position]") = CAA
                if test "$type_position" -gt 5; or string match -qr '^[0-9]+$' -- "$tokens[$first]"
                    test "$argv[1]" != subdomains; and test "$token_count" -ge (math $type_position + 3)
                    return
                end
            end
            return 0
        case '*'
            return 1
    end
end

complete -c cf -n '__cf_go_not_r2_command; and not __fish_seen_subcommand_from access token user auth api request use list lists settings setting dns mail tls zone account doctor rule redirect cache kv completion help' -a 'auth' -d 'Verify configured Cloudflare credentials'
complete -c cf -n '__cf_go_not_r2_command; and not __fish_seen_subcommand_from access token user auth api request use list lists settings setting dns mail tls zone account doctor rule redirect cache kv completion help' -a 'api' -d 'Call any Cloudflare REST API endpoint'
complete -c cf -n '__cf_go_not_r2_command; and not __fish_seen_subcommand_from access token user auth api request use list lists settings setting dns mail tls zone account doctor rule redirect cache kv completion help' -a 'request' -d 'Alias for api'
complete -c cf -n '__cf_go_not_r2_command; and not __fish_seen_subcommand_from access token user auth api request use list lists settings setting dns mail tls zone account doctor rule redirect cache kv completion help' -a 'use' -d 'Select the default Cloudflare account'
complete -c cf -n '__cf_go_not_r2_command; and not __fish_seen_subcommand_from access token user auth api request use list lists settings setting dns mail tls zone account doctor rule redirect cache kv completion help' -a 'list' -d 'Manage Cloudflare Rules Lists'
complete -c cf -n '__cf_go_not_r2_command; and not __fish_seen_subcommand_from access token user auth api request use list lists settings setting dns mail tls zone account doctor rule redirect cache kv completion help' -a 'lists' -d 'Alias for list'
complete -c cf -n '__cf_go_not_r2_command; and not __fish_seen_subcommand_from access token user auth api request use list lists settings setting dns mail tls zone account doctor rule redirect cache kv completion help' -a 'settings' -d 'Read, update and audit zone settings'
complete -c cf -n '__cf_go_not_r2_command; and not __fish_seen_subcommand_from access token user auth api request use list lists settings setting dns mail tls zone account doctor rule redirect cache kv completion help' -a 'setting' -d 'Alias for settings'
complete -c cf -n '__cf_go_not_r2_command; and not __fish_seen_subcommand_from access token user auth api request use list lists settings setting dns mail tls zone account doctor rule redirect cache kv completion help' -a 'dns' -d 'Manage DNS records'
complete -c cf -n '__cf_go_not_r2_command; and not __fish_seen_subcommand_from access token user auth api request use list lists settings setting dns mail tls zone account doctor rule redirect cache kv completion help' -a 'mail' -d 'Inspect mail DNS and configure providers'
complete -c cf -n '__cf_go_not_r2_command; and not __fish_seen_subcommand_from access token user auth api request use list lists settings setting dns mail tls zone account doctor rule redirect cache kv completion help' -a 'tls' -d 'Check TLS settings and certificate coverage'
complete -c cf -n '__cf_go_not_r2_command; and not __fish_seen_subcommand_from access token user auth api request use list lists settings setting dns mail tls zone account doctor rule redirect cache kv completion help' -a 'account' -d 'View accounts and usage'
complete -c cf -n '__cf_go_not_r2_command; and not __fish_seen_subcommand_from access token user auth api request use list lists settings setting dns mail tls zone account doctor rule redirect cache kv completion help' -a 'doctor' -d 'Diagnose DNS, TLS, redirects and email'
complete -c cf -n '__cf_go_not_r2_command; and not __fish_seen_subcommand_from access token user auth api request use list lists settings setting dns mail tls zone account doctor rule redirect cache kv completion help' -a 'rule' -d 'Inspect Cloudflare rule evaluation'
complete -c cf -n '__cf_go_not_r2_command; and not __fish_seen_subcommand_from access token user auth api request use list lists settings setting dns mail tls zone account doctor rule redirect cache kv completion help' -a 'redirect' -d 'Manage Single Redirects'
complete -c cf -n '__cf_go_not_r2_command; and not __fish_seen_subcommand_from access token user auth api request use list lists settings setting dns mail tls zone account doctor rule redirect cache kv completion help' -a 'cache' -d 'Purge cached content and manage cache rules and WordPress caching'
complete -c cf -n '__cf_go_not_r2_command; and not __fish_seen_subcommand_from access token user auth api request use list lists settings setting dns mail tls zone account doctor rule redirect cache kv completion help' -a 'kv' -d 'Manage Workers KV'
complete -c cf -n '__cf_go_not_r2_command; and not __fish_seen_subcommand_from access token user auth api request use list lists settings setting dns mail tls zone account doctor rule redirect cache kv completion help' -a 'completion' -d 'Generate shell completion'
complete -c cf -n '__cf_go_not_r2_command; and not __fish_seen_subcommand_from access token user auth api request use list lists settings setting dns mail tls zone account doctor rule redirect cache kv completion help' -a 'help' -d 'Show help'

complete -c cf -n '__cf_needs_action mail' -a 'check' -d 'Check mail DNS records'
complete -c cf -n '__cf_needs_action mail' -a 'mx' -d 'Show mail exchangers'
complete -c cf -n '__cf_needs_action mail' -a 'spf' -d 'Inspect SPF'
complete -c cf -n '__cf_needs_action mail' -a 'dmarc' -d 'Inspect DMARC'
complete -c cf -n '__cf_needs_action mail' -a 'dkim' -d 'Inspect a DKIM selector'
complete -c cf -n '__cf_needs_action mail' -a 'setup' -d 'Apply mail provider records'
complete -c cf -n '__cf_needs_action tls' -a 'status' -d 'Show TLS settings'
complete -c cf -n '__cf_needs_action tls' -a 'certificates' -d 'List zone certificates'
complete -c cf -n '__cf_needs_action tls' -a 'check' -d 'Check certificate coverage for a host'
complete -c cf -n '__cf_needs_action zone' -a 'list' -d 'List zones'
complete -c cf -n '__cf_needs_action zone' -a 'info' -d 'Show zone details'
complete -c cf -n '__cf_needs_action zone' -a 'status' -d 'Show zone status'
complete -c cf -n '__cf_needs_action zone' -a 'nameservers' -d 'Show zone nameservers'
complete -c cf -n '__cf_needs_action zone' -a 'add' -d 'Create a zone'
complete -c cf -n '__cf_needs_action account' -a 'list' -d 'List accounts'
complete -c cf -n '__cf_needs_action account' -a 'info' -d 'Show account details'
complete -c cf -n '__cf_needs_action account' -a 'usage' -d 'Show account usage'
complete -c cf -n '__cf_needs_action rule' -a 'simulate' -d 'Simulate a request through Cloudflare rules'
complete -c cf -n '__cf_action_is dns list search proxy check diff copy --zone' -l zone -r -a '$CF_ZONE_ID' -d 'Zone name or ID'
complete -c cf -n '__cf_action_is dns list search --account' -l account -r -a '(__cf_accounts)' -d 'Account name or ID'
complete -c cf -n '__cf_action_is dns list search --type' -l type -r -a 'A AAAA CAA CERT CNAME DNSKEY DS HTTPS LOC MX NAPTR NS PTR SMIMEA SRV SSHFP SVCB TLSA TXT URI' -d 'DNS record type'
complete -c cf -n '__cf_action_is dns list search --name' -l name -r -d 'Record hostname'
complete -c cf -n '__cf_action_is dns list search --name' -l hostname -r -d 'Record hostname'
complete -c cf -n '__cf_action_is dns list search --ip' -l ip -r -d 'IP address'
complete -c cf -n '__cf_action_is dns list search --content' -l content -r -d 'Record content'
complete -c cf -n '__cf_action_is dns list search --tag' -l tag -r -d 'Record tag'
complete -c cf -n '__cf_action_is dns list search --comment' -l comment -r -d 'Record comment'
complete -c cf -n '__cf_action_is dns list search --proxied' -l proxied -r -a 'true false' -d 'Filter by proxy status'
complete -c cf -n '__cf_action_is dns list search proxy check diff copy --json' -l json -d 'JSON output'
complete -c cf -n '__cf_action_is dns list search proxy check diff copy --help' -s h -l help -d 'Show help'
complete -c cf -n '__cf_action_is dns search --all-zones' -l all-zones -d 'Check all zones in this account'
complete -c cf -n '__cf_action_is dns proxy copy --id' -l id -r -d 'Select a record by ID'
complete -c cf -n '__cf_action_is dns proxy copy --content' -l content -r -d 'Match record content'
complete -c cf -n '__cf_action_is dns proxy copy --dry-run' -s n -l dry-run -d 'Preview changes without writing'
complete -c cf -n '__cf_action_is dns copy --priority' -l priority -r -d 'Match MX priority'
complete -c cf -n '__cf_action_is dns copy --target-zone' -l target-zone -r -d 'Destination zone name or ID'
complete -c cf -n '__cf_action_is rule simulate --zone' -l zone -r -a '$CF_ZONE_ID' -d 'Zone name or ID'
complete -c cf -n '__cf_action_is rule simulate --account' -l account -r -a '(__cf_accounts)' -d 'Account name or ID'
complete -c cf -n '__cf_action_is rule simulate --account' -l account-id -r -a '(__cf_accounts)' -d 'Account name or ID'
complete -c cf -n '__cf_action_is rule simulate --all' -l all -d 'Include rules that did not match'
complete -c cf -n '__cf_action_is rule simulate --method' -l method -r -a 'GET POST PUT PATCH DELETE HEAD OPTIONS' -d 'Simulated HTTP method'
complete -c cf -n '__cf_action_is rule simulate --country' -l country -r -d 'Two-letter country code'
complete -c cf -n '__cf_action_is rule simulate --city' -l city -r -d 'Simulated city'
complete -c cf -n '__cf_action_is rule simulate --header' -s H -l header -r -d 'Request header (repeatable)'
complete -c cf -n '__cf_action_is rule simulate --cookie' -l cookie -r -d 'Request cookie (repeatable)'
complete -c cf -n '__cf_action_is rule simulate --body' -l body -r -d 'Simulated request body'
complete -c cf -n '__cf_action_is rule simulate --protocol' -l protocol -r -a 'HTTP/1.0 HTTP/1.1 HTTP/2 HTTP/3' -d 'Simulated HTTP version'
complete -c cf -n '__cf_action_is rule simulate --json' -l json -d 'JSON output'
complete -c cf -n '__cf_action_is rule simulate --help' -s h -l help -d 'Show help'
complete -c cf -n '__cf_action_is redirect simulate test audit move --zone' -l zone -r -a '$CF_ZONE_ID' -d 'Zone name or ID'
complete -c cf -n '__cf_action_is redirect simulate --account' -l account -r -a '(__cf_accounts)' -d 'Account name or ID'
complete -c cf -n '__cf_action_is redirect simulate --account' -l account-id -r -a '(__cf_accounts)' -d 'Account name or ID'
complete -c cf -n '__cf_action_is redirect simulate --all' -l all -d 'Include rules that did not match'
complete -c cf -n '__cf_action_is redirect simulate --method' -l method -r -a 'GET POST PUT PATCH DELETE HEAD OPTIONS' -d 'Simulated HTTP method'
complete -c cf -n '__cf_action_is redirect simulate --country' -l country -r -d 'Two-letter country code'
complete -c cf -n '__cf_action_is redirect simulate --city' -l city -r -d 'Simulated city'
complete -c cf -n '__cf_action_is redirect simulate --header' -s H -l header -r -d 'Request header (repeatable)'
complete -c cf -n '__cf_action_is redirect simulate --cookie' -l cookie -r -d 'Request cookie (repeatable)'
complete -c cf -n '__cf_action_is redirect simulate --body' -l body -r -d 'Simulated request body'
complete -c cf -n '__cf_action_is redirect simulate --protocol' -l protocol -r -a 'HTTP/1.0 HTTP/1.1 HTTP/2 HTTP/3' -d 'Simulated HTTP version'
complete -c cf -n '__cf_action_is redirect simulate test audit move export import copy --json' -l json -d 'JSON output'
complete -c cf -n '__cf_action_is redirect simulate test audit move export import copy --help' -s h -l help -d 'Show help'
complete -c cf -n '__cf_action_is redirect test --live' -l live -d 'Verify by sending a live HTTP request'
complete -c cf -n '__cf_action_is redirect move --first' -l first -d 'Move to the first position'
complete -c cf -n '__cf_action_is redirect move --last' -l last -d 'Move to the last position'
complete -c cf -n '__cf_action_is redirect move --before' -l before -r -d 'Place before a rule'
complete -c cf -n '__cf_action_is redirect move --after' -l after -r -d 'Place after a rule'
complete -c cf -n '__cf_action_is redirect move export import copy --dry-run' -s n -l dry-run -d 'Preview changes without writing'
complete -c cf -n '__cf_action_is redirect export import copy --rule' -l rule -r -d 'Select a rule (repeatable)'
complete -c cf -n '__cf_action_is redirect export --output' -l output -r -F -d 'Write JSON to a file'
complete -c cf -n '__cf_action_is mail check mx spf dmarc dkim setup --zone' -l zone -r -a '$CF_ZONE_ID' -d 'Zone name or ID'
complete -c cf -n '__cf_action_is mail check dkim --selector' -l selector -r -d 'DKIM selector'
complete -c cf -n '__cf_action_is mail check mx spf dmarc dkim setup --json' -l json -d 'JSON output'
complete -c cf -n '__cf_action_is mail check mx spf dmarc dkim setup --help' -s h -l help -d 'Show help'
complete -c cf -n '__cf_action_is mail setup --mx' -l mx -r -d 'Microsoft mail server'
complete -c cf -n '__cf_action_is mail setup --priority' -l priority -r -d 'MX priority'
complete -c cf -n '__cf_action_is mail setup --verification' -l verification -r -d 'Verification TXT value'
complete -c cf -n '__cf_action_is mail setup --yes' -l yes -d 'Confirm the changes'
complete -c cf -n '__cf_action_is mail setup --dry-run' -s n -l dry-run -d 'Preview changes without writing'
complete -c cf -n '__cf_action_is settings set --zone' -l zone -r -a '$CF_ZONE_ID' -d 'Zone name or ID'
complete -c cf -n '__cf_action_is settings set --zone' -l zone-id -r -a '$CF_ZONE_ID' -d 'Zone name or ID'
complete -c cf -n '__cf_action_is settings set --account' -l account -r -a '(__cf_accounts)' -d 'Account name or ID'
complete -c cf -n '__cf_action_is settings set --account' -l account-id -r -a '(__cf_accounts)' -d 'Account name or ID'
complete -c cf -n '__cf_action_is settings set --dry-run' -s n -l dry-run -d 'Preview changes without writing'
complete -c cf -n '__cf_action_is settings set --json' -l json -d 'JSON output'
complete -c cf -n '__cf_action_is settings set --help' -s h -l help -d 'Show help'
complete -c cf -n '__cf_action_is setting set --zone' -l zone -r -a '$CF_ZONE_ID' -d 'Zone name or ID'
complete -c cf -n '__cf_action_is setting set --zone' -l zone-id -r -a '$CF_ZONE_ID' -d 'Zone name or ID'
complete -c cf -n '__cf_action_is setting set --account' -l account -r -a '(__cf_accounts)' -d 'Account name or ID'
complete -c cf -n '__cf_action_is setting set --account' -l account-id -r -a '(__cf_accounts)' -d 'Account name or ID'
complete -c cf -n '__cf_action_is setting set --dry-run' -s n -l dry-run -d 'Preview changes without writing'
complete -c cf -n '__cf_action_is setting set --json' -l json -d 'JSON output'
complete -c cf -n '__cf_action_is setting set --help' -s h -l help -d 'Show help'
complete -c cf -n '__cf_action_is tls status certificates check --json' -l json -d 'JSON output'
complete -c cf -n '__cf_action_is tls status certificates check --help' -s h -l help -d 'Show help'
complete -c cf -n '__cf_action_is tls check --zone' -l zone -r -a '$CF_ZONE_ID' -d 'Zone name or ID'
complete -c cf -n '__cf_action_is zone list info status nameservers add --account' -l account -r -a '(__cf_accounts)' -d 'Account name or ID'
complete -c cf -n '__cf_action_is zone list info status nameservers add --account' -l account-id -r -a '(__cf_accounts)' -d 'Account name or ID'
complete -c cf -n '__cf_action_is zone list --status' -l status -r -a 'initializing pending active moved' -d 'Filter zones by status'
complete -c cf -n '__cf_action_is zone list info status nameservers add --json' -l json -d 'JSON output'
complete -c cf -n '__cf_action_is zone list info status nameservers add --help' -s h -l help -d 'Show help'
complete -c cf -n '__cf_action_is zone add --dry-run' -s n -l dry-run -d 'Preview changes without writing'
complete -c cf -n '__cf_action_is account list info usage --json' -l json -d 'JSON output'
complete -c cf -n '__cf_action_is account list info usage --help' -s h -l help -d 'Show help'
complete -c cf -n '__cf_action_is account info usage --account' -l account -r -a '(__cf_accounts)' -d 'Account name or ID'
complete -c cf -n '__cf_action_is account usage --from' -l from -r -d 'Start date (YYYY-MM-DD)'
complete -c cf -n '__cf_action_is account usage --to' -l to -r -d 'End date (YYYY-MM-DD)'
complete -c cf -n '__cf_action_is account usage --zones' -l zones -d 'Show zone usage'
complete -c cf -n '__cf_action_is doctor --account' -l account -r -a '(__cf_accounts)' -d 'Account name or ID'
complete -c cf -n '__cf_action_is doctor --account' -l account-id -r -a '(__cf_accounts)' -d 'Account name or ID'
complete -c cf -n '__cf_action_is doctor --all-zones' -l all-zones -d 'Check all zones in this account'
complete -c cf -n '__cf_action_is doctor --dns' -l dns -d 'Check DNS'
complete -c cf -n '__cf_action_is doctor --tls' -l tls -d 'Check TLS'
complete -c cf -n '__cf_action_is doctor --mail' -l mail -d 'Check mail settings'
complete -c cf -n '__cf_action_is doctor --redirects' -l redirects -d 'Check redirect rules'
complete -c cf -n '__cf_action_is doctor --warnings-only' -l warnings-only -d 'Hide passing checks'
complete -c cf -n '__cf_action_is doctor --selector' -l selector -r -d 'DKIM selector'
complete -c cf -n '__cf_action_is doctor --json' -l json -d 'JSON output'
complete -c cf -n '__cf_action_is doctor --help' -s h -l help -d 'Show help'
complete -c cf -n '__cf_action_is dns proxy @proxy' -a '(__cf_action_values)'
complete -c cf -n '__cf_action_is dns copy @type' -a '(__cf_action_values)'
complete -c cf -n '__cf_action_is dns check @type' -a '(__cf_action_values)'
complete -c cf -n '__cf_action_is mail setup @provider' -a '(__cf_action_values)'
complete -c cf -n '__cf_action_is settings set @setting' -a '(__cf_action_values)'
complete -c cf -n '__cf_action_is setting set @setting' -a '(__cf_action_values)'
complete -c cf -n '__cf_action_is dns diff @file' -F -a '-' -d 'File or - for stdin'
complete -c cf -n '__cf_action_is redirect import @file' -F -a '-' -d 'File or - for stdin'

complete -c cf -n '__cf_go_not_r2_command; and __fish_seen_subcommand_from auth; and not __fish_seen_subcommand_from verify help' -a 'verify' -d 'Verify configured credentials'
complete -c cf -n '__cf_go_not_r2_command; and __fish_seen_subcommand_from auth; and not __fish_seen_subcommand_from verify help' -a 'help' -d 'Show authentication help'
complete -c cf -n '__cf_go_not_r2_command; and __fish_seen_subcommand_from auth; and __fish_seen_subcommand_from verify' -l account -r -a '(__cf_accounts)' -d 'Account ID or name'
complete -c cf -n '__cf_go_not_r2_command; and __fish_seen_subcommand_from auth; and __fish_seen_subcommand_from verify' -l account-id -r -a '(__cf_accounts)' -d 'Account ID or name'
complete -c cf -n '__cf_go_not_r2_command; and __fish_seen_subcommand_from auth; and __fish_seen_subcommand_from verify' -l token-file -r -F -d 'Verify a token read from a file'
complete -c cf -n '__cf_go_not_r2_command; and __fish_seen_subcommand_from auth; and __fish_seen_subcommand_from verify' -l json -d 'JSON output'
complete -c cf -n '__cf_go_not_r2_command; and __fish_seen_subcommand_from auth; and __fish_seen_subcommand_from verify' -l help -d 'Show help'

complete -c cf -n '__cf_go_not_r2_command; and __cf_use_account_position' -a '(__cf_accounts) --clear' -d 'Cloudflare account'
complete -c cf -n '__cf_go_not_r2_command; and __cf_list_action_position' -a 'list' -d 'List Rules Lists'
complete -c cf -n '__cf_go_not_r2_command; and __cf_list_action_position' -a 'ls' -d 'Alias for list'
complete -c cf -n '__cf_go_not_r2_command; and __cf_list_action_position' -a 'get' -d 'Get a Rules List'
complete -c cf -n '__cf_go_not_r2_command; and __cf_list_action_position' -a 'show' -d 'Alias for get'
complete -c cf -n '__cf_go_not_r2_command; and __cf_list_action_position' -a 'create' -d 'Create a Rules List'
complete -c cf -n '__cf_go_not_r2_command; and __cf_list_action_position' -a 'add' -d 'Alias for create'
complete -c cf -n '__cf_go_not_r2_command; and __cf_list_action_position' -a 'update' -d 'Update a Rules List'
complete -c cf -n '__cf_go_not_r2_command; and __cf_list_action_position' -a 'set' -d 'Alias for update'
complete -c cf -n '__cf_go_not_r2_command; and __cf_list_action_position' -a 'delete' -d 'Delete a Rules List'
complete -c cf -n '__cf_go_not_r2_command; and __cf_list_action_position' -a 'del' -d 'Alias for delete'
complete -c cf -n '__cf_go_not_r2_command; and __cf_list_action_position' -a 'rm' -d 'Alias for delete'
complete -c cf -n '__cf_go_not_r2_command; and __cf_list_action_position' -a 'items' -d 'Manage Rules List items'
complete -c cf -n '__cf_go_not_r2_command; and __cf_list_action_position' -a 'item' -d 'Alias for items'
complete -c cf -n '__cf_go_not_r2_command; and __cf_list_action_position' -a 'status' -d 'Get bulk operation status'
complete -c cf -n '__cf_go_not_r2_command; and __cf_list_item_action_position' -a 'list' -d 'List items'
complete -c cf -n '__cf_go_not_r2_command; and __cf_list_item_action_position' -a 'ls' -d 'Alias for list'
complete -c cf -n '__cf_go_not_r2_command; and __cf_list_item_action_position' -a 'get' -d 'Get an item'
complete -c cf -n '__cf_go_not_r2_command; and __cf_list_item_action_position' -a 'show' -d 'Alias for get'
complete -c cf -n '__cf_go_not_r2_command; and __cf_list_item_action_position' -a 'add' -d 'Add items'
complete -c cf -n '__cf_go_not_r2_command; and __cf_list_item_action_position' -a 'create' -d 'Alias for add'
complete -c cf -n '__cf_go_not_r2_command; and __cf_list_item_action_position' -a 'replace' -d 'Replace every item'
complete -c cf -n '__cf_go_not_r2_command; and __cf_list_item_action_position' -a 'set' -d 'Alias for replace'
complete -c cf -n '__cf_go_not_r2_command; and __cf_list_item_action_position' -a 'delete' -d 'Delete items'
complete -c cf -n '__cf_go_not_r2_command; and __cf_list_item_action_position' -a 'del' -d 'Alias for delete'
complete -c cf -n '__cf_go_not_r2_command; and __cf_list_item_action_position' -a 'rm' -d 'Alias for delete'
complete -c cf -n '__cf_go_not_r2_command; and __cf_list_item_action_position' -a 'clear' -d 'Delete every item'
complete -c cf -n '__cf_go_not_r2_command; and __cf_list_ref_position' -a '(__cf_rules_lists)'
complete -c cf -n '__cf_go_not_r2_command; and __cf_list_kind_position' -a 'ip hostname asn redirect' -d 'Rules List kind'
complete -c cf -n '__cf_go_not_r2_command; and __cf_list_action_position' -l account -r -a '(__cf_accounts)' -d 'Account ID or name'
complete -c cf -n '__cf_go_not_r2_command; and __cf_list_action_position' -l account-id -r -a '(__cf_accounts)' -d 'Account ID or name'
complete -c cf -n '__cf_go_not_r2_command; and __cf_list_action_position' -l json -d 'JSON output'
complete -c cf -n '__cf_go_not_r2_command; and __cf_list_action_is list ls get show status' -l account -r -a '(__cf_accounts)' -d 'Account ID or name'
complete -c cf -n '__cf_go_not_r2_command; and __cf_list_action_is list ls get show status' -l account-id -r -a '(__cf_accounts)' -d 'Account ID or name'
complete -c cf -n '__cf_go_not_r2_command; and __cf_list_action_is list ls get show status' -l json -d 'JSON output'
complete -c cf -n '__cf_go_not_r2_command; and __cf_list_action_is create add update set' -l account -r -a '(__cf_accounts)' -d 'Account ID or name'
complete -c cf -n '__cf_go_not_r2_command; and __cf_list_action_is create add update set' -l account-id -r -a '(__cf_accounts)' -d 'Account ID or name'
complete -c cf -n '__cf_go_not_r2_command; and __cf_list_action_is create add update set' -l description -r -d 'List description'
complete -c cf -n '__cf_go_not_r2_command; and __cf_list_action_is create add update set' -l desc -r -d 'List description'
complete -c cf -n '__cf_go_not_r2_command; and __cf_list_action_is create add update set' -l json -d 'JSON output'
complete -c cf -n '__cf_go_not_r2_command; and __cf_list_action_is delete del rm' -l account -r -a '(__cf_accounts)' -d 'Account ID or name'
complete -c cf -n '__cf_go_not_r2_command; and __cf_list_action_is delete del rm' -l account-id -r -a '(__cf_accounts)' -d 'Account ID or name'
complete -c cf -n '__cf_go_not_r2_command; and __cf_list_action_is delete del rm' -l force -d 'Skip confirmation'
complete -c cf -n '__cf_go_not_r2_command; and __cf_list_action_is delete del rm' -s f -d 'Skip confirmation'
complete -c cf -n '__cf_go_not_r2_command; and __cf_list_action_is delete del rm' -l yes -d 'Skip confirmation'
complete -c cf -n '__cf_go_not_r2_command; and __cf_list_action_is delete del rm' -s y -d 'Skip confirmation'
complete -c cf -n '__cf_go_not_r2_command; and __cf_list_action_is delete del rm' -l json -d 'JSON output'
complete -c cf -n '__cf_go_not_r2_command; and __cf_list_item_action_is list ls' -l account -r -a '(__cf_accounts)' -d 'Account ID or name'
complete -c cf -n '__cf_go_not_r2_command; and __cf_list_item_action_is list ls' -l account-id -r -a '(__cf_accounts)' -d 'Account ID or name'
complete -c cf -n '__cf_go_not_r2_command; and __cf_list_item_action_is list ls' -l search -r -d 'Filter item values'
complete -c cf -n '__cf_go_not_r2_command; and __cf_list_item_action_is list ls' -l json -d 'JSON output'
complete -c cf -n '__cf_go_not_r2_command; and __cf_list_item_action_is get show' -l account -r -a '(__cf_accounts)' -d 'Account ID or name'
complete -c cf -n '__cf_go_not_r2_command; and __cf_list_item_action_is get show' -l account-id -r -a '(__cf_accounts)' -d 'Account ID or name'
complete -c cf -n '__cf_go_not_r2_command; and __cf_list_item_action_is get show' -l json -d 'JSON output'
complete -c cf -n '__cf_go_not_r2_command; and __cf_list_item_action_is add create' -l account -r -a '(__cf_accounts)' -d 'Account ID or name'
complete -c cf -n '__cf_go_not_r2_command; and __cf_list_item_action_is add create' -l account-id -r -a '(__cf_accounts)' -d 'Account ID or name'
complete -c cf -n '__cf_go_not_r2_command; and __cf_list_item_action_is add create' -l comment -r -d 'Item comment'
complete -c cf -n '__cf_go_not_r2_command; and __cf_list_item_action_is add create' -l file -r -F -d 'Native JSON item array'
complete -c cf -n '__cf_go_not_r2_command; and __cf_list_item_action_is add create' -l include-root -d 'Include wildcard hostname root'
complete -c cf -n '__cf_go_not_r2_command; and __cf_list_item_action_is add create' -l status-code -r -a '301 302 307 308' -d 'Redirect status code'
complete -c cf -n '__cf_go_not_r2_command; and __cf_list_item_action_is add create' -l include-subdomains -d 'Redirect subdomains'
complete -c cf -n '__cf_go_not_r2_command; and __cf_list_item_action_is add create' -l subpath-matching -d 'Redirect subpaths'
complete -c cf -n '__cf_go_not_r2_command; and __cf_list_item_action_is add create' -l preserve-query-string -d 'Preserve redirect query'
complete -c cf -n '__cf_go_not_r2_command; and __cf_list_item_action_is add create' -l preserve-path-suffix -d 'Preserve redirect path'
complete -c cf -n '__cf_go_not_r2_command; and __cf_list_item_action_is add create' -l json -d 'JSON output'
complete -c cf -n '__cf_go_not_r2_command; and __cf_list_item_action_is replace set' -l account -r -a '(__cf_accounts)' -d 'Account ID or name'
complete -c cf -n '__cf_go_not_r2_command; and __cf_list_item_action_is replace set' -l account-id -r -a '(__cf_accounts)' -d 'Account ID or name'
complete -c cf -n '__cf_go_not_r2_command; and __cf_list_item_action_is replace set' -l comment -r -d 'Item comment'
complete -c cf -n '__cf_go_not_r2_command; and __cf_list_item_action_is replace set' -l file -r -F -d 'Native JSON item array'
complete -c cf -n '__cf_go_not_r2_command; and __cf_list_item_action_is replace set' -l include-root -d 'Include wildcard hostname root'
complete -c cf -n '__cf_go_not_r2_command; and __cf_list_item_action_is replace set' -l status-code -r -a '301 302 307 308' -d 'Redirect status code'
complete -c cf -n '__cf_go_not_r2_command; and __cf_list_item_action_is replace set' -l include-subdomains -d 'Redirect subdomains'
complete -c cf -n '__cf_go_not_r2_command; and __cf_list_item_action_is replace set' -l subpath-matching -d 'Redirect subpaths'
complete -c cf -n '__cf_go_not_r2_command; and __cf_list_item_action_is replace set' -l preserve-query-string -d 'Preserve redirect query'
complete -c cf -n '__cf_go_not_r2_command; and __cf_list_item_action_is replace set' -l preserve-path-suffix -d 'Preserve redirect path'
complete -c cf -n '__cf_go_not_r2_command; and __cf_list_item_action_is replace set' -l force -d 'Skip confirmation'
complete -c cf -n '__cf_go_not_r2_command; and __cf_list_item_action_is replace set' -s f -d 'Skip confirmation'
complete -c cf -n '__cf_go_not_r2_command; and __cf_list_item_action_is replace set' -l yes -d 'Skip confirmation'
complete -c cf -n '__cf_go_not_r2_command; and __cf_list_item_action_is replace set' -s y -d 'Skip confirmation'
complete -c cf -n '__cf_go_not_r2_command; and __cf_list_item_action_is replace set' -l json -d 'JSON output'
complete -c cf -n '__cf_go_not_r2_command; and __cf_list_item_action_is delete del rm clear' -l account -r -a '(__cf_accounts)' -d 'Account ID or name'
complete -c cf -n '__cf_go_not_r2_command; and __cf_list_item_action_is delete del rm clear' -l account-id -r -a '(__cf_accounts)' -d 'Account ID or name'
complete -c cf -n '__cf_go_not_r2_command; and __cf_list_item_action_is delete del rm clear' -l force -d 'Skip confirmation'
complete -c cf -n '__cf_go_not_r2_command; and __cf_list_item_action_is delete del rm clear' -s f -d 'Skip confirmation'
complete -c cf -n '__cf_go_not_r2_command; and __cf_list_item_action_is delete del rm clear' -l yes -d 'Skip confirmation'
complete -c cf -n '__cf_go_not_r2_command; and __cf_list_item_action_is delete del rm clear' -s y -d 'Skip confirmation'
complete -c cf -n '__cf_go_not_r2_command; and __cf_list_item_action_is delete del rm clear' -l json -d 'JSON output'

complete -c cf -n '__cf_go_not_r2_command; and __cf_settings_action_position' -a 'list' -d 'List setting paths and values'
complete -c cf -n '__cf_go_not_r2_command; and __cf_settings_action_position' -a 'ls' -d 'Alias for list'
complete -c cf -n '__cf_go_not_r2_command; and __cf_settings_action_position' -a 'get' -d 'Read one setting path across zones'
complete -c cf -n '__cf_go_not_r2_command; and __cf_settings_action_position' -a 'set' -d 'Update one setting in a zone'
complete -c cf -n '__cf_go_not_r2_command; and __cf_settings_action_position' -a 'show' -d 'Alias for get'
complete -c cf -n '__cf_go_not_r2_command; and __cf_settings_action_position' -a 'find' -d 'Find zones matching a condition'
complete -c cf -n '__cf_go_not_r2_command; and __cf_settings_action_position' -a 'export' -d 'Export the normalized inventory'
complete -c cf -n '__cf_go_not_r2_command; and __cf_settings_action_position' -a 'audit' -d 'Audit zones against a baseline'
complete -c cf -n '__cf_go_not_r2_command; and __cf_settings_action_position' -a 'baseline' -d 'Create and inspect baselines'
complete -c cf -n '__cf_go_not_r2_command; and __cf_settings_baseline_action_position' -a 'create' -d 'Create a baseline interactively'
complete -c cf -n '__cf_go_not_r2_command; and __cf_settings_baseline_action_position' -a 'apply' -d 'Apply a baseline to selected zones'
complete -c cf -n '__cf_go_not_r2_command; and __cf_settings_baseline_action_position' -a 'validate' -d 'Validate a baseline offline'
complete -c cf -n '__cf_go_not_r2_command; and __cf_settings_baseline_action_position' -a 'show' -d 'Display a validated baseline'
complete -c cf -n '__cf_go_not_r2_command; and __cf_settings_get_path_position' -a 'always_use_https ciphers min_tls_version security_header.strict_transport_security.enabled security_header.strict_transport_security.include_subdomains security_header.strict_transport_security.max_age security_header.strict_transport_security.preload ssl tls_1_3 security_header.strict_transport_security.*' -d 'Cloudflare setting path or descendant selector'
complete -c cf -n '__cf_go_not_r2_command; and __cf_settings_find_path_position' -a 'always_use_https ciphers min_tls_version security_header.strict_transport_security.enabled security_header.strict_transport_security.include_subdomains security_header.strict_transport_security.max_age security_header.strict_transport_security.preload ssl tls_1_3' -d 'Cloudflare setting path'
complete -c cf -n '__cf_go_not_r2_command; and __cf_settings_operator_position' -a 'eq ne in not_in contains not_contains contains_all not_contains_any min max exists missing' -d 'Settings comparison operator'
complete -c cf -n '__cf_go_not_r2_command; and __cf_settings_audit_file_position' -F
complete -c cf -n '__cf_go_not_r2_command; and __cf_settings_baseline_file_position' -F
complete -c cf -n '__cf_go_not_r2_command; and __cf_settings_baseline_apply_target_position' -a '(__cf_settings_scope_targets)' -d 'Zone, wildcard, or exact $list scope'
complete -c cf -n '__cf_go_not_r2_command; and __cf_settings_action_is list ls get show find export' -l account -r -a '(__cf_accounts)' -d 'Account ID or name'
complete -c cf -n '__cf_go_not_r2_command; and __cf_settings_action_is list ls get show find export' -l account-id -r -a '(__cf_accounts)' -d 'Account ID or name'
complete -c cf -n '__cf_go_not_r2_command; and __cf_settings_action_is list ls get show find export' -l all-accounts -d 'Every accessible account'
complete -c cf -n '__cf_go_not_r2_command; and __cf_settings_action_is list ls get show find export' -l zone -r -d 'Zone ID or name'
complete -c cf -n '__cf_go_not_r2_command; and __cf_settings_action_is list ls get show find export' -l zone-id -r -d 'Zone ID or name'
complete -c cf -n '__cf_go_not_r2_command; and __cf_settings_action_is list ls get show find export' -l include-inactive -d 'Include inactive zones'
complete -c cf -n '__cf_go_not_r2_command; and __cf_settings_action_is list ls get show find export' -l json -d 'JSON output'
complete -c cf -n '__cf_go_not_r2_command; and __cf_settings_action_is audit' -l account -r -a '(__cf_accounts)' -d 'Account ID or name'
complete -c cf -n '__cf_go_not_r2_command; and __cf_settings_action_is audit' -l account-id -r -a '(__cf_accounts)' -d 'Account ID or name'
complete -c cf -n '__cf_go_not_r2_command; and __cf_settings_action_is audit' -l all-accounts -d 'Every accessible account'
complete -c cf -n '__cf_go_not_r2_command; and __cf_settings_action_is audit' -l zone -r -d 'Zone ID or name'
complete -c cf -n '__cf_go_not_r2_command; and __cf_settings_action_is audit' -l zone-id -r -d 'Zone ID or name'
complete -c cf -n '__cf_go_not_r2_command; and __cf_settings_action_is audit' -l include-inactive -d 'Include inactive zones'
complete -c cf -n '__cf_go_not_r2_command; and __cf_settings_action_is audit' -l all -d 'Include passing checks'
complete -c cf -n '__cf_go_not_r2_command; and __cf_settings_action_is audit' -l fail-on-findings -d 'Exit 2 on failures, otherwise 3 for incomplete audits'
complete -c cf -n '__cf_go_not_r2_command; and __cf_settings_action_is audit' -l json -d 'JSON output'
complete -c cf -n '__cf_go_not_r2_command; and __cf_settings_baseline_action_is create' -l account -r -a '(__cf_accounts)' -d 'Account ID or name'
complete -c cf -n '__cf_go_not_r2_command; and __cf_settings_baseline_action_is create' -l account-id -r -a '(__cf_accounts)' -d 'Account ID or name'
complete -c cf -n '__cf_go_not_r2_command; and __cf_settings_baseline_action_is create' -l all-accounts -d 'Every accessible account'
complete -c cf -n '__cf_go_not_r2_command; and __cf_settings_baseline_action_is create' -l zone -r -d 'Limit source zones'
complete -c cf -n '__cf_go_not_r2_command; and __cf_settings_baseline_action_is create' -l zone-id -r -d 'Limit source zones'
complete -c cf -n '__cf_go_not_r2_command; and __cf_settings_baseline_action_is create' -l include-inactive -d 'Include inactive zones'
complete -c cf -n '__cf_go_not_r2_command; and __cf_settings_baseline_action_is create' -l from-zone -r -d 'Use a reference zone'
complete -c cf -n '__cf_go_not_r2_command; and __cf_settings_baseline_action_is create' -l from-consensus -d 'Use the most common values'
complete -c cf -n '__cf_go_not_r2_command; and __cf_settings_baseline_action_is create' -l empty -d 'Prompt for every desired value'
complete -c cf -n '__cf_go_not_r2_command; and __cf_settings_baseline_action_is create' -l name -r -d 'Baseline name'
complete -c cf -n '__cf_go_not_r2_command; and __cf_settings_baseline_action_is create' -l scope -r -a '(__cf_settings_scope_targets)' -d 'Store a zone, wildcard, or exact $list scope'
complete -c cf -n '__cf_go_not_r2_command; and __cf_settings_baseline_action_is create' -l target -r -a '(__cf_settings_scope_targets)' -d 'Store a zone, wildcard, or exact $list scope'
complete -c cf -n '__cf_go_not_r2_command; and __cf_settings_baseline_action_is create' -s f -l force -d 'Skip final confirmation'
complete -c cf -n '__cf_go_not_r2_command; and __cf_settings_baseline_action_is apply' -l account -r -a '(__cf_accounts)' -d 'Account ID or name'
complete -c cf -n '__cf_go_not_r2_command; and __cf_settings_baseline_action_is apply' -l account-id -r -a '(__cf_accounts)' -d 'Account ID or name'
complete -c cf -n '__cf_go_not_r2_command; and __cf_settings_baseline_action_is apply' -l zone -r -d 'Restrict to one zone'
complete -c cf -n '__cf_go_not_r2_command; and __cf_settings_baseline_action_is apply' -l zone-id -r -d 'Restrict to one zone'
complete -c cf -n '__cf_go_not_r2_command; and __cf_settings_baseline_action_is apply' -l include-inactive -d 'Include inactive zones'
complete -c cf -n '__cf_go_not_r2_command; and __cf_settings_baseline_action_is apply' -l all-zones -d 'Apply to every zone in the account'
complete -c cf -n '__cf_go_not_r2_command; and __cf_settings_baseline_action_is apply' -s n -l dry-run -d 'Show the complete plan without changes'
complete -c cf -n '__cf_go_not_r2_command; and __cf_settings_baseline_action_is apply' -l yes -d 'Apply without confirmation'
complete -c cf -n '__cf_go_not_r2_command; and __cf_settings_baseline_action_is apply' -s y -d 'Apply without confirmation'
complete -c cf -n '__cf_go_not_r2_command; and __cf_settings_baseline_action_is apply' -l force -d 'Apply without confirmation'
complete -c cf -n '__cf_go_not_r2_command; and __cf_settings_baseline_action_is apply' -s f -d 'Apply without confirmation'
complete -c cf -n '__cf_go_not_r2_command; and __cf_settings_baseline_action_is apply' -l json -d 'JSON plan or result'
complete -c cf -n '__cf_go_not_r2_command; and __cf_settings_baseline_action_is validate show' -l json -d 'JSON output'

complete -c cf -n '__cf_go_not_r2_command; and __fish_seen_subcommand_from completion; and not __fish_seen_subcommand_from bash zsh fish refresh-accounts refresh-lists' -a 'bash' -d 'Generate Bash completion'
complete -c cf -n '__cf_go_not_r2_command; and __fish_seen_subcommand_from completion; and not __fish_seen_subcommand_from bash zsh fish refresh-accounts refresh-lists' -a 'zsh' -d 'Generate Zsh completion'
complete -c cf -n '__cf_go_not_r2_command; and __fish_seen_subcommand_from completion; and not __fish_seen_subcommand_from bash zsh fish refresh-accounts refresh-lists' -a 'fish' -d 'Generate Fish completion'
complete -c cf -n '__cf_go_not_r2_command; and __fish_seen_subcommand_from completion; and not __fish_seen_subcommand_from bash zsh fish refresh-accounts refresh-lists' -a 'refresh-accounts' -d 'Refresh cached account names and IDs'
complete -c cf -n '__cf_go_not_r2_command; and __fish_seen_subcommand_from completion; and not __fish_seen_subcommand_from bash zsh fish refresh-accounts refresh-lists' -a 'refresh-lists' -d 'Refresh cached Rules List names and IDs'

complete -c cf -n '__cf_go_not_r2_command; and __fish_seen_subcommand_from api request; and __cf_api_target_position' -a '(__cf_api_targets)'
complete -c cf -n '__cf_go_not_r2_command; and __fish_seen_subcommand_from api request' -s X -l method -r -a 'GET POST PUT PATCH DELETE HEAD OPTIONS' -d 'HTTP method'
complete -c cf -n '__cf_go_not_r2_command; and __fish_seen_subcommand_from api request' -s q -l query -r -a '(__cf_api_parameters query)' -d 'Query parameter'
complete -c cf -n '__cf_go_not_r2_command; and __fish_seen_subcommand_from api request' -s d -l data -r -a '(__cf_api_bodies)' -d 'JSON body'
complete -c cf -n '__cf_go_not_r2_command; and __fish_seen_subcommand_from api request' -l data-binary -r -F -d 'Binary body'
complete -c cf -n '__cf_go_not_r2_command; and __fish_seen_subcommand_from api request' -s F -l form -r -d 'Multipart form field'
complete -c cf -n '__cf_go_not_r2_command; and __fish_seen_subcommand_from api request' -s H -l header -r -a '(__cf_api_parameters header)' -d 'Request header'
complete -c cf -n '__cf_go_not_r2_command; and __fish_seen_subcommand_from api request' -l account -r -d 'Account ID or name'
complete -c cf -n '__cf_go_not_r2_command; and __fish_seen_subcommand_from api request' -l account-id -r -d 'Account ID or name'
complete -c cf -n '__cf_go_not_r2_command; and __fish_seen_subcommand_from api request' -l zone -r -d 'Zone ID or name'
complete -c cf -n '__cf_go_not_r2_command; and __fish_seen_subcommand_from api request' -l zone-id -r -d 'Zone ID or name'
complete -c cf -n '__cf_go_not_r2_command; and __fish_seen_subcommand_from api request' -l retry -r -a '0 1 2 3 5' -d 'Retry count'
complete -c cf -n '__cf_go_not_r2_command; and __fish_seen_subcommand_from api request' -l result -d 'Print result only'
complete -c cf -n '__cf_go_not_r2_command; and __fish_seen_subcommand_from api request' -l jq -r -d 'jq filter'
complete -c cf -n '__cf_go_not_r2_command; and __fish_seen_subcommand_from api request' -l paginate -d 'Fetch every page'
complete -c cf -n '__cf_go_not_r2_command; and __fish_seen_subcommand_from api request' -l max-pages -r -a '10 50 100 500 1000' -d 'Pagination limit'
complete -c cf -n '__cf_go_not_r2_command; and __fish_seen_subcommand_from api request' -s i -l include -d 'Include response headers'
complete -c cf -n '__cf_go_not_r2_command; and __fish_seen_subcommand_from api request' -s o -l output -r -F -d 'Output file'
complete -c cf -n '__cf_go_not_r2_command; and __fish_seen_subcommand_from api request' -l dry-run -d 'Print request only'
complete -c cf -n '__cf_go_not_r2_command; and __fish_seen_subcommand_from api request' -l help -d 'Show help'

complete -c cf -n '__cf_go_not_r2_command; and __fish_seen_subcommand_from dns; and not __fish_seen_subcommand_from add get caa spf backup import set update list search proxy check diff copy delete del rm remove' -a 'add' -d 'Add a DNS record'
complete -c cf -n '__cf_go_not_r2_command; and __fish_seen_subcommand_from dns; and not __fish_seen_subcommand_from add get caa spf backup import set update list search proxy check diff copy delete del rm remove' -a 'get' -d 'Read DNS records'
complete -c cf -n '__cf_go_not_r2_command; and __fish_seen_subcommand_from dns; and not __fish_seen_subcommand_from add get caa spf backup import set update list search proxy check diff copy delete del rm remove' -a 'caa' -d 'Manage CAA records'
complete -c cf -n '__cf_go_not_r2_command; and __fish_seen_subcommand_from dns; and not __fish_seen_subcommand_from add get caa spf backup import set update list search proxy check diff copy delete del rm remove' -a 'spf' -d 'Manage SPF terms'
complete -c cf -n '__cf_go_not_r2_command; and __fish_seen_subcommand_from dns; and not __fish_seen_subcommand_from add get caa spf backup import set update list search proxy check diff copy delete del rm remove' -a 'backup' -d 'Export a zone or host as BIND'
complete -c cf -n '__cf_go_not_r2_command; and __fish_seen_subcommand_from dns; and not __fish_seen_subcommand_from add get caa spf backup import set update list search proxy check diff copy delete del rm remove' -a 'import' -d 'Import DNS records from a zone file or stdin'
complete -c cf -n '__cf_go_not_r2_command; and __fish_seen_subcommand_from dns; and not __fish_seen_subcommand_from add get caa spf backup import set update list search proxy check diff copy delete del rm remove' -a 'set' -d 'Create or replace a DNS record'
complete -c cf -n '__cf_go_not_r2_command; and __fish_seen_subcommand_from dns; and not __fish_seen_subcommand_from add get caa spf backup import set update list search proxy check diff copy delete del rm remove' -a 'update' -d 'Edit one DNS record'
complete -c cf -n '__cf_go_not_r2_command; and __fish_seen_subcommand_from dns; and not __fish_seen_subcommand_from add get caa spf backup import set update list search proxy check diff copy delete del rm remove' -a 'list' -d 'List records across a zone'
complete -c cf -n '__cf_go_not_r2_command; and __fish_seen_subcommand_from dns; and not __fish_seen_subcommand_from add get caa spf backup import set update list search proxy check diff copy delete del rm remove' -a 'search' -d 'Find records by name or content'
complete -c cf -n '__cf_go_not_r2_command; and __fish_seen_subcommand_from dns; and not __fish_seen_subcommand_from add get caa spf backup import set update list search proxy check diff copy delete del rm remove' -a 'proxy' -d 'Change proxy status'
complete -c cf -n '__cf_go_not_r2_command; and __fish_seen_subcommand_from dns; and not __fish_seen_subcommand_from add get caa spf backup import set update list search proxy check diff copy delete del rm remove' -a 'check' -d 'Compare configured and public DNS'
complete -c cf -n '__cf_go_not_r2_command; and __fish_seen_subcommand_from dns; and not __fish_seen_subcommand_from add get caa spf backup import set update list search proxy check diff copy delete del rm remove' -a 'diff' -d 'Compare a BIND backup with Cloudflare'
complete -c cf -n '__cf_go_not_r2_command; and __fish_seen_subcommand_from dns; and not __fish_seen_subcommand_from add get caa spf backup import set update list search proxy check diff copy delete del rm remove' -a 'copy' -d 'Copy a record to another hostname'
complete -c cf -n '__cf_go_not_r2_command; and __fish_seen_subcommand_from dns; and not __fish_seen_subcommand_from add get caa spf backup import set update list search proxy check diff copy delete del rm remove' -a 'del' -d 'Delete a DNS record'
complete -c cf -n '__cf_go_not_r2_command; and __cf_dns_type_position' -a 'A AAAA CAA CERT CNAME DNSKEY DS HTTPS LOC MX NAPTR NS PTR SMIMEA SRV SSHFP SVCB TLSA TXT URI' -d 'DNS record type'
complete -c cf -n '__cf_go_not_r2_command; and __cf_dns_options_position; and __fish_seen_subcommand_from add set' -l proxied -r -a '(__cf_dns_proxy_values)' -d 'Proxy through Cloudflare'
complete -c cf -n '__cf_go_not_r2_command; and __cf_dns_options_position; and __fish_seen_subcommand_from add set' -l ttl -r -a 'auto 60 120 300 600 1800 3600' -d 'DNS TTL'
complete -c cf -n '__cf_go_not_r2_command; and __cf_dns_options_position; and __fish_seen_subcommand_from add set' -l comment -r -d 'Record comment'
complete -c cf -n '__cf_go_not_r2_command; and __cf_dns_options_position; and __fish_seen_subcommand_from add set' -l tag -r -d 'Record tags'
complete -c cf -n '__cf_go_not_r2_command; and __cf_dns_options_position; and __fish_seen_subcommand_from add set' -l tags -r -d 'Record tags'
complete -c cf -n '__cf_go_not_r2_command; and __cf_dns_options_position; and __fish_seen_subcommand_from add set' -l zone -r -d 'Zone ID or name'
complete -c cf -n '__cf_go_not_r2_command; and __cf_dns_options_position; and __fish_seen_subcommand_from add set' -l dry-run -d 'Preview DNS changes without writing'
complete -c cf -n '__cf_go_not_r2_command; and __cf_dns_options_position; and __fish_seen_subcommand_from get' -l zone -r -d 'Zone ID or name'
complete -c cf -n '__cf_go_not_r2_command; and __cf_dns_options_position; and __fish_seen_subcommand_from get' -l resolve -d 'Follow CNAME targets'
complete -c cf -n '__cf_go_not_r2_command; and __cf_dns_options_position; and __fish_seen_subcommand_from get' -l no-resolve -d 'Do not follow CNAME targets'
complete -c cf -n '__cf_go_not_r2_command; and __cf_dns_options_position; and __fish_seen_subcommand_from get' -l verbose -d 'Show CNAME resolution sources'
complete -c cf -n '__cf_go_not_r2_command; and __cf_dns_update_position --id' -l id -r -d 'Select a record by ID'
complete -c cf -n '__cf_go_not_r2_command; and __cf_dns_update_position --content A AAAA CAA CERT CNAME DNSKEY DS HTTPS LOC MX NAPTR NS PTR SMIMEA SRV SSHFP SVCB TLSA TXT URI' -l content -r -d 'Match the existing record content'
complete -c cf -n '__cf_go_not_r2_command; and __cf_dns_update_position --priority' -l priority -r -d 'Match the MX priority (0–65535)'
complete -c cf -n '__cf_go_not_r2_command; and __cf_dns_update_position --set-content' -l set-content -r -d 'Update record content'
complete -c cf -n '__cf_go_not_r2_command; and __cf_dns_update_position --set-priority' -l set-priority -r -d 'Set the MX priority (0–65535)'
complete -c cf -n '__cf_go_not_r2_command; and __cf_dns_update_position --ttl' -l ttl -r -a 'auto 60 120 300 600 1800 3600' -d 'Set the record TTL'
complete -c cf -n '__cf_go_not_r2_command; and __cf_dns_update_position --proxied' -l proxied -r -a 'true false' -d 'Change the proxy status'
complete -c cf -n '__cf_go_not_r2_command; and __cf_dns_update_position --comment' -l comment -r -d 'Set the record comment'
complete -c cf -n '__cf_go_not_r2_command; and __cf_dns_update_position --clear-comment' -l clear-comment -d 'Remove the record comment'
complete -c cf -n '__cf_go_not_r2_command; and __cf_dns_update_position --requested-by' -l requested-by -r -d 'Set the requester as Full Name <email>'
complete -c cf -n '__cf_go_not_r2_command; and __cf_dns_update_position --clear-requested-by' -l clear-requested-by -d 'Remove the requester'
complete -c cf -n '__cf_go_not_r2_command; and __cf_dns_update_position --tag' -l tag -r -d 'Add one tag (repeatable)'
complete -c cf -n '__cf_go_not_r2_command; and __cf_dns_update_position --tag' -l add-tag -r -d 'Add one tag (repeatable)'
complete -c cf -n '__cf_go_not_r2_command; and __cf_dns_update_position --tags' -l tags -r -d 'Add comma-separated tags (repeatable)'
complete -c cf -n '__cf_go_not_r2_command; and __cf_dns_update_position --tags' -l add-tags -r -d 'Add comma-separated tags (repeatable)'
complete -c cf -n '__cf_go_not_r2_command; and __cf_dns_update_position --remove-tag' -l remove-tag -r -d 'Remove one tag (repeatable)'
complete -c cf -n '__cf_go_not_r2_command; and __cf_dns_update_position --remove-tags' -l remove-tags -r -d 'Remove comma-separated tags (repeatable)'
complete -c cf -n '__cf_go_not_r2_command; and __cf_dns_update_position --clear-tags' -l clear-tags -d 'Remove all tags'
complete -c cf -n '__cf_go_not_r2_command; and __cf_dns_update_position --zone' -l zone -r -d 'Zone ID or name'
complete -c cf -n '__cf_go_not_r2_command; and __cf_dns_update_position --dry-run' -s n -l dry-run -d 'Preview record changes without writing'
complete -c cf -n '__cf_go_not_r2_command; and __cf_dns_update_position --json' -l json -d 'JSON output'
complete -c cf -n '__cf_go_not_r2_command; and __cf_dns_update_position --help' -s h -l help -d 'Show help'
complete -c cf -n '__cf_go_not_r2_command; and __cf_dns_options_position; and __fish_seen_subcommand_from delete del rm remove' -l zone -r -d 'Zone ID or name'
complete -c cf -n '__cf_go_not_r2_command; and __cf_dns_options_position; and __fish_seen_subcommand_from delete del rm remove' -s f -l force -d 'Delete without confirmation'
complete -c cf -n '__cf_go_not_r2_command; and __cf_dns_options_position; and __fish_seen_subcommand_from delete del rm remove' -l dry-run -d 'Preview DNS changes without writing'

complete -c cf -n '__cf_go_not_r2_command; and __cf_redirect_position action' -a 'add' -d 'Add a static or dynamic redirect'
complete -c cf -n '__cf_go_not_r2_command; and __cf_redirect_position action' -a 'templates' -d 'Browse built-in redirect templates'
complete -c cf -n '__cf_go_not_r2_command; and __cf_redirect_position action' -a 'template' -d 'Alias for templates'
complete -c cf -n '__cf_go_not_r2_command; and __cf_redirect_position action' -a 'list' -d 'List redirects in evaluation order'
complete -c cf -n '__cf_go_not_r2_command; and __cf_redirect_position action' -a 'ls' -d 'Alias for list'
complete -c cf -n '__cf_go_not_r2_command; and __cf_redirect_position action' -a 'get' -d 'Inspect a redirect'
complete -c cf -n '__cf_go_not_r2_command; and __cf_redirect_position action' -a 'show' -d 'Alias for get'
complete -c cf -n '__cf_go_not_r2_command; and __cf_redirect_position action' -a 'enable' -d 'Enable a redirect'
complete -c cf -n '__cf_go_not_r2_command; and __cf_redirect_position action' -a 'disable' -d 'Disable a redirect'
complete -c cf -n '__cf_go_not_r2_command; and __cf_redirect_position action' -a 'rename' -d 'Rename a redirect'
complete -c cf -n '__cf_go_not_r2_command; and __cf_redirect_position action' -a 'update' -d 'Edit a redirect rule'
complete -c cf -n '__cf_go_not_r2_command; and __cf_redirect_position action' -a 'move' -d 'Reorder a redirect rule'
complete -c cf -n '__cf_go_not_r2_command; and __cf_redirect_position action' -a 'test' -d 'Trace redirects for a URL'
complete -c cf -n '__cf_go_not_r2_command; and __cf_redirect_position action' -a 'simulate' -d 'Alias for rule simulate'
complete -c cf -n '__cf_go_not_r2_command; and __cf_redirect_position action' -a 'audit' -d 'Inspect redirects for conflicts'
complete -c cf -n '__cf_go_not_r2_command; and __cf_redirect_position action' -a 'export' -d 'Export redirect rules as JSON'
complete -c cf -n '__cf_go_not_r2_command; and __cf_redirect_position action' -a 'import' -d 'Import rules from a JSON file'
complete -c cf -n '__cf_go_not_r2_command; and __cf_redirect_position action' -a 'copy' -d 'Copy rules between zones'
complete -c cf -n '__cf_go_not_r2_command; and __cf_redirect_position action' -a 'delete' -d 'Delete a redirect'
complete -c cf -n '__cf_go_not_r2_command; and __cf_redirect_position action' -a 'del' -d 'Alias for delete'
complete -c cf -n '__cf_go_not_r2_command; and __cf_redirect_position action' -a 'rm' -d 'Alias for delete'
complete -c cf -n '__cf_go_not_r2_command; and __cf_redirect_position action' -a 'remove' -d 'Alias for delete'
complete -c cf -n '__cf_go_not_r2_command; and __cf_redirect_position catalog' -a 'apex-to-www www-to-apex subdomains-to-apex' -d 'Redirect template'
complete -c cf -n '__cf_go_not_r2_command; and __cf_redirect_position add templates template list ls get show enable disable rename update delete del rm remove' -l json -d 'JSON output'
complete -c cf -n '__cf_go_not_r2_command; and __cf_redirect_position add templates template list ls get show enable disable rename update delete del rm remove' -s h -l help -d 'Show redirect help'
complete -c cf -n '__cf_go_not_r2_command; and __cf_redirect_position add list ls get show enable disable rename update delete del rm remove' -l zone -r -a '$CF_ZONE_ID' -d 'Source zone ID or name'
complete -c cf -n '__cf_go_not_r2_command; and __cf_redirect_position add enable disable rename update delete del rm remove' -s n -l dry-run -d 'Preview without changing redirects'
complete -c cf -n '__cf_go_not_r2_command; and __cf_redirect_position update' -l destination -r -d 'Set the redirect destination'
complete -c cf -n '__cf_go_not_r2_command; and __cf_redirect_position update' -l status-code -r -a '301 302 307 308' -d 'Set the HTTP status code'
complete -c cf -n '__cf_go_not_r2_command; and __cf_redirect_position update' -l preserve-query-string -d 'Forward the incoming query string'
complete -c cf -n '__cf_go_not_r2_command; and __cf_redirect_position update' -l no-preserve-query-string -d 'Discard the incoming query string'
complete -c cf -n '__cf_go_not_r2_command; and __cf_redirect_position update' -l add-subdomain -r -d 'Add one subdomain or wildcard pattern (repeatable)'
complete -c cf -n '__cf_go_not_r2_command; and __cf_redirect_position update' -l add-subdomains -r -d 'Add comma-separated subdomains (repeatable)'
complete -c cf -n '__cf_go_not_r2_command; and __cf_redirect_position update' -l remove-subdomain -r -d 'Remove one subdomain or wildcard pattern (repeatable)'
complete -c cf -n '__cf_go_not_r2_command; and __cf_redirect_position update' -l remove-subdomains -r -d 'Remove comma-separated subdomains (repeatable)'
complete -c cf -n '__cf_go_not_r2_command; and __cf_redirect_position delete del rm remove' -l yes -d 'Delete without confirmation'
complete -c cf -n '__cf_go_not_r2_command; and __cf_redirect_position delete del rm remove' -l force -d 'Delete without confirmation'
complete -c cf -n '__cf_go_not_r2_command; and __cf_redirect_position delete del rm remove' -s f -d 'Delete without confirmation'
complete -c cf -n '__cf_go_not_r2_command; and __cf_redirect_position add' -l name -r -d 'Name the redirect rule'
complete -c cf -n '__cf_go_not_r2_command; and __cf_redirect_position add' -l disabled -d 'Create a disabled redirect'
complete -c cf -n '__cf_go_not_r2_command; and __cf_redirect_position add' -l preserve-query-string -d 'Forward the incoming query string to the destination'
complete -c cf -n '__cf_go_not_r2_command; and __cf_redirect_position add' -l no-preserve-query-string -d 'Discard the incoming query string'
complete -c cf -n '__cf_go_not_r2_command; and __cf_redirect_position subdomains' -l subdomain -r -d 'Select one subdomain or wildcard pattern (repeatable)'
complete -c cf -n '__cf_go_not_r2_command; and __cf_redirect_position subdomains' -l subdomains -r -d 'Select comma-separated subdomains (repeatable)'
complete -c cf -n '__cf_go_not_r2_command; and __cf_redirect_position match' -l template -r -a 'apex-to-www www-to-apex subdomains-to-apex' -d 'Use a built-in redirect template'
complete -c cf -n '__cf_go_not_r2_command; and __cf_redirect_position match' -l wildcard -d 'Match a wildcard pattern'
complete -c cf -n '__cf_go_not_r2_command; and __cf_redirect_position match' -l preserve-path -d 'Forward the original request path'
complete -c cf -n '__cf_go_not_r2_command; and __cf_redirect_position match' -l prefix -d 'Match the source path and its descendants, with any query'
complete -c cf -n '__cf_go_not_r2_command; and __cf_redirect_position match' -l ignore-trailing-slash -d 'Match the source path with or without a final slash'
complete -c cf -n '__cf_go_not_r2_command; and __cf_redirect_position match' -l ignore-query -d 'Match the source URL with any query string'
complete -c cf -n '__cf_go_not_r2_command; and __cf_redirect_position status 301 302 307 308' -a '301 302 307 308' -d 'HTTP redirect status'

complete -c cf -n '__cf_go_not_r2_command; and __fish_seen_subcommand_from cache; and not __fish_seen_subcommand_from purge rules rule wordpress wp' -a 'purge' -d 'Purge all or selected cached content in a zone'
complete -c cf -n '__cf_go_not_r2_command; and __fish_seen_subcommand_from cache; and not __fish_seen_subcommand_from purge rules rule wordpress wp' -a 'rules' -d 'Manage cache rules'
complete -c cf -n '__cf_go_not_r2_command; and __fish_seen_subcommand_from cache; and not __fish_seen_subcommand_from purge rules rule wordpress wp' -a 'rule' -d 'Alias for rules'
complete -c cf -n '__cf_go_not_r2_command; and __fish_seen_subcommand_from cache; and not __fish_seen_subcommand_from purge rules rule wordpress wp' -a 'wordpress' -d 'Manage WordPress HTML caching'
complete -c cf -n '__cf_go_not_r2_command; and __fish_seen_subcommand_from cache; and not __fish_seen_subcommand_from purge rules rule wordpress wp' -a 'wp' -d 'Alias for wordpress'
complete -c cf -n '__cf_go_not_r2_command; and __cf_cache_purge --zone' -l zone -r -a '$CF_ZONE_ID' -d 'Zone ID or name'
complete -c cf -n '__cf_go_not_r2_command; and __cf_cache_purge --prefix' -l prefix -r -d 'Hostname and path prefix to purge (repeatable)'
complete -c cf -n '__cf_go_not_r2_command; and __cf_cache_purge --host' -l host -r -d 'Hostname to purge (repeatable)'
complete -c cf -n '__cf_go_not_r2_command; and __cf_cache_purge --tag' -l tag -r -d 'Cache tag to purge (repeatable)'
complete -c cf -n '__cf_go_not_r2_command; and __cf_cache_purge --url' -l url -r -d 'Full URL to purge (repeatable)'
complete -c cf -n '__cf_go_not_r2_command; and __cf_cache_purge' -s n -l dry-run -d 'Preview the purge request'
complete -c cf -n '__cf_go_not_r2_command; and __cf_cache_purge' -l json -d 'JSON output'
complete -c cf -n '__cf_go_not_r2_command; and __cf_cache_purge' -s h -l help -d 'Show purge help'
complete -c cf -n '__cf_go_not_r2_command; and __cf_cache_purge; and test (count (commandline -opc)) -eq 3; and set -q CF_ZONE_ID' -a '$CF_ZONE_ID' -d 'Configured default zone'
complete -c cf -n '__cf_go_not_r2_command; and __fish_seen_subcommand_from cache; and __fish_seen_subcommand_from rules rule; and not __fish_seen_subcommand_from list ls get show add create update set enable disable delete del rm' -a 'list' -d 'List cache rules'
complete -c cf -n '__cf_go_not_r2_command; and __fish_seen_subcommand_from cache; and __fish_seen_subcommand_from rules rule; and not __fish_seen_subcommand_from list ls get show add create update set enable disable delete del rm' -a 'ls' -d 'Alias for list'
complete -c cf -n '__cf_go_not_r2_command; and __fish_seen_subcommand_from cache; and __fish_seen_subcommand_from rules rule; and not __fish_seen_subcommand_from list ls get show add create update set enable disable delete del rm' -a 'get' -d 'Get a cache rule'
complete -c cf -n '__cf_go_not_r2_command; and __fish_seen_subcommand_from cache; and __fish_seen_subcommand_from rules rule; and not __fish_seen_subcommand_from list ls get show add create update set enable disable delete del rm' -a 'show' -d 'Alias for get'
complete -c cf -n '__cf_go_not_r2_command; and __fish_seen_subcommand_from cache; and __fish_seen_subcommand_from rules rule; and not __fish_seen_subcommand_from list ls get show add create update set enable disable delete del rm' -a 'add' -d 'Add a cache rule'
complete -c cf -n '__cf_go_not_r2_command; and __fish_seen_subcommand_from cache; and __fish_seen_subcommand_from rules rule; and not __fish_seen_subcommand_from list ls get show add create update set enable disable delete del rm' -a 'create' -d 'Alias for add'
complete -c cf -n '__cf_go_not_r2_command; and __fish_seen_subcommand_from cache; and __fish_seen_subcommand_from rules rule; and not __fish_seen_subcommand_from list ls get show add create update set enable disable delete del rm' -a 'update' -d 'Update a cache rule'
complete -c cf -n '__cf_go_not_r2_command; and __fish_seen_subcommand_from cache; and __fish_seen_subcommand_from rules rule; and not __fish_seen_subcommand_from list ls get show add create update set enable disable delete del rm' -a 'set' -d 'Alias for update'
complete -c cf -n '__cf_go_not_r2_command; and __fish_seen_subcommand_from cache; and __fish_seen_subcommand_from rules rule; and not __fish_seen_subcommand_from list ls get show add create update set enable disable delete del rm' -a 'enable' -d 'Enable a cache rule'
complete -c cf -n '__cf_go_not_r2_command; and __fish_seen_subcommand_from cache; and __fish_seen_subcommand_from rules rule; and not __fish_seen_subcommand_from list ls get show add create update set enable disable delete del rm' -a 'disable' -d 'Disable a cache rule'
complete -c cf -n '__cf_go_not_r2_command; and __fish_seen_subcommand_from cache; and __fish_seen_subcommand_from rules rule; and not __fish_seen_subcommand_from list ls get show add create update set enable disable delete del rm' -a 'delete' -d 'Delete a cache rule'
complete -c cf -n '__cf_go_not_r2_command; and __fish_seen_subcommand_from cache; and __fish_seen_subcommand_from rules rule; and not __fish_seen_subcommand_from list ls get show add create update set enable disable delete del rm' -a 'del' -d 'Alias for delete'
complete -c cf -n '__cf_go_not_r2_command; and __fish_seen_subcommand_from cache; and __fish_seen_subcommand_from rules rule; and not __fish_seen_subcommand_from list ls get show add create update set enable disable delete del rm' -a 'rm' -d 'Alias for delete'
complete -c cf -n '__cf_go_not_r2_command; and __fish_seen_subcommand_from cache; and __fish_seen_subcommand_from rules rule' -l zone -r -d 'Zone ID or name'
complete -c cf -n '__cf_go_not_r2_command; and __fish_seen_subcommand_from cache; and __fish_seen_subcommand_from rules rule' -l json -d 'JSON output'
complete -c cf -n '__cf_go_not_r2_command; and __fish_seen_subcommand_from cache; and __fish_seen_subcommand_from rules rule' -l expression -r -d 'Rule expression'
complete -c cf -n '__cf_go_not_r2_command; and __fish_seen_subcommand_from cache; and __fish_seen_subcommand_from rules rule' -l expr -r -d 'Rule expression'
complete -c cf -n '__cf_go_not_r2_command; and __fish_seen_subcommand_from cache; and __fish_seen_subcommand_from rules rule' -l description -r -d 'Rule description'
complete -c cf -n '__cf_go_not_r2_command; and __fish_seen_subcommand_from cache; and __fish_seen_subcommand_from rules rule' -l desc -r -d 'Rule description'
complete -c cf -n '__cf_go_not_r2_command; and __fish_seen_subcommand_from cache; and __fish_seen_subcommand_from rules rule' -l params -r -d 'Action parameters JSON'
complete -c cf -n '__cf_go_not_r2_command; and __fish_seen_subcommand_from cache; and __fish_seen_subcommand_from rules rule' -l parameters -r -d 'Action parameters JSON'
complete -c cf -n '__cf_go_not_r2_command; and __fish_seen_subcommand_from cache; and __fish_seen_subcommand_from rules rule' -l action-parameters -r -d 'Action parameters JSON'
complete -c cf -n '__cf_go_not_r2_command; and __fish_seen_subcommand_from cache; and __fish_seen_subcommand_from rules rule' -l cache -r -a 'true false' -d 'Cache response'
complete -c cf -n '__cf_go_not_r2_command; and __fish_seen_subcommand_from cache; and __fish_seen_subcommand_from rules rule' -l ref -r -d 'Rule reference'
complete -c cf -n '__cf_go_not_r2_command; and __fish_seen_subcommand_from cache; and __fish_seen_subcommand_from rules rule' -l enabled -r -a 'true false' -d 'Enabled state'
complete -c cf -n '__cf_go_not_r2_command; and __fish_seen_subcommand_from cache; and __fish_seen_subcommand_from rules rule' -l before -r -d 'Position before rule'
complete -c cf -n '__cf_go_not_r2_command; and __fish_seen_subcommand_from cache; and __fish_seen_subcommand_from rules rule' -l after -r -d 'Position after rule'
complete -c cf -n '__cf_go_not_r2_command; and __fish_seen_subcommand_from cache; and __fish_seen_subcommand_from rules rule' -l first -d 'First position'
complete -c cf -n '__cf_go_not_r2_command; and __fish_seen_subcommand_from cache; and __fish_seen_subcommand_from rules rule' -l last -d 'Last position'
complete -c cf -n '__cf_go_not_r2_command; and __fish_seen_subcommand_from cache; and __fish_seen_subcommand_from rules rule' -l index -r -d 'Numeric position'
complete -c cf -n '__cf_go_not_r2_command; and __fish_seen_subcommand_from cache; and __fish_seen_subcommand_from rules rule; and __fish_seen_subcommand_from delete del rm' -s y -l yes -d 'Confirm deletion'

complete -c cf -n '__cf_go_not_r2_command; and __fish_seen_subcommand_from cache; and __fish_seen_subcommand_from wordpress wp; and not __fish_seen_subcommand_from plan preview apply install update set status show purge remove uninstall delete del rm' -a 'plan' -d 'Preview the managed policy'
complete -c cf -n '__cf_go_not_r2_command; and __fish_seen_subcommand_from cache; and __fish_seen_subcommand_from wordpress wp; and not __fish_seen_subcommand_from plan preview apply install update set status show purge remove uninstall delete del rm' -a 'preview' -d 'Alias for plan'
complete -c cf -n '__cf_go_not_r2_command; and __fish_seen_subcommand_from cache; and __fish_seen_subcommand_from wordpress wp; and not __fish_seen_subcommand_from plan preview apply install update set status show purge remove uninstall delete del rm' -a 'apply' -d 'Install or update the managed policy'
complete -c cf -n '__cf_go_not_r2_command; and __fish_seen_subcommand_from cache; and __fish_seen_subcommand_from wordpress wp; and not __fish_seen_subcommand_from plan preview apply install update set status show purge remove uninstall delete del rm' -a 'install' -d 'Alias for apply'
complete -c cf -n '__cf_go_not_r2_command; and __fish_seen_subcommand_from cache; and __fish_seen_subcommand_from wordpress wp; and not __fish_seen_subcommand_from plan preview apply install update set status show purge remove uninstall delete del rm' -a 'update' -d 'Alias for apply'
complete -c cf -n '__cf_go_not_r2_command; and __fish_seen_subcommand_from cache; and __fish_seen_subcommand_from wordpress wp; and not __fish_seen_subcommand_from plan preview apply install update set status show purge remove uninstall delete del rm' -a 'set' -d 'Alias for apply'
complete -c cf -n '__cf_go_not_r2_command; and __fish_seen_subcommand_from cache; and __fish_seen_subcommand_from wordpress wp; and not __fish_seen_subcommand_from plan preview apply install update set status show purge remove uninstall delete del rm' -a 'status' -d 'Show managed policy status'
complete -c cf -n '__cf_go_not_r2_command; and __fish_seen_subcommand_from cache; and __fish_seen_subcommand_from wordpress wp; and not __fish_seen_subcommand_from plan preview apply install update set status show purge remove uninstall delete del rm' -a 'show' -d 'Alias for status'
complete -c cf -n '__cf_go_not_r2_command; and __fish_seen_subcommand_from cache; and __fish_seen_subcommand_from wordpress wp; and not __fish_seen_subcommand_from plan preview apply install update set status show purge remove uninstall delete del rm' -a 'purge' -d 'Purge managed hosts'
complete -c cf -n '__cf_go_not_r2_command; and __fish_seen_subcommand_from cache; and __fish_seen_subcommand_from wordpress wp; and not __fish_seen_subcommand_from plan preview apply install update set status show purge remove uninstall delete del rm' -a 'remove' -d 'Remove the managed policy'
complete -c cf -n '__cf_go_not_r2_command; and __fish_seen_subcommand_from cache; and __fish_seen_subcommand_from wordpress wp; and not __fish_seen_subcommand_from plan preview apply install update set status show purge remove uninstall delete del rm' -a 'uninstall' -d 'Alias for remove'
complete -c cf -n '__cf_go_not_r2_command; and __fish_seen_subcommand_from cache; and __fish_seen_subcommand_from wordpress wp; and not __fish_seen_subcommand_from plan preview apply install update set status show purge remove uninstall delete del rm' -a 'delete' -d 'Alias for remove'
complete -c cf -n '__cf_go_not_r2_command; and __fish_seen_subcommand_from cache; and __fish_seen_subcommand_from wordpress wp; and not __fish_seen_subcommand_from plan preview apply install update set status show purge remove uninstall delete del rm' -a 'del' -d 'Alias for remove'
complete -c cf -n '__cf_go_not_r2_command; and __fish_seen_subcommand_from cache; and __fish_seen_subcommand_from wordpress wp; and not __fish_seen_subcommand_from plan preview apply install update set status show purge remove uninstall delete del rm' -a 'rm' -d 'Alias for remove'
complete -c cf -n '__cf_go_not_r2_command; and __fish_seen_subcommand_from cache; and __fish_seen_subcommand_from wordpress wp' -l zone -r -d 'Zone ID or name'
complete -c cf -n '__cf_go_not_r2_command; and __fish_seen_subcommand_from cache; and __fish_seen_subcommand_from wordpress wp' -l zone-id -r -d 'Zone ID or name'
complete -c cf -n '__cf_go_not_r2_command; and __fish_seen_subcommand_from cache; and __fish_seen_subcommand_from wordpress wp' -l json -d 'JSON output'
complete -c cf -n '__cf_go_not_r2_command; and __fish_seen_subcommand_from cache; and __fish_seen_subcommand_from wordpress wp; and __fish_seen_subcommand_from plan preview apply install update set' -l edge-ttl -r -a '60 300 600 900 1800 3600 86400' -d 'Edge cache lifetime in seconds'
complete -c cf -n '__cf_go_not_r2_command; and __fish_seen_subcommand_from cache; and __fish_seen_subcommand_from wordpress wp; and __fish_seen_subcommand_from plan preview apply install update set' -l stale-while-revalidate -r -a '0 30 60 300 600' -d 'Stale refresh window in seconds'
complete -c cf -n '__cf_go_not_r2_command; and __fish_seen_subcommand_from cache; and __fish_seen_subcommand_from wordpress wp; and __fish_seen_subcommand_from plan preview apply install update set' -l stale-if-error -r -a '0 300 3600 86400' -d 'Stale error window in seconds'
complete -c cf -n '__cf_go_not_r2_command; and __fish_seen_subcommand_from cache; and __fish_seen_subcommand_from wordpress wp; and __fish_seen_subcommand_from plan preview apply install update set' -l bypass-cookie -r -d 'Additional cookie-name prefix'
complete -c cf -n '__cf_go_not_r2_command; and __fish_seen_subcommand_from cache; and __fish_seen_subcommand_from wordpress wp; and __fish_seen_subcommand_from plan preview apply install update set' -l bypass-path -r -d 'Additional path prefix'
complete -c cf -n '__cf_go_not_r2_command; and __fish_seen_subcommand_from cache; and __fish_seen_subcommand_from wordpress wp; and __fish_seen_subcommand_from apply install update set' -l purge -d 'Purge managed hosts after apply'
complete -c cf -n '__cf_go_not_r2_command; and __fish_seen_subcommand_from cache; and __fish_seen_subcommand_from wordpress wp; and __fish_seen_subcommand_from plan preview apply install update set status show purge remove uninstall delete del rm' -s n -l dry-run -d 'Preview without mutation'
complete -c cf -n '__cf_go_not_r2_command; and __fish_seen_subcommand_from cache; and __fish_seen_subcommand_from wordpress wp; and __fish_seen_subcommand_from remove uninstall delete del rm' -s y -l yes -d 'Confirm removal'

complete -c cf -n '__cf_go_not_r2_command; and __fish_seen_subcommand_from kv; and not __fish_seen_subcommand_from namespaces namespace ns list ls get set delete del rm trunc truncate' -a 'namespaces' -d 'Manage KV namespaces'
complete -c cf -n '__cf_go_not_r2_command; and __fish_seen_subcommand_from kv; and not __fish_seen_subcommand_from namespaces namespace ns list ls get set delete del rm trunc truncate' -a 'namespace' -d 'Alias for namespaces'
complete -c cf -n '__cf_go_not_r2_command; and __fish_seen_subcommand_from kv; and not __fish_seen_subcommand_from namespaces namespace ns list ls get set delete del rm trunc truncate' -a 'ns' -d 'Alias for namespaces'
complete -c cf -n '__cf_go_not_r2_command; and __fish_seen_subcommand_from kv; and not __fish_seen_subcommand_from namespaces namespace ns list ls get set delete del rm trunc truncate' -a 'list' -d 'List keys'
complete -c cf -n '__cf_go_not_r2_command; and __fish_seen_subcommand_from kv; and not __fish_seen_subcommand_from namespaces namespace ns list ls get set delete del rm trunc truncate' -a 'ls' -d 'Alias for list'
complete -c cf -n '__cf_go_not_r2_command; and __fish_seen_subcommand_from kv; and not __fish_seen_subcommand_from namespaces namespace ns list ls get set delete del rm trunc truncate' -a 'get' -d 'Read a value'
complete -c cf -n '__cf_go_not_r2_command; and __fish_seen_subcommand_from kv; and not __fish_seen_subcommand_from namespaces namespace ns list ls get set delete del rm trunc truncate' -a 'set' -d 'Write a value'
complete -c cf -n '__cf_go_not_r2_command; and __fish_seen_subcommand_from kv; and not __fish_seen_subcommand_from namespaces namespace ns list ls get set delete del rm trunc truncate' -a 'delete' -d 'Delete values'
complete -c cf -n '__cf_go_not_r2_command; and __fish_seen_subcommand_from kv; and not __fish_seen_subcommand_from namespaces namespace ns list ls get set delete del rm trunc truncate' -a 'del' -d 'Alias for delete'
complete -c cf -n '__cf_go_not_r2_command; and __fish_seen_subcommand_from kv; and not __fish_seen_subcommand_from namespaces namespace ns list ls get set delete del rm trunc truncate' -a 'rm' -d 'Alias for delete'
complete -c cf -n '__cf_go_not_r2_command; and __fish_seen_subcommand_from kv; and not __fish_seen_subcommand_from namespaces namespace ns list ls get set delete del rm trunc truncate' -a 'trunc' -d 'Delete every key in a namespace'
complete -c cf -n '__cf_go_not_r2_command; and __fish_seen_subcommand_from kv; and not __fish_seen_subcommand_from namespaces namespace ns list ls get set delete del rm trunc truncate' -a 'truncate' -d 'Alias for trunc'
complete -c cf -n '__cf_go_not_r2_command; and __fish_seen_subcommand_from kv; and __fish_seen_subcommand_from namespaces namespace ns' -a 'list' -d 'List namespaces'
complete -c cf -n '__cf_go_not_r2_command; and __fish_seen_subcommand_from kv; and __fish_seen_subcommand_from namespaces namespace ns' -a 'ls' -d 'Alias for list'
complete -c cf -n '__cf_go_not_r2_command; and __fish_seen_subcommand_from kv' -l account -r -d 'Account ID or name'
complete -c cf -n '__cf_go_not_r2_command; and __fish_seen_subcommand_from kv' -l account-id -r -d 'Account ID or name'
complete -c cf -n '__cf_go_not_r2_command; and __fish_seen_subcommand_from kv; and __fish_seen_subcommand_from set delete del rm trunc truncate' -s n -l dry-run -d 'Preview without mutation'
complete -c cf -n '__cf_go_not_r2_command; and __fish_seen_subcommand_from kv; and __fish_seen_subcommand_from delete del rm trunc truncate' -s y -l yes -d 'Confirm deletion'
complete -c cf -n '__cf_go_not_r2_command; and __fish_seen_subcommand_from kv; and __fish_seen_subcommand_from set' -l ttl -r -a '60 300 600 1800 3600 86400' -d 'Expiration TTL'
complete -c cf -n '__cf_go_not_r2_command; and __fish_seen_subcommand_from kv; and __fish_seen_subcommand_from set' -l expiration -r -d 'Expiration timestamp'
complete -c cf -n '__cf_go_not_r2_command; and __fish_seen_subcommand_from kv; and __fish_seen_subcommand_from set' -l metadata -r -d 'JSON metadata'
complete -c cf -n '__cf_go_not_r2_command; and __fish_seen_subcommand_from kv; and __fish_seen_subcommand_from set' -l file -r -F -d 'Value file'
complete -c cf -n '__cf_go_not_r2_command; and __fish_seen_subcommand_from kv; and __fish_seen_subcommand_from set' -l path -r -F -d 'Value file'
complete -c cf -n '__cf_go_not_r2_command; and __fish_seen_subcommand_from kv; and __fish_seen_subcommand_from set' -l stdin -d 'Read value from stdin'


function __cf_go_not_r2_command
    set -l tokens (commandline -opc)
    test (count $tokens) -lt 2; or not contains -- "$tokens[2]" r2 profile open aig waf zone
end
# Go R2 completion. Base cf definitions have already been loaded;
# completionAsset positionally guards those definitions before this overlay.

function __cf_go_r2_needs_action
    set -l tokens (commandline -opc)
    test (count $tokens) -eq 2; and test "$tokens[2]" = r2
end

function __cf_go_r2_action_is
    set -l tokens (commandline -opc)
    test (count $tokens) -ge 3; or return 1
    test "$tokens[2]" = r2; or return 1
    contains -- (string lower -- "$tokens[3]") $argv
end

function __cf_go_r2_needs_presign_operation
    set -l tokens (commandline -opc)
    test (count $tokens) -eq 3; and test "$tokens[2]" = r2; and test (string lower -- "$tokens[3]") = presign
end

function __cf_go_r2_presign_is
    set -l tokens (commandline -opc)
    test (count $tokens) -ge 4; or return 1
    test "$tokens[2]" = r2; and test (string lower -- "$tokens[3]") = presign; and contains -- (string lower -- "$tokens[4]") $argv
end

complete -c cf -n 'not __fish_seen_subcommand_from access token user auth api request use list lists settings setting dns mail tls account doctor rule redirect cache kv completion help r2 profile open aig waf zone' -a r2 -d 'Work with R2 through its S3-compatible API'

complete -c cf -n __cf_go_r2_needs_action -a buckets -d 'List R2 buckets'
complete -c cf -n __cf_go_r2_needs_action -a bucket -d 'Alias for buckets'
complete -c cf -n __cf_go_r2_needs_action -a list -d 'List objects in a bucket'
complete -c cf -n __cf_go_r2_needs_action -a ls -d 'Alias for list'
complete -c cf -n __cf_go_r2_needs_action -a head -d 'Show object metadata'
complete -c cf -n __cf_go_r2_needs_action -a get -d 'Download an object'
complete -c cf -n __cf_go_r2_needs_action -a put -d 'Upload an object'
complete -c cf -n __cf_go_r2_needs_action -a delete -d 'Delete an object'
complete -c cf -n __cf_go_r2_needs_action -a del -d 'Alias for delete'
complete -c cf -n __cf_go_r2_needs_action -a rm -d 'Alias for delete'
complete -c cf -n __cf_go_r2_needs_action -a presign -d 'Create a presigned S3 URL'
complete -c cf -n __cf_go_r2_needs_action -a help -d 'Show R2 help'
complete -c cf -n __cf_go_r2_needs_action -a=-h -d 'Show R2 help'
complete -c cf -n __cf_go_r2_needs_action -a=--help -d 'Show R2 help'

complete -c cf -n __cf_go_r2_needs_presign_operation -a get -d 'Presign an object download'
complete -c cf -n __cf_go_r2_needs_presign_operation -a put -d 'Presign an object upload'
complete -c cf -n __cf_go_r2_needs_presign_operation -a head -d 'Presign an object metadata request'
complete -c cf -n __cf_go_r2_needs_presign_operation -a delete -d 'Presign an object deletion'

complete -c cf -n '__cf_go_r2_action_is buckets bucket list ls head get put delete del rm' -l account -r -d 'Cloudflare account ID'
complete -c cf -n '__cf_go_r2_action_is buckets bucket list ls head get put delete del rm' -l account-id -r -d 'Cloudflare account ID'
complete -c cf -n '__cf_go_r2_action_is buckets bucket list ls head get put delete del rm' -l jurisdiction -r -a 'default eu fedramp' -d 'R2 jurisdiction'
complete -c cf -n '__cf_go_r2_action_is buckets bucket list ls head get put delete del rm' -l retry -r -a '0 1 2 3 5 10 20' -d 'Retries after the initial request'
complete -c cf -n '__cf_go_r2_action_is buckets bucket list ls head get put delete del rm' -s h -l help -d 'Show R2 help'

complete -c cf -n '__cf_go_r2_action_is buckets bucket list ls head put delete del rm' -l json -d 'Print JSON'

complete -c cf -n '__cf_go_r2_action_is list ls' -l prefix -r -d 'Restrict results to a key prefix'
complete -c cf -n '__cf_go_r2_action_is list ls' -l delimiter -r -d 'Group keys by delimiter'
complete -c cf -n '__cf_go_r2_action_is list ls' -l start-after -r -d 'Start after this key'
complete -c cf -n '__cf_go_r2_action_is list ls' -l limit -r -a '1 10 100 500 1000 10000' -d 'Maximum results'

complete -c cf -n '__cf_go_r2_action_is head get' -l if-match -r -d 'Require this ETag'
complete -c cf -n '__cf_go_r2_action_is head get' -l if-none-match -r -d 'Require a different ETag'

complete -c cf -n '__cf_go_r2_action_is get' -s o -l output -r -F -a '-' -d 'Output file or - for stdout'
complete -c cf -n '__cf_go_r2_action_is get' -l range -r -d 'One byte range'

complete -c cf -n '__cf_go_r2_action_is put' -l file -r -F -d 'Input file'
complete -c cf -n '__cf_go_r2_action_is put' -l path -r -F -d 'Alias for --file'
complete -c cf -n '__cf_go_r2_action_is put' -l stdin -d 'Read the object from stdin'
complete -c cf -n '__cf_go_r2_action_is put' -l content-type -r -d 'Object Content-Type'
complete -c cf -n '__cf_go_r2_action_is put' -l cache-control -r -d 'Object Cache-Control'
complete -c cf -n '__cf_go_r2_action_is put' -l content-disposition -r -d 'Object Content-Disposition'
complete -c cf -n '__cf_go_r2_action_is put' -l content-encoding -r -d 'Object Content-Encoding'
complete -c cf -n '__cf_go_r2_action_is put' -l content-language -r -d 'Object Content-Language'
complete -c cf -n '__cf_go_r2_action_is put' -l metadata -r -d 'Object metadata key=value'
complete -c cf -n '__cf_go_r2_action_is put' -l storage-class -r -a 'standard infrequent-access' -d 'R2 storage class'
complete -c cf -n '__cf_go_r2_action_is put' -l overwrite -d 'Allow replacement of an existing object'
complete -c cf -n '__cf_go_r2_action_is put' -l if-match -r -d 'Replace only this ETag'
complete -c cf -n '__cf_go_r2_action_is put' -s n -l dry-run -d 'Preview without signing or sending'

complete -c cf -n '__cf_go_r2_action_is delete del rm' -s n -l dry-run -d 'Preview without signing or sending'
complete -c cf -n '__cf_go_r2_action_is delete del rm' -s y -l yes -d 'Confirm permanent deletion'

complete -c cf -n '__cf_go_r2_action_is presign' -l account -r -d 'Cloudflare account ID'
complete -c cf -n '__cf_go_r2_action_is presign' -l account-id -r -d 'Cloudflare account ID'
complete -c cf -n '__cf_go_r2_action_is presign' -l jurisdiction -r -a 'default eu fedramp' -d 'R2 jurisdiction'
complete -c cf -n '__cf_go_r2_action_is presign' -l expires -r -a '60 300 900 3600 21600 86400 604800' -d 'Validity in seconds'
complete -c cf -n '__cf_go_r2_action_is presign' -l json -d 'Print JSON'
complete -c cf -n '__cf_go_r2_action_is presign' -s h -l help -d 'Show R2 help'
complete -c cf -n '__cf_go_r2_action_is presign; and __cf_go_r2_presign_is put' -l content-type -r -d 'Required upload Content-Type'
complete -c cf -n '__cf_go_r2_action_is presign; and __cf_go_r2_presign_is put' -l overwrite -d 'Allow replacement of an existing object'
complete -c cf -n '__cf_go_r2_action_is presign; and __cf_go_r2_presign_is put' -l if-match -r -d 'Replace only this ETag'

# Go DNS safety and import options.
complete -c cf -n '__cf_dns_options_position; and __fish_seen_subcommand_from add' -l requested-by -r -d 'Requester as Full Name <email>'
complete -c cf -n '__cf_dns_options_position; and __fish_seen_subcommand_from add' -l rrset -d 'Add a distinct RRset member without prompting'
complete -c cf -n '__cf_dns_options_position; and __fish_seen_subcommand_from add' -l force -d 'Add without prompting; skip duplicates'

function __cf_go_dns_delete_options_position
    set -l tokens (commandline -opc)
    contains -- "$tokens[3]" delete del rm remove; and __cf_dns_options_position $argv
end

function __cf_dns_delete_subdomains_position
    __cf_go_dns_delete_options_position subdomains; or return 1
    not string match -qr '^--(content|priority)(=|$)' -- (commandline -opc)
end

function __cf_dns_typed_delete_position
    __cf_go_dns_delete_options_position; or return 1
    set -l tokens (commandline -opc)
    test (count $tokens) -ge 5; or return 1
    contains -- --include-subdomains $tokens; and return 1
    contains -- (string upper -- "$tokens[5]") $argv; or return 1
    test (count $tokens) -eq 5; or string match -q -- '-*' "$tokens[6]"
end

complete -c cf -n '__cf_dns_delete_subdomains_position' -l include-subdomains -d 'Also delete descendant owner names'
complete -c cf -n '__cf_go_dns_delete_options_position' -l yes -d 'Delete without confirmation'
complete -c cf -n '__cf_dns_typed_delete_position A AAAA CAA CERT CNAME DNSKEY DS HTTPS LOC MX NAPTR NS PTR SMIMEA SRV SSHFP SVCB TLSA TXT URI' -l content -r -d 'Exact record content'
complete -c cf -n '__cf_dns_typed_delete_position MX' -l priority -r -d 'Exact MX priority (0–65535)'

function __cf_go_dns_import_file_position
    set -l tokens (commandline -opc)
    test (count $tokens) -eq 3; and test "$tokens[2]" = dns; and test "$tokens[3]" = import
end

function __cf_go_dns_import_options_position
    set -l tokens (commandline -opc)
    test (count $tokens) -ge 3; and test "$tokens[2]" = dns; and test "$tokens[3]" = import
end

function __cf_go_dns_backup_options_position
	set -l tokens (commandline -opc)
	test (count $tokens) -ge 3; and test "$tokens[2]" = dns; and test "$tokens[3]" = backup
end

function __cf_go_dns_caa_needs_action
    set -l tokens (commandline -opc)
    test (count $tokens) -eq 3; and test "$tokens[2]" = dns; and test "$tokens[3]" = caa
end

function __cf_go_dns_caa_action_is
    set -l tokens (commandline -opc)
    test (count $tokens) -ge 5; and test "$tokens[2]" = dns; and test "$tokens[3]" = caa; and contains -- "$tokens[4]" $argv; or return 1
    contains -- "$tokens[4]" get list ls show; and return 0
    test (count $tokens) -gt 5; or return 1
    if string match -qr '^[0-9]+$' -- "$tokens[6]"
        test (count $tokens) -ge 8
        return
    end
    string match -qr '^--(bundle(=|$)|all$)' -- $tokens[6..-1]
end

function __cf_go_dns_caa_selector
    set -l tokens (commandline -opc)
    test (count $tokens) -ge 5; and test "$tokens[2]" = dns; and test "$tokens[3]" = caa; and contains -- "$tokens[4]" $argv[2..-1]; or return 1
    test (count $tokens) -gt 5; or return 0
    string match -qr '^[0-9]+$' -- "$tokens[6]"; and return 1
    contains -- --all $tokens[6..-1]; and return 1
    test "$argv[1]" = bundle; or not string match -qr '^--bundle(=|$)' -- $tokens[6..-1]
end

function __cf_dns_spf_position
    set -l tokens (commandline -opc)
    test "$tokens[2]" = dns; and test "$tokens[3]" = spf; or return 1
    if test "$argv[1]" = action
        test (count $tokens) -eq 3
    else
        test (count $tokens) -ge 4; and contains -- "$tokens[4]" add remove
    end
end

complete -c cf -n '__cf_dns_spf_position action' -a add -d 'Add an SPF term'
complete -c cf -n '__cf_dns_spf_position action' -a remove -d 'Remove an SPF term'
complete -c cf -n '__cf_dns_spf_position options' -l zone -r -d 'Zone ID or name'
complete -c cf -n '__cf_dns_spf_position options' -l dry-run -d 'Preview DNS changes without writing'

complete -c cf -n '__cf_go_dns_caa_needs_action' -a 'add create' -d 'Add a CAA record'
complete -c cf -n '__cf_go_dns_caa_needs_action' -a 'get list ls show' -d 'List CAA records'
complete -c cf -n '__cf_go_dns_caa_needs_action' -a 'delete del rm remove' -d 'Delete CAA records'
complete -c cf -n '__cf_go_dns_caa_action_is add create' -l zone -r -d 'Zone ID or name'
complete -c cf -n '__cf_go_dns_caa_action_is add create' -l ttl -r -a 'auto 60 120 300 600 1800 3600' -d 'Record TTL'
complete -c cf -n '__cf_go_dns_caa_action_is add create' -l comment -r -d 'Record comment'
complete -c cf -n '__cf_go_dns_caa_action_is add create' -l tag -r -d 'Record metadata tag'
complete -c cf -n '__cf_go_dns_caa_action_is add create' -l tags -r -d 'Comma-separated record metadata tags'
complete -c cf -n '__cf_go_dns_caa_action_is add create' -l requested-by -r -d 'Requester as Full Name <email>'
complete -c cf -n '__cf_go_dns_caa_selector bundle add create delete del rm remove' -l bundle -r -a 'aws digicert google letsencrypt sectigo' -d 'Built-in CAA issuer bundle'
complete -c cf -n '__cf_go_dns_caa_action_is add create delete del rm remove' -l dry-run -d 'Preview DNS changes without writing'
complete -c cf -n '__cf_go_dns_caa_action_is add create; and not __fish_seen_argument -l rrset -l force' -l rrset -d 'Add a distinct RRset member without prompting'
complete -c cf -n '__cf_go_dns_caa_action_is add create; and not __fish_seen_argument -l rrset -l force' -l force -d 'Skip duplicate records'
complete -c cf -n '__cf_go_dns_caa_action_is get list ls show delete del rm remove' -l zone -r -d 'Zone ID or name'
complete -c cf -n '__cf_go_dns_caa_selector all delete del rm remove' -l all -d 'Delete every CAA record at the owner'
complete -c cf -n '__cf_go_dns_caa_action_is delete del rm remove' -l yes -d 'Delete without confirmation'
complete -c cf -n '__cf_go_dns_caa_action_is delete del rm remove' -s f -l force -d 'Delete without confirmation'
complete -c cf -n '__cf_go_dns_import_file_position' -F -d 'Zone file'
complete -c cf -n '__cf_go_dns_import_file_position' -a '-' -d 'Read zone text from stdin'
complete -c cf -n '__cf_go_dns_import_options_position' -l zone -r -d 'Zone ID or name'
complete -c cf -n '__cf_go_dns_import_options_position' -l proxy -d 'Proxy eligible records'
complete -c cf -n '__cf_go_dns_import_options_position' -l no-proxy -d 'Keep records DNS-only'
complete -c cf -n '__cf_go_dns_import_options_position' -l proxied -r -a 'true false' -d 'Proxy eligible records'
complete -c cf -n '__cf_go_dns_import_options_position' -l comment -r -d 'Comment appended to every imported record'
complete -c cf -n '__cf_go_dns_import_options_position' -l requested-by -r -d 'Requester applied to every imported record'
complete -c cf -n '__cf_go_dns_import_options_position' -l tag -r -d 'Metadata tag appended to every imported record'
complete -c cf -n '__cf_go_dns_import_options_position' -l tags -r -d 'Comma-separated metadata tags appended to every imported record'
complete -c cf -n '__cf_go_dns_import_options_position' -l rrset -d 'Add distinct RRset members; fail on conflicts'
complete -c cf -n '__cf_go_dns_import_options_position' -l force -d 'Skip conflicts and continue'
complete -c cf -n '__cf_go_dns_import_options_position' -l replace-rrset -d 'Replace existing RRsets'
complete -c cf -n '__cf_go_dns_import_options_position' -l dry-run -d 'Show the complete plan without writing'
complete -c cf -n '__cf_go_dns_import_options_position' -l yes -d 'Skip the final confirmation'
complete -c cf -n '__cf_go_dns_backup_options_position' -l zone -r -d 'Zone ID or name'
complete -c cf -n '__cf_go_dns_backup_options_position' -l file -r -F -d 'Output file; defaults to <zone-or-host>.zone'
# Go Cloudflare user profile completion. Base cf definitions are
# positionally guarded before this overlay is loaded.

function __cf_go_profile_needs_action
    set -l tokens (commandline -opc)
    test (count $tokens) -eq 2; and test "$tokens[2]" = profile
end

function __cf_go_profile_is
    set -l tokens (commandline -opc)
    test (count $tokens) -ge 2; and test "$tokens[2]" = profile
end

function __cf_go_profile_action_is
    set -l tokens (commandline -opc)
    test (count $tokens) -ge 3; or return 1
    test "$tokens[2]" = profile; and contains -- (string lower -- "$tokens[3]") $argv
end

function __cf_go_profile_set_field_position
    __cf_go_profile_action_is set; or return 1
    not string match -q '*=*' -- (commandline -ct)
end

complete -c cf -n 'not __fish_seen_subcommand_from access token user auth api request use list lists settings setting dns mail tls account doctor rule redirect cache kv completion help r2 profile open aig waf zone' -a profile -d 'View or update the authenticated user profile'

complete -c cf -n __cf_go_profile_needs_action -a get -d 'Show the authenticated user profile'
complete -c cf -n __cf_go_profile_needs_action -a show -d 'Alias for get'
complete -c cf -n __cf_go_profile_needs_action -a set -d 'Update profile fields'

complete -c cf -n __cf_go_profile_set_field_position -f -a 'first_name=' -d 'Given name'
complete -c cf -n __cf_go_profile_set_field_position -f -a 'last_name=' -d 'Family name'
complete -c cf -n __cf_go_profile_set_field_position -f -a 'country=' -d 'Country'
complete -c cf -n __cf_go_profile_set_field_position -f -a 'telephone=' -d 'Telephone number'
complete -c cf -n __cf_go_profile_set_field_position -f -a 'zipcode=' -d 'Postal or ZIP code'

complete -c cf -n __cf_go_profile_is -l json -d 'Print JSON'
complete -c cf -n __cf_go_profile_is -s h -l help -d 'Show profile help'
# Go Cloudflare dashboard completion. Base cf definitions are
# positionally guarded before this overlay is loaded.

function __cf_go_open_zone_position
    set -l tokens (commandline -opc)
    test (count $tokens) -eq 2; and test "$tokens[2]" = open
end

function __cf_go_open_destination_position
    set -l tokens (commandline -opc)
    test (count $tokens) -eq 3; and test "$tokens[2]" = open
end

function __cf_go_open_is
    set -l tokens (commandline -opc)
    test (count $tokens) -ge 2; and test "$tokens[2]" = open
end

complete -c cf -n 'not __fish_seen_subcommand_from access token user auth api request use list lists settings setting dns mail tls account doctor rule redirect cache kv completion help r2 profile open aig waf zone' -a open -d 'Open a zone in the Cloudflare dashboard'

complete -c cf -n '__cf_go_open_zone_position; and set -q CF_ZONE_ID' -a '$CF_ZONE_ID' -d 'Configured default zone'
complete -c cf -n __cf_go_open_destination_position -a dns -d 'Open DNS records'
complete -c cf -n __cf_go_open_is -s h -l help -d 'Show open help'

# AI Gateway management and account billing.
function __cf_go_aig_is
    set -l tokens (commandline -opc)
    test (count $tokens) -ge 2; and test "$tokens[2]" = aig
end
function __cf_go_aig_needs_action
    __cf_go_aig_is; or return 1
    set -l tokens (commandline -opc)
    if test (count $tokens) -eq 2
        test "$argv[1]" = root
    else if test (count $tokens) -eq 3; and test "$tokens[3]" = billing
        test "$argv[1]" = billing
    else
        return 1
    end
end
function __cf_go_aig_action_is
    __cf_go_aig_is; or return 1
    set -l tokens (commandline -opc)
    set -l position 3
    test (count $tokens) -ge 3; or return 1
    if test "$tokens[3]" = billing
        set position 4
    end
    test (count $tokens) -ge $position; and contains -- "$tokens[$position]" $argv
end
function __cf_go_aig_field_position
    __cf_go_aig_action_is create add update set; or return 1
    set -l tokens (commandline -opc)
    test (count $tokens) -ge 4; and not string match -q -- '-*' (commandline -ct)
end
complete -c cf -n 'not __fish_seen_subcommand_from access token user auth api request use list lists settings setting dns mail tls account doctor rule redirect cache kv completion help r2 profile open aig waf zone' -a aig -d 'Manage AI Gateway and billing'
complete -c cf -n '__cf_go_aig_needs_action root' -a 'list ls get show create add update set delete del rm url billing balance credits topup topup-status topup-limits invoices invoice-preview usage auto-topup'
complete -c cf -n '__cf_go_aig_needs_action billing' -a 'balance credits topup topup-status topup-limits invoices invoice-preview usage auto-topup'
complete -c cf -n __cf_go_aig_is -l account -r -a '(__cf_accounts)' -d 'Account ID or name'
complete -c cf -n __cf_go_aig_is -l account-id -r -a '(__cf_accounts)' -d 'Account ID or name'
complete -c cf -n __cf_go_aig_is -l json -d 'Print JSON'
complete -c cf -n __cf_go_aig_is -s h -l help -d 'Show help'
complete -c cf -n '__cf_go_aig_action_is invoices' -l type -r -a 'all auto manual'
complete -c cf -n '__cf_go_aig_action_is usage' -l group -r -a 'day hour'
complete -c cf -n '__cf_go_aig_action_is usage' -l start -r -d 'RFC3339 or Unix milliseconds'
complete -c cf -n '__cf_go_aig_action_is usage' -l end -r -d 'RFC3339 or Unix milliseconds'
complete -c cf -n '__cf_go_aig_action_is list ls' -l search -r
complete -c cf -n '__cf_go_aig_action_is list ls' -l page -r
complete -c cf -n '__cf_go_aig_action_is list ls' -l per-page -r
complete -c cf -n '__cf_go_aig_action_is delete del rm' -l yes -d 'Delete without prompting'
complete -c cf -n '__cf_go_aig_action_is delete del rm' -s f -l force -d 'Delete without prompting'
complete -c cf -n __cf_go_aig_field_position -f -a 'authentication= byok_only= collect_logs= cache_ttl= cache_invalidate_on_update= rate_limiting_interval= rate_limiting_limit= rate_limiting_technique= workers_ai_billing_mode=unified workers_ai_billing_mode=postpaid retry_backoff= retry_delay= retry_max_attempts= log_management= log_management_strategy= logpush= logpush_public_key= store_id= zdr='
complete -c cf -n '__cf_go_aig_field_position; and __cf_go_aig_action_is update set' -f -a 'dlp= guardrails= otel= spend_limits= stripe= log_classification='

# Deploy managed WAF rules across an account, with repeatable rule/exclusion flags.
function __cf_go_waf_is
    set -l tokens (commandline -opc)
    test (count $tokens) -ge 2; and test "$tokens[2]" = waf
end
function __cf_go_waf_needs_managed
    __cf_go_waf_is; or return 1
    set -l tokens (commandline -opc)
    test (count $tokens) -eq 2
end
function __cf_go_waf_needs_action
    __cf_go_waf_is; or return 1
    set -l tokens (commandline -opc)
    test (count $tokens) -eq 3; and test "$tokens[3]" = managed
end
function __cf_go_waf_managed_action_is
    __cf_go_waf_is; or return 1
    set -l tokens (commandline -opc)
    test (count $tokens) -ge 4; and test "$tokens[3]" = managed; and contains -- "$tokens[4]" add get
end
function __cf_go_waf_add_is
    __cf_go_waf_is; or return 1
    set -l tokens (commandline -opc)
    test (count $tokens) -ge 4; and test "$tokens[3]" = managed; and test "$tokens[4]" = add
end
function __cf_go_waf_ruleset_position
    __cf_go_waf_managed_action_is; or return 1
    set -l tokens (commandline -opc)
    set -l skip_value 0
    for token in $tokens[5..-1]
        if test $skip_value -eq 1
            set skip_value 0
            continue
        end
        switch "$token"
            case --account --account-id --rule --exclude
                set skip_value 1
            case '-*'
            case '*'
                return 1
        end
    end
    test $skip_value -eq 0
end
complete -c cf -n 'not __fish_seen_subcommand_from access token user auth api request use list lists settings setting dns mail tls account doctor rule redirect cache kv completion help r2 profile open aig waf zone' -a waf -d 'Manage WAF rules across an account'
complete -c cf -n __cf_go_waf_is -f
complete -c cf -n __cf_go_waf_needs_managed -a managed -d 'Manage zone managed rulesets'
complete -c cf -n __cf_go_waf_needs_action -a add -d 'Deploy or enable managed rules across an account'
complete -c cf -n __cf_go_waf_needs_action -a get -d 'Show zone deployment status across an account'
complete -c cf -n __cf_go_waf_ruleset_position -a 'cloudflare owasp' -d 'Managed ruleset'
complete -c cf -n __cf_go_waf_managed_action_is -l account -r -a '(__cf_accounts)' -d 'Account ID or name'
complete -c cf -n __cf_go_waf_managed_action_is -l account-id -r -a '(__cf_accounts)' -d 'Account ID or name'
complete -c cf -n __cf_go_waf_add_is -l rule -r -d 'Managed rule ID (repeatable)'
complete -c cf -n __cf_go_waf_managed_action_is -l exclude -r -d 'Zone name or ID to omit (repeatable)'
complete -c cf -n __cf_go_waf_add_is -s n -l dry-run -d 'Preview without writes'
complete -c cf -n __cf_go_waf_add_is -s y -l yes -d 'Skip confirmation'
complete -c cf -n __cf_go_waf_managed_action_is -l json -d 'Print structured results'
complete -c cf -n __cf_go_waf_is -s h -l help -d 'Show help'

# Read or change a zone's subscription plan; rate IDs are suggested offline.
function __cf_go_zone_is
    set -l tokens (commandline -opc)
    test (count $tokens) -ge 2; and test "$tokens[2]" = zone; and not contains -- "$tokens[3]" list info status nameservers add
end
function __cf_go_zone_needs
    __cf_go_zone_is; or return 1
    if test "$argv[1]" != writable
        string match -q -- '-*' (commandline -ct); and return 1
    end
    set -l tokens (commandline -opc)
    set -l positionals
    set -l skip_value 0
    set -l after_separator 0
    for token in $tokens[3..-1]
        if test $skip_value -eq 1
            set skip_value 0
            continue
        end
        if test $after_separator -eq 1
            set -a positionals "$token"
            continue
        end
        switch "$token"
            case --
                set after_separator 1
            case --account --account-id
                set skip_value 1
            case '-*'
            case '*'
                set -a positionals "$token"
        end
    end
    test $skip_value -eq 0; or return 1
    if test "$argv[1]" = writable
        if test (count $positionals) -lt 2
            return 0
        end
        test "$positionals[2]" != get
        return $status
    end
    switch (count $positionals)
        case 1
            test "$argv[1]" = action
        case 2
            contains -- "$positionals[2]" get set; and test "$argv[1]" = property
        case 3
            test "$positionals[2]" = set; and contains -- "$positionals[3]" rate plan; and test "$argv[1]" = rate
        case '*'
            return 1
    end
end
complete -c cf -n 'not __fish_seen_subcommand_from access token user auth api request use list lists settings setting dns mail tls account doctor rule redirect cache kv completion help r2 profile open aig waf zone' -a zone -d 'Manage zones and subscription plans'
complete -c cf -n __cf_go_zone_is -f
complete -c cf -n '__cf_go_zone_needs action' -a get -d 'Read a zone property'
complete -c cf -n '__cf_go_zone_needs action' -a set -d 'Change a zone property'
complete -c cf -n '__cf_go_zone_needs property' -a 'rate plan' -d 'Subscription plan'
complete -c cf -n '__cf_go_zone_needs rate' -a 'free lite pro pro_plus business enterprise partners_free partners_pro partners_business partners_enterprise' -d 'Rate plan ID'
complete -c cf -n __cf_go_zone_is -l account -r -a '(__cf_accounts)' -d 'Account ID or name'
complete -c cf -n __cf_go_zone_is -l account-id -r -a '(__cf_accounts)' -d 'Account ID or name'
complete -c cf -n '__cf_go_zone_needs writable' -s n -l dry-run -d 'Preview without writes'
complete -c cf -n '__cf_go_zone_needs writable' -s y -l yes -d 'Skip confirmation'
complete -c cf -n __cf_go_zone_is -l json -d 'Print structured results'
complete -c cf -n __cf_go_zone_is -s h -l help -d 'Show help'

complete -c cf -n 'not __fish_seen_subcommand_from access token user auth api request use list lists settings setting dns mail tls account doctor rule redirect cache kv completion help r2 profile open aig waf zone' -a user -d 'Manage account members and permissions'

function __cf_user_action_position
    set -l tokens (commandline -opc)
    test (count $tokens) -eq 2; and test "$tokens[2]" = user
end
function __cf_user_action_is
    set -l tokens (commandline -opc)
    test (count $tokens) -ge 3; and test "$tokens[2]" = user; and contains -- "$tokens[3]" $argv
end
function __cf_user_permission_action_position
    set -l tokens (commandline -opc)
    test (count $tokens) -eq 3; and test "$tokens[2]" = user; and test "$tokens[3]" = permissions
end
function __cf_user_permission_action_is
    set -l tokens (commandline -opc)
    test (count $tokens) -ge 4; and test "$tokens[2]" = user; and test "$tokens[3]" = permissions; and contains -- "$tokens[4]" $argv
end
function __cf_user_command_position
    __cf_user_action_is list get compare create copy-permissions; or __cf_user_permission_action_is list get add
end
function __cf_user_write_position
    __cf_user_action_is create copy-permissions; or __cf_user_permission_action_is add
end
complete -c cf -n __cf_user_action_position -a list -d 'List account members'
complete -c cf -n __cf_user_action_position -a get -d 'Inspect member policies and groups'
complete -c cf -n __cf_user_action_position -a compare -d 'Compare assigned policies and groups'
complete -c cf -n __cf_user_action_position -a create -d 'Create an account member with copied access'
complete -c cf -n __cf_user_action_position -a copy-permissions -d 'Copy policies and groups to an existing member'
complete -c cf -n __cf_user_action_position -a permissions -d 'Inspect or assign permissions'
complete -c cf -n __cf_user_permission_action_position -a list -d 'Search the permission catalog'
complete -c cf -n __cf_user_permission_action_position -a get -d 'Inspect a permission and its scopes'
complete -c cf -n __cf_user_permission_action_position -a add -d 'Add scoped permissions to a member'
complete -c cf -n '__cf_user_action_is create' -l copy-permissions -r -d 'Source member email'
complete -c cf -n '__cf_user_action_is create' -l skip-email -d 'Add immediately (Enterprise)'
complete -c cf -n '__cf_user_action_is copy-permissions' -l replace -d 'Match source policies and groups'
complete -c cf -n '__cf_user_permission_action_is add' -l permission -r -d 'Permission name or ID (repeatable)'
complete -c cf -n '__cf_user_permission_action_is add' -l scope -r -a account -d 'Account scope'
complete -c cf -n '__cf_user_permission_action_is add' -l zone -r -d 'Zone name or ID (repeatable)'
complete -c cf -n '__cf_user_permission_action_is add' -l resource-group -r -d 'Resource group ID (repeatable)'
complete -c cf -n __cf_user_command_position -l account -r -a '(__cf_accounts)' -d 'Account ID or name'
complete -c cf -n __cf_user_command_position -l account-id -r -a '(__cf_accounts)' -d 'Account ID or name'
complete -c cf -n __cf_user_command_position -l json -d 'Print structured results'
complete -c cf -n __cf_user_write_position -s n -l dry-run -d 'Preview permission and group changes'
complete -c cf -n '__cf_user_action_position; or __cf_user_permission_action_position; or __cf_user_command_position' -s h -l help -d 'Show help'

function __cf_token_action_position
    set -l tokens (commandline -opc)
    test (count $tokens) -eq 2; and test "$tokens[2]" = token
end
function __cf_token_action_is
    set -l tokens (commandline -opc)
    test (count $tokens) -ge 3; and test "$tokens[2]" = token; and contains -- "$tokens[3]" $argv
end
function __cf_token_permission_action_position
    set -l tokens (commandline -opc)
    test (count $tokens) -eq 3; and test "$tokens[2]" = token; and test "$tokens[3]" = permissions
end
function __cf_token_permission_action_is
    set -l tokens (commandline -opc)
    test (count $tokens) -ge 4; and test "$tokens[2]" = token; and test "$tokens[3]" = permissions; and contains -- "$tokens[4]" $argv
end
function __cf_token_command_position
    __cf_token_action_is list get create revoke rotate verify; or __cf_token_permission_action_is list get
end
complete -c cf -n __cf_token_action_position -a list -d 'List account API tokens'
complete -c cf -n __cf_token_action_position -a get -d 'Inspect an account API token'
complete -c cf -n __cf_token_action_position -a create -d 'Create an account API token'
complete -c cf -n __cf_token_action_position -a revoke -d 'Revoke an account API token'
complete -c cf -n __cf_token_action_position -a rotate -d 'Rotate an account API token secret'
complete -c cf -n __cf_token_action_position -a verify -d 'Verify an account API token'
complete -c cf -n __cf_token_action_position -a permissions -d 'Inspect account-token permissions'
complete -c cf -n __cf_token_permission_action_position -a list -d 'Search the account-token permission catalog'
complete -c cf -n __cf_token_permission_action_position -a get -d 'Inspect a permission and its scopes'
complete -c cf -n '__cf_token_action_is create' -l permission -r -d 'Account-token permission name or ID (repeatable)'
complete -c cf -n '__cf_token_action_is create' -l scope -r -a account -d 'All applicable resources in the account'
complete -c cf -n '__cf_token_action_is create' -l resources-file -r -F -d 'Explicit resources JSON file'
complete -c cf -n '__cf_token_action_is create' -l expires -r -d 'Expiry time (RFC3339)'
complete -c cf -n '__cf_token_action_is create' -l not-before -r -d 'Activation time (RFC3339)'
complete -c cf -n '__cf_token_action_is create rotate' -l secret-file -r -F -d 'Save the secret to a new file'
complete -c cf -n '__cf_token_action_is create revoke rotate' -s n -l dry-run -d 'Preview without writes'
complete -c cf -n '__cf_token_action_is list' -l include-expired -d 'Include expired tokens'
complete -c cf -n '__cf_token_action_is verify' -l token-file -r -F -d 'Verify a token read from a file'
complete -c cf -n __cf_token_command_position -l account -r -a '(__cf_accounts)' -d 'Account ID or name'
complete -c cf -n __cf_token_command_position -l account-id -r -a '(__cf_accounts)' -d 'Account ID or name'
complete -c cf -n __cf_token_command_position -l json -d 'Print structured results'
complete -c cf -n __cf_token_command_position -s h -l help -d 'Show help'

complete -c cf -n 'not __fish_seen_subcommand_from access token user auth api request use list lists settings setting dns mail tls account doctor rule redirect cache kv completion help r2 profile open aig waf zone' -a token -d 'Manage account API tokens'

# Access application definitions and lifecycle.
function __cf_access_action_position
    set -l tokens (commandline -opc)
    test (count $tokens) -eq 2; and test "$tokens[2]" = access
end
function __cf_access_action_is
    set -l tokens (commandline -opc)
    test (count $tokens) -ge 3; and test "$tokens[2]" = access; and contains -- "$tokens[3]" $argv
end
function __cf_access_command_position
    __cf_access_action_is add create wizard list ls get show set update delete del rm remove
end
complete -c cf -n __cf_access_action_position -a 'add create' -d 'Create an Access application'
complete -c cf -n __cf_access_action_position -a wizard -d 'Create an Access application interactively'
complete -c cf -n __cf_access_action_position -a 'list ls' -d 'List Access applications'
complete -c cf -n __cf_access_action_position -a 'get show' -d 'Inspect an Access application'
complete -c cf -n __cf_access_action_position -a 'set update' -d 'Replace an Access application'
complete -c cf -n __cf_access_action_position -a 'delete del rm remove' -d 'Delete an Access application'
complete -c cf -n '__cf_access_action_is add create set update' -l file -r -F -a '-' -d 'Application JSON file, or - for stdin'
complete -c cf -n '__cf_access_action_is add create set update' -l name -r -d 'Application name'
complete -c cf -n '__cf_access_action_is add create set update' -l hostname -r -d 'Public hostname (repeatable)'
complete -c cf -n '__cf_access_action_is add create set update' -l host -r -d 'Alias for --hostname'
complete -c cf -n '__cf_access_action_is add create set update' -l allow-email -r -d 'Allowed email address (repeatable)'
complete -c cf -n '__cf_access_action_is add create set update' -l policy-name -r -d 'Allow policy name'
complete -c cf -n '__cf_access_action_is add create set update' -l session-duration -r -d 'Application session duration'
complete -c cf -n '__cf_access_action_is add create set update wizard delete del rm remove' -s n -l dry-run -d 'Preview requests without changes'
complete -c cf -n '__cf_access_action_is delete del rm remove' -s y -l yes -d 'Skip deletion confirmation'
complete -c cf -n __cf_access_command_position -l account -r -a '(__cf_accounts)' -d 'Account ID or name'
complete -c cf -n __cf_access_command_position -l account-id -r -a '(__cf_accounts)' -d 'Account ID or name'
complete -c cf -n __cf_access_command_position -l json -d 'Print structured results'
complete -c cf -n '__cf_access_action_position; or __cf_access_command_position' -s h -l help -d 'Show Access help'

complete -c cf -n 'not __fish_seen_subcommand_from access token user auth api request use list lists settings setting dns mail tls account doctor rule redirect cache kv completion help r2 profile open aig waf zone' -a access -d 'Manage Cloudflare Access applications'
