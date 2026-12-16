#!/usr/bin/env bats

setup() {
    source lib/interactive_params.sh
    source lib/deployment_transaction.sh
    BACKUP="$BATS_TEST_TMPDIR/snapshot"
    SAVED_DNS=0 FT_DNS_CANDIDATE=1
}

@test "each deployment action accepts the full word yes in any case" {
    for action in reinstall recover retry restore; do
        for reply in yes yeS yEs yES Yes YeS YEs YES; do
            confirm_deployment "$action" <<< "$reply"
        done
    done
}

@test "a typo or a single y asks again before explicit approval" {
    run confirm_deployment reinstall <<< $'y\nyesterday\nyes!'
    [ "$status" -ne 0 ]
}

@test "deployment confirmation retries without consuming the next step" {
    {
        confirm_deployment reinstall
        read -r next
        [ "$next" = next ]
    } <<< $'yse\nYeS\nnext'
}

@test "decline, Enter and closed input never confirm a deployment" {
    for reply in n N no nO No NO ''; do
        run confirm_deployment restore <<< "$reply"$'\nYES'
        [ "$status" -ne 0 ]
    done
    run confirm_deployment retry </dev/null
    [ "$status" -ne 0 ]
    run confirm_deployment recover < <(printf yes)
    [ "$status" -ne 0 ]
}

@test "service options retry typos and preserve the selected proxy and secure defaults" {
    select_service_mode <<< $'2\n\nmaybe\nyEs\n\nnO'
    [ "$FT_HTTPS_PROXY_PORT:$FT_SOCKS_TLS_PORT:$FT_HTTP_PLAIN_PORT" = '443:1080:' ]
    select_service_mode <<< $'2\n\n\n\n'
    [ "$FT_SOCKS_TLS_PORT:$FT_HTTP_PLAIN_PORT" = ':' ]
}

@test "mistyped service numbers keep the wizard on the service selection" {
    select_service_mode <<< $'oops\n4\n2\n\nNo\nN'
    [ "$FT_SERVICE_MODE:$FT_HTTPS_PROXY_PORT" = 'proxy:443' ]
    run select_service_mode < <(printf 'oops\n')
    [ "$status" -ne 0 ]
}

@test "non-default proxy choices and an invalid answer require the operator's next reply" {
    select_service_mode <<< $'2\n\ny\n\nyes!\nYeS\n\n\n'
    [ "$FT_SOCKS_TLS_PORT:$FT_HTTP_PLAIN_PORT:$FT_SOCKS_PLAIN_PORT" = '1080:8119:1081' ]
    run select_service_mode < <(printf '2\n\nNo\nyesterday\n')
    [ "$status" -ne 0 ]
}

@test "subnet proposals accept mixed-case yes for the default and the next free network" {
    scan_docker_networks() { :; }
    select_docker_subnet <<< $'YEs\n172.31.0.0/16'
    [ "$DOCKER_SUBNET" = 172.20.0.0/16 ]
    scan_docker_networks() { echo 'used: 172.20.0.0/16'; }
    select_docker_subnet <<< $'YeS\n172.31.0.0/16'
    [ "$DOCKER_SUBNET" = 172.21.0.0/16 ]
}

@test "domain retry accepts mixed-case yes without lowercasing the operator's data" {
    get_server_public_ip() { echo 192.0.2.1; }
    dig() { if [[ $2 == proxy.example ]]; then echo 192.0.2.1; fi; }
    prompt_domain_email <<< $'missing.example\nyEs\nproxy.example\nOps@example.org'
    [ "$DOMAIN:$EMAIL" = proxy.example:Ops@example.org ]
}

@test "declining a DNS mismatch asks for the domain again" {
    get_server_public_ip() { echo 192.0.2.1; }
    dig() { echo 192.0.2.2; }
    prompt_domain_email <<< $'first.example\nnO\nsecond.example\nyes!\nYeS\nOps@example.org'
    [ "$DOMAIN:$EMAIL" = second.example:Ops@example.org ]
}

@test "the fresh summary only accepts whole answers or the explicit Enter default" {
    select_service_mode <<< $'1\n'
    run confirm_parameters <<< $'yesterday\nNo'
    [ "$status" -ne 0 ]
    run confirm_parameters </dev/null
    [ "$status" -ne 0 ]
    confirm_parameters <<< $'not-sure\nyEs'
    confirm_parameters <<< ''
}
