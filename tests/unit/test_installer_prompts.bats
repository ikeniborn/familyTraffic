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
    dig() { if [[ ${5:-} == AAAA ]]; then echo "status: NOERROR,"; elif [[ $2 == proxy.example ]]; then echo 192.0.2.1; fi; }
    prompt_domain_email <<< $'missing.example\nyEs\nproxy.example\nOps@example.org'
    [ "$DOMAIN:$EMAIL" = proxy.example:Ops@example.org ]
}

@test "declining a DNS mismatch asks for the domain again" {
    get_server_public_ip() { echo 192.0.2.1; }
    dig() { if [[ ${5:-} == AAAA ]]; then echo "status: NOERROR,"; else echo 192.0.2.2; fi; }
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

# Exercise the real menus and saved settings reader. Stop before taking a host lock.
saved_dialog() {
    local root=$BATS_TEST_TMPDIR/node
    mkdir -p "$root/config/nginx" "$root/data"
    touch "$root/docker-compose.yml" "$root/config/xray_config.json" "$root/config/nginx/nginx.conf" "$root/data/users.json"
    cat >"$root/.env" <<EOF
DOMAIN=proxy.example
FT_SERVICE_MODE=${2:-proxy}
FT_VLESS_PUBLIC_PORT=${3:-}
FT_HTTPS_PROXY_PORT=${4-443}
FT_SOCKS_TLS_PORT=${5:-}
FT_HTTP_PLAIN_PORT=${6:-}
FT_SOCKS_PLAIN_PORT=${7:-}
FT_MANAGED_DNS=${8:-0}
EOF
    python3 -B lib/managed_dns.py render >"$root/unbound.conf"
    chmod 644 "$root/unbound.conf"
    sed '$d; /^SCRIPT_DIR=/c\SCRIPT_DIR="$PWD"' install.sh >"$BATS_TEST_TMPDIR/entry.sh"
    SHELL=/bin/bash script -qec '
        source "$BATS_TEST_TMPDIR/entry.sh"
        trap - EXIT
        source lib/reinstall.sh
        choice=$(choose_operation existing)
        source_libraries
        source lib/deployment_transaction.sh
        DNS_CONFIG="$BATS_TEST_TMPDIR/node/unbound.conf"
        ss() { :; }
        current_ssh_connection() { :; }
        lock_deployment() { echo "reached lock"; return 1; }
        run_deployment "$choice" "$BATS_TEST_TMPDIR/node"
    ' /dev/null <<<"$1"
}

@test "reinstall uses the fresh HTTPS field and a single readable review before cancellation" {
    run saved_dialog $'2\n\n\n'
    [ "$status" -eq 0 ]
    [[ "$output" == *'HTTPS port [443]: '*"CONFIGURATION SUMMARY"*'HTTPS: proxy.example:443'* ]]
    [[ "$output" == *'encrypted DNS'*'TCP/UDP 53'*'Docker'*'plaintext DNS'* ]]
    [[ "$output" == *'Backup: /var/backups/familytraffic/'*'Type yes'*'Enter to cancel: '*'Operation cancelled'* ]]
    [[ "$output" != *FT_* && "$output" != *'reached lock'* && "$output" != *'SOCKS5'* ]]
    [[ "$output" != *'library modules'* && "$output" != *'Configuration confirmed'* ]]
    [ "$(grep -c 'proxy.example:443' <<<"$output")" -eq 1 ]
}

@test "a replacement port shows the change and a mistyped confirmation keeps that choice" {
    run saved_dialog $'2\n9443\n\ny\nyEs'
    [ "$status" -eq 1 ]
    [[ "$output" == *'HTTPS: proxy.example:9443 (was 443)'*'full word'*'Configuration confirmed'*'reached lock'* ]]
    [ "$(grep -c 'CONFIGURATION SUMMARY' <<<"$output")" -eq 1 ]
    [[ "$output" != *FT_* ]]
}

@test "reinstall identifies every enabled service and distinguishes existing managed DNS" {
    run saved_dialog $'2\n\n\n\n\n\n\nno' both 8440 8118 1080 8119 1081 1
    [ "$status" -eq 0 ]
    [[ "$output" == *'VLESS port [8440]'*'HTTPS port [8118]'*'SOCKS5 over TLS port [1080]'* ]]
    [[ "$output" == *'Plaintext HTTP port [8119]'*'Plaintext SOCKS5 port [1081]'* ]]
    [[ "$output" == *'VPN and proxy'*'HTTPS: proxy.example:8118'*'Keep'*'encrypted DNS'* ]]
    [[ "$output" != *FT_* && "$output" != *'plaintext DNS'* && "$output" != *'reached lock'* ]]
}

@test "recover uses the same review without asking for ports or promising DNS changes" {
    run saved_dialog $'1\nno'
    [ "$status" -eq 0 ]
    [[ "$output" == *'CONFIGURATION SUMMARY'*'HTTPS: proxy.example:443'*'DNS: Unchanged'*'Recover'* ]]
    [[ "$output" != *'port ['* && "$output" != *'encrypted DNS'* && "$output" != *'reached lock'* ]]
}

@test "VPN-only reinstall keeps the host DNS and omits unrelated fresh fields" {
    run saved_dialog $'2\n\nno' vpn 443 ''
    [ "$status" -eq 0 ]
    [[ "$output" == *'VLESS port [443]'*'VLESS: 443'*'DNS: Unchanged'* ]]
    [[ "$output" != *'HTTPS'* && "$output" != *'Docker subnet'* && "$output" != *'SSH ('* ]]
}

@test "the shared review keeps fresh-only settings and the default acceptance" {
    select_service_mode <<< $'3\n\n\ny\n\nno'
    DOMAIN=proxy.example REALITY_DEST=site.example DOCKER_SUBNET=172.20.0.0/16
    run confirm_parameters <<< ''
    [ "$status" -eq 0 ]
    [[ "$output" == *'CONFIGURATION SUMMARY'*'VPN and proxy'*'VLESS: 443 (Reality destination site.example)'* ]]
    [[ "$output" == *'HTTPS: proxy.example:8118'*'SOCKS5 over TLS: 1080'*'Docker subnet: 172.20.0.0/16'*'Configuration confirmed'* ]]
    [[ "$output" != *'Backup:'* ]]
}

@test "a mistyped port can be corrected in place without losing the saved default" {
    run saved_dialog $'2\n65536\nabc\n\n\nno'
    [ "$status" -eq 0 ]
    [[ "$output" == *'65535'*'HTTPS port [443]'*'HTTPS: proxy.example:443'*'Operation cancelled'* ]]
    [[ "$output" != *'reached lock'* ]]
}

@test "verified output shows the actual endpoint, DNS and backup without internal names" {
    DEPLOY_ROOT=$BATS_TEST_TMPDIR/node
    mkdir -p "$DEPLOY_ROOT" "$BACKUP"
    echo FT_MANAGED_DNS=0 > "$DEPLOY_ROOT/.env"
    mkdir "$BACKUP/stage"
    DNS_CONFIG=$DEPLOY_ROOT/unbound.conf
    python3 -B lib/managed_dns.py render > "$DNS_CONFIG"
    cp "$DNS_CONFIG" "$BACKUP/stage/unbound.conf"
    (cd "$BACKUP" && sha256sum stage/unbound.conf >inventory.sha256)
    touch "$DEPLOY_ROOT/.reinstall-pending"
    select_service_mode <<< $'2\n9443\nno\nno'
    DOMAIN=proxy.example
    # Keep the checkpoint in the fixture. The command-line entry point requires a system backup.
    phase() { python3 -c 'from lib.deployment_snapshot import checkpoint; from pathlib import Path; import sys; checkpoint(Path(sys.argv[1]), sys.argv[2])' "$BACKUP" "$1"; }
    run commit_generation
    [ "$status" -eq 0 ]
    [[ "$output" == *'Deployment verified'*'HTTPS: proxy.example:9443'*'DNS: Encrypted'*"Backup: $BACKUP"* ]]
    [[ "$output" != *FT_* ]]
    grep -Fxq 'FT_MANAGED_DNS=1' "$DEPLOY_ROOT/.env"
    grep -Fxq "FT_DNS_CONFIG_SHA256=$(sha256sum "$DNS_CONFIG" | cut -d' ' -f1)" "$DEPLOY_ROOT/.env"
    [ ! -e "$DEPLOY_ROOT/.reinstall-pending" ]
}

@test "custom DNS for all domains shows the whole-server scope and never asks for sites" {
    run saved_dialog $'2\n\n2\n192.0.2.2\nYeS\nresolver.example\n\nno'
    [ "$status" -eq 0 ]
    [[ "$output" == *'DNS Configuration'*'1) Automatic'*'2) Custom DNS servers'*'Domain routing'*'1) All domains'*'2) Selected domains'* ]]
    [[ "$output" != *'Smart DNS'* ]]
    [[ "$output" == *'Backup DNS server IP'*'DNS provider: Custom DNS servers'*'No backup DNS server'*'receives all external DNS queries'*'Operation cancelled'* ]]
    [[ "$output" != *'Domains and their subdomains'* && "$output" != *'reached lock'* && "$output" != *FT_* ]]
}

@test "custom DNS for selected domains retries invalid fields in place and summarizes the split" {
    run saved_dialog $'2\n\n3\n2\nlocalhost\n192.0.2.2\n192.0.2.8\n1.2.3.4\ndns.example\nbackup.example\n4\n2\n*.example\nShop.Example, app.example\nyeS'
    [ "$status" -eq 1 ]
    [[ "$output" == *'Choose 1 or 2'*'numeric IPv4'*'DNS name'*'Choose 1 or 2'*'wildcard'* ]]
    [[ "$output" == *'192.0.2.2 (dns.example)'*'192.0.2.8 (backup.example)'*'shop.example, app.example'*'Other domains'*'reached lock'* ]]
}

@test "custom DNS retries empty, ambiguous and duplicate backup choices before asking for TLS names" {
    run saved_dialog $'2\n\n2\n2001:db8::1\n\ny\n2001:0db8::1\n192.0.2.8\none.example\ntwo.example\n\nno'
    [ "$status" -eq 0 ]
    [ "$(grep -o 'Backup DNS server IP' <<<"$output" | wc -l)" -eq 4 ]
    [[ "$output" == *'different IP'*'2001:db8::1 (one.example)'*'192.0.2.8 (two.example)'* ]]
    [[ "$output" != *'No backup DNS server'* && "$output" != *'reached lock'* ]]
}

@test "closing the input cannot confirm a single resolver" {
    run dns_tool select < <(printf '2\n192.0.2.2\n')
    [ "$status" -ne 0 ]
    [[ "$output" == *'Backup DNS server IP'*'DNS selection cancelled'* ]]
}

@test "custom DNS accepts several authenticated endpoints" {
    run saved_dialog $'2\n\n2\n192.0.2.2, 2001:db8::1\none.example\ntwo.example\n\nno'
    [ "$status" -eq 0 ]
    [[ "$output" == *'DNS provider: Custom DNS servers'*'192.0.2.2 (one.example)'*'2001:db8::1 (two.example)'* ]]
    [[ "$output" != *'Backup DNS server IP'* && "$output" == *'Domain routing'* && "$output" != *'reached lock'* ]]
}

@test "fresh proxy and combined setup ask once and do not show loopback as a provider" {
    for mode in proxy both; do
        run env FT_SERVICE_MODE="$mode" FT_DNS_CANDIDATE=1 SHELL=/bin/bash script -qec '
            source lib/interactive_params.sh
            FT_VLESS_PUBLIC_PORT=443 FT_HTTPS_PROXY_PORT=8118 FT_SOCKS_TLS_PORT="" FT_HTTP_PLAIN_PORT="" FT_SOCKS_PLAIN_PORT=""
            select_destination_site() { detect_optimal_dns site.example; prompt_dns_selection; }
            select_docker_subnet() { DOCKER_SUBNET=172.20.0.0/16; }
            prompt_ssh_source() { SSH_ALLOW_FROM=""; }
            prompt_fail2ban_allowlist() { :; }
            collect_parameters
        ' /dev/null <<< $'2\n192.0.2.2\nyes\nresolver.example\n\n'
        [ "$status" -eq 0 ]
        [[ "$output" == *'DNS Configuration'*'CONFIGURATION SUMMARY'*'DNS provider: Custom DNS servers'*'Configuration confirmed'* ]]
        [[ "$output" != *'127.0.0.1'* && "$output" != *'Tertiary:'* ]]
        [ "$(grep -c 'Choose DNS' <<<"$output")" -eq 1 ]
    done
}

@test "unattended fresh input keeps Automatic without consuming a confirmation" {
    {
        prompt_managed_dns
        read -r answer
        [ "$answer" = no ]
    } <<< no
    [[ $(dns_tool summary <<<"$DNS_SELECTION") == *'Automatic'* ]]
}

@test "domain routing with a shared pool address repeats without collecting sites" {
    for servers in $'1.1.1.1\nYES\ncloudflare-dns.com' $'192.0.2.2\n1.1.1.1\nresolver.example\ncloudflare-dns.com'; do
        run saved_dialog $'2\n\n2\n'"$servers"$'\n2\n1\nno'
        [ "$status" -eq 0 ]
        [[ "$output" == *'separate DNS address'*'DNS provider: Automatic'*'Operation cancelled'* ]]
        [[ "$output" != *'Domains and their subdomains'* && "$output" != *'reached lock'* ]]
    done
}

@test "proxy setup rejects AAAA even with a matching A record and allows a different domain" {
    get_server_public_ip() { echo 192.0.2.1; }
    dig() {
        if [[ $3 == A ]]; then
            echo 192.0.2.1
        else
            echo ';; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 1'
            if [[ $3 == dual.example ]]; then
                echo 'dual.example. 60 IN AAAA 2001:db8::1'
            fi
        fi
    }
    prompt_domain_email <<< $'dual.example\nyes\npublic.example\nOps@example.org'
    [ "$DOMAIN" = public.example ]
}

@test "AAAA validation distinguishes an empty answer from a resolver failure" {
    dig() { echo ';; ->>HEADER<<- opcode: QUERY, status: SERVFAIL, id: 2'; }
    run check_proxy_aaaa public.example
    [ "$status" -eq 1 ]
    [[ "$output" == *AAAA* ]]
    dig() { return 9; }
    run check_proxy_aaaa public.example
    [ "$status" -eq 1 ]
    dig() { echo ';; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 3'; }
    check_proxy_aaaa public.example
}
