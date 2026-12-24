#!/usr/bin/env bats

setup() {
    VLESS_HOME="$BATS_TEST_TMPDIR"
    source lib/mtproxy_manager.sh
    mkdir -p "$MTPROXY_CONFIG_DIR"
    echo 'SERVER_IP=192.0.2.9' > "$VLESS_HOME/.env"
    echo '{"secrets":[{"type":"ee","secret":"ee012345"}]}' > "$MTPROXY_SECRETS_JSON"
    fixture_ips=$'1: eth0 inet 10.1.1.2/24 scope global eth0\n2: docker0 inet 172.17.0.1/16 scope global docker0'
    fixture_routes='default via 10.1.1.1 dev eth0'
    ip() {
        case "$*" in
            '-o -4 addr show up scope global') echo "$fixture_ips" ;;
            '-4 route show default') echo "$fixture_routes" ;;
            *) return 1 ;;
        esac
    }
    trace="$VLESS_HOME/trace"
    ufw() {
        if [[ $1 == status ]]; then printf 'Status: active\n%s\n' "${rules:-}"
        else echo "$*" >>"$trace"; fi
    }
}

@test "MTProxy behind NAT listens on the default interface and advertises the public address" {
    generate_mtg_toml example.test
    grep -Fxq 'bind-to = "10.1.1.2:2053"' "$MTG_CONFIG_FILE"
    grep -Fxq 'prefer-ip = "prefer-ipv4"' "$MTG_CONFIG_FILE"
    [ "$(get_server_ip)" = 192.0.2.9 ]
}

@test "a locally assigned public IPv4 takes precedence over multiple possible addresses" {
    fixture_ips+=$'\n1: eth0 inet 192.0.2.9/24 scope global eth0'
    generate_mtg_toml example.test
    grep -Fxq 'bind-to = "192.0.2.9:2053"' "$MTG_CONFIG_FILE"
}

@test "ambiguous and missing local IPv4 stop before replacing mtg.toml" {
    echo 'bind-to = "0.0.0.0:2053"' > "$MTG_CONFIG_FILE"
    fixture_ips+=$'\n1: eth0 inet 10.1.1.3/24 scope global eth0'
    run generate_mtg_toml example.test
    [ "$status" -ne 0 ]
    fixture_ips=''
    run generate_mtg_toml example.test
    [ "$status" -ne 0 ]
    [ ! -e "$MTG_CONFIG_FILE.bak" ]
    grep -Fxq 'bind-to = "0.0.0.0:2053"' "$MTG_CONFIG_FILE"
}

@test "reinstall changes the staged wildcard, keeps managed DNS and leaves the original intact" {
    source lib/reinstall_endpoints.sh
    stage="$VLESS_HOME/stage"
    mkdir -p "$stage/config/nginx"
    cp "$VLESS_HOME/.env" "$stage/"
    printf 'bind-to = "0.0.0.0:2053"\n[network]\ndns = "udp://8.8.8.8"\n' > "$MTG_CONFIG_FILE"
    printf '[stats.prometheus]\nbind-to = "0.0.0.0:3129"\n' >> "$MTG_CONFIG_FILE"
    printf '    listen 4443 ssl;\n' > "$stage/config/nginx/nginx.conf"
    echo '{}' > "$stage/config/xray_config.json"
    source lib/managed_compose.sh
    stage_dns_consumers "$VLESS_HOME" "$stage"
    stage_mtg_ipv4 "$VLESS_HOME" "$stage"
    grep -Fxq 'bind-to = "10.1.1.2:2053"' "$stage/mtg.toml"
    grep -Fxq 'bind-to = "0.0.0.0:3129"' "$stage/mtg.toml"
    grep -Fq 'udp://127.0.0.1' "$stage/mtg.toml"
    grep -Fq 'listen 127.0.0.1:4443 ssl;' "$stage/config/nginx/nginx.conf"
    grep -Fq '0.0.0.0:2053' "$MTG_CONFIG_FILE"
    grep -Fq 'udp://8.8.8.8' "$MTG_CONFIG_FILE"
}

@test "MTProxy only adds an IPv4 rule and never removes an operator grant" {
    rules=$'12053/tcp ALLOW Anywhere\n2053/tcp (v6) ALLOW Anywhere (v6)'
    run mtg_ufw_allow verify
    [ "$status" -ne 0 ]
    mtg_ufw_allow check
    [ ! -e "$trace" ]
    mtg_ufw_allow
    grep -Fxq 'allow proto tcp from 0.0.0.0/0 to any port 2053 comment MTProxy Fake TLS (mtg v2)' "$trace"
    : > "$trace"
    rules='2053/tcp ALLOW Anywhere # operator'
    mtg_ufw_allow
    mtg_ufw_deny
    [ ! -s "$trace" ]
    for rules in '2053/tcp ALLOW 192.0.2.1' '2053/tcp DENY Anywhere' '2050:2059/tcp LIMIT Anywhere'; do
        run mtg_ufw_allow
        [ "$status" -ne 0 ]
    done
    [ ! -s "$trace" ]
}

@test "MTProxy rejects wildcard starts and verifies both socket families after restart" {
    docker() { echo "$*" >>"$trace"; }
    echo 'bind-to = "0.0.0.0:2053"' > "$MTG_CONFIG_FILE"
    run mtg_supervisord_start
    [ "$status" -ne 0 ]
    [ ! -e "$trace" ]
    generate_mtg_toml example.test
    ss() {
        if [[ $1 == -4 ]]; then echo "LISTEN 0 128 $actual:2053 0.0.0.0:*"
        elif [[ $1 == -6 ]]; then echo "$other"; else return 1; fi
    }
    actual=10.1.1.2 other=''
    mtg_supervisord_restart
    other='LISTEN 0 128 [::]:2053 [::]:*'
    run mtg_supervisord_restart
    [ "$status" -ne 0 ]
    actual=0.0.0.0 other=''
    run mtg_supervisord_restart
    [ "$status" -ne 0 ]
}

@test "reinstall preserves a specific address and rejects unrecognized bindings" {
    source lib/reinstall_endpoints.sh
    stage="$VLESS_HOME/stage"
    mkdir -p "$stage/config/nginx"
    touch "$stage/config/nginx/nginx.conf"
    echo 'bind-to = "10.1.1.3:2053"' > "$MTG_CONFIG_FILE"
    stage_mtg_ipv4 "$VLESS_HOME" "$stage"
    cmp "$MTG_CONFIG_FILE" "$stage/mtg.toml"
    rm "$stage/mtg.toml"
    echo 'bind-to = "[::]:2053"' > "$MTG_CONFIG_FILE"
    run stage_mtg_ipv4 "$VLESS_HOME" "$stage"
    [ "$status" -ne 0 ]
    grep -Fxq 'bind-to = "[::]:2053"' "$MTG_CONFIG_FILE"
}

@test "MTProxy detects a failed UFW update and a failed restart" {
    ufw() { if [[ $1 == status ]]; then echo 'Status: active'; else return 1; fi; }
    run mtg_ufw_allow
    [ "$status" -ne 0 ]
    generate_mtg_toml example.test
    docker() { if [[ $1 == ps ]]; then echo familytraffic; else [[ $* != *'restart mtg' ]]; fi; }
    run mtg_supervisord_enable
    [ "$status" -ne 0 ]
}
