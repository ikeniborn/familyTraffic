#!/usr/bin/env bats

setup() {
    source "$BATS_TEST_DIRNAME/../../lib/verification.sh"
    VLESS_HOME="$BATS_TEST_TMPDIR"
    INSTALL_ROOT="$VLESS_HOME"
    mkdir "$VLESS_HOME/config"
    config="$VLESS_HOME/config/xray_config.json"
    calls="$BATS_TEST_TMPDIR/docker.calls"
    FT_SERVICE_MODE=proxy FT_SOCKS_TLS_PORT='' FT_SOCKS_PLAIN_PORT=''
    echo '{"inbounds":[{"tag":"http-proxy","protocol":"http","settings":{"accounts":[{"user":"test","pass":"fixture"}]}}]}' >"$config"
    verify_directory_structure() { :; }
    verify_file_permissions() { :; }
    verify_containers() { :; }
    verify_network_mode() { :; }
    validate_mandatory_tls() { :; }
    verify_ufw_rules() { :; }
    verify_container_internet() { :; }
    verify_port_listening() { :; }
    display_verification_summary() { echo 'reached summary'; }
    docker() {
        echo "$*" >>"$calls"
        echo "sensitive configuration detail" >&2
        return "${docker_status:-0}"
    }
}

# The deployment transaction tests the return code, which disables Bash errexit.
check_fresh_install() {
    verify_installation || return 1
}

@test "standalone verification loads the saved HTTPS-only mode and disabled SOCKS ports" {
    unset FT_SERVICE_MODE FT_SOCKS_TLS_PORT FT_SOCKS_PLAIN_PORT
    cat >"$VLESS_HOME/.env" <<'ENV'
FT_SERVICE_MODE=proxy
FT_VLESS_PUBLIC_PORT=
FT_HTTPS_PROXY_PORT=9443
FT_SOCKS_TLS_PORT=
FT_HTTP_PLAIN_PORT=
FT_SOCKS_PLAIN_PORT=
ENV
    run verify_saved_installation
    [ "$status" -eq 0 ]
    [[ "$output" == *'reached summary'* ]]
    [ "$(cat "$calls")" = 'exec familytraffic /usr/bin/xray run -test -config /etc/xray/config.json' ]
}

@test "standalone verification rejects incomplete saved settings before Docker" {
    echo 'FT_SERVICE_MODE=proxy' >"$VLESS_HOME/.env"
    run verify_saved_installation
    [ "$status" -eq 1 ]
    [[ "$output" == *'missing FT_VLESS_PUBLIC_PORT'* ]]
    [ ! -e "$calls" ]
}

@test "fresh verification checks the deployed binary once without pulling another image" {
    run check_fresh_install
    [ "$status" -eq 0 ]
    [ "$(cat "$calls")" = 'exec familytraffic /usr/bin/xray run -test -config /etc/xray/config.json' ]
    [[ "$output" == *'reached summary'* ]]
}

@test "failed Xray validation or an unavailable container stops verification without dumping details" {
    for docker_status in 1 125; do
        : >"$calls"
        run check_fresh_install
        [ "$status" -eq 1 ]
        [ "$(wc -l <"$calls")" -eq 1 ]
        [[ "$output" == *'Xray configuration validation failed'* ]]
        [[ "$output" != *'sensitive configuration detail'* && "$output" != *'reached summary'* ]]
    done
}

@test "missing or malformed Xray input stops verification before Docker" {
    rm "$config"
    run check_fresh_install
    [ "$status" -eq 1 ]
    echo '{' >"$config"
    run check_fresh_install
    [ "$status" -eq 1 ]
    [ ! -e "$calls" ]
}

@test "Xray accepting the file does not override proxy authentication or Reality checks" {
    echo '{"inbounds":[{"tag":"http-proxy","protocol":"http","settings":{"accounts":[]}}]}' >"$config"
    run check_fresh_install
    [ "$status" -eq 1 ]
    FT_SERVICE_MODE=vpn
    echo '{"inbounds":[{"protocol":"vless","streamSettings":{"security":"none"}}]}' >"$config"
    run check_fresh_install
    [ "$status" -eq 1 ]
}

@test "fresh verification propagates a missing IPv4 grant or listener" {
    verify_ufw_rules() { return 1; }
    run check_fresh_install
    [ "$status" -ne 0 ]
    verify_ufw_rules() { :; }
    verify_port_listening() { return 1; }
    run check_fresh_install
    [ "$status" -ne 0 ]
}
