#!/usr/bin/env bats

setup() {
    PROJECT_ROOT="$(cd "$BATS_TEST_DIRNAME/../.." && pwd)"
    root="$BATS_TEST_TMPDIR/deployment"
    mkdir -p "$root/config" "$root/data" "$root/clients"

    cat > "$root/.env" <<'ENV'
FT_SERVICE_MODE=proxy
FT_VLESS_PUBLIC_PORT=
FT_HTTPS_PROXY_PORT=443
FT_SOCKS_TLS_PORT=1080
FT_HTTP_PLAIN_PORT=
FT_SOCKS_PLAIN_PORT=
ENABLE_PUBLIC_PROXY=true
ENABLE_PROXY_TLS=true
DOMAIN=proxy.example.test
ENV

    export VLESS_HOME="$root"
    export USERS_JSON="$root/data/users.json"
    export XRAY_CONFIG="$root/config/xray_config.json"
    export ENV_FILE="$root/.env"
    export CLIENTS_DIR="$root/clients"
    export LOCK_FILE="$root/users.lock"

    printf '{"users":[],"metadata":{}}\n' > "$USERS_JSON"
    cat > "$XRAY_CONFIG" <<'JSON'
{
  "inbounds": [
    {"tag": "socks5-proxy", "protocol": "socks", "settings": {"auth": "password", "accounts": []}},
    {"tag": "http-proxy", "protocol": "http", "settings": {"accounts": []}}
  ],
  "outbounds": [
    {"tag": "direct", "protocol": "freedom"},
    {"tag": "blocked", "protocol": "blackhole"}
  ],
  "routing": {
    "rules": []
  }
}
JSON

    source "$PROJECT_ROOT/lib/service_modes.sh"
    load_service_settings "$root"
    source "$PROJECT_ROOT/lib/user_management.sh"
    initialize_pending_proxy_config "$XRAY_CONFIG"
    reload_xray() { validate_proxy_auth_config "$XRAY_CONFIG"; }
}

@test "validate_proxy_password accepts generated hex and custom safe passwords" {
    run validate_proxy_password "a1b2c3d4e5f67890a1b2c3d4e5f67890"
    [ "$status" -eq 0 ]
    run validate_proxy_password "Old_Pass.2026+restore-1"
    [ "$status" -eq 0 ]
    run validate_proxy_password "12345678"
    [ "$status" -eq 0 ]
    local max_pass
    max_pass=$(printf 'a%.0s' {1..128})
    run validate_proxy_password "$max_pass"
    [ "$status" -eq 0 ]
}

@test "validate_proxy_password rejects empty, too short, too long, and unsafe characters" {
    local bad
    for bad in \
        "" \
        "short77" \
        "$(printf 'a%.0s' {1..129})" \
        "pass word12" \
        " leading12" \
        "trailing12 " \
        "pass:word12" \
        "pass@word12" \
        "pass/word12" \
        "pass?word12" \
        "pass#word12" \
        "pass%20word" \
        'pass"word12' \
        "pass'word12" \
        'pass\word12' \
        'pass$word12' \
        "pass;word12" \
        "пароль12345" \
        "passé12345"; do
        run validate_proxy_password "$bad"
        [ "$status" -ne 0 ]
    done
}

@test "select_proxy_password generates random password by default (empty, 1, or /dev/null)" {
    local pw1 pw2 pw3
    pw1=$(select_proxy_password <<< $'\n')
    [[ "$pw1" =~ ^[a-f0-9]{32}$ ]]

    pw2=$(select_proxy_password <<< $'1\n')
    [[ "$pw2" =~ ^[a-f0-9]{32}$ ]]

    pw3=$(select_proxy_password </dev/null)
    [[ "$pw3" =~ ^[a-f0-9]{32}$ ]]
}

@test "select_proxy_password returns validated custom password on choice 2" {
    local expected="a1b2c3d4e5f67890a1b2c3d4e5f67890"
    local actual
    actual=$(select_proxy_password <<< $'2\n'"$expected"$'\n'"$expected"$'\n')
    [ "$actual" = "$expected" ]
}

@test "select_proxy_password retries on invalid or mismatched password and fails on cancel" {
    local expected="Restored_Pass-2026"
    local actual
    actual=$(select_proxy_password <<< $'2\nshort\nbad@pass12\n'"$expected"$'\nwrong-confirm\n'"$expected"$'\n'"$expected"$'\n')
    [ "$actual" = "$expected" ]

    run select_proxy_password <<< '2'
    [ "$status" -ne 0 ]

    run select_proxy_password <<< '9'
    [ "$status" -ne 0 ]
}

@test "create_user generates random password by default and unlocks pending proxy" {
    run create_user alice proxy <<< $'\n'
    [ "$status" -eq 0 ]

    local saved_pass
    saved_pass=$(jq -r '.users[] | select(.username == "alice") | .proxy_password' "$USERS_JSON")
    [[ "$saved_pass" =~ ^[a-f0-9]{32}$ ]]
    ! proxy_config_is_pending "$XRAY_CONFIG"
    validate_saved_proxy_accounts "$XRAY_CONFIG" "$USERS_JSON"
    [ "$(cat "$CLIENTS_DIR/alice/http_config.txt")" = "https://alice:${saved_pass}@proxy.example.test:443" ]
    [ "$(cat "$CLIENTS_DIR/alice/socks5_config.txt")" = "socks5s://alice:${saved_pass}@proxy.example.test:1080" ]
}

@test "create_user applies interactive custom proxy password everywhere" {
    local restored="0123456789abcdef0123456789abcdef"
    run create_user alice proxy <<< $'2\n'"$restored"$'\n'"$restored"$'\n'
    [ "$status" -eq 0 ]

    local saved_pass
    saved_pass=$(jq -r '.users[] | select(.username == "alice") | .proxy_password' "$USERS_JSON")
    [ "$saved_pass" = "$restored" ]
    ! proxy_config_is_pending "$XRAY_CONFIG"
    validate_saved_proxy_accounts "$XRAY_CONFIG" "$USERS_JSON"
    jq -e --arg pass "$restored" '
        all(.inbounds[] | select(.tag == "http-proxy" or .tag == "socks5-proxy");
            .settings.accounts == [{user: "alice", pass: $pass}])
    ' "$XRAY_CONFIG"
    [ "$(cat "$CLIENTS_DIR/alice/http_config.txt")" = "https://alice:${restored}@proxy.example.test:443" ]
    [ "$(cat "$CLIENTS_DIR/alice/socks5_config.txt")" = "socks5s://alice:${restored}@proxy.example.test:1080" ]
    jq -e '.["http.proxy"] == "https://proxy.example.test:443"' "$CLIENTS_DIR/alice/vscode_settings.json"
    jq -e --arg url "https://alice:${restored}@proxy.example.test:443" \
        '.proxies.default.httpProxy == $url and .proxies.default.httpsProxy == $url' \
        "$CLIENTS_DIR/alice/docker_daemon.json"
}

@test "create_user supports --proxy-password-stdin with or without trailing newline" {
    local restored1="RestoredPass_One-1"
    run create_user alice proxy --proxy-password-stdin <<< "$restored1"
    [ "$status" -eq 0 ]
    [ "$(jq -r '.users[] | select(.username == "alice") | .proxy_password' "$USERS_JSON")" = "$restored1" ]

    local restored2="RestoredPass_Two-2"
    run create_user bob --proxy-password-stdin proxy < <(printf '%s' "$restored2")
    [ "$status" -eq 0 ]
    [ "$(jq -r '.users[] | select(.username == "bob") | .proxy_password' "$USERS_JSON")" = "$restored2" ]
    validate_saved_proxy_accounts "$XRAY_CONFIG" "$USERS_JSON"
}

@test "create_user rejects invalid --proxy-password-stdin without mutating state" {
    local before_xray before_users
    before_xray=$(cat "$XRAY_CONFIG")
    before_users=$(cat "$USERS_JSON")

    run create_user alice proxy --proxy-password-stdin <<< "bad:pass"
    [ "$status" -ne 0 ]
    [ "$(cat "$XRAY_CONFIG")" = "$before_xray" ]
    [ "$(cat "$USERS_JSON")" = "$before_users" ]
    [ ! -e "$CLIENTS_DIR/alice" ]

    run create_user alice proxy --proxy-password-stdin </dev/null
    [ "$status" -ne 0 ]
    [ "$(cat "$USERS_JSON")" = "$before_users" ]
    [ ! -e "$CLIENTS_DIR/alice" ]
}

@test "create_user rejects --proxy-password-stdin for VPN-only user before schema migration" {
    FT_SERVICE_MODE=both
    migrate_users_schema_v525() { touch "$root/migrated"; return 1; }
    run create_user alice vpn --proxy-password-stdin <<< "ValidPass_1234"
    [ "$status" -ne 0 ]
    [ ! -e "$root/migrated" ]
}

@test "long custom proxy password produces valid single-line VSCode JSON" {
    local long_pass
    long_pass=$(printf 'Ab12_%.0s' {1..16})
    run create_user alice proxy --proxy-password-stdin <<< "$long_pass"
    [ "$status" -eq 0 ]
    jq empty "$CLIENTS_DIR/alice/vscode_settings.json"
    local expected_b64
    expected_b64=$(printf 'alice:%s' "$long_pass" | base64 | tr -d '\n')
    [ "$(jq -r '.["http.proxyAuthorization"]' "$CLIENTS_DIR/alice/vscode_settings.json")" = "$expected_b64" ]
}

@test "provision_initial_proxy_user applies optional FT_INITIAL_PROXY_PASSWORD silently" {
    source <(sed -n '/^provision_initial_proxy_user()/,/^# ===/p' "$PROJECT_ROOT/lib/orchestrator.sh")
    SCRIPT_DIR_LIB="$PROJECT_ROOT/lib"
    FT_INITIAL_PROXY_USERNAME="restored_user"
    FT_INITIAL_PROXY_PASSWORD="Restored_Initial_Pass-2026"

    run provision_initial_proxy_user
    [ "$status" -eq 0 ]
    [ "$(jq -r '.users[0].proxy_password' "$USERS_JSON")" = "$FT_INITIAL_PROXY_PASSWORD" ]
    [[ "$output" != *"$FT_INITIAL_PROXY_PASSWORD"* ]]
}

@test "provision_initial_proxy_user rejects invalid FT_INITIAL_PROXY_PASSWORD without saving" {
    source <(sed -n '/^provision_initial_proxy_user()/,/^# ===/p' "$PROJECT_ROOT/lib/orchestrator.sh")
    SCRIPT_DIR_LIB="$PROJECT_ROOT/lib"
    FT_INITIAL_PROXY_USERNAME="restored_user"
    FT_INITIAL_PROXY_PASSWORD="bad@password"

    run provision_initial_proxy_user
    [ "$status" -ne 0 ]
    jq -e '.users == []' "$USERS_JSON"
}
