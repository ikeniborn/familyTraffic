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
    dig() { echo 'proxy.example.test. 60 IN A 192.0.2.10'; }
}

@test "generate_proxy_password produces 32-character lowercase hexadecimal password" {
    local pw
    pw=$(generate_proxy_password)
    [[ "$pw" =~ ^[a-f0-9]{32}$ ]]
}

@test "validate_proxy_password accepts generated hex and 16-128 char custom safe passwords" {
    run validate_proxy_password "a1b2c3d4e5f67890a1b2c3d4e5f67890"
    [ "$status" -eq 0 ]
    run validate_proxy_password "Old_Pass.2026+restore-1"
    [ "$status" -eq 0 ]
    run validate_proxy_password "SixteenCharPass1"
    [ "$status" -eq 0 ]
    local max_pass
    max_pass=$(printf 'a%.0s' {1..128})
    run validate_proxy_password "$max_pass"
    [ "$status" -eq 0 ]
}

@test "validate_proxy_password rejects empty, short (<16 chars), too long, and unsafe characters" {
    local bad
    for bad in \
        "" \
        "12345678" \
        "fifteen_chars15" \
        "$(printf 'a%.0s' {1..129})" \
        "pass word 12345678" \
        " leading_password16" \
        "trailing_password16 " \
        "pass:word_12345678" \
        "pass@word_12345678" \
        "pass/word_12345678" \
        "pass?word_12345678" \
        "pass#word_12345678" \
        "pass%20word_123456" \
        'pass"word_12345678' \
        "pass'word_12345678" \
        'pass\word_12345678' \
        'pass$word_12345678' \
        "pass;word_12345678" \
        "пароль123456789012" \
        "passé1234567890123"; do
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
    actual=$(select_proxy_password <<< $'2\nshort\nbad@pass_12345678\n'"$expected"$'\nwrong-confirm-pass\n'"$expected"$'\n'"$expected"$'\n')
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
    run proxy_config_is_pending "$XRAY_CONFIG"
    [ "$status" -ne 0 ]
    validate_saved_proxy_accounts "$XRAY_CONFIG" "$USERS_JSON"
    [ "$(cat "$CLIENTS_DIR/alice/http_config.txt")" = "https://alice:${saved_pass}@proxy.example.test:443" ]
    [ "$(cat "$CLIENTS_DIR/alice/socks5_config.txt")" = "socks5s://alice:${saved_pass}@proxy.example.test:1080" ]
}

@test "HTTPS links pin ingress behind NAT on create, display and password reset" {
    echo 'SERVER_IP=198.51.100.8' >> "$ENV_FILE"
    run create_user alice proxy </dev/null
    [ "$status" -eq 0 ]
    local password next command
    password=$(jq -r '.users[0].proxy_password' "$USERS_JSON")
    [[ "$output" == *"https://alice:$password@proxy.example.test:443"* ]]
    [[ "$output" == *"https://alice:$password@192.0.2.10:443?sni=proxy.example.test"* ]]

    for command in get_user_info show_proxy_credentials; do
        run "$command" alice
        [ "$status" -eq 0 ]
        [[ "$output" == *"https://alice:$password@proxy.example.test:443"* ]]
        [[ "$output" == *"https://alice:$password@192.0.2.10:443?sni=proxy.example.test"* ]]
    done

    run reset_proxy_password alice
    [ "$status" -eq 0 ]
    next=$(jq -r '.users[0].proxy_password' "$USERS_JSON")
    [[ "$output" != *"$password"* ]]
    [[ "$output" == *"https://alice:$next@192.0.2.10:443?sni=proxy.example.test"* ]]
    [ "$(cat "$CLIENTS_DIR/alice/http_config.txt")" = "https://alice:$next@proxy.example.test:443" ]
}

@test "create_user applies interactive custom proxy password everywhere" {
    local restored="0123456789abcdef0123456789abcdef"
    run create_user alice proxy <<< $'2\n'"$restored"$'\n'"$restored"$'\n'
    [ "$status" -eq 0 ]

    local saved_pass
    saved_pass=$(jq -r '.users[] | select(.username == "alice") | .proxy_password' "$USERS_JSON")
    [ "$saved_pass" = "$restored" ]
    run proxy_config_is_pending "$XRAY_CONFIG"
    [ "$status" -ne 0 ]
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

@test "create_user --proxy-password-stdin suppresses password from stdout and stderr" {
    local restored1="RestoredPass_One-2026"
    local stdout1="$root/stdout1" stderr1="$root/stderr1"
    create_user alice proxy --proxy-password-stdin <<< "$restored1" >"$stdout1" 2>"$stderr1"
    [ "$(jq -r '.users[] | select(.username == "alice") | .proxy_password' "$USERS_JSON")" = "$restored1" ]
    run grep -Fq "$restored1" "$stdout1"
    [ "$status" -eq 1 ]
    run grep -Fq "$restored1" "$stderr1"
    [ "$status" -eq 1 ]
    grep -Fq "$CLIENTS_DIR/alice/" "$stdout1"

    local restored2="RestoredPass_Two-2026"
    local stdout2="$root/stdout2" stderr2="$root/stderr2"
    create_user bob --proxy-password-stdin proxy < <(printf '%s' "$restored2") >"$stdout2" 2>"$stderr2"
    [ "$(jq -r '.users[] | select(.username == "bob") | .proxy_password' "$USERS_JSON")" = "$restored2" ]
    run grep -Fq "$restored2" "$stdout2"
    [ "$status" -eq 1 ]
    run grep -Fq "$restored2" "$stderr2"
    [ "$status" -eq 1 ]
    validate_saved_proxy_accounts "$XRAY_CONFIG" "$USERS_JSON"
}

@test "add_user_to_json and update_proxy_accounts never pass password in jq argv" {
    local restored="SecretNotInArgv_2026_Check"
    local argv_log="$root/jq_argv.log"
    jq() {
        printf '%s\n' "$*" >> "$argv_log"
        command jq "$@"
    }
    create_user alice proxy --proxy-password-stdin <<< "$restored" >/dev/null 2>&1
    [ "$(jq -r '.users[] | select(.username == "alice") | .proxy_password' "$USERS_JSON")" = "$restored" ]
    validate_saved_proxy_accounts "$XRAY_CONFIG" "$USERS_JSON"
    run grep -Fq "$restored" "$argv_log"
    [ "$status" -eq 1 ]
}

@test "add_user_to_json preserves users.json byte-for-byte when jq write fails" {
    printf '{"users":[{"username":"existing_user","uuid":"u-1","connection_type":"proxy","proxy_password":"existing_password_1234"}],"metadata":{}}\n' > "$USERS_JSON"
    cp "$USERS_JSON" "$root/users.before"

    jq() {
        if [[ "$*" == *"--rawfile proxy_password"* ]]; then
            return 2
        fi
        command jq "$@"
    }

    run add_user_to_json alice "" "Restored_Pass_123456" "" randomized "" proxy
    [ "$status" -ne 0 ]
    cmp "$USERS_JSON" "$root/users.before"
}

@test "migrate_users_schema_v525 preserves users.json byte-for-byte when jq write fails" {
    printf '{"users":[{"username":"legacy_user","uuid":"legacy-uuid","proxy_password":"legacy_password_1234"}],"metadata":{}}\n' > "$USERS_JSON"
    cp "$USERS_JSON" "$root/users.before"

    jq() {
        if [[ "$*" == *".users |= map("* ]]; then
            return 2
        fi
        command jq "$@"
    }

    run migrate_users_schema_v525
    [ "$status" -ne 0 ]
    cmp "$USERS_JSON" "$root/users.before"
}

@test "create_user migration failure preserves both files without calling reload_xray" {
    printf '{"users":[{"username":"legacy_user","uuid":"legacy-uuid","proxy_password":"legacy_password_1234"}],"metadata":{}}\n' > "$USERS_JSON"
    cp "$USERS_JSON" "$root/users.before"
    cp "$XRAY_CONFIG" "$root/xray.before"

    jq() {
        if [[ "$*" == *".users |= map("* ]]; then
            return 2
        fi
        command jq "$@"
    }
    reload_xray() {
        echo reloaded >> "$root/reload.calls"
        return 0
    }

    run create_user alice proxy --proxy-password-stdin <<< "Restored_Pass_Migration_Fail"
    [ "$status" -ne 0 ]
    cmp "$USERS_JSON" "$root/users.before"
    cmp "$XRAY_CONFIG" "$root/xray.before"
    [ ! -e "$root/reload.calls" ]
}

@test "create_user rejects invalid --proxy-password-stdin before migrating legacy users.json" {
    printf '{"users":[{"username":"legacy_user","uuid":"legacy-uuid","proxy_password":"legacy_password_1234"}],"metadata":{}}\n' > "$USERS_JSON"
    local before_xray before_users
    before_xray=$(cat "$XRAY_CONFIG")
    before_users=$(cat "$USERS_JSON")

    run create_user alice proxy --proxy-password-stdin <<< "bad:pass_12345678"
    [ "$status" -ne 0 ]
    [ "$(cat "$XRAY_CONFIG")" = "$before_xray" ]
    [ "$(cat "$USERS_JSON")" = "$before_users" ]
    jq -e '.users[0] | has("connection_type") | not' "$USERS_JSON"
    [ ! -e "$CLIENTS_DIR/alice" ]

    run create_user alice proxy --proxy-password-stdin </dev/null
    [ "$status" -ne 0 ]
    [ "$(cat "$USERS_JSON")" = "$before_users" ]
    jq -e '.users[0] | has("connection_type") | not' "$USERS_JSON"
    [ ! -e "$CLIENTS_DIR/alice" ]
}

@test "create_user rejects --proxy-password-stdin for VPN-only user before schema migration" {
    FT_SERVICE_MODE=both
    migrate_users_schema_v525() { touch "$root/migrated"; return 1; }
    run create_user alice vpn --proxy-password-stdin <<< "ValidPass_12345678"
    [ "$status" -ne 0 ]
    [ ! -e "$root/migrated" ]
}

@test "create_user --proxy-password-stdin without terminal requires explicit type in both mode" {
    cp "$USERS_JSON" "$root/users.before"
    local restored="Restored_NoTTY_Secret_2026"
    local err_f="$root/notty.err"
    local rc=0
    printf '%s\n' "$restored" | FT_SERVICE_MODE=both setsid bash "$PROJECT_ROOT/lib/user_management.sh" create alice --proxy-password-stdin >/dev/null 2>"$err_f" || rc=$?
    [ "$rc" -ne 0 ]
    run grep -Fq "unbound variable" "$err_f"
    [ "$status" -eq 1 ]
    grep -Fq "Connection type (proxy or both) must be specified explicitly" "$err_f"
    cmp "$USERS_JSON" "$root/users.before"
}

@test "create_user both succeeds via CLI with single-line stdin pipe and no controlling terminal" {
    mkdir -p "$root/keys" "$root/bin"
    printf 'fixture-public-key\n' > "$root/keys/public.key"
    cat > "$root/.env" <<'ENV'
FT_SERVICE_MODE=both
FT_VLESS_PUBLIC_PORT=443
FT_HTTPS_PROXY_PORT=8118
FT_SOCKS_TLS_PORT=1080
FT_HTTP_PLAIN_PORT=
FT_SOCKS_PLAIN_PORT=
ENABLE_PUBLIC_PROXY=true
ENABLE_PROXY_TLS=true
DOMAIN=proxy.example.test
ENV
    cat > "$XRAY_CONFIG" <<'JSON'
{
  "inbounds": [
    {
      "tag": "vless-reality",
      "protocol": "vless",
      "port": 8443,
      "settings": {"clients": []},
      "streamSettings": {
        "realitySettings": {
          "serverNames": ["www.google.com"],
          "shortIds": ["0123456789abcdef"]
        }
      }
    },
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
    load_service_settings "$root"
    initialize_pending_proxy_config "$XRAY_CONFIG"

    # Mock docker and curl in PATH so the standalone CLI runs cleanly without a container.
    cat > "$root/bin/docker" <<'SH'
#!/usr/bin/env bash
exit 0
SH
    cat > "$root/bin/curl" <<'SH'
#!/usr/bin/env bash
echo "192.0.2.10"
SH
    chmod +x "$root/bin/docker" "$root/bin/curl"

    local restored="BothMode_Restored_Secret_2026"
    local stdout_f="$root/both.out" stderr_f="$root/both.err"
    printf '%s\n' "$restored" | PATH="$root/bin:$PATH" setsid bash "$PROJECT_ROOT/lib/user_management.sh" create alice both --proxy-password-stdin >"$stdout_f" 2>"$stderr_f"

    jq -e --arg pass "$restored" '
        .users[] | select(.username == "alice")
        | .connection_type == "both"
        and .fingerprint == "randomized"
        and .proxy_password == $pass
        and (.uuid | length > 0)
    ' "$USERS_JSON"
    validate_saved_proxy_accounts "$XRAY_CONFIG" "$USERS_JSON"
    jq -e '.inbounds[0].settings.clients | length == 1' "$XRAY_CONFIG"
    run grep -Fq "$restored" "$stdout_f"
    [ "$status" -eq 1 ]
    run grep -Fq "$restored" "$stderr_f"
    [ "$status" -eq 1 ]
    [ "$(cat "$CLIENTS_DIR/alice/http_config.txt")" = "https://alice:${restored}@proxy.example.test:8118" ]
}

@test "VS Code export and show_proxy_credentials emit Basic header without base64 line wraps" {
    local long_pass
    long_pass=$(printf 'Ab12_%.0s' {1..16})
    create_user alice proxy --proxy-password-stdin <<< "$long_pass" >/dev/null 2>&1
    jq empty "$CLIENTS_DIR/alice/vscode_settings.json"
    local expected_header
    expected_header="Basic $(printf 'alice:%s' "$long_pass" | base64 | tr -d '\n')"
    [ "$(jq -r '.["http.proxyAuthorization"]' "$CLIENTS_DIR/alice/vscode_settings.json")" = "$expected_header" ]

    get_server_ip() { echo 192.0.2.1; }
    run show_proxy_credentials alice
    [ "$status" -eq 0 ]
    [[ "$output" == *"\"http.proxyAuthorization\": \"${expected_header}\""* ]]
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
    FT_INITIAL_PROXY_PASSWORD="bad@password_123456"

    run provision_initial_proxy_user
    [ "$status" -ne 0 ]
    jq -e '.users == []' "$USERS_JSON"
}
