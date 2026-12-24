#!/usr/bin/env bats

setup() {
    export VLESS_HOME="$BATS_TEST_TMPDIR"
    export ENV_FILE="$VLESS_HOME/.env" LOCK_FILE="$VLESS_HOME/users.lock"
    export USERS_JSON="$VLESS_HOME/data/users.json" XRAY_CONFIG="$VLESS_HOME/config/xray_config.json"
    export CLIENTS_DIR="$VLESS_HOME/clients"
    export FT_VLESS_PUBLIC_PORT=9443
    mkdir -p "$VLESS_HOME"/{data,config,keys,clients/alice}
    printf 'SERVER_IP=2001:db8::8\n' > "$ENV_FILE"
    uuid=00000000-0000-0000-0000-000000000001
    printf '{"users":[{"username":"alice","uuid":"%s","shortId":"ab12","connection_type":"vpn"}]}\n' "$uuid" > "$USERS_JSON"
    echo '{"inbounds":[{"streamSettings":{"realitySettings":{"serverNames":["example.test"]}}}]}' > "$XRAY_CONFIG"
    echo key > "$VLESS_HOME/keys/public.key"
    source lib/user_management.sh
    curl() { return 7; }
}

@test "saved IPv4 survives MTProxy loading and needs no external lookup" {
    echo 'SERVER_IP=192.0.2.3' > "$ENV_FILE"
    source lib/mtproxy_manager.sh
    [ "$(get_server_ip)" = 192.0.2.3 ]
}

@test "legacy or malformed SERVER_IP uses only validated IPv4 HTTPS responses" {
    curl() {
        [[ " $* " == *' -4 '* && $* == *https://* ]] || return 1
        if [[ $* == *ifconfig.me* ]]; then echo 2001:db8::8; else echo 192.0.2.8; fi
    }
    for saved in '2001:db8::1' '::ffff:192.0.2.1' 999.4.5.6 192.0.2.1/32 192.08.0.1 SERVER_IP_NOT_DETECTED ''; do
        echo "SERVER_IP=$saved" > "$ENV_FILE"
        [ "$(get_server_ip)" = 192.0.2.8 ]
    done
    [[ $(generate_vless_uri alice "$uuid") == *'@192.0.2.8:9443?'* ]]
}

@test "failed IPv4 detection leaves existing client files and accounts intact" {
    curl() { printf '%s\n' '2001:db8::2'; }
    local dir=$CLIENTS_DIR/alice
    echo saved > "$dir/vless_uri.txt"
    echo saved > "$dir/http_config.txt"
    run regenerate_configs alice
    [ "$status" -ne 0 ]
    [[ $output == *IPv4* ]]
    [ "$(cat "$dir/vless_uri.txt")" = saved ]
    [ ! -e "$dir/qrcode.png" ]
    ENABLE_PUBLIC_PROXY=true DOMAIN='' run export_http_config alice fixture
    [ "$status" -ne 0 ]
    [ "$(cat "$dir/http_config.txt")" = saved ]
    cp "$USERS_JSON" "$VLESS_HOME/before"
    run create_user bob vpn </dev/null
    [ "$status" -ne 0 ]
    [[ $output == *IPv4* ]]
    cmp "$USERS_JSON" "$VLESS_HOME/before"
}

@test "regeneration uses the same IPv4 and port for the URI, QR, JSON and text" {
    curl() { echo call >> "$VLESS_HOME/lookups"; echo 192.0.2.8; }
    qrencode() { while [[ $1 != -o ]]; do shift; done; cat > "$2"; }
    regenerate_configs alice
    local dir=$CLIENTS_DIR/alice
    [ "$(cat "$VLESS_HOME/lookups")" = call ]
    grep -Fq '@192.0.2.8:9443?' "$dir/vless_uri.txt"
    grep -Fq '192.0.2.8:9443' "$dir/connection_info.txt"
    jq -e '.server.ip == "192.0.2.8" and .server.port == 9443' "$dir/config.json"
    cmp "$dir/vless_uri.txt" "$dir/qrcode.png"
    cmp "$dir/qrcode.png" "$dir/vless_qr.png"
}

@test "proxy exports use IPv4 fallback, preserve TLS domains and keep local mode offline" {
    ENABLE_PUBLIC_PROXY=true DOMAIN=''
    curl() { echo 192.0.2.8; }
    [ "$(proxy_client_address http)" = https://192.0.2.8:8118 ]
    [ "$(proxy_client_address socks5)" = socks5s://192.0.2.8:1080 ]
    curl() { return 7; }
    DOMAIN=proxy.example
    [ "$(proxy_client_address http)" = https://proxy.example:8118 ]
    DOMAIN='2001:db8::1'
    run proxy_client_address http
    [ "$status" -ne 0 ]
    ENABLE_PUBLIC_PROXY=false
    [ "$(proxy_client_address http)" = http://127.0.0.1:8118 ]
}
