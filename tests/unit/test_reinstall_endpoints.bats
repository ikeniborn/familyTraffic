#!/usr/bin/env bats
setup() {
    node="$BATS_TEST_TMPDIR/node"
    stage="$BATS_TEST_TMPDIR/stage"
    before="$BATS_TEST_TMPDIR/before"
    mkdir -p "$node/config/nginx" "$node/data" "$stage"
    echo '{"users":[{"username":"alice","connection_type":"proxy","proxy_password":"synthetic"}]}' > "$node/data/users.json"
    cp "$node/data/users.json" "$before"
    printf 'DOMAIN=test.example\nENABLE_PROXY_TLS=true\nFT_SERVICE_MODE=proxy\nFT_VLESS_PUBLIC_PORT=\nFT_HTTPS_PROXY_PORT=443\nFT_SOCKS_TLS_PORT=\nFT_HTTP_PLAIN_PORT=\nFT_SOCKS_PLAIN_PORT=\n' >"$node/.env"
    echo '{"inbounds":[{"tag":"http-proxy","port":18118,"protocol":"http"}]}' > "$node/config/xray_config.json"
    printf 'stream {\n    server {\n        listen 443 ssl;\n        proxy_pass 127.0.0.1:18118;\n    }\n}\n' >"$node/config/nginx/nginx.conf"
    source lib/reinstall_endpoints.sh
    load_service_settings "$node"
}
@test "staged endpoints use the selected HTTPS port" {
    export FT_HTTPS_PROXY_PORT=9443
    stage_endpoints "$node" "$stage"
    grep -Eq 'listen +9443 +ssl' "$stage/config/nginx/nginx.conf"
    grep -q 'alice:synthetic@test.example:9443' "$stage/data/clients/alice/http_config.txt"
    cmp "$node/data/users.json" "$before"
    grep -q 'listen 443 ssl' "$node/config/nginx/nginx.conf"
}
@test "conflicting saved nginx port aborts staging" {
    sed -i 's/listen 443/listen 444/' "$node/config/nginx/nginx.conf"
    run stage_endpoints "$node" "$stage"
    [ "$status" -ne 0 ]
}
@test "pending proxy stays pending on unchanged ports" {
    echo '{"users":[]}' > "$node/data/users.json"
    stage_endpoints "$node" "$stage"
    cmp "$node/data/users.json" "$stage/data/users.json"
    grep -q 'FT_HTTPS_PROXY_PORT=443' "$stage/.env"
}
@test "legacy dual protocol ports and identities survive promotion" {
    sed -i '/^FT_/d' "$node/.env"
    echo '{"inbounds":[{"tag":"http-proxy","port":18118,"protocol":"http"},{"tag":"socks5-proxy","port":10800,"protocol":"socks"}]}' > "$node/config/xray_config.json"
    sed -i '$d' "$node/config/nginx/nginx.conf"
    printf '    server {\n        listen 1080 ssl;\n        proxy_pass 127.0.0.1:10800;\n    }\n}\n' >> "$node/config/nginx/nginx.conf"
    load_service_settings "$node"
    FT_SOCKS_TLS_PORT=1082
    stage_endpoints "$node" "$stage"
    grep -q 'listen 1082 ssl' "$stage/config/nginx/nginx.conf"
    cmp "$before" "$node/data/users.json"
}
@test "retire only owned ports" {
    ufw() {
        if [[ $1 == status ]]; then
            echo '[ 1] 443/tcp ALLOW IN Anywhere # FamilyTraffic proxy auth'
            echo '[ 2] 22/tcp ALLOW IN Anywhere # SSH'
        else echo "$*" >>"$stage/deleted"; fi
    }
    retire_grants 443
    run retire_grants 22
    [ "$status" -ne 0 ]
    [ "$(cat "$stage/deleted")" = '--force delete allow 443/tcp' ]
}

@test "reinstall checks the saved proxy domain before staging exports" {
    OPERATION=reinstall
    dig() {
        echo ';; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 1'
        echo 'test.example. 60 IN AAAA 2001:db8::1'
    }
    run stage_endpoints "$node" "$stage"
    [ "$status" -ne 0 ]
    [[ $output == *'IPv4 only'* ]]
    [ ! -e "$stage/data/clients/alice/http_config.txt" ]
    cmp "$before" "$node/data/users.json"
}

@test "VPN reinstall repairs a saved IPv6 only in the staged settings and profiles" {
    OPERATION=reinstall
    readonly ENV_FILE="$node/.env"
    sed -i 's/^FT_SERVICE_MODE=.*/FT_SERVICE_MODE=vpn/;s/^FT_VLESS_PUBLIC_PORT=.*/FT_VLESS_PUBLIC_PORT=443/;s/^FT_HTTPS_PROXY_PORT=.*/FT_HTTPS_PROXY_PORT=/;s/^ENABLE_PROXY_TLS=.*/ENABLE_PROXY_TLS=false/' "$ENV_FILE"
    echo 'SERVER_IP=2001:db8::8' >> "$ENV_FILE"
    echo '{"users":[{"username":"alice","connection_type":"vpn","uuid":"00000000-0000-0000-0000-000000000001","shortId":"ab12"}]}' > "$node/data/users.json"
    echo '{"inbounds":[{"tag":"vless-reality","protocol":"vless","port":8443}]}' > "$node/config/xray_config.json"
    load_service_settings "$node"
    curl() { echo 192.0.2.44; }
    stage_endpoints "$node" "$stage"
    grep -Fxq 'SERVER_IP=2001:db8::8' "$ENV_FILE"
    grep -Fxq 'SERVER_IP=192.0.2.44' "$stage/.env"
    grep -Fq '@192.0.2.44:443?' "$stage/data/clients/alice/vless_uri.txt"
}

@test "IPv6-only sockets do not verify a selected IPv4 port" {
    ss() { if [[ " $* " != *' -4 '* ]]; then echo 'LISTEN 0 128 [::]:443 [::]:*'; fi; }
    sleep() { :; }
    run verify_selected_listeners
    [ "$status" -ne 0 ]
    source lib/verification.sh
    get_server_ip() { return 1; }
    run verify_port_listening
    [ "$status" -ne 0 ]
}

@test "fresh verification requires an incoming IPv4 rule" {
    source lib/verification.sh
    ufw() { printf '%s\n' 'Status: active' '[ 1] 443/tcp (v6) ALLOW IN Anywhere (v6)' '[ 2] 443/tcp ALLOW OUT Anywhere'; }
    run verify_ufw_rules
    [ "$status" -ne 0 ]
}
