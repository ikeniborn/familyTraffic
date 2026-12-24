#!/usr/bin/env bats
setup() {
    PROJECT_ROOT="$(cd "$BATS_TEST_DIRNAME/../.." && pwd)"
    source "$PROJECT_ROOT/lib/proxy_security.sh"
    trace="$BATS_TEST_TMPDIR/trace"
    rules="$BATS_TEST_TMPDIR/rules"
    : > "$trace"
    : > "$rules"
    ufw() {
        case "$1" in
            status) printf 'Status: active\n'; cat "$rules" ;;
            allow)
                echo "$*" >> "$trace"
                local port="${2%/tcp}"
                sed -i "/^$port\/tcp /d" "$rules"
                printf '%s/tcp ALLOW IN Anywhere # FamilyTraffic proxy auth\n' "$port" >> "$rules"
                ;;
            reload) echo reload >> "$trace" ;;
            *) return 1 ;;
        esac
    }
}
@test "absent proxy rules become ALLOW and second run does not change rules" {
    reconcile_proxy_firewall false
    [ "$(grep -c '^allow' "$trace")" -eq 2 ]
    cp "$rules" "$BATS_TEST_TMPDIR/before"
    reconcile_proxy_firewall false
    [ "$(grep -c '^allow' "$trace")" -eq 2 ]
    cmp "$rules" "$BATS_TEST_TMPDIR/before"
    ! grep -q '1081\|8119' "$trace"
}
@test "managed LIMIT becomes ALLOW and no-TLS ports follow resolved mode" {
    echo '1080/tcp LIMIT IN Anywhere # VLESS SOCKS5 Proxy (rate-limited)' > "$rules"
    reconcile_proxy_firewall true
    ! grep -q LIMIT "$rules"
    grep -q '^allow 1081/tcp' "$trace"
    grep -q '^allow 8119/tcp' "$trace"
}
@test "custom source restriction is rejected before any mutation" {
    echo '8118/tcp ALLOW IN 192.0.2.10' > "$rules"
    run reconcile_proxy_firewall false
    [ "$status" -eq 1 ]
    [ ! -s "$trace" ]
}
@test "unrecognized global rule is rejected" {
    echo '1080/tcp LIMIT IN Anywhere # operator custom rule' > "$rules"
    run reconcile_proxy_firewall false
    [ "$status" -eq 1 ]
    [ ! -s "$trace" ]
}
@test "firewall preflight invokes no mutation" {
    validate_proxy_firewall true
    [ ! -s "$trace" ]
    [ ! -s "$rules" ]
}
@test "authorized repaired-host ALLOW signatures remain unchanged" {
    printf '%s\n' '1080/tcp ALLOW IN Anywhere # familyTraffic authenticated proxy' '1081/tcp ALLOW IN Anywhere # familyTraffic authenticated proxy' '8118/tcp ALLOW IN Anywhere # familyTraffic authenticated proxy' '8119/tcp ALLOW IN Anywhere # familyTraffic HTTP proxy no-TLS' > "$rules"
    cp "$rules" "$BATS_TEST_TMPDIR/before"
    reconcile_proxy_firewall true
    [ ! -s "$trace" ]
    cmp "$rules" "$BATS_TEST_TMPDIR/before"
}

@test "custom port check uses the UFW destination and detects an overlapping range" {
    export FT_SERVICE_MODE=proxy FT_HTTPS_PROXY_PORT=123 FT_SOCKS_TLS_PORT= FT_HTTP_PLAIN_PORT= FT_SOCKS_PLAIN_PORT=
    echo '[123] 22/tcp ALLOW IN 192.0.2.123 # operator' > "$rules"
    validate_proxy_firewall false
    echo '[  2] 120:130/tcp ALLOW IN Anywhere # operator' >> "$rules"
    run validate_proxy_firewall false
    [ "$status" -ne 0 ]
}

@test "an IPv6 grant alone cannot satisfy IPv4 preflight or trigger a new opening" {
    FT_SERVICE_MODE=proxy FT_HTTPS_PROXY_PORT=443
    echo '[ 1] 443/tcp (v6) ALLOW IN Anywhere (v6) # FamilyTraffic proxy auth' > "$rules"
    run reconcile_proxy_firewall false
    [ "$status" -ne 0 ]
    [[ "$output" == *IPv4* ]]
    [ ! -s "$trace" ]
    echo '[ 2] 443/tcp ALLOW IN Anywhere # FamilyTraffic proxy auth' >> "$rules"
    reconcile_proxy_firewall false
    [ ! -s "$trace" ]
}
