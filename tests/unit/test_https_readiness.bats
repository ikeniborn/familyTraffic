#!/usr/bin/env bats

setup() {
    source scripts/familytraffic-security
    SECURITY_ROOT=$BATS_TEST_TMPDIR
    SECURITY_WORK=$BATS_TEST_TMPDIR
    SECURITY_XRAY=$BATS_TEST_TMPDIR/xray.json
    echo 'DOMAIN=proxy.test' > "$SECURITY_ROOT/.env"
    echo '{"inbounds":[{"tag":"http-proxy","settings":{"accounts":[{"user":"fixture","pass":"fixture"}]}}]}' > "$SECURITY_XRAY"
    FT_HTTPS_PROXY_PORT=9443
    FT_VLESS_PUBLIC_PORT=''
    docker() { echo page; }
    proxy_config_is_pending() { return 0; }
    security_verify_auth_event() { echo verified; }
    curl() {
        if [[ $1 == --config ]]; then return 22; fi
        echo "$*" >> "$SECURITY_WORK/requests"
        echo 'curl: (7) temporary refusal' >&2
        if [[ ${failure:-} == tls ]]; then
            echo 'curl: (60) certificate rejected' >&2
            echo 'More details about the certificate failure' >&2
            return 60
        fi
        echo "${page:-page}"
    }
}

@test "successful HTTPS retries hide interim refusals on both configured ports" {
    FT_VLESS_PUBLIC_PORT=443
    run security_verify_traffic
    [ "$status" -eq 0 ]
    [[ "$output" == *verified* && "$output" != *'curl:'* ]]
    for port in 9443 443; do
        grep -F -- "--resolve proxy.test:$port:127.0.0.1" "$SECURITY_WORK/requests" |
            grep -Fq -- '--retry 10 --retry-connrefused --retry-delay 1'
    done
}

@test "failed HTTPS verification reports the port and final curl error only" {
    failure=tls
    run security_verify_traffic
    [ "$status" -eq 1 ]
    [[ "$output" == *9443* && "$output" == *'curl: (60) certificate rejected'* ]]
    [[ "$output" != *'temporary refusal'* && "$output" != *verified* ]]
}

@test "a successful response with the wrong landing page still stops verification" {
    page=unexpected
    run security_verify_traffic
    [ "$status" -eq 1 ]
    [[ "$output" == *"Unexpected HTTPS landing page on port 9443"* && "$output" != *verified* ]]
}
