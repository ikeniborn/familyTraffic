#!/usr/bin/env bats
setup() {
    source lib/managed_compose.sh
}
@test "managed certificate lookup targets loopback" {
    dig() { printf '%s\n' "$@"; }
    export FT_MANAGED_DNS=1
    run managed_lookup service.test
    [[ "$output" == *"@127.0.0.1"* ]]
}
@test "managed compose keeps the final immutable override last" {
    docker() { echo "$*"; }
    write_dns_override "$BATS_TEST_TMPDIR"
    touch "$BATS_TEST_TMPDIR/docker-compose.security.yml"
    run managed_compose "$BATS_TEST_TMPDIR" 1 -f rollback.yml up -d
    [[ "$output" == 'compose -f docker-compose.yml -f docker-compose.dns.yml -f docker-compose.security.yml -f rollback.yml up -d' ]]
    run managed_compose "$BATS_TEST_TMPDIR" 0 up -d
    [[ "$output" != *dns.yml* ]]
}
@test "compose resolves only the loopback DNS for the host network" {
    cp docker-compose.yml "$BATS_TEST_TMPDIR"
    touch "$BATS_TEST_TMPDIR/.env"
    write_dns_override "$BATS_TEST_TMPDIR"
    managed_compose "$BATS_TEST_TMPDIR" 1 config --no-env-resolution --format json | jq -e '.services.familytraffic | .network_mode=="host" and .dns==["127.0.0.1"]'
}
