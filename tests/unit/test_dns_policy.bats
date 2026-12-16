#!/usr/bin/env bats
setup() {
    source lib/dns_policy.sh
}
@test "DNS protection leaves forwarded traffic alone" {
    run render_dns_guard
    [ "$status" -eq 0 ]
    [[ "$output" == *"hook output priority -10"* ]]
    [[ "$output" != *"hook forward"* && "$output" != *"flush ruleset"* ]]
    [[ "$output" == *'oifname != "lo" udp dport 53 drop'* && "$output" == *'tcp dport 53 drop'* ]]
}
@test "outage is distinct from a local failure" {
    dns_local_ok() { return 0; }
    dns_lookup_ok() { return 1; }
    dns_probe() { return 2; }
    run dns_check test.example
    [ "$status" -eq 2 ]
    dns_probe() { return 0; }
    run dns_check test.example
    [ "$status" -eq 1 ]
    dns_lookup_ok() { return 0; }
    dns_check test.example
    dns_local_ok() { return 1; }
    run dns_check test.example
    [ "$status" -eq 1 ]
}
@test "a preexisting unowned table stops activation" {
    nft() { return 0; }
    systemctl() { return 1; }
    iptables() { echo 'iptables v1.8.9 (nf_tables)'; }
    SAVED_DNS=0
    run dns_guard_preflight "$BATS_TEST_TMPDIR"
    [ "$status" -eq 1 ]
    [[ "$output" == *conflict* ]]
}
@test "only DNS fields change on the selected link" {
    nmcli() { echo "$*" >>"$BATS_TEST_TMPDIR/nm"; }
    dns_profile ens3 test-uuid yes 127.0.0.1 yes ''
    grep -q 'ipv4.ignore-auto-dns yes ipv4.dns 127.0.0.1 ipv6.ignore-auto-dns yes' "$BATS_TEST_TMPDIR/nm"
    grep -q 'device reapply ens3' "$BATS_TEST_TMPDIR/nm"
    ! grep -Eq 'down|disconnect|up ' "$BATS_TEST_TMPDIR/nm"
}
@test "resolved accepts duplicate loopback but rejects another upstream" {
    systemctl() { return 0; }
    unbound-checkconf() { return 0; }
    nft() { render_dns_guard; }
    ss() { echo '127.0.0.1:53'; }
    awk() { echo 127.0.0.53; }
    resolvectl() { echo 'Global: 127.0.0.1 127.0.0.1'; }
    dns_local_ok
    resolvectl() { echo 'Global: 127.0.0.1 192.0.2.1'; }
    run dns_local_ok
    [ "$status" -ne 0 ]
}
@test "verified managed rollback in an exit trap does not inherit the interrupted status" {
    local backup=$BATS_TEST_TMPDIR
    mkdir "$backup/stage"
    touch "$backup/stage/previous.nft" "$backup/profiles"
    readlink -f /etc/resolv.conf >"$backup/resolv-target"
    cp /etc/resolv.conf "$backup/resolv-content"
    run bash -c '
        source lib/dns_policy.sh
        SAVED_DNS=1
        systemctl() { return 0; }
        nft() { cat >/dev/null; }
        dns_local_ok() { return 0; }
        trap "dns_restore $1 && echo restored" EXIT
        exit 1
    ' _ "$backup"
    [ "$status" -eq 1 ]
    [[ "$output" == *restored* ]]
}
