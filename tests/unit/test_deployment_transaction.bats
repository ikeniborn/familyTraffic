#!/usr/bin/env bats
setup() {
    source lib/deployment_transaction.sh
    events="$BATS_TEST_TMPDIR/events"
    commit_generation() { echo commit >> "$events"; }
    restore_generation() { echo restore >> "$events"; }
    retain_pending() { echo pending >> "$events"; }
}
@test "unconfirmed DNS loss keeps protection" {
    run finish_activation 2
    [ "$status" -eq 2 ]
    [ "$(cat "$events")" = pending ]
}
@test "failed commit restores exactly once" {
    commit_generation() { echo commit >> "$events"; return 1; }
    run finish_activation 0
    [ "$status" -eq 1 ]
    [ "$(cat "$events")" = $'commit\nrestore' ]
}
@test "local failure remains failed after a successful restore" {
    run finish_activation 1
    [ "$status" -eq 1 ]
    [ "$(cat "$events")" = restore ]
}
@test "incomplete restoration is reported" {
    restore_generation() { return 1; }
    run finish_activation 1
    [ "$status" -eq 2 ]
}
@test "successful activation commits once" {
    finish_activation 0
    [ "$(cat "$events")" = commit ]
}
@test "tampered recovery metadata cannot select a different image" {
    BACKUP=$BATS_TEST_TMPDIR/backup
    OPERATION=reinstall FT_DNS_CANDIDATE=0
    python3 -c 'from lib.deployment_snapshot import snapshot; from pathlib import Path; import sys; snapshot(Path(sys.argv[1]), [])' "$BACKUP"
    deployment_snapshot() { python3 -c 'from lib.deployment_snapshot import verify; from pathlib import Path; import sys; verify(Path(sys.argv[1]))' "$2"; }
    touch "$BACKUP/operation" "$BACKUP/ufw"
    echo original > "$BACKUP/image"
    seal_inventory
    validate_inventory
    echo replaced > "$BACKUP/image"
    run validate_inventory
    [ "$status" -ne 0 ]
}
@test "loss of upstream during service startup never selects plaintext rollback" {
    BACKUP=$BATS_TEST_TMPDIR
    touch "$BACKUP/dns-started" "$BACKUP/services-started"
    echo '{"phase":"applying-services"}' >"$BACKUP/state.json"
    dns_lookup_ok() { return 1; }
    dns_local_ok() { return 0; }
    dns_probe() { return 2; }
    run failed_deployment
    [ "$status" -eq 2 ]
    [ "$(cat "$events")" = pending ]
}

@test "unavailable Smart DNS keeps the guard even if the ordinary DNS probe works" {
    BACKUP=$BATS_TEST_TMPDIR
    touch "$BACKUP/dns-started" "$BACKUP/services-started"
    echo '{"phase":"applying-services"}' >"$BACKUP/state.json"
    dns_lookup_ok() { return 0; }
    dns_local_ok() { return 0; }
    dns_probe() { return 0; }
    dns_routes_ok() { return 2; }
    run failed_deployment
    [ "$status" -eq 2 ]
    [ "$(cat "$events")" = pending ]
}

@test "service check failure restores only if the encrypted route still works" {
    DEPLOY_ROOT=$BATS_TEST_TMPDIR OPERATION=fresh FT_DNS_CANDIDATE=1 FT_VLESS_PUBLIC_PORT=''
    load_service_settings() { :; }
    verify_selected_listeners() { :; }
    current_ssh_connection() { :; }
    dns_match_candidate() { :; }
    dns_check() { :; }
    managed_container_dns() { :; }
    verify_health() { touch "$events"; return 1; }
    dns_routes_ok() { if [[ -e $events ]]; then return 2; fi; }
    run check_generation
    [ "$status" -eq 2 ]
    dns_routes_ok() { return 0; }
    run check_generation
    [ "$status" -eq 1 ]
}

@test "a missing combined-mode listener cannot bypass the last DNS check" {
    DEPLOY_ROOT=$BATS_TEST_TMPDIR OPERATION=fresh FT_DNS_CANDIDATE=1 FT_VLESS_PUBLIC_PORT=8447
    load_service_settings() { :; }
    current_ssh_connection() { :; }
    dns_match_candidate() { :; }
    dns_check() { :; }
    verify_selected_listeners() { return 1; }
    dns_routes_ok() { return 2; }
    run check_generation
    [ "$status" -eq 2 ]
    dns_routes_ok() { return 0; }
    run check_generation
    [ "$status" -eq 1 ]
}

@test "every DNS owner seals the candidate before activation" {
    BACKUP=$BATS_TEST_TMPDIR
    OPERATION=fresh FT_DNS_CANDIDATE=1
    mkdir "$BACKUP/stage"
    touch "$BACKUP"/{checksum,operation,ufw,resolv-target,resolv-content,profiles,stage/previous.nft}
    echo resolved >"$BACKUP/stage/owner"
    echo original >"$BACKUP/stage/unbound.conf"
    seal_inventory
    verify_inventory_seal
    echo tampered >>"$BACKUP/stage/unbound.conf"
    run verify_inventory_seal
    [ "$status" -ne 0 ]
    DNS_CONFIG=$BATS_TEST_TMPDIR/live
    cp "$BACKUP/stage/unbound.conf" "$DNS_CONFIG"
    run dns_match_candidate
    [ "$status" -ne 0 ]
}
