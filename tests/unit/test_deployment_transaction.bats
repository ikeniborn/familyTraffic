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
