#!/usr/bin/env bats
setup() {
    source lib/managed_dns.sh

    # timedatectl replays NTPSynchronized answers from a countdown file:
    # the next n calls report "no", later calls report "yes".
    timedatectl() {
        [[ $* == "show -p NTPSynchronized --value" ]] || return 1
        local rc=0 n
        if [[ -f $BATS_TEST_TMPDIR/ntp.rc ]]; then rc=$(cat "$BATS_TEST_TMPDIR/ntp.rc"); fi
        n=$(cat "$BATS_TEST_TMPDIR/ntp.nos")
        if (( n > 0 )); then
            echo no
            echo $((n - 1)) >"$BATS_TEST_TMPDIR/ntp.nos"
        else
            echo yes
        fi
        return "$rc"
    }

    sleep() { echo sleep >>"$BATS_TEST_TMPDIR/calls"; }
    systemctl() { echo "systemctl $*" >>"$BATS_TEST_TMPDIR/calls"; return 1; }

    : >"$BATS_TEST_TMPDIR/calls"
    echo 0 >"$BATS_TEST_TMPDIR/ntp.nos"
}

@test "synchronized time passes without waiting or touching systemd" {
    run dns_require_time </dev/null
    [ "$status" -eq 0 ]
    ! grep -q sleep "$BATS_TEST_TMPDIR/calls"
    ! grep -q systemctl "$BATS_TEST_TMPDIR/calls"
}

@test "time synchronizing after one wait returns success" {
    echo 1 >"$BATS_TEST_TMPDIR/ntp.nos"
    run dns_require_time </dev/null
    [ "$status" -eq 0 ]
    [ "$(grep -c '^sleep$' "$BATS_TEST_TMPDIR/calls")" -eq 1 ]
    ! grep -q systemctl "$BATS_TEST_TMPDIR/calls"
}

@test "persistent unsynchronized time fails after fifteen waits with NTP advice" {
    echo 999 >"$BATS_TEST_TMPDIR/ntp.nos"
    run dns_require_time </dev/null
    [ "$status" -ne 0 ]
    [ "$(grep -c '^sleep$' "$BATS_TEST_TMPDIR/calls")" -eq 15 ]
    [[ "$output" == *UDP* ]]
    [[ "$output" == *123* ]]
    [[ "$output" == *timedatectl* ]]
    ! grep -q systemctl "$BATS_TEST_TMPDIR/calls"
}

@test "failed timedatectl command fails immediately without waiting" {
    echo 1 >"$BATS_TEST_TMPDIR/ntp.rc"
    run dns_require_time </dev/null
    [ "$status" -ne 0 ]
    ! grep -q sleep "$BATS_TEST_TMPDIR/calls"
    ! grep -q systemctl "$BATS_TEST_TMPDIR/calls"
}
