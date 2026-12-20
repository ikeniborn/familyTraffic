#!/usr/bin/env bats

setup() {
    source lib/interactive_params.sh
    file="$BATS_TEST_TMPDIR/ntp.conf"
    calls="$BATS_TEST_TMPDIR/calls"
    servers='LinkNTPServers=
SystemNTPServers=
RuntimeNTPServers=
FallbackNTPServers=ntp.ubuntu.com'
    systemctl() {
        echo "$*" >>"$calls"
        [[ $1 == is-active || -z ${fail_restart:-} || ! -e $file ]]
    }
    timedatectl() {
        case $1 in
            show-timesync) echo "$servers" ;;
            show) if [[ -s $file && -z ${no_sync:-} ]]; then echo yes; else echo no; fi ;;
            *) return 1 ;;
        esac
    }
    sleep() { :; }
}

@test "approval persists Cloudflare fallback and retains distribution servers" {
    dns_offer_ntp "$file" <<<YES
    grep -Fxq '[Time]' "$file"
    grep -Fxq 'FallbackNTP=162.159.200.1 162.159.200.123 ntp.ubuntu.com' "$file"
    [ "$(grep -c '^restart systemd-timesyncd$' "$calls")" = 1 ]
}

@test "timesyncd can traverse a new drop-in directory even with a restrictive installer umask" {
    umask 077
    local directory="$BATS_TEST_TMPDIR/timesyncd.conf.d"
    dns_offer_ntp "$directory/ntp.conf" <<<yes
    [ "$(stat -c %a "$directory")" = 755 ]
    [ "$(stat -c %a "$directory/ntp.conf")" = 644 ]
}

@test "the installer preserves the mode of an existing drop-in directory" {
    local directory="$BATS_TEST_TMPDIR/timesyncd.conf.d"
    mkdir -m 751 "$directory"
    dns_offer_ntp "$directory/ntp.conf" <<<yes
    [ "$(stat -c %a "$directory")" = 751 ]
}

@test "no change if the clock synchronizes while the offer is open" {
    timedatectl() {
        if [[ $1 == show-timesync ]]; then echo "$servers"; else echo yes; fi
    }
    dns_offer_ntp "$file" <<<yes
    [ ! -e "$file" ]
    ! grep -q '^restart' "$calls"
}

@test "decline, default and EOF do not change time settings" {
    for answer in no ''; do
        run dns_offer_ntp "$file" <<<"$answer"
        [ "$status" -eq 1 ]
    done
    run dns_offer_ntp "$file" </dev/null
    [ "$status" -eq 1 ]
    [ ! -e "$file" ]
    ! grep -q '^restart' "$calls"
}

@test "a custom source, unreadable settings or another time service prevents the offer" {
    local original=$servers key
    for key in LinkNTPServers SystemNTPServers RuntimeNTPServers; do
        servers=${original/"$key="/"$key=example.org"}
        run dns_offer_ntp "$file" <<<yes
        [ "$status" -eq 1 ]
    done
    servers=''
    run dns_offer_ntp "$file" <<<yes
    [ "$status" -eq 1 ]
    servers=$original
    systemctl() { return 1; }
    run dns_offer_ntp "$file" <<<yes
    [ "$status" -eq 1 ]
    [ ! -e "$file" ]
    ! grep -q '^restart' "$calls"
}

@test "an existing drop-in or symlink is never replaced" {
    echo original >"$file"
    run dns_offer_ntp "$file" <<<yes
    [ "$status" -eq 1 ]
    [ "$(cat "$file")" = original ]
    ln -s "$file.missing" "$file.link"
    run dns_offer_ntp "$file.link" <<<yes
    [ "$status" -eq 1 ]
    [ -L "$file.link" ]
    [ ! -e "$file.missing" ]
}

@test "timeout or restart failure removes only the new file and restarts the original configuration" {
    for failure in no_sync fail_restart; do
        : >"$calls"
        printf -v "$failure" 1
        run dns_offer_ntp "$file" <<<yes
        [ "$status" -eq 1 ]
        [ ! -e "$file" ]
        [ "$(grep -c '^restart systemd-timesyncd$' "$calls")" = 2 ]
        unset "$failure"
    done
}

@test "a terminal reaches the fallback offer after the last unsuccessful check" {
    run script -qec "bash -euc '
        source lib/managed_dns.sh
        timedatectl() { echo no; }
        sleep() { :; }
        dns_offer_ntp() { echo offered; }
        dns_require_time
    '" /dev/null </dev/null
    [ "$status" -eq 0 ]
    [[ "$output" == *offered* ]]
}

@test "DNS preparation stops before packages on a persistent time failure without a terminal" {
    dns_owner() { echo resolved; }
    install_dns_dependencies() { touch "$BATS_TEST_TMPDIR/packages"; }
    run dns_prepare "$BATS_TEST_TMPDIR" <<<yes
    [ "$status" -eq 1 ]
    [[ "$output" == *NTPSynchronized* ]]
    [ ! -e "$calls" ]
    [ ! -e "$BATS_TEST_TMPDIR/packages" ]
}
