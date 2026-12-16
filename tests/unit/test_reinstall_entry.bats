#!/usr/bin/env bats
setup() {
    root="$BATS_TEST_TMPDIR/node"
    old="$BATS_TEST_TMPDIR/old"
    mkdir -p "$root" "$old"
    source lib/reinstall.sh
}
@test "saved, partial, legacy and interrupted states cannot reach cleanup" {
    [ "$(classify_deployment "$root" "$old")" = fresh ]
    touch "$root/.env"
    [ "$(classify_deployment "$root" "$old")" = existing ]
    mkdir "$old/data"
    touch "$old/data/users.json"
    [ "$(classify_deployment "$root" "$old")" = conflict ]
    rm "$root/.env"
    [ "$(classify_deployment "$root" "$old")" = conflict ]
    touch "$root/.reinstall-pending"
    [ "$(classify_deployment "$root" "$old")" = interrupted ]
}
@test "old cleanup flag and piped answer never authorize a reinstall" {
    export FT_AUTO_CLEANUP=2
    run choose_operation existing <<<1
    [ "$status" -ne 0 ]
    [[ "$output" == *terminal* ]]
}
@test "interactive choices default to exit" {
    for pair in ':exit' '1:recover' '2:reinstall' '3:exit'; do
        run script -qec 'bash -c "source lib/reinstall.sh; choose_operation existing"' /dev/null <<<"${pair%:*}"
        [[ "$output" == *"${pair#*:}"* ]]
    done
}
@test "an invalid menu entry retries in the same deployment state" {
    for pair in 'existing:reinstall' 'interrupted:retry'; do
        run script -qec "bash -c 'source lib/reinstall.sh; choose_operation ${pair%:*}'" /dev/null <<< $'oops\n2'
        [ "$status" -eq 0 ]
        [[ "$output" == *"${pair#*:}"* ]]
    done
}
@test "invalid DNS marker is refused without modifying settings" {
    echo 'FT_MANAGED_DNS=yes' > "$root/.env"
    run python3 lib/service_settings.py "$root"
    [[ "$output" == *FT_MANAGED_DNS* ]]
    [ "$(cat "$root/.env")" = FT_MANAGED_DNS=yes ]
}
@test "replacement ports reject occupied and private sockets" {
    export FT_SERVICE_MODE=proxy FT_HTTPS_PROXY_PORT=9443
    echo 'FT_HTTPS_PROXY_PORT=443' > "$root/.env"
    ss() { echo 'LISTEN 0 128 [::]:9443 *:*'; }
    run preflight_ports "$root"
    [ "$status" -ne 0 ]
    FT_HTTPS_PROXY_PORT=53
    run preflight_ports "$root"
    [ "$status" -ne 0 ]
    FT_HTTPS_PROXY_PORT=9444
    preflight_ports "$root"
}
