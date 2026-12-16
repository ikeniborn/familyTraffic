#!/usr/bin/env bats

setup() {
    source lib/dependencies.sh
    unset SYSTEMD_OFFLINE
    systemd-analyze() {
        case "$*" in
            'cat-config systemd/system-preset') cat "$BATS_TEST_TMPDIR"/*.preset ;;
            'unit-paths --system') echo "$BATS_TEST_TMPDIR/units" ;;
            *) return 1 ;;
        esac
    }
}

@test "OpenNebula package failure removes only the private preset and propagates the error" {
    echo 'enable ssh.service' >"$BATS_TEST_TMPDIR/00-custom.preset"
    echo 'enable *' >"$BATS_TEST_TMPDIR/90-default.preset"
    apt-get() {
        [[ $SYSTEMD_OFFLINE == 1 && $DEBIAN_FRONTEND == noninteractive ]] || return 2
        [[ $* == 'install -y --no-install-recommends unbound nftables dnsutils ca-certificates' ]] || return 2
        local preset=("$BATS_TEST_TMPDIR"/00-familytraffic-*.preset)
        [[ $(stat -c %a "${preset[0]}") == 600 ]] || return 2
        printf 'disable unbound.service\ndisable unbound-resolvconf.service\n' | cmp - "${preset[0]}" || return 2
        touch "$BATS_TEST_TMPDIR/observed"
        return 1
    }
    run opennebula_install_packages "$BATS_TEST_TMPDIR"
    [ "$status" -eq 1 ]
    [ -f "$BATS_TEST_TMPDIR/observed" ]
    [ -z "$(compgen -G "$BATS_TEST_TMPDIR/00-familytraffic-*.preset")" ]
    [ "$(cat "$BATS_TEST_TMPDIR/00-custom.preset")" = 'enable ssh.service' ]
    [ "$(cat "$BATS_TEST_TMPDIR/90-default.preset")" = 'enable *' ]
}

@test "OpenNebula refuses an earlier conflicting preset before invoking apt" {
    apt-get() { touch "$BATS_TEST_TMPDIR/observed"; }
    for rule in 'enable unbound-resolvconf.service' 'enable unbound*' 'ignore *.service'; do
        echo "$rule" >"$BATS_TEST_TMPDIR/00-custom.preset"
        run opennebula_install_packages "$BATS_TEST_TMPDIR"
        [ "$status" -eq 1 ]
        [ ! -e "$BATS_TEST_TMPDIR/observed" ]
        [ -z "$(compgen -G "$BATS_TEST_TMPDIR/00-familytraffic-*.preset")" ]
    done
}

@test "OpenNebula removes its private preset on success and interruption" {
    apt-get() { return 0; }
    opennebula_install_packages "$BATS_TEST_TMPDIR"
    [ -z "$(compgen -G "$BATS_TEST_TMPDIR/00-familytraffic-*.preset")" ]
    apt-get() { kill -TERM "$BASHPID"; }
    run opennebula_install_packages "$BATS_TEST_TMPDIR"
    [ "$status" -eq 1 ]
    [ -z "$(compgen -G "$BATS_TEST_TMPDIR/00-familytraffic-*.preset")" ]
}

package_fixture() {
    policy=$BATS_TEST_TMPDIR/policy-rc.d
    chmod 700 "$BATS_TEST_TMPDIR"
    printf 'exit 0\n' >"$policy"
    chmod 755 "$policy"
    # Keep the real mode, link count, inode and times. Simulate root for this fixture.
    stat() { command stat "$@" | sed -E "s/^[0-9]+:[0-9]+:/${owner:-0:0}:/"; }
    apt-get() { touch "$BATS_TEST_TMPDIR/installed"; }
    systemctl() {
        [[ -z ${SYSTEMD_OFFLINE:-} ]] || return 1
        if [[ $1 == daemon-reload ]]; then
            [ -f "$BATS_TEST_TMPDIR/installed" ] && touch "$BATS_TEST_TMPDIR/reloaded"
            return
        fi
        [[ $1 == show ]] || return 1
        echo 'DropInPaths='
        echo 'ActiveState=inactive'
        echo 'ActiveEnterTimestampMonotonic=0'
        echo 'ExecMainStartTimestampMonotonic=0'
        if [[ -e $BATS_TEST_TMPDIR/reloaded ]]; then
            echo 'LoadState=loaded'
            if [[ ${!#} == unbound-resolvconf.service ]]; then
                echo "UnitFileState=${resolvconf_state:-disabled}"
            else
                echo 'UnitFileState=disabled'
            fi
        else
            echo "LoadState=${load_state:-not-found}"
            echo 'UnitFileState='
        fi
    }
}

@test "OpenNebula checks the original policy and both units after reloading systemd" {
    package_fixture
    local before
    before=$(command stat -c '%d:%i:%y:%z:%a' "$policy")
    opennebula_stage_dns_packages "$policy" "$BATS_TEST_TMPDIR"
    [ -f "$BATS_TEST_TMPDIR/reloaded" ]
    [ "$(command stat -c '%d:%i:%y:%z:%a' "$policy")" = "$before" ]
    printf 'exit 0\n' | cmp - "$policy"
    rm "$BATS_TEST_TMPDIR/reloaded"
    resolvconf_state=enabled
    run opennebula_stage_dns_packages "$policy" "$BATS_TEST_TMPDIR"
    [ "$status" -eq 1 ]
    [ -f "$BATS_TEST_TMPDIR/reloaded" ]
}

@test "OpenNebula stops if the package command replaces the policy with identical bytes" {
    package_fixture
    apt-get() {
        cp -p "$policy" "$policy.new"
        mv "$policy.new" "$policy"
        touch "$BATS_TEST_TMPDIR/installed"
    }
    run opennebula_stage_dns_packages "$policy" "$BATS_TEST_TMPDIR"
    [ "$status" -eq 1 ]
    [ -f "$BATS_TEST_TMPDIR/installed" ]
}

@test "OpenNebula stops if the policy digest check fails after the package command" {
    package_fixture
    sha256sum() {
        command sha256sum "$@" || return 1
        [ ! -e "$BATS_TEST_TMPDIR/installed" ]
    }
    run opennebula_stage_dns_packages "$policy" "$BATS_TEST_TMPDIR"
    [ "$status" -eq 1 ]
    [ -f "$BATS_TEST_TMPDIR/installed" ]
}

@test "OpenNebula requires exact policy bytes, ownership, permissions and one regular file" {
    package_fixture
    for owner in 0:1 1:0; do
        run opennebula_stage_dns_packages "$policy" "$BATS_TEST_TMPDIR"
        [ "$status" -eq 1 ]
    done
    owner=0:0
    chmod 775 "$policy"
    run opennebula_stage_dns_packages "$policy" "$BATS_TEST_TMPDIR"
    [ "$status" -eq 1 ]
    chmod 755 "$policy"
    ln -s "$policy" "$policy.link"
    run opennebula_stage_dns_packages "$policy.link" "$BATS_TEST_TMPDIR"
    [ "$status" -eq 1 ]
    ln "$policy" "$policy.copy"
    run opennebula_stage_dns_packages "$policy" "$BATS_TEST_TMPDIR"
    [ "$status" -eq 1 ]
    rm "$policy.copy"
    printf '\n' >>"$policy"
    run opennebula_stage_dns_packages "$policy" "$BATS_TEST_TMPDIR"
    [ "$status" -eq 1 ]
    [ ! -e "$BATS_TEST_TMPDIR/installed" ]
}

@test "OpenNebula refuses existing units and overrides even when systemd cannot load the unit" {
    package_fixture
    load_state=loaded
    run opennebula_stage_dns_packages "$policy" "$BATS_TEST_TMPDIR"
    [ "$status" -eq 1 ]
    load_state=not-found
    for path in unbound.service.d/custom.conf unbound-.service.d/custom.conf multi-user.target.wants/unbound-resolvconf.service; do
        mkdir -p "$BATS_TEST_TMPDIR/units/${path%/*}"
        ln -s /missing "$BATS_TEST_TMPDIR/units/$path"
        run opennebula_stage_dns_packages "$policy" "$BATS_TEST_TMPDIR"
        [ "$status" -eq 1 ]
        rm -r "$BATS_TEST_TMPDIR/units"
    done
    [ ! -e "$BATS_TEST_TMPDIR/installed" ]
}
