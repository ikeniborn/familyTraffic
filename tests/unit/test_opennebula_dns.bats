#!/usr/bin/env bats

setup() {
    source "$BATS_TEST_DIRNAME/../../lib/dependencies.sh"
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

transaction_fixture() {
    source "$BATS_TEST_DIRNAME/../../lib/deployment_transaction.sh"
    chmod 700 "$BATS_TEST_TMPDIR"
    BACKUP=$BATS_TEST_TMPDIR/backup DEPLOY_ROOT=$BATS_TEST_TMPDIR/root
    export FT_DNS_CANDIDATE=1 SAVED_DNS=0 OPERATION=fresh
    token=opennebula:node.sub.edge.example
    dns_opennebula_present() { return 0; }
    dns_opennebula_owner() { echo "$token"; }
    systemctl() { return 1; }
    ufw() { echo inactive; }
    deployment_snapshot() {
        case $1 in
            snapshot) mkdir "$2" && printf '%s\n' "${@:3}" >"$2/files" && touch "$2/checksum" ;;
            verify|unchanged) return 0 ;;
            *) return 1 ;;
        esac
    }
}

@test "OpenNebula validates initial and saved owners before active NetworkManager" {
    transaction_fixture
    systemctl() { return 0; }
    resolvectl() { echo Global:; }
    dns_opennebula_owner() { echo "$token-$1"; }
    [ "$(dns_owner)" = "$token-0" ]
    [ "$(SAVED_DNS=1 dns_owner)" = "$token-1" ]
    dns_opennebula_owner() { echo 'OpenNebula DNS conflict' >&2; return 1; }
    run dns_owner
    [ "$status" -ne 0 ]
    [[ "$output" == *'OpenNebula DNS conflict'* ]]
    dns_opennebula_present() { return 1; }
    [ "$(dns_owner)" = NetworkManager ]
}

@test "only the provider snapshot includes both hooks and its staged owner" {
    transaction_fixture
    save_inventory
    grep -Fxq /etc/one-context.d/loc-11-familytraffic-dns "$BACKUP/files"
    grep -Fxq /etc/one-context.d/net-16-familytraffic-dns "$BACKUP/files"
    [ "$(cat "$BACKUP/stage/owner")" = "$token" ]
    [ "$(stat -c %a "$BACKUP/stage")" = 700 ]
    dns_profiles "$BACKUP"
    [ -f "$BACKUP/profiles" ] && [ ! -s "$BACKUP/profiles" ]
    dns_owner() { echo NetworkManager; }
    BACKUP=$BATS_TEST_TMPDIR/ordinary save_inventory
    [[ $(cat "$BATS_TEST_TMPDIR/ordinary/files") != *one-context* ]]
}

hook_fixture() {
    DNS_OPENNEBULA_HOOKS=("$BATS_TEST_TMPDIR/loc-11-familytraffic-dns" "$BATS_TEST_TMPDIR/net-16-familytraffic-dns")
}

prepare_fixture() {
    transaction_fixture
    timedatectl() { echo yes; }
    ss() { echo 'tcp LISTEN 0 4096 127.0.0.1:53 0.0.0.0:* users:(("systemd-resolve",pid=10,fd=5))'; }
    ip() { echo 'inet6 ::1/128 scope host'; }
    unbound-checkconf() { [[ $1 == -o || -s $1 ]]; }
    install_dns_dependencies() { echo "$1" >"$BACKUP/package-owner"; }
    dns_preflight() { [[ $1 == "$BACKUP/stage/unbound.conf" && -s $1 ]]; }
    export SAVED_DNS=1
    systemctl() { [[ ${!#} == familytraffic-unbound ]]; }
    save_inventory
    hook_fixture
}

seal_fixture() {
    prepare_fixture
    dns_prepare "$BACKUP/stage"
    dns_profiles "$BACKUP"
    touch "$BACKUP/stage/previous.nft" "$BACKUP/stage/guard.nft"
    echo /etc/resolv.conf >"$BACKUP/resolv-target"
    echo original >"$BATS_TEST_TMPDIR/live-resolver"
    cp "$BATS_TEST_TMPDIR/live-resolver" "$BACKUP/resolv-content"
    readlink() { echo /etc/resolv.conf; }
    cmp() {
        if [[ $2 == /etc/resolv.conf ]]; then command cmp -s "$BATS_TEST_TMPDIR/live-resolver" "$3"; else command cmp "$@"; fi
    }
    seal_inventory
}

@test "provider staging rejects a changed suffix before provisioning and keeps the snapshot token" {
    prepare_fixture
    token=opennebula:node.other.example run dns_prepare "$BACKUP/stage"
    [ "$status" -eq 1 ]
    [[ "$output" == *'owner changed'* ]]
    [ ! -e "$BACKUP/package-owner" ]
    [ "$(cat "$BACKUP/stage/owner")" = opennebula:node.sub.edge.example ]
}

@test "DNS setup hides routine package output but preserves warnings and failure details" {
    prepare_fixture
    install_dns_dependencies() {
        echo 'package progress'
        echo 'package warning' >&2
        return "$result"
    }
    result=0 run dns_prepare "$BACKUP/stage"
    [ "$status" -eq 0 ]
    [[ "$output" == *'package warning'* && "$output" != *'package progress'* ]]
    result=1 run dns_prepare "$BACKUP/stage"
    [ "$status" -ne 0 ]
    [[ "$output" == *'package warning'* && "$output" == *'package progress'* ]]
}

@test "validated provider staging isolates the cache and seals owner and executable hook bytes" {
    seal_fixture
    local stage=$BACKUP/stage
    [ "$(cat "$BACKUP/package-owner")" = opennebula ]
    grep -Fxq '  interface: 127.0.0.2' "$stage/unbound.conf"
    grep -Fxq '  local-zone: "sub.edge.example." always_nxdomain' "$stage/unbound.conf"
    [[ $(cat "$stage/unbound.conf") != *'interface: ::1'* ]]
    grep -Fxq 'DNSStubListenerExtra=127.0.0.1' "$stage/resolved.conf"
    validate_inventory
    for file in owner loc-11-familytraffic-dns net-16-familytraffic-dns; do
        cp -p "$stage/$file" "$stage/original"
        echo replaced >"$stage/$file"
        run validate_inventory
        [ "$status" -ne 0 ]
        mv "$stage/original" "$stage/$file"
    done
    validate_inventory
}

@test "the guest lock refuses contention and only releases its own acquisition on failure or interruption" {
    transaction_fixture
    local path=$BATS_TEST_TMPDIR/one-context.lock
    mkdir "$path"
    run dns_opennebula_lock "$path" touch "$BATS_TEST_TMPDIR/ran"
    [ "$status" -eq 1 ]
    [[ "$output" == *'OpenNebula context is busy'* ]]
    [ -d "$path" ] && [ ! -e "$BATS_TEST_TMPDIR/ran" ]
    rmdir "$path"
    fail_locked() { [ -d "$path" ] && return 17; }
    run dns_opennebula_lock "$path" fail_locked
    [ "$status" -eq 17 ]
    [ ! -e "$path" ]
    interrupt_locked() { kill -TERM "$BASHPID"; }
    run dns_opennebula_lock "$path" interrupt_locked
    [ "$status" -eq 1 ]
    [ ! -e "$path" ]
}

@test "owner or live snapshot drift stops activation before a pending marker or rollback" {
    seal_fixture
    dns_activate() { touch "$BACKUP/applied"; }
    token=opennebula:node.other.example run start_generation
    [ "$status" -eq 1 ]
    [[ "$output" == *'owner changed'* ]]
    deployment_snapshot() { [[ $1 != unchanged ]]; }
    run start_generation
    [ "$status" -eq 1 ]
    [ ! -e "$DEPLOY_ROOT/.reinstall-pending" ]
    [ ! -e "$BACKUP/dns-started" ] && [ ! -e "$BACKUP/applied" ]
}

@test "a sealed transient resolver copy cannot start a provider operation" {
    seal_fixture
    echo transient >"$BACKUP/resolv-content"
    seal_inventory
    validate_inventory
    phase() { return 0; }
    dns_activate() { touch "$BACKUP/applied"; }
    run start_generation
    [ "$status" -eq 1 ]
    [ ! -e "$DEPLOY_ROOT/.reinstall-pending" ]
    [ ! -e "$BACKUP/dns-started" ] && [ ! -e "$BACKUP/applied" ]
}

@test "a new provider hook cannot replace a foreign writer that appears during publication" {
    seal_fixture
    install() {
        command install "$@" || return 1
        echo foreign >"$BATS_TEST_TMPDIR/loc-11-familytraffic-dns"
    }
    SAVED_DNS=0 run dns_opennebula_install_hooks "$BACKUP/stage"
    [ "$status" -eq 1 ]
    [ "$(cat "$BATS_TEST_TMPDIR/loc-11-familytraffic-dns")" = foreign ]
    [ ! -e "$BATS_TEST_TMPDIR/net-16-familytraffic-dns" ]
    [ -z "$(compgen -G "$BATS_TEST_TMPDIR/.familytraffic-dns.*")" ]
}

@test "an interruption before cleanup leaves a published provider hook with one link for rollback" {
    seal_fixture
    local hook=loc-11-familytraffic-dns
    interrupt_cleanup() {
        rm() {
            [[ ${!#} == "$BATS_TEST_TMPDIR/.familytraffic-dns."* ]] || return 1
            kill -KILL "$BASHPID"
        }
        dns_install_atomic 755 "$BACKUP/stage/$hook" "$BATS_TEST_TMPDIR/$hook" create
    }
    run interrupt_cleanup
    [ "$status" -eq 137 ]
    [ "$(stat -c '%a:%h' "$BATS_TEST_TMPDIR/$hook")" = 755:1 ]
    dns_opennebula_check_hooks "$BACKUP/stage"
    [ -z "$(compgen -G "$BATS_TEST_TMPDIR/.familytraffic-dns.*")" ]
}

@test "saved activation checks both hooks without replacing either file" {
    seal_fixture
    local first=$BATS_TEST_TMPDIR/loc-11-familytraffic-dns second=$BATS_TEST_TMPDIR/net-16-familytraffic-dns before
    SAVED_DNS=0 dns_opennebula_install_hooks "$BACKUP/stage"
    before=$(stat -c '%d:%i:%z:%h' "$first" "$second")
    dns_opennebula_install_hooks "$BACKUP/stage"
    [ "$(stat -c '%d:%i:%z:%h' "$first" "$second")" = "$before" ]
    echo foreign >"$second"
    run dns_opennebula_install_hooks "$BACKUP/stage"
    [ "$status" -eq 1 ]
    [ "$(cat "$second")" = foreign ]
    rm "$second"
    run dns_opennebula_install_hooks "$BACKUP/stage"
    [ "$status" -eq 1 ]
    [ ! -e "$second" ]
}

@test "an interrupted repeat activation leaves the verified boot files in place" {
    seal_fixture
    local etc=$BATS_TEST_TMPDIR/etc stage=$BACKUP/stage before
    local -a files=("$etc"/{familytraffic-dns.nft,systemd/system/{familytraffic-dns-guard.service,familytraffic-unbound.service,docker.service.d/99-familytraffic-dns.conf}})
    mkdir -p "$etc"/{unbound,systemd/system,one-context.d}
    # Redirect all installation paths to this guest fixture.
    source <(sed -e '/^source /d' -e "s|/etc/|$etc/|g" "$DNS_LIB/dns_policy.sh")
    systemctl() { return 0; }
    nft() { return 0; }
    render_dns_guard >"$stage/guard.nft"
    SAVED_DNS=0 dns_activate "$stage" "$BACKUP"
    before=$(stat -c '%d:%i:%z:%a:%s' "${files[@]}")
    grep -Fxq 'Before=one-context-local.service' "${files[1]}"
    render_dns_guard_unit() { kill -KILL "$BASHPID"; }
    systemctl() { [[ $1 != daemon-reload ]] || kill -KILL "$BASHPID"; }
    run dns_activate "$stage" "$BACKUP"
    [ "$status" -eq 137 ]
    [ "$(stat -c '%d:%i:%z:%a:%s' "${files[@]}")" = "$before" ]
}

@test "restoration refuses replaced or linked provider hooks and allows interrupted writes" {
    prepare_fixture
    dns_prepare "$BACKUP/stage"
    dns_opennebula_check_hooks "$BACKUP/stage"
    for file in "${DNS_OPENNEBULA_HOOKS[@]}"; do
        [[ $file == "$BATS_TEST_TMPDIR/"* ]]
        dns_install_atomic 755 "$BACKUP/stage/${file##*/}" "$file"
        dns_opennebula_check_hooks "$BACKUP/stage"
        echo foreign >"$file"
        run dns_opennebula_check_hooks "$BACKUP/stage"
        [ "$status" -eq 1 ]
        rm "$file"
        ln -s "$BACKUP/stage/${file##*/}" "$file"
        run dns_opennebula_check_hooks "$BACKUP/stage"
        [ "$status" -eq 1 ]
        rm "$file"
    done
}

@test "local verification requires the saved provider owner and the guard's early ordering" {
    transaction_fixture
    save_inventory
    grep -Fxq 'Before=one-context-local.service' <<<"$(render_dns_guard_unit "$token")"
    [[ $(render_dns_guard_unit resolved) != *one-context* ]]
    systemctl() { return 0; }
    unbound-checkconf() { return 0; }
    nft() { render_dns_guard; }
    ss() { echo 127.0.0.1:53; }
    resolvectl() { echo 'Global: 127.0.0.1'; }
    awk() { echo 127.0.0.1; }
    dns_opennebula_owner() { [[ $1 == 1 ]] && echo "$token"; }
    dns_local_ok
    token=opennebula:node.other.example run dns_local_ok
    [ "$status" -ne 0 ]
    dns_opennebula_owner() { return 1; }
    run dns_local_ok
    [ "$status" -ne 0 ]
}

@test "legacy restoration keeps the guard until the original resolver and hooks are verified" {
    transaction_fixture
    save_inventory
    dns_profiles "$BACKUP"
    hook_fixture
    echo /etc/resolv.conf >"$BACKUP/resolv-target"
    readlink() { echo /etc/resolv.conf; }
    cmp() {
        if [[ $2 == /etc/resolv.conf ]]; then [[ $3 == "$BACKUP/resolv-content" ]]; else command cmp "$@"; fi
    }
    systemctl() { echo "$*" >>"$BACKUP/calls"; }
    nft() { echo "$*" >>"$BACKUP/calls"; }
    deployment_snapshot() { echo "$1" >>"$BACKUP/calls"; }
    touch "$BACKUP/dns-started"
    restore_snapshot "$token"
    grep -Fxq 'restore-guarded' "$BACKUP/calls"
    grep -Fxq 'disable familytraffic-unbound' "$BACKUP/calls"
    [[ $(cat "$BACKUP/calls") != *'disable familytraffic-dns-guard'* ]]
    dns_opennebula_owner() {
        [[ $1 == restoring ]] && grep -Fxq 'stop familytraffic-unbound' "$BACKUP/calls" || return 1
        echo "$token"
    }
    token=opennebula:node.other.example run dns_restore "$BACKUP"
    [ "$status" -ne 0 ]
    run grep -E '^(disable|stop) familytraffic-dns-guard|^delete table|^restore-guard$' "$BACKUP/calls"
    [ "$status" -eq 1 ]
    dns_restore "$BACKUP"
    grep -Fxq 'disable familytraffic-dns-guard' "$BACKUP/calls"
    grep -Fxq 'restore-guard' "$BACKUP/calls"
    grep -Fxq 'stop familytraffic-dns-guard' "$BACKUP/calls"
    grep -Fxq 'delete table inet familytraffic_dns' "$BACKUP/calls"
}

@test "rollback restores the snapshot exactly once under the provider lock and never before activation" {
    seal_fixture
    mkdir "$DEPLOY_ROOT"
    local path=$BATS_TEST_TMPDIR/one-context.lock
    dns_opennebula_lock() (
        [[ $1 == /run/one-context/one-context.lock ]] || return 1
        shift
        mkdir "$path" || return 1
        trap 'rmdir "$path"' EXIT
        "$@"
    )
    deployment_snapshot() {
        if [[ $1 == restore ]]; then
            echo snapshot >>"$BACKUP/restores"
            [ -d "$path" ] || return 1
        fi
    }
    dns_restore() { [ -d "$path" ] && echo resolver >>"$BACKUP/restores"; }
    echo "$BACKUP" >"$DEPLOY_ROOT/.reinstall-pending"
    restore_generation
    [ ! -e "$BACKUP/restores" ]
    echo "$BACKUP" >"$DEPLOY_ROOT/.reinstall-pending"
    touch "$BACKUP/dns-started"
    echo foreign >"$BATS_TEST_TMPDIR/loc-11-familytraffic-dns"
    run restore_generation
    [ "$status" -eq 1 ]
    [ ! -e "$path" ] && [ -e "$DEPLOY_ROOT/.reinstall-pending" ]
    [ ! -e "$BACKUP/restores" ]
    rm "$BATS_TEST_TMPDIR/loc-11-familytraffic-dns"
    restore_generation
    [ "$(cat "$BACKUP/restores")" = $'snapshot\nresolver' ]
    [ ! -e "$path" ] && [ ! -e "$DEPLOY_ROOT/.reinstall-pending" ]
}

@test "resolver restoration rejects hook drift between the file restore and service reload" {
    seal_fixture
    echo /etc/resolv.conf >"$BACKUP/resolv-target"
    readlink() { echo /etc/resolv.conf; }
    cmp() { [[ $2 == /etc/resolv.conf ]]; }
    systemctl() { echo "$*" >>"$BACKUP/calls"; }
    nft() { return 1; }
    run dns_restore "$BACKUP"
    [ "$status" -eq 1 ]
    [ ! -e "$BACKUP/calls" ]
    SAVED_DNS=0
    echo foreign >"$BATS_TEST_TMPDIR/net-16-familytraffic-dns"
    run dns_restore "$BACKUP"
    [ "$status" -eq 1 ]
    [ ! -e "$BACKUP/calls" ]
}

@test "managed OpenNebula recovery restores the saved guard even after a reboot lost the table" {
    seal_fixture
    SAVED_DNS=0 dns_opennebula_install_hooks "$BACKUP/stage"
    echo 'table inet familytraffic_dns { }' >"$BACKUP/stage/previous.nft"
    systemctl() { return 0; }
    nft() {
        [[ $* == '-f -' ]] || return 1
        cat >"$BACKUP/batch"
        [[ $(cat "$BACKUP/batch") == $'add table inet familytraffic_dns\ndelete table inet familytraffic_dns\ntable inet familytraffic_dns { }' ]]
    }
    dns_local_ok() { return 0; }
    dns_restore "$BACKUP"
}

@test "a hook appearing during service disable leaves the guard and pending operation intact" {
    transaction_fixture
    hook_fixture
    deployment_snapshot() {
        python3 -B - "$DNS_LIB" "$1" "$2" "$BATS_TEST_TMPDIR" <<'PY'
import sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
import deployment_snapshot as deployment
action, backup, root = sys.argv[2], Path(sys.argv[3]), Path(sys.argv[4])
deployment.DNS_GUARD_FILES = tuple(str(root / name) for name in ('docker.conf', 'guard.service', 'guard.nft'))
deployment.DNS_OPENNEBULA_HOOKS = tuple(str(root / name) for name in ('loc-11-familytraffic-dns', 'net-16-familytraffic-dns'))
if action == 'snapshot':
    deployment.snapshot(backup, [*deployment.DNS_GUARD_FILES, *deployment.DNS_OPENNEBULA_HOOKS])
elif action == 'verify':
    deployment.verify(backup)
elif action != 'checkpoint':
    deployment.restore(backup, action)
PY
    }
    save_inventory
    python3 -B "$DNS_LIB/opennebula_dns.py" render "${token#*:}" "$BACKUP/stage"
    touch "$BACKUP"/{dns-started,resolv-target,resolv-content,profiles,stage/{previous.nft,guard.nft,unbound.conf}}
    seal_inventory
    mkdir "$DEPLOY_ROOT"
    echo "$BACKUP" >"$DEPLOY_ROOT/.reinstall-pending"
    touch "$BATS_TEST_TMPDIR"/{docker.conf,guard.service,guard.nft}
    dns_with_context_lock() { shift; dns_opennebula_lock "$BATS_TEST_TMPDIR/one-context.lock" "$@"; }
    systemctl() {
        if [[ $* == 'disable familytraffic-unbound' ]]; then
            echo foreign >"${DNS_OPENNEBULA_HOOKS[0]}"
            chmod 755 "${DNS_OPENNEBULA_HOOKS[0]}"
        fi
    }
    dns_restore() { touch "$BACKUP/released"; }
    run restore_generation
    [ "$status" -eq 1 ]
    [[ $output == *'OpenNebula DNS conflict'* ]]
    [ "$(cat "${DNS_OPENNEBULA_HOOKS[0]}")" = foreign ]
    [ -e "$DEPLOY_ROOT/.reinstall-pending" ]
    [ ! -e "$BACKUP/released" ] && [ ! -d "$BATS_TEST_TMPDIR/one-context.lock" ]
    for file in docker.conf guard.service guard.nft; do [ -e "$BATS_TEST_TMPDIR/$file" ]; done
}
