#!/usr/bin/env bats

setup() {
    source lib/dns_policy.sh
    LINK_DNS='192.0.2.53 2001:db8::53'
    LINK_DOMAIN=''
    NETWORK_FILE='/run/systemd/network/10-netplan-ens3.network'
    LINK_STATE=configured
    SAVED_DNS=0
    readlink() { echo /run/systemd/resolve/stub-resolv.conf; }
    systemctl() { [[ ${!#} == systemd-resolved || ${!#} == systemd-networkd ]]; }
    resolvectl() {
        case "$1" in
            domain) printf 'Global:\nLink 2 (ens3): %s\n' "$LINK_DOMAIN" ;;
            dns) printf 'Global:\nLink 2 (ens3): %s\nLink 3 (docker0):\n' "$LINK_DNS" ;;
        esac
    }
    networkctl() {
        printf '{"Index":2,"Name":"ens3","AdministrativeState":"%s","NetworkFile":"%s","DNS":[{"ConfigSource":"DHCPv4"},{"ConfigSource":"DHCPv6"}]}\n' "$LINK_STATE" "$NETWORK_FILE"
    }
}

@test "resolved accepts the active Netplan networkd link and records both DNS families" {
    run dns_owner
    [ "$status" -eq 0 ]
    [ "$output" = resolved-links ]
    run dns_link_profiles
    [ "$status" -eq 0 ]
    [ "$output" = "ens3|networkd|/etc/systemd/network/10-netplan-ens3.network.d/99-familytraffic-dns.conf|$LINK_DNS" ]
}

@test "resolved keeps empty links unchanged and refuses split DNS or unknown ownership" {
    LINK_DNS=''
    [ "$(dns_owner)" = resolved ]
    LINK_DNS='192.0.2.53'
    LINK_DOMAIN='~private.example'
    run dns_owner
    [ "$status" -eq 1 ]
    [[ "$output" == *'split DNS'* ]]
    LINK_DOMAIN=''
    systemctl() { [[ ${!#} == systemd-resolved ]]; }
    run dns_owner
    [ "$status" -eq 1 ]
    [[ "$output" == *'Unsupported per-link DNS owner'* ]]
}

@test "split DNS stops before a reinstall snapshot and points to the resolver checks" {
    source lib/deployment_transaction.sh
    BACKUP="$BATS_TEST_TMPDIR/snapshot"
    DEPLOY_ROOT="$BATS_TEST_TMPDIR/deployment"
    FT_DNS_CANDIDATE=1 OPERATION=reinstall
    deployment_snapshot() { mkdir "$2"; return 1; }
    LINK_DOMAIN='~private.example'
    run save_inventory
    [ "$status" -eq 1 ]
    [ ! -e "$BACKUP" ]
    [[ "$output" == *'resolvectl domain'* && "$output" == *'resolvectl dns'* ]]
    [[ "$output" != *'private.example'* ]]
}

@test "an unmanaged link or unsafe profile cannot supply a persistent path" {
    LINK_STATE=unmanaged
    run dns_link_profiles
    [ "$status" -eq 1 ]
    LINK_STATE=configured
    NETWORK_FILE='/run/systemd/network/../../unknown.network'
    run dns_link_profiles
    [ "$status" -eq 1 ]
}

@test "a failed per-link query cannot pass as a resolver without links" {
    resolvectl() { [[ $1 == domain ]]; }
    run dns_owner
    [ "$status" -ne 0 ]
}

@test "DNS staging keeps IPv6 and omits the UDP discard setting on older Unbound" {
    local stage=$BATS_TEST_TMPDIR supported=0
    SAVED_DNS=1
    dns_owner() { echo resolved-links; }
    timedatectl() { echo yes; }
    ss() { return 0; }
    systemctl() { [[ ${!#} == familytraffic-unbound ]]; }
    install_dns_dependencies() { return 0; }
    ip() { echo 'inet6 ::1/128 scope host'; }
    dns_preflight() { [[ $1 == "$stage/unbound.conf" && -s $1 ]]; }
    unbound-checkconf() {
        if [[ $1 == -o ]]; then
            [[ "$*" == '-o discard-timeout /dev/null' && $supported == 1 ]]
        else
            [[ $1 == "$stage/unbound.conf" && -s $1 ]]
        fi
    }
    dns_prepare "$stage"
    grep -Fxq '  interface: ::1' "$stage/unbound.conf"
    ! grep -q 'discard-timeout:' "$stage/unbound.conf"
    supported=1
    dns_prepare "$stage"
    grep -Fxq '  discard-timeout: 4000' "$stage/unbound.conf"
}

@test "an option-like interface name is rejected before querying its profile" {
    resolvectl() { echo 'Link 2 (--help): 192.0.2.53'; }
    networkctl() { touch "$BATS_TEST_TMPDIR/called"; }
    run dns_link_profiles
    [ "$status" -ne 0 ]
    [ ! -e "$BATS_TEST_TMPDIR/called" ]
}

@test "a link claimed by both networkd and ifupdown stops before reading any network file" {
    systemctl() { [[ ${!#} == systemd-networkd || ${!#} == networking ]]; }
    ifquery() { echo 'ens3=ens3'; }
    run dns_link_profiles
    [ "$status" -eq 1 ]
    [[ "$output" == *'Conflicting link owners for ens3'* ]]
}

@test "snapshot includes the exact networkd override and staging rejects changed DNS" {
    source lib/deployment_transaction.sh
    BACKUP="$BATS_TEST_TMPDIR/backup"
    DEPLOY_ROOT="$BATS_TEST_TMPDIR/root"
    FT_DNS_CANDIDATE=1 OPERATION=fresh
    deployment_snapshot() { mkdir "$2"; printf '%s\n' "${@:3}" >"$2/files"; }
    ufw() { echo inactive; }
    save_inventory
    grep -Fxq /etc/systemd/network/10-netplan-ens3.network.d/99-familytraffic-dns.conf "$BACKUP/files"
    echo resolved-links >"$BACKUP/stage/owner"
    dns_profiles "$BACKUP"
    [ "$(cat "$BACKUP/profiles")" = "$(dns_link_profiles)" ]
    LINK_DNS=192.0.2.99
    run dns_profiles "$BACKUP"
    [ "$status" -ne 0 ]
}

@test "networkd DNS persists without bouncing the link and rolls back to DHCP" {
    local backup=$BATS_TEST_TMPDIR
    local file="$backup/override/99-familytraffic-dns.conf"
    printf 'ens3|networkd|%s|%s\n' "$file" "$LINK_DNS" >"$backup/profiles"
    resolvectl() {
        echo "$*" >>"$backup/calls"
        if [[ "$*" == 'dns ens3' ]]; then echo "Link 2 (ens3): $LINK_DNS"; fi
    }
    nmcli() { return 1; }
    networkctl() { return 1; }
    dns_apply_profiles "$backup"
    grep -Fxq 'DNS=127.0.0.1' "$file"
    [ "$(grep -c '^UseDNS=no$' "$file")" -eq 3 ]
    [ "$(cat "$backup/calls")" = 'dns ens3 127.0.0.1' ]
    dns_restore_profiles "$backup"
    grep -Fxq 'revert ens3' "$backup/calls"
}

@test "a networkd link with unrelated runtime overrides stops before activation" {
    networkctl() {
        printf '{"Name":"ens3","AdministrativeState":"configured","NetworkFile":"%s","DNS":[{"ConfigSource":"DHCPv4"}],"DNSSettings":[{"LLMNR":"no","ConfigSource":"runtime"}]}\n' "$NETWORK_FILE"
    }
    run dns_link_profiles
    [ "$status" -eq 1 ]
}

@test "networkd rejects an unknown DNS source even for a configured link" {
    networkctl() {
        printf '{"Name":"ens3","AdministrativeState":"configured","NetworkFile":"%s","DNS":[{"ConfigSource":"foreign"}]}\n' "$NETWORK_FILE"
    }
    run dns_link_profiles
    [ "$status" -eq 1 ]
}

@test "the same networkd profile on two links is backed up only once" {
    source lib/deployment_transaction.sh
    BACKUP="$BATS_TEST_TMPDIR/backup"
    DEPLOY_ROOT="$BATS_TEST_TMPDIR/root"
    FT_DNS_CANDIDATE=1 OPERATION=fresh
    deployment_snapshot() { mkdir "$2"; printf '%s\n' "${@:3}" >"$2/files"; }
    ufw() { echo inactive; }
    dns_link_profiles() {
        printf '%s|networkd|/etc/systemd/network/10-both.network.d/99-familytraffic-dns.conf|192.0.2.53\n' ens3 ens4
    }
    save_inventory
    [ "$(grep -c '10-both.network.d' "$BACKUP/files")" -eq 1 ]
    [ "$(wc -l < "$BACKUP/profiles")" -eq 2 ]
}

@test "rollback after an interrupted boot restores both DNS families before releasing the guard" {
    local backup=$BATS_TEST_TMPDIR
    echo "ens3|networkd|/etc/systemd/network/10-both.network.d/99-familytraffic-dns.conf|$LINK_DNS" >"$backup/profiles"
    resolvectl() {
        case "$*" in
            'revert ens3') echo 127.0.0.1 >"$backup/link" ;;
            'dns ens3') printf 'Link 2 (ens3): %s\n' "$(cat "$backup/link")" ;;
            "dns ens3 $LINK_DNS") printf '%s\n' "$LINK_DNS" >"$backup/link" ;;
            *) return 1 ;;
        esac
    }
    dns_restore_profiles "$backup"
    [ "$(cat "$backup/link")" = "$LINK_DNS" ]
    resolvectl() { echo 'Link 2 (ens3): 127.0.0.1'; }
    run dns_restore_profiles "$backup"
    [ "$status" -ne 0 ]
}

static_link() {
    local path=$1
    cat > "$path" <<'INTERFACES'
auto lo
iface lo inet loopback

auto ens3
iface ens3 inet static
    address 192.0.2.14
    netmask 255.255.255.0
    gateway 192.0.2.1
    dns-nameservers 192.0.2.53 192.0.2.54
INTERFACES
    ifquery() {
        [[ $1 == --no-mappings && $2 == -i && $4 == ens3 ]] || return 1
        sed -nE 's/^ +([a-z-]+) +(.+)/\1: \2/p' "$3"
    }
}

@test "a regular resolver must match global DNS and exactly one verified static ifupdown link" {
    local file="$BATS_TEST_TMPDIR/resolv.conf" ips='192.0.2.53 192.0.2.54'
    local fixture_profile="ens3|ifupdown|/etc/network/interfaces|$ips" metadata=0:1:644
    local list="Global: $ips"$'\n'"Link 2 (ens3): $ips"
    stat() { echo "$metadata"; }
    dns_link_profiles() { echo "$fixture_profile"; }
    printf 'nameserver 192.0.2.53\nnameserver 192.0.2.54\n' >"$file"
    dns_static_ifupdown "$file" "$list"
    run dns_static_ifupdown "$file" "${list/192.0.2.53/192.0.2.9}"
    [ "$status" -ne 0 ]
    for metadata in 1000:1:644 0:2:644 0:1:664; do
        run dns_static_ifupdown "$file" "$list"
        [ "$status" -ne 0 ]
    done
    metadata=0:1:644
    for extra in '# generated by resolvconf' 'search private.example' 'nameserver 192.0.2.55'; do
        echo "$extra" >>"$file"
        run dns_static_ifupdown "$file" "$list"
        [ "$status" -ne 0 ]
        sed -i '$d' "$file"
    done
    for fixture_profile in "$fixture_profile"$'\n'"ens4|ifupdown|/etc/network/interfaces|$ips" "ens3|networkd|/etc/foo|$ips" \
        "ens3|ifupdown|/etc/network/interfaces|192.0.2.9" ''; do
        run dns_static_ifupdown "$file" "$list"
        [ "$status" -ne 0 ]
    done
}

@test "a verified regular resolver snapshots both files and rejects later ownership loss" {
    source lib/deployment_transaction.sh
    BACKUP="$BATS_TEST_TMPDIR/backup"
    DEPLOY_ROOT="$BATS_TEST_TMPDIR/root"
    FT_DNS_CANDIDATE=1 OPERATION=fresh
    readlink() { echo /etc/resolv.conf; }
    dns_static_ifupdown() { [[ $1 == /etc/resolv.conf && $2 == "$(resolvectl dns)" ]]; }
    dns_link_profiles() { echo "ens3|ifupdown|/etc/network/interfaces|$LINK_DNS"; }
    deployment_snapshot() { mkdir "$2"; printf '%s\n' "${@:3}" >"$2/files"; }
    ufw() { echo inactive; }
    save_inventory
    grep -Fxq /etc/resolv.conf "$BACKUP/files"
    grep -Fxq /etc/network/interfaces "$BACKUP/files"
    grep -Fxq resolved-links "$BACKUP/stage/owner"
    dns_profiles "$BACKUP"
    dns_static_ifupdown() { return 1; }
    run dns_owner
    [ "$status" -ne 0 ]
    [[ $output == *'Unsupported per-link DNS owner'* ]]
}

@test "a static ifupdown profile changes only the nameservers without restarting the link" {
    local file="$BATS_TEST_TMPDIR/interfaces"
    static_link "$file"
    cp "$file" "$file.orig"
    dns_ifupdown_edit "$file" ens3 '192.0.2.53 192.0.2.54' >/dev/null
    cmp "$file" "$file.orig"
    printf 'ens3|ifupdown|%s|192.0.2.53 192.0.2.54\n' "$file" >"$BATS_TEST_TMPDIR/profiles"
    resolvectl() { echo "$*" >>"$BATS_TEST_TMPDIR/calls"; }
    dns_apply_profiles "$BATS_TEST_TMPDIR"
    grep -Fxq '    dns-nameservers 127.0.0.1' "$file"
    cmp <(grep -v 'dns-nameservers' "$file.orig") <(grep -v 'dns-nameservers' "$file")
    [ "$(cat "$BATS_TEST_TMPDIR/calls")" = 'dns ens3 127.0.0.1' ]
}

@test "ifupdown rejects a different owner, stale DNS, duplicate declarations and DHCP" {
    local file="$BATS_TEST_TMPDIR/interfaces"
    static_link "$file"
    ln -s "$file" "$file.link"
    run dns_ifupdown_edit "$file.link" ens3 '192.0.2.53 192.0.2.54'
    [ "$status" -eq 1 ]
    run dns_ifupdown_edit "$file" enp1s0 '192.0.2.53 192.0.2.54'
    [ "$status" -eq 1 ]
    run dns_ifupdown_edit "$file" ens3 '192.0.2.53'
    [ "$status" -eq 1 ]
    echo '    dns-nameservers 192.0.2.54' >>"$file"
    run dns_ifupdown_edit "$file" ens3 '192.0.2.53 192.0.2.54'
    [ "$status" -eq 1 ]
    static_link "$file"
    sed -i 's/inet static/inet dhcp/' "$file"
    run dns_ifupdown_edit "$file" ens3 '192.0.2.53 192.0.2.54'
    [ "$status" -eq 1 ]
}

@test "ifupdown rollback leaves unrelated resolver options intact" {
    local backup=$BATS_TEST_TMPDIR
    echo 'ens3|ifupdown|/etc/network/interfaces|192.0.2.53 192.0.2.54' >"$backup/profiles"
    echo 127.0.0.1 >"$backup/servers"
    resolvectl() {
        case "$*" in
            'dns ens3') echo "Link 2 (ens3): $(cat "$backup/servers")" ;;
            'dns ens3 192.0.2.53 192.0.2.54') echo "${*:3}" >"$backup/servers" ;;
            *) return 1 ;;
        esac
    }
    dns_restore_profiles "$backup"
    [ "$(cat "$backup/servers")" = '192.0.2.53 192.0.2.54' ]
}

@test "ifquery must accept the proposed DNS without changing any other field" {
    local file="$BATS_TEST_TMPDIR/interfaces"
    static_link "$file"
    ifquery() {
        if grep -q '127.0.0.1' "$3"; then echo 'address: 192.0.2.15'; else echo 'address: 192.0.2.14'; fi
        sed -nE 's/^ +(dns-nameservers) +(.+)/\1: \2/p' "$3"
    }
    run dns_ifupdown_edit "$file" ens3 '192.0.2.53 192.0.2.54'
    [ "$status" -eq 1 ]
    grep -Fq 'dns-nameservers 192.0.2.53 192.0.2.54' "$file"
}
