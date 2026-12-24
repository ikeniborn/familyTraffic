#!/usr/bin/env bash
source "$(dirname "${BASH_SOURCE[0]}")/managed_dns.sh"

render_dns_guard() {
    python3 -B "$DNS_LIB/managed_dns.py" service guard
}

dns_guard_preflight() {
    local stage=$1
    if nft list table inet familytraffic_dns >"$stage/previous.nft" 2>/dev/null; then
        [[ ${SAVED_DNS:-0} == 1 ]] || { echo 'DNS table ownership conflict' >&2; return 1; }
    elif [[ ${SAVED_DNS:-0} == 1 ]]; then
        echo 'Missing managed DNS table' >&2
        return 1
    fi
    iptables --version | grep -q nf_tables || return 1
    if systemctl is-enabled --quiet nftables; then echo 'Review global nftables reload policy' >&2; return 1; fi
    render_dns_guard >"$stage/guard.nft" || return 1
    unshare -n nft -c -f "$stage/guard.nft" && nft -c -f "$stage/guard.nft"
}

dns_profile() {
    nmcli connection modify uuid "$2" ipv4.ignore-auto-dns "$3" ipv4.dns "$4" \
        ipv6.ignore-auto-dns "$5" ipv6.dns "$6" || return 1
    nmcli device reapply "$1"
}

render_networkd_dns() {
    cat <<'CONF'
[Network]
DNS=
DNS=127.0.0.1
[DHCPv4]
UseDNS=no
[DHCPv6]
UseDNS=no
[IPv6AcceptRA]
UseDNS=no
CONF
}

# Check the effective ifupdown settings before changing a single static DNS line.
dns_ifupdown_edit() {
    local file=$1 dev=$2 servers=$3 line change current proposed
    [[ -f $file && ! -L $file ]] || return 1
    line=$(awk -v dev="$dev" '
        $1 == "iface" {
            active = ($2 == dev)
            if (active && (++count != 1 || $3 != "inet" || $4 != "static" || NF != 4)) exit 1
            next
        }
        $1 ~ /^(auto|allow-|source|mapping)/ {active=0}
        active && $1 ~ /^dns-nameserver/ {
            if (number || $1 != "dns-nameservers") exit 1
            number=NR
        }
        END {if (!number) exit 1; print number}
    ' "$file") || return 1
    change="${line}s/^([[:space:]]*dns-nameservers)[[:space:]]+.*$/\\1 127.0.0.1/"
    current=$(ifquery --no-mappings -i "$file" "$dev") || return 1
    grep -Fxq "dns-nameservers: $servers" <<< "$current" || return 1
    proposed=$(ifquery --no-mappings -i <(sed -E "$change" "$file") "$dev") || return 1
    [[ $proposed == "${current/"dns-nameservers: $servers"/"dns-nameservers: 127.0.0.1"}" ]] || return 1
    printf '%s\n' "$change"
}

# Verify the owner of each DNS-bearing link, even when both services run.
dns_link_profiles() {
    local list line dev servers file dropin info found=0
    local link='^Link [0-9]+ \(([a-zA-Z0-9_][a-zA-Z0-9_.-]*)\):[[:space:]]+([0-9a-fA-F.: ]+)$'
    if (( $# )); then
        list=$1
    else
        list=$(LC_ALL=C resolvectl dns) || return 1
    fi
    while IFS= read -r line; do
        [[ $line == Global:* || $line =~ ^Link.*\):[[:space:]]*$ ]] && continue
        [[ $line =~ $link ]] || { echo 'Unsupported resolver address or interface name' >&2; return 1; }
        dev=${BASH_REMATCH[1]} servers=${BASH_REMATCH[2]}
        info=''
        if systemctl is-active --quiet systemd-networkd; then
            info=$(networkctl status --json=short "$dev") || return 1
        fi
        if systemctl is-active --quiet networking && command -v ifquery >/dev/null &&
            [[ $(ifquery --no-mappings --state "$dev" 2>/dev/null) == "$dev=$dev" ]]; then
            file=/etc/network/interfaces
            if [[ -n $info ]] && ! jq -e --arg dev "$dev" '
                .Name == $dev and .AdministrativeState == "unmanaged" and .NetworkFile == null
            ' <<< "$info" >/dev/null; then
                echo "Conflicting link owners for $dev" >&2
                return 1
            fi
            if [[ ! -x /etc/network/if-up.d/resolved || $(stat -c '%u:%h' "$file") != 0:1 ]] ||
                ! dns_ifupdown_edit "$file" "$dev" "$servers" >/dev/null; then
                echo "Review static ifupdown DNS settings for $dev" >&2
                return 1
            fi
            printf '%s|ifupdown|%s|%s\n' "$dev" "$file" "$servers"
            found=1
            continue
        fi
        file=$(jq -er --arg dev "$dev" --arg saved "${SAVED_DNS:-0}" '
            select(.Name == $dev and .AdministrativeState == "configured" and (.DNS | length) > 0)
            | select(all(.DNSSettings[]?, .RouteDomains[]?, .SearchDomains[]?; .ConfigSource != "runtime"))
            | select(all(.DNS[]; .ConfigSource == "static" or .ConfigSource == "DHCPv4"
                or .ConfigSource == "DHCPv6" or .ConfigSource == "NDisc"
                or (.ConfigSource == "runtime" and $saved == "1" and .Address == [127,0,0,1])))
            | .NetworkFile' <<< "$info") || { echo "Unsupported per-link DNS owner for $dev" >&2; return 1; }
        [[ $file =~ ^/(etc|run|usr/lib|lib)/systemd/network/[a-zA-Z0-9_.-]+\.network$ ]] || return 1
        dropin="/etc/systemd/network/${file##*/}.d/99-familytraffic-dns.conf"
        if [[ -e $dropin || -L $dropin ]]; then
            if [[ ${SAVED_DNS:-0} != 1 || -L $dropin || ! -f $dropin ]] || ! cmp -s "$dropin" <(render_networkd_dns); then
                echo "Conflicting networkd DNS configuration for $dev" >&2
                return 1
            fi
        fi
        printf '%s|networkd|%s|%s\n' "$dev" "$dropin" "$servers"
        found=1
    done <<< "$list"
    [[ $found == 1 ]]
}

# A static resolv.conf can mirror the same DNS that ifupdown supplies to resolved.
dns_static_ifupdown() {
    local file=$1 list=$2 profile servers
    [[ ! -L $file && $(stat -c '%u:%h:%a' "$file") =~ ^0:1:[46][04][04]$ ]] || return 1
    profile=$(dns_link_profiles "$list") || return 1
    [[ $profile != *$'\n'* && $profile == *'|ifupdown|/etc/network/interfaces|'* ]] || return 1
    servers=$(awk '
        NF == 0 {next}
        $1 != "nameserver" || NF != 2 {exit 1}
        {printf "%s%s", sep, $2; sep=" "}
    ' "$file") || return 1
    [[ -n $servers && $servers == "${profile##*|}" && $(grep '^Global:' <<<"$list") == "Global: $servers" ]]
}

dns_profiles() {
    local backup=$1 list dev uuid type field value owner
    owner=$(cat "$backup/stage/owner") || return 1
    if [[ $owner == resolved-links ]]; then
        list=$(dns_link_profiles) || return 1
        [[ $list == "$(cat "$backup/profiles")" ]] || { echo 'Network DNS changed during staging' >&2; return 1; }
        return 0
    fi
    [[ ! -e $backup/profiles ]] || return 1
    : >"$backup/profiles" || return 1
    [[ $owner == NetworkManager ]] || return 0
    list=$(nmcli -t -f DEVICE,UUID,TYPE connection show --active) || return 1
    while IFS=: read -r dev uuid type; do
        case "$type" in
            loopback|bridge|veth) continue ;;
            802-3-ethernet|802-11-wireless|ethernet|wifi) ;;
            *) echo "Unsupported DNS profile $type" >&2; return 1 ;;
        esac
        [[ $uuid =~ ^[0-9a-f-]+$ && -n $dev ]] || return 1
        printf '%s|%s' "$dev" "$uuid" >>"$backup/profiles"
        for field in ipv4.ignore-auto-dns ipv4.dns ipv6.ignore-auto-dns ipv6.dns; do
            value=$(nmcli -g "$field" --escape no connection show uuid "$uuid") || return 1
            printf '|%s' "$value" >>"$backup/profiles"
        done
        printf '\n' >>"$backup/profiles"
    done <<< "$list"
    [[ -s $backup/profiles ]]
}

dns_apply_profiles() {
    local backup=$1 dev uuid file servers change _
    while IFS='|' read -r dev uuid file servers _; do
        if [[ $uuid == ifupdown ]]; then
            change=$(dns_ifupdown_edit "$file" "$dev" "$servers") || return 1
            sed -Ei "$change" "$file" || return 1
            ifquery --no-mappings -i "$file" "$dev" | grep -Fxq 'dns-nameservers: 127.0.0.1' || return 1
        elif [[ $uuid == networkd ]]; then
            # Persist DNS for the next boot. A networkctl reload could disrupt SSH.
            install -D -m 644 <(render_networkd_dns) "$file" || return 1
        else
            dns_profile "$dev" "$uuid" yes 127.0.0.1 yes '' || return 1
            continue
        fi
        resolvectl dns "$dev" 127.0.0.1 || return 1
    done < "$backup/profiles"
}

dns_restore_profiles() {
    local backup=$1 dev uuid auto4 v4 auto6 v6 current
    local -a servers
    while IFS='|' read -r dev uuid auto4 v4 auto6 v6; do
        if [[ $uuid == networkd || $uuid == ifupdown ]]; then
            if [[ $uuid == networkd && $SAVED_DNS == 0 ]]; then resolvectl revert "$dev" || return 1; fi
            current=$(LC_ALL=C resolvectl dns "$dev") || return 1
            if [[ ${current#*: } != "$v4" ]]; then
                # After an interrupted reboot, networkd can still hold the staged profile.
                read -ra servers <<< "$v4"
                resolvectl dns "$dev" "${servers[@]}" || return 1
                current=$(LC_ALL=C resolvectl dns "$dev") || return 1
                [[ ${current#*: } == "$v4" ]] || return 1
            fi
        else
            dns_profile "$dev" "$uuid" "$auto4" "$v4" "$auto6" "$v6" || return 1
            [[ $(nmcli -g ipv4.dns --escape no connection show uuid "$uuid") == "$v4" &&
               $(nmcli -g ipv6.dns --escape no connection show uuid "$uuid") == "$v6" ]] || return 1
        fi
    done < "$backup/profiles"
}

# The transaction snapshots this inventory before staging the resolver.
# shellcheck disable=SC2034
DNS_PATHS=(
    /etc/resolv.conf /etc/unbound/familytraffic.conf /etc/familytraffic-dns.nft
    /etc/systemd/system/familytraffic-dns-guard.service
    /etc/systemd/system/familytraffic-unbound.service
    /etc/systemd/system/docker.service.d/99-familytraffic-dns.conf
    /etc/systemd/resolved.conf.d/99-familytraffic.conf
)
DNS_OPENNEBULA_HOOKS=(/etc/one-context.d/{loc-11,net-16}-familytraffic-dns)

dns_opennebula_lock() (
    local lock=$1
    shift
    [[ -d ${lock%/*} && ! -L ${lock%/*} && -O ${lock%/*} && $(stat -c %a "${lock%/*}") == 7[0145][0145] ]] || return 1
    mkdir -- "$lock" || { echo 'OpenNebula context is busy' >&2; return 1; }
    trap 'rmdir -- "$lock" || exit 1' EXIT
    trap 'exit 1' INT TERM HUP
    "$@"
)

dns_with_context_lock() {
    local owner=$1
    shift
    if [[ $owner == opennebula:* ]]; then
        dns_opennebula_lock /run/one-context/one-context.lock "$@"
    else
        "$@"
    fi
}

# A partial activation can leave either hook absent. Never replace another writer.
dns_opennebula_check_hooks() {
    local stage=$1 expected=${2:-} file
    for file in "${DNS_OPENNEBULA_HOOKS[@]}"; do
        [[ -d ${file%/*} && ! -L ${file%/*} && -O ${file%/*} && $(stat -c %a "${file%/*}") == 7[0145][0145] ]] || return 1
        if [[ ! -e $file && ! -L $file ]]; then
            [[ $expected != 1 ]] || { echo 'Missing restored OpenNebula DNS hook' >&2; return 1; }
            continue
        fi
        if [[ $expected == 0 || ! -f $file || -L $file || ! -O $file || $(stat -c '%a:%h' "$file") != 755:1 ]] ||
            ! cmp -s "$file" "$stage/${file##*/}"; then
            echo 'OpenNebula DNS conflict. Review the existing provider hooks.' >&2
            return 1
        fi
    done
}

dns_install_atomic() (
    local mode=$1 source=$2 target=$3 temporary
    temporary=$(mktemp "${target%/*}/.familytraffic-dns.XXXXXX") || return 1
    trap 'rm -f -- "$temporary" || exit 1' EXIT
    trap 'exit 1' INT TERM HUP
    install -m "$mode" "$source" "$temporary" || return 1
    if [[ ${4:-} == create ]]; then
        # GNU mv can return success when an existing hook prevents the rename.
        mv -nT -- "$temporary" "$target" || return 1
        [[ ! -e $temporary && ! -L $temporary ]] || {
            echo 'OpenNebula DNS conflict. A provider hook appeared during installation.' >&2
            return 1
        }
    else
        mv -fT "$temporary" "$target"
    fi
)

dns_opennebula_install_hooks() {
    local stage=$1 file
    if [[ $SAVED_DNS == 1 ]]; then
        dns_opennebula_check_hooks "$stage" 1
        return
    fi
    for file in "${DNS_OPENNEBULA_HOOKS[@]}"; do
        dns_install_atomic 755 "$stage/${file##*/}" "$file" create || return 1
    done
}

render_dns_guard_unit() {
    python3 -B "$DNS_LIB/managed_dns.py" service guard-unit "${1%%:*}"
}

dns_activate() {
    local stage=$1 backup=$2 owner
    owner=$(cat "$stage/owner") || return 1
    dns_install_atomic 600 "$stage/unbound.conf" /etc/unbound/familytraffic.conf || return 1
    # Reuse the verified provider boot files while replacing only the resolver policy.
    if [[ $owner != opennebula:* || ${SAVED_DNS:-0} != 1 ]]; then
        install -m 600 "$stage/guard.nft" /etc/familytraffic-dns.nft || return 1
        render_dns_guard_unit "$owner" >/etc/systemd/system/familytraffic-dns-guard.service || return 1
        python3 -B "$DNS_LIB/managed_dns.py" service unbound-unit >/etc/systemd/system/familytraffic-unbound.service || return 1
        install -d /etc/systemd/system/docker.service.d || return 1
        python3 -B "$DNS_LIB/managed_dns.py" service docker-dropin >/etc/systemd/system/docker.service.d/99-familytraffic-dns.conf || return 1
        if [[ $owner == opennebula:* ]]; then
            chmod 644 /etc/systemd/system/{familytraffic-dns-guard.service,familytraffic-unbound.service,docker.service.d/99-familytraffic-dns.conf} || return 1
        fi
    fi
    systemctl daemon-reload || return 1
    systemctl enable familytraffic-dns-guard familytraffic-unbound || return 1
    # Replacing the table must not stop units that require the guard.
    nft -f "$stage/guard.nft" || return 1
    systemctl start familytraffic-dns-guard || return 1
    if [[ $owner == opennebula:* ]]; then
        dns_opennebula_install_hooks "$stage" || return 1
        install -d /etc/systemd/resolved.conf.d || return 1
        dns_install_atomic 644 "$stage/resolved.conf" /etc/systemd/resolved.conf.d/99-familytraffic.conf || return 1
        systemctl restart familytraffic-unbound || return 1
        systemctl restart systemd-resolved || return 1
        dns_install_atomic 644 "$stage/resolv.conf" /etc/resolv.conf
        return
    fi
    systemctl restart familytraffic-unbound || return 1
    if systemctl is-active --quiet systemd-resolved; then
        install -d /etc/systemd/resolved.conf.d || return 1
        printf '[Resolve]\nDNS=\nDNS=127.0.0.1\nFallbackDNS=\nDomains=~.\n' \
            >/etc/systemd/resolved.conf.d/99-familytraffic.conf || return 1
        systemctl restart systemd-resolved || return 1
    fi
    dns_apply_profiles "$backup" || return 1
    if [[ ! -L /etc/resolv.conf ]] && ! grep -qi 'Generated by NetworkManager' /etc/resolv.conf; then
        printf 'nameserver 127.0.0.1\n' >/etc/resolv.conf.ft-new && chmod 644 /etc/resolv.conf.ft-new &&
            mv -fT /etc/resolv.conf.ft-new /etc/resolv.conf || return 1
    fi
}

dns_local_ok() {
    local table servers proto current backup=${1:-${BACKUP:-}}
    unbound-checkconf /etc/unbound/familytraffic.conf >/dev/null || return 1
    systemctl is-active --quiet familytraffic-unbound || return 1
    table=$(nft list table inet familytraffic_dns) || return 1
    [[ $table == *"hook output"* ]] || return 1
    for proto in tcp udp; do
        [[ $table == *"oifname != \"lo\" $proto dport 53 drop"* ]] || return 1
    done
    if [[ -n $backup && -f $backup/stage/owner ]] && grep -q '^opennebula:' "$backup/stage/owner" || dns_opennebula_present; then
        systemctl is-active --quiet familytraffic-dns-guard || return 1
        current=$(dns_opennebula_owner 1) || return 1
        if [[ -n $backup ]]; then dns_match_owner "$backup/stage" "$current" || return 1; fi
        return 0
    fi
    for proto in tcp udp; do
        ss -H -ln -A "$proto" 'sport = :53' | grep -q '127.0.0.1:53' || return 1
    done
    servers=$(awk '$1=="nameserver"{print $2}' /etc/resolv.conf)
    [[ -n $servers ]] && ! grep -Ev '^127\.0\.0\.(1|53)$' <<<"$servers" | grep -q . || return 1
    if systemctl is-active --quiet systemd-resolved; then
        servers=$(resolvectl dns) || return 1
        if grep -Ev '^[^:]+:[[:space:]]*(127\.0\.0\.1[[:space:]]*)*$' <<<"$servers" | grep -q .; then return 1; fi
    fi
}

dns_lookup_ok() {
    dig +time=4 +tries=1 +short @127.0.0.1 "$1" A | grep -Eq '^[0-9.]+$' &&
        getent ahostsv4 "$1" >/dev/null
}

dns_check() {
    local result
    dns_local_ok || return 1
    dns_lookup_ok "$1" && return 0
    if dns_probe "$1"; then
        dns_lookup_ok "$1" && return 0
        return 1
    else
        result=$?
        [[ $result == 2 ]] || echo 'Inconclusive upstream probe' >&2
        return 2
    fi
}

dns_restored_resolver() {
    [[ $(readlink -f /etc/resolv.conf) == "$(cat "$1/resolv-target")" ]] || return 1
    cmp -s /etc/resolv.conf "$1/resolv-content"
}

# The outer transaction restores the snapshotted files before calling this function.
dns_restore() {
    local backup=$1 owner='' current
    if [[ -f $backup/stage/owner ]]; then owner=$(cat "$backup/stage/owner") || return 1; fi
    if [[ $owner == opennebula:* ]]; then
        # The guest agent could have run during application recovery.
        dns_opennebula_check_hooks "$backup/stage" "$SAVED_DNS" || return 1
        dns_restored_resolver "$backup" || return 1
    fi
    systemctl daemon-reload || return 1
    if [[ $SAVED_DNS == 1 ]]; then
        {
            if [[ $owner == opennebula:* ]]; then echo 'add table inet familytraffic_dns'; fi
            echo 'delete table inet familytraffic_dns'
            cat "$backup/stage/previous.nft"
        } | nft -f - || return 1
        systemctl restart familytraffic-unbound || return 1
    fi
    dns_restore_profiles "$backup" || return 1
    if [[ $owner == opennebula:* ]] || systemctl is-active --quiet systemd-resolved; then
        systemctl restart systemd-resolved || return 1
    fi
    dns_restored_resolver "$backup" || return 1
    if [[ $SAVED_DNS == 1 ]]; then dns_local_ok "$backup" || return 1; return 0; fi
    if systemctl is-active --quiet familytraffic-unbound; then systemctl stop familytraffic-unbound || return 1; fi
    if [[ $owner == opennebula:* ]]; then
        current=$(dns_opennebula_owner restoring) || return 1
        dns_match_owner "$backup/stage" "$current" || return 1
        if systemctl is-enabled --quiet familytraffic-dns-guard; then
            systemctl disable familytraffic-dns-guard || return 1
        fi
        deployment_snapshot restore-guard "$backup" || return 1
        systemctl daemon-reload || return 1
    fi
    echo 'Restoring previous resolver policy. External plaintext DNS may resume.' >&2
    if systemctl is-active --quiet familytraffic-dns-guard; then systemctl stop familytraffic-dns-guard || return 1; fi
    if nft list table inet familytraffic_dns >/dev/null 2>&1; then nft delete table inet familytraffic_dns || return 1; fi
}
