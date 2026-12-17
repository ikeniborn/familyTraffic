#!/usr/bin/env bash
DNS_LIB=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
DNS_SELECTION=${DNS_SELECTION-'["automatic",[],[]]'}

dns_tool() {
    python3 -B "$DNS_LIB/managed_dns.py" "$@"
}

prompt_managed_dns() {
    # Unattended fresh provisioning must not consume an existing confirmation.
    if [[ ! -t 0 && $# == 0 ]]; then return 0; fi
    DNS_SELECTION=$(dns_tool select "$@")
}

dns_probe() {
    dns_tool probe "$1"
}

dns_preflight() {
    dns_tool preflight "$1"
}

dns_routes_ok() {
    dns_tool routes
}

dns_opennebula_present() {
    local marker
    for marker in /etc/netplan/50-one-context.yaml /run/one-context /etc/one-context.d; do
        if [[ -e $marker || -L $marker ]]; then return 0; fi
    done
    return 1
}

dns_opennebula_owner() {
    python3 -B "$DNS_LIB/opennebula_dns.py" owner "$1"
}

dns_owner() {
    local target domains servers
    if dns_opennebula_present; then
        dns_opennebula_owner "${SAVED_DNS:-0}"
        return
    fi
    target=$(readlink -f /etc/resolv.conf) || return 1
    case "$target" in
        /etc/resolv.conf) [[ -f $target ]] || return 1 ;;
        /run/systemd/resolve/stub-resolv.conf|/run/systemd/resolve/resolv.conf)
            systemctl is-active --quiet systemd-resolved || return 1 ;;
        /run/NetworkManager/resolv.conf) systemctl is-active --quiet NetworkManager || return 1 ;;
        *) echo "Unsupported resolver owner: $target" >&2; return 1 ;;
    esac
    if systemctl is-active --quiet systemd-resolved; then
        domains=$(LC_ALL=C resolvectl domain) || return 1
        if grep -Ev '^[^:]+:[[:space:]]*(~\.)?[[:space:]]*$' <<<"$domains" | grep -q .; then
            echo 'Review split DNS before activation' >&2
            echo 'Run "resolvectl domain" and "resolvectl dns" to check for search domains or routes that need the current DNS servers.' >&2
            return 1
        fi
        if ! systemctl is-active --quiet NetworkManager; then
            servers=$(LC_ALL=C resolvectl dns) || return 1
            if grep -Eq '^Link .*:[[:space:]]+[^[:space:]]' <<<"$servers"; then
                if [[ $target == /run/systemd/resolve/* ]] &&
                    { systemctl is-active --quiet systemd-networkd || systemctl is-active --quiet networking; }; then
                    echo resolved-links
                    return 0
                fi
                echo 'Unsupported per-link DNS owner' >&2
                return 1
            fi
        fi
    fi
    if systemctl is-active --quiet NetworkManager; then
        echo NetworkManager
    elif [[ $target == /etc/resolv.conf ]] && ! grep -qiE 'generated|resolvconf' "$target"; then
        echo static
    elif [[ $target == /run/systemd/resolve/* ]]; then
        echo resolved
    else
        return 1
    fi
}

dns_match_owner() {
    printf '%s\n' "$2" | cmp -s - "$1/owner" || {
        echo 'DNS owner changed during staging. Check resolvectl dns, resolvectl domain and networkctl status.' >&2
        return 1
    }
}

dns_prepare() {
    local stage=$1 owner sockets package_output
    local -a options=()
    owner=$(dns_owner) || return 1
    if [[ -e $stage/owner || -L $stage/owner || $stage == "${BACKUP:-}/stage" ]]; then
        dns_match_owner "$stage" "$owner" || return 1
    else
        printf '%s\n' "$owner" >"$stage/owner" || return 1
    fi
    [[ $(timedatectl show -p NTPSynchronized --value) == yes ]] || { echo 'Synchronize host time first' >&2; return 1; }
    if [[ ${SAVED_DNS:-0} == 1 ]]; then
        systemctl is-active --quiet familytraffic-unbound || return 1
    elif systemctl is-active --quiet unbound || systemctl is-enabled --quiet unbound ||
         [[ -e /etc/unbound/familytraffic.conf || -e /etc/familytraffic-dns.nft ]]; then
        echo 'Existing resolver requires review' >&2
        return 1
    fi
    # The provider reader checked every socket and service PID during discovery.
    if [[ $owner != opennebula:* ]]; then
        sockets=$(ss -H -luntp 'sport = :53') || return 1
        if [[ ${SAVED_DNS:-0} == 1 ]]; then sockets=$(sed '/"unbound"/d' <<<"$sockets"); fi
        if grep -Ev '127\.0\.0\.5[34](%lo)?:53.*"systemd-resolve"|^$' <<<"$sockets" | grep -q .; then
            echo 'Port 53 has an unmanaged listener' >&2
            return 1
        fi
    fi
    echo 'Checking DNS packages and configuration...'
    # Keep warnings on stderr visible and replay package progress on failure.
    if ! package_output=$(install_dns_dependencies "${owner%%:*}"); then
        printf '%s\n' "$package_output" >&2
        return 1
    fi
    [[ -s /etc/ssl/certs/ca-certificates.crt ]] || return 1
    if [[ $owner == opennebula:* ]]; then
        python3 -B "$DNS_LIB/opennebula_dns.py" render "${owner#*:}" "$stage" || return 1
        options+=("suffix=${owner#*.}")
    elif ip -6 addr show dev lo | grep -q 'inet6 ::1/'; then
        options+=(ipv6)
    fi
    if unbound-checkconf -o discard-timeout /dev/null >/dev/null 2>&1; then options+=(discard-timeout); fi
    (umask 077; dns_tool stage "${options[@]}" <<<"$DNS_SELECTION" >"$stage/unbound.conf") || return 1
    unbound-checkconf "$stage/unbound.conf" || return 1
    dns_preflight "$stage/unbound.conf"
}
