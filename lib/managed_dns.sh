#!/usr/bin/env bash
DNS_LIB=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)

dns_probe() {
    python3 "$DNS_LIB/managed_dns.py" probe "$1"
}

dns_owner() {
    local target domains servers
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

dns_prepare() {
    local stage=$1 sockets
    local -a options=()
    dns_owner >"$stage/owner" || return 1
    [[ $(timedatectl show -p NTPSynchronized --value) == yes ]] || { echo 'Synchronize host time first' >&2; return 1; }
    sockets=$(ss -H -luntp 'sport = :53') || return 1
    if [[ ${SAVED_DNS:-0} == 1 ]]; then
        systemctl is-active --quiet familytraffic-unbound || return 1
        sockets=$(sed '/"unbound"/d' <<<"$sockets")
    elif systemctl is-active --quiet unbound || systemctl is-enabled --quiet unbound ||
         [[ -e /etc/unbound/familytraffic.conf || -e /etc/familytraffic-dns.nft ]]; then
        echo 'Existing resolver requires review' >&2
        return 1
    fi
    if grep -Ev '127\.0\.0\.5[34](%lo)?:53.*"systemd-resolve"|^$' <<<"$sockets" | grep -q .; then
        echo 'Port 53 has an unmanaged listener' >&2
        return 1
    fi
    install_dns_dependencies || return 1
    [[ -s /etc/ssl/certs/ca-certificates.crt ]] || return 1
    if ip -6 addr show dev lo | grep -q 'inet6 ::1/'; then options+=(ipv6); fi
    if unbound-checkconf -o discard-timeout /dev/null >/dev/null 2>&1; then options+=(discard-timeout); fi
    python3 "$DNS_LIB/managed_dns.py" render "${options[@]}" >"$stage/unbound.conf" || return 1
    unbound-checkconf "$stage/unbound.conf" || return 1
    dns_probe example.org
}
