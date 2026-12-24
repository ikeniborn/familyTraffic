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
                if [[ $target == /etc/resolv.conf ]] && dns_static_ifupdown "$target" "$servers"; then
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

dns_wait_time() {
    local remaining=$1 state
    while true; do
        state=$(timedatectl show -p NTPSynchronized --value) || return 2
        case $state in
            yes) return 0 ;;
            no) ;;
            *) return 2 ;;
        esac
        (( remaining > 0 )) || return 1
        if (( remaining == $1 )); then echo "Waiting up to $1 seconds for host time synchronization..." >&2; fi
        sleep 1 || return 2
        remaining=$((remaining - 1))
    done
}

dns_offer_ntp() (
    local file=$1 settings fallback answer state temp
    [[ ! -e $file && ! -L $file ]] || return 1
    systemctl is-active --quiet systemd-timesyncd || return 1
    settings=$(timedatectl show-timesync --all) || return 1
    grep -qx 'LinkNTPServers=' <<<"$settings" || return 1
    grep -qx 'SystemNTPServers=' <<<"$settings" || return 1
    if grep -q '^RuntimeNTPServers=.' <<<"$settings"; then return 1; fi
    fallback=$(sed -n 's/^FallbackNTPServers=//p' <<<"$settings")
    [[ $fallback =~ ^[a-zA-Z0-9.:[:blank:]-]+$ ]] || return 1

    echo "Cloudflare will receive time requests from this host. Existing fallback servers will follow Cloudflare." >&2
    echo "This change persists in $file even if a later installation step fails." >&2
    answer=$(prompt_yes_no 'Add Cloudflare NTP (162.159.200.1, 162.159.200.123) and restart systemd-timesyncd?' no) || return 1
    [[ $answer == yes ]] || return 1

    # The regular time service may have synchronized while the prompt was open.
    state=$(timedatectl show -p NTPSynchronized --value) || return 1
    [[ $state == yes ]] && return 0
    [[ $state == no ]] || return 1
    # The unprivileged timesyncd service must be able to traverse a new directory.
    (umask 022; mkdir -p "${file%/*}") || return 1
    temp=$(mktemp "$file.XXXXXX") || return 1
    # Publish without overwriting a concurrent change. Roll back only our own inode.
    trap '
        if [[ $file -ef $temp ]]; then
            echo "Time sync failed. Restoring the previous systemd-timesyncd configuration." >&2
            rm -- "$file" && systemctl restart systemd-timesyncd || echo "Check time service recovery and $file." >&2
        fi
        rm -f -- "$temp"
    ' EXIT
    printf '[Time]\nFallbackNTP=\nFallbackNTP=162.159.200.1 162.159.200.123 %s\n' "$fallback" >"$temp" || return 1
    chmod 644 "$temp" && ln -T "$temp" "$file" || return 1
    systemctl restart systemd-timesyncd && dns_wait_time 30 || return 1
    rm -- "$temp" || return 1
    trap - EXIT
    echo 'Host time synchronized. Cloudflare NTP fallback saved.' >&2
)

dns_require_time() {
    local result
    dns_wait_time 15 && return 0
    result=$?
    if [[ $result == 1 && -t 0 ]]; then
        dns_offer_ntp /etc/systemd/timesyncd.conf.d/60-familytraffic-ntp.conf && return 0
    fi
    echo 'Cannot confirm host time synchronization. Check timedatectl, your NTP service and outbound UDP port 123.' >&2
    echo 'Retry when timedatectl show -p NTPSynchronized --value prints yes. See docs/INSTALLER_RECOVERY.md.' >&2
    return 1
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
    dns_require_time || return 1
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
