#!/usr/bin/env bash
# Common utility functions for familytraffic

# Guard against double sourcing: modules source this directly rather than
# relying on the CLI's load order, so it can be reached more than once.
if [[ -n "${FAMILYTRAFFIC_COMMON_LOADED:-}" ]]; then
    return 0
fi
FAMILYTRAFFIC_COMMON_LOADED=1

# Write temp file content to target preserving inode (required for Docker bind mounts).
# Docker file bind mounts are tied to the file's inode. Using 'mv' replaces the
# directory entry with a new inode, so the container keeps seeing stale content.
# 'cat src > dst' writes into the existing file, preserving its inode.
#
# Pass a mode to restrict access before writing to a new or legacy target.
# Usage: write_preserving_inode "$temp_file" "$target_file" [mode]
write_preserving_inode() {
    local src="$1" dst="$2"
    if [[ ! -f "$src" ]]; then
        echo "write_preserving_inode: source not found: $src" >&2
        return 1
    fi
    if [[ -n ${3:-} ]]; then
        (umask 077; : >> "$dst") && chmod "$3" "$dst" || return 1
    fi
    cat "$src" > "$dst" && rm -f "$src"
}

# Validate an IPv4 or IPv6 address, with an optional CIDR prefix.
#
# The prefix range follows the address family: 0-32 for IPv4, 0-128 for IPv6.
# An earlier copy of this function in ufw_whitelist.sh capped every prefix at 32
# and so rejected ordinary IPv6 networks such as 2001:db8::/64; because the CLI
# sourced that module last, its version shadowed the correct one. Both modules
# now share this single definition.
#
# IPv6 matching is deliberately shape-based rather than exhaustive: it accepts
# the hex-group form used by the whitelists and rejects anything with characters
# outside that alphabet. Callers report their own error messages, so this stays
# silent and only returns a status.
#
# Usage: validate_ip "192.168.1.0/24"  |  validate_ip "2001:db8::/64"
validate_ip() {
    local ip="$1"

    [[ -z "$ip" ]] && return 1

    local addr="${ip%%/*}"
    local prefix=""
    if [[ "$ip" == *"/"* ]]; then
        prefix="${ip##*/}"
        [[ "$prefix" =~ ^[0-9]+$ ]] || return 1
    fi

    if [[ "$addr" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]; then
        local octet
        local -a octets
        IFS='.' read -ra octets <<< "$addr"
        for octet in "${octets[@]}"; do
            [[ "$octet" -gt 255 ]] && return 1
        done
        [[ -n "$prefix" && "$prefix" -gt 32 ]] && return 1
        return 0
    fi

    if [[ "$addr" =~ ^([0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}$ ]]; then
        [[ -n "$prefix" && "$prefix" -gt 128 ]] && return 1
        return 0
    fi

    return 1
}

# A client endpoint must be a single dotted-decimal IPv4 address, never a CIDR.
is_server_ipv4() {
    [[ $1 =~ ^[1-9][0-9]{0,2}(\.(0|[1-9][0-9]{0,2})){3}$ ]] &&
        [[ ${1%%.*} != 127 && ${1%%.*} -lt 224 ]] && validate_ip "$1"
}

get_server_public_ip() {
    local service ip
    for service in https://ifconfig.me/ip https://icanhazip.com https://api.ipify.org; do
        if ip=$(curl -4 -fsS --max-time 5 "$service" 2>/dev/null) && is_server_ipv4 "$ip"; then
            printf '%s\n' "$ip"
            return 0
        fi
    done
    echo 'Cannot detect a valid server IPv4 address. Check IPv4 connectivity and SERVER_IP.' >&2
    return 1
}

get_server_ip() {
    resolve_server_ipv4 "${ENV_FILE:-${VLESS_HOME:-/opt/familytraffic}/.env}"
}

resolve_server_ipv4() {
    local file=$1 ip
    if [[ -f $file ]]; then
        ip=$(sed -n 's/^SERVER_IP=//p' "$file") || return 1
        if is_server_ipv4 "$ip"; then
            printf '%s\n' "$ip"
            return 0
        fi
    fi
    get_server_public_ip
}

# dig can exit successfully on SERVFAIL. Require a successful DNS response.
check_proxy_aaaa() {
    local answer
    local -a resolver=()
    if [[ ${FT_MANAGED_DNS:-0} == 1 ]]; then resolver=(@127.0.0.1); fi
    if ! answer=$(dig +noall -q "$1" -t AAAA +comments +answer +time=4 +tries=1 "${resolver[@]}") ||
            [[ $answer != *'status: NOERROR,'* ]]; then
        echo "Cannot verify AAAA records for $1. Check DNS and retry." >&2
        return 1
    fi
    if awk '$4 == "AAAA" {found=1} END {exit !found}' <<< "$answer"; then
        echo "The proxy listens on IPv4 only. $1 has an AAAA record. Use a name with only an A record." >&2
        return 1
    fi
}
