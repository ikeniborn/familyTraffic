#!/usr/bin/env bash

write_dns_override() {
    printf 'services:\n  familytraffic:\n    dns: [127.0.0.1]\n' > "$1/docker-compose.dns.yml"
}

managed_compose() (
    local root=$1 policy=$2
    shift 2
    cd "$root" || return 1
    local -a files=(-f docker-compose.yml)
    case "$policy" in
        1) [[ -f docker-compose.dns.yml ]] || return 1
           files+=(-f docker-compose.dns.yml) ;;
        0) ;;
        *) echo "Invalid DNS policy" >&2; return 1 ;;
    esac
    if [[ -f docker-compose.security.yml ]]; then files+=(-f docker-compose.security.yml); fi
    docker compose "${files[@]}" "$@"
)

managed_lookup() {
    if [[ ${FT_MANAGED_DNS:-0} == 1 ]]; then
        dig +short @127.0.0.1 "$1" A
    elif [[ -n ${2:-} ]]; then
        dig +short "$1" "@$2"
    else
        dig +short "$1" A
    fi
}

managed_container_dns() {
    docker exec familytraffic cat /etc/resolv.conf |
        awk '$1=="nameserver"{if ($2!="127.0.0.1") bad=1; seen=1} END{exit bad || !seen}' &&
        docker exec familytraffic nslookup "$1" >/dev/null
}

stage_dns_consumers() {
    local root=$1 stage=$2 config=$2/config/xray_config.json
    jq '.dns.servers=["127.0.0.1"]' "$config" > "$stage/xray-dns.json" &&
        mv "$stage/xray-dns.json" "$config" || return 1
    if [[ -f $root/config/mtproxy/mtg.toml ]]; then
        sed -E 's|^([[:space:]]*dns[[:space:]]*=).*|\1 "udp://127.0.0.1"|' \
            "$root/config/mtproxy/mtg.toml" > "$stage/mtg.toml" || return 1
        grep -Eq '^[[:space:]]*dns *= "udp://127.0.0.1"$' "$stage/mtg.toml" || return 1
    fi
    write_dns_override "$stage"
}
