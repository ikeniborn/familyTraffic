#!/usr/bin/env bash
REINSTALL_LIB=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
source "$REINSTALL_LIB/service_modes.sh"

classify_deployment() {
    local root=$1 old=$2 item
    if [[ -e $root/.reinstall-pending || -L $root/.reinstall-pending ]]; then
        echo interrupted
    elif [[ -L $root || -L $old || -e $old/data/users.json || -e $old/.env || -d $old/config ]]; then
        echo conflict
    else
        for item in .env data keys config docker-compose.yml .version; do
            if [[ -e $root/$item || -L $root/$item ]]; then echo existing; return; fi
        done
        echo fresh
    fi
}

choose_operation() {
    local answer
    [[ -t 0 ]] || { echo 'Existing deployment. Use an interactive terminal and docs/INSTALLER_RECOVERY.md.' >&2; return 1; }
    case "$1" in
        existing) echo '1) Recover saved settings   2) Reinstall and select ports   3) Exit [default]' >&2 ;;
        interrupted) echo '1) Restore previous backup   2) Retry pending verification   3) Exit [default]' >&2 ;;
        *) echo 'Conflicting legacy deployment. See docs/INSTALLER_RECOVERY.md.' >&2; return 1 ;;
    esac
    while read -rt 90 -p '> ' answer; do
        case "$1/$answer" in
            existing/1) echo recover; return ;;
            existing/2) echo reinstall; return ;;
            interrupted/1) echo restore; return ;;
            interrupted/2) echo retry; return ;;
            */3|*/) break ;;
            *) echo 'Choose 1, 2 or 3. Press Enter to exit.' >&2 ;;
        esac
    done
    echo exit
}

ENDPOINT_KEYS=(FT_VLESS_PUBLIC_PORT FT_HTTPS_PROXY_PORT FT_SOCKS_TLS_PORT FT_HTTP_PLAIN_PORT FT_SOCKS_PLAIN_PORT)

preflight_ports() {
    local root=$1 key port sockets line pid owners='' ssh_info=${SSH_CONNECTION-}
    validate_service_settings || return 1
    if [[ -z $ssh_info ]] && declare -F current_ssh_connection >/dev/null; then
        ssh_info=$(current_ssh_connection) || return 1
    fi
    sockets=$(ss -H -ltnp) || return 1
    for key in "${ENDPOINT_KEYS[@]}"; do
        port=${!key-}
        [[ -n $port ]] || continue
        case "$port" in
            22|53|80|4443|844[3-6]|8448|10800|18118|10085|"${ssh_info##* }")
                echo "Reserved port $port" >&2; return 1 ;;
        esac
        while read -r line; do
            [[ -n $line ]] || continue
            if [[ -z $owners ]]; then
                owners=$(docker top familytraffic -eo pid,comm | awk '$2=="nginx"{print $1}') || return 1
            fi
            pid=$(grep -oE 'pid=[0-9]+' <<< "$line" | head -1)
            if [[ -z $pid ]] || ! grep -Fxq "${pid#pid=}" <<< "$owners" ||
                ! (load_service_settings "$root" && [[ ${!key} == "$port" ]]); then
                echo "Port $port already in use" >&2
                return 1
            fi
        done < <(awk -v port="$port" '$4 ~ (":" port "$")' <<< "$sockets")
    done
}

lock_deployment() {
    exec 200>/var/lock/familytraffic_deploy.lock || return 1
    flock -n 200 || return 1
    exec 201>/var/lock/familytraffic_users.lock || return 1
    flock -n 201 || { echo 'User update in progress' >&2; return 1; }
}

deployment_snapshot() {
    python3 "$REINSTALL_LIB/deployment_snapshot.py" "$@"
}
