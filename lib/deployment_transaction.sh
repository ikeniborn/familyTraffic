#!/usr/bin/env bash
source "$(dirname "${BASH_SOURCE[0]}")/reinstall_endpoints.sh"
source "$REINSTALL_LIB/managed_compose.sh"
source "$REINSTALL_LIB/dns_policy.sh"
source "$REINSTALL_LIB/fail2ban_setup.sh"
DNS_CONFIG=/etc/unbound/familytraffic.conf

finish_activation() {
    case "$1" in
        0) if commit_generation; then return 0; fi
           restore_generation || return 2
           return 1 ;;
        1) restore_generation || return 2
           return 1 ;;
        *) retain_pending || return 2
           return 2 ;;
    esac
}

phase() {
    deployment_snapshot checkpoint "$BACKUP" "$1"
}

commit_generation() {
    local env_file=$DEPLOY_ROOT/.env
    if [[ $FT_DNS_CANDIDATE == 1 ]]; then
        dns_match_candidate || return 1
        python3 -B - "$REINSTALL_LIB" "$env_file" "$BACKUP/stage/unbound.conf" <<'PY' || return 1
import sys
from pathlib import Path
sys.path.insert(0,sys.argv[1])
from deployment_snapshot import atomic, digest
path = Path(sys.argv[2])
lines = [line for line in path.read_text().splitlines()
         if not line.startswith(("FT_MANAGED_DNS=", "FT_DNS_CONFIG_SHA256="))]
lines += ["FT_MANAGED_DNS=1", "FT_DNS_CONFIG_SHA256=" + digest(Path(sys.argv[3]))]
atomic(path, ("\n".join(lines) + "\n").encode())
PY
    fi
    phase committed || return 1
    rm -f "$DEPLOY_ROOT/.reinstall-pending" || return 1
    echo 'Deployment verified.'
    show_selected_services "$FT_SERVICE_MODE"
    if [[ $FT_DNS_CANDIDATE == 1 ]]; then echo '  DNS: Encrypted and cached'; fi
    echo "  Backup: $BACKUP"
}

retain_pending() {
    echo "Verification incomplete. Guard retained. Retry from install.sh. Backup: $BACKUP" >&2
    phase pending
}

validate_inventory() {
    deployment_snapshot verify "$BACKUP" || return 1
    verify_inventory_seal
}

verify_inventory_seal() {
    (cd "$BACKUP" && sha256sum --quiet -c inventory.sha256)
}

dns_match_candidate() {
    if ! verify_inventory_seal || ! cmp -s "$BACKUP/stage/unbound.conf" "$DNS_CONFIG"; then
        echo 'Active DNS configuration differs from the verified candidate.' >&2
        return 1
    fi
}

seal_inventory() (
    cd "$BACKUP" || return 1
    local -a required=(checksum operation ufw)
    if [[ $OPERATION != fresh ]]; then required+=(image); fi
    if [[ $FT_DNS_CANDIDATE == 1 ]]; then
        required+=(resolv-target resolv-content profiles stage/previous.nft stage/owner stage/unbound.conf)
        if grep -q '^opennebula:' stage/owner; then
            required+=(stage/{guard.nft,resolved.conf,resolv.conf} stage/{loc-11,net-16}-familytraffic-dns)
        fi
    fi
    sha256sum "${required[@]}" >inventory.sha256 && sync -f .
)

restore_snapshot() {
    local owner=$1 unit operation=restore
    if [[ $owner == opennebula:* ]]; then dns_opennebula_check_hooks "$BACKUP/stage" || return 1; fi
    if [[ -e $BACKUP/dns-started && $SAVED_DNS == 0 ]]; then
        for unit in familytraffic-unbound familytraffic-dns-guard; do
            if [[ $owner == opennebula:* && $unit == familytraffic-dns-guard ]]; then
                operation=restore-guarded
                continue
            fi
            if systemctl is-enabled --quiet "$unit"; then systemctl disable "$unit" || return 1; fi
        done
    fi
    deployment_snapshot "$operation" "$BACKUP"
}

restore_generation() {
    local running owner=''
    echo "Restoring from $BACKUP" >&2
    validate_inventory || return 1
    phase restoring || return 1
    if [[ -e $BACKUP/services-started ]]; then
        running=$(docker ps -aq --filter 'name=^/familytraffic$') || return 1
        if [[ -n $running ]]; then
            [[ $(docker inspect --format '{{ index .Config.Labels "com.docker.compose.project.working_dir" }}' "$running") == "$DEPLOY_ROOT" ]] || return 1
            docker stop "$running" >/dev/null || return 1
            if [[ $OPERATION == fresh ]]; then docker rm "$running" >/dev/null || return 1; fi
        fi
    fi
    if [[ -e $BACKUP/dns-started && -f $BACKUP/stage/owner ]]; then
        owner=$(cat "$BACKUP/stage/owner") || return 1
    fi
    if [[ -e $BACKUP/dns-started || -e $BACKUP/services-started ]]; then
        dns_with_context_lock "$owner" restore_snapshot "$owner" || return 1
    fi
    if [[ -e $BACKUP/services-started ]]; then
        if grep -q '^Status: active' "$BACKUP/ufw"; then
            ufw --force enable && ufw reload || return 1
        elif [[ $OPERATION == fresh ]]; then
            ufw --force disable || return 1
        fi
        if [[ -f $BACKUP/jail-active ]]; then
            fail2ban-client -t >/dev/null && reload_fail2ban || return 1
        elif [[ $OPERATION == fresh ]] && systemctl is-active --quiet fail2ban; then
            systemctl stop fail2ban || return 1
        fi
        if [[ $OPERATION != fresh ]]; then
            restore_endpoints "$DEPLOY_ROOT" "$BACKUP" || return 1
            verify_health || return 1
        fi
    fi
    if [[ -e $BACKUP/dns-started ]]; then
        dns_with_context_lock "$owner" dns_restore "$BACKUP" || return 1
    fi
    phase restored || return 1
    rm -f "$DEPLOY_ROOT/.reinstall-pending" || return 1
    echo 'Previous deployment restored.' >&2
}

confirm_deployment() {
    local answer action dns=Enable
    case "$1" in
        reinstall) action='Reinstall' ;;
        recover) action='Recover saved settings' ;;
        retry) action='Retry verification' ;;
        restore) action='Restore previous backup' ;;
        *) return 1 ;;
    esac
    if [[ $1 == restore ]]; then
        echo '  DNS: Restore previous settings'
    elif [[ $FT_DNS_CANDIDATE == 1 ]]; then
        if [[ $SAVED_DNS == 1 || $1 == retry ]]; then dns=Keep; fi
        dns_tool summary <<<"$DNS_SELECTION" || return 1
        echo "  DNS: $dns encrypted DNS and caching for the whole server"
        echo '       External TCP/UDP 53 is blocked for all applications.'
        echo '       Docker requires the DNS guard. It stays on during DNS outages.'
    else
        echo '  DNS: Unchanged'
    fi
    echo "  Backup: $BACKUP"
    echo
    if [[ $1 == restore ]]; then
        echo 'Services may be interrupted during restoration.'
    else
        echo 'Services may be interrupted. Local failures trigger rollback.'
    fi
    if [[ $FT_DNS_CANDIDATE == 1 && $SAVED_DNS == 0 ]]; then
        echo 'Restoring the backup may re-enable plaintext DNS.'
    fi
    echo
    while read -rt 90 -p "$action? Type yes (any case) or press Enter to cancel: " answer; do
        case ${answer,,} in
            yes) return 0 ;;
            n|no|'') break ;;
            *) echo 'Type the full word yes (any case) or no to cancel.' >&2 ;;
        esac
    done
    echo 'Operation cancelled. No changes applied.' >&2
    return 1
}

deployment_fingerprint() {
    (cd "$1" && sha256sum .env docker-compose.yml data/users.json config/nginx/nginx.conf config/xray_config.json)
}

save_inventory() {
    local root=$DEPLOY_ROOT file owner links=''
    local -A overrides=()
    local -a paths=("$root"/{.env,config,keys,lib,scripts,data,docker-compose.yml,docker-compose.security.yml,docker-compose.dns.yml}
        /etc/ufw/{user.rules,user6.rules,ufw.conf} /etc/default/ufw
        /etc/fail2ban/{jail.d/familytraffic-proxy-auth.conf,filter.d/familytraffic-proxy-auth.conf}
        /etc/logrotate.d/{familytraffic-proxy-auth,familytraffic-xray}
        /usr/local/bin/{familytraffic,familytraffic-external-proxy}
        /usr/local/sbin/{familytraffic-security,familytraffic-mtproxy})
    for file in /etc/fail2ban/jail.{conf,local} /etc/fail2ban/jail.d/*.{conf,local}; do
        [[ -f $file && $file != */familytraffic-proxy-auth.conf ]] || continue
        if grep -Eq '^\[(vless-http|vless-socks5|familytraffic-(socks5|http)(-notls)?)\]' "$file"; then
            paths+=("$file" "$file.disabled" "$file.ft-security-backup")
        fi
    done
    if [[ $OPERATION == fresh ]]; then
        paths+=("$root"/{.version,logs,fake-site,docs,tests} /usr/local/lib/familytraffic/acme-hook
            /etc/logrotate.d/familytraffic-certbot-renew /etc/fail2ban/jail.d/familytraffic-sshd.local)
    fi
    if [[ -n ${DOMAIN:-} ]]; then
        [[ $DOMAIN =~ ^[a-zA-Z0-9][a-zA-Z0-9.-]+$ ]] || return 1
        paths+=("/etc/letsencrypt/live/$DOMAIN" "/etc/letsencrypt/archive/$DOMAIN" "/etc/letsencrypt/renewal/$DOMAIN.conf")
    fi
    if [[ $FT_DNS_CANDIDATE == 1 ]]; then
        paths+=("${DNS_PATHS[@]}")
        owner=$(dns_owner) || return 1
        if [[ $owner == opennebula:* ]]; then
            paths+=("${DNS_OPENNEBULA_HOOKS[@]}")
        elif [[ $owner == resolved-links ]]; then
            links=$(dns_link_profiles) || return 1
            # A single network file can cover several interfaces.
            while IFS='|' read -r _ _ file _; do overrides["$file"]=1; done <<< "$links"
            paths+=("${!overrides[@]}")
        fi
    fi
    deployment_snapshot snapshot "$BACKUP" "${paths[@]}" || return 1
    if [[ -n $links ]]; then printf '%s\n' "$links" >"$BACKUP/profiles" || return 1; fi
    LC_ALL=C ufw status numbered >"$BACKUP/ufw" || return 1
    if systemctl is-active --quiet fail2ban; then touch "$BACKUP/jail-active" || return 1; fi
    printf '%s\n' "$OPERATION" "$SAVED_DNS" "$FT_DNS_CANDIDATE" >"$BACKUP/operation" || return 1
    mkdir -m 700 "$BACKUP/stage" || return 1
    if [[ $FT_DNS_CANDIDATE == 1 ]]; then printf '%s\n' "$owner" >"$BACKUP/stage/owner" || return 1; fi
}

verify_health() {
    local state
    for _ in {1..45}; do
        state=$(docker inspect --format '{{.State.Health.Status}}' familytraffic) || return 1
        [[ $state != healthy ]] || return 0
        [[ $state == starting ]] || return 1
        sleep 2
    done
    echo 'Container health check timed out' >&2
    return 1
}

check_generation() {
    local name=example.org connection peer ssh_port status=0
    load_service_settings "$DEPLOY_ROOT" || return 1
    connection=$(current_ssh_connection) || return 1
    if [[ -n $connection ]]; then
        peer=${connection%% *}
        ssh_port=${connection##* }
        verify_ssh_firewall_rules "$peer" "$ssh_port" || return 1
    fi
    if [[ $OPERATION != fresh ]]; then
        cmp "$BACKUP/stage/data/users.json" "$DEPLOY_ROOT/data/users.json" || return 1
        diff -qr --no-dereference "$BACKUP/stage/data/clients" "$DEPLOY_ROOT/data/clients" |
            grep -v "^Only in $DEPLOY_ROOT/data/clients" >"$BACKUP/export-diff" || true
        [[ ! -s $BACKUP/export-diff ]] || return 1
    fi
    if [[ $FT_DNS_CANDIDATE == 1 ]]; then
        dns_match_candidate || return 1
        dns_check "$name" || return $?
    fi
    check_deployed_services "$name" || status=$?
    # An upstream outage must keep the guard even if a service check failed.
    if [[ $FT_DNS_CANDIDATE == 1 && $status != 2 ]]; then
        dns_routes_ok || return $?
    fi
    return "$status"
}

check_deployed_services() {
    local name=$1
    verify_selected_listeners || return 1
    if [[ -n $FT_VLESS_PUBLIC_PORT ]]; then
        # Fresh installations validate Xray in verify_installation below.
        if [[ $OPERATION != fresh ]]; then
            docker exec familytraffic /usr/bin/xray run -test -config /etc/xray/config.json >/dev/null 2>&1 || return 1
        fi
        docker exec familytraffic nginx -t >/dev/null 2>&1 || return 1
        ss -4 -H -ltn 'sport = :8443' | grep -q . || return 1
        LC_ALL=C ufw status | grep -Eq "^$FT_VLESS_PUBLIC_PORT/tcp +ALLOW" || return 1
    fi
    if [[ $FT_DNS_CANDIDATE == 1 ]] && ! managed_container_dns "$name"; then
        dns_check "$name" || return $?
        return 1
    fi
    verify_health || return 1
    if [[ $OPERATION == reinstall && -f $DEPLOY_ROOT/config/supervisord.d/mtg.conf ]]; then
        (source "$REINSTALL_LIB/mtproxy_manager.sh" >/dev/null &&
            verify_mtg_ipv4 "$DEPLOY_ROOT/config/mtproxy/mtg.toml" && mtg_ufw_allow verify) || return 1
    fi
    if [[ $OPERATION == fresh ]]; then
        verify_installation || return 1
    fi
    if [[ $FT_SERVICE_MODE != vpn ]]; then
        security_inspect || return 1
        if [[ -z ${SECURITY_WORK:-} ]]; then SECURITY_WORK=$(mktemp -d) || return 1; fi
        if ! security_verify_traffic; then
            if [[ $FT_DNS_CANDIDATE == 1 ]]; then
                dns_check example.com || return $?
            fi
            return 1
        fi
        sed '/^proxy-user = /d' "$SECURITY_WORK/probe.curl" >"$SECURITY_WORK/anonymous.curl" || return 1
        [[ $(curl --config "$SECURITY_WORK/anonymous.curl" --noproxy '' --silent --max-time 10 \
            --output /dev/null --write-out '%{http_connect}' https://example.com/) == 407 ]] || return 1
    fi
    return 0
}

failed_deployment() {
    local decision=1 status=0
    trap - EXIT
    echo "Activation failed at $(jq -r .phase "$BACKUP/state.json"). Backup: $BACKUP" >&2
    if [[ -e $BACKUP/dns-started && -e $BACKUP/services-started ]] && dns_local_ok; then
        if ! dns_lookup_ok example.org && ! dns_probe example.org; then
            decision=2
        else
            dns_routes_ok || status=$?
            if [[ $status == 2 ]]; then decision=2; fi
        fi
    fi
    settle_deployment "$decision"
}

complete_deployment() {
    local status=0
    check_generation || status=$?
    if [[ $status == 1 ]]; then echo "Local activation check failed." >&2; fi
    settle_deployment "$status"
}

settle_deployment() {
    local status=0
    trap - EXIT
    trap '' INT TERM HUP
    finish_activation "$1" || status=$?
    security_cleanup
    if [[ $status == 2 ]]; then echo "Unfinished operation. Review $BACKUP/state.json before retry." >&2; fi
    trap - INT TERM HUP
    return "$status"
}

resume_deployment() {
    local choice=$1 state
    local -a saved
    BACKUP=$(cat "$DEPLOY_ROOT/.reinstall-pending") || return 1
    [[ $BACKUP =~ ^/var/backups/familytraffic/[a-f0-9-]{36}$ ]] || return 1
    validate_inventory || return 1
    mapfile -t saved <"$BACKUP/operation" || return 1
    OPERATION=${saved[0]} SAVED_DNS=${saved[1]} FT_DNS_CANDIDATE=${saved[2]}
    state=$(jq -er .phase "$BACKUP/state.json") || return 1
    echo "Last checkpoint: $state"
    if [[ $choice == retry && $state != pending ]]; then
        echo 'Only explicit restoration is available at this checkpoint.' >&2
        return 1
    fi
    if [[ $choice == retry && $FT_DNS_CANDIDATE == 1 ]]; then
        dns_match_candidate || return 1
        DNS_SELECTION=$(dns_tool active) || return 1
    fi
    confirm_deployment "$choice" || return 0
    lock_deployment || return 1
    export _FT_DEPLOY_LOCK=locked
    [[ $(cat "$DEPLOY_ROOT/.reinstall-pending") == "$BACKUP" ]] || return 1
    if [[ $choice == restore ]]; then
        restore_generation
        return
    fi
    validate_inventory || return 1
    # Failed forwarders can remain in Unbound's infrastructure cache.
    # Reset that backoff only on an explicit retry with a verified upstream.
    if [[ $FT_DNS_CANDIDATE == 1 ]]; then
        dns_match_candidate || return 1
        if { ! dns_lookup_ok example.org || ! dns_routes_ok; } && dns_preflight "$BACKUP/stage/unbound.conf"; then
            systemctl restart familytraffic-unbound || return 1
            for _ in {1..5}; do dns_lookup_ok example.org && break; sleep 1; done
        fi
    fi
    complete_deployment
}

start_generation() {
    local stage=$BACKUP/stage current
    if [[ $FT_DNS_CANDIDATE == 1 ]]; then
        current=$(dns_owner) || return 1
        dns_match_owner "$stage" "$current" || return 1
        if [[ $current == opennebula:* ]] && ! dns_restored_resolver "$BACKUP"; then
            echo 'Resolver backup differs from the current OpenNebula resolver.' >&2
            return 1
        fi
    fi
    deployment_snapshot unchanged "$BACKUP" && verify_inventory_seal || return 1
    mkdir -p "$DEPLOY_ROOT" || return 1
    (umask 077; set -C; echo "$BACKUP" >"$DEPLOY_ROOT/.reinstall-pending") || return 1
    if [[ $FT_DNS_CANDIDATE == 1 ]]; then
        phase applying-dns && touch "$BACKUP/dns-started" || return 1
        dns_activate "$stage" "$BACKUP" || return 1
    fi
}

run_deployment() {
    local choice=$1 key inspected='' stage image owner=''
    local -A saved_ports=()
    local -a saved_config=()
    DEPLOY_ROOT=$2
    OPERATION=$choice
    SAVED_DNS=0
    export FT_DNS_CANDIDATE=0
    case "$choice" in
        restore|retry) resume_deployment "$choice"; return ;;
        recover|reinstall)
            inspected=$(deployment_fingerprint "$DEPLOY_ROOT") || return 1
            load_service_settings "$DEPLOY_ROOT" || return 1
            SAVED_DNS=$FT_MANAGED_DNS
            DOMAIN=$(sed -n 's/^DOMAIN=//p' "$DEPLOY_ROOT/.env")
            if [[ $choice == reinstall ]]; then
                show_parameter_heading
                echo 'Enter a new port or press Enter to keep the current value.'
                for key in "${ENDPOINT_KEYS[@]}"; do
                    [[ -n ${!key} ]] || continue
                    saved_ports[$key]=${!key}
                    prompt_service_port "$key" "${saved_ports[$key]}" || return 0
                done
            fi
            preflight_ports "$DEPLOY_ROOT" || return 1 ;;
        fresh) ;;
        *) return 1 ;;
    esac
    if [[ $FT_SERVICE_MODE != vpn && ( $choice != recover || $SAVED_DNS == 1 ) ]]; then
        FT_DNS_CANDIDATE=1
        if [[ $SAVED_DNS == 1 ]]; then saved_config=("$DEPLOY_ROOT/.env" "$DNS_CONFIG"); fi
        if [[ $choice == reinstall ]]; then
            prompt_managed_dns "${saved_config[@]}" || return 1
        elif [[ $choice == recover ]]; then
            DNS_SELECTION=$(dns_tool saved "${saved_config[@]}") || return 1
        fi
    fi
    BACKUP="/var/backups/familytraffic/$(cat /proc/sys/kernel/random/uuid)"
    if [[ $choice != fresh ]]; then
        show_configuration_summary "$FT_SERVICE_MODE" saved_ports
        confirm_deployment "$choice" || return 0
        print_success "Configuration confirmed"
    fi
    lock_deployment || return 1
    export _FT_DEPLOY_LOCK=locked
    [[ ! -L $DEPLOY_ROOT && ! -e $DEPLOY_ROOT/.reinstall-pending && ! -L $DEPLOY_ROOT/.reinstall-pending ]] || return 1
    if [[ $choice == fresh ]]; then
        [[ $(classify_deployment "$DEPLOY_ROOT" /opt/vless) == fresh ]] || return 1
        [[ -z $(docker ps -aq --filter 'name=^/familytraffic$') ]] || return 1
    else
        [[ $(deployment_fingerprint "$DEPLOY_ROOT") == "$inspected" ]] || return 1
        preflight_ports "$DEPLOY_ROOT" || return 1
        [[ $(docker inspect --format '{{ index .Config.Labels "com.docker.compose.project.working_dir" }}' familytraffic) == "$DEPLOY_ROOT" ]] || return 1
        image=$(docker inspect --format '{{.Image}}' familytraffic) || return 1
        [[ $image =~ ^sha256:[a-f0-9]{64}$ ]] || return 1
    fi
    [[ ! -L /var/backups/familytraffic ]] || return 1
    if [[ $choice != fresh ]]; then print_step 1 "Backing up and checking settings" 3; fi
    install -d -m 700 /var/backups/familytraffic || return 1
    save_inventory || return 1
    # Bind the reviewed choice to the snapshot before checking it again at activation.
    if [[ $SAVED_DNS == 1 ]]; then
        dns_tool saved "${saved_config[@]}" >/dev/null || return 1
    fi
    stage=$BACKUP/stage
    if [[ $choice == fresh ]]; then echo "Backup: $BACKUP"; fi
    if [[ $choice != fresh ]]; then
        echo "$image" >"$BACKUP/image" || return 1
        stage_endpoints "$DEPLOY_ROOT" "$stage" || return 1
        if [[ $FT_DNS_CANDIDATE == 1 ]]; then stage_dns_consumers "$DEPLOY_ROOT" "$stage" || return 1; fi
        if [[ $choice == reinstall ]]; then stage_mtg_ipv4 "$DEPLOY_ROOT" "$stage" || return 1; fi
        validate_staged_endpoints "$DEPLOY_ROOT" "$stage" "$image" || { security_cleanup; return 1; }
    fi
    if [[ $FT_DNS_CANDIDATE == 1 ]]; then
        readlink -f /etc/resolv.conf >"$BACKUP/resolv-target" || return 1
        cp /etc/resolv.conf "$BACKUP/resolv-content" || return 1
        dns_prepare "$stage" && dns_guard_preflight "$stage" && dns_profiles "$BACKUP" || return 1
        owner=$(cat "$stage/owner") || return 1
    fi
    seal_inventory || return 1
    if [[ $choice != fresh ]]; then
        preflight_ports "$DEPLOY_ROOT" || return 1
        [[ $(docker inspect --format '{{.Image}}' familytraffic) == "$image" ]] || return 1
    fi
    trap 'if [[ -f $DEPLOY_ROOT/.reinstall-pending && $(<"$DEPLOY_ROOT/.reinstall-pending") == "$BACKUP" ]]; then failed_deployment || exit $?; fi' EXIT
    trap 'exit 1' INT TERM HUP
    if [[ $choice != fresh ]]; then print_step 2 "Applying settings" 3; fi
    dns_with_context_lock "$owner" start_generation || return 1
    if [[ $FT_DNS_CANDIDATE == 1 ]]; then
        dns_local_ok || return 1
        export FT_MANAGED_DNS=1
        if [[ $choice != fresh ]]; then write_dns_override "$DEPLOY_ROOT" || return 1; fi
    fi
    phase applying-services && touch "$BACKUP/services-started" || return 1
    if [[ $choice == fresh ]]; then return 0; fi
    apply_endpoints "$DEPLOY_ROOT" "$stage" || return 1
    install_cli_tools || return 1
    phase verifying || return 1
    print_step 3 "Verifying services" 3
    complete_deployment
}
