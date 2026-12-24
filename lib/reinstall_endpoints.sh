#!/usr/bin/env bash
source "$(dirname "${BASH_SOURCE[0]}")/reinstall.sh"
source "$REINSTALL_LIB/common.sh"
source "$REINSTALL_LIB/nginx_stream_generator.sh"
source "$REINSTALL_LIB/../scripts/familytraffic-security"

stage_endpoints() (
    local root=$1 stage=$2 notls=false domain
    umask 077
    validate_service_settings || return 1
    mkdir -p "$stage/config/nginx" "$stage/data/clients" || return 1
    cp "$root/data/users.json" "$stage/data/" || return 1
    cp "$root/config/xray_config.json" "$stage/config/" || return 1
    [[ -z $FT_HTTP_PLAIN_PORT ]] || notls=true
    domain=$(sed -n 's/^DOMAIN=//p' "$root/.env")
    if [[ ${OPERATION:-} == reinstall && $FT_SERVICE_MODE != vpn && -n $domain ]]; then
        check_proxy_aaaa "$domain" || return 1
    fi
    render_proxy_listeners "/etc/letsencrypt/live/$domain" "$notls" >"$stage/proxy-listeners.conf" || return 1
    python3 -B - "$REINSTALL_LIB" "$root" "$stage" <<'PY' || return 1
import json, os, re, sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from service_settings import KEYS, read_settings
root, stage = map(Path, sys.argv[2:])
old = read_settings(root)
new = {k: os.environ[k] for k in KEYS}
if old[KEYS[0]] != new[KEYS[0]] or any(bool(old[k]) != bool(new[k]) for k in KEYS):
    sys.exit("Service selection must match the saved endpoints")
text = (root/"config/nginx/nginx.conf").read_text()
ports = {old[k]: new[k] for k in KEYS[1:] if old[k]}
seen = set()
def switch(match):
    p = match[2]
    if p not in ports:
        return match[0]
    if p in seen:
        sys.exit("Duplicate managed listener " + p)
    seen.add(p)
    return match[1] + ports[p]
text = re.sub(r"^(\s*listen\s+)(\d+)(?=(?:\s+ssl)?;)", switch, text, flags=re.M)
if seen != ports.keys():
    sys.exit("Saved ports conflict with nginx.conf")
(stage/"config/nginx/nginx.conf").write_text(text)
lines = (root/".env").read_text().splitlines()
if old["FT_LEGACY_SERVICE_SETTINGS"] == "true" and old["FT_HTTP_PLAIN_PORT"] and not old["FT_HTTPS_PROXY_PORT"]:
    new = {}
lines = [line for line in lines if line.partition("=")[0] not in new]
(stage/".env").write_text("\n".join(lines + [f"{k}={v}" for k,v in new.items()]) + "\n")
for user in json.loads((stage/"data/users.json").read_text())["users"]:
    if not re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.-]*",user["username"]):
        sys.exit("Unsafe client export directory")
PY
    if [[ $FT_SERVICE_MODE != vpn ]]; then
        export SECURITY_ROOT=$stage SECURITY_LIB=$REINSTALL_LIB SECURITY_XRAY=$stage/config/xray_config.json
        security_stage_nginx "$stage/config/nginx/nginx.conf" "$stage/config/nginx/nginx.conf" "$notls" || return 1
    fi
    if [[ ${OPERATION:-} == reinstall && ( $FT_SERVICE_MODE != proxy || -z $domain || -f $root/config/mtproxy/mtg.toml ) ]]; then
        local server_ip
        server_ip=$(resolve_server_ipv4 "$stage/.env") || return 1
        sed -i '/^SERVER_IP=/d' "$stage/.env" || return 1
        printf 'SERVER_IP=%s\n' "$server_ip" >> "$stage/.env" || return 1
    fi
    # The child expands its own variables after loading the staged settings.
    # shellcheck disable=SC2016
    env VLESS_HOME="$root" ENV_FILE="$stage/.env" USERS_JSON="$stage/data/users.json" \
        CLIENTS_DIR="$stage/data/clients" XRAY_CONFIG="$stage/config/xray_config.json" \
        PROXY_NOTLS_ENABLED="$notls" bash -c '
            source "$1/user_management.sh"
            users=$(jq -r ".users[].username" "$USERS_JSON") || exit 1
            for name in $users; do
                regenerate_configs "$name" >/dev/null || exit 1
            done
        ' _ "$REINSTALL_LIB"
)

stage_mtg_ipv4() (
    local root=$1 stage=$2 config=$2/mtg.toml bind_ip public
    [[ -f $root/config/mtproxy/mtg.toml ]] || return 0
    source "$REINSTALL_LIB/mtproxy_manager.sh" >/dev/null || return 1
    # Managed DNS may already have staged a replacement resolver.
    if [[ ! -f $config ]]; then
        install -m 600 "$root/config/mtproxy/mtg.toml" "$config" || return 1
    fi
    if sed '/^[[:space:]]*\[/,$d' "$config" | grep -Fxq "bind-to = \"0.0.0.0:$MTPROXY_PORT\""; then
        public=$(resolve_server_ipv4 "$stage/.env") || return 1
        bind_ip=$(mtg_bind_ipv4 "$public") || return 1
        sed -i '1,/^[[:space:]]*\[/s/^bind-to = "0\.0\.0\.0:/bind-to = "'"$bind_ip"':/' "$config" || return 1
    fi
    mtg_config_ipv4 "$config" >/dev/null || return 1
    sed -i -E 's/^( +)listen 4443 ssl;$/\1listen 127.0.0.1:4443 ssl;/' "$stage/config/nginx/nginx.conf"
)

validate_staged_endpoints() {
    local root=$1 stage=$2 image=$3 previous
    cp "$root/docker-compose.yml" "$stage/" || return 1
    if [[ $FT_SERVICE_MODE == vpn ]]; then
        docker run --rm --pull never --network none --entrypoint nginx \
            -v "$stage/config/nginx/nginx.conf:/etc/nginx/nginx.conf:ro" \
            -v /etc/letsencrypt:/etc/letsencrypt:ro "$image" -t || return 1
        docker run --rm --pull never --network none --entrypoint /usr/bin/xray \
            -v "$stage/config/xray_config.json:/tmp/x.json:ro" "$image" run -test -config /tmp/x.json
    else
        security_reset_transaction
        previous=$(load_service_settings "$root" && proxy_auth_ports false) || return 1
        FT_SECURITY_ROOT=$stage FT_PROXY_AUTH_LOG="$root/logs/xray/auth.log" security_preflight "$image" "$previous"
    fi
}

retire_grants() {
    local port rules lines
    rules=$(LC_ALL=C ufw status numbered) || return 1
    for port in "$@"; do
        lines=$(grep -E "^\[ *[0-9]+\] +$port/tcp " <<<"$rules") || continue
        if grep -Ev ' ALLOW IN +Anywhere( \(v6\))? +# (FamilyTraffic proxy auth|familyTraffic authenticated proxy|familyTraffic HTTP proxy no-TLS|Nginx VLESS\+Reverse Proxy \(v5.30\))$' <<<"$lines" >/dev/null; then
            echo "Custom grant on $port requires review" >&2
            return 1
        fi
        ufw --force delete allow "$port/tcp" || return 1
    done
}

apply_endpoints() {
    local root=$1 stage=$2 key port
    local -a retired=()
    for key in "${ENDPOINT_KEYS[@]}"; do
        port=$(load_service_settings "$root" && echo "${!key}") || return 1
        [[ -z $port || $port == "${!key}" ]] || retired+=("$port")
    done
    [[ -z $(find "$root/data/clients" -type l -print -quit 2>/dev/null) ]] || return 1
    docker stop familytraffic >/dev/null || return 1
    install -m 600 "$stage/.env" "$root/.env" || return 1
    cp -a "$stage/data/clients" "$root/data/" || return 1
    if [[ -f $stage/mtg.toml ]]; then install -m 600 "$stage/mtg.toml" "$root/config/mtproxy/mtg.toml" || return 1; fi
    if [[ $FT_SERVICE_MODE == vpn ]]; then
        cat "$stage/config/nginx/nginx.conf" >"$root/config/nginx/nginx.conf" || return 1
        printf 'services:\n  familytraffic:\n    image: %s\n' "$(cat "$stage/../image")" >"$stage/image.yml" || return 1
        managed_compose "$root" 0 -f "$stage/image.yml" up -d --force-recreate --pull never --no-build familytraffic || return 1
    else
        security_paths
        export SECURITY_EXISTED=false
        security_apply && security_reconcile_policy && security_inspect || return 1
    fi
    if [[ -n $FT_VLESS_PUBLIC_PORT ]] && ! LC_ALL=C ufw status | grep -Eq "^$FT_VLESS_PUBLIC_PORT/tcp +ALLOW"; then
        ufw allow "$FT_VLESS_PUBLIC_PORT/tcp" comment 'Nginx VLESS+Reverse Proxy (v5.30)' || return 1
    fi
    verify_selected_listeners || return 1
    retire_grants "${retired[@]}"
}

verify_selected_listeners() {
    local key port failed
    for _ in {1..20}; do
        failed=false
        for key in "${ENDPOINT_KEYS[@]}"; do
            port=${!key}
            [[ -z $port ]] || ss -4 -H -ltn "sport = :$port" | grep -q . || failed=true
        done
        [[ $failed == false ]] && return 0
        sleep 1
    done
    return 1
}

restore_endpoints() {
    local root=$1 backup=$2 image
    image=$(cat "$backup/image") || return 1
    [[ $image =~ ^sha256:[a-f0-9]{64}$ ]] || return 1
    printf 'services:\n  familytraffic:\n    image: %s\n' "$image" > "$backup/rollback.yml" || return 1
    load_service_settings "$root" || return 1
    managed_compose "$root" "$FT_MANAGED_DNS" -f "$backup/rollback.yml" up -d --force-recreate --pull never --no-build familytraffic || return 1
    [[ $(docker inspect --format '{{.Image}}' familytraffic) == "$image" ]] && verify_selected_listeners
}
