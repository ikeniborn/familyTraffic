#!/usr/bin/env bash
# lib/nginx_stream_generator.sh
# Nginx Configuration Generator (v5.35)
# Replaces lib/haproxy_config_manager.sh — generates /opt/familytraffic/config/nginx/nginx.conf
#
# Architecture (v5.35):
#   stream block — L4 routing (replaces HAProxy mode tcp):
#     - Port 443: ssl_preread SNI routing (Reality passthrough, Tier2 → loopback 8448)
#     - Port 1080: TLS termination → 127.0.0.1:10800 (SOCKS5 plaintext)
#     - Port 8118: TLS termination → 127.0.0.1:18118 (HTTP proxy plaintext)
#   http block — Tier 2 TLS termination (populated by Phase 2 / transport_manager.sh):
#     - Port 8448: loopback target from stream SNI map; ws/xhttp/grpc server blocks
#     - Port 4443: MTProxy cloak-port (active probing protection, internal only)
#
# Functions:
#   1. generate_nginx_config()  — writes complete nginx.conf to stdout
#
# Usage (in orchestrator.sh):
#   source "${LIB_DIR}/nginx_stream_generator.sh"
#   generate_nginx_config "$CERT_DOMAIN" > "${VLESS_DIR}/config/nginx/nginx.conf"
#
# Usage (with Tier 2 transports, in transport_manager.sh):
#   generate_nginx_config "$CERT_DOMAIN" "true" "$ws_sub" "$xhttp_sub" "$grpc_sub" \
#       > "${VLESS_DIR}/config/nginx/nginx.conf"
#
# Usage (with MTProxy cloak-port):
#   generate_nginx_config "$CERT_DOMAIN" "false" "" "" "" "true" \
#       > "${VLESS_DIR}/config/nginx/nginx.conf"
#
# Usage (with no-TLS proxy ports):
#   generate_nginx_config "$CERT_DOMAIN" "false" "" "" "" "false" "true" \
#       > "${VLESS_DIR}/config/nginx/nginx.conf"

# ============================================================================
# FUNCTION: generate_nginx_config (v5.35)
# ============================================================================
# Description: Generate complete nginx.conf replacing haproxy.cfg
#   stream block: SNI routing (port 443), TLS termination (1080, 8118)
#   http block:   Tier 2 transports (port 8448, populated by Phase 2)
#                 MTProxy cloak-port (port 4443, active probing protection)
# Arguments:
#   $1 - cert_domain: domain for LE cert (e.g., proxy.example.com)
#   $2 - enable_tier2: "true"/"false" — include Tier 2 server blocks in http section
#   $3 - ws_subdomain: WebSocket subdomain (optional, Phase 2 / v5.30)
#   $4 - xhttp_subdomain: XHTTP subdomain (optional, Phase 2 / v5.31)
#   $5 - grpc_subdomain: gRPC subdomain (optional, Phase 2 / v5.32)
#   $6 - enable_mtproxy_cloak: "true"/"false" — include MTProxy cloak-port 4443 (v5.35)
#   $7 - enable_notls: "true"/"false" — include no-TLS proxy ports 1081/8119 (v5.35)
# Returns: nginx.conf content on stdout; 0 on success, 1 on failure
# ============================================================================
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/proxy_security.sh"
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/traffic_monitoring.sh"
NGINX_CONF="${NGINX_CONF:-/opt/familytraffic/config/nginx/nginx.conf}"


render_proxy_listeners() {
    local cert_path=$1 notls=$2 port backend tls endpoint
    local socks=${FT_SOCKS_TLS_PORT-1080} https=${FT_HTTPS_PROXY_PORT-8118}
    local socks_plain=${FT_SOCKS_PLAIN_PORT-1081} http_plain=${FT_HTTP_PLAIN_PORT-8119}
    local endpoints=("$socks:10800:ssl" "$https:18118:ssl")
    if [[ $notls == true || ${FT_LEGACY_SERVICE_SETTINGS:-false} == true ]]; then
        endpoints+=("$socks_plain:10800:" "$http_plain:18118:")
    fi
    for endpoint in "${endpoints[@]}"; do
        IFS=: read -r port backend tls <<< "$endpoint"
        [[ -n $port ]] || continue
        echo "    server {"
        echo "        listen ${port}${tls:+ ssl};"
        if [[ -n $tls ]]; then
            echo "        ssl_certificate     ${cert_path}/fullchain.pem;"
            echo "        ssl_certificate_key ${cert_path}/privkey.pem;"
            echo "        ssl_protocols       TLSv1.3;"
        fi
        echo "        proxy_pass          127.0.0.1:${backend};"
        echo "        proxy_protocol on;"
        echo "        proxy_connect_timeout 10s;"
        echo "        proxy_timeout 300s;"
        echo "    }"
    done
}

render_landing_config() {
    if [[ ${FT_SERVICE_MODE-} == both && -n ${FT_HTTPS_PROXY_PORT-} ]]; then
        python3 "$(dirname "${BASH_SOURCE[0]}")/landing_config.py" render "$1" "$FT_VLESS_PUBLIC_PORT" \
            "${transport_xray:-${XRAY_CONFIG:-${VLESS_DIR:-/opt/familytraffic}/config/xray_config.json}}" "${@:2}"
    else
        cat
    fi
}

generate_nginx_config() {
    local cert_domain="${1}"
    local enable_tier2="${2:-false}"
    local ws_subdomain="${3:-}"
    local xhttp_subdomain="${4:-}"
    local grpc_subdomain="${5:-}"
    local enable_mtproxy_cloak="${6:-false}"
    local enable_notls
    enable_notls=$(resolve_proxy_notls "${7-}" "${VLESS_DIR:-/opt/familytraffic}/.env") || return 1

    if [[ -z "$cert_domain" && ( -z ${FT_SERVICE_MODE-} || -n ${FT_HTTPS_PROXY_PORT-}${FT_SOCKS_TLS_PORT-} || $enable_tier2 == true || $enable_mtproxy_cloak == true ) ]]; then
        echo "ERROR: generate_nginx_config requires cert_domain as \$1" >&2
        return 1
    fi

    local _traffic_monitoring
    _traffic_monitoring=$(resolve_traffic_monitoring) || return 1

    local cert_path="/etc/letsencrypt/live/${cert_domain}"

    # Debug mode: access_log destination (off by default for privacy)
    local _nginx_access_log="off"
    [[ "${FT_DEBUG:-false}" == "true" ]] && _nginx_access_log="/var/log/nginx/access.log"

    cat <<EOF | render_landing_config "$cert_domain" "$ws_subdomain" "$xhttp_subdomain" "$grpc_subdomain"
# nginx.conf — familytraffic_nginx (v5.35, replaces haproxy.cfg)
# Generated by lib/nginx_stream_generator.sh
# DO NOT EDIT MANUALLY — regenerate via orchestrator.sh or transport_manager.sh

user nginx;
worker_processes auto;

events {
    worker_connections 65536;
    use epoll;
    multi_accept on;
}

# =============================================================================
# Stream block: L4 routing (replaces HAProxy mode tcp)
# =============================================================================
stream {
    error_log /var/log/nginx/stream_error.log warn;

$(if [[ "${_traffic_monitoring}" == "true" ]]; then
    echo '    map $server_port $traffic_service {'
    echo '        default unknown;'
    local mapping
    for mapping in "${FT_VLESS_PUBLIC_PORT-443}:vless-front" "${FT_HTTPS_PROXY_PORT-8118}:https" "${FT_SOCKS_TLS_PORT-1080}:socks5s" "${FT_HTTP_PLAIN_PORT-8119}:http" "${FT_SOCKS_PLAIN_PORT-1081}:socks5"; do
        [[ -n ${mapping%:*} ]] && printf '        %s %s;\n' "${mapping%:*}" "${mapping#*:}"
    done
    echo '    }'
    cat <<'TRAFFIC_LOG'
    log_format traffic escape=json '{"time":"$time_iso8601","listener":"$server_port","service":"$traffic_service","client_ip":"$remote_addr","status":"$status","duration":$session_time,"received":$bytes_received,"sent":$bytes_sent}';
    access_log /var/log/nginx/traffic.log traffic;
TRAFFIC_LOG
fi)
$(if [[ -z ${FT_SERVICE_MODE-} || -n ${FT_VLESS_PUBLIC_PORT-} ]]; then
cat <<VPN_BLOCK
    # SNI map: Tier 2 subdomains → loopback http block; Reality → Xray passthrough
    map \$ssl_preread_server_name \$backend_addr {
$(if [[ -n "$ws_subdomain" ]]; then
    echo "        ${ws_subdomain}       127.0.0.1:8448;  # WebSocket Tier 2"
fi)
$(if [[ -n "$xhttp_subdomain" ]]; then
    echo "        ${xhttp_subdomain}    127.0.0.1:8448;  # XHTTP Tier 2"
fi)
$(if [[ -n "$grpc_subdomain" ]]; then
    echo "        ${grpc_subdomain}     127.0.0.1:8448;  # gRPC Tier 2"
fi)
        default             127.0.0.1:8443;  # Reality passthrough (no TLS termination)
    }

    # -------------------------------------------------------------------------
    # Port 443: SNI routing (NO TLS termination — Reality requires passthrough)
    # ssl_preread reads SNI without decrypting TLS — preserves Reality handshake
    # -------------------------------------------------------------------------
    server {
        listen ${FT_VLESS_PUBLIC_PORT:-443};
        ssl_preread on;
        proxy_pass \$backend_addr;
        proxy_connect_timeout 10s;
        proxy_timeout 300s;
    }

    # -------------------------------------------------------------------------
VPN_BLOCK
fi)
$(render_proxy_listeners "$cert_path" "$enable_notls")

}

# =============================================================================
# HTTP block: Tier 2 transports
# Port 8448: loopback target from stream SNI map (Tier 2 subdomains only)
# =============================================================================
http {
    access_log ${_nginx_access_log};
    error_log  /var/log/nginx/error.log warn;

$(if [[ -z ${FT_SERVICE_MODE-} || $enable_tier2 == true ]]; then
cat <<DEFAULT_BLOCK
    # Default server — reject unknown hosts (active probing protection)
    server {
        listen 8448 ssl default_server;
        http2 on;
        ssl_certificate     ${cert_path}/fullchain.pem;
        ssl_certificate_key ${cert_path}/privkey.pem;
        ssl_protocols       TLSv1.3;
        server_name         _;
        return 444;
    }
DEFAULT_BLOCK
fi)
$(if [[ -n "$ws_subdomain" ]]; then
cat <<WS_BLOCK

    # WebSocket Transport (Phase 2 / v5.30)
    server {
        listen 8448 ssl;
        http2 on;
        server_name ${ws_subdomain};
        ssl_certificate     ${cert_path}/fullchain.pem;
        ssl_certificate_key ${cert_path}/privkey.pem;
        ssl_protocols       TLSv1.3;
        location /vless-ws {
            proxy_pass http://127.0.0.1:8444;
            proxy_http_version 1.1;
            proxy_set_header Upgrade \$http_upgrade;
            proxy_set_header Connection "upgrade";
            proxy_set_header Host \$host;
            proxy_read_timeout 300s;
        }
    }
WS_BLOCK
fi)
$(if [[ -n "$xhttp_subdomain" ]]; then
cat <<XHTTP_BLOCK

    # XHTTP/SplitHTTP Transport (Phase 2 / v5.31)
    server {
        listen 8448 ssl;
        http2 on;
        server_name ${xhttp_subdomain};
        ssl_certificate     ${cert_path}/fullchain.pem;
        ssl_certificate_key ${cert_path}/privkey.pem;
        ssl_protocols       TLSv1.3;
        location /api/v2 {
            proxy_pass http://127.0.0.1:8445;
            proxy_http_version 1.1;
            proxy_set_header Host \$host;
            proxy_set_header Connection "";
            proxy_buffering off;
            client_max_body_size 0;
            proxy_read_timeout 300s;
        }
    }
XHTTP_BLOCK
fi)
$(if [[ -n "$grpc_subdomain" ]]; then
cat <<GRPC_BLOCK

    # gRPC Transport (Phase 2 / v5.32)
    server {
        listen 8448 ssl;
        http2 on;
        server_name ${grpc_subdomain};
        ssl_certificate     ${cert_path}/fullchain.pem;
        ssl_certificate_key ${cert_path}/privkey.pem;
        ssl_protocols       TLSv1.3;
        location /GunService/ {
            grpc_pass grpc://127.0.0.1:8446;
            grpc_read_timeout 300s;
            grpc_send_timeout 300s;
        }
    }
GRPC_BLOCK
fi)

$(if [[ "${enable_mtproxy_cloak}" == "true" ]]; then
cat <<CLOAK_BLOCK

    # -------------------------------------------------------------------------
    # Port 4443: MTProxy active probing protection (cloak-port, internal only)
    # mtg v2 redirects invalid/probe connections here — censor sees valid TLS
    # with our LE certificate and real HTTP content (not a proxy fingerprint).
    # Do NOT open port 4443 in UFW — this is loopback-only.
    # -------------------------------------------------------------------------
    server {
        listen 127.0.0.1:4443 ssl;
        server_name ${cert_domain};
        ssl_certificate     ${cert_path}/fullchain.pem;
        ssl_certificate_key ${cert_path}/privkey.pem;
        ssl_protocols       TLSv1.3;
        root /var/www/html;
        location / { try_files \$uri \$uri/ =404; }
    }
CLOAK_BLOCK
fi)

    # -------------------------------------------------------------------------
    # Port 80: ACME HTTP-01 challenge (certbot webroot renewal)
    # -------------------------------------------------------------------------
$(if [[ -n $cert_domain ]]; then
cat <<ACME_BLOCK
    server {
        listen 80 default_server;
        server_name _;
        root /var/www/html;

        location /.well-known/acme-challenge/ {
            root /var/www/html;
            allow all;
        }

        location / {
            return 301 https://\$host\$request_uri;
        }
    }
ACME_BLOCK
fi)
}
EOF
}

export -f generate_nginx_config
