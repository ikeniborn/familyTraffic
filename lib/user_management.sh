#!/bin/bash
# ============================================================================
# VLESS Reality Deployment System
# Module: User Management
# Version: 1.0.0
# Tasks: EPIC-6 (TASK-6.1 through TASK-6.5)
# ============================================================================
#
# Purpose:
#   Complete user management system for VLESS Reality VPN. Handles user
#   creation, deletion, UUID generation, JSON storage with atomic operations,
#   and Xray configuration updates.
#
# Functions:
#   1. create_user()                  - Create new VPN user
#   2. remove_user()                  - Remove existing user
#   3. list_users()                   - List all users
#   4. user_exists()                  - Check if user exists
#   5. get_user_info()                - Get user details
#   6. validate_username()            - Validate username format
#   7. generate_uuid()                - Generate UUID v4
#   8. add_user_to_json()             - Add user to users.json (atomic)
#   9. remove_user_from_json()        - Remove user from users.json (atomic)
#   10. add_client_to_xray()          - Add client to xray_config.json
#   11. remove_client_from_xray()     - Remove client from xray_config.json
#   12. reload_xray()                 - Reload Xray configuration
#   13. generate_vless_uri()          - Generate VLESS connection URI
#
# Usage:
#   source lib/user_management.sh
#   create_user "alice"
#   remove_user "alice"
#   list_users
#
# Dependencies:
#   - jq (JSON processing)
#   - uuidgen or /proc/sys/kernel/random/uuid
#   - flock (file locking for atomic operations)
#   - docker (for Xray container management)
#
# Author: Claude Code Agent
# Date: 2025-10-02
# ============================================================================

set -euo pipefail

USER_MANAGEMENT_LIB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# Shared helpers. This module re-exports write_preserving_inode, which is defined
# in common.sh, so it must load it rather than assume a caller did: sourcing this
# file on its own otherwise aborts under `set -e` with
# "export: write_preserving_inode: not a function".
# shellcheck source=lib/common.sh
source "${USER_MANAGEMENT_LIB_DIR}/common.sh"
source "${USER_MANAGEMENT_LIB_DIR}/proxy_security.sh"

# Source QR generator module for client configuration export
if [[ -f "${USER_MANAGEMENT_LIB_DIR}/qr_generator.sh" ]]; then
    source "${USER_MANAGEMENT_LIB_DIR}/qr_generator.sh"
fi

# ============================================================================
# Global Variables
# ============================================================================

# Installation paths (only define if not already set)
[[ -z "${VLESS_HOME:-}" ]] && readonly VLESS_HOME="/opt/familytraffic"
[[ -z "${USERS_JSON:-}" ]] && readonly USERS_JSON="${VLESS_HOME}/data/users.json"
[[ -z "${XRAY_CONFIG:-}" ]] && readonly XRAY_CONFIG="${VLESS_HOME}/config/xray_config.json"
[[ -z "${ENV_FILE:-}" ]] && readonly ENV_FILE="${VLESS_HOME}/.env"
[[ -z "${CLIENTS_DIR:-}" ]] && readonly CLIENTS_DIR="${VLESS_HOME}/data/clients"
[[ -z "${LOCK_FILE:-}" ]] && readonly LOCK_FILE="/var/lock/familytraffic_users.lock"

# Container name (only define if not already set)
[[ -z "${XRAY_CONTAINER:-}" ]] && readonly XRAY_CONTAINER="familytraffic"

# Colors for output (only define if not already set to avoid conflicts)
[[ -z "${RED:-}" ]] && readonly RED='\033[0;31m'
[[ -z "${GREEN:-}" ]] && readonly GREEN='\033[0;32m'
[[ -z "${YELLOW:-}" ]] && readonly YELLOW='\033[1;33m'
[[ -z "${BLUE:-}" ]] && readonly BLUE='\033[0;34m'
[[ -z "${CYAN:-}" ]] && readonly CYAN='\033[0;36m'
[[ -z "${MAGENTA:-}" ]] && readonly MAGENTA='\033[0;35m'
[[ -z "${NC:-}" ]] && readonly NC='\033[0m' # No Color

# ============================================================================
# Logging Functions
# ============================================================================

# Logging comes from lib/logger.sh — see the note there on why the output shape
# differs between a terminal and a captured stream.
# shellcheck source=lib/logger.sh
source "$(dirname "${BASH_SOURCE[0]}")/logger.sh"

# ============================================================================
# TASK-6.2: UUID Generation
# ============================================================================

generate_uuid() {
    # Try uuidgen first (most common)
    if command -v uuidgen &>/dev/null; then
        uuidgen
        return 0
    fi

    # Fallback to /proc/sys/kernel/random/uuid (Linux)
    if [[ -r /proc/sys/kernel/random/uuid ]]; then
        cat /proc/sys/kernel/random/uuid
        return 0
    fi

    # Fallback to manual generation using /dev/urandom
    if [[ -r /dev/urandom ]]; then
        # Generate UUID v4 manually
        local uuid
        uuid=$(dd if=/dev/urandom bs=16 count=1 2>/dev/null | od -An -tx1 | tr -d ' \n')

        # Format as UUID v4: xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx
        # Set version (4) and variant bits
        uuid="${uuid:0:8}-${uuid:8:4}-4${uuid:13:3}-${uuid:16:4}-${uuid:20:12}"
        echo "$uuid"
        return 0
    fi

    log_error "No UUID generation method available"
    return 1
}

# =============================================================================
# FUNCTION: generate_short_id
# =============================================================================
# Description:
#   Generate unique 8-byte (16 hex characters) shortId for VLESS Reality protocol.
#   Each user should have a unique shortId for better connection management and security.
#
# Arguments: None
#
# Returns:
#   Stdout: 16-character hexadecimal shortId (lowercase)
#   Exit:   0 on success, 1 on failure
#
# Example:
#   short_id=$(generate_short_id)
#   # Output: a1b2c3d4e5f67890 (16 hex characters = 8 bytes)
#
# Related: VLESS Reality Protocol - shortIds for user identification
# Reference: https://deepwiki.com/XTLS/Xray-examples/2.3-vless-+-tcp-+-reality
# =============================================================================
generate_short_id() {
    if ! command -v openssl &>/dev/null; then
        log_error "openssl not found - required for shortId generation"
        return 1
    fi

    # Generate 8 random bytes and convert to 16 hex characters
    # This matches the format used during installation for server's default shortId
    openssl rand -hex 8
}

# =============================================================================
# FUNCTION: generate_proxy_password
# =============================================================================
# Description:
#   Generate secure 32-character hexadecimal password for proxy authentication.
#   Used for SOCKS5 and HTTP proxy user authentication.
#
# Arguments: None
#
# Returns:
#   Stdout: 32-character hexadecimal password (lowercase)
#   Exit:   0 on success, 1 on failure
#
# Example:
#   password=$(generate_proxy_password)
#   # Output: a1b2c3d4e5f67890a1b2c3d4e5f67890 (32 characters)
#
# Related: TASK-11.1 (SOCKS5 Proxy), TASK-11.2 (HTTP Proxy)
# =============================================================================
generate_proxy_password() {
    if ! command -v openssl &>/dev/null; then
        log_error "openssl not found - required for password generation"
        return 1
    fi

    # Generate 16 random bytes and convert to 32 hex characters (v3.2 security enhancement)
    openssl rand -hex 16
}

# =============================================================================
# FUNCTION: validate_proxy_password
# =============================================================================
# Description:
#   Validate a user-supplied proxy password for SOCKS5/HTTP authentication and
#   URI/config export safety.
#
# Arguments:
#   $1 - password
#
# Returns:
#   0 - Valid password
#   1 - Invalid password
# =============================================================================
validate_proxy_password() {
    local password="${1-}"
    local allowed_re='^[abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._+-]+$'

    if [[ -z "$password" ]]; then
        log_error "Proxy password cannot be empty"
        return 1
    fi

    if [[ ${#password} -lt 16 ]] || [[ ${#password} -gt 128 ]]; then
        log_error "Proxy password must be 16-128 characters long"
        return 1
    fi

    if ! [[ "$password" =~ $allowed_re ]]; then
        log_error "Proxy password can only contain ASCII letters, digits, '.', '_', '+', and '-'"
        return 1
    fi

    return 0
}

# =============================================================================
# FUNCTION: select_proxy_password
# =============================================================================
# Description:
#   Interactively choose between generating a new random proxy password
#   (default) or specifying a custom password (e.g. restoring a previous
#   password on a new server).
#   Prompts and logs are written to stderr; stdout emits only the password.
#
# Arguments: None
#
# Returns:
#   Stdout: Selected or generated proxy password
#   Exit:   0 on success, 1 on failure or cancellation
# =============================================================================
select_proxy_password() {
    echo "" >&2
    log_info "Proxy password configuration:" >&2
    echo "  1) Generate new random password (default)" >&2
    echo "  2) Specify custom password (e.g. restore previous proxy password)" >&2
    echo "" >&2

    local choice=""
    local first_attempt=true
    while true; do
        if ! read -r -p "Enter choice [1-2, default: 1]: " choice; then
            if [[ ! -t 0 && "$first_attempt" == true ]]; then
                choice="1"
            else
                echo "" >&2
                log_error "Proxy password selection cancelled"
                return 1
            fi
        fi
        first_attempt=false

        if [[ -z "$choice" ]]; then
            choice="1"
        fi

        case "$choice" in
            1)
                local generated_password
                generated_password=$(generate_proxy_password)
                if [[ -z "$generated_password" ]]; then
                    log_error "Failed to generate proxy password"
                    return 1
                fi
                log_success "Generated proxy password: $generated_password" >&2
                printf '%s\n' "$generated_password"
                return 0
                ;;
            2)
                echo "" >&2
                echo "  Allowed: 16-128 ASCII characters (letters, digits, '.', '_', '+', '-')" >&2
                local custom_password=""
                local confirm_password=""
                while true; do
                    if ! IFS= read -r -s -p "Enter proxy password: " custom_password; then
                        echo "" >&2
                        log_error "Proxy password input cancelled"
                        return 1
                    fi
                    echo "" >&2

                    if ! validate_proxy_password "$custom_password"; then
                        continue
                    fi

                    if ! IFS= read -r -s -p "Confirm proxy password: " confirm_password; then
                        echo "" >&2
                        log_error "Proxy password confirmation cancelled"
                        return 1
                    fi
                    echo "" >&2

                    if [[ "$custom_password" != "$confirm_password" ]]; then
                        log_error "Proxy passwords do not match. Please try again"
                        continue
                    fi

                    log_success "Using custom proxy password" >&2
                    printf '%s\n' "$custom_password"
                    return 0
                done
                ;;
            *)
                log_error "Invalid choice. Please enter 1 or 2"
                ;;
        esac
    done
}

# ============================================================================
# Username Validation
# ============================================================================

validate_username() {
    local username="$1"

    # Check if empty
    if [[ -z "$username" ]]; then
        log_error "Username cannot be empty"
        return 1
    fi

    # Check length (3-32 characters)
    if [[ ${#username} -lt 3 ]] || [[ ${#username} -gt 32 ]]; then
        log_error "Username must be 3-32 characters long"
        return 1
    fi

    # Check format: alphanumeric + underscore/dash only
    if ! [[ "$username" =~ ^[a-zA-Z0-9_-]+$ ]]; then
        log_error "Username can only contain letters, numbers, underscore, and dash"
        return 1
    fi

    # Check reserved names
    local reserved_names=("root" "admin" "administrator" "system" "default" "test")
    for reserved in "${reserved_names[@]}"; do
        if [[ "${username,,}" == "$reserved" ]]; then
            log_error "Username '$username' is reserved"
            return 1
        fi
    done

    return 0
}

# ============================================================================
# Fingerprint Validation
# ============================================================================

validate_fingerprint() {
    local fingerprint="$1"

    # List of valid TLS fingerprints supported by Xray Reality protocol
    # Reference: https://deepwiki.com/XTLS/Xray-examples/2.3-vless-+-tcp-+-reality
    local valid_fingerprints=("chrome" "firefox" "safari" "edge" "360" "qq" "ios" "android" "random" "randomized")

    # Check if fingerprint is in valid list
    for valid_fp in "${valid_fingerprints[@]}"; do
        if [[ "$fingerprint" == "$valid_fp" ]]; then
            return 0
        fi
    done

    log_error "Invalid fingerprint: $fingerprint"
    log_info "Valid fingerprints: ${valid_fingerprints[*]}"
    return 1
}

# =============================================================================
# FUNCTION: validate_external_proxy_assignment (v5.24)
# =============================================================================
# Description:
#   Validate that external_proxy_id exists in external_proxy.json database.
#   Prevents user creation with non-existent proxy configuration.
#
# Arguments:
#   $1 - proxy_id (string, can be empty for direct routing)
#
# Returns:
#   0 - Valid proxy_id (exists in database) or empty (direct routing)
#   1 - Invalid proxy_id (not found in database)
#
# Example:
#   validate_external_proxy_assignment "proxy-corporate-123456"  # Check if exists
#   validate_external_proxy_assignment ""  # Returns 0 (direct routing is valid)
# =============================================================================
validate_external_proxy_assignment() {
    local proxy_id="${1:-}"

    # Empty proxy_id is valid (direct routing)
    if [[ -z "$proxy_id" ]]; then
        return 0
    fi

    # Check if external_proxy.json exists
    local external_proxy_db="/opt/familytraffic/config/external_proxy.json"
    if [[ ! -f "$external_proxy_db" ]]; then
        log_error "External proxy database not found: $external_proxy_db"
        log_info "Run 'familytraffic-external-proxy add' to configure external proxies first"
        return 1
    fi

    # Check if proxy_id exists in database
    local proxy_exists
    proxy_exists=$(jq -r --arg id "$proxy_id" '.proxies[] | select(.id == $id) | .id' "$external_proxy_db" 2>/dev/null)

    if [[ -z "$proxy_exists" ]]; then
        log_error "External proxy not found: $proxy_id"
        log_info "Available proxies:"
        jq -r '.proxies[] | "  - \(.id) (\(.type)://\(.address):\(.port))"' "$external_proxy_db" 2>/dev/null || echo "  (none configured)"
        return 1
    fi

    # Proxy exists
    return 0
}

# ============================================================================
# User Existence Check
# ============================================================================

user_exists() {
    local username="$1"

    if [[ ! -f "$USERS_JSON" ]]; then
        return 1
    fi

    if jq -e ".users[] | select(.username == \"$username\")" "$USERS_JSON" &>/dev/null; then
        return 0
    else
        return 1
    fi
}

# ============================================================================
# Get User Information
# ============================================================================

get_user_info() {
    local username="$1"

    if [[ ! -f "$USERS_JSON" ]]; then
        log_error "Users database not found: $USERS_JSON"
        return 1
    fi

    local user_json
    user_json=$(jq -r ".users[] | select(.username == \"$username\")" "$USERS_JSON" 2>/dev/null)

    if [[ -z "$user_json" ]]; then
        log_error "User '$username' not found"
        return 1
    fi

    local uuid short_id fingerprint conn_type created ext_proxy
    uuid=$(echo "$user_json" | jq -r '.uuid')
    short_id=$(echo "$user_json" | jq -r '.shortId // "N/A"')
    fingerprint=$(echo "$user_json" | jq -r '.fingerprint // "chrome"')
    conn_type=$(echo "$user_json" | jq -r '.connection_type // "vpn"')
    created=$(echo "$user_json" | jq -r '.created // "N/A"')
    ext_proxy=$(echo "$user_json" | jq -r '.external_proxy_id // "none"')

    # Header
    echo ""
    echo -e "${CYAN}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
    echo -e "${CYAN}  User: ${username}${NC}"
    echo -e "${CYAN}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
    echo ""
    echo -e "  ${BLUE}Username:${NC}        $username"
    echo -e "  ${BLUE}UUID:${NC}            $uuid"
    echo -e "  ${BLUE}Short ID:${NC}        $short_id"
    echo -e "  ${BLUE}Fingerprint:${NC}     $fingerprint"
    echo -e "  ${BLUE}Connection type:${NC} $(get_connection_type_label "$conn_type")"
    echo -e "  ${BLUE}External proxy:${NC}  $ext_proxy"
    echo -e "  ${BLUE}Created:${NC}         $created"
    echo ""

    # VPN section: VLESS URI + QR
    if [[ ${FT_SERVICE_MODE:-both} != proxy && ( "$conn_type" == vpn || "$conn_type" == both ) ]]; then
        local vless_uri
        vless_uri=$(generate_vless_uri "$username" "$uuid")

        echo -e "${CYAN}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
        echo -e "${CYAN}  VPN — VLESS Reality${NC}"
        echo -e "${CYAN}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
        echo ""
        echo -e "${MAGENTA}VLESS URI:${NC}"
        echo "  $vless_uri"
        echo ""

        # QR code in terminal
        if command -v qrencode &>/dev/null; then
            echo -e "${BLUE}QR code (scan with V2Ray / Hiddify / Nekoray):${NC}"
            qrencode -t ANSIUTF8 <<< "$vless_uri" 2>/dev/null || true
            echo ""
        else
            echo -e "${YELLOW}[!]${NC} qrencode not installed — QR code unavailable"
            echo ""
        fi
    fi

    # Proxy section: SOCKS5 + HTTP URIs
    if [[ ${FT_SERVICE_MODE:-both} != vpn && ( "$conn_type" == proxy || "$conn_type" == both ) ]]; then
        local proxy_password
        proxy_password=$(echo "$user_json" | jq -r '.proxy_password // empty')

        if [[ -n "$proxy_password" && "$proxy_password" != "null" ]]; then
            local enable_public_proxy domain proxy_host socks_scheme http_scheme

            enable_public_proxy="false"
            domain=""
            if [[ -f "$ENV_FILE" ]]; then
                enable_public_proxy=$(grep -E "^ENABLE_PUBLIC_PROXY=" "$ENV_FILE" 2>/dev/null | cut -d'=' -f2 || echo "false")
                domain=$(grep -E "^DOMAIN=" "$ENV_FILE" 2>/dev/null | cut -d'=' -f2 || echo "")
            fi

            local server_ip
            server_ip=$(get_server_ip)
            if [[ ${FT_SERVICE_MODE-} == proxy || ${FT_SERVICE_MODE-} == both ]]; then enable_public_proxy=true; fi

            if [[ "$enable_public_proxy" == "true" && -n "$domain" ]]; then
                socks_scheme=socks5; [[ -z ${FT_SOCKS_TLS_PORT-1080} ]] || socks_scheme=socks5s
                http_scheme=http; [[ -z ${FT_HTTPS_PROXY_PORT-8118} ]] || http_scheme=https
                proxy_host="$domain"
            else
                socks_scheme="socks5"
                http_scheme="http"
                proxy_host="$server_ip"
            fi

            local socks_uri="${socks_scheme}://${username}:${proxy_password}@${proxy_host}:${FT_SOCKS_TLS_PORT:-${FT_SOCKS_PLAIN_PORT:-1080}}"
            local http_authority
            http_authority=$(proxy_authority "$http_scheme" "$proxy_host" "${FT_HTTPS_PROXY_PORT:-${FT_HTTP_PLAIN_PORT:-8118}}")
            local http_uri="${http_scheme}://${username}:${proxy_password}@${http_authority}"

            echo -e "${CYAN}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
            echo -e "${CYAN}  Proxy — SOCKS5 / HTTP${NC}"
            echo -e "${CYAN}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
            echo ""
            echo -e "  ${BLUE}Username:${NC}  $username"
            echo -e "  ${BLUE}Password:${NC}  $proxy_password"
            echo ""
            if [[ -n ${FT_SOCKS_TLS_PORT-1080}${FT_SOCKS_PLAIN_PORT-} ]]; then
            echo -e "  ${MAGENTA}SOCKS5 URI:${NC}"
            echo "    $socks_uri"
            echo ""
            fi
            echo -e "  ${MAGENTA}HTTP URI:${NC}"
            echo "    $http_uri"
            echo ""

            # QR for SOCKS5 URI
            if [[ -n ${FT_SOCKS_TLS_PORT-1080}${FT_SOCKS_PLAIN_PORT-} ]] && command -v qrencode &>/dev/null; then
                echo -e "${BLUE}QR code (SOCKS5):${NC}"
                qrencode -t ANSIUTF8 <<< "$socks_uri" 2>/dev/null || true
                echo ""
            fi
        else
            echo -e "${YELLOW}[!]${NC} Proxy credentials not found for user '$username'"
            echo ""
        fi
    fi

    echo -e "${CYAN}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
    echo ""

    return 0
}

# ============================================================================
# TASK-6.3: JSON Storage with flock (Atomic Operations)
# ============================================================================

add_user_to_json() {
    local username="$1"
    local uuid="$2"
    local proxy_password="${3:-}"  # Optional proxy password (TASK-11.1)
    local short_id="${4:-}"        # Optional shortId (v1.2 schema update)
    local fingerprint="${5:-chrome}"  # Optional fingerprint (v1.3 schema update, default: chrome)
    local external_proxy_id="${6:-}"  # Optional external_proxy_id (v5.24 per-user routing)
    local connection_type="${7:-both}"  # Optional connection_type (v5.25: vpn|proxy|both, default: both)
    local mtproxy_secret="${8:-}"     # Optional MTProxy secret (v6.1 per-user MTProxy)
    local mtproxy_secret_type="${9:-}"  # Optional MTProxy secret type (v6.1: standard|dd|ee)
    local mtproxy_domain="${10:-}"    # Optional MTProxy domain (v6.1: for ee-type secrets)

    log_info "Adding user to database..."

    # Create lock file directory if it doesn't exist
    local lock_dir
    lock_dir=$(dirname "$LOCK_FILE")
    mkdir -p "$lock_dir" 2>/dev/null || true

    # Atomic update with exclusive lock
    (
        # Acquire exclusive lock (will wait if locked)
        if [[ ${11-} != locked ]]; then flock -x 200 || return 1; fi

        # Check if users.json exists
        if [[ ! -f "$USERS_JSON" ]]; then
            log_error "Users database not found: $USERS_JSON"
            return 1
        fi

        # Double-check user doesn't exist (race condition protection)
        if jq -e ".users[] | select(.username == \"$username\")" "$USERS_JSON" &>/dev/null; then
            log_error "User '$username' already exists (race condition detected)"
            return 1
        fi

        # Create temporary file in same directory (atomic mv requires same filesystem)
        local temp_file="${USERS_JSON}.tmp.$$"

        # Build and append user object safely with jq --arg; pass proxy_password via private fd
        local created created_timestamp
        created=$(date -Iseconds)
        created_timestamp=$(date +%s)

        if ! (
            umask 077
            jq \
                --arg username "$username" \
                --arg uuid "$uuid" \
                --arg short_id "$short_id" \
                --rawfile proxy_password /dev/fd/3 \
                --arg fingerprint "$fingerprint" \
                --arg external_proxy_id "$external_proxy_id" \
                --arg connection_type "$connection_type" \
                --arg mtproxy_secret "$mtproxy_secret" \
                --arg mtproxy_secret_type "$mtproxy_secret_type" \
                --arg mtproxy_domain "$mtproxy_domain" \
                --arg created "$created" \
                --argjson created_timestamp "$created_timestamp" \
                '.users += [(
                    {
                        username: $username,
                        uuid: $uuid
                    }
                    + (if $short_id != "" then {shortId: $short_id} else {} end)
                    + (if $proxy_password != "" then {proxy_password: $proxy_password} else {} end)
                    + {
                        fingerprint: $fingerprint,
                        external_proxy_id: (if $external_proxy_id != "" then $external_proxy_id else null end),
                        connection_type: $connection_type,
                        mtproxy_secret: (if $mtproxy_secret != "" then $mtproxy_secret else null end),
                        mtproxy_secret_type: (if $mtproxy_secret != "" then $mtproxy_secret_type else null end),
                        mtproxy_domain: (if $mtproxy_secret != "" and $mtproxy_domain != "" then $mtproxy_domain else null end),
                        created: $created,
                        created_timestamp: $created_timestamp
                    }
                )]' "$USERS_JSON" > "$temp_file" 3< <(printf '%s' "$proxy_password")
        ); then
            log_error "Failed to update users database JSON"
            rm -f "$temp_file"
            return 1
        fi

        # Verify JSON is non-empty and structurally valid before replacing database
        if [[ ! -s "$temp_file" ]] || ! jq -e --arg username "$username" '
            type == "object" and (.users | type == "array") and
            any(.users[]; .username == $username)
        ' "$temp_file" >/dev/null 2>&1; then
            log_error "Generated invalid JSON"
            rm -f "$temp_file"
            return 1
        fi

        # Write preserving inode (required for Docker bind mounts)
        if ! write_preserving_inode "$temp_file" "$USERS_JSON"; then
            rm -f "$temp_file"
            return 1
        fi

        # Set proper permissions
        chmod 600 "$USERS_JSON"
        chown root:root "$USERS_JSON" 2>/dev/null || true

    ) 200>"$LOCK_FILE" || return 1

    log_success "User added to database"
    return 0
}

remove_user_from_json() {
    local username="$1"

    log_info "Removing user from database..."

    # Atomic update with exclusive lock
    (
        # Acquire exclusive lock
        flock -x 200

        # Check if users.json exists
        if [[ ! -f "$USERS_JSON" ]]; then
            log_error "Users database not found: $USERS_JSON"
            return 1
        fi

        # Check user exists
        if ! jq -e ".users[] | select(.username == \"$username\")" "$USERS_JSON" &>/dev/null; then
            log_error "User '$username' not found in database"
            return 1
        fi

        # Create temporary file
        local temp_file="${USERS_JSON}.tmp.$$"

        # Remove user from JSON
        jq ".users = [.users[] | select(.username != \"$username\")]" "$USERS_JSON" > "$temp_file"

        # Verify JSON is valid
        if ! jq empty "$temp_file" 2>/dev/null; then
            log_error "Generated invalid JSON"
            rm -f "$temp_file"
            return 1
        fi

        # Write preserving inode (required for Docker bind mounts)
        write_preserving_inode "$temp_file" "$USERS_JSON"

        # Set proper permissions
        chmod 600 "$USERS_JSON"

    ) 200>"$LOCK_FILE"

    log_success "User removed from database"
    return 0
}

# ============================================================================
# TASK-6.4: Xray Config Update
# ============================================================================

add_client_to_xray() {
    local username="$1"
    local uuid="$2"
    local short_id="${3:-}"  # Optional shortId (v1.2 schema update)

    log_info "Adding client to Xray configuration..."

    if [[ ! -f "$XRAY_CONFIG" ]]; then
        log_error "Xray configuration not found: $XRAY_CONFIG"
        return 1
    fi

    # Create backup
    local backup
    backup=$(mktemp "${XRAY_CONFIG}.bak.XXXXXX") || return 1
    cp "$XRAY_CONFIG" "$backup" || return 1

    # Add client to inbounds[0].settings.clients array
    local temp_file
    temp_file=$(mktemp "${XRAY_CONFIG}.tmp.XXXXXX") || return 1

    jq ".inbounds[0].settings.clients += [{
        \"id\": \"$uuid\",
        \"email\": \"${username}@vless.local\",
        \"flow\": \"xtls-rprx-vision\"
    }]" "$XRAY_CONFIG" > "$temp_file"

    # Add shortId to realitySettings.shortIds array if provided (v1.2 - unique per user)
    if [[ -n "$short_id" ]]; then
        log_info "Adding user shortId to realitySettings..."

        # Check if shortId already exists in the array (avoid duplicates)
        local short_id_exists
        short_id_exists=$(jq --arg sid "$short_id" \
            '.inbounds[0].streamSettings.realitySettings.shortIds | index($sid)' \
            "$temp_file")

        if [[ "$short_id_exists" == "null" ]]; then
            # ShortId doesn't exist, add it
            local temp_file2
            temp_file2=$(mktemp "${XRAY_CONFIG}.tmp2.XXXXXX") || return 1
            jq --arg sid "$short_id" \
                '.inbounds[0].streamSettings.realitySettings.shortIds += [$sid]' \
                "$temp_file" > "$temp_file2"
            mv "$temp_file2" "$temp_file"
            log_success "ShortId added to realitySettings array"
        else
            log_info "ShortId already exists in array (skipping duplicate)"
        fi
    fi

    # Verify JSON is valid
    if ! jq empty "$temp_file" 2>/dev/null; then
        log_error "Generated invalid Xray configuration"
        rm -f "$temp_file"
        write_preserving_inode "$backup" "$XRAY_CONFIG" 600
        return 1
    fi

    # Validate with xray -test (if container is running)
    # Note: Container has read-only filesystem, so we validate by mounting the file
    if docker ps --format '{{.Names}}' | grep -q "^${XRAY_CONTAINER}$"; then
        # Check if public proxy mode with TLS is enabled (requires certificate mounting) - v3.4
        local enable_public_proxy="false"
        local enable_proxy_tls="false"
        if [[ -f "$ENV_FILE" ]]; then
            enable_public_proxy=$(grep -E "^ENABLE_PUBLIC_PROXY=" "$ENV_FILE" | cut -d'=' -f2 || echo "false")
            enable_proxy_tls=$(grep -E "^ENABLE_PROXY_TLS=" "$ENV_FILE" | cut -d'=' -f2 || echo "false")
        fi

        # Build docker run command with conditional certificate mounting
        local docker_cmd="docker run --rm -v $temp_file:/tmp/test_config.json:ro"
        if [[ "$enable_public_proxy" == "true" ]] && [[ "$enable_proxy_tls" == "true" ]] && [[ -d "/etc/letsencrypt" ]]; then
            docker_cmd="$docker_cmd -v /etc/letsencrypt:/certs:ro"
        fi
        docker_cmd="$docker_cmd ${XRAY_IMAGE:-teddysun/xray:24.11.30} xray -test -config=/tmp/test_config.json"

        # Validate configuration and capture output
        local validation_output
        if ! validation_output=$($docker_cmd 2>&1); then
            log_error "Xray configuration validation failed:"
            echo "$validation_output" >&2
            rm -f "$temp_file"
            write_preserving_inode "$backup" "$XRAY_CONFIG" 600
            return 1
        fi
    fi

    # Apply configuration — write preserving inode (required for Docker bind mounts)
    write_preserving_inode "$temp_file" "$XRAY_CONFIG" 600 || return 1
    rm -f "$backup"

    log_success "Client added to Xray configuration"
    return 0
}

remove_client_from_xray() {
    local uuid="$1"
    local username="${2:-}"  # Optional username for shortId removal (v1.2)

    log_info "Removing client from Xray configuration..."

    if [[ ! -f "$XRAY_CONFIG" ]]; then
        log_error "Xray configuration not found: $XRAY_CONFIG"
        return 1
    fi

    # Get user's shortId from users.json if username provided
    local user_short_id=""
    if [[ -n "$username" ]] && [[ -f "$USERS_JSON" ]]; then
        user_short_id=$(jq -r ".users[] | select(.username == \"$username\") | .shortId // empty" "$USERS_JSON" 2>/dev/null)
    fi

    # Create backup
    local backup
    backup=$(mktemp "${XRAY_CONFIG}.bak.XXXXXX") || return 1
    cp "$XRAY_CONFIG" "$backup" || return 1

    # Remove client from inbounds[0].settings.clients array
    local temp_file
    temp_file=$(mktemp "${XRAY_CONFIG}.tmp.XXXXXX") || return 1

    jq ".inbounds[0].settings.clients = [.inbounds[0].settings.clients[] | select(.id != \"$uuid\")]" \
        "$XRAY_CONFIG" > "$temp_file"

    # Remove user's shortId from realitySettings.shortIds array (v1.2)
    if [[ -n "$user_short_id" ]]; then
        log_info "Removing user shortId from realitySettings..."

        local temp_file2
        temp_file2=$(mktemp "${XRAY_CONFIG}.tmp2.XXXXXX") || return 1
        jq --arg sid "$user_short_id" \
            '.inbounds[0].streamSettings.realitySettings.shortIds = [.inbounds[0].streamSettings.realitySettings.shortIds[] | select(. != $sid)]' \
            "$temp_file" > "$temp_file2"
        mv "$temp_file2" "$temp_file"
        log_success "ShortId removed from realitySettings array"
    fi

    # Verify JSON is valid
    if ! jq empty "$temp_file" 2>/dev/null; then
        log_error "Generated invalid Xray configuration"
        rm -f "$temp_file"
        write_preserving_inode "$backup" "$XRAY_CONFIG" 600
        return 1
    fi

    # Validate with xray -test (if container is running)
    if docker ps --format '{{.Names}}' | grep -q "^${XRAY_CONTAINER}$"; then
        # Check if public proxy mode with TLS is enabled (requires certificate mounting) - v3.4
        local enable_public_proxy="false"
        local enable_proxy_tls="false"
        if [[ -f "$ENV_FILE" ]]; then
            enable_public_proxy=$(grep -E "^ENABLE_PUBLIC_PROXY=" "$ENV_FILE" | cut -d'=' -f2 || echo "false")
            enable_proxy_tls=$(grep -E "^ENABLE_PROXY_TLS=" "$ENV_FILE" | cut -d'=' -f2 || echo "false")
        fi

        # Build docker run command with conditional certificate mounting
        local docker_cmd="docker run --rm -v $temp_file:/tmp/test_config.json:ro"
        if [[ "$enable_public_proxy" == "true" ]] && [[ "$enable_proxy_tls" == "true" ]] && [[ -d "/etc/letsencrypt" ]]; then
            docker_cmd="$docker_cmd -v /etc/letsencrypt:/certs:ro"
        fi
        docker_cmd="$docker_cmd ${XRAY_IMAGE:-teddysun/xray:24.11.30} xray -test -config=/tmp/test_config.json"

        # Validate configuration and capture output
        local validation_output
        if ! validation_output=$($docker_cmd 2>&1); then
            log_error "Xray configuration validation failed:"
            echo "$validation_output" >&2
            rm -f "$temp_file"
            write_preserving_inode "$backup" "$XRAY_CONFIG" 600
            return 1
        fi
    fi

    # Apply configuration — write preserving inode (required for Docker bind mounts)
    if ! write_preserving_inode "$temp_file" "$XRAY_CONFIG" 600; then
        log_error "Failed to save Xray client removal"
        rm -f "$temp_file"
        return 1
    fi
    rm -f "$backup"

    log_success "Client removed from Xray configuration"
    return 0
}

# =============================================================================
# FUNCTION: apply_per_user_routing (v5.24)
# =============================================================================
# Description: Apply per-user external proxy routing (outbounds + routing rules)
# Arguments: None (reads from users.json)
# Returns: 0 on success, 1 on failure
#
# Logic:
#   1. Update Xray outbounds for each unique proxy_id
#   2. Generate per-user routing rules
#   3. Update xray_config.json with new routing
# =============================================================================
apply_per_user_routing() {
    log_info "Applying per-user external proxy routing..."
    # Source xray_routing_manager to use routing functions
    local script_dir
    script_dir="$(dirname "${BASH_SOURCE[0]}")"

    if [[ -f "/opt/familytraffic/lib/xray_routing_manager.sh" ]]; then
        source "/opt/familytraffic/lib/xray_routing_manager.sh"
    elif [[ -f "${script_dir}/xray_routing_manager.sh" ]]; then
        source "${script_dir}/xray_routing_manager.sh"
    else
        log_error "xray_routing_manager.sh not found"
        return 1
    fi

    # Step 1: Update outbounds for each unique proxy
    if ! update_per_user_xray_outbounds; then
        log_error "Failed to update per-user outbounds"
        return 1
    fi

    # Step 2: Generate and apply per-user routing rules
    log_info "Generating per-user routing rules..."
    local routing_json
    routing_json=$(generate_per_user_routing_rules)

    if [[ $? -ne 0 ]]; then
        log_error "Failed to generate routing rules"
        return 1
    fi

    # Step 3: Update xray_config.json with new routing
    if [[ ! -f "$XRAY_CONFIG" ]]; then
        log_error "Xray config not found: $XRAY_CONFIG"
        return 1
    fi

    local temp_file
    temp_file=$(mktemp "${XRAY_CONFIG}.tmp.XXXXXX") || return 1

    # Use mktemp to avoid predictable /tmp path (CWE-377 symlink attack)
    local routing_tmp
    routing_tmp=$(mktemp) || {
        log_error "Failed to create temporary file"
        return 1
    }

    # Update routing section
    echo "$routing_json" | jq -s '.[0]' > "$routing_tmp" || {
        log_error "Failed to parse routing JSON"
        rm -f "$routing_tmp"
        return 1
    }

    jq --slurpfile routing "$routing_tmp" \
        '(.routing.rules // [] | map(select((.inboundTag // []) != ["vless-reality"]))) as $keep |
         .routing = $routing[0] | .routing.rules = ($keep + .routing.rules)' \
        "$XRAY_CONFIG" > "$temp_file"

    if [[ $? -ne 0 ]]; then
        log_error "Failed to update routing rules in Xray config"
        rm -f "$temp_file" "$routing_tmp"
        return 1
    fi

    # Validate JSON
    if ! jq empty "$temp_file" 2>/dev/null; then
        log_error "Generated invalid Xray configuration"
        rm -f "$temp_file" "$routing_tmp"
        return 1
    fi

    # Apply changes — write preserving inode (required for Docker bind mounts)
    write_preserving_inode "$temp_file" "$XRAY_CONFIG" 600 || return 1
    rm -f "$routing_tmp"

    log_success "Per-user routing applied successfully"

    # Reload Xray so routing changes take effect immediately
    if ! reload_xray; then
        log_warning "Routing config written but Xray reload failed"
        log_warning "Run manually: docker exec familytraffic supervisorctl restart xray"
        return 1
    fi
    return 0
}

reload_xray() {
    validate_proxy_auth_config "$XRAY_CONFIG" || {
        log_error 'Proxy authentication preflight failed; Xray activation refused'
        return 1
    }
    if jq -e '.api.tag == "traffic-api"' "$XRAY_CONFIG" >/dev/null 2>&1; then
        source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/traffic_monitoring.sh"
        refresh_traffic_identity_map "$XRAY_CONFIG" "${VLESS_DIR:-/opt/familytraffic}/config/traffic-identities.json" || return 1
    fi
    log_info "Reloading Xray configuration..."

    if ! docker ps --format '{{.Names}}' | grep -q "^${XRAY_CONTAINER}$"; then
        log_warning "Container ${XRAY_CONTAINER} is not running, skipping reload"
        return 0
    fi

    # v5.33 single-container: send SIGHUP to the xray process managed by supervisord.
    # This reloads only xray — nginx and certbot are not affected.
    local supervisord_conf="/etc/familytraffic/supervisord.conf"
    if docker exec "${XRAY_CONTAINER}" supervisorctl -c "${supervisord_conf}" signal SIGHUP xray 2>/dev/null; then
        log_success "Xray configuration reloaded (SIGHUP via supervisorctl)"
        return 0
    fi

    # Fallback 1: restart only the xray process inside the container (not the container itself)
    log_warning "SIGHUP failed, restarting xray process via supervisorctl..."
    if docker exec "${XRAY_CONTAINER}" supervisorctl -c "${supervisord_conf}" restart xray 2>/dev/null; then
        log_success "Xray process restarted (supervisorctl)"
        return 0
    fi

    # Fallback 2: send SIGHUP directly via pkill (no supervisord dependency)
    log_warning "supervisorctl failed, sending SIGHUP directly to xray process..."
    if docker exec "${XRAY_CONTAINER}" pkill -HUP -x xray 2>/dev/null; then
        log_success "Xray configuration reloaded (SIGHUP via pkill)"
        return 0
    fi

    log_error "Failed to reload Xray inside container ${XRAY_CONTAINER}"
    return 1
}

# ============================================================================
# FUNCTION: generate_transport_uri (v5.30)
# ============================================================================
# Description: Generate transport-specific VLESS URI
# Arguments:
#   $1 - transport_type: reality|ws|xhttp|grpc
#   $2 - uuid
#   $3 - server_ip
#   $4 - domain (for SNI and subdomain construction)
#   $5 - server_port (default: 443)
#   $6 - username (for URI fragment/remark)  [R10 fix: explicit parameter, not from outer scope]
# Returns: VLESS URI string
# ============================================================================
generate_transport_uri() {
    local transport_type="$1"
    local uuid="$2"
    local server_ip="$3"
    local domain="$4"
    local server_port="${5:-${FT_VLESS_PUBLIC_PORT:-443}}"
    local username="${6:-user}"   # R10 fix: $username explicitly in scope

    case "$transport_type" in
        reality)
            # Existing Reality URI format (delegate to generate_vless_uri)
            generate_vless_uri "$username" "$uuid"
            ;;
        ws)
            # WebSocket + TLS URI (Nginx terminates TLS on ws.domain)
            local ws_subdomain="ws.${domain}"
            echo "vless://${uuid}@${ws_subdomain}:${server_port}?encryption=none&security=tls&sni=${ws_subdomain}&fp=chrome&type=ws&path=%2Fvless-ws#${username}-ws"
            ;;
        xhttp)
            # XHTTP/SplitHTTP + TLS URI (Nginx terminates TLS on xhttp.domain)
            local xhttp_subdomain="xhttp.${domain}"
            echo "vless://${uuid}@${xhttp_subdomain}:${server_port}?encryption=none&security=tls&sni=${xhttp_subdomain}&fp=chrome&type=splithttp&path=%2Fapi%2Fv2#${username}-xhttp"
            ;;
        grpc)
            # gRPC + TLS URI (Nginx terminates TLS on grpc.domain)
            local grpc_subdomain="grpc.${domain}"
            echo "vless://${uuid}@${grpc_subdomain}:${server_port}?encryption=none&security=tls&sni=${grpc_subdomain}&fp=chrome&type=grpc&serviceName=GunService#${username}-grpc"
            ;;
        *)
            log_error "Unknown transport type: $transport_type (must be: reality, ws, xhttp, grpc)"
            return 1
            ;;
    esac
}

# ============================================================================
# Generate VLESS URI
# ============================================================================

generate_vless_uri() {
    local username="$1"
    local uuid="$2"

    # Get server information
    local server_ip
    server_ip=$(get_server_ip)

    # Clients connect to the public nginx listener.
    local server_port=${FT_VLESS_PUBLIC_PORT:-443}

    local public_key
    public_key=$(cat "${VLESS_HOME}/keys/public.key" 2>/dev/null || echo "PUBLIC_KEY")

    # Get user-specific shortId from users.json (v1.2 schema - unique per user)
    # Fallback to config's shortIds[0] for backward compatibility with existing users
    local short_id
    if [[ -f "$USERS_JSON" ]]; then
        short_id=$(jq -r ".users[] | select(.username == \"$username\") | .shortId // empty" "$USERS_JSON" 2>/dev/null)
    fi

    # Fallback to config's first shortId if user doesn't have one (backward compatibility)
    if [[ -z "$short_id" || "$short_id" == "null" ]]; then
        short_id=$(jq -r '.inbounds[0].streamSettings.realitySettings.shortIds[0]' "$XRAY_CONFIG" 2>/dev/null || echo "")
        log_warning "User '$username' does not have individual shortId, using server default (backward compatibility)"
    fi

    local server_name
    server_name=$(jq -r '.inbounds[0].streamSettings.realitySettings.serverNames[0]' "$XRAY_CONFIG" 2>/dev/null || echo "www.google.com")

    # Get user-specific fingerprint from users.json (v1.3 schema)
    # Fallback to "chrome" for backward compatibility with existing users
    local fingerprint
    if [[ -f "$USERS_JSON" ]]; then
        fingerprint=$(jq -r ".users[] | select(.username == \"$username\") | .fingerprint // \"chrome\"" "$USERS_JSON" 2>/dev/null || echo "chrome")
    else
        fingerprint="chrome"
    fi

    # Construct VLESS URI
    # Format: vless://UUID@SERVER:PORT?param1=value1&param2=value2#REMARK
    local uri="vless://${uuid}@${server_ip}:${server_port}?"
    uri+="encryption=none"
    uri+="&flow=xtls-rprx-vision"
    uri+="&security=reality"
    uri+="&sni=${server_name}"
    uri+="&fp=${fingerprint}"
    uri+="&pbk=${public_key}"
    uri+="&sid=${short_id}"
    uri+="&type=tcp"
    uri+="#${username}"

    echo "$uri"
}

# ============================================================================
# Proxy Account Management (TASK-11.1, TASK-11.2)
# ============================================================================

# =============================================================================
# FUNCTION: update_proxy_accounts
# =============================================================================
# Description: Add user to SOCKS5/HTTP proxy accounts in xray_config.json
# Arguments:
#   $1 - username
#   $2 - proxy_password
# Returns: 0 on success, 1 on failure
# Related: TASK-11.1 (SOCKS5), TASK-11.2 (HTTP)
# =============================================================================
update_proxy_accounts() {
    local username="$1"
    local proxy_password="$2"

    if ! jq -e 'any(.inbounds[]; .tag == "http-proxy" or .tag == "socks5-proxy")' "$XRAY_CONFIG" >/dev/null; then
        [[ ${FT_SERVICE_MODE:-vpn} == vpn ]]
        return
    fi
    local stage pending=false
    stage=$(mktemp) || return 1
    if proxy_config_is_pending "$XRAY_CONFIG"; then pending=true; fi
    if ! jq --arg name "$username" --rawfile pass /dev/fd/3 --argjson pending "$pending" '
        if $pending then .routing.rules |= .[1:] else . end |
        (.inbounds[] | select(.tag == "http-proxy" or .tag == "socks5-proxy") | .settings.accounts) |=
        (map(select(.user != "@ft-unprovisioned" and .user != $name)) + [{user:$name, pass:$pass}])
    ' "$XRAY_CONFIG" > "$stage" 3< <(printf '%s' "$proxy_password") || ! validate_proxy_auth_config "$stage" ||
        ! write_preserving_inode "$stage" "$XRAY_CONFIG" 600; then
        rm -f "$stage"
        return 1
    fi
    rm -f "$stage"
}

# =============================================================================
# FUNCTION: rebuild_proxy_accounts_from_users_json
# =============================================================================
# Description: Rebuild SOCKS5 and HTTP proxy accounts in Xray config from users.json.
#              Called after xray config (re)generation to prevent open proxy access.
#              Root cause fix: xray HTTP inbound has no "auth" flag — empty accounts
#              means no auth required. This function ensures accounts stay in sync.
# Arguments: none
# Returns: 0 on success, 1 on failure
# =============================================================================
rebuild_proxy_accounts_from_users_json() {
    if ! jq -e 'any(.inbounds[]; .tag == "socks5-proxy" or .tag == "http-proxy")'  "${XRAY_CONFIG}" >/dev/null 2>&1; then
        log_info "Proxy inbounds not in config, skipping accounts rebuild"
        return 0
    fi

    local proxy_accounts
    proxy_accounts=$(jq '[.users[]
        | select(.proxy_password != null and .proxy_password != "")
        | {user: .username, pass: .proxy_password}
    ]' "${USERS_JSON}" 2>/dev/null) || {
        log_error "Cannot read users for proxy account synchronization"
        return 1
    }

    local tmp
    tmp=$(mktemp)
    local pending=false
    if proxy_config_is_pending "$XRAY_CONFIG"; then
        if [[ "$(jq 'length' <<< "$proxy_accounts")" == 0 ]]; then rm -f "$tmp"; return 0; fi
        pending=true
    fi
    if ! jq --argjson accs "$proxy_accounts" --argjson pending "$pending" \
       'if $pending then .routing.rules |= .[1:] else . end |
        (.inbounds[] | select(.tag == "socks5-proxy" or .tag == "http-proxy")
        | .settings.accounts) = $accs' \
       "${XRAY_CONFIG}" > "$tmp"; then
        rm -f "$tmp"
        log_error "Failed to rebuild proxy accounts from users.json"
        return 1
    fi
    if ! validate_proxy_auth_config "$tmp"; then
        rm -f "$tmp"
        return 1
    fi
    write_preserving_inode "$tmp" "${XRAY_CONFIG}" 600 || return 1

    local count
    count=$(echo "$proxy_accounts" | jq 'length')
    log_success "Proxy accounts rebuilt from users.json: $count user(s)"
}

# =============================================================================
# FUNCTION: remove_proxy_accounts
# =============================================================================
# Description: Remove user from SOCKS5 and HTTP proxy accounts in Xray config
# Arguments:
#   $1 - username
#   $2 - optional staging configuration path
# Returns:
#   0 on success, 1 on failure
# =============================================================================
remove_proxy_accounts() {
    local username="$1"
    local config="${2:-$XRAY_CONFIG}"

    # Check if SOCKS5 proxy inbound exists
    if ! jq -e 'any(.inbounds[]; .tag == "socks5-proxy" or .tag == "http-proxy")'  "$config" >/dev/null 2>&1; then
        log_info "Proxy support not enabled, skipping proxy account removal"
        return 0
    fi

    log_info "Removing user from proxy accounts..."

    local temp_file
    temp_file=$(mktemp)

    # Remove account from SOCKS5 and HTTP inbounds in a single jq pass.
    # map(select(.user != $user)) is a no-op if the user doesn't exist (idempotent).
    # (. // []) on the right side of |= guards against a null accounts key;
    # using // [] on the left side of |= causes "Invalid path expression" when null.
    if ! jq --arg user "$username" '
        (.inbounds[] | select(.tag == "socks5-proxy") | .settings.accounts) |= (. // [] | map(select(.user != $user))) |
        (.inbounds[] | select(.tag == "http-proxy")   | .settings.accounts) |= (. // [] | map(select(.user != $user)))
      ' "$config" > "$temp_file"; then
        log_error "Failed to update proxy accounts"
        rm -f "$temp_file"
        return 1
    fi

    # Write preserving inode (required for Docker bind mounts)
    if ! write_preserving_inode "$temp_file" "$config" 600; then
        log_error "Failed to save updated Xray config"
        rm -f "$temp_file"
        return 1
    fi

    # Verify removal
    if jq -e --arg user "$username" \
       '.inbounds[] | select(.tag == "socks5-proxy") | .settings.accounts[] | select(.user == $user)' \
       "$config" >/dev/null 2>&1; then
        log_error "Failed to verify proxy account removal for '$username'"
        return 1
    fi

    log_success "User removed from proxy accounts"
    return 0
}

# ============================================================================
# TASK-11.3: Proxy Password Management
# ============================================================================

# =============================================================================
# FUNCTION: show_proxy_credentials
# =============================================================================
# Description: Display proxy credentials for a user
# Arguments:
#   $1 - username
# Returns: 0 on success, 1 on failure
# Related: TASK-11.3 (Proxy Password Management)
# =============================================================================
show_proxy_credentials() {
    local username="$1"
    if [[ ${FT_SERVICE_MODE-} == vpn ]]; then
        log_error "Public proxy is disabled"
        return 1
    fi

    # Validate user exists
    if ! user_exists "$username"; then
        log_error "User '$username' not found"
        return 1
    fi

    # Get proxy password from users.json
    local proxy_password
    proxy_password=$(jq -r --arg user "$username" '.users[] | select(.username == $user and (.connection_type // "both") != "vpn") | .proxy_password' "$USERS_JSON" 2>/dev/null)

    if [[ -z "$proxy_password" || "$proxy_password" == "null" ]]; then
        log_warning "User '$username' does not have proxy credentials"
        log_info "Proxy support may not be enabled for this installation"
        return 1
    fi

    # Load environment variables to determine proxy mode
    local enable_public_proxy="false"
    local domain=""
    local server_ip

    if [[ -f "$ENV_FILE" ]]; then
        enable_public_proxy=$(grep -E "^ENABLE_PUBLIC_PROXY=" "$ENV_FILE" 2>/dev/null | cut -d'=' -f2 || echo "false")
        domain=$(grep -E "^DOMAIN=" "$ENV_FILE" 2>/dev/null | cut -d'=' -f2 || echo "")
    fi

    # Get server IP for display
    server_ip=$(get_server_ip)

    if [[ ${FT_SERVICE_MODE-} == proxy || ${FT_SERVICE_MODE-} == both ]]; then enable_public_proxy=true; fi

    # Determine proxy schemes and host based on mode
    local socks_scheme="socks5"
    local http_scheme="http"
    local proxy_host="${server_ip}"
    local mode_label="Localhost Only"

    if [[ "$enable_public_proxy" == "true" ]] && [[ -n "$domain" ]]; then
        [[ -z ${FT_SOCKS_TLS_PORT-1080} ]] || socks_scheme=socks5s
        [[ -z ${FT_HTTPS_PROXY_PORT-8118} ]] || http_scheme=https
        proxy_host="${domain}"
        mode_label="Public access ($http_scheme)"
    fi

    local http_authority
    http_authority=$(proxy_authority "$http_scheme" "$proxy_host" "${FT_HTTPS_PROXY_PORT:-${FT_HTTP_PLAIN_PORT:-8118}}")
    # Display credentials
    echo ""
    echo "═══════════════════════════════════════════════════════"
    echo "  PROXY CREDENTIALS: $username ($mode_label)"
    echo "═══════════════════════════════════════════════════════"
    echo ""
    echo "Username: $username"
    echo "Password: $proxy_password"
    echo ""
    if [[ "$enable_public_proxy" == "true" ]]; then
        echo "⚠️  WARNING: Proxy accessible from public internet"
        echo ""
    fi
    echo "─────────────────────────────────────────────────────"
    if [[ -n ${FT_SOCKS_TLS_PORT-1080}${FT_SOCKS_PLAIN_PORT-} ]]; then
    echo "SOCKS5 Proxy:"
    echo "  Host:     ${proxy_host}"
    echo "  Port:     ${FT_SOCKS_TLS_PORT:-${FT_SOCKS_PLAIN_PORT:-1080}}"
    echo "  URI:      ${socks_scheme}://${username}:${proxy_password}@${proxy_host}:${FT_SOCKS_TLS_PORT:-${FT_SOCKS_PLAIN_PORT:-1080}}"
    echo ""
    fi
    echo "HTTP Proxy:"
    echo "  Host:     ${proxy_host}"
    echo "  Port:     ${FT_HTTPS_PROXY_PORT:-${FT_HTTP_PLAIN_PORT:-8118}}"
    echo "  URI:      ${http_scheme}://${username}:${proxy_password}@${http_authority}"
    echo ""
    echo "─────────────────────────────────────────────────────"
    echo "Usage Examples:"
    echo ""
    if [[ "$enable_public_proxy" == "true" ]]; then
        echo "  curl --proxy ${http_scheme}://${username}:${proxy_password}@${http_authority} https://ifconfig.me"
    else
        echo "  curl --socks5 ${username}:${proxy_password}@${proxy_host}:${FT_SOCKS_TLS_PORT:-${FT_SOCKS_PLAIN_PORT:-1080}} https://ifconfig.me"
        echo "  curl --proxy ${http_scheme}://${username}:${proxy_password}@${http_authority} https://ifconfig.me"
    fi
    echo ""
    echo "VSCode (settings.json):"
    echo "  \"http.proxy\": \"${http_scheme}://${http_authority}\","
    echo "  \"http.proxyAuthorization\": \"Basic $(printf '%s:%s' "$username" "$proxy_password" | base64 | tr -d '\n')\""
    echo "═══════════════════════════════════════════════════════"
    echo ""

    return 0
}

# =============================================================================
# FUNCTION: reset_proxy_password
# =============================================================================
# Description: Reset proxy password for a user
# Arguments:
#   $1 - username
# Returns: 0 on success, 1 on failure
# Related: TASK-11.3 (Proxy Password Management)
# =============================================================================
reset_proxy_password() (
    [[ ${FT_SERVICE_MODE-} != vpn ]] || { log_error "Proxy service is disabled"; return 1; }
    exec 201>"$LOCK_FILE" || return 1
    flock -x 201 || return 1
    local username="$1"

    # Validate user exists
    if ! user_exists "$username"; then
        log_error "User '$username' not found"
        return 1
    fi

    # Check if user has proxy password
    local old_password
    old_password=$(jq -r ".users[] | select(.username == \"$username\") | .proxy_password" "$USERS_JSON" 2>/dev/null)

    if [[ -z "$old_password" || "$old_password" == "null" ]] || ! jq -e --arg name "$username" 'any(.users[]; .username == $name and (.connection_type // "both") != "vpn")' "$USERS_JSON" >/dev/null; then
        log_error "User '$username' does not have proxy credentials"
        log_info "Proxy support may not be enabled for this installation"
        return 1
    fi

    log_info "Resetting proxy password for user: $username"

    # Generate new password
    local new_password
    new_password=$(generate_proxy_password)
    if [[ -z "$new_password" ]]; then
        log_error "Failed to generate new password"
        return 1
    fi

    local work
    work=$(mktemp -d) || return 1
    cp -p "$XRAY_CONFIG" "$work/xray.before" && cp -p "$USERS_JSON" "$work/users.before" || return 1
    jq --arg name "$username" --rawfile pass /dev/fd/3 '(.users[] | select(.username == $name).proxy_password) = $pass' "$USERS_JSON" > "$work/users.next" 3< <(printf '%s' "$new_password") || return 1
    if ! update_proxy_accounts "$username" "$new_password" || ! reload_xray ||
            ! write_preserving_inode "$work/users.next" "$USERS_JSON"; then
        if write_preserving_inode "$work/xray.before" "$XRAY_CONFIG" 600 &&
                write_preserving_inode "$work/users.before" "$USERS_JSON" && reload_xray; then
            rm -rf "$work"
        else
            log_error "Password rollback needs operator recovery from $work"
        fi
        return 1
    fi
    rm -rf "$work"

    # Regenerate proxy configuration files with new password (TASK-11.4)
    log_info "Regenerating proxy configuration files..."
    if ! export_all_proxy_configs "$username" "$new_password"; then
        log_warning "Failed to regenerate proxy configs"
    fi

    # Load environment variables to determine proxy mode
    local enable_public_proxy="false"
    local domain=""
    local server_ip

    if [[ -f "$ENV_FILE" ]]; then
        enable_public_proxy=$(grep -E "^ENABLE_PUBLIC_PROXY=" "$ENV_FILE" 2>/dev/null | cut -d'=' -f2 || echo "false")
        domain=$(grep -E "^DOMAIN=" "$ENV_FILE" 2>/dev/null | cut -d'=' -f2 || echo "")
    fi

    # Get server IP for display
    server_ip=$(get_server_ip)

    if [[ ${FT_SERVICE_MODE-} == proxy || ${FT_SERVICE_MODE-} == both ]]; then enable_public_proxy=true; fi

    # Determine proxy schemes and host based on mode
    local socks_scheme="socks5"
    local http_scheme="http"
    local proxy_host="${server_ip}"
    local mode_label="v3.2"

    if [[ "$enable_public_proxy" == "true" ]] && [[ -n "$domain" ]]; then
        [[ -z ${FT_SOCKS_TLS_PORT-1080} ]] || socks_scheme=socks5s
        [[ -z ${FT_HTTPS_PROXY_PORT-8118} ]] || http_scheme=https
        proxy_host="${domain}"
        mode_label="v4.0 - Public TLS"
    fi

    local http_authority
    http_authority=$(proxy_authority "$http_scheme" "$proxy_host" "${FT_HTTPS_PROXY_PORT:-${FT_HTTP_PLAIN_PORT:-8118}}")
    echo ""
    echo "═══════════════════════════════════════════════════════"
    echo "  PROXY PASSWORD RESET SUCCESSFUL ($mode_label)"
    echo "═══════════════════════════════════════════════════════"
    echo ""
    echo "Username: $username"
    echo "New Password: $new_password"
    echo ""
    if [[ "$enable_public_proxy" == "true" ]]; then
        echo "⚠️  WARNING: Proxy accessible from public internet"
        echo ""
    fi
    [[ -z ${FT_SOCKS_TLS_PORT-1080}${FT_SOCKS_PLAIN_PORT-} ]] || echo "SOCKS5: ${socks_scheme}://${username}:${new_password}@${proxy_host}:${FT_SOCKS_TLS_PORT:-${FT_SOCKS_PLAIN_PORT:-1080}}"
    echo "HTTP:   ${http_scheme}://${username}:${new_password}@${http_authority}"
    echo ""
    echo "NOTE: Proxy config files updated in /opt/familytraffic/data/clients/$username/"
    echo "═══════════════════════════════════════════════════════"
    echo ""

    return 0
)

# ============================================================================
# TASK-11.4: Proxy Configuration File Export
# ============================================================================

# =============================================================================
# FUNCTION: get_server_ip
# =============================================================================
# Description: Get external server IP address from ENV_FILE or auto-detect
# Returns: IP address string or "SERVER_IP_NOT_DETECTED" fallback
# Related: v3.2 Public Proxy Support
# =============================================================================
get_server_ip() {
    local server_ip=""

    # Try reading from ENV_FILE first (preferred method)
    if [[ -f "$ENV_FILE" ]]; then
        server_ip=$(sed -n 's/^SERVER_IP=//p' "$ENV_FILE")
    fi

    # Fallback: auto-detect if not in ENV_FILE or if empty
    if [[ -z "$server_ip" || "$server_ip" == "SERVER_IP_NOT_DETECTED" ]]; then
        server_ip=$(curl -s --max-time 5 ifconfig.me 2>/dev/null)
    fi

    # Final fallback
    if [[ -z "$server_ip" ]]; then
        server_ip="SERVER_IP_NOT_DETECTED"
        log_warning "Failed to detect server IP address"
    fi

    echo "$server_ip"
}

# =============================================================================
# FUNCTION: export_socks5_config
# =============================================================================
# Description: Export SOCKS5 proxy configuration to file
# Arguments:
#   $1 - username
#   $2 - proxy_password
#   $3 - output_dir (optional, defaults to /opt/familytraffic/data/clients/$username)
# Returns: 0 on success, 1 on failure
# Output: socks5_config.txt with SOCKS5 URI
# Related: TASK-11.4 (Proxy Configuration Export)
# Note: v3.3 - Uses socks5s:// (TLS) for public proxy, socks5:// for localhost
# =============================================================================
proxy_authority() {
    local host=$2 port=$3
    printf '%s:%s\n' "$host" "$port"
}

proxy_client_address() {
    local protocol=$1 credentials=${2-} host=${DOMAIN:-127.0.0.1} scheme port
    if [[ $protocol == http ]]; then
        scheme=https
        port=${FT_HTTPS_PROXY_PORT-8118}
        if [[ -z $port ]]; then scheme=http; port=${FT_HTTP_PLAIN_PORT:?}; fi
    else
        scheme=socks5s
        port=${FT_SOCKS_TLS_PORT-1080}
        if [[ -z $port ]]; then scheme=socks5; port=${FT_SOCKS_PLAIN_PORT:?}; fi
    fi
    if [[ ${ENABLE_PUBLIC_PROXY:-false} != true ]]; then
        host=127.0.0.1 scheme=$protocol
    elif [[ -z ${DOMAIN:-} ]]; then
        host=$(get_server_ip) || return 1
    fi
    printf '%s://%s%s\n' "$scheme" "${credentials:+$credentials@}" "$(proxy_authority "$scheme" "$host" "$port")"
}

export_socks5_config() {
    local username="$1"
    local password="$2"
    local output_dir="${3:-${CLIENTS_DIR}/${username}}"

    # Create directory if not exists
    mkdir -p "$output_dir"
    chmod 700 "$output_dir"

    proxy_client_address socks5 "$username:$password" > "$output_dir/socks5_config.txt" || return 1
    chmod 600 "$output_dir/socks5_config.txt"

    # No-TLS variant (port 1081)
    if [[ "${PROXY_NOTLS_ENABLED:-false}" == "true" && "${ENABLE_PUBLIC_PROXY:-false}" == "true" ]]; then
        echo "socks5://${username}:${password}@${DOMAIN}:${FT_SOCKS_PLAIN_PORT:-1081}" \
            > "$output_dir/socks5_notls_config.txt"
        chmod 600 "$output_dir/socks5_notls_config.txt"
    fi

    return 0
}

# =============================================================================
# FUNCTION: export_http_config
# =============================================================================
# Description: Export HTTP proxy configuration to file
# Arguments:
#   $1 - username
#   $2 - proxy_password
#   $3 - output_dir (optional, defaults to /opt/familytraffic/data/clients/$username)
# Returns: 0 on success, 1 on failure
# Output: http_config.txt with HTTP URI
# Related: TASK-11.4 (Proxy Configuration Export)
# Note: v3.3 - Uses https:// (TLS) for public proxy, http:// for localhost
# =============================================================================
export_http_config() {
    local username="$1"
    local password="$2"
    local output_dir="${3:-${CLIENTS_DIR}/${username}}"

    # Create directory if not exists
    mkdir -p "$output_dir"
    chmod 700 "$output_dir"

    proxy_client_address http "$username:$password" > "$output_dir/http_config.txt" || return 1
    chmod 600 "$output_dir/http_config.txt"

    # No-TLS variant (port 8119)
    if [[ "${PROXY_NOTLS_ENABLED:-false}" == "true" && "${ENABLE_PUBLIC_PROXY:-false}" == "true" ]]; then
        echo "http://${username}:${password}@${DOMAIN}:${FT_HTTP_PLAIN_PORT:-8119}" \
            > "$output_dir/http_notls_config.txt"
        chmod 600 "$output_dir/http_notls_config.txt"
    fi

    return 0
}

# =============================================================================
# FUNCTION: export_vscode_config
# =============================================================================
# Description: Export VSCode proxy settings to JSON file
# Arguments:
#   $1 - username
#   $2 - proxy_password
#   $3 - output_dir (optional, defaults to /opt/familytraffic/data/clients/$username)
# Returns: 0 on success, 1 on failure
# Output: vscode_settings.json with VSCode proxy configuration
# Related: TASK-11.4 (Proxy Configuration Export)
# =============================================================================
export_vscode_config() {
    local username="$1"
    local password="$2"
    local output_dir="${3:-${CLIENTS_DIR}/${username}}"

    # Create directory if not exists
    mkdir -p "$output_dir"
    chmod 700 "$output_dir"

    # Determine proxy URL based on mode (v3.3)
    local proxy_url
    local strict_ssl="false"

    proxy_url=$(proxy_client_address http) || return 1
    [[ $proxy_url != https://* ]] || strict_ssl=true

    # Generate base64 encoded credentials for VSCode proxyAuthorization
    # VSCode does not support credentials in http.proxy URL, requires separate auth header
    local auth_base64
    auth_base64=$(printf '%s:%s' "$username" "$password" | base64 | tr -d '\n')

    # Write VSCode settings JSON with HTTP proxy and base64 auth
    # Note: Using HTTP proxy (port 8118) instead of SOCKS5 for better VSCode compatibility
    cat > "$output_dir/vscode_settings.json" <<EOF
{
  "http.proxy": "${proxy_url}",
  "http.proxyAuthorization": "Basic ${auth_base64}",
  "http.proxyStrictSSL": ${strict_ssl},
  "http.proxySupport": "on"
}
EOF

    chmod 600 "$output_dir/vscode_settings.json"
    return 0
}

# =============================================================================
# FUNCTION: export_docker_config
# =============================================================================
# Description: Export Docker daemon proxy configuration to JSON file
# Arguments:
#   $1 - username
#   $2 - proxy_password
#   $3 - output_dir (optional, defaults to /opt/familytraffic/data/clients/$username)
# Returns: 0 on success, 1 on failure
# Output: docker_daemon.json with Docker proxy configuration
# Related: TASK-11.4 (Proxy Configuration Export)
# =============================================================================
export_docker_config() {
    local username="$1"
    local password="$2"
    local output_dir="${3:-${CLIENTS_DIR}/${username}}"

    # Create directory if not exists
    mkdir -p "$output_dir"
    chmod 700 "$output_dir"

    # Determine proxy URL based on mode (v3.3)
    local proxy_url

    proxy_url=$(proxy_client_address http "$username:$password") || return 1

    # Write Docker daemon config JSON
    cat > "$output_dir/docker_daemon.json" <<EOF
{
  "proxies": {
    "default": {
      "httpProxy": "${proxy_url}",
      "httpsProxy": "${proxy_url}",
      "noProxy": "localhost,127.0.0.0/8"
    }
  }
}
EOF

    chmod 600 "$output_dir/docker_daemon.json"
    return 0
}

# =============================================================================
# FUNCTION: export_bash_config
# =============================================================================
# Description: Export Bash proxy environment variables to shell script
# Arguments:
#   $1 - username
#   $2 - proxy_password
#   $3 - output_dir (optional, defaults to /opt/familytraffic/data/clients/$username)
# Returns: 0 on success, 1 on failure
# Output: bash_exports.sh with proxy environment variables
# Related: TASK-11.4 (Proxy Configuration Export)
# =============================================================================
export_bash_config() {
    local username="$1"
    local password="$2"
    local output_dir="${3:-${CLIENTS_DIR}/${username}}"

    # Create directory if not exists
    mkdir -p "$output_dir"
    chmod 700 "$output_dir"

    # Determine proxy URL based on mode (v3.3)
    local proxy_url
    local mode_label

    proxy_url=$(proxy_client_address http "$username:$password") || return 1

    mode_label=${proxy_url%%:*}

    # Write bash exports script
    cat > "$output_dir/bash_exports.sh" <<EOF
#!/bin/bash
# VLESS Reality Proxy Configuration (${mode_label})
# Usage: source bash_exports.sh

export http_proxy="${proxy_url}"
export https_proxy="${proxy_url}"
export HTTP_PROXY="\$http_proxy"
export HTTPS_PROXY="\$https_proxy"
export NO_PROXY="localhost,127.0.0.0/8"

echo "Proxy environment variables set (${mode_label}):"
echo "  http_proxy=\$http_proxy"
echo "  https_proxy=\$https_proxy"
EOF

    chmod 700 "$output_dir/bash_exports.sh"
    return 0
}

# =============================================================================
# FUNCTION: export_git_config
# =============================================================================
# Description: Export Git proxy configuration instructions to text file
# Arguments:
#   $1 - username
#   $2 - proxy_password
#   $3 - output_dir (optional, defaults to /opt/familytraffic/data/clients/$username)
# Returns: 0 on success, 1 on failure
# Output: git_config.txt with Git proxy setup commands
# Related: TASK-3.6 (v3.3 Git Config)
# =============================================================================
export_git_config() {
    local username="$1"
    local password="$2"
    local output_dir="${3:-${CLIENTS_DIR}/${username}}"

    # Create directory if not exists
    mkdir -p "$output_dir"
    chmod 700 "$output_dir"

    # Determine proxy URL based on mode (v4.0 - simplified)
    local socks_proxy
    local http_proxy

    if [[ -n ${FT_SOCKS_TLS_PORT-1080}${FT_SOCKS_PLAIN_PORT-} ]]; then
        socks_proxy=$(proxy_client_address socks5 "$username:$password") || return 1
    fi
    http_proxy=$(proxy_client_address http "$username:$password") || return 1

    if [[ -z ${FT_SOCKS_TLS_PORT-1080}${FT_SOCKS_PLAIN_PORT-} ]]; then
        (umask 077; printf 'git config --global http.proxy %s\n' "$http_proxy" > "$output_dir/git_config.txt")
        return
    fi

    # Write Git config instructions
    cat > "$output_dir/git_config.txt" <<EOF
# Git Proxy Configuration
# VLESS Reality VPN - Git Setup Instructions

## Option 1: SOCKS5 Proxy (Recommended)
# Configure Git to use SOCKS5 proxy for all operations:
git config --global http.proxy ${socks_proxy}
git config --global https.proxy ${socks_proxy}

# Or for a specific repository:
cd /path/to/repo
git config http.proxy ${socks_proxy}
git config https.proxy ${socks_proxy}

## Option 2: HTTP Proxy
# Alternatively, use HTTP proxy:
git config --global http.proxy ${http_proxy}
git config --global https.proxy ${http_proxy}

## Remove Proxy Configuration
# To remove proxy settings:
git config --global --unset http.proxy
git config --global --unset https.proxy

## Verify Configuration
# Check current Git proxy settings:
git config --global --get http.proxy
git config --global --get https.proxy

## Test Git Operations
# Test cloning a repository:
git clone https://github.com/torvalds/linux.git

## Notes:
# - SOCKS5 proxy is recommended for better performance
# - Use --global flag for system-wide configuration
# - Use repository-specific config for selective proxy usage
# - Git proxy works for both HTTP and SSH protocols when using http.proxy
EOF

    chmod 600 "$output_dir/git_config.txt"
    return 0
}

# =============================================================================
# FUNCTION: export_all_proxy_configs
# =============================================================================
# Description: Export all 6 proxy configuration files for a user (v3.3)
# Arguments:
#   $1 - username
#   $2 - proxy_password (optional, will read from users.json if not provided)
# Returns: 0 on success, 1 on failure
# Output: 6 proxy config files in /opt/familytraffic/data/clients/$username/
# Related: TASK-11.4 (Proxy Configuration Export)
# =============================================================================
export_all_proxy_configs() {
    local username="$1"
    local proxy_password="${2:-}"

    source "${USER_MANAGEMENT_LIB_DIR}/proxy_security.sh"
    PROXY_NOTLS_ENABLED=$(resolve_proxy_notls "${PROXY_NOTLS_ENABLED-}" "$ENV_FILE") || return 1
    export PROXY_NOTLS_ENABLED

    # Load environment variables from .env file (v3.4 TLS support)
    # Required for export functions to determine protocol (socks5/socks5s, http/https)
    if [[ -f "$ENV_FILE" ]]; then
        # Export variables so they're available in export_* functions
        ENABLE_PUBLIC_PROXY=$(sed -n 's/^ENABLE_PUBLIC_PROXY=//p' "$ENV_FILE")
        if [[ -n ${FT_SERVICE_MODE-} ]]; then
            if [[ $FT_SERVICE_MODE == vpn ]]; then ENABLE_PUBLIC_PROXY=false; else ENABLE_PUBLIC_PROXY=true; fi
        fi
        export ENABLE_PUBLIC_PROXY
        export ENABLE_PROXY_TLS=$(grep -E "^ENABLE_PROXY_TLS=" "$ENV_FILE" 2>/dev/null | cut -d'=' -f2)
        export DOMAIN=$(grep -E "^DOMAIN=" "$ENV_FILE" 2>/dev/null | cut -d'=' -f2)

        # Set defaults if not found in .env
        [[ -z "$ENABLE_PUBLIC_PROXY" ]] && export ENABLE_PUBLIC_PROXY="false"
        [[ -z "$ENABLE_PROXY_TLS" ]] && export ENABLE_PROXY_TLS="false"
        [[ -z "$DOMAIN" ]] && export DOMAIN=""
    else
        # .env file not found, use defaults (no TLS)
        export ENABLE_PUBLIC_PROXY="false"
        export ENABLE_PROXY_TLS="false"
        export DOMAIN=""
    fi

    # If password not provided, read from users.json
    if [[ -z "$proxy_password" ]]; then
        proxy_password=$(jq -r ".users[] | select(.username == \"$username\") | .proxy_password" "$USERS_JSON" 2>/dev/null)

        if [[ -z "$proxy_password" || "$proxy_password" == "null" ]]; then
            log_warning "No proxy password found for user '$username'"
            log_info "Skipping proxy config export (proxy may not be enabled)"
            return 0
        fi
    fi

    local output_dir="${CLIENTS_DIR}/${username}"

    log_info "Exporting proxy configurations for user '$username'..."

    # Export all 6 config files (v3.3)
    if [[ -n ${FT_SOCKS_TLS_PORT-1080}${FT_SOCKS_PLAIN_PORT-} ]]; then
        export_socks5_config "$username" "$proxy_password" "$output_dir" || return 1
    fi
    export_http_config "$username" "$proxy_password" "$output_dir" || return 1
    export_vscode_config "$username" "$proxy_password" "$output_dir" || return 1
    export_docker_config "$username" "$proxy_password" "$output_dir" || return 1
    export_bash_config "$username" "$proxy_password" "$output_dir" || return 1
    export_git_config "$username" "$proxy_password" "$output_dir" || return 1

    log_success "Proxy configs exported to: $output_dir/"
    local file_list="http_config.txt, vscode_settings.json, docker_daemon.json, bash_exports.sh, git_config.txt"
    [[ -z ${FT_SOCKS_TLS_PORT-1080}${FT_SOCKS_PLAIN_PORT-} ]] || file_list+=", socks5_config.txt"
    if [[ "${PROXY_NOTLS_ENABLED:-false}" == "true" ]]; then
        file_list+=", http_notls_config.txt"
        [[ -z ${FT_SOCKS_PLAIN_PORT-1081} ]] || file_list+=", socks5_notls_config.txt"
    fi
    log_info "Files: $file_list"

    return 0
}

# =============================================================================
# FUNCTION: regenerate_configs (v3.3)
# =============================================================================
# Description: Regenerate all proxy configuration files for existing user
#              Useful for v3.2 → v3.3 migration (IP → domain, plaintext → TLS)
# Arguments:
#   $1 - username
# Returns: 0 on success, 1 on failure
# Related: TASK-5.2 (v3.3 Migration Support)
# =============================================================================
regenerate_configs() {
    local username="$1"

    echo ""
    log_info "Regenerating configurations for user: $username"
    echo ""

    # Step 1: Validate user exists
    if ! user_exists "$username"; then
        log_error "User '$username' not found"
        return 1
    fi

    # Step 2: Get user data from users.json
    local user_info
    user_info=$(jq -ec --arg name "$username" '.users[] | select(.username == $name)' "$USERS_JSON") || return 1
    if [[ -z "$user_info" ]]; then
        log_error "Failed to retrieve user information"
        return 1
    fi

    local uuid
    local proxy_password connection_type
    connection_type=$(jq -r '.connection_type // "both"' <<< "$user_info")

    uuid=$(echo "$user_info" | jq -r '.uuid')
    proxy_password=$(echo "$user_info" | jq -r '.proxy_password // empty')

    log_success "Retrieved user data:"
    log_info "  UUID: $uuid"
    if [[ -n "$proxy_password" ]]; then
        log_info "  Proxy password: [exists]"
    else
        log_warning "  Proxy password: [not set - proxy may not be enabled]"
    fi

    # Step 3: Regenerate VLESS configuration
    local user_dir="${CLIENTS_DIR}/${username}"
    mkdir -p "$user_dir"
    chmod 700 "$user_dir"

    if [[ $connection_type != proxy && ${FT_SERVICE_MODE:-both} != proxy && -n $uuid && $uuid != null ]]; then
        log_info "Regenerating VLESS configuration..."

        # Generate VLESS URI
        local vless_uri
        vless_uri=$(generate_vless_uri "$username" "$uuid")

        # Save VLESS URI
        echo "$vless_uri" > "${user_dir}/vless_uri.txt"
        chmod 600 "${user_dir}/vless_uri.txt"
        log_success "VLESS URI updated"

        # Generate QR code if qrencode available
        if command -v qrencode &>/dev/null; then
            qrencode -o "${user_dir}/vless_qr.png" -t PNG -s 10 "$vless_uri" 2>/dev/null
            chmod 600 "${user_dir}/vless_qr.png"
            log_success "QR code regenerated"
        else
            log_warning "qrencode not available - QR code not generated"
        fi

    fi

    # Step 4: Regenerate proxy configurations (if proxy enabled)
    if [[ ${FT_SERVICE_MODE:-both} != vpn && $connection_type != vpn && -n "$proxy_password" ]]; then
        log_info "Regenerating proxy configurations..."

        if ! export_all_proxy_configs "$username" "$proxy_password"; then
            log_error "Failed to regenerate proxy configs"
            return 1
        fi

        log_success "Proxy configs regenerated (6 files)"
    else
        log_info "Proxy not enabled, skipping proxy config regeneration"
    fi

    log_success "Client configurations regenerated in $user_dir"
    return 0
}

# ============================================================================
# v5.25: Schema Migration (connection_type field)
# ============================================================================

migrate_users_schema_v525() {
    # Check if users.json exists
    if [[ ! -f "$USERS_JSON" ]]; then
        return 0  # Nothing to migrate
    fi

    # Check if any user is missing connection_type field
    local missing_count
    missing_count=$(jq '[.users[] | select(.connection_type == null)] | length' "$USERS_JSON" 2>/dev/null || echo "0")

    if [[ "$missing_count" -eq 0 ]]; then
        return 0  # All users already have connection_type
    fi

    log_info "Migrating users schema (v5.25): Adding connection_type field to $missing_count user(s)..."

    # Create lock file directory if it doesn't exist
    local lock_dir
    lock_dir=$(dirname "$LOCK_FILE")
    mkdir -p "$lock_dir" 2>/dev/null || true

    # Atomic update with exclusive lock
    (
        # Acquire exclusive lock unless caller already holds it
        if [[ "${_FT_USERS_LOCK_HELD:-false}" != true ]]; then flock -x 200 || return 1; fi

        # Create temporary file
        local temp_file="${USERS_JSON}.tmp.$$"

        # Add connection_type="both" to all users missing this field
        if ! (
            umask 077
            jq '.users |= map(
                if .connection_type == null then
                    . + {"connection_type": "both"}
                else
                    .
                end
            )' "$USERS_JSON" > "$temp_file"
        ); then
            log_error "Failed to generate migrated users database JSON"
            rm -f "$temp_file"
            return 1
        fi

        # Verify JSON is non-empty and structurally valid before replacing database
        if [[ ! -s "$temp_file" ]] || ! jq -e --slurpfile orig "$USERS_JSON" '
            type == "object" and (.users | type == "array") and
            (.users | length == ($orig[0].users | length)) and
            all(.users[]; .connection_type != null)
        ' "$temp_file" >/dev/null 2>&1; then
            log_error "Generated invalid JSON during migration"
            rm -f "$temp_file"
            return 1
        fi

        # Write preserving inode (required for Docker bind mounts)
        if ! write_preserving_inode "$temp_file" "$USERS_JSON"; then
            rm -f "$temp_file"
            return 1
        fi

        # Set proper permissions
        chmod 600 "$USERS_JSON"
        chown root:root "$USERS_JSON" 2>/dev/null || true

    ) 200>"$LOCK_FILE" || return 1

    log_success "Schema migration completed: $missing_count user(s) updated with connection_type=both"
    return 0
}

# ============================================================================
# FUNCTION: migrate_xtls_vision (v5.25)
# ============================================================================
# Description: Add flow=xtls-rprx-vision to all existing Xray client objects
#              that were created before XTLS Vision was added to the code.
#              Safety-net: on current installations all users already have flow.
# Returns: 0 on success, 1 on failure
# ============================================================================
migrate_xtls_vision() {
    log_info "Checking XTLS Vision migration status..."

    if [[ ! -f "$XRAY_CONFIG" ]]; then
        log_error "Xray configuration not found: $XRAY_CONFIG"
        return 1
    fi

    chmod 600 "$XRAY_CONFIG" || return 1

    # Count clients missing flow field
    local missing_count
    missing_count=$(jq '[.inbounds[0].settings.clients[] | select(.flow == null or .flow == "")] | length' \
        "$XRAY_CONFIG" 2>/dev/null || echo "0")

    if [[ "$missing_count" == "0" ]]; then
        log_success "XTLS Vision already configured for all users (no migration needed)"
        return 0
    fi

    log_info "Found $missing_count user(s) without flow field — migrating..."

    # Backup
    local backup
    backup=$(mktemp "${XRAY_CONFIG}.bak.XXXXXX") || return 1
    cp "$XRAY_CONFIG" "$backup" || return 1

    # Add flow field to all clients missing it
    local temp_file
    temp_file=$(mktemp "${XRAY_CONFIG}.tmp.migrate.XXXXXX") || return 1
    jq '(.inbounds[0].settings.clients[] | select(.flow == null or .flow == "")) |= . + {"flow": "xtls-rprx-vision"}' \
        "$XRAY_CONFIG" > "$temp_file"

    if ! jq empty "$temp_file" 2>/dev/null; then
        log_error "Migration produced invalid JSON"
        rm -f "$temp_file"
        return 1
    fi

    write_preserving_inode "$temp_file" "$XRAY_CONFIG" 600 || return 1
    rm -f "$backup"

    log_success "XTLS Vision migration complete: $missing_count user(s) updated"
    log_warning "IMPORTANT: Existing clients must update their VLESS URI to include flow=xtls-rprx-vision"
    log_warning "Use 'vless list-users' to regenerate QR codes/URIs for affected users"

    # Reload Xray to apply changes
    docker exec familytraffic supervisorctl -c /etc/familytraffic/supervisord.conf restart xray 2>/dev/null && log_success "Xray restarted to apply Vision migration"

    return 0
}

# ============================================================================
# v5.25: Connection Type Selection (vpn|proxy|both)
# ============================================================================

# ============================================================================
# Get human-readable connection type label
# ============================================================================
get_connection_type_label() {
    local conn_type="$1"

    case "$conn_type" in
        vpn)
            echo "🔐 VPN only (VLESS Reality)"
            ;;
        proxy)
            echo "🌐 Proxy only (SOCKS5 + HTTP)"
            ;;
        both)
            echo "🔐🌐 Both (VPN + Proxy)"
            ;;
        *)
            echo "$conn_type"
            ;;
    esac
}

select_connection_type() {
    case "${FT_SERVICE_MODE-}" in
        proxy|vpn) printf '%s\n' "$FT_SERVICE_MODE"; return ;;
    esac
    # Выводим меню в stderr, чтобы пользователь его видел
    echo "" >&2
    echo "═══════════════════════════════════════════════════════" >&2
    echo "  🔧 Выберите тип подключения для пользователя" >&2
    echo "═══════════════════════════════════════════════════════" >&2
    echo "" >&2
    echo "  1) 🔐 VPN only (VLESS Reality)" >&2
    echo "     └─ Для мобильных клиентов (V2Ray, Nekoray, Hiddify, etc.)" >&2
    echo "     └─ Полное шифрование трафика с маскировкой под TLS" >&2
    echo "" >&2
    echo "  2) 🌐 Proxy only (SOCKS5 + HTTP)" >&2
    echo "     └─ Для браузеров и приложений с настройками прокси" >&2
    echo "     └─ Быстрая настройка без дополнительного ПО" >&2
    echo "" >&2
    echo "  3) 🔐🌐 Both (VPN + Proxy)" >&2
    echo "     └─ Полный доступ к обоим режимам подключения" >&2
    echo "     └─ Максимальная гибкость использования" >&2
    echo "" >&2

    local choice=""
    while true; do
        # Читаем ввод пользователя (stderr для промпта)
        if ! read -r -p "Ваш выбор [1-3]: " choice </dev/tty; then
            return 1
        fi

        case "$choice" in
            1)
                # Возвращаем результат в stdout
                echo "vpn"
                return 0
                ;;
            2)
                echo "proxy"
                return 0
                ;;
            3)
                echo "both"
                return 0
                ;;
            *)
                log_error "Неверный выбор. Пожалуйста, введите 1, 2 или 3" >&2
                ;;
        esac
    done
}

# ============================================================================
# TASK-6.1: User Creation Workflow
# ============================================================================

# Read an interactive prompt during create_user().
# When stdin is reserved (e.g. --proxy-password-stdin), prompt on /dev/tty if a
# controlling terminal is available; otherwise apply the caller's default value.
_read_create_user_prompt() {
    local prompt="$1"
    local out_var="$2"
    local default_val="$3"
    local stdin_reserved="$4"
    local reply=""

    if [[ "$stdin_reserved" == true ]]; then
        if (: </dev/tty) 2>/dev/null; then
            if ! read -r -p "$prompt" reply </dev/tty; then
                return 1
            fi
        else
            reply="$default_val"
        fi
    else
        if ! read -r -p "$prompt" reply; then
            if [[ ! -t 0 ]]; then
                reply="$default_val"
            else
                return 1
            fi
        fi
    fi

    if [[ -z "$reply" ]]; then
        reply="$default_val"
    fi
    printf -v "$out_var" '%s' "$reply"
    return 0
}

create_user() (
    local username="${1-}"
    if [[ -z "$username" ]]; then
        log_error "Username is required"
        return 1
    fi
    shift

    local connection_type=""
    local proxy_password_stdin=false
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --proxy-password-stdin)
                proxy_password_stdin=true
                ;;
            vpn|proxy|both)
                if [[ -n "$connection_type" ]]; then
                    log_error "Connection type specified more than once: $1"
                    return 1
                fi
                connection_type="$1"
                ;;
            -*)
                log_error "Unknown option: $1"
                return 1
                ;;
            *)
                if [[ -z "$connection_type" ]]; then
                    log_error "Unknown connection type: $1"
                    return 1
                fi
                log_error "Unexpected argument: $1"
                return 1
                ;;
        esac
        shift
    done

    if [[ -n "$connection_type" && "${FT_SERVICE_MODE:-both}" != both && "$connection_type" != "$FT_SERVICE_MODE" ]]; then
        log_error "Connection type $connection_type is unavailable in $FT_SERVICE_MODE mode"
        return 1
    fi

    if [[ "$proxy_password_stdin" == true && ( "$connection_type" == "vpn" || "${FT_SERVICE_MODE:-both}" == "vpn" ) ]]; then
        log_error "Proxy password cannot be specified for VPN-only user"
        return 1
    fi

    if [[ "$proxy_password_stdin" == true && -z "$connection_type" && "${FT_SERVICE_MODE:-both}" == "both" ]] && ! (: </dev/tty) 2>/dev/null; then
        log_error "Connection type (proxy or both) must be specified explicitly when using --proxy-password-stdin without a terminal"
        return 1
    fi

    echo ""
    log_info "Creating new VPN user: $username"
    echo ""

    # Step 1: Validate username
    if ! validate_username "$username"; then
        return 1
    fi

    # Step 2: Check if user already exists
    if user_exists "$username"; then
        log_error "User '$username' already exists"
        return 1
    fi

    # Step 2.5: Select connection type (v5.25)
    if [[ -z $connection_type ]]; then
        connection_type=$(select_connection_type) || return 1
    fi
    if [[ -z "$connection_type" ]]; then
        log_error "Failed to select connection type"
        return 1
    fi
    if [[ "$proxy_password_stdin" == true && "$connection_type" == "vpn" ]]; then
        log_error "Proxy password cannot be specified for VPN-only user"
        return 1
    fi

    local connection_type_label
    connection_type_label=$(get_connection_type_label "$connection_type")

    echo ""
    log_success "Выбран тип подключения: $connection_type_label"
    echo ""

    # Step 3: Generate UUID (only for vpn or both)
    local uuid=""
    if [[ "$connection_type" == "vpn" || "$connection_type" == "both" ]]; then
        uuid=$(generate_uuid)
        if [[ -z "$uuid" ]]; then
            log_error "Failed to generate UUID"
            return 1
        fi
        log_success "Generated UUID: $uuid"
    fi

    # Step 3.1: Generate unique shortId (v1.2 schema - per-user shortIds, only for vpn or both)
    local short_id=""
    if [[ "$connection_type" == "vpn" || "$connection_type" == "both" ]]; then
        short_id=$(generate_short_id)
        if [[ -z "$short_id" ]]; then
            log_error "Failed to generate shortId"
            return 1
        fi
        log_success "Generated shortId: $short_id"
    fi

    # Step 3.5: Configure proxy password (TASK-11.1, only for proxy or both)
    local proxy_password=""
    if [[ "$connection_type" == "proxy" || "$connection_type" == "both" ]]; then
        if [[ "$proxy_password_stdin" == true ]]; then
            if ! IFS= read -r proxy_password && [[ -z "$proxy_password" ]]; then
                log_error "Failed to read proxy password from stdin"
                return 1
            fi
            if ! validate_proxy_password "$proxy_password"; then
                return 1
            fi
            log_success "Using custom proxy password from stdin"
        else
            proxy_password=$(select_proxy_password) || return 1
        fi
    fi

    # Step 3.6: Select TLS fingerprint for device type (only for vpn or both)
    local fingerprint="randomized"  # Default (DPI hardening v5.32)

    if [[ "$connection_type" == "vpn" || "$connection_type" == "both" ]]; then
        echo ""
        log_info "Select TLS fingerprint for client device:"
        echo "  1) Randomized (RECOMMENDED) - Maximum DPI protection, random fingerprint per connection"
        echo "  2) Android (chrome fingerprint) - Static fingerprint for Android devices"
        echo "  3) iOS (safari fingerprint) - Static fingerprint for iOS/macOS devices"
        echo "  4) Other/Universal (firefox fingerprint) - Static fingerprint, universal compatibility"
        echo ""

        local fingerprint_choice

        while true; do
            _read_create_user_prompt "Enter choice [1-4, default: 1]: " fingerprint_choice "1" "$proxy_password_stdin" || return 1

            case "$fingerprint_choice" in
                1)
                    fingerprint="randomized"
                    log_success "Selected fingerprint: randomized (Maximum DPI protection)"
                    break
                    ;;
                2)
                    fingerprint="chrome"
                    log_success "Selected fingerprint: chrome (Android)"
                    break
                    ;;
                3)
                    fingerprint="safari"
                    log_success "Selected fingerprint: safari (iOS/macOS)"
                    break
                    ;;
                4)
                    fingerprint="firefox"
                    log_success "Selected fingerprint: firefox (Universal)"
                    break
                    ;;
                *)
                    log_error "Invalid choice. Please enter 1, 2, 3, or 4"
                    ;;
            esac
        done
    fi

    # Step 3.7: Select external proxy (optional, v5.24, only for vpn or both)
    local external_proxy_id=""

    if [[ "$connection_type" == "vpn" || "$connection_type" == "both" ]]; then
        echo ""
        log_info "External Proxy Configuration (optional):"
        echo "  Route this user's traffic through an external proxy?"
        echo ""

        local external_proxy_db="/opt/familytraffic/config/external_proxy.json"

        # Check if external proxies are configured
        if [[ -f "$external_proxy_db" ]]; then
            local proxy_count
            proxy_count=$(jq -r '.proxies | length' "$external_proxy_db" 2>/dev/null || echo "0")

            if [[ "$proxy_count" != "0" ]]; then
                echo "  Available external proxies:"
                jq -r '.proxies[] | "    \(.id): \(.type)://\(.address):\(.port)"' "$external_proxy_db" 2>/dev/null
                echo "    none: Direct routing (no external proxy)"
                echo ""

                local proxy_choice
                while true; do
                    _read_create_user_prompt "Enter proxy ID or 'none' [default: none]: " proxy_choice "none" "$proxy_password_stdin" || return 1

                    if [[ "$proxy_choice" == "none" ]]; then
                        log_success "Selected: Direct routing (no external proxy)"
                        external_proxy_id=""
                        break
                    else
                        # Validate proxy exists
                        if validate_external_proxy_assignment "$proxy_choice"; then
                            external_proxy_id="$proxy_choice"
                            log_success "Selected external proxy: $external_proxy_id"
                            break
                        else
                            log_error "Invalid proxy ID. Please try again or enter 'none'"
                        fi
                    fi
                done
            else
                echo "  No external proxies configured."
                echo "  Run 'familytraffic-external-proxy add' to configure an external proxy."
                echo ""
                log_info "Using direct routing (no external proxy)"
                external_proxy_id=""
            fi
        else
            echo "  No external proxies configured."
            echo "  Run 'familytraffic-external-proxy add' to configure an external proxy."
            echo ""
            log_info "Using direct routing (no external proxy)"
            external_proxy_id=""
        fi
    fi

    # Step 3.8: Configure MTProxy secret (optional, v6.1)
    local mtproxy_secret=""
    local mtproxy_secret_type=""
    local mtproxy_domain=""

    echo ""
    log_info "MTProxy Configuration (optional):"
    echo "  Generate Telegram MTProxy secret for this user?"
    echo "  MTProxy provides transport obfuscation for Telegram traffic."
    echo ""

    # Check if MTProxy is installed
    local mtproxy_config="/opt/familytraffic/config/mtproxy/mtproxy_config.json"
    local mtproxy_available=false

    if [[ -f "$mtproxy_config" ]]; then
        mtproxy_available=true
        echo "  MTProxy is installed and available"
    else
        echo "  MTProxy is not installed (run 'mtproxy-setup' to install)"
    fi
    echo ""

    if [[ "$mtproxy_available" == "true" ]]; then
        local mtproxy_choice
        while true; do
            _read_create_user_prompt "Generate MTProxy secret? (y/n) [default: n]: " mtproxy_choice "n" "$proxy_password_stdin" || return 1

            if [[ "$mtproxy_choice" =~ ^[Yy]$ ]]; then
                # Select secret type
                echo ""
                log_info "Select MTProxy secret type:"
                echo "  1) Standard (32 hex) - Basic MTProxy secret"
                echo "  2) dd-type (random padding) - DPI resistance with random padding"
                echo "  3) ee-type (fake-TLS) - Maximum DPI resistance, requires domain"
                echo ""

                local secret_type_choice
                while true; do
                    _read_create_user_prompt "Enter choice [1-3, default: 2]: " secret_type_choice "2" "$proxy_password_stdin" || return 1

                    case "$secret_type_choice" in
                        1)
                            mtproxy_secret_type="standard"
                            log_success "Selected secret type: standard"
                            break
                            ;;
                        2)
                            mtproxy_secret_type="dd"
                            log_success "Selected secret type: dd (random padding)"
                            break
                            ;;
                        3)
                            mtproxy_secret_type="ee"
                            log_success "Selected secret type: ee (fake-TLS)"

                            # Prompt for domain (required for ee-type)
                            echo ""
                            echo "  Recommended domains: www.google.com, www.cloudflare.com, www.bing.com"
                            echo ""
                            while true; do
                                _read_create_user_prompt "Enter domain for fake-TLS (e.g., www.google.com): " mtproxy_domain "" "$proxy_password_stdin" || return 1

                                if [[ -z "$mtproxy_domain" ]]; then
                                    log_error "Domain is required for ee-type secrets"
                                    [[ "$proxy_password_stdin" == true ]] && ! (: </dev/tty) 2>/dev/null && return 1
                                    continue
                                fi

                                # Validate domain using mtproxy_secret_manager function
                                if validate_mtproxy_domain "$mtproxy_domain" "false"; then
                                    log_success "Domain validated: $mtproxy_domain"
                                    break
                                else
                                    log_error "Invalid domain. Please try again"
                                fi
                            done
                            break
                            ;;
                        *)
                            log_error "Invalid choice. Please enter 1, 2, or 3"
                            ;;
                    esac
                done

                # Source mtproxy_secret_manager.sh
                if [[ -f "${USER_MANAGEMENT_LIB_DIR}/mtproxy_secret_manager.sh" ]]; then
                    source "${USER_MANAGEMENT_LIB_DIR}/mtproxy_secret_manager.sh"
                else
                    log_error "MTProxy secret manager not found: ${USER_MANAGEMENT_LIB_DIR}/mtproxy_secret_manager.sh"
                    log_warning "Skipping MTProxy configuration"
                    mtproxy_secret=""
                    mtproxy_secret_type=""
                    mtproxy_domain=""
                    break
                fi

                # Generate secret
                log_info "Generating MTProxy secret..."
                mtproxy_secret=$(generate_mtproxy_secret "$mtproxy_secret_type" "$mtproxy_domain")

                if [[ -z "$mtproxy_secret" ]]; then
                    log_error "Failed to generate MTProxy secret"
                    log_warning "Skipping MTProxy configuration"
                    mtproxy_secret=""
                    mtproxy_secret_type=""
                    mtproxy_domain=""
                else
                    log_success "MTProxy secret generated: ${mtproxy_secret:0:16}..."
                fi
                break
            elif [[ "$mtproxy_choice" =~ ^[Nn]$ ]]; then
                log_info "Skipping MTProxy configuration"
                break
            else
                log_error "Invalid choice. Please enter y or n"
            fi
        done
    fi

    exec 201>"$LOCK_FILE" || return 1
    flock -x 201 || return 1
    if user_exists "$username"; then log_error "User already exists"; return 1; fi
    local work rollback_users=false rollback_xray=false restore_failed=false
    work=$(mktemp -d) || return 1
    cp -p "$XRAY_CONFIG" "$work/xray.before" && cp -p "$USERS_JSON" "$work/users.before" || return 1
    trap '
        if [[ $rollback_users == true || $rollback_xray == true ]]; then
            restore_failed=false
            if [[ $rollback_users == true ]] && ! write_preserving_inode "$work/users.before" "$USERS_JSON"; then
                restore_failed=true
            fi
            if [[ $rollback_xray == true ]]; then
                if ! write_preserving_inode "$work/xray.before" "$XRAY_CONFIG" 600 || ! reload_xray; then
                    restore_failed=true
                fi
            fi
            if [[ $restore_failed == true ]]; then
                log_error "Account activation failed. Recovery files retained in $work"
                exit 1
            fi
        fi
        rm -rf "$work"
    ' EXIT
    # Run schema migration (v5.25) only after all inputs are validated and backups exist
    rollback_users=true
    _FT_USERS_LOCK_HELD=true migrate_users_schema_v525 || return 1
    # Step 4: Create user directory
    local user_dir="${CLIENTS_DIR}/${username}"
    if ! mkdir -p "$user_dir"; then
        log_error "Failed to create user directory: $user_dir"
        return 1
    fi
    chmod 700 "$user_dir"
    log_success "Created user directory: $user_dir"

    # Step 5: Add user to users.json (atomic) with proxy password, shortId, fingerprint, external_proxy_id, connection_type, and MTProxy fields (v6.1)
    if ! add_user_to_json "$username" "$uuid" "$proxy_password" "$short_id" "$fingerprint" "$external_proxy_id" "$connection_type" "$mtproxy_secret" "$mtproxy_secret_type" "$mtproxy_domain" locked; then
        # Cleanup on failure
        return 1
    fi

    # Step 6: Add client to Xray configuration (VLESS) and shortId to realitySettings (only for vpn or both)
    rollback_xray=true
    if [[ "$connection_type" == "vpn" || "$connection_type" == "both" ]]; then
        if ! add_client_to_xray "$username" "$uuid" "$short_id"; then
            # Rollback: remove from users.json
            log_warning "Rolling back user creation..."
            # The transaction restores the database and active configuration.
            return 1
        fi
    fi

    # Step 6.5: Add user to proxy accounts (TASK-11.1, only for proxy or both)
    if [[ "$connection_type" == "proxy" || "$connection_type" == "both" ]]; then
        if ! update_proxy_accounts "$username" "$proxy_password"; then
            log_error "Failed to activate proxy accounts"
            return 1
        fi
    fi

    # Step 6.6: Apply per-user routing (v5.24)
    # Only if external_proxy_id is set, otherwise skip
    if [[ -n "$external_proxy_id" ]]; then
        log_info "Applying per-user external proxy routing..."
        if ! apply_per_user_routing; then
            log_warning "Failed to apply per-user routing (continuing anyway)"
            # Don't fail completely - routing will be applied on next reload
        fi
    fi

    # Step 6.7: Regenerate MTProxy secret file (v6.1)
    # Only if mtproxy_secret is set, otherwise skip
    if [[ -n "$mtproxy_secret" ]]; then
        log_info "Regenerating MTProxy secret file..."

        # Source mtproxy_manager.sh
        if [[ -f "${USER_MANAGEMENT_LIB_DIR}/mtproxy_manager.sh" ]]; then
            source "${USER_MANAGEMENT_LIB_DIR}/mtproxy_manager.sh"

            if ! regenerate_mtproxy_secret_file_from_users; then
                log_warning "Failed to regenerate MTProxy secret file (continuing anyway)"
                # Don't fail completely - secret file can be regenerated manually
            else
                log_success "MTProxy secret file updated"
                log_info "Restart MTProxy to apply changes: mtproxy restart"
            fi
        else
            log_warning "MTProxy manager not found, skipping secret file regeneration"
        fi
    fi

    # Step 7: Reload Xray
    reload_xray || return 1
    rollback_users=false
    rollback_xray=false

    # Step 8: Display user creation summary
    log_success "User '$username' created successfully!"
    echo ""
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
    echo "  📋 Connection Type: $connection_type_label"
    echo "  👤 Username:        $username"
    echo "  📁 Directory:       $user_dir"
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
    echo ""

    # Step 9: Generate and display VLESS URI (only for vpn or both)
    if [[ "$connection_type" == "vpn" || "$connection_type" == "both" ]]; then
        local vless_uri
        vless_uri=$(generate_vless_uri "$username" "$uuid")

        if declare -F generate_qr_code &>/dev/null; then
            # QR generator is available, use it
            generate_qr_code "$username" "$uuid" "$vless_uri"
        else
            # Fallback: just save URI
            echo "$vless_uri" > "${user_dir}/vless_uri.txt"
            chmod 600 "${user_dir}/vless_uri.txt"

            echo ""
            echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
            echo "  🔐 VLESS (Reality) CONNECTION"
            echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
            echo "UUID: $uuid"
            echo ""
            echo "VLESS URI:"
            echo "$vless_uri"
            echo ""
            echo "URI saved to: ${user_dir}/vless_uri.txt"
            echo ""
            log_warning "QR code generator not available. Install qrencode: apt-get install qrencode"
            echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
            echo ""
        fi
    fi

    # Step 10: Export proxy configuration files (TASK-11.4, only for proxy or both)
    if [[ "$connection_type" == "proxy" || "$connection_type" == "both" ]]; then
        if ! export_all_proxy_configs "$username" "$proxy_password"; then
            log_warning "Failed to export proxy configs (continuing anyway)"
        elif [[ "$proxy_password_stdin" == true ]]; then
            echo ""
            echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
            echo "  🌐 PROXY CONFIGURATION"
            echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
            echo "Config files saved to: ${user_dir}/"
            echo "View credentials later with: familytraffic show-user $username"
            echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
            echo ""
        else
            # v5.1: Display proxy URIs after successful export
            local socks5_uri=""
            local http_uri=""

            if [[ -f "${user_dir}/socks5_config.txt" ]]; then
                socks5_uri=$(cat "${user_dir}/socks5_config.txt")
            fi

            if [[ -f "${user_dir}/http_config.txt" ]]; then
                http_uri=$(cat "${user_dir}/http_config.txt")
            fi

            if [[ -n "$socks5_uri" ]] || [[ -n "$http_uri" ]]; then
                echo ""
                echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
                echo "  🌐 PROXY CONFIGURATION (SOCKS5 + HTTP)"
                echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
                [[ -n "$socks5_uri" ]] && echo "SOCKS5: $socks5_uri"
                [[ -n "$http_uri" ]] && echo "HTTP:   $http_uri"

                # v5.35: Display no-TLS proxy URIs if available
                if [[ -f "${user_dir}/socks5_notls_config.txt" ]]; then
                    local socks5_notls_uri
                    socks5_notls_uri=$(cat "${user_dir}/socks5_notls_config.txt")
                    echo "SOCKS5 (no TLS): $socks5_notls_uri"
                fi
                if [[ -f "${user_dir}/http_notls_config.txt" ]]; then
                    local http_notls_uri
                    http_notls_uri=$(cat "${user_dir}/http_notls_config.txt")
                    echo "HTTP   (no TLS): $http_notls_uri"
                fi

                echo ""
                echo "Config files saved to: ${user_dir}/"
                echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
                echo ""
            fi
        fi
    fi

    return 0
)

# ============================================================================
# TASK-6.5: User Removal
# ============================================================================

remove_user() (
    local username="$1"
    local uuid connection_type work rollback=false database_changed=false restore_failed=false

    validate_username "$username" || return 1
    # Hold the existing database lock across validation, application, and commit.
    exec 201>"$LOCK_FILE" || return 1
    flock -x 201 || return 1

    log_info "Removing VPN user: $username"
    if ! user_exists "$username"; then
        log_error "User '$username' does not exist"
        return 1
    fi

    uuid=$(jq -er --arg user "$username" '.users[] | select(.username == $user) | .uuid // ""' "$USERS_JSON") || return 1
    connection_type=$(jq -er --arg user "$username" '.users[] | select(.username == $user) | .connection_type // "both"' "$USERS_JSON") || return 1
    if [[ -z "$uuid" && "$connection_type" != "proxy" ]]; then
        log_error "Failed to retrieve UUID for user '$username'"
        return 1
    fi

    if [[ "$connection_type" == proxy || "$connection_type" == both ]]; then
        if jq -e 'any(.inbounds[]; .tag == "socks5-proxy" or .tag == "http-proxy")' "$XRAY_CONFIG" >/dev/null; then
            if ! validate_proxy_auth_config "$XRAY_CONFIG" || ! validate_saved_proxy_accounts "$XRAY_CONFIG" "$USERS_JSON"; then
                log_error 'Proxy accounts disagree with saved users; synchronize before removal'
                return 1
            fi
        fi
    fi

    work=$(mktemp -d) || return 1
    chmod 700 "$work" || { rmdir "$work"; return 1; }
    trap '
        if [[ "$rollback" == true ]]; then
            if [[ "$database_changed" == true ]]; then
                write_preserving_inode "$work/users.before" "$USERS_JSON" || { restore_failed=true; log_error "Failed to restore user database"; }
            fi
            if write_preserving_inode "$work/xray.before" "$XRAY_CONFIG" 600; then
                reload_xray || { restore_failed=true; log_error "Configuration restored, but Xray reload failed; operator action required"; }
            else
                restore_failed=true
                log_error "Failed to restore Xray configuration; operator action required"
            fi
        fi
        if [[ "$restore_failed" == true ]]; then
            log_error "Recovery files retained in $work"
        else
            rm -rf "$work"
        fi
    ' EXIT
    cp -p "$XRAY_CONFIG" "$work/xray.before" || return 1
    cp -p "$USERS_JSON" "$work/users.before" || return 1
    # Stage deletion and the existing legacy schema migration without changing users.json.
    jq --arg user "$username" '
        .users |= map(select(.username != $user) |
            if .connection_type == null then . + {connection_type: "both"} else . end)
    ' "$USERS_JSON" > "$work/users.next" || return 1

    rollback=true
    if [[ "$connection_type" == vpn || "$connection_type" == both ]]; then
        remove_client_from_xray "$uuid" "$username" || return 1
    fi
    if [[ "$connection_type" == proxy || "$connection_type" == both ]]; then
        cp -p "$XRAY_CONFIG" "$work/xray.next" || return 1
        remove_proxy_accounts "$username" "$work/xray.next" || return 1
        # Apply the same closed state as a fresh installation before committing deletion.
        if jq -e '[.inbounds[] | select(.tag == "socks5-proxy" or .tag == "http-proxy")] |
            length > 0 and all(.[]; .settings.accounts | length == 0)' "$work/xray.next" >/dev/null; then
            initialize_pending_proxy_config "$work/xray.next" || return 1
        fi
        validate_proxy_auth_config "$work/xray.next" || return 1
        write_preserving_inode "$work/xray.next" "$XRAY_CONFIG" 600 || return 1
    fi
    if ! reload_xray; then
        log_error 'User removal failed: Xray activation failed; preserving user database'
        return 1
    fi

    database_changed=true
    write_preserving_inode "$work/users.next" "$USERS_JSON" || return 1
    chmod 600 "$USERS_JSON" || return 1
    rollback=false

    local user_dir="${CLIENTS_DIR}/${username}"
    if [[ -d "$user_dir" ]]; then
        rm -rf "$user_dir" || return 1
    fi
    log_success "User '$username' removed successfully!"
    return 0
)

# ============================================================================
# List All Users
# ============================================================================

list_users() {
    # Run schema migration (v5.25)
    migrate_users_schema_v525

    if [[ ! -f "$USERS_JSON" ]]; then
        log_error "Users database not found: $USERS_JSON"
        return 1
    fi

    local user_count
    user_count=$(jq '.users | length' "$USERS_JSON" 2>/dev/null || echo "0")

    if [[ "$user_count" -eq 0 ]]; then
        echo ""
        log_info "No users found"
        echo ""
        return 0
    fi

    echo ""
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
    echo "  VPN Users ($user_count total)"
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
    echo ""

    jq -r '.users[] |
        "  \(.username)" +
        "\n    Type: \(.connection_type // "both")" +
        "\n    UUID: \(.uuid)" +
        "\n    Created: \(.created)\n"' "$USERS_JSON"

    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
    echo ""

    return 0
}

# ============================================================================
# Set External Proxy for User (v5.24)
# ============================================================================

cmd_set_user_proxy() {
    local username="$1"
    local proxy_id="${2:-}"

    # Validate username
    if [[ -z "$username" ]]; then
        log_error "Username required"
        echo "Usage: familytraffic set-proxy <username> <proxy-id|none>"
        return 1
    fi

    # Check if user exists
    if ! user_exists "$username"; then
        log_error "User '$username' not found"
        return 1
    fi

    # Handle "none" keyword
    if [[ "$proxy_id" == "none" ]] || [[ "$proxy_id" == "null" ]] || [[ -z "$proxy_id" ]]; then
        proxy_id=""
    fi

    # Validate proxy ID (if not empty)
    if [[ -n "$proxy_id" ]]; then
        if ! validate_external_proxy_assignment "$proxy_id"; then
            return 1
        fi
    fi

    log_info "Updating external proxy assignment for user: $username"

    # Update users.json with flock
    (
        flock -x 200 || {
            log_error "Failed to acquire lock on users database"
            return 1
        }

        # Update external_proxy_id field
        local temp_file
        temp_file=$(mktemp)

        if [[ -n "$proxy_id" ]]; then
            jq --arg username "$username" \
               --arg proxy_id "$proxy_id" \
               '(.users[] | select(.username == $username) | .external_proxy_id) = $proxy_id' \
               "$USERS_JSON" > "$temp_file"
        else
            # Set to null for direct routing
            jq --arg username "$username" \
               '(.users[] | select(.username == $username) | .external_proxy_id) = null' \
               "$USERS_JSON" > "$temp_file"
        fi

        if [[ $? -eq 0 ]]; then
            write_preserving_inode "$temp_file" "$USERS_JSON"
            chmod 600 "$USERS_JSON"
        else
            rm -f "$temp_file"
            log_error "Failed to update users database"
            return 1
        fi

    ) 200>"${USERS_JSON}.lock"

    # Auto-activate proxy if not already active
    if [[ -n "$proxy_id" && "$proxy_id" != "none" && "$proxy_id" != "null" ]]; then
        local proxy_db="${EXTERNAL_PROXY_DB:-/opt/familytraffic/config/external_proxy.json}"
        if [[ -f "$proxy_db" ]]; then
            local is_active
            is_active=$(jq -r --arg id "$proxy_id" '.proxies[] | select(.id == $id) | .active' "$proxy_db" 2>/dev/null || echo "false")

            if [[ "$is_active" != "true" ]]; then
                local temp_file
                temp_file=$(mktemp)
                jq --arg id "$proxy_id" \
                   --arg ts "$(date -Iseconds)" \
                   '(.proxies[] | select(.id == $id) | .active) = true |
                    (.proxies[] | select(.id == $id) | .metadata.last_modified) = $ts |
                    .enabled = true |
                    .metadata.last_modified = $ts' \
                   "$proxy_db" > "$temp_file" && write_preserving_inode "$temp_file" "$proxy_db"

                log_info "Auto-activated external proxy: $proxy_id"
            fi

            # Ensure global enabled flag is set if any proxy is active
            local any_active
            any_active=$(jq '[.proxies[] | select(.active == true)] | length' "$proxy_db" 2>/dev/null || echo "0")
            if [[ "$any_active" -gt 0 ]]; then
                local is_enabled
                is_enabled=$(jq -r '.enabled' "$proxy_db" 2>/dev/null || echo "false")

                if [[ "$is_enabled" != "true" ]]; then
                    local temp_file
                    temp_file=$(mktemp)
                    jq --arg ts "$(date -Iseconds)" \
                       '.enabled = true |
                        .metadata.last_modified = $ts' \
                       "$proxy_db" > "$temp_file" && write_preserving_inode "$temp_file" "$proxy_db"
                fi
            fi
        fi
    fi

    # Apply per-user routing
    log_info "Applying per-user routing configuration..."
    if ! apply_per_user_routing; then
        log_warning "Failed to apply per-user routing (changes saved to database)"
        return 1
    fi

    # Display result
    echo ""
    if [[ -n "$proxy_id" ]]; then
        log_success "✓ User '$username' now routes through external proxy: $proxy_id"
    else
        log_success "✓ User '$username' now uses direct routing (no external proxy)"
    fi

    echo ""
    log_info "Xray configuration reloaded"
    echo ""

    return 0
}

# ============================================================================
# Show External Proxy for User (v5.24)
# ============================================================================

cmd_show_user_proxy() {
    local username="$1"

    # Validate username
    if [[ -z "$username" ]]; then
        log_error "Username required"
        echo "Usage: familytraffic show-proxy <username>"
        return 1
    fi

    # Check if user exists
    if ! user_exists "$username"; then
        log_error "User '$username' not found"
        return 1
    fi

    # Get proxy assignment from users.json
    local proxy_id
    proxy_id=$(jq -r --arg username "$username" \
        '.users[] | select(.username == $username) | .external_proxy_id // "null"' \
        "$USERS_JSON" 2>/dev/null)

    echo ""
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
    echo "  External Proxy Assignment: $username"
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
    echo ""

    if [[ "$proxy_id" == "null" ]] || [[ -z "$proxy_id" ]]; then
        echo "  Routing Mode: Direct (no external proxy)"
        echo "  Outbound Tag: direct"
        echo ""
        echo "  Traffic Flow:"
        echo "    Client → nginx → Xray → Internet"
    else
        # Get proxy details from external_proxy.json
        local ext_proxy_db="/opt/familytraffic/config/external_proxy.json"
        if [[ -f "$ext_proxy_db" ]]; then
            local proxy_type proxy_address proxy_port test_status
            proxy_type=$(jq -r --arg id "$proxy_id" \
                '.proxies[] | select(.id == $id) | .type' \
                "$ext_proxy_db" 2>/dev/null || echo "unknown")
            proxy_address=$(jq -r --arg id "$proxy_id" \
                '.proxies[] | select(.id == $id) | .address' \
                "$ext_proxy_db" 2>/dev/null || echo "unknown")
            proxy_port=$(jq -r --arg id "$proxy_id" \
                '.proxies[] | select(.id == $id) | .port' \
                "$ext_proxy_db" 2>/dev/null || echo "unknown")
            test_status=$(jq -r --arg id "$proxy_id" \
                '.proxies[] | select(.id == $id) | .metadata.test_result.status // "never tested"' \
                "$ext_proxy_db" 2>/dev/null || echo "never tested")

            echo "  Routing Mode: Via External Proxy"
            echo "  Proxy ID: $proxy_id"
            echo "  Outbound Tag: external-proxy-$proxy_id"
            echo ""
            echo "  Proxy Details:"
            echo "    Type: $proxy_type"
            echo "    Address: $proxy_address:$proxy_port"
            echo "    Test Status: $test_status"
            echo ""
            echo "  Traffic Flow:"
            echo "    Client → nginx → Xray → External Proxy → Internet"
        else
            echo "  Routing Mode: Via External Proxy"
            echo "  Proxy ID: $proxy_id"
            echo "  Outbound Tag: external-proxy-$proxy_id"
            echo ""
            echo "  ⚠️  External proxy database not found"
        fi
    fi

    echo ""
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
    echo ""

    return 0
}

# ============================================================================
# List All Proxy Assignments (v5.24)
# ============================================================================

cmd_list_proxy_assignments() {
    if [[ ! -f "$USERS_JSON" ]]; then
        log_error "Users database not found: $USERS_JSON"
        return 1
    fi

    local user_count
    user_count=$(jq '.users | length' "$USERS_JSON" 2>/dev/null || echo "0")

    if [[ "$user_count" -eq 0 ]]; then
        echo ""
        log_info "No users found"
        echo ""
        return 0
    fi

    echo ""
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
    echo "  External Proxy Assignments ($user_count users)"
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
    echo ""

    # Group users by proxy assignment
    local direct_users=()
    local proxied_users=()

    # Read all users and group them
    while IFS=$'\t' read -r username proxy_id; do
        if [[ "$proxy_id" == "null" ]] || [[ -z "$proxy_id" ]]; then
            direct_users+=("$username")
        else
            proxied_users+=("$username:$proxy_id")
        fi
    done < <(jq -r '.users[] | "\(.username)\t\(.external_proxy_id // "null")"' "$USERS_JSON")

    # Display direct routing users
    if [[ ${#direct_users[@]} -gt 0 ]]; then
        echo "  Direct Routing (${#direct_users[@]} users):"
        for username in "${direct_users[@]}"; do
            echo "    • $username → direct"
        done
        echo ""
    fi

    # Display proxied users (grouped by proxy_id)
    if [[ ${#proxied_users[@]} -gt 0 ]]; then
        # Group by proxy_id
        declare -A proxy_groups
        for entry in "${proxied_users[@]}"; do
            local user="${entry%%:*}"
            local pid="${entry##*:}"
            proxy_groups["$pid"]+="$user "
        done

        echo "  Via External Proxy (${#proxied_users[@]} users):"
        for proxy_id in "${!proxy_groups[@]}"; do
            local users_list="${proxy_groups[$proxy_id]}"
            local user_array=($users_list)

            # Get proxy details
            local ext_proxy_db="/opt/familytraffic/config/external_proxy.json"
            local proxy_info="$proxy_id"
            if [[ -f "$ext_proxy_db" ]]; then
                local proxy_type proxy_address
                proxy_type=$(jq -r --arg id "$proxy_id" \
                    '.proxies[] | select(.id == $id) | .type' \
                    "$ext_proxy_db" 2>/dev/null || echo "")
                proxy_address=$(jq -r --arg id "$proxy_id" \
                    '.proxies[] | select(.id == $id) | .address' \
                    "$ext_proxy_db" 2>/dev/null || echo "")

                if [[ -n "$proxy_type" ]] && [[ -n "$proxy_address" ]]; then
                    proxy_info="$proxy_id ($proxy_type://$proxy_address)"
                fi
            fi

            echo "    Proxy: $proxy_info"
            for user in "${user_array[@]}"; do
                echo "      • $user"
            done
            echo ""
        done
    fi

    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
    echo ""

    # Show summary
    echo "Summary:"
    echo "  Total Users: $user_count"
    echo "  Direct Routing: ${#direct_users[@]}"
    echo "  Via External Proxy: ${#proxied_users[@]}"
    echo ""

    return 0
}

# ============================================================================
# Export Functions
# ============================================================================

# Export all functions for use by other scripts
if [[ "${BASH_SOURCE[0]}" != "${0}" ]]; then
    # Script is being sourced
    export -f create_user
    export -f remove_user
    export -f list_users
    export -f user_exists
    export -f get_user_info
    export -f validate_username
    export -f validate_proxy_password
    export -f select_proxy_password
    export -f validate_fingerprint
    export -f validate_external_proxy_assignment
    export -f generate_uuid
    export -f generate_short_id
    export -f regenerate_configs
    export -f add_user_to_json
    export -f remove_user_from_json
    export -f add_client_to_xray
    export -f remove_client_from_xray
    export -f rebuild_proxy_accounts_from_users_json
    export -f remove_proxy_accounts
    export -f apply_per_user_routing
    export -f reload_xray
    export -f write_preserving_inode
    export -f cmd_set_user_proxy
    export -f cmd_show_user_proxy
    export -f cmd_list_proxy_assignments
    export -f generate_vless_uri
    export -f export_socks5_config
    export -f export_http_config
    export -f export_vscode_config
    export -f export_docker_config
    export -f export_bash_config
    export -f export_git_config
    export -f export_all_proxy_configs
    export -f proxy_authority
    export -f get_server_ip
    export -f log_info
    export -f log_success
    export -f log_warning
    export -f log_error
fi

# ============================================================================
# Main Execution (if run directly)
# ============================================================================

if [[ "${BASH_SOURCE[0]}" == "${0}" ]]; then
    # Script is being run directly
    case "${1:-}" in
        create|add)
            if [[ -z "${2:-}" ]]; then
                log_error "Usage: $0 create <username> [vpn|proxy|both] [--proxy-password-stdin]"
                exit 1
            fi
            shift
            create_user "$@"
            ;;
        remove|delete|rm)
            if [[ -z "${2:-}" ]]; then
                log_error "Usage: $0 remove <username>"
                exit 1
            fi
            remove_user "$2"
            ;;
        list|ls)
            list_users
            ;;
        regenerate|regen)
            if [[ -z "${2:-}" ]]; then
                log_error "Usage: $0 regenerate <username>"
                exit 1
            fi
            regenerate_configs "$2"
            ;;
        *)
            echo "Usage: $0 {create|remove|list|regenerate} [username]"
            echo ""
            echo "Commands:"
            echo "  create <username>     - Create new VPN user"
            echo "  remove <username>     - Remove existing user"
            echo "  list                  - List all users"
            echo "  regenerate <username> - Regenerate config files (v3.3 migration)"
            echo ""
            exit 1
            ;;
    esac
fi
