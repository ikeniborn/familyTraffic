#!/bin/bash
################################################################################
# familyTraffic VPN Server - Installation Entry Point
#
# Description:
#   Main entry point for familyTraffic VPN installation system.
#   Orchestrates the complete installation process by calling modular functions
#   from the lib/ directory.
#
# Usage:
#   sudo ./install.sh
#
#   Non-Interactive Mode (for automation):
#     FT_AUTO_CLEANUP=1 sudo ./install.sh          # Auto backup+cleanup old installation
#     FT_AUTO_CLEANUP=2 sudo ./install.sh          # Auto cleanup without backup
#     FT_AUTO_CLEANUP=3 sudo ./install.sh          # Auto skip and exit
#     FT_CONFIRM_CLEANUP=yes sudo ./install.sh     # Auto-confirm cleanup prompts
#     FT_AUTO_INSTALL_DEPS=yes sudo ./install.sh   # Auto-install missing dependencies
#
# Requirements:
#   - Must be run as root
#   - Must be executed from project directory
#   - All lib/* modules must be present
#
# Exit Codes:
#   0 - Success
#   1 - General error
#   2 - Permission error (not root)
#   3 - Dependency error
#
# Version: 5.33.0
# Date: 2026-02-23
################################################################################

set -euo pipefail

# Colors for output
readonly COLOR_RED='\033[0;31m'
readonly COLOR_GREEN='\033[0;32m'
readonly COLOR_YELLOW='\033[0;33m'
readonly COLOR_BLUE='\033[0;34m'
readonly COLOR_CYAN='\033[0;36m'
readonly COLOR_RESET='\033[0m'

# Version tracking (matches CHANGELOG.md)
# Note: renamed from VERSION to FT_VERSION to avoid conflict with /etc/os-release
readonly FT_VERSION="5.33.0"

# Container image configuration (v5.33 familyTraffic)
# GHCR_IMAGE: auto-detected from git remote URL, can be overridden via environment
GHCR_IMAGE="${GHCR_IMAGE:-ghcr.io/$(git config --get remote.origin.url 2>/dev/null | sed 's|.*github.com[:/]\(.*\)\.git|\1|; s|.*github.com[:/]\(.*\)|\1|' | cut -d/ -f1)/familytraffic}"
readonly GHCR_IMAGE
FT_IMAGE_TAG="${FT_IMAGE_TAG:-latest}"
readonly FT_IMAGE_TAG

# Get script directory (works even if script is symlinked)
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
readonly SCRIPT_DIR

# Total installation steps
readonly TOTAL_STEPS=10

################################################################################
# Function: print_message
# Description: Print colored message to stdout
# Arguments:
#   $1 - Color code
#   $2 - Message text
################################################################################
print_message() {
    local color="$1"
    local message="$2"
    echo -e "${color}${message}${COLOR_RESET}"
}

################################################################################
# Function: print_step
# Description: Print step indicator with progress
# Arguments:
#   $1 - Current step number
#   $2 - Step description
################################################################################
print_step() {
    local step="$1"
    local description="$2"
    print_message "${COLOR_CYAN}" "\n[${step}/${TOTAL_STEPS}] ${description}..."
}

################################################################################
# Function: print_success
# Description: Print success message
# Arguments:
#   $1 - Message text
################################################################################
print_success() {
    print_message "${COLOR_GREEN}" "✓ $1"
}

################################################################################
# Function: print_error
# Description: Print error message to stderr
# Arguments:
#   $1 - Message text
################################################################################
print_error() {
    print_message "${COLOR_RED}" "✗ ERROR: $1" >&2
}

################################################################################
# Function: print_warning
# Description: Print warning message
# Arguments:
#   $1 - Message text
################################################################################
print_warning() {
    print_message "${COLOR_YELLOW}" "⚠ WARNING: $1"
}

################################################################################
# Function: cleanup_on_error
# Description: Cleanup handler called on script errors
################################################################################
cleanup_on_error() {
    local exit_code=$?
    if [[ $exit_code -ne 0 ]]; then
        print_error "Installation failed with exit code ${exit_code}"
        print_message "${COLOR_YELLOW}" "\nTo retry installation:"
        print_message "${COLOR_YELLOW}" "  cd ${SCRIPT_DIR}"
        print_message "${COLOR_YELLOW}" "  sudo ./install.sh"
    fi
}

# Set trap for error cleanup
trap cleanup_on_error EXIT

################################################################################
# Function: print_banner
# Description: Display welcome banner
################################################################################
print_banner() {
    cat << 'EOF'
╔══════════════════════════════════════════════════════════════╗
║                                                              ║
║           familyTraffic VPN Server Installation             ║
║                                                              ║
║  Production-grade CLI-based Reality protocol deployment     ║
║  Version: 5.33.0                                           ║
║                                                              ║
╚══════════════════════════════════════════════════════════════╝
EOF
    echo ""
}

################################################################################
# Function: check_root
# Description: Verify script is run with root privileges
# Returns: Exit code 2 if not root
################################################################################
check_root() {
    if [[ $EUID -ne 0 ]]; then
        print_error "This script must be run as root"
        print_message "${COLOR_YELLOW}" "Please run: sudo ./install.sh"
        exit 2
    fi
}

################################################################################
# Function: source_libraries
# Description: Source all required library modules from lib/ directory
# Returns: Exit code 1 if any module is missing
################################################################################
source_libraries() {
    local lib_dir="${SCRIPT_DIR}/lib"
    local required_modules=(
        "common.sh"
        "os_detection.sh"
        "dependencies.sh"
        "old_install_detect.sh"
        "interactive_params.sh"
        "installer_security.sh"
        "sudoers_info.sh"
        "orchestrator.sh"
        "verification.sh"
        "certbot_setup.sh"
    )

    # Check if lib directory exists
    if [[ ! -d "${lib_dir}" ]]; then
        print_error "Library directory not found: ${lib_dir}"
        print_message "${COLOR_YELLOW}" "Make sure you are running this script from the project directory:"
        print_message "${COLOR_YELLOW}" "  cd /path/to/familytraffic"
        print_message "${COLOR_YELLOW}" "  sudo ./install.sh"
        exit 1
    fi

    # Source each required module
    for module in "${required_modules[@]}"; do
        local module_path="${lib_dir}/${module}"

        if [[ ! -f "${module_path}" ]]; then
            print_error "Required module not found: ${module}"
            print_message "${COLOR_YELLOW}" "Expected location: ${module_path}"
            print_message "${COLOR_YELLOW}" "\nPlease ensure all modules are present in the lib/ directory."
            exit 1
        fi

        # shellcheck source=/dev/null
        source "${module_path}" || {
            print_error "Failed to source module: ${module}"
            exit 1
        }

        # After sourcing orchestrator.sh, export paths for subsequent modules
        if [[ "$module" == "orchestrator.sh" ]]; then
            export CONFIG_DIR
            export LOG_DIR="${LOGS_DIR}"
        fi
    done

    print_success "All library modules loaded successfully"
}

################################################################################
# Function: main
# Description: Main installation orchestration function
# Workflow:
#   1. Check root privileges
#   2. Detect operating system
#   3. Validate OS compatibility
#   4. Check for required dependencies
#   5. Install missing dependencies
#   6. Detect old installations
#   7. Collect installation parameters interactively
#   8. Orchestrate the installation process (creates /opt/familytraffic)
#   9. Verify installation success
#   10. Display sudoers configuration instructions
################################################################################
check_fresh_installation() {
    local state choice
    source "$SCRIPT_DIR/lib/reinstall.sh"
    state=$(classify_deployment /opt/familytraffic /opt/vless) || return 1
    [[ $state != fresh ]] || return 0
    trap - EXIT
    choice=$(choose_operation "$state") || exit 1
    [[ $choice != exit ]] || exit 0
    source_libraries
    source "$SCRIPT_DIR/lib/deployment_transaction.sh"
    run_deployment "$choice" /opt/familytraffic
    exit $?
}

main() {
    # Display welcome banner
    print_banner

    unset FT_DNS_CANDIDATE FT_MANAGED_DNS BACKUP
    # Step 1: Root privilege check (before sourcing modules)
    print_step 1 "Checking root privileges"
    check_root
    print_success "Running with root privileges"
    check_fresh_installation

    # Source all library modules
    print_message "${COLOR_BLUE}" "\nLoading installation modules..."
    source_libraries

    # Step 2: Detect operating system
    print_step 2 "Detecting operating system"
    detect_os
    print_success "Operating system detected"

    # Step 3: Validate OS compatibility
    print_step 3 "Validating OS compatibility"
    validate_os
    print_success "Operating system is compatible"

    # Get package manager (required for dependency installation)
    get_package_manager

    # Select and validate the public services before dependency installation or cleanup.
    select_service_mode || exit 1
    if [[ ${FT_SERVICE_MODE:-vpn} != vpn ]]; then
        export FT_DNS_CANDIDATE=1
        echo 'Proxy setup enables host-wide encrypted DNS and blocks non-loopback port 53.'
        echo 'Docker startup requires the DNS guard. Failed local activation may restore plaintext DNS.'
    fi
    check_selected_ports || exit 1

    # Step 4: Check dependencies
    print_step 4 "Checking dependencies"
    if ! check_dependencies; then
        # User declined to install missing dependencies
        print_error "Dependency installation declined"
        exit 1
    fi
    print_success "Dependency check complete"

    # Step 5: Install missing dependencies
    print_step 5 "Installing missing dependencies"
    install_dependencies
    print_success "Dependencies installed"

    # Step 6: Detect old installations
    print_step 6 "Detecting previous installations"
    detect_old_installation

    # If old installation found, offer cleanup before proceeding
    if [[ "$OLD_INSTALL_FOUND" == "true" ]]; then
        display_detection_summary

        # Check for non-interactive mode via environment variable
        if [[ -n "${FT_AUTO_CLEANUP:-}" ]]; then
            cleanup_choice="${FT_AUTO_CLEANUP}"
            print_message "${COLOR_CYAN}" "Non-interactive mode: Using FT_AUTO_CLEANUP=$cleanup_choice"
        else
            echo ""
            print_message "${COLOR_YELLOW}" "Would you like to:"
            print_message "${COLOR_CYAN}" "  1) Backup and cleanup old installation (recommended)"
            print_message "${COLOR_CYAN}" "  2) Cleanup without backup (risky)"
            print_message "${COLOR_CYAN}" "  3) Skip cleanup and exit"
            echo ""

            # Read with 60-second timeout, default to option 3 (safe exit)
            if ! read -t 60 -rp "Enter your choice [1-3] (60s timeout, default=3): " cleanup_choice; then
                cleanup_choice="3"
                echo ""
                print_message "${COLOR_YELLOW}" "Input timeout reached, defaulting to safe exit (option 3)"
            fi

            # If empty input, default to safe exit
            [[ -z "$cleanup_choice" ]] && cleanup_choice="3"
        fi

        case "$cleanup_choice" in
            1)
                print_message "${COLOR_BLUE}" "Creating backup..."
                backup_old_installation || {
                    print_error "Backup failed"
                    exit 1
                }
                print_message "${COLOR_BLUE}" "Cleaning up old installation..."
                cleanup_old_installation || {
                    print_warning "Cleanup completed with warnings"
                }
                ;;
            2)
                print_message "${COLOR_BLUE}" "Cleaning up without backup..."
                cleanup_old_installation || {
                    print_warning "Cleanup completed with warnings"
                }
                ;;
            3)
                print_message "${COLOR_YELLOW}" "Installation cancelled by user"
                exit 0
                ;;
            *)
                print_error "Invalid choice. Installation cancelled."
                exit 1
                ;;
        esac
    fi

    print_success "Old installation check complete"

    # Step 7: Collect installation parameters
    print_step 7 "Collecting installation parameters"
    collect_parameters
    print_success "Parameters collected"

    if [[ -n ${FT_SERVICE_MODE:-} ]]; then
        source "$SCRIPT_DIR/lib/deployment_transaction.sh"
        run_deployment fresh "$INSTALL_ROOT"
    fi

    # Establish management access before enabling host protection.
    if ! configure_install_firewall "${SSH_ALLOW_FROM:-}"; then
        print_error 'Failed to configure UFW while preserving SSH access.'
        exit 1
    fi

    # Step 7.5: Acquire TLS certificate (v3.4) - only if public proxy + TLS enabled
    if [[ "$ENABLE_PUBLIC_PROXY" == "true" ]] && [[ "$ENABLE_PROXY_TLS" == "true" ]]; then
        print_message "${COLOR_BLUE}" "\n━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
        print_message "${COLOR_BLUE}" "  TLS CERTIFICATE ACQUISITION (v3.3)"
        print_message "${COLOR_BLUE}" "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
        echo ""

        # Get server public IP for DNS validation
        local server_ip
        server_ip=$(get_server_public_ip)

        # 1. Validate DNS
        print_message "${COLOR_CYAN}" "[1/4] Validating DNS configuration..."
        if ! validate_domain_dns "$DOMAIN" "$server_ip"; then
            print_error "DNS validation failed. Certificate acquisition aborted."
            print_message "${COLOR_YELLOW}" "Fix DNS configuration and retry installation."
            exit 1
        fi

        # 2. Install certbot
        print_message "${COLOR_CYAN}" "[2/4] Installing certbot..."
        if ! install_certbot; then
            print_error "Certbot installation failed"
            exit 1
        fi

        # 3. Obtain certificate; the unified ACME workflow manages port 80
        print_message "${COLOR_CYAN}" "[3/4] Obtaining Let's Encrypt certificate..."
        print_message "${COLOR_YELLOW}" "  This may take 30-60 seconds..."
        install -D -m 0755 "$SCRIPT_DIR/scripts/familytraffic-acme-hook" /usr/local/lib/familytraffic/acme-hook || exit 1
        if ! obtain_certificate "$DOMAIN" "$EMAIL"; then
            print_error "Certificate acquisition failed"
            exit 1
        fi

        print_message "${COLOR_CYAN}" "[4/4] Enabling the host certificate renewal timer..."
        if ! enable_host_certificate_renewal "$DOMAIN"; then
            print_error "Failed to configure automatic renewal for $DOMAIN"
            exit 1
        fi

        # Install deploy hook script
        print_message "${COLOR_CYAN}" "Installing certificate renewal deploy hook..."
        if [[ -f "${SCRIPT_DIR}/scripts/familytraffic-cert-renew" ]]; then
            cp "${SCRIPT_DIR}/scripts/familytraffic-cert-renew" /usr/local/bin/familytraffic-cert-renew
            chmod 755 /usr/local/bin/familytraffic-cert-renew
            print_success "Deploy hook installed"
        else
            print_warning "Deploy hook script not found, skipping"
        fi

        # Install logrotate configuration for renewal logs (v5.25)
        print_message "${COLOR_CYAN}" "Installing logrotate configuration..."
        cat > /etc/logrotate.d/familytraffic-certbot-renew <<'LOGROTATE_EOF'
# familyTraffic Certificate Renewal Logs Rotation
# Part of familyTraffic VPN v5.33

/opt/familytraffic/logs/certbot-renew.log {
    daily
    rotate 30
    compress
    delaycompress
    missingok
    notifempty
    create 0644 root root
}

/opt/familytraffic/logs/certbot-renew-metrics.json {
    weekly
    rotate 12
    compress
    missingok
    notifempty
    create 0644 root root
}
LOGROTATE_EOF

        if [[ -f /etc/logrotate.d/familytraffic-certbot-renew ]]; then
            chmod 644 /etc/logrotate.d/familytraffic-certbot-renew
            print_success "Logrotate configuration installed"
            print_message "${COLOR_GREEN}" "  Logs: 30 days retention"
            print_message "${COLOR_GREEN}" "  Metrics: 12 weeks retention"
        else
            print_warning "Failed to create logrotate configuration"
        fi

        print_success "TLS certificate acquisition complete"
        print_message "${COLOR_GREEN}" "  Certificate: /etc/letsencrypt/live/$DOMAIN/fullchain.pem"
        print_message "${COLOR_GREEN}" "  Auto-renewal: Enabled (twice daily)"
        echo ""
    fi

    # Step 8: Orchestrate installation (THIS creates /opt/familytraffic and copies files)
    print_step 8 "Orchestrating installation"
    print_message "${COLOR_BLUE}" "  → Creating /opt/familytraffic directory structure"
    print_message "${COLOR_BLUE}" "  → Copying files from project to /opt/familytraffic"
    print_message "${COLOR_BLUE}" "  → Configuring Docker network"
    print_message "${COLOR_BLUE}" "  → Setting up Xray configuration"
    print_message "${COLOR_BLUE}" "  → Deploying containers"
    orchestrate_installation
    print_success "Installation orchestration complete"

    if [[ -n ${BACKUP:-} ]]; then
        phase verifying
        complete_deployment
    fi

    # Step 9: Verify installation
    print_step 9 "Verifying installation"
    if [[ -z ${BACKUP:-} ]]; then verify_installation; fi
    print_success "Installation verified"

    # Step 9.5: Save version file
    echo "${FT_VERSION}" > "${INSTALL_ROOT}/.version"
    chmod 644 "${INSTALL_ROOT}/.version"
    print_message "${COLOR_CYAN}" "Version file saved: v${FT_VERSION}"

    # Step 9.6: Optional MTProxy setup
    local enable_mtproxy="no"
    if [[ -n "${FT_ENABLE_MTPROXY:-}" ]]; then
        enable_mtproxy="${FT_ENABLE_MTPROXY}"
        print_message "${COLOR_CYAN}" "Non-interactive mode: FT_ENABLE_MTPROXY=${enable_mtproxy}"
    else
        echo ""
        print_message "${COLOR_CYAN}" "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
        print_message "${COLOR_CYAN}" "  OPTIONAL: MTProxy for Telegram"
        print_message "${COLOR_CYAN}" "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
        print_message "${COLOR_YELLOW}" "  MTProxy (mtg v2, Fake TLS) — built-in Telegram proxy on port 2053"
        print_message "${COLOR_YELLOW}" "  Active probing protection via nginx cloak-port (4443, loopback-only)"
        echo ""
        if ! read -t 30 -rp "Enable MTProxy now? [y/N] (30s timeout, default=N): " mtproxy_answer; then
            mtproxy_answer="n"
            echo ""
        fi
        [[ "${mtproxy_answer,,}" == "y" || "${mtproxy_answer,,}" == "yes" ]] && enable_mtproxy="yes"
    fi

    if [[ "${enable_mtproxy,,}" == "yes" ]]; then
        print_message "${COLOR_BLUE}" "\nSetting up MTProxy..."
        local mtproxy_cmd="/usr/local/sbin/familytraffic-mtproxy"
        if [[ ! -x "${mtproxy_cmd}" ]]; then
            mtproxy_cmd="${INSTALL_ROOT}/scripts/familytraffic-mtproxy"
        fi

        if [[ -x "${mtproxy_cmd}" ]]; then
            if [[ -n "${DOMAIN:-}" ]]; then
                "${mtproxy_cmd}" setup --domain "${DOMAIN}" || \
                    print_warning "MTProxy setup failed — run 'sudo familytraffic-mtproxy setup' later"
            else
                "${mtproxy_cmd}" setup || \
                    print_warning "MTProxy setup failed — run 'sudo familytraffic-mtproxy setup' later"
            fi
        else
            print_warning "familytraffic-mtproxy command not found — run 'sudo familytraffic-mtproxy setup' after installation"
        fi
    else
        print_message "${COLOR_YELLOW}" "MTProxy skipped — enable later with: sudo familytraffic-mtproxy setup"
    fi

    # Step 10: Display sudoers instructions
    print_step 10 "Displaying sudoers configuration"
    display_sudoers_instructions

    # Final success message
    echo ""
    print_message "${COLOR_GREEN}" "╔══════════════════════════════════════════════════════════════╗"
    print_message "${COLOR_GREEN}" "║                                                              ║"
    print_message "${COLOR_GREEN}" "║           Installation Completed Successfully!              ║"
    print_message "${COLOR_GREEN}" "║                                                              ║"
    print_message "${COLOR_GREEN}" "╚══════════════════════════════════════════════════════════════╝"
    echo ""
    print_message "${COLOR_CYAN}" "Next Steps:"
    print_message "${COLOR_YELLOW}" "  1. Configure sudoers (see instructions above)"
    if [[ "${ENABLE_PUBLIC_PROXY:-false}" == true ]]; then
        print_message "${COLOR_YELLOW}" "  2. Add a user: familytraffic add-user <username> (choose proxy or both for proxy access)"
        print_message "${COLOR_YELLOW}" "     Proxy settings are ready; access stays locked until a proxy user exists."
        print_message "${COLOR_YELLOW}" "     Verify active protection: familytraffic-security check"
    else
        print_message "${COLOR_YELLOW}" "  2. Add your first user: familytraffic add-user <username>"
    fi
    print_message "${COLOR_YELLOW}" "  3. Check service status: familytraffic status"
    print_message "${COLOR_YELLOW}" "  4. View logs: familytraffic logs"
    echo ""
    print_message "${COLOR_CYAN}" "Installation directory: /opt/familytraffic"
    print_message "${COLOR_CYAN}" "Management command: familytraffic"
    echo ""

    # Clear error trap on success
    trap - EXIT
}

################################################################################
# Script Entry Point
################################################################################
main "$@"
