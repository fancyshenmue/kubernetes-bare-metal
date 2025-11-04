#!/bin/bash
#
# Setup Keepalived on load balancer nodes
# Run this on haproxy-001 and haproxy-002
#

set -e

# Load configuration
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/config.sh"

log_info "Setting up Keepalived..."

# ============================================================================
# DETECT NODE
# ============================================================================

current_ip=$(hostname -I | awk '{print $1}')

if [ "$current_ip" == "$HAPROXY_1_IP" ]; then
    KEEPALIVED_STATE="MASTER"
    KEEPALIVED_PRIORITY="$KEEPALIVED_PRIORITY_MASTER"
    KEEPALIVED_ROUTER_ID="$KEEPALIVED_ROUTER_ID_1"
    log_info "Detected HAProxy-001 (MASTER)"
elif [ "$current_ip" == "$HAPROXY_2_IP" ]; then
    KEEPALIVED_STATE="BACKUP"
    KEEPALIVED_PRIORITY="$KEEPALIVED_PRIORITY_BACKUP"
    KEEPALIVED_ROUTER_ID="$KEEPALIVED_ROUTER_ID_2"
    log_info "Detected HAProxy-002 (BACKUP)"
else
    log_error "Could not detect HAProxy node. Current IP: $current_ip"
    exit 1
fi

# ============================================================================
# INSTALL KEEPALIVED
# ============================================================================

log_info "Installing Keepalived..."
sudo apt update
sudo apt install -y keepalived

# Verify installation
keepalived --version || {
    log_error "Failed to install Keepalived"
    exit 1
}

log_success "Keepalived installed"

# ============================================================================
# CREATE HEALTH CHECK SCRIPT
# ============================================================================

log_info "Creating health check script..."

sudo mkdir -p /etc/keepalived/scripts

cat << 'SCRIPT_EOF' | sudo tee /etc/keepalived/scripts/check_haproxy.sh
#!/bin/bash
if systemctl is-active --quiet haproxy; then
    exit 0
else
    exit 1
fi
SCRIPT_EOF

sudo chmod +x /etc/keepalived/scripts/check_haproxy.sh

# Test the script
if sudo /etc/keepalived/scripts/check_haproxy.sh; then
    log_success "Health check script created and tested"
else
    log_warning "Health check script created but HAProxy is not running"
fi

# ============================================================================
# CONFIGURE KEEPALIVED
# ============================================================================

log_info "Configuring Keepalived as $KEEPALIVED_STATE..."

# Detect network interface
INTERFACE=$(ip -o -4 route show to default | awk '{print $5}')
log_info "Using network interface: $INTERFACE"

cat << EOF | sudo tee /etc/keepalived/keepalived.conf
global_defs {
    router_id ${KEEPALIVED_ROUTER_ID}
    enable_script_security
    script_user root
}

# HAProxy health check script
vrrp_script check_haproxy {
    script "/etc/keepalived/scripts/check_haproxy.sh"
    interval 2
    timeout 3
    weight 20
    rise 2
    fall 3
}

# VRRP instance for Virtual IP management
vrrp_instance VI_1 {
    state ${KEEPALIVED_STATE}
    interface ${INTERFACE}
    virtual_router_id ${KEEPALIVED_VIRTUAL_ROUTER_ID}
    priority ${KEEPALIVED_PRIORITY}
    advert_int 1
    nopreempt

    authentication {
        auth_type PASS
        auth_pass ${KEEPALIVED_AUTH_PASS}
    }

    # Virtual IPs
    virtual_ipaddress {
        ${CONTROL_PLANE_VIP}/24
        ${INGRESS_VIP}/24
    }

    # Track HAProxy health
    track_script {
        check_haproxy
    }

    # Notifications
    notify_master "/bin/echo 'Keepalived became MASTER' | /usr/bin/logger -t keepalived"
    notify_backup "/bin/echo 'Keepalived became BACKUP' | /usr/bin/logger -t keepalived"
    notify_fault "/bin/echo 'Keepalived entered FAULT state' | /usr/bin/logger -t keepalived"
}
EOF

log_success "Keepalived configured"

# ============================================================================
# ENABLE AND START KEEPALIVED
# ============================================================================

log_info "Starting Keepalived..."
sudo systemctl enable keepalived
sudo systemctl restart keepalived

# Wait for Keepalived to start
sleep 3

# Verify Keepalived is running
if ! sudo systemctl is-active --quiet keepalived; then
    log_error "Keepalived failed to start"
    sudo journalctl -u keepalived -n 50
    exit 1
fi

log_success "Keepalived is running"

# ============================================================================
# VERIFY VIP ASSIGNMENT
# ============================================================================

log_info "Checking Virtual IP assignment..."
sleep 2

if [ "$KEEPALIVED_STATE" == "MASTER" ]; then
    if ip addr show | grep -q "${CONTROL_PLANE_VIP}"; then
        log_success "Virtual IPs are assigned (MASTER)"
    else
        log_warning "Virtual IPs not yet assigned. Check Keepalived logs:"
        sudo journalctl -u keepalived -n 20
    fi
else
    if ip addr show | grep -q "${CONTROL_PLANE_VIP}"; then
        log_warning "Virtual IPs are assigned on BACKUP node (possible split-brain)"
    else
        log_success "Virtual IPs not assigned (correct for BACKUP)"
    fi
fi

# ============================================================================
# DISPLAY STATUS
# ============================================================================

log_success "Keepalived setup completed successfully!"

cat << EOF

===========================================================================
Keepalived Status:
===========================================================================
$(sudo systemctl is-active --quiet keepalived && echo "✓" || echo "✗") Keepalived is running
State: ${KEEPALIVED_STATE}
Priority: ${KEEPALIVED_PRIORITY}

Virtual IPs:
  Control Plane: ${CONTROL_PLANE_VIP}
  Ingress:       ${INGRESS_VIP}

Current IP Assignment:
$(ip addr show | grep -E "${CONTROL_PLANE_VIP}|${INGRESS_VIP}" || echo "  No VIPs assigned on this node")

Next Steps:
  - Run this script on the second HAProxy node
  - Verify VIP is assigned to MASTER:
      ip addr show | grep ${CONTROL_PLANE_VIP}
  - Test failover by stopping HAProxy on MASTER
  - View Keepalived logs:
      sudo journalctl -u keepalived -f

===========================================================================

EOF
