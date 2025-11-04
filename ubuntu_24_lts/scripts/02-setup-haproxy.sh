#!/bin/bash
#
# Setup HAProxy on load balancer nodes
# Run this on haproxy-001 and haproxy-002
#

set -e

# Load configuration
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/config.sh"

log_info "Setting up HAProxy..."

# ============================================================================
# INSTALL HAPROXY
# ============================================================================

log_info "Installing HAProxy..."
sudo apt update
sudo apt install -y haproxy

# Verify installation
haproxy -v || {
    log_error "Failed to install HAProxy"
    exit 1
}

log_success "HAProxy installed"

# ============================================================================
# BACKUP EXISTING CONFIGURATION
# ============================================================================

if [ -f /etc/haproxy/haproxy.cfg ]; then
    log_info "Backing up existing HAProxy configuration..."
    sudo cp /etc/haproxy/haproxy.cfg /etc/haproxy/haproxy.cfg.backup.$(date +%Y%m%d-%H%M%S)
fi

# ============================================================================
# CONFIGURE HAPROXY
# ============================================================================

log_info "Configuring HAProxy..."

cat << EOF | sudo tee /etc/haproxy/haproxy.cfg
global
    log /dev/log local0
    log /dev/log local1 notice
    chroot /var/lib/haproxy
    stats socket /run/haproxy/admin.sock mode 660 level admin
    stats timeout 30s
    user haproxy
    group haproxy
    daemon
    maxconn 4000

defaults
    log     global
    mode    tcp
    option  tcplog
    option  dontlognull
    timeout connect 5000
    timeout client  50000
    timeout server  50000

#---------------------------------------------------------------------
# Kubernetes API Server Frontend & Backend
#---------------------------------------------------------------------
frontend k8s_api_frontend
    bind ${CONTROL_PLANE_VIP}:6443
    mode tcp
    option tcplog
    default_backend k8s_api_backend

backend k8s_api_backend
    mode tcp
    balance roundrobin
    option tcp-check
    # Control plane nodes
    server control01 ${CONTROL_1_IP}:6443 check fall 3 rise 2
    server control02 ${CONTROL_2_IP}:6443 check fall 3 rise 2
    server control03 ${CONTROL_3_IP}:6443 check fall 3 rise 2

#---------------------------------------------------------------------
# Kubernetes Ingress HTTP Frontend & Backend
#---------------------------------------------------------------------
frontend k8s_ingress_http_frontend
    bind ${INGRESS_VIP}:80
    mode tcp
    option tcplog
    default_backend k8s_ingress_http_backend

backend k8s_ingress_http_backend
    mode tcp
    balance roundrobin
    option tcp-check
    # Worker nodes
    server worker01 ${WORKER_1_IP}:80 check fall 3 rise 2
    server worker02 ${WORKER_2_IP}:80 check fall 3 rise 2
    server worker03 ${WORKER_3_IP}:80 check fall 3 rise 2

#---------------------------------------------------------------------
# Kubernetes Ingress HTTPS Frontend & Backend
#---------------------------------------------------------------------
frontend k8s_ingress_https_frontend
    bind ${INGRESS_VIP}:443
    mode tcp
    option tcplog
    default_backend k8s_ingress_https_backend

backend k8s_ingress_https_backend
    mode tcp
    balance roundrobin
    option tcp-check
    # Worker nodes
    server worker01 ${WORKER_1_IP}:443 check fall 3 rise 2
    server worker02 ${WORKER_2_IP}:443 check fall 3 rise 2
    server worker03 ${WORKER_3_IP}:443 check fall 3 rise 2

#---------------------------------------------------------------------
# HAProxy Statistics
#---------------------------------------------------------------------
listen stats
    bind *:${HAPROXY_STATS_PORT}
    mode http
    stats enable
    stats uri /stats
    stats refresh 30s
    stats auth ${HAPROXY_STATS_USER}:${HAPROXY_STATS_PASS}
    stats admin if TRUE
EOF

log_success "HAProxy configured"

# ============================================================================
# VALIDATE CONFIGURATION
# ============================================================================

log_info "Validating HAProxy configuration..."
sudo haproxy -c -f /etc/haproxy/haproxy.cfg || {
    log_error "HAProxy configuration validation failed"
    exit 1
}
log_success "HAProxy configuration is valid"

# ============================================================================
# ENABLE AND START HAPROXY
# ============================================================================

log_info "Starting HAProxy..."
sudo systemctl enable haproxy
sudo systemctl restart haproxy

# Wait for HAProxy to start
sleep 2

# Verify HAProxy is running
if ! sudo systemctl is-active --quiet haproxy; then
    log_error "HAProxy failed to start"
    sudo journalctl -u haproxy -n 50
    exit 1
fi

log_success "HAProxy is running"

# ============================================================================
# CONFIGURE FIREWALL
# ============================================================================

log_info "Configuring firewall..."
sudo ufw allow 22/tcp comment 'SSH'
sudo ufw allow 6443/tcp comment 'Kubernetes API'
sudo ufw allow 80/tcp comment 'HTTP'
sudo ufw allow 443/tcp comment 'HTTPS'
sudo ufw allow ${HAPROXY_STATS_PORT}/tcp comment 'HAProxy Stats'
sudo ufw allow proto vrrp from any to any comment 'VRRP'
log_success "Firewall configured"

# ============================================================================
# DISPLAY STATUS
# ============================================================================

log_success "HAProxy setup completed successfully!"

cat << EOF

===========================================================================
HAProxy Status:
===========================================================================
$(sudo systemctl is-active --quiet haproxy && echo "✓" || echo "✗") HAProxy is running

Listening on:
  Kubernetes API:  ${CONTROL_PLANE_VIP}:6443
  Ingress HTTP:    ${INGRESS_VIP}:80
  Ingress HTTPS:   ${INGRESS_VIP}:443
  HAProxy Stats:   $(hostname -I | awk '{print $1}'):${HAPROXY_STATS_PORT}

Stats URL:
  http://$(hostname -I | awk '{print $1}'):${HAPROXY_STATS_PORT}/stats
  Username: ${HAPROXY_STATS_USER}
  Password: ${HAPROXY_STATS_PASS}

Next Steps:
  - Run this script on the second HAProxy node
  - Run 03-setup-keepalived.sh on both HAProxy nodes

===========================================================================

EOF
