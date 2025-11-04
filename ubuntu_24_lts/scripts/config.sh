#!/bin/bash
#
# Configuration file for Kubernetes bare metal deployment
# Edit this file with your environment-specific settings
#

# ============================================================================
# CLUSTER CONFIGURATION
# ============================================================================

# Cluster name
export CLUSTER_NAME="kubernetes-cluster"

# Kubernetes version
export K8S_VERSION="1.31"  # Will use latest patch version from this minor

# Network configuration
export POD_SUBNET="10.244.0.0/16"
export SERVICE_SUBNET="10.96.0.0/12"
export DNS_DOMAIN="cluster.local"

# ============================================================================
# NODE CONFIGURATION
# ============================================================================

# Load Balancer Nodes
export HAPROXY_1_IP="10.10.10.11"
export HAPROXY_1_HOSTNAME="haproxy-001"
export HAPROXY_2_IP="10.10.10.12"
export HAPROXY_2_HOSTNAME="haproxy-002"

# Control Plane Nodes
export CONTROL_1_IP="10.10.10.13"
export CONTROL_1_HOSTNAME="k8s-control-001"
export CONTROL_2_IP="10.10.10.14"
export CONTROL_2_HOSTNAME="k8s-control-002"
export CONTROL_3_IP="10.10.10.15"
export CONTROL_3_HOSTNAME="k8s-control-003"

# Worker Nodes
export WORKER_1_IP="10.10.10.16"
export WORKER_1_HOSTNAME="k8s-worker-001"
export WORKER_2_IP="10.10.10.17"
export WORKER_2_HOSTNAME="k8s-worker-002"
export WORKER_3_IP="10.10.10.18"
export WORKER_3_HOSTNAME="k8s-worker-003"

# Virtual IPs (managed by Keepalived)
export CONTROL_PLANE_VIP="10.10.10.100"
export CONTROL_PLANE_HOSTNAME="k8s-api"
export INGRESS_VIP="10.10.10.101"

# ============================================================================
# KEEPALIVED CONFIGURATION
# ============================================================================

export KEEPALIVED_ROUTER_ID_1="haproxy-001"
export KEEPALIVED_ROUTER_ID_2="haproxy-002"
export KEEPALIVED_VIRTUAL_ROUTER_ID="51"
export KEEPALIVED_AUTH_PASS="k8s-cluster-secret-2024"  # Change this!
export KEEPALIVED_PRIORITY_MASTER="100"
export KEEPALIVED_PRIORITY_BACKUP="90"

# ============================================================================
# HAPROXY CONFIGURATION
# ============================================================================

export HAPROXY_STATS_PORT="8404"
export HAPROXY_STATS_USER="admin"
export HAPROXY_STATS_PASS="changeme"  # Change this!

# ============================================================================
# METALLB CONFIGURATION
# ============================================================================

# IP range for MetalLB LoadBalancer services
export METALLB_IP_RANGE="10.10.10.200-10.10.10.250"

# ============================================================================
# CALICO CONFIGURATION
# ============================================================================

export CALICO_VERSION="v3.28.0"

# ============================================================================
# ADD-ONS VERSIONS
# ============================================================================

export METRICS_SERVER_VERSION="v0.7.1"
export DASHBOARD_VERSION="v3.0.0"
export INGRESS_NGINX_VERSION="controller-v1.11.1"
export METALLB_VERSION="v0.14.5"

# ============================================================================
# SSH CONFIGURATION
# ============================================================================

# SSH user for remote operations (must have sudo privileges)
export SSH_USER="ubuntu"

# SSH key for authentication (leave empty for default ~/.ssh/id_rsa)
export SSH_KEY=""

# ============================================================================
# PATHS
# ============================================================================

export SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export TEMP_DIR="/tmp/k8s-install"

# ============================================================================
# HELPER FUNCTIONS
# ============================================================================

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

log_info() {
    echo -e "${BLUE}[INFO]${NC} $1"
}

log_success() {
    echo -e "${GREEN}[SUCCESS]${NC} $1"
}

log_warning() {
    echo -e "${YELLOW}[WARNING]${NC} $1"
}

log_error() {
    echo -e "${RED}[ERROR]${NC} $1"
}

# Execute command on remote host via SSH
remote_exec() {
    local host=$1
    local command=$2
    local ssh_opts="-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null"

    if [ -n "$SSH_KEY" ]; then
        ssh_opts="$ssh_opts -i $SSH_KEY"
    fi

    ssh $ssh_opts ${SSH_USER}@${host} "$command"
}

# Copy file to remote host via SCP
remote_copy() {
    local host=$1
    local local_file=$2
    local remote_file=$3
    local ssh_opts="-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null"

    if [ -n "$SSH_KEY" ]; then
        ssh_opts="$ssh_opts -i $SSH_KEY"
    fi

    scp $ssh_opts ${local_file} ${SSH_USER}@${host}:${remote_file}
}

# Check if command exists
command_exists() {
    command -v "$1" >/dev/null 2>&1
}

# Wait for condition with timeout
wait_for() {
    local condition=$1
    local timeout=${2:-300}
    local interval=${3:-5}
    local elapsed=0

    while ! eval "$condition"; do
        if [ $elapsed -ge $timeout ]; then
            log_error "Timeout waiting for condition: $condition"
            return 1
        fi
        sleep $interval
        elapsed=$((elapsed + interval))
    done
    return 0
}

# ============================================================================
# VALIDATION
# ============================================================================

validate_config() {
    log_info "Validating configuration..."

    # Check if required variables are set
    local required_vars=(
        "CLUSTER_NAME"
        "HAPROXY_1_IP"
        "HAPROXY_2_IP"
        "CONTROL_1_IP"
        "CONTROL_2_IP"
        "CONTROL_3_IP"
        "WORKER_1_IP"
        "WORKER_2_IP"
        "WORKER_3_IP"
        "CONTROL_PLANE_VIP"
        "INGRESS_VIP"
    )

    for var in "${required_vars[@]}"; do
        if [ -z "${!var}" ]; then
            log_error "Required variable $var is not set"
            return 1
        fi
    done

    # Check for password placeholders
    if [ "$KEEPALIVED_AUTH_PASS" == "k8s-cluster-secret-2024" ]; then
        log_warning "Using default Keepalived password. Please change KEEPALIVED_AUTH_PASS in config.sh"
    fi

    if [ "$HAPROXY_STATS_PASS" == "changeme" ]; then
        log_warning "Using default HAProxy stats password. Please change HAPROXY_STATS_PASS in config.sh"
    fi

    log_success "Configuration validation completed"
    return 0
}

# Display configuration summary
show_config() {
    cat << EOF

===========================================================================
Kubernetes Bare Metal Cluster Configuration
===========================================================================

Cluster Configuration:
  Name:                ${CLUSTER_NAME}
  Kubernetes Version:  ${K8S_VERSION}
  Pod Subnet:          ${POD_SUBNET}
  Service Subnet:      ${SERVICE_SUBNET}

Load Balancers:
  HAProxy-1:           ${HAPROXY_1_IP} (${HAPROXY_1_HOSTNAME})
  HAProxy-2:           ${HAPROXY_2_IP} (${HAPROXY_2_HOSTNAME})

Control Plane Nodes:
  Control-1:           ${CONTROL_1_IP} (${CONTROL_1_HOSTNAME})
  Control-2:           ${CONTROL_2_IP} (${CONTROL_2_HOSTNAME})
  Control-3:           ${CONTROL_3_IP} (${CONTROL_3_HOSTNAME})

Worker Nodes:
  Worker-1:            ${WORKER_1_IP} (${WORKER_1_HOSTNAME})
  Worker-2:            ${WORKER_2_IP} (${WORKER_2_HOSTNAME})
  Worker-3:            ${WORKER_3_IP} (${WORKER_3_HOSTNAME})

Virtual IPs:
  Control Plane API:   ${CONTROL_PLANE_VIP} (${CONTROL_PLANE_HOSTNAME})
  Ingress:             ${INGRESS_VIP}

MetalLB IP Range:      ${METALLB_IP_RANGE}

===========================================================================

EOF
}

# Export all functions
export -f log_info
export -f log_success
export -f log_warning
export -f log_error
export -f remote_exec
export -f remote_copy
export -f command_exists
export -f wait_for
export -f validate_config
export -f show_config
