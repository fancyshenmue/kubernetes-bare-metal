#!/bin/bash
#
# Master deployment script for Kubernetes bare metal cluster
# This script orchestrates the entire deployment process
#

set -e

# Load configuration
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/config.sh"

# ============================================================================
# DISPLAY HEADER
# ============================================================================

clear
cat << 'EOF'
===========================================================================
  _  __     _                          _
 | |/ /    | |                        | |
 | ' /_   _| |__   ___ _ __ _ __   ___| |_ ___  ___
 |  <| | | | '_ \ / _ \ '__| '_ \ / _ \ __/ _ \/ __|
 | . \ |_| | |_) |  __/ |  | | | |  __/ ||  __/\__ \
 |_|\_\__,_|_.__/ \___|_|  |_| |_|\___|\__\___||___/

           Bare Metal Cluster Deployment
===========================================================================
EOF

# ============================================================================
# VALIDATE CONFIGURATION
# ============================================================================

log_info "Validating configuration..."
validate_config || exit 1

# Display configuration
show_config

# ============================================================================
# CONFIRM DEPLOYMENT
# ============================================================================

cat << EOF
This script will deploy a Kubernetes cluster with the following architecture:

                    Virtual IP (Keepalived)
                            │
                ┌───────────┴───────────┐
                │                       │
            HAProxy-1              HAProxy-2
                │                       │
                └───────────┬───────────┘
                            │
        ┌───────────────────┼───────────────────┐
        │                   │                   │
   Control-1           Control-2           Control-3
        │                   │                   │
        └───────────────────┼───────────────────┘
                            │
        ┌───────────────────┼───────────────────┐
        │                   │                   │
    Worker-1            Worker-2            Worker-3

Deployment Steps:
  1. Setup HAProxy on load balancer nodes
  2. Setup Keepalived on load balancer nodes
  3. Setup prerequisites on all Kubernetes nodes
  4. Initialize cluster on first control plane node
  5. Join additional control plane nodes
  6. Join worker nodes
  7. Install add-ons (Metrics, Dashboard, Ingress, MetalLB)

Requirements:
  ✓ All nodes must be running Ubuntu 24.04 LTS
  ✓ All nodes must have static IP addresses
  ✓ SSH access to all nodes must be configured
  ✓ Current user must have sudo privileges on all nodes

EOF

read -p "Do you want to proceed with the deployment? (yes/no): " confirm
if [ "$confirm" != "yes" ]; then
    log_info "Deployment cancelled by user"
    exit 0
fi

# ============================================================================
# CHECK PREREQUISITES
# ============================================================================

log_info "Checking prerequisites..."

# Check SSH connectivity to all nodes
NODES=(
    "${HAPROXY_1_IP}"
    "${HAPROXY_2_IP}"
    "${CONTROL_1_IP}"
    "${CONTROL_2_IP}"
    "${CONTROL_3_IP}"
    "${WORKER_1_IP}"
    "${WORKER_2_IP}"
    "${WORKER_3_IP}"
)

log_info "Testing SSH connectivity to all nodes..."
for node in "${NODES[@]}"; do
    log_info "Testing connection to $node..."
    if remote_exec "$node" "echo 'Connection successful'" &>/dev/null; then
        log_success "Connected to $node"
    else
        log_error "Cannot connect to $node via SSH"
        log_error "Please ensure SSH is configured and the SSH_USER in config.sh is correct"
        exit 1
    fi
done

log_success "All nodes are accessible via SSH"

# ============================================================================
# STEP 1: SETUP HAPROXY
# ============================================================================

log_info "========== STEP 1/7: Setting up HAProxy =========="

read -p "Setup HAProxy on load balancer nodes? (yes/skip): " setup_haproxy
if [ "$setup_haproxy" == "yes" ]; then
    for node in "${HAPROXY_1_IP}" "${HAPROXY_2_IP}"; do
        log_info "Setting up HAProxy on $node..."
        remote_copy "$node" "${SCRIPT_DIR}/config.sh" "/tmp/config.sh"
        remote_copy "$node" "${SCRIPT_DIR}/02-setup-haproxy.sh" "/tmp/02-setup-haproxy.sh"
        remote_exec "$node" "bash /tmp/02-setup-haproxy.sh"
        log_success "HAProxy setup completed on $node"
    done
else
    log_warning "Skipping HAProxy setup"
fi

# ============================================================================
# STEP 2: SETUP KEEPALIVED
# ============================================================================

log_info "========== STEP 2/7: Setting up Keepalived =========="

read -p "Setup Keepalived on load balancer nodes? (yes/skip): " setup_keepalived
if [ "$setup_keepalived" == "yes" ]; then
    for node in "${HAPROXY_1_IP}" "${HAPROXY_2_IP}"; do
        log_info "Setting up Keepalived on $node..."
        remote_copy "$node" "${SCRIPT_DIR}/config.sh" "/tmp/config.sh"
        remote_copy "$node" "${SCRIPT_DIR}/03-setup-keepalived.sh" "/tmp/03-setup-keepalived.sh"
        remote_exec "$node" "bash /tmp/03-setup-keepalived.sh"
        log_success "Keepalived setup completed on $node"
    done

    log_info "Verifying VIP assignment..."
    sleep 3
    if remote_exec "${HAPROXY_1_IP}" "ip addr show | grep -q ${CONTROL_PLANE_VIP}"; then
        log_success "VIP is assigned to ${HAPROXY_1_IP} (MASTER)"
    else
        log_warning "VIP not assigned to MASTER. Please check Keepalived status."
    fi
else
    log_warning "Skipping Keepalived setup"
fi

# ============================================================================
# STEP 3: SETUP PREREQUISITES ON KUBERNETES NODES
# ============================================================================

log_info "========== STEP 3/7: Setting up prerequisites on Kubernetes nodes =========="

K8S_NODES=(
    "${CONTROL_1_IP}"
    "${CONTROL_2_IP}"
    "${CONTROL_3_IP}"
    "${WORKER_1_IP}"
    "${WORKER_2_IP}"
    "${WORKER_3_IP}"
)

read -p "Setup prerequisites on all Kubernetes nodes? (yes/skip): " setup_prereq
if [ "$setup_prereq" == "yes" ]; then
    for node in "${K8S_NODES[@]}"; do
        log_info "Setting up prerequisites on $node..."
        remote_copy "$node" "${SCRIPT_DIR}/config.sh" "/tmp/config.sh"
        remote_copy "$node" "${SCRIPT_DIR}/01-setup-prerequisites.sh" "/tmp/01-setup-prerequisites.sh"
        remote_exec "$node" "bash /tmp/01-setup-prerequisites.sh"
        log_success "Prerequisites setup completed on $node"
    done
else
    log_warning "Skipping prerequisites setup"
fi

# ============================================================================
# STEP 4: INITIALIZE CLUSTER
# ============================================================================

log_info "========== STEP 4/7: Initializing Kubernetes cluster =========="

read -p "Initialize cluster on first control plane node? (yes/skip): " init_cluster
if [ "$init_cluster" == "yes" ]; then
    log_info "Initializing cluster on ${CONTROL_1_IP}..."
    remote_copy "${CONTROL_1_IP}" "${SCRIPT_DIR}/config.sh" "/tmp/config.sh"
    remote_copy "${CONTROL_1_IP}" "${SCRIPT_DIR}/04-init-cluster.sh" "/tmp/04-init-cluster.sh"
    remote_exec "${CONTROL_1_IP}" "bash /tmp/04-init-cluster.sh"

    log_info "Retrieving join commands..."
    remote_exec "${CONTROL_1_IP}" "cat /tmp/k8s-install/join-commands.sh" > ${TEMP_DIR}/join-commands.sh
    chmod +x ${TEMP_DIR}/join-commands.sh

    log_success "Cluster initialized successfully"
else
    log_warning "Skipping cluster initialization"
fi

# ============================================================================
# STEP 5: JOIN CONTROL PLANE NODES
# ============================================================================

log_info "========== STEP 5/7: Joining additional control plane nodes =========="

read -p "Join additional control plane nodes? (yes/skip): " join_control
if [ "$join_control" == "yes" ]; then
    if [ ! -f ${TEMP_DIR}/join-commands.sh ]; then
        log_error "Join commands file not found. Please initialize cluster first."
        exit 1
    fi

    source ${TEMP_DIR}/join-commands.sh

    for node in "${CONTROL_2_IP}" "${CONTROL_3_IP}"; do
        log_info "Joining control plane node $node..."
        remote_exec "$node" "sudo ${CONTROL_PLANE_JOIN}"
        log_success "Control plane node $node joined successfully"
    done
else
    log_warning "Skipping control plane join"
fi

# ============================================================================
# STEP 6: JOIN WORKER NODES
# ============================================================================

log_info "========== STEP 6/7: Joining worker nodes =========="

read -p "Join worker nodes? (yes/skip): " join_workers
if [ "$join_workers" == "yes" ]; then
    if [ ! -f ${TEMP_DIR}/join-commands.sh ]; then
        log_error "Join commands file not found. Please initialize cluster first."
        exit 1
    fi

    source ${TEMP_DIR}/join-commands.sh

    for node in "${WORKER_1_IP}" "${WORKER_2_IP}" "${WORKER_3_IP}"; do
        log_info "Joining worker node $node..."
        remote_exec "$node" "sudo ${WORKER_JOIN}"
        log_success "Worker node $node joined successfully"
    done
else
    log_warning "Skipping worker join"
fi

# ============================================================================
# STEP 7: INSTALL ADD-ONS
# ============================================================================

log_info "========== STEP 7/7: Installing add-ons =========="

read -p "Install add-ons (Metrics, Dashboard, Ingress, MetalLB)? (yes/skip): " install_addons
if [ "$install_addons" == "yes" ]; then
    log_info "Configuring kubectl locally..."

    # Copy kubeconfig from first control plane
    mkdir -p $HOME/.kube
    remote_exec "${CONTROL_1_IP}" "cat $HOME/.kube/config" > $HOME/.kube/config-new
    mv $HOME/.kube/config-new $HOME/.kube/config
    chmod 600 $HOME/.kube/config

    # Update server URL to use VIP
    sed -i "s|server:.*|server: https://${CONTROL_PLANE_VIP}:6443|g" $HOME/.kube/config

    log_info "Installing add-ons..."
    bash "${SCRIPT_DIR}/05-install-addons.sh"
    log_success "Add-ons installed successfully"
else
    log_warning "Skipping add-ons installation"
fi

# ============================================================================
# DEPLOYMENT COMPLETE
# ============================================================================

log_success "========== DEPLOYMENT COMPLETE =========="

cat << EOF

===========================================================================
Kubernetes Bare Metal Cluster - Deployment Summary
===========================================================================

Cluster Name:        ${CLUSTER_NAME}
Control Plane VIP:   ${CONTROL_PLANE_VIP}
Ingress VIP:         ${INGRESS_VIP}

Nodes Deployed:
  Load Balancers:    ${HAPROXY_1_IP}, ${HAPROXY_2_IP}
  Control Planes:    ${CONTROL_1_IP}, ${CONTROL_2_IP}, ${CONTROL_3_IP}
  Workers:           ${WORKER_1_IP}, ${WORKER_2_IP}, ${WORKER_3_IP}

===========================================================================
Verification:
===========================================================================

Check cluster status:
  kubectl get nodes -o wide
  kubectl get pods -A

Check add-ons:
  kubectl top nodes
  kubectl get pods -n kubernetes-dashboard
  kubectl get pods -n ingress-nginx
  kubectl get pods -n metallb-system

Access Dashboard:
  kubectl proxy
  # Open: http://localhost:8001/api/v1/namespaces/kubernetes-dashboard/services/https:kubernetes-dashboard:/proxy/

View HAProxy Stats:
  http://${HAPROXY_1_IP}:${HAPROXY_STATS_PORT}/stats (admin/${HAPROXY_STATS_PASS})

===========================================================================
Next Steps:
===========================================================================

1. Verify all nodes are Ready:
   kubectl get nodes

2. Deploy a test application:
   kubectl create deployment nginx --image=nginx
   kubectl expose deployment nginx --port=80 --type=LoadBalancer

3. Setup monitoring (Prometheus/Grafana)
4. Configure backup solution (Velero)
5. Implement security best practices (see docs/06-security.md)

===========================================================================
Documentation:
===========================================================================

  docs/01-prerequisites.md       - Prerequisites and preparation
  docs/02-load-balancer-setup.md - HAProxy and Keepalived setup
  docs/03-kubernetes-installation.md - Kubernetes installation
  docs/04-addons-installation.md - Add-ons installation
  docs/05-troubleshooting.md     - Troubleshooting guide
  docs/06-security.md            - Security best practices

===========================================================================

For support and issues, visit:
https://github.com/kubernetes/kubernetes/issues

===========================================================================

EOF

log_success "Deployment completed successfully!"
