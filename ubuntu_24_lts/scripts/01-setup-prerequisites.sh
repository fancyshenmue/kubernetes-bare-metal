#!/bin/bash
#
# Setup prerequisites on all Kubernetes nodes
# Run this on control plane and worker nodes
#

set -e

# Load configuration
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/config.sh"

log_info "Setting up prerequisites for Kubernetes..."

# ============================================================================
# DISABLE SWAP
# ============================================================================

log_info "Disabling swap..."
sudo swapoff -a
sudo sed -i '/ swap / s/^/#/' /etc/fstab
log_success "Swap disabled"

# ============================================================================
# UPDATE SYSTEM
# ============================================================================

log_info "Updating system packages..."
sudo apt update
sudo apt upgrade -y
log_success "System updated"

# ============================================================================
# INSTALL REQUIRED PACKAGES
# ============================================================================

log_info "Installing required packages..."
sudo apt install -y \
    apt-transport-https \
    ca-certificates \
    curl \
    gnupg \
    software-properties-common \
    socat \
    conntrack \
    ipset

log_success "Required packages installed"

# ============================================================================
# LOAD KERNEL MODULES
# ============================================================================

log_info "Loading required kernel modules..."

# Create module configuration
cat << EOF | sudo tee /etc/modules-load.d/kubernetes.conf
overlay
br_netfilter
EOF

# Load modules
sudo modprobe overlay
sudo modprobe br_netfilter

# Verify modules are loaded
lsmod | grep -E 'overlay|br_netfilter' || {
    log_error "Failed to load kernel modules"
    exit 1
}

log_success "Kernel modules loaded"

# ============================================================================
# CONFIGURE SYSCTL PARAMETERS
# ============================================================================

log_info "Configuring sysctl parameters..."

# Create sysctl configuration
cat << EOF | sudo tee /etc/sysctl.d/kubernetes.conf
# Enable IP forwarding
net.ipv4.ip_forward = 1

# Enable bridge netfilter
net.bridge.bridge-nf-call-iptables = 1
net.bridge.bridge-nf-call-ip6tables = 1

# Disable IPv6 (optional)
net.ipv6.conf.all.disable_ipv6 = 1
net.ipv6.conf.default.disable_ipv6 = 1
EOF

# Apply sysctl parameters
sudo sysctl --system

# Verify settings
sudo sysctl net.ipv4.ip_forward | grep -q "= 1" || {
    log_error "Failed to enable IP forwarding"
    exit 1
}

log_success "Sysctl parameters configured"

# ============================================================================
# CONFIGURE SYSTEM LIMITS
# ============================================================================

log_info "Configuring system limits..."

# Create limits configuration
cat << EOF | sudo tee /etc/security/limits.d/kubernetes.conf
* soft nofile 1000000
* hard nofile 1000000
* soft nproc 1000000
* hard nproc 1000000
EOF

log_success "System limits configured"

# ============================================================================
# CONFIGURE HOSTS FILE
# ============================================================================

log_info "Configuring /etc/hosts..."

# Check if entries already exist
if ! grep -q "${CLUSTER_NAME}" /etc/hosts; then
    cat << EOF | sudo tee -a /etc/hosts

# ${CLUSTER_NAME} - Load Balancers
${HAPROXY_1_IP} ${HAPROXY_1_HOSTNAME}
${HAPROXY_2_IP} ${HAPROXY_2_HOSTNAME}

# ${CLUSTER_NAME} - Control Plane
${CONTROL_1_IP} ${CONTROL_1_HOSTNAME}
${CONTROL_2_IP} ${CONTROL_2_HOSTNAME}
${CONTROL_3_IP} ${CONTROL_3_HOSTNAME}

# ${CLUSTER_NAME} - Workers
${WORKER_1_IP} ${WORKER_1_HOSTNAME}
${WORKER_2_IP} ${WORKER_2_HOSTNAME}
${WORKER_3_IP} ${WORKER_3_HOSTNAME}

# ${CLUSTER_NAME} - Virtual IPs
${CONTROL_PLANE_VIP} ${CONTROL_PLANE_HOSTNAME}
EOF
    log_success "/etc/hosts configured"
else
    log_info "/etc/hosts already configured, skipping..."
fi

# ============================================================================
# INSTALL CONTAINERD
# ============================================================================

log_info "Installing containerd..."

# Install containerd
sudo apt install -y containerd

# Create containerd configuration directory
sudo mkdir -p /etc/containerd

# Generate default configuration
containerd config default | sudo tee /etc/containerd/config.toml > /dev/null

# Configure containerd to use systemd cgroup driver
sudo sed -i 's/SystemdCgroup = false/SystemdCgroup = true/' /etc/containerd/config.toml

# Restart containerd
sudo systemctl restart containerd
sudo systemctl enable containerd

# Verify containerd is running
if ! sudo systemctl is-active --quiet containerd; then
    log_error "containerd is not running"
    exit 1
fi

log_success "containerd installed and running"

# ============================================================================
# INSTALL KUBERNETES PACKAGES
# ============================================================================

log_info "Installing Kubernetes packages..."

# Add Kubernetes repository key
sudo mkdir -p /etc/apt/keyrings
curl -fsSL https://pkgs.k8s.io/core:/stable:/v${K8S_VERSION}/deb/Release.key | \
    sudo gpg --dearmor -o /etc/apt/keyrings/kubernetes-apt-keyring.gpg

# Add Kubernetes repository
echo "deb [signed-by=/etc/apt/keyrings/kubernetes-apt-keyring.gpg] https://pkgs.k8s.io/core:/stable:/v${K8S_VERSION}/deb/ /" | \
    sudo tee /etc/apt/sources.list.d/kubernetes.list

# Update package index
sudo apt update

# Install Kubernetes packages
sudo apt install -y kubelet kubeadm kubectl

# Hold packages at current version
sudo apt-mark hold kubelet kubeadm kubectl

# Enable kubelet service
sudo systemctl enable kubelet

# Verify installation
kubeadm version || {
    log_error "Failed to install kubeadm"
    exit 1
}

log_success "Kubernetes packages installed"

# ============================================================================
# CONFIGURE FIREWALL (OPTIONAL)
# ============================================================================

# Detect current node type and configure firewall accordingly
current_ip=$(hostname -I | awk '{print $1}')

case $current_ip in
    ${CONTROL_1_IP}|${CONTROL_2_IP}|${CONTROL_3_IP})
        log_info "Detected control plane node, configuring firewall..."
        sudo ufw allow 22/tcp comment 'SSH'
        sudo ufw allow 6443/tcp comment 'Kubernetes API'
        sudo ufw allow 2379:2380/tcp comment 'etcd'
        sudo ufw allow 10250/tcp comment 'Kubelet API'
        sudo ufw allow 10259/tcp comment 'kube-scheduler'
        sudo ufw allow 10257/tcp comment 'kube-controller-manager'
        sudo ufw allow 179/tcp comment 'Calico BGP'
        sudo ufw allow 4789/udp comment 'Calico VXLAN'
        ;;
    ${WORKER_1_IP}|${WORKER_2_IP}|${WORKER_3_IP})
        log_info "Detected worker node, configuring firewall..."
        sudo ufw allow 22/tcp comment 'SSH'
        sudo ufw allow 10250/tcp comment 'Kubelet API'
        sudo ufw allow 30000:32767/tcp comment 'NodePort Services'
        sudo ufw allow 80/tcp comment 'HTTP Ingress'
        sudo ufw allow 443/tcp comment 'HTTPS Ingress'
        sudo ufw allow 179/tcp comment 'Calico BGP'
        sudo ufw allow 4789/udp comment 'Calico VXLAN'
        ;;
    *)
        log_warning "Could not detect node type, skipping firewall configuration"
        ;;
esac

# ============================================================================
# CONFIGURE TIME SYNCHRONIZATION
# ============================================================================

log_info "Installing and configuring time synchronization..."

# Install chrony
sudo apt install -y chrony

# Enable and start chrony
sudo systemctl enable chrony
sudo systemctl start chrony

# Verify time synchronization
chronyc tracking || log_warning "Time synchronization may not be working correctly"

log_success "Time synchronization configured"

# ============================================================================
# SUMMARY
# ============================================================================

log_success "Prerequisites setup completed successfully!"
log_info "Node is ready for Kubernetes installation"

# Display verification checklist
cat << EOF

===========================================================================
Verification Checklist:
===========================================================================
$(sudo swapoff -a && echo "✓" || echo "✗") Swap is disabled
$(systemctl is-active --quiet containerd && echo "✓" || echo "✗") containerd is running
$(command -v kubeadm &>/dev/null && echo "✓" || echo "✗") kubeadm is installed
$(lsmod | grep -q br_netfilter && echo "✓" || echo "✗") br_netfilter module is loaded
$(sudo sysctl net.ipv4.ip_forward | grep -q "= 1" && echo "✓" || echo "✗") IP forwarding is enabled
$(systemctl is-active --quiet chrony && echo "✓" || echo "✗") Time synchronization is active

Next Steps:
  - Run this script on all Kubernetes nodes (control plane and workers)
  - For control plane nodes: Run 02-init-cluster.sh on the first control plane
  - For worker nodes: Wait for cluster initialization, then join the cluster

===========================================================================

EOF
