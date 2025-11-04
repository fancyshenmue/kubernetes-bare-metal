#!/bin/bash
#
# Initialize Kubernetes cluster on first control plane node
# Run this ONLY on k8s-control-001
#

set -e

# Load configuration
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/config.sh"

log_info "Initializing Kubernetes cluster..."

# ============================================================================
# VERIFY THIS IS THE FIRST CONTROL PLANE NODE
# ============================================================================

current_ip=$(hostname -I | awk '{print $1}')
if [ "$current_ip" != "$CONTROL_1_IP" ]; then
    log_error "This script should only be run on the first control plane node (${CONTROL_1_HOSTNAME})"
    log_error "Current IP: $current_ip, Expected: $CONTROL_1_IP"
    exit 1
fi

log_info "Verified: Running on first control plane node"

# ============================================================================
# CREATE KUBEADM CONFIGURATION
# ============================================================================

log_info "Creating kubeadm configuration..."

mkdir -p ${TEMP_DIR}

# Detect current node IP and hostname
NODE_IP=$(hostname -I | awk '{print $1}')
NODE_NAME=$(hostname)

cat > ${TEMP_DIR}/kubeadm-config.yaml << EOF
apiVersion: kubeadm.k8s.io/v1beta3
kind: InitConfiguration
bootstrapTokens:
- groups:
  - system:bootstrappers:kubeadm:default-node-token
  ttl: 24h0m0s
  usages:
  - signing
  - authentication
localAPIEndpoint:
  advertiseAddress: ${NODE_IP}
  bindPort: 6443
nodeRegistration:
  criSocket: unix:///var/run/containerd/containerd.sock
  imagePullPolicy: IfNotPresent
  name: ${NODE_NAME}
  taints:
  - effect: NoSchedule
    key: node-role.kubernetes.io/control-plane
---
apiVersion: kubeadm.k8s.io/v1beta3
kind: ClusterConfiguration
kubernetesVersion: stable
clusterName: ${CLUSTER_NAME}
controlPlaneEndpoint: "${CONTROL_PLANE_HOSTNAME}:6443"
networking:
  podSubnet: ${POD_SUBNET}
  serviceSubnet: ${SERVICE_SUBNET}
  dnsDomain: ${DNS_DOMAIN}
apiServer:
  timeoutForControlPlane: 4m0s
  certSANs:
  - ${CONTROL_PLANE_HOSTNAME}
  - ${CONTROL_PLANE_VIP}
  - ${CONTROL_1_IP}
  - ${CONTROL_2_IP}
  - ${CONTROL_3_IP}
  extraArgs:
    authorization-mode: Node,RBAC
controllerManager:
  extraArgs:
    bind-address: 0.0.0.0
scheduler:
  extraArgs:
    bind-address: 0.0.0.0
etcd:
  local:
    dataDir: /var/lib/etcd
certificatesDir: /etc/kubernetes/pki
imageRepository: registry.k8s.io
---
apiVersion: kubelet.config.k8s.io/v1beta1
kind: KubeletConfiguration
cgroupDriver: systemd
serverTLSBootstrap: true
EOF

log_success "Kubeadm configuration created"

# Display configuration
log_info "Kubeadm configuration:"
cat ${TEMP_DIR}/kubeadm-config.yaml

# ============================================================================
# INITIALIZE CLUSTER
# ============================================================================

log_info "Initializing Kubernetes cluster (this may take several minutes)..."

sudo kubeadm init --config=${TEMP_DIR}/kubeadm-config.yaml --upload-certs | tee ${TEMP_DIR}/kubeadm-init.log

if [ $? -ne 0 ]; then
    log_error "Cluster initialization failed"
    exit 1
fi

log_success "Cluster initialized successfully"

# ============================================================================
# CONFIGURE KUBECTL
# ============================================================================

log_info "Configuring kubectl..."

mkdir -p $HOME/.kube
sudo cp -i /etc/kubernetes/admin.conf $HOME/.kube/config
sudo chown $(id -u):$(id -g) $HOME/.kube/config

# Verify kubectl access
if ! kubectl cluster-info &>/dev/null; then
    log_error "Failed to configure kubectl"
    exit 1
fi

log_success "kubectl configured"

# ============================================================================
# EXTRACT JOIN COMMANDS
# ============================================================================

log_info "Extracting join commands..."

# Extract control plane join command
CONTROL_PLANE_JOIN=$(grep -A 2 "kubeadm join" ${TEMP_DIR}/kubeadm-init.log | head -n 3 | tr '\n' ' ' | sed 's/  */ /g')

# Extract worker join command
WORKER_JOIN=$(grep "kubeadm join" ${TEMP_DIR}/kubeadm-init.log | tail -n 2 | tr '\n' ' ' | sed 's/  */ /g')

# Extract certificate key
CERTIFICATE_KEY=$(grep "certificate-key" ${TEMP_DIR}/kubeadm-init.log | awk '{print $NF}')

# Save join commands to file
cat > ${TEMP_DIR}/join-commands.sh << EOF
#!/bin/bash
#
# Kubernetes cluster join commands
# Generated on: $(date)
#

# Join command for additional control plane nodes
# Run on k8s-control-002 and k8s-control-003
CONTROL_PLANE_JOIN="${CONTROL_PLANE_JOIN}"

# Join command for worker nodes
# Run on k8s-worker-001, k8s-worker-002, k8s-worker-003
WORKER_JOIN="${WORKER_JOIN}"

# Certificate key (valid for 2 hours)
CERTIFICATE_KEY="${CERTIFICATE_KEY}"

echo "To join control plane nodes, run:"
echo "sudo \${CONTROL_PLANE_JOIN}"
echo ""
echo "To join worker nodes, run:"
echo "sudo \${WORKER_JOIN}"
EOF

chmod +x ${TEMP_DIR}/join-commands.sh

log_success "Join commands saved to: ${TEMP_DIR}/join-commands.sh"

# ============================================================================
# INSTALL CALICO CNI
# ============================================================================

log_info "Installing Calico CNI..."

# Install Calico operator
kubectl create -f https://raw.githubusercontent.com/projectcalico/calico/${CALICO_VERSION}/manifests/tigera-operator.yaml

# Download custom resources manifest
curl -sO https://raw.githubusercontent.com/projectcalico/calico/${CALICO_VERSION}/manifests/custom-resources.yaml

# Modify pod CIDR to match cluster configuration
sed -i "s|192.168.0.0/16|${POD_SUBNET}|g" custom-resources.yaml

# Apply custom resources
kubectl create -f custom-resources.yaml

log_info "Waiting for Calico pods to be ready (this may take 2-3 minutes)..."

# Wait for Calico to be ready
wait_for "kubectl get pods -n calico-system 2>/dev/null | grep -q Running" 300 5

log_success "Calico CNI installed"

# ============================================================================
# WAIT FOR NODE TO BE READY
# ============================================================================

log_info "Waiting for node to be Ready..."

wait_for "kubectl get nodes | grep -q Ready" 300 5

log_success "Node is Ready"

# ============================================================================
# APPROVE CSRS (IF ANY)
# ============================================================================

log_info "Checking for pending certificate signing requests..."

PENDING_CSRS=$(kubectl get csr 2>/dev/null | grep Pending | awk '{print $1}')
if [ -n "$PENDING_CSRS" ]; then
    log_info "Approving pending CSRs..."
    for csr in $PENDING_CSRS; do
        kubectl certificate approve $csr
    done
    log_success "CSRs approved"
else
    log_info "No pending CSRs"
fi

# ============================================================================
# DISPLAY CLUSTER INFO
# ============================================================================

log_success "Kubernetes cluster initialized successfully!"

cat << EOF

===========================================================================
Cluster Information:
===========================================================================

Cluster Name: ${CLUSTER_NAME}
Kubernetes Version: $(kubectl version --short 2>/dev/null | grep Server | awk '{print $3}')
Control Plane Endpoint: ${CONTROL_PLANE_HOSTNAME}:6443

Nodes:
$(kubectl get nodes -o wide)

System Pods:
$(kubectl get pods -n kube-system)

Calico Pods:
$(kubectl get pods -n calico-system)

===========================================================================
Join Commands:
===========================================================================

The join commands have been saved to: ${TEMP_DIR}/join-commands.sh

To add additional control plane nodes:
$(cat ${TEMP_DIR}/join-commands.sh | grep "CONTROL_PLANE_JOIN=" | cut -d'"' -f2)

To add worker nodes:
$(cat ${TEMP_DIR}/join-commands.sh | grep "WORKER_JOIN=" | cut -d'"' -f2)

Note: The certificate key is valid for 2 hours. After that, generate a new one:
  sudo kubeadm init phase upload-certs --upload-certs

===========================================================================
Next Steps:
===========================================================================

1. Join additional control plane nodes (k8s-control-002, k8s-control-003):
   - Copy ${TEMP_DIR}/join-commands.sh to each node
   - Run the CONTROL_PLANE_JOIN command with sudo

2. Join worker nodes (k8s-worker-001, k8s-worker-002, k8s-worker-003):
   - Copy ${TEMP_DIR}/join-commands.sh to each node
   - Run the WORKER_JOIN command with sudo

3. Verify all nodes have joined:
   kubectl get nodes

4. Install add-ons:
   ./05-install-addons.sh

===========================================================================

EOF

# Save cluster info to file
kubectl cluster-info > ${TEMP_DIR}/cluster-info.txt
kubectl get nodes -o wide > ${TEMP_DIR}/nodes-info.txt
