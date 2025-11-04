# Kubernetes Installation and Cluster Initialization

This guide covers the installation of Kubernetes components and cluster initialization.

## Overview

Steps covered in this document:
1. Install containerd container runtime
2. Install Kubernetes packages (kubelet, kubeadm, kubectl)
3. Initialize the first control plane node
4. Install Calico CNI plugin
5. Join additional control plane nodes
6. Join worker nodes

## Install containerd Runtime

Run on **all Kubernetes nodes** (control plane + workers):

```bash
# Update package index
sudo apt update

# Install prerequisites
sudo apt install -y apt-transport-https ca-certificates curl gnupg software-properties-common

# Install containerd
sudo apt install -y containerd

# Create containerd configuration directory
sudo mkdir -p /etc/containerd

# Generate default configuration
containerd config default | sudo tee /etc/containerd/config.toml

# Configure containerd to use systemd cgroup driver
sudo sed -i 's/SystemdCgroup = false/SystemdCgroup = true/' /etc/containerd/config.toml

# Restart containerd
sudo systemctl restart containerd
sudo systemctl enable containerd

# Verify containerd is running
sudo systemctl status containerd
```

## Install Kubernetes Packages

Run on **all Kubernetes nodes** (control plane + workers):

```bash
# Add Kubernetes repository key
sudo mkdir -p /etc/apt/keyrings
curl -fsSL https://pkgs.k8s.io/core:/stable:/v1.31/deb/Release.key | sudo gpg --dearmor -o /etc/apt/keyrings/kubernetes-apt-keyring.gpg

# Add Kubernetes repository
echo 'deb [signed-by=/etc/apt/keyrings/kubernetes-apt-keyring.gpg] https://pkgs.k8s.io/core:/stable:/v1.31/deb/ /' | sudo tee /etc/apt/sources.list.d/kubernetes.list

# Update package index
sudo apt update

# Install Kubernetes packages
sudo apt install -y kubelet kubeadm kubectl

# Hold packages at current version (prevent automatic updates)
sudo apt-mark hold kubelet kubeadm kubectl

# Enable kubelet service
sudo systemctl enable kubelet

# Verify installation
kubeadm version
kubectl version --client
```

## Initialize First Control Plane Node

Run on **k8s-control-001** only:

### Create kubeadm Configuration

```bash
# Create configuration file
cat > kubeadm-config.yaml << 'EOF'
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
  advertiseAddress: AUTO_DETECT_IP
  bindPort: 6443
nodeRegistration:
  criSocket: unix:///var/run/containerd/containerd.sock
  imagePullPolicy: IfNotPresent
  name: NODE_NAME
  taints:
  - effect: NoSchedule
    key: node-role.kubernetes.io/control-plane
---
apiVersion: kubeadm.k8s.io/v1beta3
kind: ClusterConfiguration
kubernetesVersion: stable
clusterName: kubernetes-cluster
controlPlaneEndpoint: "k8s-api:6443"
networking:
  podSubnet: 10.244.0.0/16
  serviceSubnet: 10.96.0.0/12
  dnsDomain: cluster.local
apiServer:
  timeoutForControlPlane: 4m0s
  certSANs:
  - k8s-api
  - 10.10.10.100
  - 10.10.10.13
  - 10.10.10.14
  - 10.10.10.15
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

# Auto-detect IP and hostname
NODE_IP=$(hostname -I | awk '{print $1}')
NODE_NAME=$(hostname)

# Update configuration with detected values
sed -i "s/AUTO_DETECT_IP/${NODE_IP}/" kubeadm-config.yaml
sed -i "s/NODE_NAME/${NODE_NAME}/" kubeadm-config.yaml

# Display configuration for review
cat kubeadm-config.yaml
```

### Initialize the Cluster

```bash
# Initialize Kubernetes cluster
sudo kubeadm init --config=kubeadm-config.yaml --upload-certs

# The output will contain important information:
# - kubeadm join command for control plane nodes
# - kubeadm join command for worker nodes
# - certificate key for joining control plane nodes
# SAVE THIS OUTPUT!
```

### Configure kubectl Access

```bash
# For regular user
mkdir -p $HOME/.kube
sudo cp -i /etc/kubernetes/admin.conf $HOME/.kube/config
sudo chown $(id -u):$(id -g) $HOME/.kube/config

# Verify cluster access
kubectl cluster-info
kubectl get nodes
```

The node will show as `NotReady` until CNI is installed.

## Install Calico CNI Plugin

Run on **k8s-control-001**:

```bash
# Install Calico operator
kubectl create -f https://raw.githubusercontent.com/projectcalico/calico/v3.28.0/manifests/tigera-operator.yaml

# Download custom resources manifest
curl -O https://raw.githubusercontent.com/projectcalico/calico/v3.28.0/manifests/custom-resources.yaml

# Modify pod CIDR to match kubeadm config (10.244.0.0/16)
sed -i 's|192.168.0.0/16|10.244.0.0/16|g' custom-resources.yaml

# Apply custom resources
kubectl create -f custom-resources.yaml

# Wait for Calico pods to be ready (this may take 2-5 minutes)
watch kubectl get pods -n calico-system

# Once all pods are Running, verify node is Ready
kubectl get nodes
```

## Join Additional Control Plane Nodes

Run on **k8s-control-002** and **k8s-control-003**:

### Option 1: Using Join Command from Init Output

If you saved the join command from the init output:

```bash
# Example (use YOUR actual values):
sudo kubeadm join k8s-api:6443 \
  --token <token> \
  --discovery-token-ca-cert-hash sha256:<hash> \
  --control-plane \
  --certificate-key <certificate-key>
```

### Option 2: Generate New Join Command

If you lost the join command, generate a new one on **k8s-control-001**:

```bash
# Generate new token
kubeadm token create --print-join-command

# Upload certificates and get certificate key
sudo kubeadm init phase upload-certs --upload-certs

# The output will show the certificate key
# Combine the token command with --control-plane and --certificate-key flags
```

### Configure kubectl on Additional Control Plane Nodes

After joining, configure kubectl:

```bash
mkdir -p $HOME/.kube
sudo cp -i /etc/kubernetes/admin.conf $HOME/.kube/config
sudo chown $(id -u):$(id -g) $HOME/.kube/config

# Verify cluster access
kubectl get nodes
```

## Join Worker Nodes

Run on **k8s-worker-001**, **k8s-worker-002**, and **k8s-worker-003**:

### Option 1: Using Join Command from Init Output

```bash
# Example (use YOUR actual values, WITHOUT --control-plane flag):
sudo kubeadm join k8s-api:6443 \
  --token <token> \
  --discovery-token-ca-cert-hash sha256:<hash>
```

### Option 2: Generate New Join Command

On **k8s-control-001**:

```bash
# Generate join command for workers
kubeadm token create --print-join-command
```

## Verify Cluster

Run on any control plane node:

```bash
# Check all nodes are Ready
kubectl get nodes -o wide

# Check system pods are Running
kubectl get pods -A

# Check cluster info
kubectl cluster-info

# Check component health
kubectl get --raw='/readyz?verbose'
```

Expected output for `kubectl get nodes`:

```
NAME              STATUS   ROLES           AGE   VERSION
k8s-control-001   Ready    control-plane   10m   v1.31.x
k8s-control-002   Ready    control-plane   8m    v1.31.x
k8s-control-003   Ready    control-plane   7m    v1.31.x
k8s-worker-001    Ready    <none>          5m    v1.31.x
k8s-worker-002    Ready    <none>          5m    v1.31.x
k8s-worker-003    Ready    <none>          5m    v1.31.x
```

## Label Worker Nodes (Optional)

```bash
# Add worker role label to worker nodes
kubectl label node k8s-worker-001 node-role.kubernetes.io/worker=worker
kubectl label node k8s-worker-002 node-role.kubernetes.io/worker=worker
kubectl label node k8s-worker-003 node-role.kubernetes.io/worker=worker

# Verify labels
kubectl get nodes
```

## Configure kubectl on Local Machine

To manage the cluster from your local machine:

```bash
# On k8s-control-001, display the kubeconfig
cat ~/.kube/config

# On your local machine, save the config
mkdir -p ~/.kube
# Copy the content to ~/.kube/config
# Or merge with existing config

# Update server URL to use VIP
# Change: server: https://k8s-api:6443
# To: server: https://10.10.10.100:6443

# Test connection
kubectl get nodes
```

## Troubleshooting

### Node stays in NotReady state

```bash
# Check kubelet status
sudo systemctl status kubelet

# Check kubelet logs
sudo journalctl -u kubelet -f

# Check CNI pods
kubectl get pods -n calico-system
```

### kubeadm init fails

```bash
# Reset kubeadm
sudo kubeadm reset -f

# Clean up
sudo rm -rf /etc/cni/net.d
sudo rm -rf $HOME/.kube/config

# Check prerequisites
sudo systemctl status containerd
sudo swapoff -a
free -h

# Try init again
```

### Unable to join cluster

```bash
# Verify connectivity to control plane VIP
ping k8s-api
telnet 10.10.10.100 6443

# Check HAProxy is running on load balancers
ssh haproxy-001 "sudo systemctl status haproxy"

# Verify /etc/hosts has correct entry
grep k8s-api /etc/hosts

# Check for existing kubelet configuration
sudo kubeadm reset -f
```

### Certificate errors

```bash
# Check certificate expiration
sudo kubeadm certs check-expiration

# Renew certificates if needed (on each control plane node)
sudo kubeadm certs renew all
sudo systemctl restart kubelet
```

## Security Considerations

### Approve Certificate Signing Requests

After nodes join, you may need to approve CSRs:

```bash
# List pending CSRs
kubectl get csr

# Approve CSR (replace <csr-name> with actual name)
kubectl certificate approve <csr-name>

# Approve all pending CSRs
kubectl get csr -o name | xargs kubectl certificate approve
```

### Rotate Tokens

Bootstrap tokens expire after 24 hours by default. For long-term clusters:

```bash
# List tokens
kubeadm token list

# Delete old tokens
kubeadm token delete <token>

# Create new token when needed
kubeadm token create --print-join-command
```

## Backup etcd

Create a backup of the etcd database:

```bash
# Install etcdctl
sudo apt install -y etcd-client

# Create backup
sudo ETCDCTL_API=3 etcdctl \
  --endpoints=https://127.0.0.1:2379 \
  --cacert=/etc/kubernetes/pki/etcd/ca.crt \
  --cert=/etc/kubernetes/pki/etcd/server.crt \
  --key=/etc/kubernetes/pki/etcd/server.key \
  snapshot save /backup/etcd-snapshot-$(date +%Y%m%d-%H%M%S).db

# Verify backup
sudo ETCDCTL_API=3 etcdctl snapshot status /backup/etcd-snapshot-*.db
```

## Next Steps

Proceed to:
- [Add-ons Installation](04-addons-installation.md) - Install Dashboard, Metrics Server, Ingress, and MetalLB
