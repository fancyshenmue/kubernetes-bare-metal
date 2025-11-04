# Build Bare Metal Kubernetes on Ubuntu 24.04 LTS

## Table of contents
- [Build Bare Metal Kubernetes on Ubuntu 24.04 LTS](#build-bare-metal-kubernetes-on-ubuntu-2404-lts)
  - [Table of contents](#table-of-contents)
  - [Overview](#overview)
  - [Requirement](#requirement)
  - [Architecture](#architecture)
  - [Prerequisites](#prerequisites)
    - [Disable swap on all Kubernetes nodes](#disable-swap-on-all-kubernetes-nodes)
    - [Configure hosts on all servers](#configure-hosts-on-all-servers)
    - [Configure kernel modules and system parameters on all Kubernetes nodes](#configure-kernel-modules-and-system-parameters-on-all-kubernetes-nodes)
  - [Install and configure HAProxy on all load balancer servers](#install-and-configure-haproxy-on-all-load-balancer-servers)
  - [Install and configure Keepalived on all load balancer servers](#install-and-configure-keepalived-on-all-load-balancer-servers)
    - [Configure Keepalived scripts](#configure-keepalived-scripts)
    - [Configure Keepalived on haproxy-001 (MASTER)](#configure-keepalived-on-haproxy-001-master)
    - [Configure Keepalived on haproxy-002 (BACKUP)](#configure-keepalived-on-haproxy-002-backup)
    - [Configure firewall on all load balancer servers](#configure-firewall-on-all-load-balancer-servers)
  - [Install container runtime and Kubernetes on all Kubernetes nodes](#install-container-runtime-and-kubernetes-on-all-kubernetes-nodes)
    - [Install containerd](#install-containerd)
    - [Install Kubernetes packages](#install-kubernetes-packages)
  - [Initialize Kubernetes cluster](#initialize-kubernetes-cluster)
    - [Initialize first control plane node](#initialize-first-control-plane-node)
    - [Configure kubectl access](#configure-kubectl-access)
    - [Install CNI plugin (Calico)](#install-cni-plugin-calico)
    - [Join additional control plane nodes](#join-additional-control-plane-nodes)
    - [Join worker nodes](#join-worker-nodes)
  - [Install Kubernetes Dashboard](#install-kubernetes-dashboard)
    - [Deploy Dashboard](#deploy-dashboard)
    - [Create admin user](#create-admin-user)
    - [Get access token](#get-access-token)
    - [Access Dashboard](#access-dashboard)
  - [Install Metrics Server](#install-metrics-server)
  - [Install NGINX Ingress Controller](#install-nginx-ingress-controller)
  - [Install MetalLB Load Balancer](#install-metallb-load-balancer)
  - [Verification](#verification)

## Overview

This guide provides step-by-step instructions to deploy a production-ready, highly available Kubernetes cluster on bare metal servers using:

- **Operating System**: Ubuntu 24.04 LTS (Noble Numbat)
- **Kubernetes Version**: v1.31.x (latest stable)
- **Container Runtime**: containerd v1.7.x
- **CNI Plugin**: Calico v3.28.x
- **Load Balancer**: HAProxy 2.8.x with Keepalived for high availability
- **Ingress Controller**: NGINX Ingress Controller v1.11.x
- **Service Load Balancer**: MetalLB v0.14.x
- **Monitoring**: Metrics Server v0.7.x
- **Dashboard**: Kubernetes Dashboard v3.0.x

## Requirement

- Ubuntu 24.04 LTS servers * 8
  - Load balancer nodes (HAProxy + Keepalived) * 2
  - Kubernetes control plane nodes * 3
  - Kubernetes worker nodes * 3
- Minimum hardware per node:
  - Control plane: 2 CPU cores, 4GB RAM, 50GB disk
  - Worker: 2 CPU cores, 4GB RAM, 100GB disk
  - Load balancer: 2 CPU cores, 2GB RAM, 20GB disk
- Network connectivity between all nodes
- Root or sudo access on all nodes

## Architecture

```
                          ┌─────────────────┐
                          │   Virtual IP    │
                          │  (Keepalived)   │
                          └────────┬────────┘
                                   │
                  ┌────────────────┴────────────────┐
                  │                                  │
         ┌────────▼────────┐              ┌─────────▼────────┐
         │  HAProxy-001    │              │  HAProxy-002     │
         │   (MASTER)      │              │   (BACKUP)       │
         └────────┬────────┘              └─────────┬────────┘
                  │                                  │
                  └────────────────┬─────────────────┘
                                   │
              ┌────────────────────┼────────────────────┐
              │                    │                    │
      ┌───────▼──────┐     ┌──────▼──────┐     ┌──────▼──────┐
      │ Control-001  │     │ Control-002 │     │ Control-003 │
      │  (Master)    │     │  (Master)   │     │  (Master)   │
      └──────────────┘     └─────────────┘     └─────────────┘
              │                    │                    │
              └────────────────────┼────────────────────┘
                                   │
              ┌────────────────────┼────────────────────┐
              │                    │                    │
      ┌───────▼──────┐     ┌──────▼──────┐     ┌──────▼──────┐
      │  Worker-001  │     │  Worker-002 │     │  Worker-003 │
      └──────────────┘     └─────────────┘     └─────────────┘
```

## Prerequisites

### Disable swap on all Kubernetes nodes

Kubernetes requires swap to be disabled.

```bash
# Disable swap immediately
sudo swapoff -a

# Disable swap permanently
sudo sed -i '/ swap / s/^/#/' /etc/fstab

# Verify swap is disabled
free -h
```

### Configure hosts on all servers

```bash
# Set environment variables for all nodes
export HAPROXY_1_IP="10.10.10.11"
export HAPROXY_1_HOSTNAME="haproxy-001"
export HAPROXY_2_IP="10.10.10.12"
export HAPROXY_2_HOSTNAME="haproxy-002"

export CONTROL_1_IP="10.10.10.13"
export CONTROL_1_HOSTNAME="k8s-control-001"
export CONTROL_2_IP="10.10.10.14"
export CONTROL_2_HOSTNAME="k8s-control-002"
export CONTROL_3_IP="10.10.10.15"
export CONTROL_3_HOSTNAME="k8s-control-003"

export WORKER_1_IP="10.10.10.16"
export WORKER_1_HOSTNAME="k8s-worker-001"
export WORKER_2_IP="10.10.10.17"
export WORKER_2_HOSTNAME="k8s-worker-002"
export WORKER_3_IP="10.10.10.18"
export WORKER_3_HOSTNAME="k8s-worker-003"

# VIP for control plane (managed by Keepalived)
export CONTROL_PLANE_VIP="10.10.10.100"
export CONTROL_PLANE_HOSTNAME="k8s-api"

# VIP for ingress (managed by Keepalived)
export INGRESS_VIP="10.10.10.101"

# Add entries to /etc/hosts
sudo tee -a /etc/hosts <<EOF

# Kubernetes Cluster Nodes
${HAPROXY_1_IP} ${HAPROXY_1_HOSTNAME}
${HAPROXY_2_IP} ${HAPROXY_2_HOSTNAME}
${CONTROL_1_IP} ${CONTROL_1_HOSTNAME}
${CONTROL_2_IP} ${CONTROL_2_HOSTNAME}
${CONTROL_3_IP} ${CONTROL_3_HOSTNAME}
${WORKER_1_IP} ${WORKER_1_HOSTNAME}
${WORKER_2_IP} ${WORKER_2_HOSTNAME}
${WORKER_3_IP} ${WORKER_3_HOSTNAME}
${CONTROL_PLANE_VIP} ${CONTROL_PLANE_HOSTNAME}
EOF
```

### Configure kernel modules and system parameters on all Kubernetes nodes

```bash
# Load required kernel modules
sudo tee /etc/modules-load.d/kubernetes.conf <<EOF
overlay
br_netfilter
EOF

sudo modprobe overlay
sudo modprobe br_netfilter

# Configure sysctl parameters
sudo tee /etc/sysctl.d/kubernetes.conf <<EOF
# Enable IP forwarding
net.ipv4.ip_forward = 1

# Enable bridge netfilter
net.bridge.bridge-nf-call-iptables = 1
net.bridge.bridge-nf-call-ip6tables = 1
EOF

# Apply sysctl parameters
sudo sysctl --system

# Configure system limits
sudo tee /etc/security/limits.d/kubernetes.conf <<EOF
* soft nofile 1000000
* hard nofile 1000000
* soft nproc 1000000
* hard nproc 1000000
EOF
```

## Install and configure HAProxy on all load balancer servers

```bash
# Update package index
sudo apt update

# Install HAProxy
sudo apt install -y haproxy

# Backup original configuration
sudo cp /etc/haproxy/haproxy.cfg /etc/haproxy/haproxy.cfg.backup

# Set environment variables (if not already set)
export CONTROL_1_IP="10.10.10.13"
export CONTROL_2_IP="10.10.10.14"
export CONTROL_3_IP="10.10.10.15"
export WORKER_1_IP="10.10.10.16"
export WORKER_2_IP="10.10.10.17"
export WORKER_3_IP="10.10.10.18"
export CONTROL_PLANE_VIP="10.10.10.100"
export INGRESS_VIP="10.10.10.101"

# Configure HAProxy
sudo tee /etc/haproxy/haproxy.cfg <<EOF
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

# Kubernetes API Server
frontend k8s_api_frontend
    bind ${CONTROL_PLANE_VIP}:6443
    mode tcp
    option tcplog
    default_backend k8s_api_backend

backend k8s_api_backend
    mode tcp
    balance roundrobin
    option tcp-check
    server control01 ${CONTROL_1_IP}:6443 check fall 3 rise 2
    server control02 ${CONTROL_2_IP}:6443 check fall 3 rise 2
    server control03 ${CONTROL_3_IP}:6443 check fall 3 rise 2

# Kubernetes Ingress HTTP
frontend k8s_ingress_http_frontend
    bind ${INGRESS_VIP}:80
    mode tcp
    option tcplog
    default_backend k8s_ingress_http_backend

backend k8s_ingress_http_backend
    mode tcp
    balance roundrobin
    option tcp-check
    server worker01 ${WORKER_1_IP}:80 check fall 3 rise 2
    server worker02 ${WORKER_2_IP}:80 check fall 3 rise 2
    server worker03 ${WORKER_3_IP}:80 check fall 3 rise 2

# Kubernetes Ingress HTTPS
frontend k8s_ingress_https_frontend
    bind ${INGRESS_VIP}:443
    mode tcp
    option tcplog
    default_backend k8s_ingress_https_backend

backend k8s_ingress_https_backend
    mode tcp
    balance roundrobin
    option tcp-check
    server worker01 ${WORKER_1_IP}:443 check fall 3 rise 2
    server worker02 ${WORKER_2_IP}:443 check fall 3 rise 2
    server worker03 ${WORKER_3_IP}:443 check fall 3 rise 2

# HAProxy Statistics
listen stats
    bind *:8404
    mode http
    stats enable
    stats uri /stats
    stats refresh 30s
    stats auth admin:admin
EOF

# Enable and start HAProxy
sudo systemctl enable haproxy
sudo systemctl restart haproxy
sudo systemctl status haproxy
```

## Install and configure Keepalived on all load balancer servers

```bash
# Install Keepalived
sudo apt install -y keepalived
```

### Configure Keepalived scripts

```bash
# Create scripts directory
sudo mkdir -p /etc/keepalived/scripts

# Create health check script for HAProxy
sudo tee /etc/keepalived/scripts/check_haproxy.sh <<'EOF'
#!/bin/bash
if systemctl is-active --quiet haproxy; then
    exit 0
else
    exit 1
fi
EOF

# Make script executable
sudo chmod +x /etc/keepalived/scripts/check_haproxy.sh
```

### Configure Keepalived on haproxy-001 (MASTER)

```bash
# Set environment variables
export KEEPALIVED_ROUTER_ID="haproxy-001"
export KEEPALIVED_STATE="MASTER"
export KEEPALIVED_PRIORITY="100"
export KEEPALIVED_PASSWORD="k8s-cluster-secret"
export CONTROL_PLANE_VIP="10.10.10.100"
export INGRESS_VIP="10.10.10.101"
export INTERFACE="ens33"  # Change to your network interface name

# Configure Keepalived
sudo tee /etc/keepalived/keepalived.conf <<EOF
global_defs {
    router_id ${KEEPALIVED_ROUTER_ID}
    enable_script_security
}

vrrp_script check_haproxy {
    script "/etc/keepalived/scripts/check_haproxy.sh"
    interval 2
    timeout 3
    weight 20
    rise 2
    fall 3
}

vrrp_instance VI_1 {
    state ${KEEPALIVED_STATE}
    interface ${INTERFACE}
    virtual_router_id 51
    priority ${KEEPALIVED_PRIORITY}
    advert_int 1
    nopreempt

    authentication {
        auth_type PASS
        auth_pass ${KEEPALIVED_PASSWORD}
    }

    virtual_ipaddress {
        ${CONTROL_PLANE_VIP}/24
        ${INGRESS_VIP}/24
    }

    track_script {
        check_haproxy
    }
}
EOF

# Enable and start Keepalived
sudo systemctl enable keepalived
sudo systemctl restart keepalived
sudo systemctl status keepalived
```

### Configure Keepalived on haproxy-002 (BACKUP)

```bash
# Set environment variables
export KEEPALIVED_ROUTER_ID="haproxy-002"
export KEEPALIVED_STATE="BACKUP"
export KEEPALIVED_PRIORITY="90"
export KEEPALIVED_PASSWORD="k8s-cluster-secret"
export CONTROL_PLANE_VIP="10.10.10.100"
export INGRESS_VIP="10.10.10.101"
export INTERFACE="ens33"  # Change to your network interface name

# Configure Keepalived (same as MASTER but with different state and priority)
sudo tee /etc/keepalived/keepalived.conf <<EOF
global_defs {
    router_id ${KEEPALIVED_ROUTER_ID}
    enable_script_security
}

vrrp_script check_haproxy {
    script "/etc/keepalived/scripts/check_haproxy.sh"
    interval 2
    timeout 3
    weight 20
    rise 2
    fall 3
}

vrrp_instance VI_1 {
    state ${KEEPALIVED_STATE}
    interface ${INTERFACE}
    virtual_router_id 51
    priority ${KEEPALIVED_PRIORITY}
    advert_int 1
    nopreempt

    authentication {
        auth_type PASS
        auth_pass ${KEEPALIVED_PASSWORD}
    }

    virtual_ipaddress {
        ${CONTROL_PLANE_VIP}/24
        ${INGRESS_VIP}/24
    }

    track_script {
        check_haproxy
    }
}
EOF

# Enable and start Keepalived
sudo systemctl enable keepalived
sudo systemctl restart keepalived
sudo systemctl status keepalived
```

### Configure firewall on all load balancer servers

```bash
# Install UFW if not already installed
sudo apt install -y ufw

# Allow VRRP protocol for Keepalived
sudo ufw allow proto vrrp from any to any

# Allow HAProxy ports
sudo ufw allow 6443/tcp     # Kubernetes API
sudo ufw allow 80/tcp       # HTTP
sudo ufw allow 443/tcp      # HTTPS
sudo ufw allow 8404/tcp     # HAProxy stats

# Allow SSH
sudo ufw allow 22/tcp

# Enable firewall
sudo ufw --force enable
sudo ufw status
```

## Install container runtime and Kubernetes on all Kubernetes nodes

### Install containerd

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
sudo systemctl status containerd
```

### Install Kubernetes packages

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

# Hold Kubernetes packages at current version
sudo apt-mark hold kubelet kubeadm kubectl

# Enable kubelet service
sudo systemctl enable kubelet
```

## Initialize Kubernetes cluster

### Initialize first control plane node

Run this on **k8s-control-001** only:

```bash
# Set environment variables
export CONTROL_PLANE_HOSTNAME="k8s-api"
export CONTROL_PLANE_VIP="10.10.10.100"
export CONTROL_PLANE_PORT="6443"
export POD_SUBNET="10.244.0.0/16"
export SERVICE_SUBNET="10.96.0.0/12"
export CLUSTER_NAME="kubernetes-cluster"

# Create kubeadm configuration file
cat > kubeadm-config.yaml <<EOF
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
  advertiseAddress: $(hostname -I | awk '{print $1}')
  bindPort: 6443
nodeRegistration:
  criSocket: unix:///var/run/containerd/containerd.sock
  name: $(hostname)
  taints:
  - effect: NoSchedule
    key: node-role.kubernetes.io/control-plane
---
apiVersion: kubeadm.k8s.io/v1beta3
kind: ClusterConfiguration
kubernetesVersion: stable
clusterName: ${CLUSTER_NAME}
controlPlaneEndpoint: "${CONTROL_PLANE_HOSTNAME}:${CONTROL_PLANE_PORT}"
networking:
  podSubnet: ${POD_SUBNET}
  serviceSubnet: ${SERVICE_SUBNET}
  dnsDomain: cluster.local
apiServer:
  timeoutForControlPlane: 4m0s
  certSANs:
  - ${CONTROL_PLANE_VIP}
  - ${CONTROL_PLANE_HOSTNAME}
controllerManager: {}
scheduler: {}
dns: {}
etcd:
  local:
    dataDir: /var/lib/etcd
certificatesDir: /etc/kubernetes/pki
imageRepository: registry.k8s.io
---
apiVersion: kubelet.config.k8s.io/v1beta1
kind: KubeletConfiguration
cgroupDriver: systemd
EOF

# Initialize the cluster
sudo kubeadm init --config=kubeadm-config.yaml --upload-certs

# Save the output for joining other nodes!
```

### Configure kubectl access

```bash
# For regular user
mkdir -p $HOME/.kube
sudo cp -i /etc/kubernetes/admin.conf $HOME/.kube/config
sudo chown $(id -u):$(id -g) $HOME/.kube/config

# For root user
export KUBECONFIG=/etc/kubernetes/admin.conf

# Verify cluster is running
kubectl cluster-info
kubectl get nodes
```

### Install CNI plugin (Calico)

```bash
# Install Calico operator and custom resources
kubectl create -f https://raw.githubusercontent.com/projectcalico/calico/v3.28.0/manifests/tigera-operator.yaml

# Download custom resources manifest
curl -O https://raw.githubusercontent.com/projectcalico/calico/v3.28.0/manifests/custom-resources.yaml

# Edit custom resources to match pod CIDR (if different from 192.168.0.0/16)
# Change cidr to 10.244.0.0/16 to match our pod subnet
sed -i 's|192.168.0.0/16|10.244.0.0/16|g' custom-resources.yaml

# Apply custom resources
kubectl create -f custom-resources.yaml

# Wait for Calico pods to be ready
watch kubectl get pods -n calico-system

# Verify all pods are running
kubectl get pods -A
```

### Join additional control plane nodes

After initializing the first control plane node, you'll receive a `kubeadm join` command. Run it on **k8s-control-002** and **k8s-control-003**:

```bash
# Example join command (use the one from your init output)
sudo kubeadm join k8s-api:6443 \
  --token <token> \
  --discovery-token-ca-cert-hash sha256:<hash> \
  --control-plane \
  --certificate-key <certificate-key>

# Configure kubectl on additional control plane nodes
mkdir -p $HOME/.kube
sudo cp -i /etc/kubernetes/admin.conf $HOME/.kube/config
sudo chown $(id -u):$(id -g) $HOME/.kube/config
```

If you lost the join command, you can regenerate it:

```bash
# On first control plane node, get new token
kubeadm token create --print-join-command

# Upload certificates and get certificate key
sudo kubeadm init phase upload-certs --upload-certs
```

### Join worker nodes

Run this on **k8s-worker-001**, **k8s-worker-002**, and **k8s-worker-003**:

```bash
# Example join command (use the one from your init output, WITHOUT --control-plane)
sudo kubeadm join k8s-api:6443 \
  --token <token> \
  --discovery-token-ca-cert-hash sha256:<hash>
```

Verify all nodes have joined:

```bash
kubectl get nodes
```

Wait for all nodes to become Ready:

```bash
watch kubectl get nodes
```

## Install Kubernetes Dashboard

### Deploy Dashboard

```bash
# Install Kubernetes Dashboard v3.0
kubectl apply -f https://raw.githubusercontent.com/kubernetes/dashboard/v3.0.0/charts/kubernetes-dashboard.yaml

# Verify deployment
kubectl get pods -n kubernetes-dashboard
```

### Create admin user

```bash
# Create service account
cat <<EOF | kubectl apply -f -
apiVersion: v1
kind: ServiceAccount
metadata:
  name: admin-user
  namespace: kubernetes-dashboard
EOF

# Create cluster role binding
cat <<EOF | kubectl apply -f -
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: admin-user
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: cluster-admin
subjects:
- kind: ServiceAccount
  name: admin-user
  namespace: kubernetes-dashboard
EOF

# Create token secret for admin user
cat <<EOF | kubectl apply -f -
apiVersion: v1
kind: Secret
metadata:
  name: admin-user-token
  namespace: kubernetes-dashboard
  annotations:
    kubernetes.io/service-account.name: admin-user
type: kubernetes.io/service-account-token
EOF
```

### Get access token

```bash
# Get the token
kubectl get secret admin-user-token -n kubernetes-dashboard -o jsonpath='{.data.token}' | base64 -d

# Save this token for logging into the dashboard
```

### Access Dashboard

```bash
# Start kubectl proxy
kubectl proxy

# Access the dashboard at:
# http://localhost:8001/api/v1/namespaces/kubernetes-dashboard/services/https:kubernetes-dashboard:/proxy/

# Use the token from previous step to log in
```

## Install Metrics Server

```bash
# Install Metrics Server
kubectl apply -f https://github.com/kubernetes-sigs/metrics-server/releases/download/v0.7.1/components.yaml

# For bare metal clusters, you may need to modify the deployment to add --kubelet-insecure-tls
kubectl patch deployment metrics-server -n kube-system --type='json' -p='[{"op": "add", "path": "/spec/template/spec/containers/0/args/-", "value": "--kubelet-insecure-tls"}]'

# Verify installation
kubectl get deployment metrics-server -n kube-system

# Wait for metrics server to be ready
kubectl wait --for=condition=available --timeout=300s deployment/metrics-server -n kube-system

# Test metrics (may take a minute to populate)
kubectl top nodes
kubectl top pods -A
```

## Install NGINX Ingress Controller

```bash
# Install NGINX Ingress Controller using DaemonSet (for bare metal)
kubectl apply -f https://raw.githubusercontent.com/kubernetes/ingress-nginx/controller-v1.11.1/deploy/static/provider/baremetal/deploy.yaml

# Verify installation
kubectl get pods -n ingress-nginx

# Wait for ingress controller to be ready
kubectl wait --namespace ingress-nginx \
  --for=condition=ready pod \
  --selector=app.kubernetes.io/component=controller \
  --timeout=300s

# Update NodePort to use standard ports
kubectl patch service ingress-nginx-controller -n ingress-nginx --type='json' -p='[{"op": "replace", "path": "/spec/type", "value": "NodePort"}, {"op": "replace", "path": "/spec/ports/0/nodePort", "value": 80}, {"op": "replace", "path": "/spec/ports/1/nodePort", "value": 443}]'

# Verify service
kubectl get svc -n ingress-nginx
```

## Install MetalLB Load Balancer

```bash
# Install MetalLB
kubectl apply -f https://raw.githubusercontent.com/metallb/metallb/v0.14.5/config/manifests/metallb-native.yaml

# Wait for MetalLB to be ready
kubectl wait --namespace metallb-system \
  --for=condition=ready pod \
  --selector=app=metallb \
  --timeout=300s

# Configure IP address pool (Layer 2)
# Adjust the IP range to match your network
export METALLB_IP_RANGE="10.10.10.200-10.10.10.250"

cat <<EOF | kubectl apply -f -
apiVersion: metallb.io/v1beta1
kind: IPAddressPool
metadata:
  name: default-pool
  namespace: metallb-system
spec:
  addresses:
  - ${METALLB_IP_RANGE}
---
apiVersion: metallb.io/v1beta1
kind: L2Advertisement
metadata:
  name: default
  namespace: metallb-system
spec:
  ipAddressPools:
  - default-pool
EOF

# Verify MetalLB configuration
kubectl get ipaddresspool -n metallb-system
kubectl get l2advertisement -n metallb-system
```

## Verification

```bash
# Check all nodes are Ready
kubectl get nodes -o wide

# Check all system pods are Running
kubectl get pods -A

# Check cluster info
kubectl cluster-info

# Check component status
kubectl get cs

# Test DNS resolution
kubectl run test-dns --image=busybox:1.28 --rm -it --restart=Never -- nslookup kubernetes.default

# Check metrics
kubectl top nodes
kubectl top pods -A

# Deploy a test application
cat <<EOF | kubectl apply -f -
apiVersion: apps/v1
kind: Deployment
metadata:
  name: nginx-test
spec:
  replicas: 3
  selector:
    matchLabels:
      app: nginx
  template:
    metadata:
      labels:
        app: nginx
    spec:
      containers:
      - name: nginx
        image: nginx:latest
        ports:
        - containerPort: 80
---
apiVersion: v1
kind: Service
metadata:
  name: nginx-test
spec:
  type: LoadBalancer
  selector:
    app: nginx
  ports:
  - port: 80
    targetPort: 80
EOF

# Check the test deployment
kubectl get deployments
kubectl get pods -l app=nginx
kubectl get svc nginx-test

# Test the service (check EXTERNAL-IP from previous command)
# curl http://<EXTERNAL-IP>

# Clean up test deployment
kubectl delete deployment nginx-test
kubectl delete service nginx-test
```

Congratulations! Your highly available bare metal Kubernetes cluster is now ready for production workloads.

## Troubleshooting

### Common Issues

**Nodes not joining cluster:**
- Verify network connectivity between nodes
- Check firewall rules allow required Kubernetes ports
- Verify /etc/hosts entries are correct
- Check containerd is running: `sudo systemctl status containerd`

**Pods stuck in Pending:**
- Check CNI plugin is installed and running
- Verify node resources: `kubectl describe node <node-name>`
- Check pod events: `kubectl describe pod <pod-name>`

**HAProxy/Keepalived issues:**
- Check HAProxy is running: `sudo systemctl status haproxy`
- Check Keepalived is running: `sudo systemctl status keepalived`
- Verify VIP is assigned: `ip addr show`
- Check HAProxy stats: `http://<haproxy-ip>:8404/stats`

**Metrics not available:**
- Wait a few minutes for metrics to populate
- Check metrics-server logs: `kubectl logs -n kube-system deployment/metrics-server`

## Useful Commands

```bash
# View cluster events
kubectl get events --all-namespaces --sort-by='.lastTimestamp'

# View logs for a pod
kubectl logs <pod-name> -n <namespace>

# Get detailed info about a resource
kubectl describe <resource-type> <resource-name>

# Access a pod shell
kubectl exec -it <pod-name> -- /bin/bash

# Port forward to a service
kubectl port-forward svc/<service-name> 8080:80

# View cluster resource usage
kubectl top nodes
kubectl top pods --all-namespaces

# Drain a node for maintenance
kubectl drain <node-name> --ignore-daemonsets --delete-emptydir-data

# Uncordon a node after maintenance
kubectl uncordon <node-name>
```

## Security Recommendations

1. **Update regularly**: Keep Kubernetes and all components updated
2. **RBAC**: Use Role-Based Access Control for fine-grained permissions
3. **Network Policies**: Implement Calico network policies to restrict pod communication
4. **Secrets Management**: Use Kubernetes secrets and consider external secret management
5. **Pod Security**: Enable Pod Security Standards
6. **TLS Everywhere**: Use TLS for all communications
7. **Audit Logging**: Enable Kubernetes audit logging
8. **Backup**: Regularly backup etcd data
9. **Monitoring**: Implement comprehensive monitoring and alerting
10. **Firewall**: Restrict access to Kubernetes API and other services

## Next Steps

1. **Storage**: Configure persistent storage (NFS, Ceph, Longhorn, etc.)
2. **Monitoring**: Install Prometheus and Grafana
3. **Logging**: Setup centralized logging (EFK/ELK stack)
4. **CI/CD**: Integrate with your CI/CD pipeline
5. **Service Mesh**: Consider Istio or Linkerd for advanced networking
6. **Backup**: Implement Velero for cluster backup and disaster recovery
7. **GitOps**: Setup ArgoCD or Flux for GitOps workflows
