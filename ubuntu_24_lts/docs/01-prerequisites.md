# Prerequisites and System Preparation

This guide covers all prerequisite steps needed before installing Kubernetes.

## Hardware Requirements

### Minimum Requirements

| Node Type | CPU | RAM | Disk | Network |
|-----------|-----|-----|------|---------|
| Control Plane | 2 cores | 4GB | 50GB | 1Gbps |
| Worker | 2 cores | 4GB | 100GB | 1Gbps |
| Load Balancer | 2 cores | 2GB | 20GB | 1Gbps |

### Recommended Requirements

| Node Type | CPU | RAM | Disk | Network |
|-----------|-----|-----|------|---------|
| Control Plane | 4 cores | 8GB | 100GB | 10Gbps |
| Worker | 8+ cores | 16GB+ | 200GB+ | 10Gbps |
| Load Balancer | 2 cores | 4GB | 50GB | 10Gbps |

## Server Inventory

You will need 8 servers total:
- 2x Load Balancer nodes (HAProxy + Keepalived)
- 3x Control Plane nodes (Kubernetes masters)
- 3x Worker nodes (Kubernetes workers)

## Network Planning

### IP Address Assignment

Plan your IP addresses before starting. Example layout:

```
# Load Balancers
10.10.10.11  haproxy-001
10.10.10.12  haproxy-002

# Control Plane Nodes
10.10.10.13  k8s-control-001
10.10.10.14  k8s-control-002
10.10.10.15  k8s-control-003

# Worker Nodes
10.10.10.16  k8s-worker-001
10.10.10.17  k8s-worker-002
10.10.10.18  k8s-worker-003

# Virtual IPs (managed by Keepalived)
10.10.10.100 k8s-api          # Control plane endpoint
10.10.10.101 k8s-ingress      # Ingress endpoint

# MetalLB IP Pool
10.10.10.200-10.10.10.250     # LoadBalancer service IPs
```

### Required Ports

**Control Plane Nodes:**
- 6443: Kubernetes API server
- 2379-2380: etcd server client API
- 10250: Kubelet API
- 10259: kube-scheduler
- 10257: kube-controller-manager

**Worker Nodes:**
- 10250: Kubelet API
- 30000-32767: NodePort Services
- 80: HTTP (for ingress)
- 443: HTTPS (for ingress)

**Load Balancer Nodes:**
- 6443: Kubernetes API proxy
- 80: HTTP proxy
- 443: HTTPS proxy
- 8404: HAProxy statistics
- 112: VRRP (Keepalived)

## Operating System Setup

### Install Ubuntu 24.04 LTS

Install Ubuntu 24.04 LTS (Noble Numbat) on all servers with:
- Minimal installation
- OpenSSH server enabled
- Static IP addresses configured

### Update System

Run on all nodes:

```bash
sudo apt update
sudo apt upgrade -y
sudo apt autoremove -y
```

### Configure Hostnames

Set appropriate hostnames on each server:

```bash
# Example for control plane node 1
sudo hostmask set k8s-control-001

# Reboot for hostname change to take effect
sudo reboot
```

## Disable Swap

Kubernetes requires swap to be disabled on all Kubernetes nodes (control plane and workers).

```bash
# Disable swap immediately
sudo swapoff -a

# Disable swap permanently
sudo sed -i '/ swap / s/^/#/' /etc/fstab

# Verify swap is disabled
free -h
# Should show 0B for swap
```

## Configure /etc/hosts

Add all cluster nodes to `/etc/hosts` on **all servers**:

```bash
cat << 'EOF' | sudo tee -a /etc/hosts

# Kubernetes Cluster - Load Balancers
10.10.10.11  haproxy-001
10.10.10.12  haproxy-002

# Kubernetes Cluster - Control Plane
10.10.10.13  k8s-control-001
10.10.10.14  k8s-control-002
10.10.10.15  k8s-control-003

# Kubernetes Cluster - Workers
10.10.10.16  k8s-worker-001
10.10.10.17  k8s-worker-002
10.10.10.18  k8s-worker-003

# Kubernetes Cluster - Virtual IPs
10.10.10.100 k8s-api
10.10.10.101 k8s-ingress
EOF
```

## Load Kernel Modules

Required kernel modules for Kubernetes (run on all Kubernetes nodes):

```bash
# Create module configuration
cat << EOF | sudo tee /etc/modules-load.d/kubernetes.conf
overlay
br_netfilter
EOF

# Load modules immediately
sudo modprobe overlay
sudo modprobe br_netfilter

# Verify modules are loaded
lsmod | grep -E 'overlay|br_netfilter'
```

## Configure Kernel Parameters

Required sysctl parameters for Kubernetes (run on all Kubernetes nodes):

```bash
# Create sysctl configuration
cat << EOF | sudo tee /etc/sysctl.d/kubernetes.conf
# Enable IP forwarding
net.ipv4.ip_forward = 1

# Enable bridge netfilter
net.bridge.bridge-nf-call-iptables = 1
net.bridge.bridge-nf-call-ip6tables = 1

# Disable IPv6 (optional, recommended for simpler networking)
net.ipv6.conf.all.disable_ipv6 = 1
net.ipv6.conf.default.disable_ipv6 = 1
EOF

# Apply sysctl parameters
sudo sysctl --system

# Verify settings
sudo sysctl net.ipv4.ip_forward
sudo sysctl net.bridge.bridge-nf-call-iptables
```

## Configure System Limits

Increase file descriptor limits for Kubernetes (run on all Kubernetes nodes):

```bash
# Create limits configuration
cat << EOF | sudo tee /etc/security/limits.d/kubernetes.conf
* soft nofile 1000000
* hard nofile 1000000
* soft nproc 1000000
* hard nproc 1000000
EOF

# Verify limits (will apply after relogin)
ulimit -n
```

## Configure Firewall (Optional)

If you're using UFW firewall, configure it appropriately.

### On Control Plane Nodes:

```bash
# Allow SSH
sudo ufw allow 22/tcp

# Allow Kubernetes API
sudo ufw allow 6443/tcp

# Allow etcd
sudo ufw allow 2379:2380/tcp

# Allow Kubelet API
sudo ufw allow 10250/tcp

# Allow kube-scheduler
sudo ufw allow 10259/tcp

# Allow kube-controller-manager
sudo ufw allow 10257/tcp

# Allow Calico BGP
sudo ufw allow 179/tcp

# Allow Calico VXLAN
sudo ufw allow 4789/udp

# Enable firewall
sudo ufw --force enable
```

### On Worker Nodes:

```bash
# Allow SSH
sudo ufw allow 22/tcp

# Allow Kubelet API
sudo ufw allow 10250/tcp

# Allow NodePort range
sudo ufw allow 30000:32767/tcp

# Allow HTTP/HTTPS for Ingress
sudo ufw allow 80/tcp
sudo ufw allow 443/tcp

# Allow Calico BGP
sudo ufw allow 179/tcp

# Allow Calico VXLAN
sudo ufw allow 4789/udp

# Enable firewall
sudo ufw --force enable
```

### On Load Balancer Nodes:

```bash
# Allow SSH
sudo ufw allow 22/tcp

# Allow VRRP for Keepalived
sudo ufw allow proto vrrp from any to any

# Allow HAProxy ports
sudo ufw allow 6443/tcp
sudo ufw allow 80/tcp
sudo ufw allow 443/tcp
sudo ufw allow 8404/tcp

# Enable firewall
sudo ufw --force enable
```

## Configure NTP Time Synchronization

Ensure all nodes have synchronized time:

```bash
# Install chrony
sudo apt install -y chrony

# Enable and start chrony
sudo systemctl enable chrony
sudo systemctl start chrony

# Verify time synchronization
chronyc tracking
```

## Configure SSH Access

For easier automation, set up SSH key-based authentication:

```bash
# Generate SSH key on your management machine (if not already done)
ssh-keygen -t rsa -b 4096 -C "kubernetes-admin"

# Copy SSH key to all nodes
ssh-copy-id user@haproxy-001
ssh-copy-id user@haproxy-002
ssh-copy-id user@k8s-control-001
ssh-copy-id user@k8s-control-002
ssh-copy-id user@k8s-control-003
ssh-copy-id user@k8s-worker-001
ssh-copy-id user@k8s-worker-002
ssh-copy-id user@k8s-worker-003
```

## Verification Checklist

Before proceeding, verify the following on all nodes:

- [ ] Ubuntu 24.04 LTS is installed
- [ ] System is fully updated
- [ ] Static IP addresses are configured
- [ ] Hostnames are set correctly
- [ ] Swap is disabled
- [ ] /etc/hosts is configured
- [ ] Kernel modules are loaded
- [ ] Sysctl parameters are set
- [ ] System limits are configured
- [ ] Firewall is configured (if used)
- [ ] Time synchronization is working
- [ ] SSH access is working
- [ ] All nodes can ping each other

## Next Steps

Proceed to:
- [Load Balancer Setup](02-load-balancer-setup.md) - Configure HAProxy and Keepalived
- [Kubernetes Installation](03-kubernetes-installation.md) - Install Kubernetes components
