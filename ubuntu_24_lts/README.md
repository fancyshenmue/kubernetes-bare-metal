# Kubernetes Bare Metal - Ubuntu 24.04 LTS

Complete guide for deploying a production-ready, highly available Kubernetes cluster on bare metal servers running Ubuntu 24.04 LTS.

## 📋 Overview

This deployment uses:
- **OS**: Ubuntu 24.04 LTS (Noble Numbat)
- **Kubernetes**: v1.31.x (latest stable)
- **Container Runtime**: containerd v1.7.x
- **CNI**: Calico v3.28.x
- **Load Balancer**: HAProxy 2.8.x + Keepalived
- **Ingress**: NGINX Ingress Controller v1.11.x
- **Service LB**: MetalLB v0.14.x
- **Monitoring**: Metrics Server v0.7.x
- **Dashboard**: Kubernetes Dashboard v3.0.x

## 🏗️ Architecture

```
                          Virtual IPs
                    (10.10.10.100 / .101)
                              │
                ┌─────────────┴─────────────┐
                │                           │
           HAProxy-001                 HAProxy-002
           (MASTER)                    (BACKUP)
                │                           │
                └─────────────┬─────────────┘
                              │
        ┌─────────────────────┼─────────────────────┐
        │                     │                     │
   k8s-control-001       k8s-control-002      k8s-control-003
        │                     │                     │
        └─────────────────────┼─────────────────────┘
                              │
        ┌─────────────────────┼─────────────────────┐
        │                     │                     │
   k8s-worker-001        k8s-worker-002       k8s-worker-003
```

## 🚀 Quick Start

### Option 1: Automated Deployment (Recommended)

```bash
cd scripts/

# 1. Edit configuration
vim config.sh  # Update IPs, hostnames, and passwords

# 2. Run automated deployment
./deploy.sh
```

The automated script will guide you through:
1. HAProxy setup on load balancers
2. Keepalived setup for high availability
3. Prerequisites on all Kubernetes nodes
4. Cluster initialization
5. Node joining
6. Add-ons installation

### Option 2: Manual Step-by-Step Deployment

```bash
cd scripts/

# 1. Configure your environment
vim config.sh

# 2. Setup load balancers (run on haproxy-001 and haproxy-002)
./02-setup-haproxy.sh
./03-setup-keepalived.sh

# 3. Setup all Kubernetes nodes (run on each control plane and worker)
./01-setup-prerequisites.sh

# 4. Initialize cluster (run ONLY on k8s-control-001)
./04-init-cluster.sh

# 5. Join nodes (copy join commands from step 4 output)
# Run on k8s-control-002, k8s-control-003, and all workers

# 6. Install add-ons (run from machine with kubectl configured)
./05-install-addons.sh
```

## 📚 Documentation

Detailed step-by-step guides:

| Document | Description |
|----------|-------------|
| [**Prerequisites**](docs/01-prerequisites.md) | System preparation, requirements, and initial setup |
| [**Load Balancer Setup**](docs/02-load-balancer-setup.md) | HAProxy and Keepalived configuration |
| [**Kubernetes Installation**](docs/03-kubernetes-installation.md) | Cluster initialization and node joining |
| [**Add-ons Installation**](docs/04-addons-installation.md) | Dashboard, Metrics, Ingress, MetalLB |
| [**Troubleshooting**](docs/05-troubleshooting.md) | Common issues and solutions |
| [**Security Best Practices**](docs/06-security.md) | Hardening and security guidelines |

## 📁 Project Structure

```
ubuntu_24_lts/
├── README.md                    # This file
├── docs/                        # Detailed documentation
│   ├── 01-prerequisites.md
│   ├── 02-load-balancer-setup.md
│   ├── 03-kubernetes-installation.md
│   ├── 04-addons-installation.md
│   ├── 05-troubleshooting.md
│   └── 06-security.md
└── scripts/                     # Automated deployment scripts
    ├── config.sh                # Configuration file (EDIT THIS!)
    ├── deploy.sh                # Master deployment script
    ├── 01-setup-prerequisites.sh
    ├── 02-setup-haproxy.sh
    ├── 03-setup-keepalived.sh
    ├── 04-init-cluster.sh
    └── 05-install-addons.sh
```

## ⚙️ Requirements

### Hardware Requirements

| Node Type | Min CPU | Min RAM | Min Disk | Recommended |
|-----------|---------|---------|----------|-------------|
| Control Plane | 2 cores | 4GB | 50GB | 4 cores, 8GB, 100GB |
| Worker | 2 cores | 4GB | 100GB | 8+ cores, 16GB+, 200GB+ |
| Load Balancer | 2 cores | 2GB | 20GB | 2 cores, 4GB, 50GB |

### Server Count

- **2** Load Balancer nodes (HAProxy + Keepalived)
- **3** Control Plane nodes (Kubernetes masters)
- **3** Worker nodes (Kubernetes workers)

### Software Requirements

- Ubuntu 24.04 LTS on all nodes
- Static IP addresses configured
- SSH access to all nodes
- Sudo privileges for deployment user

## 🎯 Features

- ✅ **High Availability**: Multiple control plane nodes with automatic failover
- ✅ **Load Balancing**: HAProxy for API and ingress traffic
- ✅ **Fault Tolerance**: Keepalived manages VIPs with health checks
- ✅ **Modern CNI**: Calico with network policies support
- ✅ **Service Load Balancing**: MetalLB for LoadBalancer type services
- ✅ **Production Ready**: Battle-tested configuration
- ✅ **Resource Monitoring**: Metrics Server for node and pod metrics
- ✅ **Web Dashboard**: Kubernetes Dashboard for cluster management
- ✅ **Ingress**: NGINX Ingress Controller for HTTP/HTTPS routing
- ✅ **Automated Scripts**: One-command deployment
- ✅ **Comprehensive Docs**: Step-by-step guides

## 🔧 Configuration

Before deployment, edit `scripts/config.sh`:

```bash
# Required configuration
export CLUSTER_NAME="kubernetes-cluster"
export K8S_VERSION="1.31"

# Network configuration
export POD_SUBNET="10.244.0.0/16"
export SERVICE_SUBNET="10.96.0.0/12"

# Node IPs (update these!)
export CONTROL_1_IP="10.10.10.13"
export WORKER_1_IP="10.10.10.16"
# ... (configure all node IPs)

# Virtual IPs
export CONTROL_PLANE_VIP="10.10.10.100"
export INGRESS_VIP="10.10.10.101"

# MetalLB IP range
export METALLB_IP_RANGE="10.10.10.200-10.10.10.250"

# IMPORTANT: Change these passwords!
export KEEPALIVED_AUTH_PASS="k8s-cluster-secret-2024"
export HAPROXY_STATS_PASS="changeme"
```

## ✅ Verification

After deployment, verify your cluster:

```bash
# Check nodes
kubectl get nodes -o wide

# Check all pods
kubectl get pods -A

# Test metrics
kubectl top nodes
kubectl top pods -A

# Access dashboard
kubectl proxy
# Open: http://localhost:8001/api/v1/namespaces/kubernetes-dashboard/services/https:kubernetes-dashboard:/proxy/

# Test MetalLB
kubectl create deployment nginx --image=nginx
kubectl expose deployment nginx --port=80 --type=LoadBalancer
kubectl get svc nginx  # Should show EXTERNAL-IP

# View HAProxy stats
# http://<haproxy-ip>:8404/stats
```

## 🐛 Troubleshooting

Common issues and solutions are documented in [docs/05-troubleshooting.md](docs/05-troubleshooting.md).

Quick checks:

```bash
# Check cluster health
kubectl cluster-info
kubectl get componentstatuses

# Check events for errors
kubectl get events --all-namespaces --sort-by='.lastTimestamp'

# Check pod logs
kubectl logs -n <namespace> <pod-name>

# Check node logs
ssh <node> "sudo journalctl -u kubelet -f"
```

## 🔒 Security

See [docs/06-security.md](docs/06-security.md) for comprehensive security guidelines.

Quick security checklist:
- [ ] Change default passwords in config.sh
- [ ] Enable RBAC policies
- [ ] Implement network policies
- [ ] Enable pod security standards
- [ ] Configure audit logging
- [ ] Regular security updates
- [ ] Backup etcd regularly
- [ ] Use secrets encryption at rest

## 🔄 Maintenance

### Backup etcd

```bash
sudo ETCDCTL_API=3 etcdctl snapshot save \
  --endpoints=https://127.0.0.1:2379 \
  --cacert=/etc/kubernetes/pki/etcd/ca.crt \
  --cert=/etc/kubernetes/pki/etcd/server.crt \
  --key=/etc/kubernetes/pki/etcd/server.key \
  /backup/etcd-snapshot-$(date +%Y%m%d).db
```

### Update Kubernetes

```bash
# Check available versions
sudo apt update
apt-cache policy kubeadm

# Plan upgrade
sudo kubeadm upgrade plan

# Upgrade control plane (one node at a time)
sudo kubeadm upgrade apply v1.31.x

# Upgrade kubelet
sudo apt-mark unhold kubelet kubectl
sudo apt install -y kubelet=1.31.x-00 kubectl=1.31.x-00
sudo apt-mark hold kubelet kubectl
sudo systemctl restart kubelet
```

### Certificate Management

```bash
# Check certificate expiration
sudo kubeadm certs check-expiration

# Renew certificates
sudo kubeadm certs renew all
sudo systemctl restart kubelet
```

## 📖 Additional Resources

- [Kubernetes Official Documentation](https://kubernetes.io/docs/)
- [kubeadm Documentation](https://kubernetes.io/docs/reference/setup-tools/kubeadm/)
- [Calico Documentation](https://docs.tigera.io/calico/latest/about/)
- [HAProxy Documentation](https://www.haproxy.org/documentation.html)
- [MetalLB Documentation](https://metallb.universe.tf/)
- [NGINX Ingress Documentation](https://kubernetes.github.io/ingress-nginx/)

## 🆘 Support

- [Kubernetes Slack](https://kubernetes.slack.com/)
- [Kubernetes Forum](https://discuss.kubernetes.io/)
- [Stack Overflow](https://stackoverflow.com/questions/tagged/kubernetes)
- [GitHub Issues](https://github.com/kubernetes/kubernetes/issues)

## 📝 License

This documentation is provided as-is for educational and deployment purposes.

## 🎉 What's Next?

After successful deployment:

1. **Deploy Applications**: Start deploying your workloads
2. **Monitoring**: Install Prometheus and Grafana
3. **Logging**: Set up EFK/ELK stack for centralized logging
4. **CI/CD**: Integrate with your CI/CD pipeline
5. **Service Mesh**: Consider Istio or Linkerd
6. **Backup**: Implement Velero for disaster recovery
7. **GitOps**: Set up ArgoCD or Flux

---

**Ready to deploy? Start with `cd scripts && vim config.sh`**
