# Build Bare Metal Kubernetes Cluster

A comprehensive guide to deploying production-ready Kubernetes clusters on bare metal infrastructure.

## Overview

This repository contains detailed, step-by-step guides for building highly available Kubernetes clusters on bare metal servers. Each guide is tailored to specific operating systems and Kubernetes versions, providing you with flexible deployment options.

## Available Guides

### 🚀 Ubuntu 24.04 LTS - Kubernetes v1.31 (Recommended)

**[ubuntu_24_lts/](ubuntu_24_lts/)** - Latest and recommended guide

Modern deployment using:
- **OS**: Ubuntu 24.04 LTS (Noble Numbat)
- **Kubernetes**: v1.31.x (latest stable)
- **Container Runtime**: containerd v1.7.x
- **CNI**: Calico v3.28.x
- **Features**: Production-ready, highly available setup with:
  - HAProxy + Keepalived for load balancing and high availability
  - Calico for networking and network policies
  - MetalLB for service load balancing
  - NGINX Ingress Controller
  - Kubernetes Dashboard v3.0
  - Metrics Server for resource monitoring

**Status**: ✅ Tested with Kubernetes v1.31 | Updated January 2025

[👉 Start here for new deployments](ubuntu_24_lts/)

---

### 📦 CentOS 7.x - Kubernetes v1.17 (Legacy)

**[centos_7_x/](centos_7_x/)** - Legacy guide for reference

Original deployment guide using:
- **OS**: CentOS 7.x
- **Kubernetes**: v1.17.0
- **Container Runtime**: Docker with dockershim
- **CNI**: Flannel

**Status**: ⚠️ Legacy - For reference only. CentOS 7 reaches EOL June 2024. Kubernetes v1.17 is no longer supported.

---

## Architecture

Both guides implement a highly available architecture:

```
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
   (Master)            (Master)            (Master)
        │                   │                   │
        └───────────────────┼───────────────────┘
                            │
        ┌───────────────────┼───────────────────┐
        │                   │                   │
    Worker-1            Worker-2            Worker-3
```

## Quick Start

### Prerequisites

- 8 bare metal servers (2 load balancers, 3 control planes, 3 workers)
- Minimum requirements per node:
  - Control plane: 2 CPU cores, 4GB RAM, 50GB disk
  - Worker: 2 CPU cores, 4GB RAM, 100GB disk
  - Load balancer: 2 CPU cores, 2GB RAM, 20GB disk
- Network connectivity between all nodes
- Root or sudo access

### Deployment Steps

1. Choose your guide based on your OS preference
2. Follow the prerequisites section to prepare your servers
3. Configure load balancers (HAProxy + Keepalived)
4. Install container runtime and Kubernetes on all nodes
5. Initialize the first control plane node
6. Join additional control plane and worker nodes
7. Install cluster add-ons (CNI, Ingress, MetalLB, Dashboard, Metrics)
8. Verify deployment and start deploying workloads

## Components

### Core Components

| Component | Ubuntu 24.04 Guide | CentOS 7 Guide |
|-----------|-------------------|----------------|
| Kubernetes | v1.31.x | v1.17.0 |
| Container Runtime | containerd 1.7.x | Docker |
| CNI Plugin | Calico 3.28.x | Flannel |
| Load Balancer | HAProxy 2.8.x | HAProxy 2.1.x |
| HA Solution | Keepalived | Keepalived |

### Add-ons

| Component | Ubuntu 24.04 Guide | CentOS 7 Guide |
|-----------|-------------------|----------------|
| Ingress Controller | NGINX v1.11.x | NGINX v1.7.x |
| Service LB | MetalLB v0.14.x | MetalLB v0.8.x |
| Dashboard | v3.0.x | v2.0.0-beta8 |
| Metrics | Metrics Server v0.7.x | Metrics Server v0.3.6 |

## Features

- ✅ **High Availability**: Multiple control plane nodes with automatic failover
- ✅ **Load Balancing**: HAProxy for API and ingress traffic distribution
- ✅ **Fault Tolerance**: Keepalived for VIP management
- ✅ **Network Policies**: Calico for advanced networking (Ubuntu guide)
- ✅ **Service Load Balancing**: MetalLB for LoadBalancer service type
- ✅ **Production Ready**: Battle-tested configuration for bare metal deployments
- ✅ **Resource Monitoring**: Metrics Server for node and pod metrics
- ✅ **Web Dashboard**: Kubernetes Dashboard for cluster management
- ✅ **Ingress Support**: NGINX Ingress Controller for HTTP/HTTPS routing

## Use Cases

This setup is ideal for:

- **On-premises deployments** where cloud providers are not an option
- **Edge computing** requiring local Kubernetes clusters
- **Development and testing** of Kubernetes applications
- **Learning** Kubernetes architecture and operations
- **Cost-sensitive deployments** avoiding cloud costs
- **Compliance requirements** requiring data to stay on-premises
- **High-performance computing** with dedicated hardware

## Migration Guide

### Moving from CentOS 7 to Ubuntu 24.04

If you have an existing cluster using the CentOS 7 guide and want to migrate to Ubuntu 24.04:

1. **Backup everything**: Especially etcd data and application data
2. **Deploy new cluster**: Set up Ubuntu 24.04 cluster following the new guide
3. **Migrate workloads**: Use tools like Velero for application migration
4. **Update configurations**: Adapt to new Kubernetes APIs (v1.17 → v1.31)
5. **Test thoroughly**: Ensure all applications work correctly
6. **Switch traffic**: Update DNS/load balancers to point to new cluster
7. **Decommission old cluster**: After validation period

## Support and Compatibility

### Kubernetes Version Support

- **v1.31.x**: Full support, recommended for production
- **v1.17.0**: End of life, no longer supported

### Operating System Support

- **Ubuntu 24.04 LTS**: Supported until 2029
- **CentOS 7.x**: EOL June 2024, no longer recommended

## Contributing

Contributions are welcome! If you find issues or have improvements:

1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Test thoroughly
5. Submit a pull request

## Security Considerations

- Keep Kubernetes and all components updated
- Use RBAC for access control
- Implement network policies
- Enable audit logging
- Regular security scanning
- Backup etcd regularly
- Use secrets management
- Enable Pod Security Standards

## Resources

### Official Documentation

- [Kubernetes Documentation](https://kubernetes.io/docs/)
- [kubeadm Documentation](https://kubernetes.io/docs/reference/setup-tools/kubeadm/)
- [Calico Documentation](https://docs.tigera.io/calico/latest/about/)
- [HAProxy Documentation](https://www.haproxy.org/documentation.html)
- [Keepalived Documentation](https://www.keepalived.org/documentation.html)
- [MetalLB Documentation](https://metallb.universe.tf/)
- [NGINX Ingress Documentation](https://kubernetes.github.io/ingress-nginx/)

### Community

- [Kubernetes Slack](https://kubernetes.slack.com/)
- [Kubernetes Forum](https://discuss.kubernetes.io/)
- [Stack Overflow](https://stackoverflow.com/questions/tagged/kubernetes)

## License

This documentation is provided as-is for educational and deployment purposes.

## Changelog

### 2025-01-04
- ✨ Added Ubuntu 24.04 LTS guide with Kubernetes v1.31
- ✨ Updated to containerd runtime
- ✨ Switched CNI from Flannel to Calico
- ✨ Updated all components to latest versions
- ✨ Improved documentation structure
- ✨ Added comprehensive troubleshooting section

### Original
- 📦 Initial CentOS 7.x guide with Kubernetes v1.17

---

**Choose your guide and start building your bare metal Kubernetes cluster today! 🚀**
