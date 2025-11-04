# Troubleshooting Guide

Common issues and their solutions for Kubernetes bare metal deployments.

## Table of Contents

- [General Debugging](#general-debugging)
- [Node Issues](#node-issues)
- [Pod Issues](#pod-issues)
- [Network Issues](#network-issues)
- [Storage Issues](#storage-issues)
- [Load Balancer Issues](#load-balancer-issues)
- [Certificate Issues](#certificate-issues)
- [Performance Issues](#performance-issues)

## General Debugging

### Useful Commands

```bash
# Check cluster health
kubectl cluster-info
kubectl get componentstatuses
kubectl get --raw='/readyz?verbose'

# Check all pods across namespaces
kubectl get pods --all-namespaces -o wide

# Check events (shows recent errors)
kubectl get events --all-namespaces --sort-by='.lastTimestamp'

# Check node status
kubectl get nodes -o wide
kubectl describe node <node-name>

# Check logs
kubectl logs <pod-name> -n <namespace>
kubectl logs <pod-name> -n <namespace> --previous  # Previous container logs

# Execute commands in pod
kubectl exec -it <pod-name> -n <namespace> -- /bin/bash

# Check resource usage
kubectl top nodes
kubectl top pods --all-namespaces
```

## Node Issues

### Node is NotReady

**Check node status:**
```bash
kubectl describe node <node-name>
```

**Common causes and solutions:**

1. **Kubelet not running:**
   ```bash
   # On the node
   sudo systemctl status kubelet
   sudo systemctl restart kubelet
   sudo journalctl -u kubelet -f
   ```

2. **CNI plugin issues:**
   ```bash
   # Check Calico pods
   kubectl get pods -n calico-system

   # Check CNI configuration
   ls -la /etc/cni/net.d/
   cat /etc/cni/net.d/*
   ```

3. **Disk pressure:**
   ```bash
   # Check disk usage
   df -h

   # Clean up Docker/containerd
   sudo crictl rmi --prune
   ```

4. **Memory pressure:**
   ```bash
   # Check memory usage
   free -h

   # Check for OOM kills
   dmesg | grep -i 'out of memory'
   ```

### Node Cannot Join Cluster

**Verify connectivity:**
```bash
# Test API server connectivity
telnet k8s-api 6443
curl -k https://k8s-api:6443

# Check HAProxy status
ssh haproxy-001 "sudo systemctl status haproxy"
```

**Reset and rejoin:**
```bash
# On the node
sudo kubeadm reset -f
sudo rm -rf /etc/cni/net.d
sudo rm -rf $HOME/.kube/config
sudo rm -rf /var/lib/etcd

# Clear iptables rules
sudo iptables -F && sudo iptables -t nat -F && sudo iptables -t mangle -F && sudo iptables -X

# Rejoin cluster
sudo kubeadm join k8s-api:6443 --token <token> --discovery-token-ca-cert-hash sha256:<hash>
```

### Kubelet Fails to Start

**Check logs:**
```bash
sudo journalctl -xeu kubelet
```

**Common issues:**

1. **Swap not disabled:**
   ```bash
   sudo swapoff -a
   sudo sed -i '/ swap / s/^/#/' /etc/fstab
   ```

2. **Port already in use:**
   ```bash
   sudo ss -tlnp | grep :10250
   # Kill the process using the port
   ```

3. **Container runtime issues:**
   ```bash
   sudo systemctl status containerd
   sudo systemctl restart containerd
   ```

## Pod Issues

### Pod is Pending

**Check pod status:**
```bash
kubectl describe pod <pod-name> -n <namespace>
```

**Common causes:**

1. **Insufficient resources:**
   ```bash
   # Check node resources
   kubectl top nodes
   kubectl describe nodes
   ```

2. **Image pull issues:**
   ```bash
   # Check image pull status
   kubectl describe pod <pod-name> -n <namespace> | grep -A 5 Events

   # Test image pull on node
   sudo crictl pull <image-name>
   ```

3. **Pod affinity/anti-affinity rules:**
   ```bash
   kubectl get pod <pod-name> -n <namespace> -o yaml | grep -A 10 affinity
   ```

### Pod is CrashLoopBackOff

**Check logs:**
```bash
kubectl logs <pod-name> -n <namespace>
kubectl logs <pod-name> -n <namespace> --previous
```

**Common causes:**

1. **Application error:** Check application logs
2. **Missing dependencies:** Verify ConfigMaps and Secrets exist
3. **Resource limits:** Check if container is hitting memory/CPU limits

```bash
kubectl describe pod <pod-name> -n <namespace> | grep -A 5 Limits
```

### Pod is ImagePullBackOff

**Check image name:**
```bash
kubectl describe pod <pod-name> -n <namespace>
```

**Solutions:**

1. **Verify image exists:**
   ```bash
   docker pull <image-name>
   ```

2. **Check image pull secrets:**
   ```bash
   kubectl get secrets -n <namespace>
   ```

3. **Test from node:**
   ```bash
   sudo crictl pull <image-name>
   ```

## Network Issues

### Cannot Access Services

**Check service:**
```bash
kubectl get svc -n <namespace>
kubectl describe svc <service-name> -n <namespace>
```

**Verify endpoints:**
```bash
kubectl get endpoints <service-name> -n <namespace>
```

**Test DNS resolution:**
```bash
kubectl run test-dns --image=busybox:1.28 --rm -it --restart=Never -- nslookup kubernetes.default
kubectl run test-dns --image=busybox:1.28 --rm -it --restart=Never -- nslookup <service-name>.<namespace>.svc.cluster.local
```

### Network Policy Blocking Traffic

**Check network policies:**
```bash
kubectl get networkpolicies -A
kubectl describe networkpolicy <policy-name> -n <namespace>
```

**Test connectivity:**
```bash
# Create test pods in different namespaces
kubectl run test-source --image=busybox:1.28 -n <source-namespace> -- sleep 3600
kubectl run test-dest --image=nginx -n <dest-namespace>

# Test connection
kubectl exec test-source -n <source-namespace> -- wget -O- http://<dest-pod-ip>
```

### Calico Issues

**Check Calico pods:**
```bash
kubectl get pods -n calico-system
kubectl logs -n calico-system -l k8s-app=calico-node
```

**Check BGP status:**
```bash
# Install calicoctl
kubectl exec -it -n calico-system <calico-node-pod> -- calicoctl node status
```

**Check IP pool:**
```bash
kubectl get ippools -o yaml
```

## Storage Issues

### PVC Stuck in Pending

**Check PVC status:**
```bash
kubectl describe pvc <pvc-name> -n <namespace>
```

**Common causes:**

1. **No storage class:**
   ```bash
   kubectl get storageclass
   ```

2. **No available PV:**
   ```bash
   kubectl get pv
   ```

3. **Volume binding mode:**
   Check if storage class uses `WaitForFirstConsumer`

### Volume Mount Failures

**Check pod events:**
```bash
kubectl describe pod <pod-name> -n <namespace>
```

**Verify volume exists:**
```bash
# For host path volumes
ssh <node> "ls -la /path/to/volume"

# For NFS volumes
showmount -e <nfs-server>
```

## Load Balancer Issues

### HAProxy Not Responding

**Check HAProxy status:**
```bash
ssh haproxy-001 "sudo systemctl status haproxy"
ssh haproxy-002 "sudo systemctl status haproxy"
```

**Check HAProxy logs:**
```bash
ssh haproxy-001 "sudo journalctl -u haproxy -f"
```

**Test backend servers:**
```bash
# Test API server directly
curl -k https://10.10.10.13:6443
curl -k https://10.10.10.14:6443
curl -k https://10.10.10.15:6443
```

**View HAProxy stats:**
```
http://10.10.10.11:8404/stats
http://10.10.10.12:8404/stats
```

### Keepalived VIP Not Assigned

**Check VIP assignment:**
```bash
ssh haproxy-001 "ip addr show | grep -E '10.10.10.100|10.10.10.101'"
ssh haproxy-002 "ip addr show | grep -E '10.10.10.100|10.10.10.101'"
```

**Check Keepalived logs:**
```bash
ssh haproxy-001 "sudo journalctl -u keepalived -f"
```

**Check for split-brain:**
```bash
# Both nodes should NOT have VIP simultaneously
# If they do, check firewall for VRRP protocol
ssh haproxy-001 "sudo ufw allow proto vrrp"
ssh haproxy-002 "sudo ufw allow proto vrrp"
```

**Check VRRP packets:**
```bash
ssh haproxy-001 "sudo tcpdump -i any vrrp"
```

### MetalLB Not Assigning IPs

**Check MetalLB pods:**
```bash
kubectl get pods -n metallb-system
```

**Check MetalLB logs:**
```bash
kubectl logs -n metallb-system -l component=speaker
kubectl logs -n metallb-system -l component=controller
```

**Verify IP pool:**
```bash
kubectl get ipaddresspool -n metallb-system -o yaml
kubectl get l2advertisement -n metallb-system -o yaml
```

**Check service:**
```bash
kubectl describe svc <service-name> -n <namespace>
```

## Certificate Issues

### Certificate Expired

**Check certificate expiration:**
```bash
sudo kubeadm certs check-expiration
```

**Renew certificates:**
```bash
# On each control plane node
sudo kubeadm certs renew all
sudo systemctl restart kubelet

# Update kubeconfig
sudo cp /etc/kubernetes/admin.conf $HOME/.kube/config
```

### TLS Handshake Errors

**Check certificate SANs:**
```bash
openssl s_client -connect k8s-api:6443 -servername k8s-api 2>/dev/null | openssl x509 -noout -text | grep -A 1 "Subject Alternative Name"
```

**Regenerate certificates with correct SANs:**
```bash
# This requires cluster re-initialization
# Ensure kubeadm config includes all necessary SANs in certSANs field
```

## Performance Issues

### High CPU Usage on Nodes

**Identify high CPU pods:**
```bash
kubectl top pods -A --sort-by=cpu
```

**Check resource limits:**
```bash
kubectl describe pod <pod-name> -n <namespace> | grep -A 5 Limits
```

**Check for resource-intensive processes:**
```bash
ssh <node> "top -b -n 1 | head -20"
```

### High Memory Usage

**Identify high memory pods:**
```bash
kubectl top pods -A --sort-by=memory
```

**Check for memory leaks:**
```bash
kubectl describe pod <pod-name> -n <namespace> | grep -i restart
```

**Check OOM kills:**
```bash
ssh <node> "dmesg | grep -i 'out of memory'"
kubectl get events -A | grep OOM
```

### etcd Performance Issues

**Check etcd metrics:**
```bash
kubectl get --raw /metrics | grep etcd
```

**Check etcd logs:**
```bash
ssh <control-plane-node> "sudo journalctl -u etcd -f"
```

**Defragment etcd:**
```bash
# On control plane node
sudo ETCDCTL_API=3 etcdctl \
  --endpoints=https://127.0.0.1:2379 \
  --cacert=/etc/kubernetes/pki/etcd/ca.crt \
  --cert=/etc/kubernetes/pki/etcd/server.crt \
  --key=/etc/kubernetes/pki/etcd/server.key \
  defrag

# Compact etcd history
sudo ETCDCTL_API=3 etcdctl \
  --endpoints=https://127.0.0.1:2379 \
  --cacert=/etc/kubernetes/pki/etcd/ca.crt \
  --cert=/etc/kubernetes/pki/etcd/server.crt \
  --key=/etc/kubernetes/pki/etcd/server.key \
  compact $(sudo ETCDCTL_API=3 etcdctl \
    --endpoints=https://127.0.0.1:2379 \
    --cacert=/etc/kubernetes/pki/etcd/ca.crt \
    --cert=/etc/kubernetes/pki/etcd/server.crt \
    --key=/etc/kubernetes/pki/etcd/server.key \
    endpoint status --write-out="json" | jq -r '.[0].Status.header.revision')
```

## Debugging Tools

### Install Debugging Tools

```bash
# Debug container in pod
kubectl debug <pod-name> -n <namespace> -it --image=busybox:1.28

# Debug node
kubectl debug node/<node-name> -it --image=ubuntu

# Run network debug pod
kubectl run netdebug --image=nicolaka/netshoot -it --rm -- /bin/bash
```

### Useful Debug Commands in Pods

```bash
# DNS resolution
nslookup kubernetes.default
dig kubernetes.default.svc.cluster.local

# Network connectivity
ping <ip-address>
telnet <host> <port>
curl http://<service-name>

# Check network interfaces
ip addr show
ip route show

# Check processes
ps aux
top

# Check files
ls -la
cat /etc/resolv.conf
```

## Getting Help

### Collect Debug Information

```bash
# Create debug info bundle
mkdir -p ~/k8s-debug

# Node information
kubectl get nodes -o wide > ~/k8s-debug/nodes.txt
kubectl describe nodes > ~/k8s-debug/nodes-describe.txt

# Pod information
kubectl get pods -A -o wide > ~/k8s-debug/pods.txt
kubectl describe pods -A > ~/k8s-debug/pods-describe.txt

# Events
kubectl get events -A --sort-by='.lastTimestamp' > ~/k8s-debug/events.txt

# Logs from system pods
for pod in $(kubectl get pods -n kube-system -o name); do
  kubectl logs -n kube-system $pod > ~/k8s-debug/$(basename $pod).log 2>&1
done

# Cluster info
kubectl cluster-info dump > ~/k8s-debug/cluster-info-dump.txt

# Create tarball
tar -czf k8s-debug-$(date +%Y%m%d-%H%M%S).tar.gz -C ~ k8s-debug/
```

### Community Resources

- [Kubernetes Slack](https://kubernetes.slack.com/)
- [Kubernetes Forum](https://discuss.kubernetes.io/)
- [Stack Overflow](https://stackoverflow.com/questions/tagged/kubernetes)
- [Kubernetes GitHub Issues](https://github.com/kubernetes/kubernetes/issues)

## Prevention

### Regular Maintenance Tasks

```bash
# Check cluster health weekly
kubectl get nodes
kubectl get pods -A
kubectl top nodes
kubectl get events -A --sort-by='.lastTimestamp' | head -50

# Update certificates before expiration
sudo kubeadm certs check-expiration

# Backup etcd regularly
# See backup scripts in scripts/ directory

# Monitor logs for errors
kubectl get events -A | grep -i error
kubectl get pods -A | grep -v Running

# Clean up old resources
kubectl get pods -A | grep Completed
kubectl get pods -A | grep Error
```

### Monitoring Setup

Consider implementing:
- Prometheus + Grafana for metrics
- EFK/ELK stack for centralized logging
- Alertmanager for proactive alerts
- Uptime monitoring for critical services

## Related Documentation

- [Prerequisites](01-prerequisites.md)
- [Load Balancer Setup](02-load-balancer-setup.md)
- [Kubernetes Installation](03-kubernetes-installation.md)
- [Add-ons Installation](04-addons-installation.md)
- [Security Best Practices](06-security.md)
