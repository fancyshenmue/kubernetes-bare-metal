# Security Best Practices

Security hardening guide for Kubernetes bare metal clusters.

## Overview

This guide covers essential security practices for production Kubernetes deployments.

## Authentication and Authorization

### RBAC (Role-Based Access Control)

RBAC is enabled by default in Kubernetes 1.6+. Follow the principle of least privilege.

**Create a read-only user:**

```bash
# Create service account
kubectl create serviceaccount readonly-user -n default

# Create role with read-only permissions
kubectl create role readonly --verb=get,list,watch --resource=pods,services,deployments -n default

# Bind role to service account
kubectl create rolebinding readonly-binding --role=readonly --serviceaccount=default:readonly-user -n default

# Get token
kubectl create token readonly-user -n default
```

**Audit cluster role bindings:**

```bash
# List all cluster role bindings
kubectl get clusterrolebindings

# Check bindings for cluster-admin role
kubectl get clusterrolebindings -o json | jq '.items[] | select(.roleRef.name=="cluster-admin") | {name:.metadata.name, subjects:.subjects}'
```

### Disable Anonymous Auth

```bash
# Check if anonymous auth is enabled
kubectl get configmap kube-apiserver -n kube-system -o yaml | grep anonymous-auth

# To disable, add to kubeadm config before init:
# apiServer:
#   extraArgs:
#     anonymous-auth: "false"
```

### Enable Audit Logging

Create audit policy:

```bash
sudo mkdir -p /etc/kubernetes/audit

cat << EOF | sudo tee /etc/kubernetes/audit/policy.yaml
apiVersion: audit.k8s.io/v1
kind: Policy
rules:
  # Don't log requests to the following
  - level: None
    nonResourceURLs:
      - "/healthz*"
      - "/logs"
      - "/metrics"
      - "/swagger*"
      - "/version"

  # Limit level for authentication
  - level: Metadata
    stages:
      - "RequestReceived"
    verbs:
      - "create"
      - "update"
      - "patch"
      - "delete"
    resources:
      - group: ""
        resources:
          - "secrets"
          - "configmaps"

  # Log all other requests
  - level: RequestResponse
    stages:
      - "RequestReceived"
EOF

# Add to kubeadm config:
# apiServer:
#   extraArgs:
#     audit-policy-file: /etc/kubernetes/audit/policy.yaml
#     audit-log-path: /var/log/kubernetes/audit.log
#     audit-log-maxage: "30"
#     audit-log-maxbackup: "10"
#     audit-log-maxsize: "100"
#   extraVolumes:
#     - name: audit-policy
#       hostPath: /etc/kubernetes/audit
#       mountPath: /etc/kubernetes/audit
#       readOnly: true
#       pathType: DirectoryOrCreate
```

## Network Security

### Network Policies

Implement network policies to restrict pod-to-pod communication.

**Deny all ingress traffic by default:**

```bash
kubectl apply -f - << EOF
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: default-deny-ingress
  namespace: default
spec:
  podSelector: {}
  policyTypes:
  - Ingress
EOF
```

**Allow specific traffic:**

```bash
kubectl apply -f - << EOF
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: allow-from-frontend
  namespace: backend
spec:
  podSelector:
    matchLabels:
      app: api
  policyTypes:
  - Ingress
  ingress:
  - from:
    - namespaceSelector:
        matchLabels:
          name: frontend
      podSelector:
        matchLabels:
          app: web
    ports:
    - protocol: TCP
      port: 8080
EOF
```

### Calico Network Policies

Calico provides additional network policy features:

```bash
# Install calicoctl
kubectl apply -f https://raw.githubusercontent.com/projectcalico/calico/v3.28.0/manifests/calicoctl.yaml

# Create global network policy
kubectl apply -f - << EOF
apiVersion: projectcalico.org/v3
kind: GlobalNetworkPolicy
metadata:
  name: deny-egress-external
spec:
  order: 100
  selector: has(block-external)
  types:
  - Egress
  egress:
  # Allow DNS
  - action: Allow
    protocol: UDP
    destination:
      ports:
      - 53
  # Deny all other external traffic
  - action: Deny
    destination:
      notNets:
      - 10.0.0.0/8
      - 172.16.0.0/12
      - 192.168.0.0/16
EOF
```

### Encryption in Transit

**Enable encryption between nodes (IPsec):**

```bash
kubectl apply -f https://raw.githubusercontent.com/projectcalico/calico/v3.28.0/manifests/ipsec.yaml
```

## Pod Security

### Pod Security Standards

Enable Pod Security Standards:

```bash
# Set to baseline for existing namespace
kubectl label namespace default pod-security.kubernetes.io/enforce=baseline

# Set to restricted for new applications
kubectl label namespace production pod-security.kubernetes.io/enforce=restricted

# Audit mode (logs violations without blocking)
kubectl label namespace default pod-security.kubernetes.io/audit=restricted
kubectl label namespace default pod-security.kubernetes.io/warn=restricted
```

### Security Contexts

Always define security contexts:

```yaml
apiVersion: v1
kind: Pod
metadata:
  name: security-context-demo
spec:
  securityContext:
    runAsNonRoot: true
    runAsUser: 1000
    fsGroup: 2000
    seccompProfile:
      type: RuntimeDefault
  containers:
  - name: app
    image: myapp:latest
    securityContext:
      allowPrivilegeEscalation: false
      readOnlyRootFilesystem: true
      capabilities:
        drop:
        - ALL
    volumeMounts:
    - name: tmp
      mountPath: /tmp
  volumes:
  - name: tmp
    emptyDir: {}
```

### Image Security

**Use private registries:**

```bash
# Create image pull secret
kubectl create secret docker-registry regcred \
  --docker-server=myregistry.com \
  --docker-username=user \
  --docker-password=password \
  --docker-email=email@example.com

# Use in pod spec:
# imagePullSecrets:
# - name: regcred
```

**Scan images for vulnerabilities:**

```bash
# Use trivy for image scanning
trivy image myapp:latest

# Integrate into CI/CD pipeline
```

**Use image digests:**

```yaml
# Instead of:
# image: nginx:1.21
# Use:
image: nginx@sha256:abc123...
```

## Secrets Management

### Encrypt Secrets at Rest

```bash
# Create encryption config
sudo mkdir -p /etc/kubernetes/enc

sudo tee /etc/kubernetes/enc/encryption-config.yaml > /dev/null << EOF
apiVersion: apiserver.config.k8s.io/v1
kind: EncryptionConfiguration
resources:
  - resources:
      - secrets
    providers:
      - aescbc:
          keys:
            - name: key1
              secret: $(head -c 32 /dev/urandom | base64)
      - identity: {}
EOF

# Add to kubeadm config:
# apiServer:
#   extraArgs:
#     encryption-provider-config: /etc/kubernetes/enc/encryption-config.yaml
#   extraVolumes:
#     - name: encryption-config
#       hostPath: /etc/kubernetes/enc
#       mountPath: /etc/kubernetes/enc
#       readOnly: true
```

### External Secrets Management

Consider using:
- **HashiCorp Vault**
- **AWS Secrets Manager** (with External Secrets Operator)
- **Sealed Secrets**

```bash
# Install Sealed Secrets
kubectl apply -f https://github.com/bitnami-labs/sealed-secrets/releases/download/v0.24.0/controller.yaml

# Install kubeseal CLI
wget https://github.com/bitnami-labs/sealed-secrets/releases/download/v0.24.0/kubeseal-linux-amd64
sudo install -m 755 kubeseal-linux-amd64 /usr/local/bin/kubeseal

# Create sealed secret
kubectl create secret generic mysecret --from-literal=password=mypassword --dry-run=client -o yaml | \
  kubeseal -o yaml > mysealedsecret.yaml

kubectl apply -f mysealedsecret.yaml
```

## Cluster Hardening

### Disable Unnecessary Services

```bash
# Check for services using hostNetwork
kubectl get pods -A -o json | jq '.items[] | select(.spec.hostNetwork==true) | {name:.metadata.name, namespace:.metadata.namespace}'

# Minimize privileged containers
kubectl get pods -A -o json | jq '.items[] | select(.spec.containers[].securityContext.privileged==true) | {name:.metadata.name, namespace:.metadata.namespace}'
```

### Limit Node Access

```bash
# Configure SSH on nodes
# Edit /etc/ssh/sshd_config:
# PermitRootLogin no
# PasswordAuthentication no
# PubkeyAuthentication yes

sudo systemctl restart sshd
```

### Regular Updates

```bash
# Check current Kubernetes version
kubectl version

# Plan upgrade
sudo kubeadm upgrade plan

# Upgrade cluster (one node at a time)
sudo kubeadm upgrade apply v1.31.x

# Upgrade kubelet
sudo apt-mark unhold kubelet kubectl
sudo apt update
sudo apt install -y kubelet=1.31.x-00 kubectl=1.31.x-00
sudo apt-mark hold kubelet kubectl
sudo systemctl restart kubelet
```

## Monitoring and Alerting

### Enable Falco for Runtime Security

```bash
# Install Falco
helm repo add falcosecurity https://falcosecurity.github.io/charts
helm install falco falcosecurity/falco --namespace falco --create-namespace

# View Falco alerts
kubectl logs -n falco -l app.kubernetes.io/name=falco -f
```

### Monitor API Server Logs

```bash
# View API server audit logs
sudo tail -f /var/log/kubernetes/audit.log

# Search for failed authentication
sudo grep -i "Forbidden" /var/log/kubernetes/audit.log
```

## Backup and Disaster Recovery

### Backup etcd

```bash
#!/bin/bash
# backup-etcd.sh

BACKUP_DIR="/backup/etcd"
mkdir -p $BACKUP_DIR

sudo ETCDCTL_API=3 etcdctl snapshot save \
  --endpoints=https://127.0.0.1:2379 \
  --cacert=/etc/kubernetes/pki/etcd/ca.crt \
  --cert=/etc/kubernetes/pki/etcd/server.crt \
  --key=/etc/kubernetes/pki/etcd/server.key \
  ${BACKUP_DIR}/snapshot-$(date +%Y%m%d-%H%M%S).db

# Keep only last 7 days
find ${BACKUP_DIR} -name "snapshot-*.db" -mtime +7 -delete
```

### Backup Kubernetes Resources

```bash
# Install Velero
wget https://github.com/vmware-tanzu/velero/releases/download/v1.12.0/velero-v1.12.0-linux-amd64.tar.gz
tar -xvf velero-v1.12.0-linux-amd64.tar.gz
sudo mv velero-v1.12.0-linux-amd64/velero /usr/local/bin/

# Configure backup location (example with NFS)
velero install \
  --provider aws \
  --bucket kubernetes-backups \
  --backup-location-config region=minio,s3ForcePathStyle="true",s3Url=http://minio.default:9000

# Create backup
velero backup create my-backup --include-namespaces=default,production

# Schedule regular backups
velero schedule create daily-backup --schedule="0 2 * * *"
```

## Compliance and Auditing

### Run CIS Benchmark

```bash
# Install kube-bench
wget https://github.com/aquasecurity/kube-bench/releases/download/v0.7.0/kube-bench_0.7.0_linux_amd64.tar.gz
tar -xvf kube-bench_0.7.0_linux_amd64.tar.gz
sudo mv kube-bench /usr/local/bin/

# Run benchmark
kube-bench run --targets master,node,etcd,policies

# Address findings
```

### Scan for Security Issues

```bash
# Install Kubescape
curl -s https://raw.githubusercontent.com/kubescape/kubescape/master/install.sh | /bin/bash

# Scan cluster
kubescape scan --enable-host-scan --verbose

# Scan specific namespace
kubescape scan namespace production
```

## Security Checklist

- [ ] RBAC enabled and properly configured
- [ ] Network policies implemented
- [ ] Pod security standards enforced
- [ ] Secrets encrypted at rest
- [ ] Regular security updates applied
- [ ] Audit logging enabled
- [ ] Runtime security monitoring (Falco)
- [ ] Image scanning in CI/CD
- [ ] Regular backups configured
- [ ] Certificate management automated
- [ ] API server properly secured
- [ ] etcd access restricted
- [ ] Node access hardened
- [ ] Ingress/egress rules defined
- [ ] Security scanning automated (kube-bench, Kubescape)

## Additional Resources

- [Kubernetes Security Documentation](https://kubernetes.io/docs/concepts/security/)
- [CIS Kubernetes Benchmark](https://www.cisecurity.org/benchmark/kubernetes)
- [NIST Application Container Security Guide](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-190.pdf)
- [Kubernetes Security Best Practices](https://kubernetes.io/docs/tasks/administer-cluster/securing-a-cluster/)

## Related Documentation

- [Prerequisites](01-prerequisites.md)
- [Kubernetes Installation](03-kubernetes-installation.md)
- [Troubleshooting](05-troubleshooting.md)
