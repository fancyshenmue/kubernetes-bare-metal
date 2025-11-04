# Kubernetes Add-ons Installation

This guide covers the installation of essential Kubernetes add-ons for a production-ready cluster.

## Overview

Add-ons to be installed:
1. **Metrics Server** - Resource metrics for nodes and pods
2. **Kubernetes Dashboard** - Web-based UI for cluster management
3. **NGINX Ingress Controller** - HTTP/HTTPS ingress management
4. **MetalLB** - Load balancer for bare metal clusters

## Install Metrics Server

Metrics Server collects resource metrics from Kubelets and exposes them via Metrics API.

```bash
# Install Metrics Server
kubectl apply -f https://github.com/kubernetes-sigs/metrics-server/releases/download/v0.7.1/components.yaml

# For bare metal clusters with self-signed certificates, patch the deployment
kubectl patch deployment metrics-server -n kube-system --type='json' \
  -p='[{"op": "add", "path": "/spec/template/spec/containers/0/args/-", "value": "--kubelet-insecure-tls"}]'

# Wait for metrics-server to be ready
kubectl wait --for=condition=available --timeout=300s deployment/metrics-server -n kube-system

# Verify Metrics Server is running
kubectl get deployment metrics-server -n kube-system
kubectl get pods -n kube-system -l k8s-app=metrics-server

# Test metrics (may take a minute to populate)
kubectl top nodes
kubectl top pods -A
```

## Install Kubernetes Dashboard

Kubernetes Dashboard provides a web-based UI for cluster management.

### Deploy Dashboard

```bash
# Install Kubernetes Dashboard v3.0
kubectl apply -f https://raw.githubusercontent.com/kubernetes/dashboard/v3.0.0/charts/kubernetes-dashboard.yaml

# Wait for dashboard pods to be ready
kubectl wait --for=condition=ready pod -l k8s-app=kubernetes-dashboard -n kubernetes-dashboard --timeout=300s

# Verify deployment
kubectl get pods -n kubernetes-dashboard
kubectl get svc -n kubernetes-dashboard
```

### Create Admin Service Account

```bash
# Create service account
cat << EOF | kubectl apply -f -
apiVersion: v1
kind: ServiceAccount
metadata:
  name: admin-user
  namespace: kubernetes-dashboard
EOF

# Create cluster role binding
cat << EOF | kubectl apply -f -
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

# Create token secret
cat << EOF | kubectl apply -f -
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

### Get Dashboard Access Token

```bash
# Get the token
kubectl get secret admin-user-token -n kubernetes-dashboard -o jsonpath='{.data.token}' | base64 -d
echo

# Save this token for logging into the dashboard
```

### Access Dashboard

**Option 1: kubectl proxy (Recommended for testing)**

```bash
# Start kubectl proxy
kubectl proxy

# Access dashboard at:
# http://localhost:8001/api/v1/namespaces/kubernetes-dashboard/services/https:kubernetes-dashboard:/proxy/
```

**Option 2: NodePort (for remote access)**

```bash
# Expose dashboard via NodePort
kubectl patch svc kubernetes-dashboard -n kubernetes-dashboard -p '{"spec": {"type": "NodePort"}}'

# Get the NodePort
kubectl get svc kubernetes-dashboard -n kubernetes-dashboard

# Access dashboard at:
# https://<any-node-ip>:<node-port>
```

**Option 3: Ingress (recommended for production)**

See the Ingress section below for exposing the dashboard via Ingress.

## Install NGINX Ingress Controller

NGINX Ingress Controller manages external access to services via HTTP/HTTPS.

### Deploy NGINX Ingress

```bash
# Install NGINX Ingress Controller
kubectl apply -f https://raw.githubusercontent.com/kubernetes/ingress-nginx/controller-v1.11.1/deploy/static/provider/baremetal/deploy.yaml

# Wait for ingress controller to be ready
kubectl wait --namespace ingress-nginx \
  --for=condition=ready pod \
  --selector=app.kubernetes.io/component=controller \
  --timeout=300s

# Verify deployment
kubectl get pods -n ingress-nginx
kubectl get svc -n ingress-nginx
```

### Configure NodePort for Ingress

By default, the ingress controller uses NodePorts. We need to ensure it uses standard HTTP/HTTPS ports.

```bash
# Patch service to use specific NodePorts (80 and 443)
# Note: On some systems, ports below 30000 require additional configuration

# Create a new service configuration
cat << EOF | kubectl apply -f -
apiVersion: v1
kind: Service
metadata:
  name: ingress-nginx-controller
  namespace: ingress-nginx
spec:
  type: NodePort
  ports:
  - name: http
    port: 80
    protocol: TCP
    targetPort: http
    nodePort: 30080
  - name: https
    port: 443
    protocol: TCP
    targetPort: https
    nodePort: 30443
  selector:
    app.kubernetes.io/component: controller
    app.kubernetes.io/instance: ingress-nginx
    app.kubernetes.io/name: ingress-nginx
EOF

# Verify service
kubectl get svc ingress-nginx-controller -n ingress-nginx
```

**Note**: HAProxy is configured to forward traffic to worker nodes on ports 80 and 443. Update the configuration if using different NodePorts.

### Test Ingress with Sample Application

```bash
# Deploy test application
cat << EOF | kubectl apply -f -
apiVersion: apps/v1
kind: Deployment
metadata:
  name: hello-world
  labels:
    app: hello-world
spec:
  replicas: 3
  selector:
    matchLabels:
      app: hello-world
  template:
    metadata:
      labels:
        app: hello-world
    spec:
      containers:
      - name: hello-world
        image: gcr.io/google-samples/hello-app:1.0
        ports:
        - containerPort: 8080
---
apiVersion: v1
kind: Service
metadata:
  name: hello-world
spec:
  selector:
    app: hello-world
  ports:
  - port: 80
    targetPort: 8080
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: hello-world
  annotations:
    nginx.ingress.kubernetes.io/rewrite-target: /
spec:
  ingressClassName: nginx
  rules:
  - host: hello.example.com
    http:
      paths:
      - path: /
        pathType: Prefix
        backend:
          service:
            name: hello-world
            port:
              number: 80
EOF

# Wait for deployment to be ready
kubectl wait --for=condition=available --timeout=300s deployment/hello-world

# Verify ingress
kubectl get ingress hello-world

# Test access (from a machine with hello.example.com pointing to ingress VIP)
# curl -H "Host: hello.example.com" http://10.10.10.101
```

## Install MetalLB Load Balancer

MetalLB provides LoadBalancer service type support for bare metal clusters.

### Deploy MetalLB

```bash
# Install MetalLB
kubectl apply -f https://raw.githubusercontent.com/metallb/metallb/v0.14.5/config/manifests/metallb-native.yaml

# Wait for MetalLB pods to be ready
kubectl wait --namespace metallb-system \
  --for=condition=ready pod \
  --selector=app=metallb \
  --timeout=300s

# Verify deployment
kubectl get pods -n metallb-system
```

### Configure IP Address Pool

```bash
# Create IP address pool for LoadBalancer services
cat << EOF | kubectl apply -f -
apiVersion: metallb.io/v1beta1
kind: IPAddressPool
metadata:
  name: default-pool
  namespace: metallb-system
spec:
  addresses:
  - 10.10.10.200-10.10.10.250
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

# Verify configuration
kubectl get ipaddresspool -n metallb-system
kubectl get l2advertisement -n metallb-system
```

### Test MetalLB with Sample Service

```bash
# Create test deployment and LoadBalancer service
cat << EOF | kubectl apply -f -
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

# Wait for deployment to be ready
kubectl wait --for=condition=available --timeout=300s deployment/nginx-test

# Check service - should have EXTERNAL-IP assigned
kubectl get svc nginx-test

# Test access (use the EXTERNAL-IP from above)
# curl http://<EXTERNAL-IP>

# Clean up test deployment
kubectl delete deployment nginx-test
kubectl delete service nginx-test
```

## Verification

### Check All Add-ons

```bash
# List all pods in kube-system namespace
kubectl get pods -n kube-system

# List all pods in add-on namespaces
kubectl get pods -n kubernetes-dashboard
kubectl get pods -n ingress-nginx
kubectl get pods -n metallb-system
kubectl get pods -n calico-system

# Check all services
kubectl get svc -A
```

### Test Metrics

```bash
# Get node metrics
kubectl top nodes

# Get pod metrics
kubectl top pods -A

# Get specific namespace metrics
kubectl top pods -n kube-system
```

### Test Dashboard Access

1. Start kubectl proxy:
   ```bash
   kubectl proxy
   ```

2. Open browser to:
   ```
   http://localhost:8001/api/v1/namespaces/kubernetes-dashboard/services/https:kubernetes-dashboard:/proxy/
   ```

3. Use the token obtained earlier to log in

### Test Ingress

```bash
# List all ingress resources
kubectl get ingress -A

# Describe ingress for details
kubectl describe ingress hello-world

# Test with curl (replace with your domain)
curl -H "Host: hello.example.com" http://10.10.10.101
```

### Test MetalLB

```bash
# Create a test service
kubectl create deployment nginx --image=nginx
kubectl expose deployment nginx --port=80 --type=LoadBalancer

# Check if EXTERNAL-IP is assigned
kubectl get svc nginx

# Test access
curl http://<EXTERNAL-IP>

# Clean up
kubectl delete svc nginx
kubectl delete deployment nginx
```

## Expose Dashboard via Ingress (Recommended)

Create an Ingress resource for the Dashboard:

```bash
cat << EOF | kubectl apply -f -
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: kubernetes-dashboard
  namespace: kubernetes-dashboard
  annotations:
    nginx.ingress.kubernetes.io/backend-protocol: "HTTPS"
    nginx.ingress.kubernetes.io/ssl-redirect: "true"
spec:
  ingressClassName: nginx
  rules:
  - host: dashboard.k8s.local
    http:
      paths:
      - path: /
        pathType: Prefix
        backend:
          service:
            name: kubernetes-dashboard
            port:
              number: 443
EOF

# Access dashboard at: https://dashboard.k8s.local
# (Add dashboard.k8s.local to your /etc/hosts pointing to 10.10.10.101)
```

## Monitoring and Logging

### View Add-on Logs

```bash
# Metrics Server logs
kubectl logs -n kube-system -l k8s-app=metrics-server

# Dashboard logs
kubectl logs -n kubernetes-dashboard -l k8s-app=kubernetes-dashboard

# Ingress Controller logs
kubectl logs -n ingress-nginx -l app.kubernetes.io/component=controller

# MetalLB logs
kubectl logs -n metallb-system -l app=metallb
```

## Troubleshooting

### Metrics Server Issues

```bash
# Check if metrics-server is running
kubectl get deployment metrics-server -n kube-system

# Check logs for errors
kubectl logs -n kube-system -l k8s-app=metrics-server

# Verify kubelet metrics endpoint
kubectl get --raw /apis/metrics.k8s.io/v1beta1/nodes
```

### Dashboard Not Accessible

```bash
# Check dashboard pods
kubectl get pods -n kubernetes-dashboard

# Check dashboard logs
kubectl logs -n kubernetes-dashboard -l k8s-app=kubernetes-dashboard

# Verify service
kubectl get svc -n kubernetes-dashboard
```

### Ingress Not Working

```bash
# Check ingress controller pods
kubectl get pods -n ingress-nginx

# Check ingress controller logs
kubectl logs -n ingress-nginx -l app.kubernetes.io/component=controller

# Verify ingress resources
kubectl get ingress -A
kubectl describe ingress <ingress-name>
```

### MetalLB Not Assigning IPs

```bash
# Check MetalLB pods
kubectl get pods -n metallb-system

# Check MetalLB speaker logs
kubectl logs -n metallb-system -l component=speaker

# Check MetalLB controller logs
kubectl logs -n metallb-system -l component=controller

# Verify IP pool configuration
kubectl get ipaddresspool -n metallb-system -o yaml
```

## Next Steps

Your cluster is now fully configured with all essential add-ons. You can now:

1. Deploy your applications
2. Configure monitoring with Prometheus/Grafana
3. Set up centralized logging (EFK/ELK stack)
4. Implement backup solutions (Velero)
5. Configure GitOps workflows (ArgoCD/Flux)

See also:
- [Troubleshooting Guide](05-troubleshooting.md) - Common issues and solutions
- [Security Best Practices](06-security.md) - Hardening your cluster
