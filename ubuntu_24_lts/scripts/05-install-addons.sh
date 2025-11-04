#!/bin/bash
#
# Install Kubernetes add-ons
# Run this on a machine with kubectl configured
#

set -e

# Load configuration
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/config.sh"

log_info "Installing Kubernetes add-ons..."

# ============================================================================
# VERIFY CLUSTER IS READY
# ============================================================================

log_info "Verifying cluster is ready..."

if ! kubectl cluster-info &>/dev/null; then
    log_error "Cannot connect to cluster. Make sure kubectl is configured."
    exit 1
fi

# Check all nodes are Ready
NOTREADY_NODES=$(kubectl get nodes | grep -v Ready | grep -v NAME | wc -l)
if [ $NOTREADY_NODES -gt 0 ]; then
    log_warning "Some nodes are not Ready yet. Continuing anyway..."
    kubectl get nodes
fi

log_success "Cluster is accessible"

# ============================================================================
# INSTALL METRICS SERVER
# ============================================================================

log_info "Installing Metrics Server..."

kubectl apply -f https://github.com/kubernetes-sigs/metrics-server/releases/download/${METRICS_SERVER_VERSION}/components.yaml

# Patch for bare metal (allow insecure TLS)
kubectl patch deployment metrics-server -n kube-system --type='json' \
  -p='[{"op": "add", "path": "/spec/template/spec/containers/0/args/-", "value": "--kubelet-insecure-tls"}]'

log_info "Waiting for Metrics Server to be ready..."
kubectl wait --for=condition=available --timeout=300s deployment/metrics-server -n kube-system || {
    log_warning "Metrics Server deployment timeout. Continuing anyway..."
}

log_success "Metrics Server installed"

# ============================================================================
# INSTALL KUBERNETES DASHBOARD
# ============================================================================

log_info "Installing Kubernetes Dashboard..."

kubectl apply -f https://raw.githubusercontent.com/kubernetes/dashboard/${DASHBOARD_VERSION}/charts/kubernetes-dashboard.yaml

log_info "Waiting for Dashboard to be ready..."
kubectl wait --for=condition=ready pod -l k8s-app=kubernetes-dashboard -n kubernetes-dashboard --timeout=300s || {
    log_warning "Dashboard pod timeout. Continuing anyway..."
}

# Create admin service account
log_info "Creating Dashboard admin user..."

kubectl apply -f - <<EOF
apiVersion: v1
kind: ServiceAccount
metadata:
  name: admin-user
  namespace: kubernetes-dashboard
---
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
---
apiVersion: v1
kind: Secret
metadata:
  name: admin-user-token
  namespace: kubernetes-dashboard
  annotations:
    kubernetes.io/service-account.name: admin-user
type: kubernetes.io/service-account-token
EOF

log_success "Kubernetes Dashboard installed"

# ============================================================================
# INSTALL NGINX INGRESS CONTROLLER
# ============================================================================

log_info "Installing NGINX Ingress Controller..."

kubectl apply -f https://raw.githubusercontent.com/kubernetes/ingress-nginx/${INGRESS_NGINX_VERSION}/deploy/static/provider/baremetal/deploy.yaml

log_info "Waiting for Ingress Controller to be ready..."
kubectl wait --namespace ingress-nginx \
  --for=condition=ready pod \
  --selector=app.kubernetes.io/component=controller \
  --timeout=300s || {
    log_warning "Ingress Controller pod timeout. Continuing anyway..."
}

log_success "NGINX Ingress Controller installed"

# ============================================================================
# INSTALL METALLB
# ============================================================================

log_info "Installing MetalLB..."

kubectl apply -f https://raw.githubusercontent.com/metallb/metallb/${METALLB_VERSION}/config/manifests/metallb-native.yaml

log_info "Waiting for MetalLB to be ready..."
kubectl wait --namespace metallb-system \
  --for=condition=ready pod \
  --selector=app=metallb \
  --timeout=300s || {
    log_warning "MetalLB pods timeout. Continuing anyway..."
}

# Configure IP address pool
log_info "Configuring MetalLB IP address pool..."

kubectl apply -f - <<EOF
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

log_success "MetalLB installed and configured"

# ============================================================================
# WAIT FOR ALL PODS TO BE READY
# ============================================================================

log_info "Waiting for all system pods to be ready..."
sleep 10

# ============================================================================
# GET DASHBOARD TOKEN
# ============================================================================

log_info "Retrieving Dashboard access token..."
sleep 5

DASHBOARD_TOKEN=$(kubectl get secret admin-user-token -n kubernetes-dashboard -o jsonpath='{.data.token}' 2>/dev/null | base64 -d)

if [ -z "$DASHBOARD_TOKEN" ]; then
    log_warning "Could not retrieve Dashboard token automatically. Generate it manually with:"
    echo "kubectl get secret admin-user-token -n kubernetes-dashboard -o jsonpath='{.data.token}' | base64 -d"
else
    echo "$DASHBOARD_TOKEN" > ${TEMP_DIR}/dashboard-token.txt
fi

# ============================================================================
# VERIFY INSTALLATIONS
# ============================================================================

log_info "Verifying add-on installations..."

echo ""
echo "Metrics Server:"
kubectl get deployment metrics-server -n kube-system

echo ""
echo "Kubernetes Dashboard:"
kubectl get pods -n kubernetes-dashboard

echo ""
echo "NGINX Ingress Controller:"
kubectl get pods -n ingress-nginx

echo ""
echo "MetalLB:"
kubectl get pods -n metallb-system

# ============================================================================
# DISPLAY SUMMARY
# ============================================================================

log_success "All add-ons installed successfully!"

cat << EOF

===========================================================================
Add-ons Installation Summary:
===========================================================================

✓ Metrics Server        - Resource metrics for nodes and pods
✓ Kubernetes Dashboard  - Web-based cluster management UI
✓ NGINX Ingress         - HTTP/HTTPS ingress controller
✓ MetalLB               - LoadBalancer service support

===========================================================================
Access Information:
===========================================================================

Kubernetes Dashboard:
  To access the dashboard, run:
    kubectl proxy

  Then open in browser:
    http://localhost:8001/api/v1/namespaces/kubernetes-dashboard/services/https:kubernetes-dashboard:/proxy/

  Login Token:
$(if [ -f ${TEMP_DIR}/dashboard-token.txt ]; then cat ${TEMP_DIR}/dashboard-token.txt; else echo "    Run: kubectl get secret admin-user-token -n kubernetes-dashboard -o jsonpath='{.data.token}' | base64 -d"; fi)

HAProxy Statistics:
  http://${HAPROXY_1_IP}:${HAPROXY_STATS_PORT}/stats
  http://${HAPROXY_2_IP}:${HAPROXY_STATS_PORT}/stats
  Username: ${HAPROXY_STATS_USER}
  Password: ${HAPROXY_STATS_PASS}

===========================================================================
Testing Add-ons:
===========================================================================

Test Metrics Server:
  kubectl top nodes
  kubectl top pods -A

Test MetalLB:
  kubectl create deployment nginx --image=nginx
  kubectl expose deployment nginx --port=80 --type=LoadBalancer
  kubectl get svc nginx  # Check EXTERNAL-IP is assigned

Test Ingress:
  Create an Ingress resource pointing to your service
  Access via: http://${INGRESS_VIP}

===========================================================================
Next Steps:
===========================================================================

1. Test all add-ons with the commands above
2. Deploy your applications
3. Configure monitoring (Prometheus/Grafana)
4. Set up backup solution (Velero)
5. Implement GitOps (ArgoCD/Flux)

For troubleshooting, see: docs/05-troubleshooting.md
For security best practices, see: docs/06-security.md

===========================================================================

EOF

# Save summary to file
cat > ${TEMP_DIR}/addons-summary.txt << SUMMARY
Kubernetes Add-ons Installation Summary
========================================

Installed on: $(date)

Add-ons:
- Metrics Server ${METRICS_SERVER_VERSION}
- Kubernetes Dashboard ${DASHBOARD_VERSION}
- NGINX Ingress Controller ${INGRESS_NGINX_VERSION}
- MetalLB ${METALLB_VERSION}

Dashboard Token:
$(cat ${TEMP_DIR}/dashboard-token.txt 2>/dev/null || echo "Not available")

MetalLB IP Range: ${METALLB_IP_RANGE}
SUMMARY

log_info "Installation summary saved to: ${TEMP_DIR}/addons-summary.txt"
