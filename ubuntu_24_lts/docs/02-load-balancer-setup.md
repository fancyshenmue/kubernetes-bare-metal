# Load Balancer Setup (HAProxy + Keepalived)

This guide covers the installation and configuration of HAProxy and Keepalived for high availability.

## Overview

The load balancer setup provides:
- **HAProxy**: Load balancing for Kubernetes API and Ingress traffic
- **Keepalived**: Virtual IP management with automatic failover
- **High Availability**: Active-passive configuration with health checks

## Architecture

```
                    Virtual IPs (Keepalived)
                    - 10.10.10.100 (API)
                    - 10.10.10.101 (Ingress)
                            │
            ┌───────────────┴───────────────┐
            │                               │
       HAProxy-001                     HAProxy-002
       (MASTER)                        (BACKUP)
       Priority: 100                   Priority: 90
            │                               │
            └───────────────┬───────────────┘
                            │
                   Backend Servers
```

## Install HAProxy

Run on both `haproxy-001` and `haproxy-002`:

```bash
# Update package index
sudo apt update

# Install HAProxy
sudo apt install -y haproxy

# Verify installation
haproxy -v
```

## Configure HAProxy

Run on both load balancer nodes:

```bash
# Backup original configuration
sudo cp /etc/haproxy/haproxy.cfg /etc/haproxy/haproxy.cfg.backup

# Create new HAProxy configuration
sudo tee /etc/haproxy/haproxy.cfg > /dev/null << 'EOF'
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

#---------------------------------------------------------------------
# Kubernetes API Server Frontend & Backend
#---------------------------------------------------------------------
frontend k8s_api_frontend
    bind 10.10.10.100:6443
    mode tcp
    option tcplog
    default_backend k8s_api_backend

backend k8s_api_backend
    mode tcp
    balance roundrobin
    option tcp-check
    # Control plane nodes
    server control01 10.10.10.13:6443 check fall 3 rise 2
    server control02 10.10.10.14:6443 check fall 3 rise 2
    server control03 10.10.10.15:6443 check fall 3 rise 2

#---------------------------------------------------------------------
# Kubernetes Ingress HTTP Frontend & Backend
#---------------------------------------------------------------------
frontend k8s_ingress_http_frontend
    bind 10.10.10.101:80
    mode tcp
    option tcplog
    default_backend k8s_ingress_http_backend

backend k8s_ingress_http_backend
    mode tcp
    balance roundrobin
    option tcp-check
    # Worker nodes
    server worker01 10.10.10.16:80 check fall 3 rise 2
    server worker02 10.10.10.17:80 check fall 3 rise 2
    server worker03 10.10.10.18:80 check fall 3 rise 2

#---------------------------------------------------------------------
# Kubernetes Ingress HTTPS Frontend & Backend
#---------------------------------------------------------------------
frontend k8s_ingress_https_frontend
    bind 10.10.10.101:443
    mode tcp
    option tcplog
    default_backend k8s_ingress_https_backend

backend k8s_ingress_https_backend
    mode tcp
    balance roundrobin
    option tcp-check
    # Worker nodes
    server worker01 10.10.10.16:443 check fall 3 rise 2
    server worker02 10.10.10.17:443 check fall 3 rise 2
    server worker03 10.10.10.18:443 check fall 3 rise 2

#---------------------------------------------------------------------
# HAProxy Statistics
#---------------------------------------------------------------------
listen stats
    bind *:8404
    mode http
    stats enable
    stats uri /stats
    stats refresh 30s
    stats auth admin:changeme
    stats admin if TRUE
EOF

# Validate configuration
sudo haproxy -c -f /etc/haproxy/haproxy.cfg

# Enable and start HAProxy
sudo systemctl enable haproxy
sudo systemctl restart haproxy
sudo systemctl status haproxy
```

**Note**: Change the `stats auth` password from `changeme` to something secure.

## Install Keepalived

Run on both load balancer nodes:

```bash
# Install Keepalived
sudo apt install -y keepalived

# Verify installation
keepalived --version
```

## Create Keepalived Health Check Script

Run on both load balancer nodes:

```bash
# Create scripts directory
sudo mkdir -p /etc/keepalived/scripts

# Create HAProxy health check script
sudo tee /etc/keepalived/scripts/check_haproxy.sh > /dev/null << 'EOF'
#!/bin/bash

# Check if HAProxy is running
if systemctl is-active --quiet haproxy; then
    exit 0
else
    exit 1
fi
EOF

# Make script executable
sudo chmod +x /etc/keepalived/scripts/check_haproxy.sh

# Test the script
sudo /etc/keepalived/scripts/check_haproxy.sh && echo "HAProxy is running"
```

## Configure Keepalived on haproxy-001 (MASTER)

Run on `haproxy-001`:

```bash
# Determine your network interface name
INTERFACE=$(ip -o -4 route show to default | awk '{print $5}')
echo "Network interface: $INTERFACE"

# Create Keepalived configuration
sudo tee /etc/keepalived/keepalived.conf > /dev/null << EOF
global_defs {
    router_id haproxy-001
    enable_script_security
    script_user root
}

# HAProxy health check script
vrrp_script check_haproxy {
    script "/etc/keepalived/scripts/check_haproxy.sh"
    interval 2
    timeout 3
    weight 20
    rise 2
    fall 3
}

# VRRP instance for Virtual IP management
vrrp_instance VI_1 {
    state MASTER
    interface $INTERFACE
    virtual_router_id 51
    priority 100
    advert_int 1
    nopreempt

    authentication {
        auth_type PASS
        auth_pass k8s-cluster-secret-2024
    }

    # Virtual IPs
    virtual_ipaddress {
        10.10.10.100/24
        10.10.10.101/24
    }

    # Track HAProxy health
    track_script {
        check_haproxy
    }

    # Notifications (optional)
    notify_master "/bin/echo 'Keepalived became MASTER' | /usr/bin/logger -t keepalived"
    notify_backup "/bin/echo 'Keepalived became BACKUP' | /usr/bin/logger -t keepalived"
    notify_fault "/bin/echo 'Keepalived entered FAULT state' | /usr/bin/logger -t keepalived"
}
EOF

# Validate and start Keepalived
sudo systemctl enable keepalived
sudo systemctl restart keepalived
sudo systemctl status keepalived

# Verify VIP is assigned
ip addr show | grep -E '10.10.10.100|10.10.10.101'
```

## Configure Keepalived on haproxy-002 (BACKUP)

Run on `haproxy-002`:

```bash
# Determine your network interface name
INTERFACE=$(ip -o -4 route show to default | awk '{print $5}')
echo "Network interface: $INTERFACE"

# Create Keepalived configuration
sudo tee /etc/keepalived/keepalived.conf > /dev/null << EOF
global_defs {
    router_id haproxy-002
    enable_script_security
    script_user root
}

# HAProxy health check script
vrrp_script check_haproxy {
    script "/etc/keepalived/scripts/check_haproxy.sh"
    interval 2
    timeout 3
    weight 20
    rise 2
    fall 3
}

# VRRP instance for Virtual IP management
vrrp_instance VI_1 {
    state BACKUP
    interface $INTERFACE
    virtual_router_id 51
    priority 90
    advert_int 1
    nopreempt

    authentication {
        auth_type PASS
        auth_pass k8s-cluster-secret-2024
    }

    # Virtual IPs
    virtual_ipaddress {
        10.10.10.100/24
        10.10.10.101/24
    }

    # Track HAProxy health
    track_script {
        check_haproxy
    }

    # Notifications (optional)
    notify_master "/bin/echo 'Keepalived became MASTER' | /usr/bin/logger -t keepalived"
    notify_backup "/bin/echo 'Keepalived became BACKUP' | /usr/bin/logger -t keepalived"
    notify_fault "/bin/echo 'Keepalived entered FAULT state' | /usr/bin/logger -t keepalived"
}
EOF

# Validate and start Keepalived
sudo systemctl enable keepalived
sudo systemctl restart keepalived
sudo systemctl status keepalived

# Verify VIP is NOT assigned (should be on MASTER)
ip addr show | grep -E '10.10.10.100|10.10.10.101' || echo "VIP not assigned (correct for BACKUP)"
```

**Important**: Make sure the `auth_pass` matches on both nodes.

## Verification

### Check HAProxy Status

On both load balancer nodes:

```bash
# Check HAProxy service
sudo systemctl status haproxy

# Check HAProxy is listening on correct ports
sudo ss -tlnp | grep haproxy

# Check HAProxy logs
sudo journalctl -u haproxy -f
```

### Check Keepalived Status

On both load balancer nodes:

```bash
# Check Keepalived service
sudo systemctl status keepalived

# Check Keepalived logs
sudo journalctl -u keepalived -n 50

# Check which node has the VIP
ip addr show | grep -E '10.10.10.100|10.10.10.101'
```

### Verify Virtual IP Assignment

```bash
# On haproxy-001 (MASTER), you should see the VIPs
ip addr show | grep -A 2 "inet 10.10.10.100"

# On haproxy-002 (BACKUP), you should NOT see the VIPs
# unless haproxy-001 is down
```

### Test Failover

```bash
# Stop HAProxy on MASTER (haproxy-001)
sudo systemctl stop haproxy

# Check if VIP moved to BACKUP (haproxy-002)
# Run on haproxy-002:
ip addr show | grep -E '10.10.10.100|10.10.10.101'

# Check logs on haproxy-002
sudo journalctl -u keepalived -n 20

# Start HAProxy back on haproxy-001
sudo systemctl start haproxy
```

### Access HAProxy Statistics

Open a web browser and navigate to:
```
http://10.10.10.11:8404/stats  (haproxy-001)
http://10.10.10.12:8404/stats  (haproxy-002)
```

Username: `admin`
Password: `changeme` (or what you set)

## Troubleshooting

### HAProxy not starting

```bash
# Check configuration syntax
sudo haproxy -c -f /etc/haproxy/haproxy.cfg

# Check detailed logs
sudo journalctl -xeu haproxy

# Check if ports are already in use
sudo ss -tlnp | grep -E ':6443|:80|:443|:8404'
```

### Keepalived not assigning VIP

```bash
# Check Keepalived configuration
sudo keepalived -t -f /etc/keepalived/keepalived.conf

# Check for VRRP packets
sudo tcpdump -i any vrrp

# Check syslog for Keepalived messages
sudo tail -f /var/log/syslog | grep keepalived
```

### Split-brain (both nodes have VIP)

This usually happens due to firewall blocking VRRP:

```bash
# Ensure VRRP is allowed on firewall
sudo ufw allow proto vrrp from any to any

# Check for VRRP packets
sudo tcpdump -i any vrrp
```

### Health check script not working

```bash
# Test the script manually
sudo /etc/keepalived/scripts/check_haproxy.sh
echo $?  # Should return 0 if HAProxy is running

# Check script permissions
ls -l /etc/keepalived/scripts/check_haproxy.sh

# Make sure it's executable
sudo chmod +x /etc/keepalived/scripts/check_haproxy.sh
```

## Security Hardening

### Change Default Passwords

```bash
# Change HAProxy stats password
sudo nano /etc/haproxy/haproxy.cfg
# Find: stats auth admin:changeme
# Change to: stats auth admin:your-secure-password

# Restart HAProxy
sudo systemctl restart haproxy
```

### Restrict HAProxy Stats Access

```bash
# Edit HAProxy config to bind stats to localhost only
sudo nano /etc/haproxy/haproxy.cfg

# Change:
#   bind *:8404
# To:
#   bind 127.0.0.1:8404

# Or use firewall to restrict access
sudo ufw allow from 10.10.10.0/24 to any port 8404
```

### Use Strong Authentication Password

Change the Keepalived authentication password:

```bash
# Generate a strong password
openssl rand -base64 32

# Update both keepalived.conf files with the new password
```

## Monitoring

### Monitor HAProxy

```bash
# Real-time log monitoring
sudo journalctl -u haproxy -f

# Check backend server health
echo "show stat" | sudo socat stdio /run/haproxy/admin.sock
```

### Monitor Keepalived

```bash
# Real-time log monitoring
sudo journalctl -u keepalived -f

# Check VRRP state
sudo journalctl -u keepalived | grep -i "state"
```

## Next Steps

Proceed to:
- [Kubernetes Installation](03-kubernetes-installation.md) - Install and configure Kubernetes
