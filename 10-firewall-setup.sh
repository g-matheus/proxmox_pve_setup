#!/bin/bash
set -euo pipefail

# PREREQUISITE: Configure a local tunnel agent (e.g., cloudflared) on this host
# routing traffic to dummy0's CIDR (10.99.99.1/32), and DoT (DNS over TLS).
#
# Why this works: Traffic forwarded by the local tunnel agent to dummy0's IP is
# routed internally by the Linux kernel via the loopback interface (lo). This
# lets the firewall drop all inbound traffic on external interfaces
# without breaking tunnel access destined to 10.99.99.1 (pve01.example.com).
#
# WARNING: Proxmox will only be reachable via the physical console
# or through the tunnel targeting 10.99.99.1, after this script is executed.
#
# BEFORE EXECUTING THIS SCRIPT: Check the lan broadcasts ip addresses (at [RULES] - following lines) and 
# make sure the addresses are correct for your network.

mkdir -p /etc/pve/firewall

cat <<'EOF' > /etc/pve/firewall/cluster.fw
[OPTIONS]
enable: 1
policy_in: DROP
policy_out: DROP
log_ratelimit: enable=1,rate=10/second,burst=30

[ALIASES]
local_network 127.0.0.1/32
EOF

cat <<'EOF' > /etc/pve/nodes/pve01/host.fw
[OPTIONS]
enable: 1
nosmurfs: 1
smurf_log_level: warning
tcpflags: 1
tcp_flags_log_level: alert
log_level_in: warning
log_level_out: nolog

[RULES]
IN DROP -dest 192.168.31.255 -log nolog
IN DROP -dest 255.255.255.255 -log nolog
IN DROP -dest 224.0.0.0/4 -log nolog
IN DROP -dest ff00::/8 -log nolog
IN DROP -log warning
OUT ACCEPT -p tcp -dport 80 -log nolog
OUT ACCEPT -p tcp -dport 443 -log nolog
OUT ACCEPT -p udp -dport 7844 -log nolog
OUT ACCEPT -p tcp -dport 7844 -log nolog
OUT ACCEPT -p tcp -dport 853 -log nolog
OUT ACCEPT -p udp -dport 123 -log nolog
OUT DROP -dest 224.0.0.0/4 -log nolog
OUT DROP -dest ff00::/8 -log nolog
OUT DROP -dest 192.168.31.255 -log nolog
OUT DROP -dest 255.255.255.255 -log nolog
OUT DROP -log warning
EOF

pve-firewall restart
systemctl restart pveproxy
