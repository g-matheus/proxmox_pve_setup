#!/bin/bash
set -euo pipefail

cat <<'EOF' > /etc/default/pveproxy
LISTEN_IP="10.99.99.1"
ALLOW_FROM="10.99.99.1"
DENY_FROM="all"
POLICY="allow"
COMPRESSION=0
DISABLE_TLS_1_2=1
PROXY_REAL_IP_ALLOW_FROM="10.99.99.1"
EOF

systemctl restart pveproxy.service
