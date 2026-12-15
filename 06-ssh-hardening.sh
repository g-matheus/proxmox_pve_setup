#!/bin/bash
set -euo pipefail

cat <<'EOF' > /etc/ssh/sshd_config.d/99-hardening.conf
ListenAddress 127.0.0.1
PermitRootLogin no
PasswordAuthentication no
MaxStartups 5:100:5
LoginGraceTime 20
MaxAuthTries 3
KbdInteractiveAuthentication no
EOF

systemctl restart ssh
