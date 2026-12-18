bash <<'SCRIPT'
set -euo pipefail

# Proxmox VE Kernel & KSM Hardening
# Applies sysctl kernel hardening, disables KSM, and audits LXC containers.
# NOTE: Does NOT modify /etc/pve/firewall or any firewall rules.

# 1. Apply kernel hardening parameters via sysctl
SYSCTL_FILE="/etc/sysctl.d/99-proxmox-hardening.conf"

cat <<'EOF' > "$SYSCTL_FILE"
# Restrict exposure of kernel pointers (/proc/kallsyms, etc.)
kernel.kptr_restrict = 2

# Restrict dmesg buffer access to privileged users (CAP_SYSLOG)
kernel.dmesg_restrict = 1

# Disable unprivileged eBPF calls
kernel.unprivileged_bpf_disabled = 1

# Disable ICMP redirects (IPv4)
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv4.conf.all.secure_redirects = 0
net.ipv4.conf.default.secure_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0

# Enable TCP SYN cookies against SYN flood attacks
net.ipv4.tcp_syncookies = 1
EOF

# Disable IPv6 ICMP redirects only if IPv6 is enabled in the kernel
if [ -d /proc/sys/net/ipv6 ]; then
  cat <<'EOF' >> "$SYSCTL_FILE"

# Disable ICMP redirects (IPv6)
net.ipv6.conf.all.accept_redirects = 0
net.ipv6.conf.default.accept_redirects = 0
EOF
fi

sysctl -p "$SYSCTL_FILE"

# Apply send_redirects=0 immediately to all existing interfaces and bridges
for iface in /proc/sys/net/ipv4/conf/*/send_redirects; do
  if [ -w "$iface" ]; then
    echo 0 > "$iface"
  fi
done

# 2. Disable KSM (Kernel Samepage Merging)
if systemctl cat ksmtuned.service >/dev/null 2>&1; then
  systemctl disable --now ksmtuned
fi

if [ -w /sys/kernel/mm/ksm/run ]; then
  echo 2 > /sys/kernel/mm/ksm/run
fi

# 3. Read-only audit: flag any privileged LXC containers
if command -v pct >/dev/null 2>&1; then
  for ctid in $(pct list | awk 'NR>1 {print $1}'); do
    if ! pct config "$ctid" | grep -q '^unprivileged: 1'; then
      echo "WARNING: LXC container $ctid is privileged. Backup and restore it as unprivileged."
    fi
  done
fi

echo "Done: sysctl hardening applied, KSM disabled, LXC audit completed."
SCRIPT