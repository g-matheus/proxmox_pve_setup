# IMPORTANT: After setting up the following, every time you upgrade or install packages/programs,
# make sure to pause auditd-telegram.service, otherwise you may receive a flood of alerts for legitimate changes to system files.
#
# systemctl stop auditd-telegram.service
#
# Resume Telegram alerts
# systemctl start auditd-telegram.service
#
# Check current state (active = running, inactive = paused)
# systemctl is-active auditd-telegram.service

# install fail2ban
apt update && apt install -y fail2ban

# PASTE YOUR TELEGRAM'S BOTS TOKENS AND CHAT IDS BELOW, before running.
# create a telegram.env file with your bot token and chat ID
cat <<'EOF' > /etc/fail2ban/telegram.env
TG_SEC_BOT_TOKEN="PASTE_TOKEN_HERE"
TG_SEC_CHAT_ID="PASTE_CHAT_ID_HERE"
TG_LOGIN_BOT_TOKEN="PASTE_LOGIN_TOKEN_HERE"
TG_LOGIN_CHAT_ID="PASTE_LOGIN_CHAT_ID_HERE"
EOF
chmod 600 /etc/fail2ban/telegram.env

# create the fail2ban telegram script
cat <<'EOF' > /usr/local/sbin/f2b-telegram.sh
#!/bin/bash
set -euo pipefail

source /etc/fail2ban/telegram.env

LOG_FILE="${TG_LOG_FILE:-/var/log/f2b-telegram.log}"

JAIL="${1:-unknown}"
IP="${2:-unknown}"
FAILURES="${3:-0}"
HOST="$(hostname)"
NOW="$(date '+%Y-%m-%d %H:%M:%S')"

LIMIT="$FAILURES"
if ! [[ "$LIMIT" =~ ^[0-9]+$ ]] || (( LIMIT < 1 )); then
  LIMIT=5
elif (( LIMIT > 100 )); then
  LIMIT=100
fi

SRC_MAC=""
OUT_SRC=""
TARGETS=""
AUTH_DETAILS=""

if [[ ("$JAIL" == "pve-firewall-scan" || "$JAIL" == "pve-firewall-slowscan") && -r /var/log/pve-firewall.log ]]; then
  LINES="$(tail -n 2000 /var/log/pve-firewall.log | grep -F "SRC=${IP} " | tail -n "${LIMIT}" || true)"

  if [[ -n "$LINES" ]]; then
    SRC_MAC="$(printf '%s\n' "$LINES" | awk '
      {
        for (i=1; i<=NF; i++) {
          if ($i ~ /^MAC=/) {
            val = substr($i, 5);
            if (length(val) >= 35) mac = substr(val, 19, 17);
          }
        }
      }
      END { print mac }
    ')"

    TARGETS="$(printf '%s\n' "$LINES" | awk '
      {
        dst=""; proto=""; dpt="";
        for (i=1; i<=NF; i++) {
          if ($i ~ /^DST=/) dst = substr($i, 5);
          else if ($i ~ /^PROTO=/) proto = substr($i, 7);
          else if ($i ~ /^DPT=/) dpt = substr($i, 5);
        }
        target = (dpt != "") ? proto "/" dpt : proto;
        if (dst != "" && target != "") print dst " " target;
        else if (target != "") print target;
      }
    ' | sort | uniq -c | sort -nr | awk '
      NR <= 15 {
        cnt = $1; $1 = ""; sub(/^ +/, "");
        print $0 " (" cnt "x)";
      }
    ')"
  fi
elif [[ "$JAIL" == "pve-firewall-out" && -r /var/log/pve-firewall.log ]]; then
  LINES="$(tail -n 2000 /var/log/pve-firewall.log | grep -E "PVEFW-HOST-OUT.*DROP:" | grep -F "DST=${IP} " | tail -n "${LIMIT}" || true)"

  if [[ -n "$LINES" ]]; then
    OUT_SRC="$(printf '%s\n' "$LINES" | awk '
      {
        src=""; outif="";
        for (i=1; i<=NF; i++) {
          if ($i ~ /^SRC=/) src = substr($i, 5);
          else if ($i ~ /^OUT=/) outif = substr($i, 5);
        }
      }
      END {
        if (src != "" && outif != "") print src " (" outif ")";
        else if (src != "") print src;
      }
    ')"

    TARGETS="$(printf '%s\n' "$LINES" | awk '
      {
        proto=""; dpt="";
        for (i=1; i<=NF; i++) {
          if ($i ~ /^PROTO=/) proto = substr($i, 7);
          else if ($i ~ /^DPT=/) dpt = substr($i, 5);
        }
        target = (dpt != "") ? proto "/" dpt : proto;
        if (target != "") print target;
      }
    ' | sort | uniq -c | sort -nr | awk '
      NR <= 15 {
        cnt = $1; $1 = ""; sub(/^ +/, "");
        print $0 " (" cnt "x)";
      }
    ')"
  fi
elif [[ "$JAIL" == "proxmox" ]]; then
  IP_ESC="${IP//./\\.}"
  PVE_LINE="$(journalctl -u pvedaemon.service -n 50 --no-pager --output=cat 2>/dev/null \
    | grep -E "authentication (verification )?failure; rhost=(::ffff:)?${IP_ESC}([[:space:]]|$)" \
    | tail -n 1 || true)"

  if [[ -n "$PVE_LINE" ]]; then
    FULL_USER="$(printf '%s\n' "$PVE_LINE" | sed -nE 's/.*user=([^[:space:]]+).*/\1/p')"
    RAW_MSG="$(printf '%s\n' "$PVE_LINE" | sed -nE 's/.*msg=(.*)$/\1/p')"

    if [[ -n "$FULL_USER" ]]; then
      if [[ "$FULL_USER" == *@* ]]; then
        PVE_USER="${FULL_USER%@*}"
        PVE_REALM="${FULL_USER##*@}"
      else
        PVE_USER="$FULL_USER"
        PVE_REALM="not specified"
      fi
      AUTH_DETAILS+=$'\nUser: '"${PVE_USER}"
      AUTH_DETAILS+=$'\nRealm: '"${PVE_REALM}"
    fi

    if [[ -n "$RAW_MSG" ]]; then
      MSG_LC="${RAW_MSG,,}"
      if [[ "$MSG_LC" =~ (tfa|2fa|totp|second[[:space:]]+factor|webauthn|yubico|recovery|u2f|oath|challenge) ]]; then
        AUTH_REASON="2FA/TFA error"
      elif [[ "$MSG_LC" =~ (no[[:space:]]+such[[:space:]]+user|unknown[[:space:]]+user|does[[:space:]]+not[[:space:]]+exist) ]]; then
        AUTH_REASON="Non-existent user"
      elif [[ "$MSG_LC" =~ (disabled|locked|expired) ]]; then
        AUTH_REASON="Account disabled/expired"
      elif [[ "$MSG_LC" =~ (authentication[[:space:]]+failure|invalid[[:space:]]+credentials|password|verification[[:space:]]+failed) ]]; then
        AUTH_REASON="Invalid password/credentials"
      else
        AUTH_REASON="Authentication failure"
      fi
      AUTH_DETAILS+=$'\nReason: '"${AUTH_REASON}"
      AUTH_DETAILS+=$'\nDescription: '"${RAW_MSG}"
    fi
  fi
fi

if [[ "$JAIL" != "pve-firewall-out" && -z "$SRC_MAC" ]]; then
  if ip -o addr show 2>/dev/null | grep -Fq " ${IP}/"; then
    SRC_MAC="N/A (local/tunnel interface)"
  else
    SRC_MAC="$(ip neigh show "$IP" 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="lladdr") {print $(i+1); exit}}' || true)"
    if [[ -z "$SRC_MAC" ]]; then
      SRC_MAC="N/A (no ARP/L2 record)"
    fi
  fi
fi

EXTRA=""
if [[ -n "$AUTH_DETAILS" ]]; then
  EXTRA+=$'\n\n'"${AUTH_DETAILS#$'\n'}"
fi
if [[ -n "$TARGETS" ]]; then
  if [[ "$JAIL" == "pve-firewall-out" ]]; then
    EXTRA+=$'\n\nBlocked egress:\n'"${TARGETS}"
  else
    EXTRA+=$'\n\nAlert targets:\n'"${TARGETS}"
  fi
elif [[ -n "$AUTH_DETAILS" ]]; then
  EXTRA+=$'\nEvents: '"${FAILURES}"
else
  EXTRA+=$'\n\nEvents: '"${FAILURES}"
fi

ICON=$'\xf0\x9f\x9a\xa8'
if [[ "$JAIL" == "pve-firewall-out" ]]; then
  MSG="${ICON} [${HOST}] ${NOW} ${JAIL}

Destination IP: ${IP}
Source (Host): ${OUT_SRC:-unknown}${EXTRA}"
else
  MSG="${ICON} [${HOST}] ${NOW} ${JAIL}

Source IP: ${IP}
Source MAC: ${SRC_MAC}${EXTRA}"
fi

CURL_RC=0
RESP="$(curl -sS -4 --max-time 10 -w '\n%{http_code}' \
  -X POST "https://api.telegram.org/bot${TG_SEC_BOT_TOKEN}/sendMessage" \
  --data-urlencode "chat_id=${TG_SEC_CHAT_ID}" \
  --data-urlencode "text=${MSG}" 2>&1)" || CURL_RC=$?

HTTP_CODE=""
BODY=""
if (( CURL_RC != 0 )); then
  STATUS="FAILED (curl exit ${CURL_RC}: ${RESP})"
else
  HTTP_CODE="${RESP##*$'\n'}"
  BODY="${RESP%$'\n'*}"
  if [[ "$HTTP_CODE" == "200" ]]; then
    STATUS="SENT (HTTP 200)"
  else
    STATUS="FAILED (HTTP ${HTTP_CODE}: ${BODY})"
  fi
fi

mkdir -p "$(dirname "$LOG_FILE")"
{
  printf '========================================\n'
  printf 'Logged at: %s | Telegram: %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$STATUS"
  printf '%s\n' "$MSG"
} >> "$LOG_FILE"

if (( CURL_RC != 0 )); then
  echo "Telegram curl error (exit ${CURL_RC}): ${RESP}" >&2
  exit 1
elif [[ "$HTTP_CODE" != "200" ]]; then
  echo "Telegram HTTP error ${HTTP_CODE}: ${BODY}" >&2
  exit 1
fi
EOF
chmod 700 /usr/local/sbin/f2b-telegram.sh

# create the fail2ban telegram action
cat <<'EOF' > /etc/fail2ban/action.d/telegram.conf
[Definition]
actionstart =
actionstop =
actioncheck =
actionban = /usr/local/sbin/f2b-telegram.sh "<name>" "<ip>" "<failures>"
actionunban =
EOF

# create the fail2ban jail for scanning attempts on the PVE firewall
cat <<'EOF' > /etc/fail2ban/filter.d/pve-firewall-scan.conf
[Definition]
datepattern = %%d/%%b/%%Y:%%H:%%M:%%S %%z
failregex = ^0\s+\d+\s+PVEFW-(?:HOST-IN|tcpflags|smurfs)\s+.*DROP:.*\bSRC=<HOST>\b
ignoreregex =
EOF

# create the fail2ban filter for blocked egress attempts on the PVE firewall
cat <<'EOF' > /etc/fail2ban/filter.d/pve-firewall-out.conf
[Definition]
datepattern = %%d/%%b/%%Y:%%H:%%M:%%S %%z
failregex = ^0\s+\d+\s+PVEFW-HOST-OUT\s+.*DROP:.*\bDST=<HOST>\b
ignoreregex =
EOF

# create the fail2ban jail for proxmox 2FA failed attempts
cat <<'EOF' > /etc/fail2ban/filter.d/proxmox.conf
[Definition]
failregex = pvedaemon\[.*authentication (verification )?failure; rhost=<HOST> user=.* msg=.*
ignoreregex =
journalmatch = _SYSTEMD_UNIT=pvedaemon.service
EOF

# increase fail2ban retention time to 14 days
cat <<'EOF' > /etc/fail2ban/fail2ban.local
[DEFAULT]
dbpurgeage = 14d
EOF

# create the fail2ban jail.local file with jails and settings
cat <<'EOF' > /etc/fail2ban/jail.local
[DEFAULT]
backend = systemd
ignoreself = true
ignoreip = 127.0.0.1/8 ::1
findtime = 24h
maxretry = 3
bantime = 5s
bantime.increment = false
action = telegram[norestored=1]

[pve-firewall-scan]
enabled = true
backend = auto
filter = pve-firewall-scan
logpath = /var/log/pve-firewall.log
findtime = 2m
maxretry = 10
action = telegram[norestored=1]

[pve-firewall-slowscan]
enabled = true
backend = auto
filter = pve-firewall-scan
logpath = /var/log/pve-firewall.log
findtime = 24h
maxretry = 10
action = telegram[norestored=1]

[pve-firewall-out]
enabled = true
backend = auto
filter = pve-firewall-out
logpath = /var/log/pve-firewall.log
ignoreself = false
ignoreip =
findtime = 1m
maxretry = 1
bantime = 1m
action = telegram[norestored=1]

[proxmox]
enabled = true
backend = systemd
filter = proxmox
ignoreself = false
ignoreip =
findtime = 24h
maxretry = 1
action = telegram[norestored=1]

[sshd]
enabled = true
backend = systemd
filter = sshd
mode = aggressive
ignoreself = false
ignoreip =
findtime = 24h
maxretry = 3
action = telegram[norestored=1]

[recidive]
enabled = true
backend = auto
filter = recidive
logpath = /var/log/fail2ban.log
ignoreself = false
ignoreip =
findtime = 7d
maxretry = 3
action = telegram[norestored=1]
EOF

systemctl restart fail2ban

# login alert script for successful logins (Proxmox and SSH)
cat <<'EOF' > /usr/local/sbin/login-ok-watch.sh
#!/bin/bash
set -uo pipefail

source /etc/fail2ban/telegram.env

HOST="$(hostname)"
RE_PVE="successful auth for user '([^']+)'"
RE_SSH='Accepted ([^[:space:]]+) for ([^[:space:]]+) from ([^[:space:]]+) port ([0-9]+)'

# Sliding window (7200s = 2h)
PVE_SESSION_WINDOW=7200
declare -A PVE_LAST_AUTH=()

send_telegram() {
  local msg="$1"
  local resp http_code body
  resp="$(curl -sS -4 --max-time 10 -w '\n%{http_code}' \
    -X POST "https://api.telegram.org/bot${TG_LOGIN_BOT_TOKEN}/sendMessage" \
    --data-urlencode "chat_id=${TG_LOGIN_CHAT_ID}" \
    --data-urlencode "text=${msg}" 2>&1)" || {
      echo "Telegram curl error: ${resp}" >&2
      return 1
    }
  http_code="${resp##*$'\n'}"
  body="${resp%$'\n'*}"
  if [[ "$http_code" != "200" ]]; then
    echo "Telegram HTTP error ${http_code}: ${body}" >&2
    return 1
  fi
}

journalctl -f -n 0 -o cat -u pvedaemon.service -u 'ssh*.service' | while IFS= read -r LINE; do
  if [[ "$LINE" =~ $RE_PVE ]]; then
    FULL_USER="${BASH_REMATCH[1]}"
    NOW_EPOCH="$(date '+%s')"
    LAST_EPOCH="${PVE_LAST_AUTH["$FULL_USER"]:-0}"
    PVE_LAST_AUTH["$FULL_USER"]="$NOW_EPOCH"

    if (( NOW_EPOCH - LAST_EPOCH < PVE_SESSION_WINDOW )); then
      continue
    fi

    PVE_USER="${FULL_USER%@*}"
    ICON="🔵"
    if [[ "$PVE_USER" == "root" ]]; then
      ICON="🟡"
    fi
    NOW="$(date '+%Y-%m-%d %H:%M:%S')"
    MSG="${ICON} [${HOST}] ${NOW} ${LINE}"
    send_telegram "$MSG" || true

  elif [[ "$LINE" =~ $RE_SSH ]]; then
    SSH_USER="${BASH_REMATCH[2]}"
    ICON="🔵"
    if [[ "$SSH_USER" == "root" ]]; then
      ICON="🟡"
    fi
    NOW="$(date '+%Y-%m-%d %H:%M:%S')"
    MSG="${ICON} [${HOST}] ${NOW} <${SSH_USER}> ${LINE}"
    send_telegram "$MSG" || true
  fi
done
EOF
chmod 700 /usr/local/sbin/login-ok-watch.sh

# login alert service
cat <<'EOF' > /etc/systemd/system/login-ok-alert.service
[Unit]
Description=Alerta Telegram para logins bem-sucedidos (Proxmox e SSH)
After=network-online.target pvedaemon.service ssh.service
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/local/sbin/login-ok-watch.sh
Restart=always
RestartSec=5
User=root

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now login-ok-alert.service

# install auditd for surgical alerts
apt update && apt install -y auditd

# 1. Create APT hook to mute expected package-upgrade writes without disabling audit logs
cat <<'EOF' > /etc/apt/apt.conf.d/99-auditd-mute
DPkg::Pre-Invoke  { "date +'START %s' > /run/auditd-apt.state && chmod 600 /run/auditd-apt.state"; };
DPkg::Post-Invoke { "date +'END %s' >> /run/auditd-apt.state"; };
EOF

# 2. Create the auditd alert script
cat <<'EOF' > /usr/local/sbin/auditd-telegram-alert.py
#!/usr/bin/env python3
"""Stream surgical auditd events to Telegram using Fail2Ban's telegram.env."""

import json
import os
import re
import socket
import subprocess
import time
import urllib.request
from collections import deque
from datetime import datetime
from typing import Optional

AUDIT_LOG = "/var/log/audit/audit.log"
APT_STATE_FILE = "/run/auditd-apt.state"
APT_GRACE_SECONDS = 10
COOLDOWN_SECONDS = 15
HOSTNAME = socket.gethostname()

BOT_TOKEN = os.environ.get("TG_SEC_BOT_TOKEN", "").strip().strip('"').strip("'")
CHAT_ID = os.environ.get("TG_SEC_CHAT_ID", "").strip().strip('"').strip("'")

WATCH_KEYS = {
    "crit_identity": "Write to /etc/passwd, /etc/shadow, /etc/group, or /etc/gshadow",
    "crit_sudoers": "Write to /etc/sudoers",
    "crit_pam": "Write to /etc/pam.d authentication rules",
    "crit_root_ssh": "Write to /root/.ssh",
    "crit_sshd": "Write to SSH daemon configuration",
    "crit_cron": "Write to cron schedules",
    "crit_systemd": "Write to /etc/systemd/system",
    "crit_ldso": "Write to /etc/ld.so.conf.d",
    "crit_ld_preload": "Write to /etc/ld.so.preload (potential rootkit)",
    "crit_network": "Write to network or hosts configuration",
    "crit_security": "Write to /etc/fail2ban",
    "crit_sys_bins": "Write to system binaries (/usr/bin or /usr/sbin)",
    "crit_local_bins": "Write to local binaries (/usr/local/bin or /usr/local/sbin)",
    "crit_pve_config": "Write to /etc/default/pveproxy or spiceproxy",
    "svc_execve": "Service account binary execution (execve)",
}

# Only keys legitimately modified by Debian/Proxmox package upgrades
APT_MUTED_KEYS = {
    "crit_sys_bins",
    "crit_systemd",
    "crit_cron",
    "crit_ldso",
    "crit_pam",
    "crit_identity",
}

APT_PROCS = {"apt", "apt-get", "aptitude", "dpkg", "unattended-upgr"}

LINE_RE = re.compile(
    r'type=SYSCALL msg=audit\((\d+\.\d+):(\d+)\):.*?\bkey="?([^"\s]+)"?'
)

# Exact, untruncated argv validation for PVE::APIServer::Utils::read_proxy_config
PVEPROXY_DASH_RE = re.compile(
    r'^bash -c "\. /etc/default/(?:pveproxy|spiceproxy);\s*'
    r'(?:echo \\"([A-Z][A-Z0-9_]*):\\\$\1\\";\s*)+"$'
)
PVEPROXY_BASH_RE = re.compile(
    r'^\. /etc/default/(?:pveproxy|spiceproxy);\s*'
    r'(?:echo "([A-Z][A-Z0-9_]*):\$\1";\s*)+$'
)


def is_apt_process_running() -> bool:
    try:
        for entry in os.listdir("/proc"):
            if not entry.isdigit():
                continue
            try:
                with open(f"/proc/{entry}/comm", "r", encoding="utf-8") as f:
                    if f.read().strip() in APT_PROCS:
                        return True
            except OSError:
                continue
    except OSError:
        pass
    return False


def is_apt_window_active(ev_ts: float) -> bool:
    try:
        with open(APT_STATE_FILE, "r", encoding="utf-8") as f:
            lines = [ln.strip().split() for ln in f if ln.strip()]
    except OSError:
        return False

    start_ts = None
    end_ts = None
    for parts in lines:
        if len(parts) != 2:
            continue
        tag, raw_ts = parts
        try:
            ts = float(raw_ts)
        except ValueError:
            continue
        if tag == "START":
            start_ts = ts
            end_ts = None
        elif tag == "END":
            end_ts = ts

    if start_ts is None or ev_ts < start_ts - 2:
        return False
    if end_ts is not None:
        return ev_ts <= end_ts + APT_GRACE_SECONDS
    return is_apt_process_running()


def is_in_apt_window(key: str, ev_ts: float) -> bool:
    return key in APT_MUTED_KEYS and is_apt_window_active(ev_ts)


def is_benign_crit_local_bins(ev: dict, ev_ts: float) -> bool:
    """Allow only cloudflared's postinst compatibility symlink during active APT upgrades."""
    if not is_apt_window_active(ev_ts):
        return False
    return (
        ev.get("exe") == "/usr/bin/ln"
        and ev.get("cmd", "").strip() == "ln -sf /usr/bin/cloudflared /usr/local/bin/cloudflared"
    )


def decode_audit_arg(val: str) -> str:
    if len(val) >= 2 and val.startswith('"') and val.endswith('"'):
        return val[1:-1]
    try:
        return bytes.fromhex(val).decode("utf-8", errors="replace")
    except ValueError:
        return val


def parse_execve_argv(event_id: str) -> Optional[list]:
    """Return full, untruncated argv from raw type=EXECVE records (fail-closed)."""
    try:
        res = subprocess.run(
            ["ausearch", "--raw", "--start", "recent", "-a", event_id],
            capture_output=True, text=True, timeout=5,
        )
    except Exception:
        return None

    argc = None
    args = {}
    chunks = {}

    for line in res.stdout.splitlines():
        if not line.startswith("type=EXECVE "):
            continue
        if argc is None:
            m_argc = re.search(r'\bargc=(\d+)\b', line)
            if m_argc:
                argc = int(m_argc.group(1))
        for m in re.finditer(r'\ba(\d+)\[(\d+)\]=("[^"]*"|[0-9A-Fa-f]+)', line):
            idx, part = int(m.group(1)), int(m.group(2))
            chunks.setdefault(idx, {})[part] = decode_audit_arg(m.group(3))
        for m in re.finditer(r'\ba(\d+)=("[^"]*"|[0-9A-Fa-f]+)', line):
            args[int(m.group(1))] = decode_audit_arg(m.group(2))

    for idx, parts in chunks.items():
        args[idx] = "".join(parts[k] for k in sorted(parts))

    if argc is None or len(args) != argc:
        return None
    try:
        return [args[i] for i in range(argc)]
    except KeyError:
        return None


def is_benign_svc_execve(ev: dict, argv: Optional[list]) -> bool:
    if not argv:
        return False
    # Never suppress if www-data escalated to another euid (e.g. SUID binary)
    if ev.get("uid") != "www-data" or ev.get("euid") != "www-data":
        return False

    exe = ev.get("exe", "")

    if (
        exe == "/usr/bin/dpkg"
        and len(argv) == 2
        and argv[0] in {"dpkg", "/usr/bin/dpkg", "/bin/dpkg"}
        and argv[1] == "--print-architecture"
    ):
        return True

    if (
        exe in {"/usr/bin/ip", "/usr/sbin/ip"}
        and len(argv) == 5
        and argv[0] in {"ip", "/sbin/ip", "/bin/ip", "/usr/sbin/ip", "/usr/bin/ip"}
        and argv[1:] == ["-details", "-json", "link", "show"]
    ):
        return True

    if (
        exe == "/usr/bin/perl"
        and len(argv) == 4
        and argv[0] in {"/usr/bin/perl", "perl"}
        and argv[1] == "-T"
        and argv[2] in {"/usr/bin/pveproxy", "/usr/bin/spiceproxy"}
        and argv[3] in {"start", "restart"}
    ):
        return True

    if (
        exe == "/usr/bin/dash"
        and len(argv) == 3
        and argv[0] in {"sh", "/bin/sh", "/usr/bin/sh", "dash", "/bin/dash", "/usr/bin/dash"}
        and argv[1] == "-c"
        and PVEPROXY_DASH_RE.fullmatch(argv[2])
    ):
        return True

    if (
        exe == "/usr/bin/bash"
        and len(argv) == 3
        and argv[0] in {"bash", "/bin/bash", "/usr/bin/bash"}
        and argv[1] == "-c"
        and PVEPROXY_BASH_RE.fullmatch(argv[2])
    ):
        return True

    return False


def send_telegram(text: str) -> None:
    if not BOT_TOKEN or not CHAT_ID:
        return
    url = f"https://api.telegram.org/bot{BOT_TOKEN}/sendMessage"
    payload = json.dumps({
        "chat_id": CHAT_ID,
        "text": text,
        "disable_web_page_preview": True,
    }).encode("utf-8")
    req = urllib.request.Request(
        url, data=payload, headers={"Content-Type": "application/json"}
    )
    try:
        with urllib.request.urlopen(req, timeout=10):
            pass
    except Exception as exc:
        print(f"[auditd-telegram] Failed to send alert: {exc}", flush=True)


def parse_event(event_id: str) -> dict:
    info = {
        "auid": "?", "uid": "?", "euid": "?",
        "comm": "?", "exe": "?", "path": "", "cmd": "",
    }
    try:
        res = subprocess.run(
            ["ausearch", "-i", "--start", "recent", "-a", event_id],
            capture_output=True, text=True, timeout=5,
        )
        raw = res.stdout
    except Exception:
        return info

    paths, fallback_paths = [], []
    for line in raw.splitlines():
        if line.startswith("type=SYSCALL"):
            for field in ("auid", "uid", "euid", "comm", "exe"):
                m = re.search(rf'\b{field}=(?:"([^"]+)"|(\S+))', line)
                if m:
                    info[field] = m.group(1) or m.group(2)
        elif line.startswith("type=PROCTITLE"):
            m = re.search(r'\bproctitle=(.+)$', line)
            if m:
                info["cmd"] = m.group(1).strip()
        elif line.startswith("type=PATH"):
            m = re.search(r'\bname=(?:"([^"]+)"|(\S+))', line)
            nt = re.search(r'\bnametype=(\S+)', line)
            if m:
                p = m.group(1) or m.group(2)
                nametype = nt.group(1) if nt else ""
                if nametype != "PARENT":
                    paths.append(p)
                else:
                    fallback_paths.append(p)

    chosen = paths or fallback_paths
    if chosen:
        info["path"] = ", ".join(dict.fromkeys(chosen))
    return info


def format_message(key: str, ev: dict) -> str:
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    header = f"🚨 [{HOSTNAME}] {timestamp} auditd-{key}"

    details = [
        f"Rule: {WATCH_KEYS[key]}",
        f"User: auid={ev['auid']} uid={ev['uid']} euid={ev['euid']}",
        f"Binary: {ev['exe']} ({ev['comm']})",
    ]
    if ev["path"]:
        details.append(f"Target: {ev['path']}")

    cmd = ev["cmd"][:500] if ev["cmd"] else "N/A"
    return f"{header}\n\n" + "\n".join(details) + f"\n\nCommand:\n{cmd}"


def main() -> None:
    if not BOT_TOKEN or not CHAT_ID:
        raise SystemExit("TG_SEC_BOT_TOKEN or TG_SEC_CHAT_ID is not set.")

    seen_ids = deque(maxlen=500)
    last_sent = {}

    proc = subprocess.Popen(
        ["tail", "-F", "-n", "0", AUDIT_LOG],
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
        bufsize=1,
    )

    for line in proc.stdout:
        m = LINE_RE.search(line)
        if not m:
            continue

        ev_ts, event_id, key = float(m.group(1)), m.group(2), m.group(3)
        if key not in WATCH_KEYS or event_id in seen_ids:
            continue
        seen_ids.append(event_id)

        # Skip package-upgrade noise before sleeping/calling ausearch
        if is_in_apt_window(key, ev_ts):
            continue

        # Wait briefly for auditd to flush PATH/PROCTITLE/EXECVE records
        time.sleep(0.3)
        ev = parse_event(event_id)

        if key == "crit_local_bins" and is_benign_crit_local_bins(ev, ev_ts):
            continue

        if key == "svc_execve":
            argv = parse_execve_argv(event_id)
            if is_benign_svc_execve(ev, argv):
                continue
            if argv:
                ev["cmd"] = " ".join(argv)

        dedup_key = (key, ev["exe"], ev["path"], ev["euid"])
        now = time.time()
        if now - last_sent.get(dedup_key, 0) < COOLDOWN_SECONDS:
            continue
        last_sent[dedup_key] = now

        send_telegram(format_message(key, ev))


if __name__ == "__main__":
    main()
EOF
chmod 700 /usr/local/sbin/auditd-telegram-alert.py

# 3. Create the systemd service (linked to auditd.service)
cat <<'EOF' > /etc/systemd/system/auditd-telegram.service
[Unit]
Description=Auditd Surgical Security Alerts to Telegram
After=auditd.service network-online.target
Wants=auditd.service network-online.target

[Service]
Type=simple
EnvironmentFile=/etc/fail2ban/telegram.env
ExecStart=/usr/bin/python3 /usr/local/sbin/auditd-telegram-alert.py
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF

# 4. Create boot-safe auditd rules (no FUSE /etc/pve paths that fail before pve-cluster mounts)
mkdir -p /root/.ssh && chmod 700 /root/.ssh

cat <<'EOF' > /etc/audit/rules.d/99-surgical.rules
# Continue loading remaining rules if an optional watched path does not exist
-c
-b 8192

# 1. Identity and privilege escalation files (write and attribute changes)
-a always,exit -F arch=b64 -F path=/etc/passwd -F perm=wa -F key=crit_identity
-a always,exit -F arch=b64 -F path=/etc/shadow -F perm=wa -F key=crit_identity
-a always,exit -F arch=b64 -F path=/etc/group -F perm=wa -F key=crit_identity
-a always,exit -F arch=b64 -F path=/etc/gshadow -F perm=wa -F key=crit_identity
-a always,exit -F arch=b64 -F path=/etc/sudoers -F perm=wa -F key=crit_sudoers
-a always,exit -F arch=b64 -F dir=/etc/sudoers.d -F perm=wa -F key=crit_sudoers
-a always,exit -F arch=b64 -F dir=/etc/pam.d -F perm=wa -F key=crit_pam

# 2. SSH, Cron, Systemd, and dynamic linker configuration
-a always,exit -F arch=b64 -F dir=/root/.ssh -F perm=wa -F key=crit_root_ssh
-a always,exit -F arch=b64 -F path=/etc/ssh/sshd_config -F perm=wa -F key=crit_sshd
-a always,exit -F arch=b64 -F dir=/etc/ssh/sshd_config.d -F perm=wa -F key=crit_sshd
-a always,exit -F arch=b64 -F path=/etc/crontab -F perm=wa -F key=crit_cron
-a always,exit -F arch=b64 -F dir=/etc/cron.d -F perm=wa -F key=crit_cron
-a always,exit -F arch=b64 -F dir=/etc/cron.daily -F perm=wa -F key=crit_cron
-a always,exit -F arch=b64 -F dir=/etc/cron.hourly -F perm=wa -F key=crit_cron
-a always,exit -F arch=b64 -F dir=/etc/cron.weekly -F perm=wa -F key=crit_cron
-a always,exit -F arch=b64 -F dir=/etc/cron.monthly -F perm=wa -F key=crit_cron
-a always,exit -F arch=b64 -F dir=/var/spool/cron/crontabs -F perm=wa -F key=crit_cron
-a always,exit -F arch=b64 -F dir=/etc/systemd/system -F perm=wa -F key=crit_systemd
-a always,exit -F arch=b64 -F dir=/etc/ld.so.conf.d -F perm=wa -F key=crit_ldso
-a always,exit -F arch=b64 -F path=/etc/ld.so.preload -F perm=wa -F key=crit_ld_preload

# 3. Network and local security tooling
-a always,exit -F arch=b64 -F path=/etc/network/interfaces -F perm=wa -F key=crit_network
-a always,exit -F arch=b64 -F path=/etc/hosts -F perm=wa -F key=crit_network
-a always,exit -F arch=b64 -F dir=/etc/fail2ban -F perm=wa -F key=crit_security

# 4. System and local binaries (/bin and /sbin are symlinks to /usr/bin and /usr/sbin)
-a always,exit -F arch=b64 -F dir=/usr/bin -F perm=wa -F key=crit_sys_bins
-a always,exit -F arch=b64 -F dir=/usr/sbin -F perm=wa -F key=crit_sys_bins
-a always,exit -F arch=b64 -F dir=/usr/local/bin -F perm=wa -F key=crit_local_bins
-a always,exit -F arch=b64 -F dir=/usr/local/sbin -F perm=wa -F key=crit_local_bins

# 5. Binary execution (execve/execveat) by service accounts (www-data = UID 33, incl. SUID escalation)
-a always,exit -F arch=b64 -S execve,execveat -F euid=33 -F key=svc_execve
-a always,exit -F arch=b32 -S execve,execveat -F euid=33 -F key=svc_execve
-a always,exit -F arch=b64 -S execve,execveat -F uid=33 -F key=svc_execve
-a always,exit -F arch=b32 -S execve,execveat -F uid=33 -F key=svc_execve

# 6. Proxmox proxy configuration (on rootfs, safe at early boot)
-a always,exit -F arch=b64 -F path=/etc/default/pveproxy -F perm=wa -F key=crit_pve_config
-a always,exit -F arch=b64 -F path=/etc/default/spiceproxy -F perm=wa -F key=crit_pve_config
EOF

# 5. Enable both services on boot, compile/load rules, and start cleanly
systemctl daemon-reload
systemctl enable auditd.service auditd-telegram.service
systemctl is-active --quiet auditd.service || systemctl start auditd.service
augenrules --load
systemctl restart auditd-telegram.service
