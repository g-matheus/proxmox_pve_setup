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
action = telegram

[pve-firewall-scan]
enabled = true
backend = auto
filter = pve-firewall-scan
logpath = /var/log/pve-firewall.log
findtime = 2m
maxretry = 10
action = telegram

[pve-firewall-slowscan]
enabled = true
backend = auto
filter = pve-firewall-scan
logpath = /var/log/pve-firewall.log
findtime = 24h
maxretry = 10
action = telegram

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
action = telegram

[proxmox]
enabled = true
backend = systemd
filter = proxmox
ignoreself = false
ignoreip =
findtime = 24h
maxretry = 1
action = telegram

[sshd]
enabled = true
backend = systemd
filter = sshd
mode = aggressive
ignoreself = false
ignoreip =
findtime = 24h
maxretry = 3
action = telegram

[recidive]
enabled = true
backend = auto
filter = recidive
logpath = /var/log/fail2ban.log
ignoreself = false
ignoreip =
findtime = 7d
maxretry = 3
action = telegram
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
