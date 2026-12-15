# install fail2ban
apt update && apt install -y fail2ban

# create a telegram.env file with your bot token and chat ID
cat <<'EOF' > /etc/fail2ban/telegram.env
TG_BOT_TOKEN="COLE_SEU_TOKEN_AQUI"
TG_CHAT_ID="COLE_SEU_CHAT_ID_AQUI"
EOF
chmod 600 /etc/fail2ban/telegram.env

# create the fail2ban telegram script
cat <<'EOF' > /usr/local/sbin/f2b-telegram.sh
#!/bin/bash
set -euo pipefail

source /etc/fail2ban/telegram.env

JAIL="${1:-desconhecida}"
IP="${2:-desconhecido}"
FAILURES="${3:-0}"
HOST="$(hostname)"
NOW="$(date '+%d/%m/%Y %H:%M:%S')"

LIMIT="$FAILURES"
if ! [[ "$LIMIT" =~ ^[0-9]+$ ]] || (( LIMIT < 1 )); then
  LIMIT=5
elif (( LIMIT > 100 )); then
  LIMIT=100
fi

SRC_MAC=""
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
    ' | sort | uniq -c | sort -nr | head -n 15 | awk '
      {
        cnt = $1; $1 = ""; sub(/^ +/, "");
        out = (out ? out ", " : "") $0 " (" cnt "x)";
      }
      END { print out }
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
        PVE_REALM="não informado"
      fi
      AUTH_DETAILS+=$'\nUsuário: '"${PVE_USER}"
      AUTH_DETAILS+=$'\nRealm: '"${PVE_REALM}"
    fi

    if [[ -n "$RAW_MSG" ]]; then
      MSG_LC="${RAW_MSG,,}"
      if [[ "$MSG_LC" =~ (tfa|2fa|totp|second[[:space:]]+factor|webauthn|yubico|recovery|u2f|oath|challenge) ]]; then
        AUTH_REASON="Erro de 2FA/TFA"
      elif [[ "$MSG_LC" =~ (no[[:space:]]+such[[:space:]]+user|unknown[[:space:]]+user|does[[:space:]]+not[[:space:]]+exist) ]]; then
        AUTH_REASON="Usuário inexistente"
      elif [[ "$MSG_LC" =~ (disabled|locked|expired) ]]; then
        AUTH_REASON="Conta desativada/expirada"
      elif [[ "$MSG_LC" =~ (authentication[[:space:]]+failure|invalid[[:space:]]+credentials|password|verification[[:space:]]+failed) ]]; then
        AUTH_REASON="Senha/credenciais inválidas"
      else
        AUTH_REASON="Falha de autenticação"
      fi
      AUTH_DETAILS+=$'\nMotivo: '"${AUTH_REASON}"
      AUTH_DETAILS+=$'\nDescrição: '"${RAW_MSG}"
    fi
  fi
fi

if [[ -z "$SRC_MAC" ]]; then
  if ip -o addr show 2>/dev/null | grep -Fq " ${IP}/"; then
    SRC_MAC="N/A (interface local/túnel)"
  else
    SRC_MAC="$(ip neigh show "$IP" 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="lladdr") {print $(i+1); exit}}' || true)"
    if [[ -z "$SRC_MAC" ]]; then
      SRC_MAC="N/A (sem registro ARP/L2)"
    fi
  fi
fi

EXTRA=""
EXTRA+=$'\nMAC origem: '"${SRC_MAC}"
if [[ -n "$AUTH_DETAILS" ]]; then
  EXTRA+="${AUTH_DETAILS}"
fi
if [[ -n "$TARGETS" ]]; then
  EXTRA+=$'\nAlvos do alerta: '"${TARGETS}"
fi

ICON=$'\xf0\x9f\x9a\xa8'
MSG="${ICON} [${HOST}] Alerta Fail2Ban
Data: ${NOW}
Jail: ${JAIL}
Origem: ${IP}${EXTRA}
Eventos: ${FAILURES}"

RESP="$(curl -sS -4 --max-time 10 -w '\n%{http_code}' \
  -X POST "https://api.telegram.org/bot${TG_BOT_TOKEN}/sendMessage" \
  --data-urlencode "chat_id=${TG_CHAT_ID}" \
  --data-urlencode "text=${MSG}")"

HTTP_CODE="${RESP##*$'\n'}"
BODY="${RESP%$'\n'*}"

if [[ "$HTTP_CODE" -ne 200 ]]; then
  echo "Erro Telegram HTTP ${HTTP_CODE}: ${BODY}" >&2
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

resolve_mac() {
  local ip="$1"
  if [[ -z "$ip" || "$ip" == N/A* ]]; then
    echo "N/A"
    return
  fi
  if ip -o addr show 2>/dev/null | grep -Fq " ${ip}/"; then
    echo "N/A (interface local/túnel)"
    return
  fi
  local mac
  mac="$(ip neigh show "$ip" 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="lladdr") {print $(i+1); exit}}' || true)"
  if [[ -n "$mac" ]]; then
    echo "$mac"
  else
    echo "N/A (sem registro ARP/L2)"
  fi
}

get_pve_ip() {
  local proxy_line raw_ip log_ts ts_norm log_epoch now_epoch diff
  sleep 0.4
  if [[ ! -r /var/log/pveproxy/access.log ]]; then
    echo "N/A (access.log indisponível)"
    return
  fi
  proxy_line="$(tail -n 30 /var/log/pveproxy/access.log 2>/dev/null \
    | grep -E '"POST /api2/(extjs|json)/access/ticket HTTP/[0-9.]+" 200 ' \
    | tail -n 1 || true)"
  if [[ -z "$proxy_line" ]]; then
    echo "N/A (sem registro no pveproxy)"
    return
  fi
  raw_ip="$(printf '%s\n' "$proxy_line" | awk '{print $1}')"
  log_ts="$(printf '%s\n' "$proxy_line" | sed -nE 's/.*\[([^]]+)\].*/\1/p')"
  ts_norm="$(printf '%s\n' "$log_ts" | sed -E 's#/# #g; s#([0-9]{4}):#\1 #')"
  log_epoch="$(LC_ALL=C date -d "$ts_norm" +%s 2>/dev/null || echo 0)"
  now_epoch="$(date +%s)"
  diff=$(( now_epoch - log_epoch ))
  if (( log_epoch > 0 && diff >= -5 && diff <= 15 )); then
    echo "${raw_ip#::ffff:}"
  else
    echo "N/A (sem registro recente no pveproxy)"
  fi
}

send_telegram() {
  local msg="$1"
  local resp http_code body
  resp="$(curl -sS -4 --max-time 10 -w '\n%{http_code}' \
    -X POST "https://api.telegram.org/bot${TG_BOT_TOKEN}/sendMessage" \
    --data-urlencode "chat_id=${TG_CHAT_ID}" \
    --data-urlencode "text=${msg}" 2>&1)" || {
      echo "Erro curl Telegram: ${resp}" >&2
      return 1
    }
  http_code="${resp##*$'\n'}"
  body="${resp%$'\n'*}"
  if [[ "$http_code" != "200" ]]; then
    echo "Erro Telegram HTTP ${http_code}: ${body}" >&2
    return 1
  fi
}

journalctl -f -n 0 -o cat -u pvedaemon.service -u 'ssh*.service' | while IFS= read -r LINE; do
  if [[ "$LINE" =~ $RE_PVE ]]; then
    FULL_USER="${BASH_REMATCH[1]}"
    NOW="$(date '+%d/%m/%Y %H:%M:%S')"
    if [[ "$FULL_USER" == *@* ]]; then
      PVE_USER="${FULL_USER%@*}"
      PVE_REALM="${FULL_USER##*@}"
    else
      PVE_USER="$FULL_USER"
      PVE_REALM="não informado"
    fi
    IP="$(get_pve_ip)"
    MAC="$(resolve_mac "$IP")"
    MSG="[${HOST}] Login Bem-Sucedido
Data: ${NOW}
Origem: ${IP} ${MAC}
Usuário: ${PVE_USER}
Realm: ${PVE_REALM}
Descrição: ${LINE}"
    send_telegram "$MSG" || true

  elif [[ "$LINE" =~ $RE_SSH ]]; then
    SSH_METHOD="${BASH_REMATCH[1]}"
    SSH_USER="${BASH_REMATCH[2]}"
    IP="${BASH_REMATCH[3]}"
    NOW="$(date '+%d/%m/%Y %H:%M:%S')"
    MAC="$(resolve_mac "$IP")"
    MSG="[${HOST}] Login Bem-Sucedido
Data: ${NOW}
Serviço: sshd
Origem: ${IP}
MAC origem: ${MAC}
Usuário: ${SSH_USER}
Método: ${SSH_METHOD}
Descrição: ${LINE}"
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
