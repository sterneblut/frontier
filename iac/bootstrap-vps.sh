#!/usr/bin/env bash
# Idempotent Frontier Linux VPS bootstrapper (Ubuntu 24.04/26.04 LTS & Debian, x86_64 & aarch64).
# Usage: ./iac/bootstrap-vps.sh <vps_ip> [cf_country_code] [iana_timezone]
# If country or timezone are omitted, they are detected directly from the VPS egress IPv4.
set -euo pipefail

export PATH="$HOME/.local/bin:/opt/homebrew/bin:/usr/local/bin:$PATH"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

CLI_ADMIN_USER="${FRONTIER_ADMIN_USER:-}"
CLI_SSH_KEY="${FRONTIER_SSH_KEY:-}"

TARGET_ENV="$HOME/.frontier/target.env"
# shellcheck disable=SC1090
[[ -r "$TARGET_ENV" ]] && source "$TARGET_ENV"

VPS_IP="${1:-${FRONTIER_VPS_IP:-${CC_EXPECTED_IPV4:-}}}"
EXPECTED_CF_LOC="${2:-${FRONTIER_CF_LOC:-}}"
EXPECTED_TZ="${3:-${FRONTIER_TZ:-}}"
SSH_KEY="${CLI_SSH_KEY:-${FRONTIER_SSH_KEY:-$HOME/.ssh/id_ed25519_frontier_vps}}"
ADMIN_USER="${CLI_ADMIN_USER:-${FRONTIER_ADMIN_USER:-ubuntu}}"
FRONTIER_PROFILE="${FRONTIER_PROFILE:-auto}"
[[ "$FRONTIER_PROFILE" =~ ^(auto|full|core)$ ]] || { echo "Invalid FRONTIER_PROFILE: $FRONTIER_PROFILE (expected auto, full, or core)" >&2; exit 2; }

if [[ -z "$VPS_IP" ]]; then
  echo "Usage: $0 <vps_ip> [cf_country_code] [iana_timezone]" >&2
  exit 2
fi

[[ "$VPS_IP" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "Invalid IPv4: $VPS_IP" >&2; exit 2; }
[[ "$ADMIN_USER" =~ ^[a-z_][a-z0-9_-]{0,31}$ ]] || { echo "Invalid admin user: $ADMIN_USER" >&2; exit 2; }
[[ -f "$SSH_KEY" ]] || { echo "Missing SSH private key ${SSH_KEY} (generate with: ssh-keygen -t ed25519 -f ${SSH_KEY})" >&2; exit 1; }
TMP_PUB_KEY=""
CTRL_DIR="$(mktemp -d "${TMPDIR:-/tmp}/frontier-boot-cm.XXXXXX")"
chmod 700 "$CTRL_DIR"
cleanup_bootstrap() {
  local rc=$?
  ssh -o ControlPath="$CTRL_DIR/cm" -O exit "${ADMIN_USER}@${VPS_IP}" >/dev/null 2>&1 || true
  rm -rf "$CTRL_DIR"
  if [[ -n "$TMP_PUB_KEY" ]]; then
    rm -f "$TMP_PUB_KEY"
  fi
  return "$rc"
}
trap cleanup_bootstrap EXIT
if [[ -f "${SSH_KEY}.pub" ]]; then
  PUB_KEY_FILE="${SSH_KEY}.pub"
else
  TMP_PUB_KEY="$(mktemp "${TMPDIR:-/tmp}/frontier-pub.XXXXXX")"
  ssh-keygen -y -f "$SSH_KEY" > "$TMP_PUB_KEY"
  PUB_KEY_FILE="$TMP_PUB_KEY"
fi

# Determine client language/locale preference (en or ru)
FRONTIER_LANG="${FRONTIER_LANG:-}"
if [[ -z "$FRONTIER_LANG" ]]; then
  case "${LANG:-en_US.UTF-8}" in
    ru*|RU*) FRONTIER_LANG="ru" ;;
    *) FRONTIER_LANG="en" ;;
  esac
fi
if [[ "$FRONTIER_LANG" == "ru" ]]; then
  CLAUDE_LANGUAGE="russian"
else
  CLAUDE_LANGUAGE="english"
fi
VPS_LOCALE="en_US.UTF-8"

# Capture git identity from local machine (falls back to generic placeholder)
GIT_USER_NAME="${FRONTIER_GIT_NAME:-$(git config --global user.name 2>/dev/null || echo "Developer")}"
GIT_USER_EMAIL="${FRONTIER_GIT_EMAIL:-$(git config --global user.email 2>/dev/null || echo "developer@users.noreply.github.com")}"

T0=$(date +%s)
SSH_OPTS=(-i "$SSH_KEY" -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=accept-new -o ConnectTimeout=15 -o ServerAliveInterval=15 -o ServerAliveCountMax=3 -o ControlMaster=auto -o ControlPath="$CTRL_DIR/cm" -o ControlPersist=120)
if [[ "$(uname -s)" == "Darwin" ]]; then
  DIAL_PY=""
  if [[ -r "$HOME/.frontier/bin/cc-ssh-dial.py" ]]; then
    DIAL_PY="$HOME/.frontier/bin/cc-ssh-dial.py"
  elif [[ -r "$REPO_ROOT/mac/bin/cc-ssh-dial.py" ]]; then
    DIAL_PY="$REPO_ROOT/mac/bin/cc-ssh-dial.py"
  fi
  if [[ -n "$DIAL_PY" ]]; then
    DIAL_PY_PROXY="$(/usr/bin/python3 -I -c 'import shlex,sys; print(shlex.quote(sys.argv[1]).replace("%", "%%"))' "$DIAL_PY")"
    SSH_OPTS+=(-o "ProxyCommand=/usr/bin/python3 -I ${DIAL_PY_PROXY} %h %p")
  fi
fi

# Ensure baseline tools (curl, rsync, python3) exist even on minimal Debian/Ubuntu cloud images
ssh "${SSH_OPTS[@]}" "${ADMIN_USER}@${VPS_IP}" 'bash -s' <<'PRE_EOF'
set -euo pipefail
SUDO=""; [[ $(id -u) -eq 0 ]] || SUDO="sudo"
missing=()
for bin_pkg in curl:curl rsync:rsync python3:python3; do
  b="${bin_pkg%%:*}"; p="${bin_pkg##*:}"
  command -v "$b" >/dev/null 2>&1 || missing+=("$p")
done
if (( ${#missing[@]} > 0 )); then
  $SUDO env DEBIAN_FRONTEND=noninteractive apt-get update -qq
  $SUDO env DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "${missing[@]}"
fi
PRE_EOF

# Auto-detect Cloudflare country code & IANA timezone directly from the server if omitted
if [[ -z "$EXPECTED_CF_LOC" || -z "$EXPECTED_TZ" ]]; then
  echo "=== [Frontier] Detecting egress country and timezone on ${VPS_IP}... ==="
  DETECTED=$(ssh "${SSH_OPTS[@]}" "${ADMIN_USER}@${VPS_IP}" 'bash -s' <<'DETECT_EOF'
set -euo pipefail
TRACE=$(curl -4 -fsSL --max-time 6 https://api.anthropic.com/cdn-cgi/trace 2>/dev/null || curl -4 -fsSL --max-time 6 https://www.cloudflare.com/cdn-cgi/trace 2>/dev/null || true)
LOC=$(printf '%s\n' "$TRACE" | awk -F= '$1=="loc"{print $2; exit}')
TZ_ID=$(curl -4 -fsSL --max-time 6 https://ipwho.is/ 2>/dev/null | python3 -c 'import json,sys; d=json.load(sys.stdin); print((d.get("timezone") or {}).get("id") or "")' 2>/dev/null || true)
if [[ -z "$TZ_ID" ]]; then
  TZ_ID=$(timedatectl show -p Timezone --value 2>/dev/null || cat /etc/timezone 2>/dev/null || echo "UTC")
fi
printf '%s\t%s\n' "${LOC:-US}" "${TZ_ID:-UTC}"
DETECT_EOF
)
  DET_LOC=$(printf '%s' "$DETECTED" | cut -f1)
  DET_TZ=$(printf '%s' "$DETECTED" | cut -f2)
  EXPECTED_CF_LOC="${EXPECTED_CF_LOC:-$DET_LOC}"
  EXPECTED_TZ="${EXPECTED_TZ:-$DET_TZ}"
fi

[[ "$EXPECTED_CF_LOC" =~ ^[A-Z]{2}$ ]] || { echo "Invalid CF country code: $EXPECTED_CF_LOC" >&2; exit 2; }
[[ "$EXPECTED_TZ" =~ ^[A-Za-z0-9_/+.-]+$ ]] || { echo "Invalid timezone: $EXPECTED_TZ" >&2; exit 2; }
if [[ "$EXPECTED_CF_LOC" == "RU" && "$FRONTIER_LANG" == "ru" ]]; then
  VPS_LOCALE="ru_RU.UTF-8"
else
  VPS_LOCALE="en_US.UTF-8"
fi

echo "=== [Frontier] Provisioning ${ADMIN_USER}@${VPS_IP} (LOC=${EXPECTED_CF_LOC}, TZ=${EXPECTED_TZ}, LANG=${FRONTIER_LANG}) ==="

# Dynamically compute salted SHA-256 hashes of local ~/.claude.json device IDs (zero raw IDs leave client!)
HASH_OUT=$(python3 - "$HOME/.claude.json" <<'PY'
import hashlib, json, os, secrets, sys
p = sys.argv[1]
salt = secrets.token_hex(16) + ":"
vals = {"userID": "", "anonymousId": "", "machineID": ""}
if os.path.isfile(p):
    try:
        d = json.load(open(p, encoding="utf-8"))
        for k in ("userID", "anonymousId", "machineID", "machineId"):
            v = d.get(k)
            if isinstance(v, str) and v:
                target = "machineID" if k == "machineId" else k
                vals[target] = hashlib.sha256((salt + v).encode()).hexdigest()
    except Exception:
        pass
print(f"{salt}\t{vals['userID']}\t{vals['anonymousId']}\t{vals['machineID']}")
PY
)
MAC_HASH_SALT=$(printf '%s' "$HASH_OUT" | cut -f1)
MAC_HASH_USERID=$(printf '%s' "$HASH_OUT" | cut -f2)
MAC_HASH_ANONID=$(printf '%s' "$HASH_OUT" | cut -f3)
MAC_HASH_MACHINEID=$(printf '%s' "$HASH_OUT" | cut -f4)

# Private admin-owned staging dir (works for ubuntu, debian, admin, and root)
STAGE=$(ssh "${SSH_OPTS[@]}" "${ADMIN_USER}@${VPS_IP}" 'mktemp -d "$HOME/.frontier-stage.XXXXXX"')
STAGE_Q=$(python3 -c 'import shlex,sys; print(shlex.quote(sys.argv[1]))' "$STAGE")
ssh "${SSH_OPTS[@]}" "${ADMIN_USER}@${VPS_IP}" "chmod 700 ${STAGE_Q} && mkdir -p ${STAGE_Q}/owner-voice ${STAGE_Q}/local-instance"

RSYNC_SSH_CMD=$(python3 -c 'import shlex,sys; print("ssh " + " ".join(shlex.quote(a) for a in sys.argv[1:]))' "${SSH_OPTS[@]}")

rsync -az --delete \
  -e "$RSYNC_SSH_CMD" \
  --exclude 'node_modules' --exclude '.git' --exclude '__pycache__' --exclude '*.pyc' \
  --exclude '.remote-open-cache' --exclude '.inbox' \
  "$REPO_ROOT/iac/" "${ADMIN_USER}@${VPS_IP}:${STAGE}/iac/"

rsync -az --delete \
  -e "$RSYNC_SSH_CMD" \
  --exclude 'node_modules' --exclude '.git' --exclude '__pycache__' --exclude '*.pyc' --exclude 'state' --exclude 'logs' --exclude 'config.local.json' \
  "$REPO_ROOT/vps-stack/" "${ADMIN_USER}@${VPS_IP}:${STAGE}/vps-stack/"

rsync -az --delete \
  -e "$RSYNC_SSH_CMD" \
  "$REPO_ROOT/vps/" "${ADMIN_USER}@${VPS_IP}:${STAGE}/vps/"

if [[ -n "${FRONTIER_OWNER_VOICE_DIR:-}" && -f "${FRONTIER_OWNER_VOICE_DIR}/APPROACH.md" ]]; then
  scp "${SSH_OPTS[@]}" "${FRONTIER_OWNER_VOICE_DIR}/APPROACH.md" "${ADMIN_USER}@${VPS_IP}:${STAGE}/owner-voice/"
  if [[ -f "${FRONTIER_OWNER_VOICE_DIR}/PYRAMID.md" ]]; then
    scp "${SSH_OPTS[@]}" "${FRONTIER_OWNER_VOICE_DIR}/PYRAMID.md" "${ADMIN_USER}@${VPS_IP}:${STAGE}/owner-voice/"
  fi
fi

if [[ -n "${FRONTIER_ARCHITECT_LOCAL_CONFIG:-}" && -f "${FRONTIER_ARCHITECT_LOCAL_CONFIG}" ]]; then
  scp "${SSH_OPTS[@]}" "${FRONTIER_ARCHITECT_LOCAL_CONFIG}" "${ADMIN_USER}@${VPS_IP}:${STAGE}/local-instance/config.local.json"
fi

scp "${SSH_OPTS[@]}" "$PUB_KEY_FILE" "${ADMIN_USER}@${VPS_IP}:${STAGE}/client.pub"

GIT_NAME_B64=$(printf '%s' "$GIT_USER_NAME" | base64 | tr -d '\r\n')
GIT_EMAIL_B64=$(printf '%s' "$GIT_USER_EMAIL" | base64 | tr -d '\r\n')

REMOTE_ARGS_Q=$(python3 -c 'import shlex,sys; print(" ".join(shlex.quote(a) for a in sys.argv[1:]))' \
  "$VPS_IP" "$ADMIN_USER" "$EXPECTED_CF_LOC" "$EXPECTED_TZ" "$VPS_LOCALE" "$CLAUDE_LANGUAGE" \
  "$GIT_NAME_B64" "$GIT_EMAIL_B64" "$MAC_HASH_SALT" "$MAC_HASH_USERID" "$MAC_HASH_ANONID" "$MAC_HASH_MACHINEID" "$STAGE" "$FRONTIER_PROFILE")

ssh "${SSH_OPTS[@]}" "${ADMIN_USER}@${VPS_IP}" \
  "SUDO=''; [ \$(id -u) -eq 0 ] || SUDO=sudo; exec \$SUDO bash -s -- ${REMOTE_ARGS_Q}" <<'REMOTE_EOF'
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
VPS_IP="$1"
ADMIN_USER="$2"
EXPECTED_CF_LOC="$3"
EXPECTED_TZ="$4"
VPS_LOCALE="$5"
CLAUDE_LANGUAGE="$6"
GIT_NAME_B64="$7"
GIT_EMAIL_B64="$8"
MAC_HASH_SALT="$9"
MAC_HASH_USERID="${10}"
MAC_HASH_ANONID="${11}"
MAC_HASH_MACHINEID="${12}"
STAGE="${13}"
REQ_PROFILE="${14:-auto}"
TOOL_TMP="$(mktemp -d /root/.frontier-tools.XXXXXX)"
chmod 700 "$TOOL_TMP"
trap 'rm -rf "$STAGE" "$TOOL_TMP"' EXIT

MEM_MB=$(awk '/^MemTotal:/{printf "%d", $2/1024}' /proc/meminfo 2>/dev/null || echo 4096)
if [[ "$REQ_PROFILE" == "auto" ]]; then
  if (( MEM_MB < 3500 )); then
    RESOLVED_PROFILE="core"
    echo "--- Low-RAM server (${MEM_MB} MiB): using 'core' profile (set FRONTIER_PROFILE=full to install LibreOffice/Playwright/Whisper) ---"
  else
    RESOLVED_PROFILE="full"
  fi
else
  RESOLVED_PROFILE="$REQ_PROFILE"
fi

UNAME_M=$(uname -m)
case "$UNAME_M" in
  x86_64|amd64)
    NODE_ARCH="x64"; RUST_ARCH="x86_64"; GO_ARCH="amd64"; LP_ARCH="x86_64" ;;
  aarch64|arm64)
    NODE_ARCH="arm64"; RUST_ARCH="aarch64"; GO_ARCH="arm64"; LP_ARCH="aarch64" ;;
  *)
    echo "Unsupported Linux CPU architecture: $UNAME_M" >&2; exit 1 ;;
esac
echo "--- Architecture detected: ${UNAME_M} (node=${NODE_ARCH}, rust=${RUST_ARCH}, go=${GO_ARCH}) ---"

echo "--- [1/8] Timezone, locales, NTP (chrony), DNS (Domains=~.) & boot-safe IPv6 lock ---"
timedatectl set-timezone "$EXPECTED_TZ"
install -d -m 755 /etc/sysctl.d /etc/modules-load.d /etc/systemd/resolved.conf.d /etc/ssh/sshd_config.d /etc/systemd/system/ssh.socket.d

printf 'tcp_bbr\n' > /etc/modules-load.d/99-bbr.conf
modprobe tcp_bbr 2>/dev/null || true

install -m 644 "$STAGE/iac/configs/sysctl-99-cc-hygiene.conf" /etc/sysctl.d/99-cc-hygiene.conf
sysctl --system >/dev/null 2>&1 || true

# Remove any legacy GRUB ipv6.disable=1 drop-in (breaks cloud-init/Netplan dual-stack boot on OVH/Ubuntu)
if [[ -f /etc/default/grub.d/99-disable-ipv6.cfg ]]; then
  rm -f /etc/default/grub.d/99-disable-ipv6.cfg
  update-grub >/dev/null 2>&1 || true
fi

install -d -m 755 /usr/local/libexec /etc/profile.d
install -m 755 "$STAGE/iac/configs/cc-ipv6-lock.sh" /usr/local/libexec/cc-ipv6-lock
install -m 644 "$STAGE/iac/configs/cc-ipv6-lock.service" /etc/systemd/system/cc-ipv6-lock.service
systemctl daemon-reload
systemctl reenable cc-ipv6-lock.service
systemctl restart cc-ipv6-lock.service

cat > /etc/profile.d/00-frontier-locale.sh <<PEOF
# Managed by Frontier: enforce server timezone/locale and strip client SSH IP metadata
export TZ="${EXPECTED_TZ}"
export LANG="${VPS_LOCALE}"
unset SSH_CONNECTION SSH_CLIENT SSH_TTY LANGUAGE
for _frontier_lc in \$(compgen -v LC_ 2>/dev/null || true); do
  unset "\$_frontier_lc"
done
unset _frontier_lc
PEOF
chmod 644 /etc/profile.d/00-frontier-locale.sh

echo "--- [2/8] APT packages (profile=${RESOLVED_PROFILE}, core + mosh + chrony + QA tools) ---"
apt-get update -qq
APT_PKGS=(
  chrony nftables tmux mosh autossh xvfb openbox at-spi2-core libatk-adaptor xclip wl-clipboard qrencode age git gh rsync gcc libc6-dev
  dbus-user-session systemd-resolved
  ripgrep fd-find jq ffmpeg tesseract-ocr tesseract-ocr-eng
  qpdf pandoc shellcheck btop bat fzf
  fonts-noto-core fonts-liberation fonts-dejavu-core
  python3-venv python3-pip unzip xz-utils curl ca-certificates locales acl
)
if [[ "$RESOLVED_PROFILE" == "full" || "$CLAUDE_LANGUAGE" == "russian" ]]; then
  APT_PKGS+=(tesseract-ocr-rus)
fi
if [[ "$RESOLVED_PROFILE" == "full" ]]; then
  APT_PKGS+=(libreoffice-writer libreoffice-calc libreoffice-impress)
fi
for opt_pkg in hurl git-delta; do
  if apt-cache show "$opt_pkg" >/dev/null 2>&1; then
    APT_PKGS+=("$opt_pkg")
  fi
done
apt-get install -y -qq "${APT_PKGS[@]}"

systemctl enable --now chrony || true
install -m 644 "$STAGE/iac/configs/resolved-99-frontier.conf" /etc/systemd/resolved.conf.d/99-frontier.conf
if [[ -f /etc/locale.gen ]]; then
  sed -i -E 's/^#[[:space:]]*(en_US\.UTF-8[[:space:]]+UTF-8)/\1/' /etc/locale.gen
fi
locale-gen >/dev/null 2>&1 || locale-gen en_US.UTF-8 >/dev/null 2>&1 || true
update-locale LANG=en_US.UTF-8 >/dev/null 2>&1 || true
python3 - "$EXPECTED_TZ" "$VPS_LOCALE" <<'PY'
import os, sys
tz, loc = sys.argv[1:3]
p = "/etc/environment"
lines = []
if os.path.isfile(p):
    for line in open(p, encoding="utf-8"):
        if not line.startswith(("TZ=", "LANG=", "LC_ALL=")):
            lines.append(line)
lines.append(f"LANG={loc}\n")
lines.append(f"TZ={tz}\n")
with open(p, "w", encoding="utf-8") as f:
    f.writelines(lines)
os.chmod(p, 0o644)
PY
systemctl enable --now systemd-resolved 2>/dev/null || true
systemctl restart systemd-resolved 2>/dev/null || true
if [[ -f /run/systemd/resolve/stub-resolv.conf ]]; then
  ln -sf /run/systemd/resolve/stub-resolv.conf /etc/resolv.conf
fi
systemctl restart cc-ipv6-lock.service 2>/dev/null || true
ln -sf /usr/bin/fdfind /usr/local/bin/fd || true
[[ -x /usr/bin/batcat && ! -x /usr/local/bin/bat ]] && ln -sf /usr/bin/batcat /usr/local/bin/bat || true

echo "--- [3/8] Hardened nftables firewall & IPv4-only OpenSSH socket ---"
if command -v ufw >/dev/null 2>&1; then
  ufw --force disable >/dev/null 2>&1 || true
fi
systemctl disable --now ufw 2>/dev/null || true
install -m 644 "$STAGE/iac/configs/nftables.conf" /etc/nftables.conf
nft -c -f /etc/nftables.conf
systemctl enable --now nftables
nft -f /etc/nftables.conf

if [[ -f /etc/ssh/sshd_config ]]; then
  sed -i -E 's/^([[:space:]]*AcceptEnv[[:space:]])/# \1/' /etc/ssh/sshd_config
fi
shopt -s nullglob
for ssh_drop in /etc/ssh/sshd_config.d/*.conf; do
  [[ "$(basename "$ssh_drop")" == "00-frontier.conf" ]] && continue
  sed -i -E 's/^([[:space:]]*AcceptEnv[[:space:]])/# \1/' "$ssh_drop"
done
shopt -u nullglob
PERMIT_ROOT="no"
[[ "$ADMIN_USER" == "root" ]] && PERMIT_ROOT="prohibit-password"
SSH_PORT_443=1
if ss -H -tlnp 'sport = :443' 2>/dev/null | grep -vqE 'sshd|systemd'; then
  SSH_PORT_443=0
fi
SSH_PENALTIES=""
if sshd -t -o "PerSourcePenalties=no" >/dev/null 2>&1; then
  SSH_PENALTIES="PerSourcePenalties no"
fi
if [[ -f /etc/ssh/sshd_config.d/00-frontier.conf ]]; then
  cp -a /etc/ssh/sshd_config.d/00-frontier.conf "$TOOL_TMP/00-frontier.conf.prev"
fi
python3 - "$STAGE/iac/configs/sshd-00-frontier.conf" "$TOOL_TMP/00-frontier.conf.new" "$ADMIN_USER" "$PERMIT_ROOT" "$EXPECTED_TZ" "$SSH_PORT_443" "$SSH_PENALTIES" <<'PY'
import sys
src, dst, admin, permit, tz, p443, penalties = sys.argv[1:8]
ports_blk = "Port 22\nPort 443" if p443 == "1" else "Port 22"
txt = open(src, encoding="utf-8").read()
txt = (
    txt.replace("__SSH_PORTS__", ports_blk)
       .replace("__SSH_PENALTIES__", penalties)
       .replace("__ADMIN_USER__", admin)
       .replace("__PERMIT_ROOT_LOGIN__", permit)
       .replace("__EXPECTED_TZ__", tz)
)
open(dst, "w", encoding="utf-8").write(txt)
PY
install -m 644 "$TOOL_TMP/00-frontier.conf.new" /etc/ssh/sshd_config.d/00-frontier.conf
rm -f /etc/ssh/sshd_config.d/99-frontier.conf /etc/systemd/system/ssh.socket.d/99-ipv4-only.conf
install -d -m 755 /etc/systemd/system/ssh.socket.d
if (( SSH_PORT_443 == 1 )); then
  install -m 644 "$STAGE/iac/configs/ssh-socket-ipv4.conf" /etc/systemd/system/ssh.socket.d/zz-frontier-ipv4.conf
else
  printf '[Socket]\nListenStream=\nListenStream=0.0.0.0:22\n' > /etc/systemd/system/ssh.socket.d/zz-frontier-ipv4.conf
  chmod 644 /etc/systemd/system/ssh.socket.d/zz-frontier-ipv4.conf
fi
for login_log in /var/log/wtmp /var/log/btmp /var/log/lastlog /run/utmp; do
  if [[ -f "$login_log" ]]; then
    chown root:utmp "$login_log" 2>/dev/null || true
    chmod 640 "$login_log" 2>/dev/null || true
  fi
done
if ! sshd -t; then
  if [[ -f "$TOOL_TMP/00-frontier.conf.prev" ]]; then
    cp -a "$TOOL_TMP/00-frontier.conf.prev" /etc/ssh/sshd_config.d/00-frontier.conf
  else
    rm -f /etc/ssh/sshd_config.d/00-frontier.conf
  fi
  exit 1
fi
systemctl daemon-reload
if systemctl is-active --quiet ssh.socket; then
  systemctl restart ssh.socket
fi
systemctl reload ssh 2>/dev/null || systemctl restart ssh 2>/dev/null || true

echo "--- [4/8] Users & privilege separation (admin / architect token-proxy / claude agent) ---"
if ! id -u claude >/dev/null 2>&1; then
  useradd -m -s /bin/bash -c "Claude Code User" claude
fi
deluser claude sudo 2>/dev/null || true
rm -f /etc/sudoers.d/claude

if ! id -u architect >/dev/null 2>&1; then
  useradd --system --create-home --home-dir /var/lib/architect --shell /usr/sbin/nologin architect
fi

CLAUDE_UID=$(id -u claude)
loginctl enable-linger claude || true
sudo -u claude -H bash -lc '
set -euo pipefail
mkdir -p "$HOME/.ssh" "$HOME/.frontier/inbox" "$HOME/projects" "$HOME/frontier" "$HOME/.architect/state" "$HOME/.architect/logs"
chmod 700 "$HOME/.ssh" "$HOME/.frontier" "$HOME/.frontier/inbox" "$HOME/.architect" "$HOME/.architect/state" "$HOME/.architect/logs"
'
sudo -u claude -H bash -lc '
set -euo pipefail
umask 077
touch "$HOME/.ssh/authorized_keys"
cat >> "$HOME/.ssh/authorized_keys"
sort -u "$HOME/.ssh/authorized_keys" -o "$HOME/.ssh/authorized_keys"
chmod 600 "$HOME/.ssh/authorized_keys"
' < "$STAGE/client.pub"

# Dedicated VPS GitHub Ed25519 key (preserves any existing extra keys untouched)
if ! sudo -u claude -H test -f /home/claude/.ssh/id_ed25519_github; then
  sudo -u claude -H ssh-keygen -t ed25519 -a 64 -f /home/claude/.ssh/id_ed25519_github -N "" -C "frontier-vps-github" >/dev/null
fi
if ! sudo -u claude -H grep -q '^github.com ' /home/claude/.ssh/known_hosts 2>/dev/null; then
  if ssh-keyscan -t ed25519 github.com 2>/dev/null > "$TOOL_TMP/github.pub" && [[ -s "$TOOL_TMP/github.pub" ]]; then
    GH_FP=$(ssh-keygen -lf "$TOOL_TMP/github.pub" | awk '{print $2; exit}')
    if [[ "$GH_FP" == "SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU" ]]; then
      sudo -u claude -H bash -lc '
set -euo pipefail
cat >> "$HOME/.ssh/known_hosts"
chmod 644 "$HOME/.ssh/known_hosts"
' < "$TOOL_TMP/github.pub"
    else
      echo "WARNING: unexpected github.com Ed25519 fingerprint ($GH_FP); skipping known_hosts append" >&2
    fi
  fi
fi

# Token isolation directory: private/ is architect:architect 0700 (unreadable by claude)
install -d -m 750 -o architect -g claude /etc/architect-secrets
install -d -m 700 -o architect -g architect /etc/architect-secrets/private
if [[ ! -f /etc/architect-secrets/hook.secret ]]; then
  python3 -c 'import secrets; print(secrets.token_hex(32))' > /etc/architect-secrets/hook.secret
  chown architect:claude /etc/architect-secrets/hook.secret
  chmod 640 /etc/architect-secrets/hook.secret
fi

echo "--- [5/8] Upstream toolchains (${UNAME_M}: Node 24 SHA256, Bun, uv, Typst, DuckDB, qsv, yq, odiff, lighthouse) ---"
chown root:root /usr/local/bin /usr/local/lib 2>/dev/null || true
chmod 755 /usr/local/bin /usr/local/lib 2>/dev/null || true
if [[ ! -x /usr/local/bin/node ]]; then
  SHASUMS=$(curl -4 -fsSL https://nodejs.org/dist/latest-v24.x/SHASUMS256.txt)
  NODE_LINE=$(printf '%s\n' "$SHASUMS" | grep -m1 "linux-${NODE_ARCH}.tar.xz")
  NODE_SHA=$(printf '%s\n' "$NODE_LINE" | awk '{print $1}')
  NODE_VER=$(printf '%s\n' "$NODE_LINE" | awk '{print $2}')
  curl -4 -fsSL "https://nodejs.org/dist/latest-v24.x/${NODE_VER}" -o "$TOOL_TMP/node24.tar.xz"
  echo "${NODE_SHA}  ${TOOL_TMP}/node24.tar.xz" | sha256sum -c - >/dev/null
  tar -xJf "$TOOL_TMP/node24.tar.xz" -C /usr/local --strip-components=1
  rm -f "$TOOL_TMP/node24.tar.xz"
fi

if [[ ! -x /usr/local/bin/bun ]]; then
  curl -4 -fsSL https://bun.sh/install | env BUN_INSTALL=/usr/local bash >/dev/null
  chmod 755 /usr/local/bin/bun
fi

if [[ ! -x /usr/local/bin/uv ]]; then
  curl -4 -LsSf https://astral.sh/uv/install.sh | env UV_INSTALL_DIR=/usr/local/bin sh >/dev/null
fi

if [[ ! -x /usr/local/bin/typst ]]; then
  curl -4 -fsSL "https://github.com/typst/typst/releases/latest/download/typst-${RUST_ARCH}-unknown-linux-musl.tar.xz" -o "$TOOL_TMP/typst.tar.xz"
  tar -xJf "$TOOL_TMP/typst.tar.xz" -C "$TOOL_TMP"
  install -m 755 "$TOOL_TMP"/typst-*/typst /usr/local/bin/typst
  rm -rf "$TOOL_TMP/typst.tar.xz" "$TOOL_TMP"/typst-*
fi

if [[ ! -x /usr/local/bin/duckdb ]]; then
  mkdir -p "$TOOL_TMP/duckdb_home"
  curl -4 -fsSL https://install.duckdb.org | env HOME="$TOOL_TMP/duckdb_home" sh >/dev/null
  install -m 755 "$TOOL_TMP/duckdb_home/.duckdb/cli/latest/duckdb" /usr/local/bin/duckdb
  rm -rf "$TOOL_TMP/duckdb_home"
fi

if [[ ! -x /usr/local/bin/qsv ]]; then
  QSV_TAG=$(curl -4 -fsSLI -o /dev/null -w '%{url_effective}' https://github.com/dathere/qsv/releases/latest | awk -F/ '{print $NF}')
  if [[ -n "$QSV_TAG" ]]; then
    curl -4 -fsSL "https://github.com/dathere/qsv/releases/download/${QSV_TAG}/qsv-${QSV_TAG}-${RUST_ARCH}-unknown-linux-musl.zip" -o "$TOOL_TMP/qsv.zip" 2>/dev/null || \
      curl -4 -fsSL "https://github.com/dathere/qsv/releases/download/${QSV_TAG}/qsv-${QSV_TAG}-${RUST_ARCH}-unknown-linux-gnu.zip" -o "$TOOL_TMP/qsv.zip" 2>/dev/null || true
    if [[ -s "$TOOL_TMP/qsv.zip" ]]; then
      unzip -qo "$TOOL_TMP/qsv.zip" -d "$TOOL_TMP/qsv_ext"
      QSV_BIN=$(find "$TOOL_TMP/qsv_ext" -maxdepth 2 -type f -name 'qsv' | head -n1)
      [[ -n "$QSV_BIN" ]] && install -m 755 "$QSV_BIN" /usr/local/bin/qsv
    fi
    rm -rf "$TOOL_TMP/qsv.zip" "$TOOL_TMP/qsv_ext"
  fi
fi

if [[ ! -x /usr/local/bin/yq ]]; then
  curl -4 -fsSL "https://github.com/mikefarah/yq/releases/latest/download/yq_linux_${GO_ARCH}" -o "$TOOL_TMP/yq_bin" && \
    install -m 755 "$TOOL_TMP/yq_bin" /usr/local/bin/yq && rm -f "$TOOL_TMP/yq_bin" || true
fi

if ! command -v hurl >/dev/null 2>&1; then
  HURL_TAG=$(curl -4 -fsSLI -o /dev/null -w '%{url_effective}' https://github.com/Orange-OpenSource/hurl/releases/latest | awk -F/ '{print $NF}')
  if [[ -n "$HURL_TAG" ]]; then
    curl -4 -fsSL "https://github.com/Orange-OpenSource/hurl/releases/download/${HURL_TAG}/hurl-${HURL_TAG}-${RUST_ARCH}-unknown-linux-gnu.tar.gz" -o "$TOOL_TMP/hurl.tar.gz" 2>/dev/null || true
    if [[ -s "$TOOL_TMP/hurl.tar.gz" ]]; then
      mkdir -p "$TOOL_TMP/hurl_ext" && tar -xzf "$TOOL_TMP/hurl.tar.gz" -C "$TOOL_TMP/hurl_ext" 2>/dev/null || true
      HURL_BIN=$(find "$TOOL_TMP/hurl_ext" -type f -name 'hurl' | head -n1)
      [[ -n "$HURL_BIN" ]] && install -m 755 "$HURL_BIN" /usr/local/bin/hurl || true
    fi
    rm -rf "$TOOL_TMP/hurl.tar.gz" "$TOOL_TMP/hurl_ext"
  fi
fi
if [[ -x /usr/local/bin/hurl ]] && ! /usr/local/bin/hurl --version >/dev/null 2>&1; then
  rm -f /usr/local/bin/hurl /usr/local/bin/hurlfmt
fi

if [[ ! -x /usr/local/bin/odiff ]]; then
  npm install -g --prefix /usr/local odiff-bin >/dev/null 2>&1 || true
fi

if [[ "$RESOLVED_PROFILE" == "full" && ! -x /usr/local/bin/lighthouse ]]; then
  npm install -g --prefix /usr/local lighthouse >/dev/null 2>&1 || true
fi

if [[ ! -x /usr/local/bin/agent-browser ]]; then
  npm install -g --prefix /usr/local agent-browser >/dev/null 2>&1 || true
fi

if [[ ! -x /usr/local/bin/lightpanda ]]; then
  curl -4 -fsSL "https://github.com/lightpanda-io/browser/releases/download/nightly/lightpanda-${LP_ARCH}-linux" -o "$TOOL_TMP/lightpanda" 2>/dev/null && \
    [[ -s "$TOOL_TMP/lightpanda" ]] && install -m 755 "$TOOL_TMP/lightpanda" /usr/local/bin/lightpanda || true
  rm -f "$TOOL_TMP/lightpanda"
fi

echo "--- [6/8] Root-owned Python 3.12 QA venv + Root-staged Official Claude Code binary ---"
install -d -m 755 /opt/frontier/qa-venv /opt/frontier/uv-python /opt/frontier/playwright-browsers /opt/frontier/whisper-cache /usr/local/lib/frontier
chown claude:claude /opt/frontier/whisper-cache

export UV_PYTHON_INSTALL_DIR="/opt/frontier/uv-python"
if [[ ! -x /opt/frontier/qa-venv/bin/python ]]; then
  /usr/local/bin/uv python install 3.12
  /usr/local/bin/uv venv --python 3.12 /opt/frontier/qa-venv
fi
if ! /opt/frontier/qa-venv/bin/python -c "import fitz, playwright, faster_whisper, markitdown, openpyxl, docx" 2>/dev/null; then
  /usr/local/bin/uv pip install --python /opt/frontier/qa-venv/bin/python pymupdf playwright faster-whisper markitdown openpyxl python-docx
fi
chmod -R a+rX /opt/frontier/uv-python /opt/frontier/qa-venv
ln -sf /opt/frontier/qa-venv/bin/markitdown /usr/local/bin/markitdown

# Install the official native Claude Code binary inside an isolated root-owned 0700 stage
# (root never copies or follows symlinks inside the unprivileged claude home directory)
if [[ ! -x /usr/local/lib/frontier/claude-real ]]; then
  CLAUDE_STAGE_HOME="$TOOL_TMP/claude-home"
  mkdir -p "$CLAUDE_STAGE_HOME"
  chmod 700 "$CLAUDE_STAGE_HOME"
  curl -4 -fsSL https://claude.ai/install.sh | env -u SUDO_USER -u SUDO_UID -u SUDO_GID CLAUDE_INSTALL_ALLOW_SUDO=1 HOME="$CLAUDE_STAGE_HOME" PATH="/usr/local/bin:/usr/bin:/bin" bash
  CANDIDATE="$CLAUDE_STAGE_HOME/.local/bin/claude"
  if [[ -e "$CANDIDATE" ]]; then
    SRC_CLAUDE=$(realpath "$CANDIDATE")
    if [[ "$SRC_CLAUDE" == "$CLAUDE_STAGE_HOME/"* && -f "$SRC_CLAUDE" && ! -L "$SRC_CLAUDE" ]]; then
      python3 -c 'import sys; d=open(sys.argv[1],"rb").read(4); assert d == b"\x7fELF", "not an ELF binary"' "$SRC_CLAUDE"
      install -m 755 -o root -g root "$SRC_CLAUDE" /usr/local/lib/frontier/claude-real
    fi
  fi
fi
sudo -u claude -H rm -f /home/claude/.local/bin/claude /home/claude/.local/bin/claude-real

if [[ ! -x /usr/local/lib/frontier/claude-real ]] || ! /usr/local/lib/frontier/claude-real --version >/dev/null 2>&1; then
  echo "ERROR: Official native Claude Code binary failed verification at /usr/local/lib/frontier/claude-real" >&2
  exit 1
fi

if [[ "$RESOLVED_PROFILE" == "full" ]]; then
  PLAYWRIGHT_BROWSERS_PATH=/opt/frontier/playwright-browsers \
    /opt/frontier/qa-venv/bin/playwright install-deps chromium webkit >/dev/null 2>&1 || true
  PLAYWRIGHT_BROWSERS_PATH=/opt/frontier/playwright-browsers \
    /opt/frontier/qa-venv/bin/playwright install chromium webkit >/dev/null 2>&1 || true
  chown -R root:root /opt/frontier/playwright-browsers
  chmod -R a+rX /opt/frontier/playwright-browsers

  sudo -u claude -H env HF_HOME=/opt/frontier/whisper-cache \
    /opt/frontier/qa-venv/bin/python -c '
from faster_whisper import WhisperModel
WhisperModel("small", device="cpu", compute_type="int8")
print("WHISPER_MODEL_CACHED_OK")
' >/dev/null 2>&1 || true
fi

echo "--- [7/8] Install owner-mechanisms, architect-linux, VPS helpers & immutable settings.json ---"
install -d -m 755 /opt/frontier /opt/frontier/releases /usr/local/libexec /var/log/cc-hygiene /etc/cc-hygiene /run/cc-hygiene
if [[ ! -L /opt/frontier/current ]]; then
  BOOT_REL="/opt/frontier/releases/bootstrap"
  install -d -m 755 "$BOOT_REL/vps-stack/owner-mechanisms" "$BOOT_REL/vps-stack/architect-linux" "$BOOT_REL/vps" "$BOOT_REL/iac"
  rsync -a --delete "$STAGE/vps-stack/owner-mechanisms/" "$BOOT_REL/vps-stack/owner-mechanisms/"
  rsync -a --delete "$STAGE/vps-stack/architect-linux/" "$BOOT_REL/vps-stack/architect-linux/"
  rsync -a --delete "$STAGE/vps/" "$BOOT_REL/vps/"
  rsync -a --delete "$STAGE/iac/" "$BOOT_REL/iac/"
  chmod 755 "$BOOT_REL"/vps-stack/owner-mechanisms/hooks/*.py "$BOOT_REL"/vps-stack/architect-linux/bin/arch "$BOOT_REL"/vps/bin/* "$BOOT_REL"/iac/cc-hygiene.sh
  (cd "$BOOT_REL/vps-stack/architect-linux" && /usr/local/bin/bun install --production --frozen-lockfile --ignore-scripts)
  python3 -c 'import datetime,json,sys; open(sys.argv[1],"w",encoding="utf-8").write(json.dumps({"commit":"bootstrap","shortCommit":"bootstrap","deployedAtUtc":datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")},indent=2)+"\n")' "$BOOT_REL/RELEASE.json"
  chown -R root:root "$BOOT_REL"
  ln -sfn "$BOOT_REL" /opt/frontier/current
  rm -rf /opt/frontier/owner-mechanisms /opt/frontier/architect-linux
  ln -sfn /opt/frontier/current/vps-stack/owner-mechanisms /opt/frontier/owner-mechanisms
  ln -sfn /opt/frontier/current/vps-stack/architect-linux /opt/frontier/architect-linux
fi
PLAYWRIGHT_BROWSERS_PATH=/opt/frontier/playwright-browsers \
  /usr/local/bin/bun x --cwd /opt/frontier/architect-linux playwright-core install chromium webkit >/dev/null 2>&1 || true
chmod -R a+rX /opt/frontier/playwright-browsers /opt/frontier/whisper-cache || true
ln -sf /opt/frontier/architect-linux/bin/arch /usr/local/bin/archi

# Lock Architect config inside root/architect-owned /etc/architect-secrets/config.local.json (0640 root:claude)
# so unprivileged `claude` cannot bypass chattr +i by renaming its own ~/.architect directory.
if [[ -f "$STAGE/local-instance/config.local.json" ]]; then
  install -m 640 -o root -g claude "$STAGE/local-instance/config.local.json" /etc/architect-secrets/config.local.json
elif [[ ! -f /etc/architect-secrets/config.local.json ]]; then
  if [[ -f /home/claude/.architect/config.local.json && ! -L /home/claude/.architect/config.local.json && "$(stat -c %u /home/claude/.architect/config.local.json 2>/dev/null || echo 9999)" == "0" ]]; then
    install -m 640 -o root -g claude /home/claude/.architect/config.local.json /etc/architect-secrets/config.local.json
  else
    install -m 640 -o root -g claude "$STAGE/iac/configs/architect-vps.config.json" /etc/architect-secrets/config.local.json
  fi
else
  chown root:claude /etc/architect-secrets/config.local.json
  chmod 640 /etc/architect-secrets/config.local.json
fi
if [[ -x /usr/local/libexec/cc-safe-write ]]; then
  /usr/bin/python3 -I /usr/local/libexec/cc-safe-write --unlink /home/claude ".architect/config.local.json" || true
fi

install -d -m 755 -o root -g root /etc/claude-code /etc/claude-code/owner-voice
if [[ -f "$STAGE/owner-voice/APPROACH.md" ]]; then
  install -m 644 -o root -g claude "$STAGE/owner-voice/APPROACH.md" /etc/claude-code/owner-voice/APPROACH.md
  if [[ -f "$STAGE/owner-voice/PYRAMID.md" ]]; then
    install -m 644 -o root -g claude "$STAGE/owner-voice/PYRAMID.md" /etc/claude-code/owner-voice/PYRAMID.md
  fi
fi

# Install SHA256-pinned Linux cua-driver 0.86.0 binary (x86_64/aarch64) directly from GitHub Releases (no curl | bash)
if [[ ! -x /usr/local/bin/cua-driver ]]; then
  CUA_VER="0.86.0"
  CUA_ARCH=""
  CUA_TAR=""
  CUA_SHA=""
  case "$(uname -m)" in
    x86_64)
      CUA_ARCH="x86_64"
      CUA_TAR="cua-driver-rs-${CUA_VER}-linux-x86_64-cli.tar.gz"
      CUA_SHA="901f5db705e49314663be4c26540cded38ec748145dc937aaafb05effb2436c4"
      ;;
    aarch64|arm64)
      CUA_ARCH="arm64"
      CUA_TAR="cua-driver-rs-${CUA_VER}-linux-arm64-cli.tar.gz"
      CUA_SHA="3cb50f545d8b2a0f931de4269a15d0b115910560f200836759b4ee5880cadb20"
      ;;
  esac
  if [[ -n "$CUA_TAR" ]]; then
    CUA_TMP="$(mktemp -d /run/frontier-cua-install.XXXXXX)"
    chmod 700 "$CUA_TMP"
    if curl -4 -fsSL --max-time 45 \
      "https://github.com/trycua/cua/releases/download/cua-driver-rs-v${CUA_VER}/${CUA_TAR}" \
      -o "$CUA_TMP/${CUA_TAR}" \
      && printf '%s  %s\n' "$CUA_SHA" "$CUA_TMP/${CUA_TAR}" | sha256sum -c - >/dev/null 2>&1; then
      mkdir -p "$CUA_TMP/extract"
      tar -xzf "$CUA_TMP/${CUA_TAR}" -C "$CUA_TMP/extract"
      CUA_BIN="$(find "$CUA_TMP/extract" -maxdepth 3 -type f -name cua-driver | head -n 1 || true)"
      if [[ -n "$CUA_BIN" ]] && [[ "$(head -c 4 "$CUA_BIN" | od -An -tx1 | tr -d ' \n')" == "7f454c46" ]]; then
        install -d -m 755 -o root -g root "/opt/frontier/cua-driver/packages/releases/${CUA_VER}-${CUA_ARCH}" "/opt/frontier/cua-driver/packages/current"
        install -m 755 -o root -g root "$CUA_BIN" "/opt/frontier/cua-driver/packages/releases/${CUA_VER}-${CUA_ARCH}/cua-driver"
        ln -sfn "../releases/${CUA_VER}-${CUA_ARCH}/cua-driver" /opt/frontier/cua-driver/packages/current/cua-driver
        ln -sfn /opt/frontier/cua-driver/packages/current/cua-driver /usr/local/bin/cua-driver
      fi
    fi
    rm -rf "$CUA_TMP"
  fi
fi

install -m 755 "$STAGE/vps/bin/xdg-open" /usr/local/bin/xdg-open
ln -sf /usr/local/bin/xdg-open /usr/local/bin/open
ln -sf /usr/local/bin/xdg-open /usr/local/bin/to-mac
if [[ -f "$STAGE/iac/configs/mosh_nodf.c" ]] && command -v gcc >/dev/null 2>&1; then
  install -d -m 755 -o root -g root /usr/local/lib/frontier
  gcc -shared -fPIC -O2 -Wall -Wextra "$STAGE/iac/configs/mosh_nodf.c" -o /usr/local/lib/frontier/.libmosh_nodf.so.new -ldl
  chown root:root /usr/local/lib/frontier/.libmosh_nodf.so.new
  chmod 755 /usr/local/lib/frontier/.libmosh_nodf.so.new
  mv -Tf /usr/local/lib/frontier/.libmosh_nodf.so.new /usr/local/lib/frontier/libmosh_nodf.so
fi
install -m 755 "$STAGE/vps/bin/code" /usr/local/bin/code
ln -sf /usr/local/bin/code /usr/local/bin/cursor
install -m 755 "$STAGE/vps/bin/pbcopy" /usr/local/bin/pbcopy
install -m 755 "$STAGE/vps/bin/pbpaste" /usr/local/bin/pbpaste
install -m 755 "$STAGE/vps/bin/cc-notify" /usr/local/bin/cc-notify
install -m 755 "$STAGE/vps/bin/cc-prompt-guard.py" /usr/local/bin/cc-prompt-guard.py
install -m 755 "$STAGE/vps/bin/cc-visual-inspect" /usr/local/bin/cc-visual-inspect
install -m 755 "$STAGE/vps/bin/cc-e2e-audit" /usr/local/bin/cc-e2e-audit
install -m 755 "$STAGE/vps/bin/cc-whisper" /usr/local/bin/cc-whisper
install -m 755 "$STAGE/vps/bin/cc-cua-mcp" /usr/local/bin/cc-cua-mcp
[[ -f "$STAGE/vps/bin/cc-x11-clip-sync.py" ]] && install -m 755 "$STAGE/vps/bin/cc-x11-clip-sync.py" /usr/local/bin/cc-x11-clip-sync
rm -f /etc/tmpfiles.d/frontier-inbox.conf
if [[ ! -L /home/claude && ! -L /home/claude/.config && -d /home/claude/.config && "$(stat -c %u /home/claude/.config 2>/dev/null || echo 1)" == "0" ]]; then
  chown -R --no-dereference claude:claude /home/claude/.config
fi
sudo -u claude -H bash -lc '
set -euo pipefail
mkdir -p "$HOME/.config/user-tmpfiles.d"
cat > "$HOME/.config/user-tmpfiles.d/frontier-inbox.conf"
chmod 644 "$HOME/.config/user-tmpfiles.d/frontier-inbox.conf"
' < "$STAGE/iac/configs/frontier-tmpfiles.conf"
sed "s|__EXPECTED_TZ__|${EXPECTED_TZ}|g" "$STAGE/iac/configs/claude-wrapper.sh" > /usr/local/bin/claude
chmod 755 /usr/local/bin/claude
install -m 755 "$STAGE/iac/cc-hygiene.sh" /usr/local/bin/cc-hygiene
install -m 750 -o root -g architect "$STAGE/iac/configs/cc-hygiene-alert.sh" /usr/local/libexec/cc-hygiene-alert
install -m 755 -o root -g root "$STAGE/iac/configs/cc-safe-write.py" /usr/local/libexec/cc-safe-write

# Enforce claudeCode.claudeProcessWrapper for VS Code & Cursor Remote-SSH graphical Claude panels (runs unprivileged as claude)
sudo -u claude -H python3 - <<'VSCODE_PY'
import json, os, tempfile
from pathlib import Path

home = Path.home()
if home.is_symlink():
    raise SystemExit("symlink at home")

for root_name in (".vscode-server", ".cursor-server"):
    cur = home
    safe = True
    for part in (root_name, "data", "Machine"):
        cur = cur / part
        if cur.is_symlink():
            safe = False
            break
        if not cur.exists():
            cur.mkdir(mode=0o750)
    if not safe:
        continue
    cfg = cur / "settings.json"
    if cfg.is_symlink():
        continue
    data = {}
    if cfg.is_file():
        try:
            loaded = json.loads(cfg.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                data = loaded
        except Exception:
            data = {}
    data["claudeCode.claudeProcessWrapper"] = "/usr/local/bin/claude"
    fd, tmp = tempfile.mkstemp(dir=str(cur), prefix=".settings.")
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2, ensure_ascii=False)
            f.write("\n")
        os.replace(tmp, cfg)
    except Exception:
        os.unlink(tmp)
        raise
VSCODE_PY

install -d -m 755 /etc/claude-code
MANAGED_TMPL="$STAGE/iac/configs/managed-settings-vps.json"
SETTINGS_TMPL="$STAGE/iac/configs/claude-settings-vps.json"
if [[ -f /etc/claude-code/owner-voice/APPROACH.md ]]; then
  MANAGED_TMPL="$STAGE/iac/configs/managed-settings-owner.json"
  SETTINGS_TMPL="$STAGE/iac/configs/claude-settings-owner.json"
fi
python3 - "$MANAGED_TMPL" "$TOOL_TMP/managed-settings.json" "$EXPECTED_TZ" <<'PY'
import json, sys
src, dst, tz = sys.argv[1:4]
d = json.load(open(src, encoding="utf-8"))
if isinstance(d.get("env"), dict) and d["env"].get("TZ") == "__EXPECTED_TZ__":
    d["env"]["TZ"] = tz
open(dst, "w", encoding="utf-8").write(json.dumps(d, indent=2, ensure_ascii=False) + "\n")
PY
MANAGED_SHA=$(sha256sum "$TOOL_TMP/managed-settings.json" | awk '{print $1}')
install -m 644 -o root -g root "$TOOL_TMP/managed-settings.json" /etc/claude-code/managed-settings.json
printf '{"hooks":{"Notification":[{"hooks":[{"type":"command","command":"'\''/usr/local/bin/bun'\'' '\''/opt/frontier/architect-linux/src/hook.ts'\''","timeout":15}]}]}}\n' > "$TOOL_TMP/worker-settings.json"
install -m 644 -o root -g root "$TOOL_TMP/worker-settings.json" /etc/claude-code/worker-settings.json

# Create unprivileged user subdirectories strictly as `claude` (never root `install -d -o claude`)
sudo -u claude -H bash -lc '
set -euo pipefail
mkdir -p "$HOME/.claude/owner-words" "$HOME/.claude/projects" "$HOME/.claude/skills" "$HOME/.architect/state" "$HOME/.frontier"
chmod 750 "$HOME/.claude" "$HOME/.claude/owner-words" "$HOME/.claude/projects"
chmod 700 "$HOME/.architect" "$HOME/.architect/state" "$HOME/.frontier"
'
# Register Dual-Plane Computer Use MCP servers (`cua-driver` auto Mac-or-VPS + `cua-linux` 24/7 :99 desktop)
sudo -u claude -H python3 -I - <<'MCP_PY'
import json, os, tempfile
from pathlib import Path

p = Path.home() / ".claude.json"
if p.is_symlink():
    raise SystemExit(0)
data = {}
if p.is_file():
    try:
        loaded = json.loads(p.read_text(encoding="utf-8"))
        if isinstance(loaded, dict):
            data = loaded
    except Exception:
        data = {}
mcps = data.setdefault("mcpServers", {})
if not isinstance(mcps, dict):
    mcps = {}
    data["mcpServers"] = mcps
mcps["cua-driver"] = {"type": "stdio", "command": "/usr/local/bin/cc-cua-mcp", "args": ["--target", "auto"]}
mcps["cua-linux"] = {"type": "stdio", "command": "/usr/local/bin/cc-cua-mcp", "args": ["--target", "vps"]}
data.setdefault("theme", "dark")
fd, tmp = tempfile.mkstemp(dir=str(p.parent), prefix=".claude.json.")
try:
    os.fchmod(fd, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)
        f.write("\n")
    os.replace(tmp, p)
except Exception:
    os.unlink(tmp)
    raise
MCP_PY
if [[ -x /usr/local/bin/cua-driver ]]; then
  sudo -u claude -H /usr/local/bin/cua-driver mcp-config --client claude >/dev/null 2>&1 || true
fi

cp "$STAGE/iac/configs/CLAUDE-vps.md" "$TOOL_TMP/CLAUDE.md"
if [[ -f /etc/claude-code/owner-voice/APPROACH.md ]]; then
  printf '\n- Follow `/etc/claude-code/owner-voice/APPROACH.md` (and `PYRAMID.md` if installed); managed hooks in `/etc/claude-code/managed-settings.json` enforce review gates automatically.\n' >> "$TOOL_TMP/CLAUDE.md"
fi
/usr/bin/python3 -I /usr/local/libexec/cc-safe-write "$TOOL_TMP/CLAUDE.md" /home/claude ".claude/CLAUDE.md" 644 root:claude --dir-uid-gid claude:claude --immutable

python3 - "$SETTINGS_TMPL" "$TOOL_TMP/settings.json" "$EXPECTED_TZ" "$CLAUDE_LANGUAGE" <<'PY'
import json, sys
src, dst, tz, lang = sys.argv[1:5]
if lang not in ("english", "russian"):
    lang = "english"
d = json.load(open(src, encoding="utf-8"))
if isinstance(d.get("env"), dict) and d["env"].get("TZ") == "__EXPECTED_TZ__":
    d["env"]["TZ"] = tz
if d.get("language") == "__CLAUDE_LANGUAGE__":
    d["language"] = lang
open(dst, "w", encoding="utf-8").write(json.dumps(d, indent=2, ensure_ascii=False) + "\n")
PY
SETTINGS_SHA=$(sha256sum "$TOOL_TMP/settings.json" | awk '{print $1}')
/usr/bin/python3 -I /usr/local/libexec/cc-safe-write "$TOOL_TMP/settings.json" /home/claude ".claude/settings.json" 644 root:claude --dir-uid-gid claude:claude --immutable

# Atomically write /etc/cc-hygiene/config.env with root:claude 0640 set BEFORE os.replace
sed \
  -e "s|^EXPECTED_IPV4=.*|EXPECTED_IPV4=\"${VPS_IP}\"|" \
  -e "s|^EXPECTED_CF_LOC=.*|EXPECTED_CF_LOC=\"${EXPECTED_CF_LOC}\"|" \
  -e "s|^EXPECTED_TZ=.*|EXPECTED_TZ=\"${EXPECTED_TZ}\"|" \
  -e "s|^MAC_FORBIDDEN_HASH_USERID=.*|MAC_FORBIDDEN_HASH_USERID=\"${MAC_HASH_USERID}\"|" \
  -e "s|^MAC_FORBIDDEN_HASH_ANONID=.*|MAC_FORBIDDEN_HASH_ANONID=\"${MAC_HASH_ANONID}\"|" \
  -e "s|^MAC_FORBIDDEN_HASH_MACHINEID=.*|MAC_FORBIDDEN_HASH_MACHINEID=\"${MAC_HASH_MACHINEID}\"|" \
  -e "s|^MAC_HASH_SALT=.*|MAC_HASH_SALT=\"${MAC_HASH_SALT}\"|" \
  -e "s|^EXPECTED_SETTINGS_SHA256=.*|EXPECTED_SETTINGS_SHA256=\"${SETTINGS_SHA}\"|" \
  -e "s|^EXPECTED_MANAGED_SETTINGS_SHA256=.*|EXPECTED_MANAGED_SETTINGS_SHA256=\"${MANAGED_SHA}\"|" \
  "$STAGE/iac/configs/cc-hygiene.env.template" > "$TOOL_TMP/config.env"
python3 -I - "$TOOL_TMP/config.env" "/etc/cc-hygiene/config.env" <<'PY'
import grp, os, sys, tempfile
src, dst = sys.argv[1:3]
data = open(src, "rb").read()
claude_gid = grp.getgrnam("claude").gr_gid
fd, tmp = tempfile.mkstemp(dir=os.path.dirname(dst), prefix=".config.env.")
try:
    os.fchmod(fd, 0o640)
    os.fchown(fd, 0, claude_gid)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
    os.replace(tmp, dst)
except Exception:
    os.unlink(tmp)
    raise
PY

sed \
  -e "s|__CLAUDE_UID__|${CLAUDE_UID}|g" \
  -e "s|__EXPECTED_CF_LOC__|${EXPECTED_CF_LOC}|g" \
  -e "s|__EXPECTED_TZ__|${EXPECTED_TZ}|g" \
  "$STAGE/iac/configs/tmux.conf" | sudo -u claude -H bash -lc '
set -euo pipefail
rm -f "$HOME/.tmux.conf"
cat > "$HOME/.tmux.conf"
chmod 644 "$HOME/.tmux.conf"
'

GIT_USER_NAME=$(printf '%s' "$GIT_NAME_B64" | base64 -d)
GIT_USER_EMAIL=$(printf '%s' "$GIT_EMAIL_B64" | base64 -d)
sudo -u claude -H bash -lc '
set -euo pipefail
rm -f "$HOME/.gitconfig"
cat > "$HOME/.gitconfig"
chmod 644 "$HOME/.gitconfig"
' < "$STAGE/iac/configs/gitconfig-claude"
sudo -u claude -H git config --file /home/claude/.gitconfig user.name "$GIT_USER_NAME"
sudo -u claude -H git config --file /home/claude/.gitconfig user.email "$GIT_USER_EMAIL"

sudo -u claude -H bash -s -- "$EXPECTED_TZ" "$VPS_LOCALE" <<'BASHRC_CLAUDE'
set -euo pipefail
EXPECTED_TZ="$1"
VPS_LOCALE="$2"
[[ -L "$HOME/.bashrc" ]] && rm -f "$HOME/.bashrc"
touch "$HOME/.bashrc"
grep -q 'FRONTIER_VPS_ENV' "$HOME/.bashrc" 2>/dev/null || cat >> "$HOME/.bashrc" <<BEOF
# FRONTIER_VPS_ENV
export PATH="/usr/local/bin:\$HOME/.local/bin:\$PATH"
export DISPLAY=":99"
export TZ="${EXPECTED_TZ}"
export LANG="${VPS_LOCALE}"
export CC_MAC_BRIDGE_SOCK="/run/user/\$(id -u)/mac-bridge.sock"
export PLAYWRIGHT_BROWSERS_PATH="/opt/frontier/playwright-browsers"
export HF_HOME="/opt/frontier/whisper-cache"
source /opt/frontier/architect-linux/bin/claude-wrap.bash 2>/dev/null || true
BEOF
sed -i \
  -e "s|^export TZ=.*|export TZ=\"${EXPECTED_TZ}\"|" \
  -e "s|^export LANG=.*|export LANG=\"${VPS_LOCALE}\"|" \
  "$HOME/.bashrc"
BASHRC_CLAUDE

echo "--- [8/8] Systemd services (Xvfb :99 2560x1440 + Openbox, cc-hygiene timers, sapfir-tg-proxy, sapfir-architect) ---"
sudo -u claude -H bash -lc '
set -euo pipefail
mkdir -p "$HOME/.config/systemd/user/default.target.wants"
rm -f "$HOME/.config/systemd/user/cc-xvfb.service"
cat > "$HOME/.config/systemd/user/cc-xvfb.service"
chmod 644 "$HOME/.config/systemd/user/cc-xvfb.service"
ln -sf "$HOME/.config/systemd/user/cc-xvfb.service" "$HOME/.config/systemd/user/default.target.wants/cc-xvfb.service"
' < "$STAGE/iac/configs/cc-xvfb.service"
sudo -u claude -H bash -lc '
set -euo pipefail
mkdir -p "$HOME/.config/systemd/user/default.target.wants"
rm -f "$HOME/.config/systemd/user/cc-openbox.service"
cat > "$HOME/.config/systemd/user/cc-openbox.service"
chmod 644 "$HOME/.config/systemd/user/cc-openbox.service"
ln -sf "$HOME/.config/systemd/user/cc-openbox.service" "$HOME/.config/systemd/user/default.target.wants/cc-openbox.service"
' < "$STAGE/iac/configs/cc-openbox.service"
if [[ -f "$STAGE/iac/configs/cc-x11-clip-sync.service" ]]; then
  sudo -u claude -H bash -lc '
set -euo pipefail
mkdir -p "$HOME/.config/systemd/user/default.target.wants"
rm -f "$HOME/.config/systemd/user/cc-x11-clip-sync.service"
cat > "$HOME/.config/systemd/user/cc-x11-clip-sync.service"
chmod 644 "$HOME/.config/systemd/user/cc-x11-clip-sync.service"
ln -sf "$HOME/.config/systemd/user/cc-x11-clip-sync.service" "$HOME/.config/systemd/user/default.target.wants/cc-x11-clip-sync.service"
' < "$STAGE/iac/configs/cc-x11-clip-sync.service"
fi
systemctl start "user@${CLAUDE_UID}.service" || true
sudo -u claude XDG_RUNTIME_DIR="/run/user/${CLAUDE_UID}" systemctl --user daemon-reload || true
sudo -u claude XDG_RUNTIME_DIR="/run/user/${CLAUDE_UID}" systemctl --user enable --now cc-xvfb.service cc-openbox.service cc-x11-clip-sync.service || true
sudo -u claude XDG_RUNTIME_DIR="/run/user/${CLAUDE_UID}" systemctl --user enable --now systemd-tmpfiles-clean.timer 2>/dev/null || true

install -m 644 "$STAGE/iac/configs/cc-hygiene-monitor.service" /etc/systemd/system/cc-hygiene-monitor.service
install -m 644 "$STAGE/iac/configs/cc-hygiene-monitor.timer" /etc/systemd/system/cc-hygiene-monitor.timer
install -m 644 "$STAGE/iac/configs/cc-hygiene-asn.service" /etc/systemd/system/cc-hygiene-asn.service
install -m 644 "$STAGE/iac/configs/cc-hygiene-asn.timer" /etc/systemd/system/cc-hygiene-asn.timer
install -m 644 "$STAGE/iac/configs/sapfir-tg-proxy.service" /etc/systemd/system/sapfir-tg-proxy.service
sed \
  -e "s|__EXPECTED_TZ__|${EXPECTED_TZ}|g" \
  -e "s|__VPS_LOCALE__|${VPS_LOCALE}|g" \
  "$STAGE/iac/configs/sapfir-architect.service" > /etc/systemd/system/sapfir-architect.service
chmod 644 /etc/systemd/system/sapfir-architect.service

systemctl daemon-reload
systemctl enable --now cc-hygiene-monitor.timer cc-hygiene-asn.timer
# Re-apply IPv6 interface lock after apt/systemd-networkd upgrades in stage 2
systemctl reenable cc-ipv6-lock.service
systemctl restart cc-ipv6-lock.service
/usr/local/bin/cc-hygiene verify >/dev/null || true

if [[ -s /etc/architect-secrets/private/telegram-bot.token ]]; then
  touch /etc/architect-secrets/tg-enabled
  chown root:claude /etc/architect-secrets/tg-enabled
  chmod 644 /etc/architect-secrets/tg-enabled
  systemctl enable --now sapfir-tg-proxy.service sapfir-architect.service
fi

echo "BOOTSTRAP_REMOTE_DONE (LOC=${EXPECTED_CF_LOC}, TZ=${EXPECTED_TZ})"
REMOTE_EOF

T1=$(date +%s)
echo "=== [Frontier] Provisioning finished in $((T1 - T0))s (IP=${VPS_IP}, LOC=${EXPECTED_CF_LOC}, TZ=${EXPECTED_TZ}) ==="
