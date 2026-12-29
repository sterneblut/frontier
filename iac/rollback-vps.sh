#!/usr/bin/env bash
# Atomic VPS release rollback (`iac/rollback-vps.sh`)
# Reverts `/opt/frontier/current` -> `/opt/frontier/previous`, resyncs all configs safely, and verifies hygiene.
set -euo pipefail

export PATH="$HOME/.local/bin:/opt/homebrew/bin:/usr/local/bin:$PATH"
CLI_ADMIN_USER="${FRONTIER_ADMIN_USER:-}"
CLI_SSH_KEY="${FRONTIER_SSH_KEY:-}"

TARGET_ENV="$HOME/.frontier/target.env"
# shellcheck disable=SC1090
[[ -r "$TARGET_ENV" ]] && source "$TARGET_ENV"

VPS_IP="${1:-${FRONTIER_VPS_IP:-${CC_EXPECTED_IPV4:-}}}"
SSH_KEY="${CLI_SSH_KEY:-${FRONTIER_SSH_KEY:-$HOME/.ssh/id_ed25519_frontier_vps}}"
ADMIN_USER="${CLI_ADMIN_USER:-${FRONTIER_ADMIN_USER:-ubuntu}}"

if [[ -z "$VPS_IP" ]]; then
  echo "Usage: $0 <vps_ip> (or configure CC_EXPECTED_IPV4 in ~/.frontier/target.env)" >&2
  exit 2
fi
[[ "$VPS_IP" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "Invalid IPv4: $VPS_IP" >&2; exit 2; }
[[ "$ADMIN_USER" =~ ^[a-z_][a-z0-9_-]{0,31}$ ]] || { echo "Invalid admin user: $ADMIN_USER" >&2; exit 2; }
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
SSH_OPTS=(-i "$SSH_KEY" -o IdentitiesOnly=yes -o BatchMode=yes -o UserKnownHostsFile="$HOME/.frontier/known_hosts" -o StrictHostKeyChecking=yes -o ConnectTimeout=14 -o ServerAliveInterval=15 -o ServerAliveCountMax=3)
DIAL_PY=""
if [[ "$(uname -s)" == "Darwin" ]]; then
  if [[ -r "$HOME/.frontier/bin/cc-ssh-dial.py" ]]; then
    DIAL_PY="$HOME/.frontier/bin/cc-ssh-dial.py"
  elif [[ -r "$REPO_ROOT/mac/bin/cc-ssh-dial.py" ]]; then
    DIAL_PY="$REPO_ROOT/mac/bin/cc-ssh-dial.py"
  fi
fi
DIAL_PY_PROXY=""
if [[ -n "$DIAL_PY" ]]; then
  DIAL_PY_PROXY="$(/usr/bin/python3 -I -c 'import shlex,sys; print(shlex.quote(sys.argv[1]).replace("%", "%%"))' "$DIAL_PY")"
fi
if [[ -n "$DIAL_PY_PROXY" ]] && ssh "${SSH_OPTS[@]}" -o "ProxyCommand=/usr/bin/python3 -I ${DIAL_PY_PROXY} %h %p" "${ADMIN_USER}@${VPS_IP}" true >/dev/null 2>&1; then
  SSH_OPTS+=(-o "ProxyCommand=/usr/bin/python3 -I ${DIAL_PY_PROXY} %h %p")
elif ! ssh "${SSH_OPTS[@]}" "${ADMIN_USER}@${VPS_IP}" true >/dev/null 2>&1; then
  WARM_ALIAS="${CC_SSH_ALIAS:-frontier-vps}"
  if [[ "$WARM_ALIAS" =~ ^[A-Za-z0-9_.-]+$ ]] && ssh -o BatchMode=yes -O check -- "$WARM_ALIAS" >/dev/null 2>&1; then
    echo "=== [Rollback] Direct :22 unreachable; tunneling admin SSH over warm ${WARM_ALIAS} ==="
    SSH_OPTS+=(-o "ProxyCommand=ssh -o BatchMode=yes -W 127.0.0.1:22 -- ${WARM_ALIAS}" -o "HostKeyAlias=${VPS_IP}")
  fi
fi
RB_ARGS_Q=$(python3 -c 'import shlex,sys; print(shlex.quote(sys.argv[1]))' "$ADMIN_USER")

ssh "${SSH_OPTS[@]}" "${ADMIN_USER}@${VPS_IP}" \
  "SUDO=''; [ \$(id -u) -eq 0 ] || SUDO='sudo'; exec \$SUDO bash -s -- ${RB_ARGS_Q}" <<'REMOTE_RB'
set -euo pipefail
ADMIN_USER="$1"
exec 9>/run/frontier-release.lock
flock -w 60 9 || { echo "ROLLBACK ERROR: another release/settings operation is in progress" >&2; exit 1; }
STAGE_DIR="$(mktemp -d /run/frontier-rb.XXXXXX)"
chmod 700 "$STAGE_DIR"
trap 'rm -rf "$STAGE_DIR"' EXIT

if [[ ! -L /opt/frontier/previous ]]; then
  echo "ROLLBACK ERROR: /opt/frontier/previous symlink does not exist" >&2
  exit 1
fi
PREV_DIR=$(readlink -f /opt/frontier/previous)
CUR_DIR=$(readlink -f /opt/frontier/current 2>/dev/null || true)
[[ -d "$PREV_DIR" ]] || { echo "ROLLBACK ERROR: target $PREV_DIR missing" >&2; exit 1; }
chmod 700 /opt/frontier/releases "$PREV_DIR" 2>/dev/null || true
install -d -m 750 -o root -g root /var/log/cc-hygiene
chown root:root /opt/frontier/releases /var/log/cc-hygiene
chmod 750 /var/log/cc-hygiene

ln -sfnT "$PREV_DIR" /opt/frontier/current
if [[ -n "$CUR_DIR" && "$CUR_DIR" != "$PREV_DIR" && -d "$CUR_DIR" ]]; then
  ln -sfnT "$CUR_DIR" /opt/frontier/previous
fi
if [[ -d /opt/frontier/current/vps-stack/owner-mechanisms ]]; then
  ln -sfnT /opt/frontier/current/vps-stack/owner-mechanisms /opt/frontier/owner-mechanisms
else
  rm -f /opt/frontier/owner-mechanisms
fi
if [[ -d /opt/frontier/current/vps-stack/architect-linux ]]; then
  ln -sfnT /opt/frontier/current/vps-stack/architect-linux /opt/frontier/architect-linux
  ln -sfn /opt/frontier/architect-linux/bin/arch /usr/local/bin/archi
else
  rm -f /opt/frontier/architect-linux /usr/local/bin/archi
fi

install -m 755 "$PREV_DIR/vps/bin/xdg-open" /usr/local/bin/xdg-open
ln -sf /usr/local/bin/xdg-open /usr/local/bin/open
ln -sf /usr/local/bin/xdg-open /usr/local/bin/to-mac
if [[ -f "$PREV_DIR/iac/configs/mosh_nodf.c" ]] && command -v gcc >/dev/null 2>&1; then
  install -d -m 755 -o root -g root /usr/local/lib/frontier
  if gcc -shared -fPIC -O2 -Wall -Wextra "$PREV_DIR/iac/configs/mosh_nodf.c" -o /usr/local/lib/frontier/.libmosh_nodf.so.new -ldl; then
    chown root:root /usr/local/lib/frontier/.libmosh_nodf.so.new
    chmod 755 /usr/local/lib/frontier/.libmosh_nodf.so.new
    mv -Tf /usr/local/lib/frontier/.libmosh_nodf.so.new /usr/local/lib/frontier/libmosh_nodf.so
  else
    rm -f /usr/local/lib/frontier/.libmosh_nodf.so.new
  fi
elif [[ ! -f "$PREV_DIR/iac/configs/mosh_nodf.c" ]]; then
  rm -f /usr/local/lib/frontier/libmosh_nodf.so
fi
if [[ -f "$PREV_DIR/vps/bin/code" ]]; then
  install -m 755 "$PREV_DIR/vps/bin/code" /usr/local/bin/code
  for _ide_link in cursor windsurf agy zed; do
    ln -sf /usr/local/bin/code "/usr/local/bin/$_ide_link"
  done
fi
[[ -f "$PREV_DIR/vps/bin/pbcopy" ]] && install -m 755 "$PREV_DIR/vps/bin/pbcopy" /usr/local/bin/pbcopy
if [[ -f "$PREV_DIR/vps/bin/from-mac" ]]; then
  install -m 755 "$PREV_DIR/vps/bin/from-mac" /usr/local/bin/from-mac
else
  rm -f /usr/local/bin/from-mac
fi
[[ -f "$PREV_DIR/vps/bin/pbpaste" ]] && install -m 755 "$PREV_DIR/vps/bin/pbpaste" /usr/local/bin/pbpaste
[[ -f "$PREV_DIR/vps/bin/cc-notify" ]] && install -m 755 "$PREV_DIR/vps/bin/cc-notify" /usr/local/bin/cc-notify
[[ -f "$PREV_DIR/vps/bin/cc-prompt-guard.py" ]] && install -m 755 "$PREV_DIR/vps/bin/cc-prompt-guard.py" /usr/local/bin/cc-prompt-guard.py
if [[ -f "$PREV_DIR/vps/bin/cc-tool-guard.py" ]]; then
  install -m 755 "$PREV_DIR/vps/bin/cc-tool-guard.py" /usr/local/bin/cc-tool-guard.py
else
  rm -f /usr/local/bin/cc-tool-guard.py
fi
install -m 755 "$PREV_DIR/vps/bin/cc-visual-inspect" /usr/local/bin/cc-visual-inspect
install -m 755 "$PREV_DIR/vps/bin/cc-e2e-audit" /usr/local/bin/cc-e2e-audit
if [[ -f "$PREV_DIR/vps/bin/cc-cua-mcp" ]]; then
  install -m 755 "$PREV_DIR/vps/bin/cc-cua-mcp" /usr/local/bin/cc-cua-mcp
else
  rm -f /usr/local/bin/cc-cua-mcp
fi
if [[ -f "$PREV_DIR/vps/bin/cc-x11-clip-sync.py" ]]; then
  install -m 755 "$PREV_DIR/vps/bin/cc-x11-clip-sync.py" /usr/local/bin/cc-x11-clip-sync
else
  rm -f /usr/local/bin/cc-x11-clip-sync
fi
if [[ -f "$PREV_DIR/vps/bin/cc-session-relay.py" ]]; then
  install -m 755 "$PREV_DIR/vps/bin/cc-session-relay.py" /usr/local/bin/cc-session-relay
else
  rm -f /usr/local/bin/cc-session-relay
fi
CLAUDE_UID=$(id -u claude)
RB_SAFE_WRITE=""
if [[ -x /usr/local/libexec/cc-safe-write ]]; then
  RB_SAFE_WRITE="/usr/local/libexec/cc-safe-write"
elif [[ -f "$PREV_DIR/iac/configs/cc-safe-write.py" ]]; then
  RB_SAFE_WRITE="$PREV_DIR/iac/configs/cc-safe-write.py"
fi
if [[ -f "$PREV_DIR/iac/configs/cc-xvfb.service" && -n "$RB_SAFE_WRITE" ]]; then
  /usr/bin/python3 -I "$RB_SAFE_WRITE" "$PREV_DIR/iac/configs/cc-xvfb.service" /home/claude ".config/systemd/user/cc-xvfb.service" 644 claude:claude --dir-uid-gid claude:claude
fi
if [[ -f "$PREV_DIR/iac/configs/cc-openbox.service" && -n "$RB_SAFE_WRITE" ]]; then
  /usr/bin/python3 -I "$RB_SAFE_WRITE" "$PREV_DIR/iac/configs/cc-openbox.service" /home/claude ".config/systemd/user/cc-openbox.service" 644 claude:claude --dir-uid-gid claude:claude
  sudo -u claude -H python3 -I - <<'RB_WANTS_PY'
import os
from pathlib import Path
base = Path.home() / ".config" / "systemd" / "user"
wants = base / "default.target.wants"
if wants.is_symlink() or (wants.exists() and not wants.is_dir()):
    try:
        wants.unlink()
    except OSError:
        pass
wants.mkdir(parents=True, exist_ok=True)
for unit in ("cc-xvfb.service", "cc-openbox.service"):
    src = base / unit
    dst = wants / unit
    if src.is_file() and not src.is_symlink():
        if dst.is_symlink() or dst.is_file():
            dst.unlink(missing_ok=True)
        if not dst.exists():
            os.symlink(str(src), str(dst))
RB_WANTS_PY
  sudo -u claude XDG_RUNTIME_DIR="/run/user/${CLAUDE_UID}" systemctl --user daemon-reload 2>/dev/null || true
  sudo -u claude XDG_RUNTIME_DIR="/run/user/${CLAUDE_UID}" systemctl --user enable --now cc-xvfb.service cc-openbox.service 2>/dev/null || true
else
  sudo -u claude XDG_RUNTIME_DIR="/run/user/${CLAUDE_UID}" systemctl --user disable --now cc-openbox.service 2>/dev/null || true
  if [[ -n "$RB_SAFE_WRITE" ]]; then
    /usr/bin/python3 -I "$RB_SAFE_WRITE" --unlink /home/claude ".config/systemd/user/cc-openbox.service" 2>/dev/null || true
    /usr/bin/python3 -I "$RB_SAFE_WRITE" --unlink /home/claude ".config/systemd/user/default.target.wants/cc-openbox.service" 2>/dev/null || true
  fi
  sudo -u claude XDG_RUNTIME_DIR="/run/user/${CLAUDE_UID}" systemctl --user daemon-reload 2>/dev/null || true
  sudo -u claude XDG_RUNTIME_DIR="/run/user/${CLAUDE_UID}" systemctl --user restart cc-xvfb.service 2>/dev/null || true
fi
if [[ -f "$PREV_DIR/iac/configs/cc-x11-clip-sync.service" && -n "$RB_SAFE_WRITE" ]]; then
  /usr/bin/python3 -I "$RB_SAFE_WRITE" "$PREV_DIR/iac/configs/cc-x11-clip-sync.service" /home/claude ".config/systemd/user/cc-x11-clip-sync.service" 644 claude:claude --dir-uid-gid claude:claude
  sudo -u claude XDG_RUNTIME_DIR="/run/user/${CLAUDE_UID}" systemctl --user daemon-reload 2>/dev/null || true
  sudo -u claude XDG_RUNTIME_DIR="/run/user/${CLAUDE_UID}" systemctl --user enable cc-x11-clip-sync.service 2>/dev/null || true
  sudo -u claude XDG_RUNTIME_DIR="/run/user/${CLAUDE_UID}" systemctl --user restart cc-x11-clip-sync.service 2>/dev/null || true
else
  sudo -u claude XDG_RUNTIME_DIR="/run/user/${CLAUDE_UID}" systemctl --user disable --now cc-x11-clip-sync.service 2>/dev/null || true
  if [[ -n "$RB_SAFE_WRITE" ]]; then
    /usr/bin/python3 -I "$RB_SAFE_WRITE" --unlink /home/claude ".config/systemd/user/cc-x11-clip-sync.service" 2>/dev/null || true
    /usr/bin/python3 -I "$RB_SAFE_WRITE" --unlink /home/claude ".config/systemd/user/default.target.wants/cc-x11-clip-sync.service" 2>/dev/null || true
  fi
  sudo -u claude XDG_RUNTIME_DIR="/run/user/${CLAUDE_UID}" systemctl --user daemon-reload 2>/dev/null || true
fi
if [[ -f "$PREV_DIR/iac/configs/tmux.conf" && -n "$RB_SAFE_WRITE" ]]; then
  _RB_TZ="UTC"
  _RB_LOC="VPS"
  if [[ -r /etc/cc-hygiene/config.env ]]; then
    _RB_TZ=$(awk -F= '/^EXPECTED_TZ=/{gsub(/"/,"",$2); print $2; exit}' /etc/cc-hygiene/config.env)
    _RB_LOC=$(awk -F= '/^EXPECTED_CF_LOC=/{gsub(/"/,"",$2); print $2; exit}' /etc/cc-hygiene/config.env)
    _RB_TZ="${_RB_TZ:-UTC}"
    _RB_LOC="${_RB_LOC:-VPS}"
  fi
  sed \
    -e "s|__CLAUDE_UID__|${CLAUDE_UID}|g" \
    -e "s|__EXPECTED_CF_LOC__|${_RB_LOC}|g" \
    -e "s|__EXPECTED_TZ__|${_RB_TZ}|g" \
    "$PREV_DIR/iac/configs/tmux.conf" > "$STAGE_DIR/tmux.conf"
  /usr/bin/python3 -I "$RB_SAFE_WRITE" "$STAGE_DIR/tmux.conf" /home/claude ".tmux.conf" 644 claude:claude --dir-uid-gid claude:claude
  sudo -u claude tmux source-file /home/claude/.tmux.conf 2>/dev/null || true
fi
if [[ -f "$PREV_DIR/vps/bin/cc-cua-mcp" ]]; then
  sudo -u claude -H python3 -I - <<'MCP_RESTORE_PY'
import json, os, tempfile
from pathlib import Path
p = Path.home() / ".claude.json"
if p.is_symlink() or (p.exists() and not p.is_file()):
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
if isinstance(mcps, dict):
    mcps["cua-driver"] = {"type": "stdio", "command": "/usr/local/bin/cc-cua-mcp", "args": ["--target", "auto"], "env": {}}
    mcps["cua-linux"] = {"type": "stdio", "command": "/usr/local/bin/cc-cua-mcp", "args": ["--target", "vps"], "env": {}}
fd, tmp = tempfile.mkstemp(dir=str(p.parent), prefix=".claude.json.")
try:
    os.fchmod(fd, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(json.dumps(data, indent=2, ensure_ascii=False) + "\n")
    os.replace(tmp, p)
except Exception:
    os.unlink(tmp)
    raise
MCP_RESTORE_PY
else
  sudo -u claude -H python3 -I - <<'MCP_PRUNE_PY'
import json, os, tempfile
from pathlib import Path
p = Path.home() / ".claude.json"
if not p.is_file() or p.is_symlink():
    raise SystemExit(0)
try:
    data = json.loads(p.read_text(encoding="utf-8"))
except Exception:
    raise SystemExit(0)
if not isinstance(data, dict):
    raise SystemExit(0)
mcps = data.get("mcpServers")
if not isinstance(mcps, dict):
    raise SystemExit(0)
changed = False
for k in ("cua-driver", "cua-linux"):
    entry = mcps.get(k)
    if isinstance(entry, dict) and entry.get("command") == "/usr/local/bin/cc-cua-mcp":
        mcps.pop(k, None)
        changed = True
if changed:
    fd, tmp = tempfile.mkstemp(dir=str(p.parent), prefix=".claude.json.")
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(json.dumps(data, indent=2, ensure_ascii=False) + "\n")
        os.replace(tmp, p)
    except Exception:
        os.unlink(tmp)
        raise
MCP_PRUNE_PY
fi
# Snapshot existing root-owned settings.json BEFORE overwriting /usr/local/libexec/cc-safe-write
# with an older release that might predate `--read-root-owned`.
EXISTING_SETTINGS_JSON=""
if [[ -x /usr/local/libexec/cc-safe-write ]]; then
  EXISTING_SETTINGS_JSON=$(/usr/bin/python3 -I /usr/local/libexec/cc-safe-write --read-root-owned /home/claude ".claude/settings.json" 2>/dev/null || true)
fi

install -m 755 "$PREV_DIR/iac/cc-hygiene.sh" /usr/local/bin/cc-hygiene
[[ -f "$PREV_DIR/iac/configs/cc-safe-write.py" ]] && install -m 755 -o root -g root "$PREV_DIR/iac/configs/cc-safe-write.py" /usr/local/libexec/cc-safe-write

CUR_TZ="UTC"
if [[ -r /etc/cc-hygiene/config.env ]]; then
  CUR_TZ=$(awk -F= '/^EXPECTED_TZ=/{gsub(/"/,"",$2); print $2; exit}' /etc/cc-hygiene/config.env)
  CUR_TZ="${CUR_TZ:-UTC}"
fi

if [[ -f "$PREV_DIR/iac/configs/sysctl-99-cc-hygiene.conf" ]]; then
  install -m 644 "$PREV_DIR/iac/configs/sysctl-99-cc-hygiene.conf" /etc/sysctl.d/99-cc-hygiene.conf
  sysctl --system >/dev/null 2>&1 || true
fi
if [[ -f "$PREV_DIR/iac/configs/resolved-99-frontier.conf" ]]; then
  install -d -m 755 /etc/systemd/resolved.conf.d
  install -m 644 "$PREV_DIR/iac/configs/resolved-99-frontier.conf" /etc/systemd/resolved.conf.d/99-frontier.conf
  systemctl restart systemd-resolved 2>/dev/null || true
fi
[[ -f "$PREV_DIR/iac/configs/cc-ipv6-lock.sh" ]] && install -m 755 "$PREV_DIR/iac/configs/cc-ipv6-lock.sh" /usr/local/libexec/cc-ipv6-lock
[[ -f "$PREV_DIR/iac/configs/cc-ipv6-lock.service" ]] && install -m 644 "$PREV_DIR/iac/configs/cc-ipv6-lock.service" /etc/systemd/system/cc-ipv6-lock.service
[[ -f "$PREV_DIR/iac/configs/cc-hygiene-monitor.service" ]] && install -m 644 "$PREV_DIR/iac/configs/cc-hygiene-monitor.service" /etc/systemd/system/cc-hygiene-monitor.service
[[ -f "$PREV_DIR/iac/configs/cc-hygiene-monitor.timer" ]] && install -m 644 "$PREV_DIR/iac/configs/cc-hygiene-monitor.timer" /etc/systemd/system/cc-hygiene-monitor.timer
[[ -f "$PREV_DIR/iac/configs/cc-hygiene-asn.service" ]] && install -m 644 "$PREV_DIR/iac/configs/cc-hygiene-asn.service" /etc/systemd/system/cc-hygiene-asn.service
[[ -f "$PREV_DIR/iac/configs/cc-hygiene-asn.timer" ]] && install -m 644 "$PREV_DIR/iac/configs/cc-hygiene-asn.timer" /etc/systemd/system/cc-hygiene-asn.timer
SSH_PORT_443=1
if ss -H -tlnp 'sport = :443' 2>/dev/null | grep -vqE 'sshd|systemd'; then
  SSH_PORT_443=0
fi
if [[ -f "$PREV_DIR/iac/configs/ssh-socket-ipv4.conf" ]]; then
  install -d -m 755 /etc/systemd/system/ssh.socket.d
  rm -f /etc/systemd/system/ssh.socket.d/99-ipv4-only.conf
  if (( SSH_PORT_443 == 1 )); then
    install -m 644 "$PREV_DIR/iac/configs/ssh-socket-ipv4.conf" /etc/systemd/system/ssh.socket.d/zz-frontier-ipv4.conf
  else
    printf '[Socket]\nListenStream=\nListenStream=0.0.0.0:22\n' > /etc/systemd/system/ssh.socket.d/zz-frontier-ipv4.conf
    chmod 644 /etc/systemd/system/ssh.socket.d/zz-frontier-ipv4.conf
  fi
fi
systemctl daemon-reload
systemctl reenable cc-ipv6-lock.service >/dev/null 2>&1 || true
systemctl restart cc-ipv6-lock.service

if [[ -f "$PREV_DIR/iac/configs/frontier-tmpfiles.conf" ]]; then
  sudo -u claude -H bash -lc '
set -euo pipefail
mkdir -p "$HOME/.config/user-tmpfiles.d"
cat > "$HOME/.config/user-tmpfiles.d/frontier-inbox.conf"
chmod 644 "$HOME/.config/user-tmpfiles.d/frontier-inbox.conf"
' < "$PREV_DIR/iac/configs/frontier-tmpfiles.conf"
  sudo -u claude XDG_RUNTIME_DIR="/run/user/${CLAUDE_UID}" systemctl --user enable --now systemd-tmpfiles-clean.timer 2>/dev/null || true
fi
install -d -m 755 -o root -g root /etc/tmpfiles.d /etc/logrotate.d
cat > /etc/tmpfiles.d/frontier-vps-tmp.conf <<'TMPEOF'
# Frontier VPS temporary artifact retention (3d cleanup)
e /tmp/cc-* - - - 3d
e /tmp/lo-profile.* - - - 3d
e /tmp/playwright* - - - 3d
e /tmp/.org.chromium.* - - - 3d
TMPEOF
chmod 644 /etc/tmpfiles.d/frontier-vps-tmp.conf
cat > /etc/logrotate.d/cc-hygiene <<'LREOF'
/var/log/cc-hygiene/events.jsonl {
    weekly
    size 5M
    rotate 4
    missingok
    notifempty
    compress
    delaycompress
    copytruncate
    create 0640 root root
}
LREOF
chmod 644 /etc/logrotate.d/cc-hygiene

if [[ -f "$PREV_DIR/iac/configs/nftables.conf" ]] && nft -c -f "$PREV_DIR/iac/configs/nftables.conf" >/dev/null 2>&1; then
  install -m 600 -o root -g root "$PREV_DIR/iac/configs/nftables.conf" /etc/nftables.conf
  nft -f /etc/nftables.conf
fi
if [[ -f "$PREV_DIR/iac/configs/sshd-00-frontier.conf" ]]; then
  PERMIT_ROOT="no"
  [[ "$ADMIN_USER" == "root" ]] && PERMIT_ROOT="prohibit-password"
  if [[ -f /etc/ssh/sshd_config.d/00-frontier.conf ]]; then
    cp -a /etc/ssh/sshd_config.d/00-frontier.conf "$STAGE_DIR/00-frontier.conf.prev"
  fi
  SSH_PENALTIES=""
  if sshd -t -o "PerSourcePenalties=no" >/dev/null 2>&1; then
    SSH_PENALTIES="PerSourcePenalties no"
  fi
  python3 - "$PREV_DIR/iac/configs/sshd-00-frontier.conf" "$STAGE_DIR/00-frontier.conf.new" "$ADMIN_USER" "$PERMIT_ROOT" "$CUR_TZ" "$SSH_PORT_443" "$SSH_PENALTIES" <<'PY'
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
  install -m 600 -o root -g root "$STAGE_DIR/00-frontier.conf.new" /etc/ssh/sshd_config.d/00-frontier.conf
  if ! sshd -t; then
    if [[ -f "$STAGE_DIR/00-frontier.conf.prev" ]]; then
      install -m 600 -o root -g root "$STAGE_DIR/00-frontier.conf.prev" /etc/ssh/sshd_config.d/00-frontier.conf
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
fi

SAFE_WRITE_BIN=""
if [[ -x "$PREV_DIR/iac/configs/cc-safe-write.py" ]]; then
  SAFE_WRITE_BIN="$PREV_DIR/iac/configs/cc-safe-write.py"
elif [[ -x /usr/local/libexec/cc-safe-write ]]; then
  SAFE_WRITE_BIN="/usr/local/libexec/cc-safe-write"
fi
safe_write_claude() {
  local src="$1" rel_dst="$2" mode="$3" owner="$4" imm="${5:-0}"
  if [[ -n "$SAFE_WRITE_BIN" ]]; then
    local extra=()
    (( imm == 1 )) && extra+=(--immutable)
    /usr/bin/python3 -I "$SAFE_WRITE_BIN" "$src" /home/claude "$rel_dst" "$mode" "$owner" --dir-uid-gid claude:claude "${extra[@]+"${extra[@]}"}"
  else
    [[ ! -L /home/claude && ! -L "/home/claude/$(dirname "$rel_dst")" ]] || { echo "ROLLBACK REFUSED: symlink in /home/claude" >&2; exit 1; }
    chattr -i "/home/claude/${rel_dst}" 2>/dev/null || true
    [[ -L "/home/claude/${rel_dst}" ]] && rm -f "/home/claude/${rel_dst}"
    install -m "$mode" -o "${owner%%:*}" -g "${owner#*:}" "$src" "/home/claude/${rel_dst}"
    (( imm == 1 )) && chattr +i "/home/claude/${rel_dst}" 2>/dev/null || true
  fi
}

if [[ -f "$PREV_DIR/iac/configs/CLAUDE-vps.md" ]]; then
  cp "$PREV_DIR/iac/configs/CLAUDE-vps.md" "$STAGE_DIR/CLAUDE.md"
  if [[ -f /etc/claude-code/owner-voice/APPROACH.md ]]; then
    printf '\n- Follow `/etc/claude-code/owner-voice/APPROACH.md` (and `PYRAMID.md` if installed); managed hooks in `/etc/claude-code/managed-settings.json` enforce review gates automatically.\n' >> "$STAGE_DIR/CLAUDE.md"
  fi
  safe_write_claude "$STAGE_DIR/CLAUDE.md" ".claude/CLAUDE.md" 644 root:claude 1
fi

NEW_MANAGED_SHA=""
MANAGED_TMPL="$PREV_DIR/iac/configs/managed-settings-vps.json"
if [[ -f /etc/claude-code/owner-voice/APPROACH.md && -f "$PREV_DIR/iac/configs/managed-settings-owner.json" ]]; then
  MANAGED_TMPL="$PREV_DIR/iac/configs/managed-settings-owner.json"
fi
if [[ -f "$MANAGED_TMPL" ]]; then
  install -d -m 755 /etc/claude-code
  python3 - "$MANAGED_TMPL" "$STAGE_DIR/managed-settings.json" "$CUR_TZ" <<'PY'
import json, sys
src, dst, tz = sys.argv[1:4]
d = json.load(open(src, encoding="utf-8"))
if isinstance(d.get("env"), dict) and d["env"].get("TZ") == "__EXPECTED_TZ__":
    d["env"]["TZ"] = tz
open(dst, "w", encoding="utf-8").write(json.dumps(d, indent=2, ensure_ascii=False) + "\n")
PY
  NEW_MANAGED_SHA=$(sha256sum "$STAGE_DIR/managed-settings.json" | awk '{print $1}')
  install -m 644 -o root -g root "$STAGE_DIR/managed-settings.json" /etc/claude-code/managed-settings.json
  rm -f /etc/claude-code/worker-settings.json
else
  rm -f /etc/claude-code/managed-settings.json /etc/claude-code/worker-settings.json
fi

if [[ -r /etc/cc-hygiene/config.env ]]; then
  if [[ -f "$PREV_DIR/iac/configs/claude-wrapper.sh" ]]; then
    sed "s|__EXPECTED_TZ__|${CUR_TZ}|g" "$PREV_DIR/iac/configs/claude-wrapper.sh" > /usr/local/bin/claude
    chmod 755 /usr/local/bin/claude
  fi
  SETTINGS_TMPL="$PREV_DIR/iac/configs/claude-settings-vps.json"
  if [[ -f /etc/claude-code/owner-voice/APPROACH.md && -f "$PREV_DIR/iac/configs/claude-settings-owner.json" ]]; then
    SETTINGS_TMPL="$PREV_DIR/iac/configs/claude-settings-owner.json"
  fi
  if [[ -f "$SETTINGS_TMPL" ]]; then
    if [[ -z "$EXISTING_SETTINGS_JSON" && -n "$SAFE_WRITE_BIN" ]]; then
      EXISTING_SETTINGS_JSON=$(/usr/bin/python3 -I "$SAFE_WRITE_BIN" --read-root-owned /home/claude ".claude/settings.json" 2>/dev/null || true)
    fi
    (umask 077; printf '%s' "$EXISTING_SETTINGS_JSON" > "$STAGE_DIR/existing-settings.json")
    python3 -I - "$SETTINGS_TMPL" "$STAGE_DIR/settings.json" "$CUR_TZ" "$STAGE_DIR/existing-settings.json" <<'PY'
import json, sys
tmpl_p, dst_p, tz, old_p = sys.argv[1:5]
d = json.load(open(tmpl_p, encoding="utf-8"))
preserved = {}
try:
    raw_old = open(old_p, encoding="utf-8").read()
    if raw_old.strip():
        old = json.loads(raw_old)
        if isinstance(old, dict):
            if old.get("language") in ("english", "russian"):
                preserved["language"] = old["language"]
            if old.get("theme") in ("dark", "light"):
                preserved["theme"] = old["theme"]
            if old.get("tui") in ("fullscreen", "inline"):
                preserved["tui"] = old["tui"]
            old_env = old.get("env")
            if isinstance(old_env, dict) and old_env.get("CLAUDE_CODE_EFFORT_LEVEL") in ("low", "medium", "high", "max"):
                preserved["effort"] = old_env["CLAUDE_CODE_EFFORT_LEVEL"]
            old_perms = old.get("permissions")
            if isinstance(old_perms, dict) and old_perms.get("defaultMode") in ("acceptEdits", "plan", "auto", "dontAsk", "bypassPermissions"):
                preserved["mode"] = old_perms["defaultMode"]
            old_plugins = old.get("enabledPlugins")
            if isinstance(old_plugins, dict):
                clean_p = {str(k): bool(v) for k, v in old_plugins.items() if str(k) != "ponytail@ponytail"}
                if clean_p:
                    preserved["enabledPlugins"] = clean_p
            if isinstance(old.get("skipAutoPermissionPrompt"), bool):
                preserved["skipAutoPermissionPrompt"] = old["skipAutoPermissionPrompt"]
            if isinstance(old.get("autoContinueAtUsageLimit"), bool):
                preserved["autoContinueAtUsageLimit"] = old["autoContinueAtUsageLimit"]
            if isinstance(old.get("hooks"), dict):
                preserved["hooks"] = old["hooks"]
except Exception:
    pass

if isinstance(d.get("env"), dict) and d["env"].get("TZ") == "__EXPECTED_TZ__":
    d["env"]["TZ"] = tz
d["language"] = preserved.get("language", "english")
if "theme" in preserved:
    d["theme"] = preserved["theme"]
if "tui" in preserved:
    d["tui"] = preserved["tui"]
if "effort" in preserved:
    d.setdefault("env", {})["CLAUDE_CODE_EFFORT_LEVEL"] = preserved["effort"]
if "mode" in preserved:
    d.setdefault("permissions", {})["defaultMode"] = preserved["mode"]
if "enabledPlugins" in preserved:
    d["enabledPlugins"] = preserved["enabledPlugins"]
if "skipAutoPermissionPrompt" in preserved:
    d["skipAutoPermissionPrompt"] = preserved["skipAutoPermissionPrompt"]
if "autoContinueAtUsageLimit" in preserved:
    d["autoContinueAtUsageLimit"] = preserved["autoContinueAtUsageLimit"]
if isinstance(d.get("hooks"), dict) and isinstance(preserved.get("hooks"), dict):
    merged_hooks = dict(preserved["hooks"])
    for ev, groups in d["hooks"].items():
        if ev not in merged_hooks or not isinstance(merged_hooks[ev], list):
            merged_hooks[ev] = groups
        else:
            existing_cmds = {
                str((h or {}).get("command") or "")
                for grp in merged_hooks[ev]
                if isinstance(grp, dict)
                for h in (grp.get("hooks") or [])
                if isinstance(h, dict)
            }
            for grp in groups if isinstance(groups, list) else []:
                if not isinstance(grp, dict):
                    continue
                grp_cmds = [str((h or {}).get("command") or "") for h in (grp.get("hooks") or []) if isinstance(h, dict)]
                if not all(c in existing_cmds for c in grp_cmds if c):
                    merged_hooks[ev].append(grp)
    d["hooks"] = merged_hooks
elif isinstance(preserved.get("hooks"), dict):
    d["hooks"] = preserved["hooks"]

open(dst_p, "w", encoding="utf-8").write(json.dumps(d, indent=2, ensure_ascii=False) + "\n")
PY
    NEW_SHA=$(sha256sum "$STAGE_DIR/settings.json" | awk '{print $1}')
    safe_write_claude "$STAGE_DIR/settings.json" ".claude/settings.json" 644 root:claude 1

    python3 -I - "/etc/cc-hygiene/config.env" "$NEW_SHA" "$NEW_MANAGED_SHA" <<'PY'
import grp, os, sys, tempfile
cfg_p, s_sha, m_sha = sys.argv[1:4]
lines = open(cfg_p, encoding="utf-8").readlines()
out = []
seen_s = seen_ms = False
for line in lines:
    if line.startswith("EXPECTED_SETTINGS_SHA256="):
        out.append(f'EXPECTED_SETTINGS_SHA256="{s_sha}"\n')
        seen_s = True
    elif line.startswith("EXPECTED_MANAGED_SETTINGS_SHA256="):
        out.append(f'EXPECTED_MANAGED_SETTINGS_SHA256="{m_sha}"\n')
        seen_ms = True
    else:
        out.append(line)
if not seen_s:
    out.append(f'EXPECTED_SETTINGS_SHA256="{s_sha}"\n')
if not seen_ms:
    out.append(f'EXPECTED_MANAGED_SETTINGS_SHA256="{m_sha}"\n')
claude_gid = grp.getgrnam("claude").gr_gid
fd, tmp = tempfile.mkstemp(dir=os.path.dirname(cfg_p), prefix=".config.env.")
try:
    os.fchmod(fd, 0o640)
    os.fchown(fd, 0, claude_gid)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.writelines(out)
    os.replace(tmp, cfg_p)
except Exception:
    os.unlink(tmp)
    raise
PY
  fi
fi

/usr/local/bin/cc-hygiene verify
echo "ROLLBACK_ACTIVE_RELEASE:"
cat /opt/frontier/current/RELEASE.json
echo "ROLLBACK_ATOMIC_OK"
REMOTE_RB
