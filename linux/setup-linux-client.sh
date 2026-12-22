#!/usr/bin/env bash
# Frontier Linux desktop/workstation client setup (x86_64 and ARM64).
# Usage: ./linux/setup-linux-client.sh [--dry-run] <vps_ip> [cf_country_code] [iana_timezone]
set -euo pipefail

export PATH="$HOME/.local/bin:/usr/local/bin:/usr/bin:/bin:$PATH"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

DRY_RUN=0
if [[ "${1:-}" == "--dry-run" ]]; then
  DRY_RUN=1
  shift
fi

CLI_ADMIN_USER="${FRONTIER_ADMIN_USER:-}"
CLI_SSH_KEY="${FRONTIER_SSH_KEY:-}"

TARGET_ENV="$HOME/.frontier/target.env"
# shellcheck disable=SC1090
[[ -r "$TARGET_ENV" ]] && source "$TARGET_ENV"

VPS_IP="${1:-${CC_EXPECTED_IPV4:-}}"
EXPECTED_CF_LOC="${2:-${CC_EXPECTED_CF_LOC:-VPS}}"
EXPECTED_TZ="${3:-${CC_EXPECTED_TZ:-UTC}}"
ADMIN_USER="${CLI_ADMIN_USER:-${FRONTIER_ADMIN_USER:-ubuntu}}"
SSH_KEY="${CLI_SSH_KEY:-${FRONTIER_SSH_KEY:-$HOME/.ssh/id_ed25519_frontier_vps}}"

if [[ -z "$VPS_IP" ]]; then
  echo "Usage: $0 [--dry-run] <vps_ip> [cf_country_code] [iana_timezone]" >&2
  exit 2
fi
[[ "$VPS_IP" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "Invalid IPv4: $VPS_IP" >&2; exit 2; }
[[ "$ADMIN_USER" =~ ^[a-z_][a-z0-9_-]{0,31}$ ]] || { echo "Invalid admin user: $ADMIN_USER" >&2; exit 2; }

chmod +x "$REPO_ROOT/bin/frontier" "$REPO_ROOT"/mac/bin/*

# 1. Install symlinks in ~/.local/bin and standalone copies in ~/.frontier/{bin,docs,completions}
mkdir -p "$HOME/.local/bin" "$HOME/.frontier" "$HOME/.frontier/bin" "$HOME/.frontier/docs" "$HOME/.frontier/completions" \
  "$HOME/.config/wezterm" "$HOME/.config/ghostty" "$HOME/.config/systemd/user" "$HOME/.ssh"
chmod 700 "$HOME/.frontier" "$HOME/.ssh"

ln -sf "$REPO_ROOT/bin/frontier" "$HOME/.local/bin/frontier"
install -m 755 "$REPO_ROOT/bin/frontier" "$HOME/.frontier/bin/frontier"
"$REPO_ROOT/bin/frontier" completion zsh > "$HOME/.frontier/completions/_frontier" 2>/dev/null || true
"$REPO_ROOT/bin/frontier" completion bash > "$HOME/.frontier/completions/frontier.bash" 2>/dev/null || true
for f in cc cc-auth-browser cc-dictate cc-smart-paste cc-push-clip-image cc-push-drop-file cc-mac-bridge.py cc-mac-quarantine.sh cc-port-watcher.py; do
  ln -sf "$REPO_ROOT/mac/bin/$f" "$HOME/.local/bin/$f"
  install -m 755 "$REPO_ROOT/mac/bin/$f" "$HOME/.frontier/bin/$f"
done
install -m 755 "$REPO_ROOT/iac/backup-logs.sh" "$HOME/.frontier/bin/cc-backup-logs"
ln -sf "$REPO_ROOT/mac/bin/cc-mac-quarantine.sh" "$HOME/.local/bin/cc-mac-quarantine"
for pdf in cheatsheet.pdf cheatsheet.ru.pdf; do
  if [[ -f "$REPO_ROOT/docs/$pdf" ]]; then
    install -m 644 "$REPO_ROOT/docs/$pdf" "$HOME/.frontier/docs/$pdf"
  fi
done

# 2. Merge target parameters safely into ~/.frontier/target.env (atomic 0600, shlex-quoted)
python3 - "$TARGET_ENV" "$VPS_IP" "$EXPECTED_CF_LOC" "$EXPECTED_TZ" "$REPO_ROOT" "$ADMIN_USER" "$SSH_KEY" <<'PY'
import os, shlex, sys, tempfile
path, ip, loc, tz, repo, admin, key = sys.argv[1:8]
updates = {
    "CC_EXPECTED_IPV4": ip,
    "CC_EXPECTED_CF_LOC": loc,
    "CC_EXPECTED_TZ": tz,
    "FRONTIER_REPO_PATH": repo,
    "FRONTIER_ADMIN_USER": admin,
    "FRONTIER_SSH_KEY": key,
}
for k, v in updates.items():
    if "\n" in v or "\r" in v:
        sys.exit(f"Invalid newline in {k}")
lines = []
seen = set()
if os.path.exists(path):
    with open(path, encoding="utf-8") as f:
        for line in f:
            key_name = line.split("=", 1)[0].strip() if "=" in line else ""
            if key_name in updates:
                lines.append(f"{key_name}={shlex.quote(updates[key_name])}\n")
                seen.add(key_name)
            else:
                lines.append(line)
for k, v in updates.items():
    if k not in seen:
        lines.append(f"{k}={shlex.quote(v)}\n")
fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path), prefix=".target.env.")
try:
    os.fchmod(fd, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.writelines(lines)
    os.replace(tmp, path)
except Exception:
    os.unlink(tmp)
    raise
PY

# 3. Pin VPS Ed25519 host key into ~/.frontier/known_hosts (preserve existing pin unless FRONTIER_REFRESH_HOST_KEY=1)
KNOWN_HOSTS="$HOME/.frontier/known_hosts"
touch "$KNOWN_HOSTS" && chmod 600 "$KNOWN_HOSTS"
if (( DRY_RUN == 0 )) && ([[ "${FRONTIER_REFRESH_HOST_KEY:-0}" == "1" ]] || ! ssh-keygen -F "$VPS_IP" -f "$KNOWN_HOSTS" >/dev/null 2>&1); then
  SCANNED_KEY=$(ssh-keyscan -4 -T 5 -t ed25519 "$VPS_IP" 2>/dev/null || true)
  if [[ -n "$SCANNED_KEY" ]]; then
    ssh-keygen -R "$VPS_IP" -f "$KNOWN_HOSTS" >/dev/null 2>&1 || true
    printf '%s\n' "$SCANNED_KEY" >> "$KNOWN_HOSTS"
  fi
fi

SSH_CFG="$HOME/.ssh/config"
touch "$SSH_CFG" && chmod 600 "$SSH_CFG"
python3 - "$SSH_CFG" "$VPS_IP" "$SSH_KEY" "$KNOWN_HOSTS" "$ADMIN_USER" <<'PY'
import re, sys
cfg_path, ip, key, kh, admin = sys.argv[1:6]
text = open(cfg_path, encoding="utf-8").read()
block = f"""# >>> FRONTIER VPS START >>>
Host frontier-vps
    HostName {ip}
    User claude
    IdentityFile {key}
    IdentitiesOnly yes
    UserKnownHostsFile {kh}
    StrictHostKeyChecking yes
    ForwardAgent no
    AddressFamily inet
    ControlMaster auto
    ControlPath ~/.frontier/cm-%r@%h:%p
    ControlPersist 24h
    ServerAliveInterval 10
    ServerAliveCountMax 3
    TCPKeepAlive yes
    IPQoS ef

Host frontier-vps-admin
    HostName {ip}
    User {admin}
    IdentityFile {key}
    IdentitiesOnly yes
    UserKnownHostsFile {kh}
    StrictHostKeyChecking yes
    ForwardAgent no
    AddressFamily inet
    ServerAliveInterval 15
    ServerAliveCountMax 3
    IPQoS ef
# <<< FRONTIER VPS END <<<
"""
pattern = re.compile(r"# >>> FRONTIER VPS START >>>.*?# <<< FRONTIER VPS END <<<\n?", re.S)
if pattern.search(text):
    text = pattern.sub(block, text)
else:
    if text and not text.endswith("\n"):
        text += "\n"
    text += "\n" + block
open(cfg_path, "w", encoding="utf-8").write(text)
PY

CLAUDE_UID="1001"
if (( DRY_RUN == 0 )); then
  CLAUDE_UID=$(ssh -o BatchMode=yes -o ConnectTimeout=5 -o ControlMaster=no frontier-vps 'id -u' 2>/dev/null || echo "1001")
fi
UNIT_DIR="$HOME/.config/systemd/user"
LAUNCH_PATH="${HOME}/.frontier/bin:${HOME}/.local/bin:/usr/local/bin:/usr/bin:/bin"

# 5. systemd --user units: bridge, reverse SSH link + SOCKS5 :10880, and port watcher
cat > "$UNIT_DIR/frontier-mac-bridge.service" <<UNIT
[Unit]
Description=Frontier Push-Only Client Bridge
After=default.target

[Service]
Type=simple
Environment=PATH=${LAUNCH_PATH}
ExecStart=/usr/bin/python3 ${HOME}/.frontier/bin/cc-mac-bridge.py
Restart=always
RestartSec=2

[Install]
WantedBy=default.target
UNIT

cat > "$UNIT_DIR/frontier-vps-link.service" <<UNIT
[Unit]
Description=Frontier VPS Reverse Bridge & SOCKS5 Tunnel
After=network-online.target frontier-mac-bridge.service
Wants=frontier-mac-bridge.service

[Service]
Type=simple
Environment=PATH=${LAUNCH_PATH}
ExecStart=/usr/bin/ssh -N -o BatchMode=yes -o ControlMaster=no -o ControlPath=none -o ServerAliveInterval=10 -o ServerAliveCountMax=3 -o ExitOnForwardFailure=yes -R /run/user/${CLAUDE_UID}/mac-bridge.sock:${HOME}/.frontier/mac-bridge.sock -D 127.0.0.1:10880 frontier-vps
Restart=always
RestartSec=3

[Install]
WantedBy=default.target
UNIT

cat > "$UNIT_DIR/frontier-port-watcher.service" <<UNIT
[Unit]
Description=Frontier VPS Status & Automatic Port Forwarder
After=network-online.target frontier-vps-link.service

[Service]
Type=simple
Environment=PATH=${LAUNCH_PATH}
ExecStart=/usr/bin/python3 ${HOME}/.frontier/bin/cc-port-watcher.py
Restart=always
RestartSec=5

[Install]
WantedBy=default.target
UNIT

VPS_REACHABLE=0
if (( DRY_RUN == 0 )) && command -v systemctl >/dev/null 2>&1 && systemctl --user status >/dev/null 2>&1; then
  systemctl --user daemon-reload
  systemctl --user enable --now frontier-mac-bridge.service
  if ssh -o BatchMode=yes -o ConnectTimeout=5 -o ControlMaster=no frontier-vps true 2>/dev/null; then
    VPS_REACHABLE=1
    systemctl --user enable --now frontier-vps-link.service frontier-port-watcher.service
  else
    echo "WARNING: frontier-vps (${VPS_IP}) is currently unreachable over SSH; enable frontier-vps-link.service once online." >&2
  fi
fi

# 6. Pin VS Code & Cursor anthropic.claude-code strictly to remote workspace (string-aware JSONC)
for editor_dir in "$HOME/.config/Code/User" "$HOME/.config/Cursor/User"; do
  if [[ -d "$(dirname "$editor_dir")" ]]; then
    mkdir -p "$editor_dir"
    python3 - "$editor_dir/settings.json" <<'PY'
import datetime, json, os, shutil, sys
p = sys.argv[1]

def strip_jsonc(text: str) -> str:
    out, i, n, in_str = [], 0, len(text), False
    while i < n:
        ch = text[i]
        if in_str:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(text[i + 1]); i += 2; continue
            if ch == '"': in_str = False
            i += 1
        elif ch == '"':
            in_str = True; out.append(ch); i += 1
        elif ch == "/" and i + 1 < n and text[i + 1] == "/":
            i += 2
            while i < n and text[i] != "\n": i += 1
        elif ch == "/" and i + 1 < n and text[i + 1] == "*":
            i += 2
            while i + 1 < n and not (text[i] == "*" and text[i + 1] == "/"): i += 1
            i += 2
        else:
            out.append(ch); i += 1
    s = "".join(out)
    res, j, m, in_s = [], 0, len(s), False
    while j < m:
        ch = s[j]
        if in_s:
            res.append(ch)
            if ch == "\\" and j + 1 < m:
                res.append(s[j + 1]); j += 2; continue
            if ch == '"': in_s = False
            j += 1
        elif ch == '"':
            in_s = True; res.append(ch); j += 1
        elif ch == ",":
            k = j + 1
            while k < m and s[k] in " \t\r\n": k += 1
            if k < m and s[k] in "}]":
                j += 1; continue
            res.append(ch); j += 1
        else:
            res.append(ch); j += 1
    return "".join(res)

d = {}
if os.path.exists(p):
    raw = open(p, encoding="utf-8").read()
    if raw.strip():
        try:
            d = json.loads(raw)
        except Exception:
            try:
                d = json.loads(strip_jsonc(raw))
                stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
                shutil.copy2(p, f"{p}.bak.{stamp}")
            except Exception:
                print(f"WARNING: skipping non-JSON settings file {p} (left untouched)", file=sys.stderr)
                sys.exit(0)
        if not isinstance(d, dict):
            print(f"WARNING: skipping non-object settings file {p} (left untouched)", file=sys.stderr)
            sys.exit(0)

if not isinstance(d.get("remote.SSH.remotePlatform"), dict):
    d["remote.SSH.remotePlatform"] = {}
d["remote.SSH.remotePlatform"]["frontier-vps"] = "linux"
d["remote.SSH.useLocalServer"] = True
d["remote.SSH.connectTimeout"] = 30
if not isinstance(d.get("remote.extensionKind"), dict):
    d["remote.extensionKind"] = {}
d["remote.extensionKind"]["anthropic.claude-code"] = ["workspace"]
open(p, "w", encoding="utf-8").write(json.dumps(d, indent=2, ensure_ascii=False) + "\n")
PY
  fi
done

if [[ "$(command -v cc 2>/dev/null || true)" == "/usr/bin/cc" ]] || [[ ":${PATH}:" != *":${HOME}/.local/bin:"* ]]; then
  echo "NOTE: Put ~/.local/bin first in your shell PATH (export PATH=\"\$HOME/.local/bin:\$PATH\") so 'frontier' works and 'cc' runs Frontier instead of /usr/bin/cc (or use 'frontier shell')."
fi

# 7. Install Freedesktop desktop launcher for GNOME/KDE app menus
mkdir -p "$HOME/.local/share/applications"
cat > "$HOME/.local/share/applications/frontier.desktop" <<DESKTOP
[Desktop Entry]
Type=Application
Name=Frontier (Claude Code)
Comment=Open Claude Code on your Frontier Linux server
Exec=${HOME}/.local/bin/cc
Terminal=true
Categories=Development;Utility;
DESKTOP

echo "LINUX_CLIENT_SETUP_OK (DRY_RUN=${DRY_RUN}, CLAUDE_UID=${CLAUDE_UID}, TARGET=${VPS_IP}/${EXPECTED_CF_LOC}/${EXPECTED_TZ}, VPS_REACHABLE=${VPS_REACHABLE})"
