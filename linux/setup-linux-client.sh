#!/usr/bin/env bash
# Frontier Linux desktop/workstation client setup (x86_64 and ARM64).
# Usage: ./linux/setup-linux-client.sh [--dry-run] [--no-shell-rc] <vps_ip> [cf_country_code] [iana_timezone]
# Note: `--dry-run` stages client files into $HOME without starting systemd user services or probing SSH
# (used by CI isolated-HOME tests); use `bin/install.sh --dry-run` for a zero-write preview.
set -euo pipefail

export PATH="$HOME/.local/bin:$PATH:/usr/local/bin:/usr/bin:/bin"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

DRY_RUN=0
NO_SHELL_RC="${FRONTIER_NO_SHELL_RC:-0}"
while (( $# > 0 )); do
  case "$1" in
    --dry-run) DRY_RUN=1; shift ;;
    --no-shell-rc) NO_SHELL_RC=1; shift ;;
    *) break ;;
  esac
done

INSTALL_ROOT="$REPO_ROOT"
case "$REPO_ROOT" in
  "$HOME/.claude/plugins/cache/"*)
    mkdir -p "$HOME/.frontier" && chmod 700 "$HOME/.frontier"
    TMP_APP="$(mktemp -d "$HOME/.frontier/.app-stage.XXXXXX")"
    if command -v rsync >/dev/null 2>&1; then
      rsync -a --delete --exclude '.git' --exclude 'node_modules' --exclude '__pycache__' --exclude '.DS_Store' \
        "$REPO_ROOT/" "$TMP_APP/"
    else
      (cd "$REPO_ROOT" && tar -cf - --exclude='.git' --exclude='node_modules' --exclude='__pycache__' .) | (cd "$TMP_APP" && tar -xf -)
    fi
    rm -rf "$HOME/.frontier/app.old"
    [[ -d "$HOME/.frontier/app" ]] && mv "$HOME/.frontier/app" "$HOME/.frontier/app.old"
    mv "$TMP_APP" "$HOME/.frontier/app"
    rm -rf "$HOME/.frontier/app.old"
    INSTALL_ROOT="$HOME/.frontier/app"
    ;;
esac
REPO_FOR_ENV="$INSTALL_ROOT"
if [[ -n "${FRONTIER_SOURCE_GIT_REPO:-}" && -d "${FRONTIER_SOURCE_GIT_REPO}/.git" ]]; then
  REPO_FOR_ENV="$FRONTIER_SOURCE_GIT_REPO"
elif [[ -d "$REPO_ROOT/.git" ]]; then
  REPO_FOR_ENV="$REPO_ROOT"
fi

CLI_ADMIN_USER="${FRONTIER_ADMIN_USER:-}"
CLI_SSH_KEY="${FRONTIER_SSH_KEY:-}"

TARGET_ENV="$HOME/.frontier/target.env"
# shellcheck disable=SC1090
[[ -r "$TARGET_ENV" ]] && source "$TARGET_ENV"

VPS_IP="${1:-${CC_EXPECTED_IPV4:-}}"
EXPECTED_CF_LOC="${2:-${CC_EXPECTED_CF_LOC:-}}"
EXPECTED_TZ="${3:-${CC_EXPECTED_TZ:-UTC}}"
ADMIN_USER="${CLI_ADMIN_USER:-${FRONTIER_ADMIN_USER:-ubuntu}}"
SSH_KEY="${CLI_SSH_KEY:-${FRONTIER_SSH_KEY:-$HOME/.ssh/id_ed25519_frontier_vps}}"

if [[ -z "$VPS_IP" ]]; then
  echo "Usage: $0 [--dry-run] <vps_ip> [cf_country_code] [iana_timezone]" >&2
  exit 2
fi
[[ "$VPS_IP" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "Invalid IPv4: $VPS_IP" >&2; exit 2; }
[[ "$ADMIN_USER" =~ ^[a-z_][a-z0-9_-]{0,31}$ ]] || { echo "Invalid admin user: $ADMIN_USER" >&2; exit 2; }

chmod +x "$INSTALL_ROOT/bin/frontier" "$INSTALL_ROOT/bin/install.sh" "$INSTALL_ROOT"/mac/bin/*

# 1. Install symlinks in ~/.local/bin and standalone copies in ~/.frontier/{bin,docs,completions,shell}
mkdir -p "$HOME/.local/bin" "$HOME/.frontier" "$HOME/.frontier/bin" "$HOME/.frontier/docs" "$HOME/.frontier/completions" "$HOME/.frontier/shell" \
  "$HOME/.config/wezterm" "$HOME/.config/ghostty" "$HOME/.config/systemd/user" "$HOME/.ssh"
chmod 700 "$HOME/.frontier" "$HOME/.ssh"

# Remove any legacy ~/.local/bin/cc symlink pointing to Frontier so /usr/bin/cc stays the C compiler
if [[ -L "$HOME/.local/bin/cc" ]]; then
  LEGACY_CC_TARGET="$(readlink "$HOME/.local/bin/cc" 2>/dev/null || true)"
  case "$LEGACY_CC_TARGET" in
    *frontier*|*mac/bin/cc) rm -f "$HOME/.local/bin/cc" ;;
  esac
fi

ln -sf "$INSTALL_ROOT/bin/frontier" "$HOME/.local/bin/frontier"
install -m 755 "$INSTALL_ROOT/bin/frontier" "$HOME/.frontier/bin/frontier"
"$INSTALL_ROOT/bin/frontier" completion zsh > "$HOME/.frontier/completions/_frontier" 2>/dev/null || true
"$INSTALL_ROOT/bin/frontier" completion bash > "$HOME/.frontier/completions/frontier.bash" 2>/dev/null || true
install -m 644 "$INSTALL_ROOT/mac/shell/init.zsh" "$HOME/.frontier/shell/init.zsh"
install -m 644 "$INSTALL_ROOT/mac/shell/init.bash" "$HOME/.frontier/shell/init.bash"
install -m 644 "$INSTALL_ROOT/mac/shell/frontier.fish" "$HOME/.frontier/shell/init.fish"
for f in frontier-shell cc-ssh-dial.py cc-vps-link cc-pty-wrap.py cc-folder-upload.py cc-auth-browser cc-smart-paste cc-push-clip-image cc-push-drop-file cc-mac-bridge.py cc-cua-bridge.py cc-port-watcher.py; do
  ln -sf "$INSTALL_ROOT/mac/bin/$f" "$HOME/.local/bin/$f"
  install -m 755 "$INSTALL_ROOT/mac/bin/$f" "$HOME/.frontier/bin/$f"
done
for stale in cc-dictate cc-mlx-whisperd.py cc-mac-quarantine.sh cc-mac-quarantine; do
  rm -f "$HOME/.local/bin/$stale" "$HOME/.frontier/bin/$stale"
done
# Install non-interactive `claude` executable shim strictly inside ~/.frontier/bin (never replacing ~/.local/bin/claude)
install -m 755 "$INSTALL_ROOT/mac/bin/claude-shim" "$HOME/.frontier/bin/claude"
rm -f "$HOME/.frontier/bin/cc"
install -m 755 "$INSTALL_ROOT/iac/backup-logs.sh" "$HOME/.frontier/bin/cc-backup-logs"
for pdf in cheatsheet.pdf cheatsheet.ru.pdf; do
  if [[ -f "$INSTALL_ROOT/docs/$pdf" ]]; then
    install -m 644 "$INSTALL_ROOT/docs/$pdf" "$HOME/.frontier/docs/$pdf"
  fi
done

if (( NO_SHELL_RC == 0 )); then
  for pair in "$HOME/.bashrc:$HOME/.frontier/shell/init.bash" "$HOME/.zshrc:$HOME/.frontier/shell/init.zsh"; do
    rc_f="${pair%%:*}"; init_f="${pair#*:}"
    if [[ -f "$rc_f" ]] && grep -Fq "# >>> frontier >>>" "$rc_f" 2>/dev/null; then
      continue
    fi
    if [[ ! -f "$rc_f" ]] && ! [[ ! -e "$rc_f" && ! -L "$rc_f" && "$(basename "$rc_f")" == ".bashrc" ]]; then
      continue
    fi
    {
      printf '\n# >>> frontier >>>\n'
      printf '[ -r "%s" ] && . "%s"\n' "$init_f" "$init_f"
      printf '# <<< frontier <<<\n'
    } >> "$rc_f"
  done
  if [[ -d "$HOME/.config/fish" ]]; then
    mkdir -p "$HOME/.config/fish/conf.d"
    ln -sf "$HOME/.frontier/shell/init.fish" "$HOME/.config/fish/conf.d/frontier.fish"
  fi
fi

# 2. Merge target parameters safely into ~/.frontier/target.env (atomic 0600, shlex-quoted)
# Default FRONTIER_WRAP_CLAUDE=1 on install so `claude` works on the server right away
# (running `frontier off` or `frontier wrap off` switches back to local anytime).
DEFAULT_WRAP_CLAUDE="1"
python3 - "$TARGET_ENV" "$VPS_IP" "$EXPECTED_CF_LOC" "$EXPECTED_TZ" "$REPO_FOR_ENV" "$ADMIN_USER" "$SSH_KEY" "$DEFAULT_WRAP_CLAUDE" <<'PY'
import os, shlex, sys, tempfile
path, ip, loc, tz, repo, admin, key, default_wrap = sys.argv[1:9]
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
has_wrap = False
if os.path.exists(path):
    with open(path, encoding="utf-8") as f:
        for line in f:
            key_name = line.split("=", 1)[0].strip() if "=" in line else ""
            if key_name == "FRONTIER_WRAP_CLAUDE":
                has_wrap = True
            if key_name in updates:
                lines.append(f"{key_name}={shlex.quote(updates[key_name])}\n")
                seen.add(key_name)
            else:
                lines.append(line)
for k, v in updates.items():
    if k not in seen:
        lines.append(f"{k}={shlex.quote(v)}\n")
if not has_wrap:
    lines.append(f"FRONTIER_WRAP_CLAUDE={shlex.quote(default_wrap)}\n")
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
DIAL_PY="$HOME/.frontier/bin/cc-ssh-dial.py"
if (( DRY_RUN == 0 )) && ([[ "${FRONTIER_REFRESH_HOST_KEY:-0}" == "1" ]] || ! ssh-keygen -F "$VPS_IP" -f "$KNOWN_HOSTS" >/dev/null 2>&1); then
  SCANNED_KEY=""
  if [[ -r "$DIAL_PY" ]]; then
    DIAL_PY_PROXY="$(python3 -I -c 'import shlex,sys; print(shlex.quote(sys.argv[1]).replace("%", "%%"))' "$DIAL_PY")"
    TMP_KH_DIR="$(mktemp -d "${TMPDIR:-/tmp}/frontier-kh.XXXXXX")"
    chmod 700 "$TMP_KH_DIR"
    TMP_KH="${TMP_KH_DIR}/known_hosts"
    ssh -F /dev/null \
      -o "ProxyCommand=/usr/bin/python3 -I ${DIAL_PY_PROXY} %h %p" \
      -o HashKnownHosts=no \
      -o GlobalKnownHostsFile=/dev/null \
      -o StrictHostKeyChecking=accept-new \
      -o "UserKnownHostsFile=${TMP_KH}" \
      -o BatchMode=yes \
      -o PreferredAuthentications=none \
      -o HostKeyAlgorithms=ssh-ed25519 \
      -o ConnectTimeout=10 \
      "scan@${VPS_IP}" true >/dev/null 2>&1 || true
    if [[ -r "$TMP_KH" ]]; then
      SCANNED_KEY=$(grep -E "^${VPS_IP//./\\.}[[:space:]]+ssh-ed25519[[:space:]]+" "$TMP_KH" | head -n 1 || true)
    fi
    rm -rf "$TMP_KH_DIR"
  fi
  if [[ -z "$SCANNED_KEY" ]]; then
    SCANNED_KEY=$(ssh-keyscan -4 -T 5 -t ed25519 "$VPS_IP" 2>/dev/null | grep -E '^[^#[:space:]]+[[:space:]]+ssh-ed25519[[:space:]]+' | head -n 1 || true)
  fi
  if [[ -z "$SCANNED_KEY" ]]; then
    SCANNED_KEY=$(ssh-keyscan -4 -T 5 -p 443 -t ed25519 "$VPS_IP" 2>/dev/null | sed -E 's/^\[([^]]+)\]:443[[:space:]]+/\1 /' | grep -E '^[^#[:space:]]+[[:space:]]+ssh-ed25519[[:space:]]+' | head -n 1 || true)
  fi
  if [[ -n "$SCANNED_KEY" ]]; then
    ssh-keygen -R "$VPS_IP" -f "$KNOWN_HOSTS" >/dev/null 2>&1 || true
    printf '%s\n' "$SCANNED_KEY" >> "$KNOWN_HOSTS"
  fi
fi

SSH_CFG="$HOME/.ssh/config"
touch "$SSH_CFG" && chmod 600 "$SSH_CFG"
python3 - "$SSH_CFG" "$VPS_IP" "$SSH_KEY" "$KNOWN_HOSTS" "$ADMIN_USER" "$DIAL_PY" <<'PY'
import re, sys
cfg_path, ip, key, kh, admin, dial_py = sys.argv[1:7]
dial_escaped = dial_py.replace("%", "%%")
text = open(cfg_path, encoding="utf-8").read()
# OpenSSH ssh_config(5) is first-match-wins: prepend BEFORE any user `Host *` block
block = f"""# >>> FRONTIER VPS START >>>
Host frontier-vps
    HostName {ip}
    User claude
    IdentityFile "{key}"
    IdentitiesOnly yes
    UserKnownHostsFile "{kh}"
    StrictHostKeyChecking yes
    ForwardAgent no
    AddressFamily inet
    ProxyCommand /usr/bin/python3 -I "{dial_escaped}" %h %p
    SetEnv LANG=en_US.UTF-8 LC_ALL=en_US.UTF-8
    ControlMaster auto
    ControlPath ~/.frontier/cm-%r@%h:%p
    ControlPersist 24h
    ConnectTimeout 14
    ServerAliveInterval 15
    ServerAliveCountMax 3
    TCPKeepAlive yes
    IPQoS none

Host frontier-vps-tty
    HostName {ip}
    User claude
    IdentityFile "{key}"
    IdentitiesOnly yes
    UserKnownHostsFile "{kh}"
    StrictHostKeyChecking yes
    ForwardAgent no
    AddressFamily inet
    ProxyCommand /usr/bin/python3 -I "{dial_escaped}" %h %p
    SetEnv LANG=en_US.UTF-8 LC_ALL=en_US.UTF-8
    ControlMaster auto
    ControlPath ~/.frontier/cm-tty-%r@%h:%p
    ControlPersist 24h
    ConnectTimeout 14
    ServerAliveInterval 15
    ServerAliveCountMax 3
    TCPKeepAlive yes
    IPQoS none

Host frontier-vps-sync
    HostName {ip}
    User claude
    IdentityFile "{key}"
    IdentitiesOnly yes
    UserKnownHostsFile "{kh}"
    StrictHostKeyChecking yes
    ForwardAgent no
    AddressFamily inet
    ProxyCommand /usr/bin/python3 -I "{dial_escaped}" %h %p
    SetEnv LANG=en_US.UTF-8 LC_ALL=en_US.UTF-8
    ControlMaster no
    ControlPath none
    Compression yes
    ConnectTimeout 14
    ServerAliveInterval 15
    ServerAliveCountMax 3
    TCPKeepAlive yes
    IPQoS throughput

Host frontier-vps-admin
    HostName {ip}
    User {admin}
    IdentityFile "{key}"
    IdentitiesOnly yes
    UserKnownHostsFile "{kh}"
    StrictHostKeyChecking yes
    ForwardAgent no
    AddressFamily inet
    ProxyCommand /usr/bin/python3 -I "{dial_escaped}" %h %p
    SetEnv LANG=en_US.UTF-8 LC_ALL=en_US.UTF-8
    ConnectTimeout 14
    ServerAliveInterval 15
    ServerAliveCountMax 3
    IPQoS none
# <<< FRONTIER VPS END <<<
"""
pattern = re.compile(r"\n?# >>> FRONTIER VPS START >>>.*?# <<< FRONTIER VPS END <<<\n?", re.S)
rest = pattern.sub("\n", text).lstrip("\n")
new_text = block + ("\n" + rest if rest else "")
open(cfg_path, "w", encoding="utf-8").write(new_text)
PY

CLAUDE_UID="1001"
if (( DRY_RUN == 0 )); then
  CLAUDE_UID=$(ssh -o BatchMode=yes -o ConnectTimeout=10 -o ControlMaster=no frontier-vps 'id -u' 2>/dev/null || echo "1001")
fi
SOCKS_PORT="${CC_AUTH_SOCKS_PORT:-10880}"
UPSTREAM_SOCKS_PORT="${CC_UPSTREAM_SOCKS_PORT:-$((SOCKS_PORT + 1))}"
UNIT_DIR="$HOME/.config/systemd/user"
LAUNCH_PATH="${HOME}/.frontier/bin:${HOME}/.local/bin:/usr/local/bin:/usr/bin:/bin:/snap/bin:/var/lib/flatpak/exports/bin"

# 5. systemd --user units: bridge (after graphical-session.target for DISPLAY/WAYLAND_DISPLAY), reverse SSH + SOCKS5, port watcher
cat > "$UNIT_DIR/frontier-mac-bridge.service" <<UNIT
[Unit]
Description=Frontier Push-Only Client Bridge
After=graphical-session.target
PartOf=graphical-session.target
StartLimitIntervalSec=0

[Service]
Type=simple
Environment=PATH=${LAUNCH_PATH}
ExecStart=/usr/bin/python3 ${HOME}/.frontier/bin/cc-mac-bridge.py
Restart=always
RestartSec=2

[Install]
WantedBy=graphical-session.target default.target
UNIT

cat > "$UNIT_DIR/frontier-cua-bridge.service" <<UNIT
[Unit]
Description=Frontier Filtered Local Computer Use MCP Bridge
After=graphical-session.target
PartOf=graphical-session.target
StartLimitIntervalSec=0

[Service]
Type=simple
Environment=PATH=${LAUNCH_PATH}
ExecStart=/usr/bin/python3 ${HOME}/.frontier/bin/cc-cua-bridge.py
Restart=always
RestartSec=3

[Install]
WantedBy=graphical-session.target default.target
UNIT

cat > "$UNIT_DIR/frontier-vps-link.service" <<UNIT
[Unit]
Description=Frontier VPS Reverse Bridges & Upstream SOCKS5 Tunnel
After=network-online.target frontier-mac-bridge.service frontier-cua-bridge.service
Wants=frontier-mac-bridge.service frontier-cua-bridge.service
StartLimitIntervalSec=0

[Service]
Type=simple
Environment=PATH=${LAUNCH_PATH}
Environment=CC_REMOTE_UID=${CLAUDE_UID}
Environment=CC_UPSTREAM_SOCKS_PORT=${UPSTREAM_SOCKS_PORT}
ExecStart=/usr/bin/python3 -I ${HOME}/.frontier/bin/cc-vps-link
Restart=always
RestartSec=1

[Install]
WantedBy=default.target
UNIT

cat > "$UNIT_DIR/frontier-port-watcher.service" <<UNIT
[Unit]
Description=Frontier VPS Status & Automatic Port Forwarder
After=network-online.target frontier-vps-link.service
StartLimitIntervalSec=0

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
  systemctl --user enable frontier-mac-bridge.service frontier-cua-bridge.service
  systemctl --user restart frontier-mac-bridge.service frontier-cua-bridge.service
  if ssh -o BatchMode=yes -o ConnectTimeout=5 -o ControlMaster=no frontier-vps true 2>/dev/null; then
    VPS_REACHABLE=1
    systemctl --user enable frontier-vps-link.service frontier-port-watcher.service
    systemctl --user restart frontier-vps-link.service frontier-port-watcher.service
  else
    echo "WARNING: frontier-vps (${VPS_IP}) is currently unreachable over SSH; enable frontier-vps-link.service once online." >&2
  fi
fi

# 6. Configure VS Code, Cursor, and Windsurf Remote-SSH + Claude wrapper (string-aware JSONC)
for editor_dir in "$HOME/.config/Code/User" "$HOME/.config/Cursor/User" "$HOME/.config/Windsurf/User"; do
  if [[ -d "$(dirname "$editor_dir")" ]]; then
    mkdir -p "$editor_dir"
    python3 - "$editor_dir/settings.json" "$HOME/.frontier/bin/claude" <<'PY'
import datetime, json, os, shutil, sys
p = sys.argv[1]
claude_wrapper = sys.argv[2]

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
had_existing = False
if os.path.exists(p):
    raw = open(p, encoding="utf-8").read()
    if raw.strip():
        had_existing = True
        try:
            d = json.loads(raw)
        except Exception:
            try:
                d = json.loads(strip_jsonc(raw))
                stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
                shutil.copy2(p, f"{p}.bak.{stamp}")
                had_existing = False
            except Exception:
                print(f"WARNING: skipping non-JSON settings file {p} (left untouched)", file=sys.stderr)
                sys.exit(0)
        if not isinstance(d, dict):
            print(f"WARNING: skipping non-object settings file {p} (left untouched)", file=sys.stderr)
            sys.exit(0)

if had_existing and not os.path.exists(f"{p}.frontier-orig.bak"):
    shutil.copy2(p, f"{p}.frontier-orig.bak")

if not isinstance(d.get("remote.SSH.remotePlatform"), dict):
    d["remote.SSH.remotePlatform"] = {}
d["remote.SSH.remotePlatform"]["frontier-vps"] = "linux"
d["remote.SSH.useLocalServer"] = True
d["remote.SSH.connectTimeout"] = 30
if not isinstance(d.get("remote.extensionKind"), dict):
    d["remote.extensionKind"] = {}
d["remote.extensionKind"]["anthropic.claude-code"] = ["workspace"]
d["claudeCode.claudeProcessWrapper"] = claude_wrapper
open(p, "w", encoding="utf-8").write(json.dumps(d, indent=2, ensure_ascii=False) + "\n")
PY
  fi
done

# 7. Install Freedesktop desktop launcher for GNOME/KDE app menus
mkdir -p "$HOME/.local/share/applications"
cat > "$HOME/.local/share/applications/frontier.desktop" <<DESKTOP
[Desktop Entry]
Type=Application
Name=Frontier (Claude Code)
Comment=Open Claude Code on your Frontier Linux server
Exec=${HOME}/.frontier/bin/frontier-shell
Terminal=true
Categories=Development;Utility;
DESKTOP

echo "LINUX_CLIENT_SETUP_OK (DRY_RUN=${DRY_RUN}, CLAUDE_UID=${CLAUDE_UID}, TARGET=${VPS_IP}/${EXPECTED_CF_LOC}/${EXPECTED_TZ}, VPS_REACHABLE=${VPS_REACHABLE})"
