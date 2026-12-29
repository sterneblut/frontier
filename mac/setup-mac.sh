#!/usr/bin/env bash
# Frontier macOS client setup (works on both Apple Silicon and Intel Macs).
# Usage: ./mac/setup-mac.sh [--no-shell-rc] <vps_ip> [cf_country_code] [iana_timezone]
set -euo pipefail

export PATH="$HOME/.local/bin:$PATH:/opt/homebrew/bin:/usr/local/bin"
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

# If invoked from Claude Code's versioned plugin cache or macOS TCC-protected folders
# (Desktop/Documents/Downloads), stage a durable copy in ~/.frontier/app while keeping
# FRONTIER_REPO_PATH pointing at the source git checkout if one exists.
INSTALL_ROOT="$REPO_ROOT"
if (( DRY_RUN == 0 )); then
  case "$REPO_ROOT" in
    "$HOME/.claude/plugins/cache/"*|"$HOME/Desktop/"*|"$HOME/Documents/"*|"$HOME/Downloads/"*)
      mkdir -p "$HOME/.frontier" && chmod 700 "$HOME/.frontier"
      TMP_APP="$(mktemp -d "$HOME/.frontier/.app-stage.XXXXXX")"
      rsync -a --delete --exclude '.git' --exclude 'node_modules' --exclude '__pycache__' --exclude '.DS_Store' --exclude 'mac/bin/cc-pasteboard' \
        "$REPO_ROOT/" "$TMP_APP/"
      rm -rf "$HOME/.frontier/app.old"
      [[ -d "$HOME/.frontier/app" ]] && mv "$HOME/.frontier/app" "$HOME/.frontier/app.old"
      mv "$TMP_APP" "$HOME/.frontier/app"
      rm -rf "$HOME/.frontier/app.old"
      INSTALL_ROOT="$HOME/.frontier/app"
      ;;
  esac
fi
REPO_FOR_ENV="$INSTALL_ROOT"
if [[ -n "${FRONTIER_SOURCE_GIT_REPO:-}" && -d "${FRONTIER_SOURCE_GIT_REPO}/.git" ]]; then
  REPO_FOR_ENV="$FRONTIER_SOURCE_GIT_REPO"
elif [[ -d "$REPO_ROOT/.git" ]]; then
  REPO_FOR_ENV="$REPO_ROOT"
fi

# Preserve caller-supplied env overrides before sourcing ~/.frontier/target.env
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
  echo "Usage: $0 [--dry-run] [--no-shell-rc] <vps_ip> [cf_country_code] [iana_timezone]" >&2
  exit 2
fi
[[ "$VPS_IP" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "Invalid IPv4: $VPS_IP" >&2; exit 2; }
[[ "$ADMIN_USER" =~ ^[a-z_][a-z0-9_-]{0,31}$ ]] || { echo "Invalid admin user: $ADMIN_USER" >&2; exit 2; }

if (( DRY_RUN == 1 )); then
  echo "MAC_SETUP_DRY_RUN_OK (TARGET=${VPS_IP}/${EXPECTED_CF_LOC}/${EXPECTED_TZ}, ADMIN=${ADMIN_USER}, REPO=${REPO_FOR_ENV})"
  exit 0
fi

command -v swiftc >/dev/null 2>&1 || {
  echo "ERROR: Xcode Command Line Tools (swiftc) not found. Install with: xcode-select --install" >&2
  exit 1
}

chmod +x "$INSTALL_ROOT/bin/frontier" "$INSTALL_ROOT/bin/install.sh" "$INSTALL_ROOT"/mac/bin/* "$INSTALL_ROOT"/mac/app/build-apps.sh

# 1. Symlink CLI for terminal use AND install TCC-safe copies into ~/.frontier/{bin,docs,completions,shell}
mkdir -p "$HOME/.local/bin" "$HOME/.frontier" "$HOME/.frontier/bin" "$HOME/.frontier/docs" "$HOME/.frontier/completions" "$HOME/.frontier/shell" "$HOME/.ssh" "$HOME/Library/LaunchAgents"
chmod 700 "$HOME/.frontier" "$HOME/.ssh"

# Remove any legacy ~/.local/bin/cc symlink pointing to Frontier so /usr/bin/cc remains the C compiler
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
BRIDGE_BIN_CHANGED=1
CUA_BIN_CHANGED=1
LINK_BIN_CHANGED=1
PORT_BIN_CHANGED=1
if [[ -f "$HOME/.frontier/bin/cc-mac-bridge.py" ]] && cmp -s "$INSTALL_ROOT/mac/bin/cc-mac-bridge.py" "$HOME/.frontier/bin/cc-mac-bridge.py"; then BRIDGE_BIN_CHANGED=0; fi
if [[ -f "$HOME/.frontier/bin/cc-cua-bridge.py" ]] && cmp -s "$INSTALL_ROOT/mac/bin/cc-cua-bridge.py" "$HOME/.frontier/bin/cc-cua-bridge.py"; then CUA_BIN_CHANGED=0; fi
if [[ -f "$HOME/.frontier/bin/cc-vps-link" ]] && cmp -s "$INSTALL_ROOT/mac/bin/cc-vps-link" "$HOME/.frontier/bin/cc-vps-link"; then LINK_BIN_CHANGED=0; fi
if [[ -f "$HOME/.frontier/bin/cc-port-watcher.py" ]] && cmp -s "$INSTALL_ROOT/mac/bin/cc-port-watcher.py" "$HOME/.frontier/bin/cc-port-watcher.py"; then PORT_BIN_CHANGED=0; fi
for f in frontier-shell cc-ssh-dial.py cc-vps-link cc-pty-wrap.py cc-folder-upload.py cc-auth-browser cc-smart-paste cc-push-clip-image cc-push-drop-file cc-mac-bridge.py cc-cua-bridge.py cc-port-watcher.py; do
  ln -sf "$INSTALL_ROOT/mac/bin/$f" "$HOME/.local/bin/$f"
  install -m 755 "$INSTALL_ROOT/mac/bin/$f" "$HOME/.frontier/bin/$f"
done
# Remove deprecated helpers from prior releases if present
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
  for pair in "$HOME/.zshrc:$HOME/.frontier/shell/init.zsh" "$HOME/.bashrc:$HOME/.frontier/shell/init.bash"; do
    rc_f="${pair%%:*}"; init_f="${pair#*:}"
    if [[ -f "$rc_f" ]] && grep -Fq "# >>> frontier >>>" "$rc_f" 2>/dev/null; then
      continue
    fi
    if [[ ! -f "$rc_f" ]] && ! [[ ! -e "$rc_f" && ! -L "$rc_f" && "$(basename "$rc_f")" == ".zshrc" ]]; then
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

DOMAIN="gui/$(id -u)"
APPS_DIR_PRE="/Applications"
[[ -w "$APPS_DIR_PRE" ]] || APPS_DIR_PRE="$HOME/Applications"
OLD_APP_SHA="$(cat "$APPS_DIR_PRE/Frontier.app/Contents/Resources/.build-sha256" 2>/dev/null || true)"
"$INSTALL_ROOT/mac/app/build-apps.sh"
if [[ -w /Applications && -x /Applications/Frontier.app/Contents/MacOS/Frontier ]]; then
  APP_BIN="/Applications/Frontier.app/Contents/MacOS/Frontier"
  NEW_APP_SHA="$(cat "/Applications/Frontier.app/Contents/Resources/.build-sha256" 2>/dev/null || true)"
elif [[ -x "$HOME/Applications/Frontier.app/Contents/MacOS/Frontier" ]]; then
  APP_BIN="$HOME/Applications/Frontier.app/Contents/MacOS/Frontier"
  NEW_APP_SHA="$(cat "$HOME/Applications/Frontier.app/Contents/Resources/.build-sha256" 2>/dev/null || true)"
else
  APP_BIN="/Applications/Frontier.app/Contents/MacOS/Frontier"
  NEW_APP_SHA=""
fi
MENU_BIN_CHANGED=1
if [[ "${FRONTIER_FORCE_REBUILD:-0}" != "1" && -n "$OLD_APP_SHA" && "$OLD_APP_SHA" == "$NEW_APP_SHA" ]]; then
  MENU_BIN_CHANGED=0
fi

# 2. Merge target parameters safely into ~/.frontier/target.env (atomic 0600, shlex-quoted)
# Default FRONTIER_WRAP_CLAUDE=1 on install so `claude` works on the server right away
# (clicking "Turn Off" in Frontier.app or running `frontier wrap off` switches back to local anytime).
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
if [[ "${FRONTIER_REFRESH_HOST_KEY:-0}" == "1" ]] || ! ssh-keygen -F "$VPS_IP" -f "$KNOWN_HOSTS" >/dev/null 2>&1; then
  SCANNED_KEY=""
  if [[ -r "$DIAL_PY" ]]; then
    DIAL_PY_PROXY="$(/usr/bin/python3 -I -c 'import shlex,sys; print(shlex.quote(sys.argv[1]).replace("%", "%%"))' "$DIAL_PY")"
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
# OpenSSH ssh_config(5) is strictly first-match-wins: prepend BEFORE any user `Host *` block
# and double-quote paths containing spaces. ProxyCommand is only invoked on cold TCP dials
# (never when reusing an active ControlMaster socket).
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

CLAUDE_UID=$(ssh -o BatchMode=yes -o ConnectTimeout=10 frontier-vps 'id -u' 2>/dev/null || echo "1001")
SOCKS_PORT="${CC_AUTH_SOCKS_PORT:-10880}"
UPSTREAM_SOCKS_PORT="${CC_UPSTREAM_SOCKS_PORT:-$((SOCKS_PORT + 1))}"
LAUNCH_PATH="${HOME}/.frontier/bin:${HOME}/.local/bin:/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin"

write_plist_if_changed() {
  local dest="$1" tmp
  tmp="$(mktemp "${TMPDIR:-/tmp}/frontier-plist.XXXXXX")"
  cat > "$tmp"
  if [[ -f "$dest" ]] && cmp -s "$tmp" "$dest"; then
    rm -f "$tmp"
    return 1
  fi
  install -m 644 "$tmp" "$dest"
  rm -f "$tmp"
  return 0
}

# 5. LaunchAgent 1: Push-only client bridge daemon
BRIDGE_PLIST="$HOME/Library/LaunchAgents/com.frontier.mac-bridge.plist"
BRIDGE_CHANGED=0
if write_plist_if_changed "$BRIDGE_PLIST" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>com.frontier.mac-bridge</string>
  <key>ProgramArguments</key><array>
    <string>/usr/bin/python3</string>
    <string>${HOME}/.frontier/bin/cc-mac-bridge.py</string>
  </array>
  <key>EnvironmentVariables</key><dict>
    <key>PATH</key><string>${LAUNCH_PATH}</string>
    <key>HOME</key><string>${HOME}</string>
  </dict>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>StandardOutPath</key><string>${HOME}/.frontier/mac-bridge.out.log</string>
  <key>StandardErrorPath</key><string>${HOME}/.frontier/mac-bridge.err.log</string>
</dict></plist>
PLIST
then
  BRIDGE_CHANGED=1
fi

# 5b. LaunchAgent 1b: Filtered local Computer Use MCP bridge (`~/.frontier/cua-mcp.sock`)
CUA_BRIDGE_PLIST="$HOME/Library/LaunchAgents/com.frontier.cua-bridge.plist"
CUA_CHANGED=0
if write_plist_if_changed "$CUA_BRIDGE_PLIST" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>com.frontier.cua-bridge</string>
  <key>ProgramArguments</key><array>
    <string>/usr/bin/python3</string>
    <string>${HOME}/.frontier/bin/cc-cua-bridge.py</string>
  </array>
  <key>EnvironmentVariables</key><dict>
    <key>PATH</key><string>${LAUNCH_PATH}</string>
    <key>HOME</key><string>${HOME}</string>
  </dict>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>ThrottleInterval</key><integer>3</integer>
  <key>StandardOutPath</key><string>${HOME}/.frontier/cua-bridge.out.log</string>
  <key>StandardErrorPath</key><string>${HOME}/.frontier/cua-bridge.err.log</string>
</dict></plist>
PLIST
then
  CUA_CHANGED=1
fi

# 6. LaunchAgent 2: Race-free reverse bridges (mac-bridge + cua-mcp) + upstream SOCKS5
LINK_PLIST="$HOME/Library/LaunchAgents/com.frontier.vps-link.plist"
LINK_CHANGED=0
if write_plist_if_changed "$LINK_PLIST" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>com.frontier.vps-link</string>
  <key>ProgramArguments</key><array>
    <string>/usr/bin/python3</string>
    <string>-I</string>
    <string>${HOME}/.frontier/bin/cc-vps-link</string>
  </array>
  <key>EnvironmentVariables</key><dict>
    <key>PATH</key><string>${LAUNCH_PATH}</string>
    <key>HOME</key><string>${HOME}</string>
    <key>CC_REMOTE_UID</key><string>${CLAUDE_UID}</string>
    <key>CC_UPSTREAM_SOCKS_PORT</key><string>${UPSTREAM_SOCKS_PORT}</string>
  </dict>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>ThrottleInterval</key><integer>1</integer>
  <key>StandardOutPath</key><string>${HOME}/.frontier/vps-link.out.log</string>
  <key>StandardErrorPath</key><string>${HOME}/.frontier/vps-link.err.log</string>
</dict></plist>
PLIST
then
  LINK_CHANGED=1
fi

# 7. LaunchAgent 3: Status probe & automatic localhost port forwarder
PORT_PLIST="$HOME/Library/LaunchAgents/com.frontier.port-watcher.plist"
PORT_CHANGED=0
if write_plist_if_changed "$PORT_PLIST" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>com.frontier.port-watcher</string>
  <key>ProgramArguments</key><array>
    <string>/usr/bin/python3</string>
    <string>${HOME}/.frontier/bin/cc-port-watcher.py</string>
  </array>
  <key>EnvironmentVariables</key><dict>
    <key>PATH</key><string>${LAUNCH_PATH}</string>
    <key>HOME</key><string>${HOME}</string>
  </dict>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>ThrottleInterval</key><integer>5</integer>
  <key>StandardOutPath</key><string>${HOME}/.frontier/port-watcher.out.log</string>
  <key>StandardErrorPath</key><string>${HOME}/.frontier/port-watcher.err.log</string>
</dict></plist>
PLIST
then
  PORT_CHANGED=1
fi

# 8. LaunchAgent 4: Menu Bar App (Frontier.app, LSUIElement=true)
MENU_PLIST="$HOME/Library/LaunchAgents/com.frontier.menubar.plist"
MENU_CHANGED=0
if write_plist_if_changed "$MENU_PLIST" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>com.frontier.menubar</string>
  <key>ProgramArguments</key><array>
    <string>${APP_BIN}</string>
  </array>
  <key>EnvironmentVariables</key><dict>
    <key>PATH</key><string>${LAUNCH_PATH}</string>
    <key>HOME</key><string>${HOME}</string>
  </dict>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict>
  <key>ThrottleInterval</key><integer>5</integer>
  <key>StandardOutPath</key><string>${HOME}/.frontier/menubar.out.log</string>
  <key>StandardErrorPath</key><string>${HOME}/.frontier/menubar.err.log</string>
</dict></plist>
PLIST
then
  MENU_CHANGED=1
fi

# Prefer `launchctl kickstart -k` when the plist is unchanged and already loaded so macOS
# backgroundtaskmanagementd never pops a duplicate "Background Items Added" banner on updates.
rebootstrap_agent() {
  local dom="$1" label="$2" plist="$3" changed="${4:-1}" i=0
  if (( changed == 0 )) && launchctl print "${dom}/${label}" >/dev/null 2>&1; then
    if launchctl kickstart -k "${dom}/${label}" 2>/dev/null; then
      return 0
    fi
  fi
  launchctl bootout "${dom}/${label}" 2>/dev/null || true
  while (( i < 15 )); do
    launchctl print "${dom}/${label}" >/dev/null 2>&1 || break
    sleep 0.1
    i=$((i + 1))
  done
  for i in 1 2 3; do
    if launchctl bootstrap "$dom" "$plist" 2>/dev/null; then
      return 0
    fi
    sleep 0.3
  done
  launchctl bootstrap "$dom" "$plist"
}

is_agent_running() {
  local _out=""
  _out="$(launchctl print "${1}/${2}" 2>/dev/null || true)"
  [[ "$_out" == *"state = running"* ]]
}

if (( BRIDGE_CHANGED == 1 || BRIDGE_BIN_CHANGED == 1 )) || ! is_agent_running "$DOMAIN" "com.frontier.mac-bridge"; then
  rebootstrap_agent "$DOMAIN" "com.frontier.mac-bridge" "$BRIDGE_PLIST" "$BRIDGE_CHANGED"
fi
if (( CUA_CHANGED == 1 || CUA_BIN_CHANGED == 1 )) || ! is_agent_running "$DOMAIN" "com.frontier.cua-bridge"; then
  rebootstrap_agent "$DOMAIN" "com.frontier.cua-bridge" "$CUA_BRIDGE_PLIST" "$CUA_CHANGED"
fi

VPS_REACHABLE=0
if ssh -o BatchMode=yes -o ConnectTimeout=10 frontier-vps true 2>/dev/null; then
  VPS_REACHABLE=1
  if (( LINK_CHANGED == 1 )) || ! launchctl print "$DOMAIN/com.frontier.vps-link" >/dev/null 2>&1; then
    launchctl bootout "$DOMAIN/com.frontier.vps-link" 2>/dev/null || true
    for _sp in "${SOCKS_PORT}" "${UPSTREAM_SOCKS_PORT}"; do
      while IFS= read -r stale_pid; do
        if [[ -n "$stale_pid" ]] && ps -p "$stale_pid" -o command= 2>/dev/null | grep -Eq "ssh.*(frontier-vps|${_sp})"; then
          kill "$stale_pid" 2>/dev/null || true
        fi
      done < <(lsof -tiTCP:"${_sp}" -sTCP:LISTEN 2>/dev/null || true)
    done
    sleep 1
    : > "$HOME/.frontier/vps-link.err.log"
    rebootstrap_agent "$DOMAIN" "com.frontier.vps-link" "$LINK_PLIST" 1
    sleep 2
    ssh -o BatchMode=yes frontier-vps true >/dev/null 2>&1 || true
  elif (( LINK_BIN_CHANGED == 1 )) || ! is_agent_running "$DOMAIN" "com.frontier.vps-link"; then
    : > "$HOME/.frontier/vps-link.err.log"
    rebootstrap_agent "$DOMAIN" "com.frontier.vps-link" "$LINK_PLIST" 0
    sleep 2
    ssh -o BatchMode=yes frontier-vps true >/dev/null 2>&1 || true
  fi

  if (( PORT_CHANGED == 1 || PORT_BIN_CHANGED == 1 )) || ! is_agent_running "$DOMAIN" "com.frontier.port-watcher"; then
    rebootstrap_agent "$DOMAIN" "com.frontier.port-watcher" "$PORT_PLIST" "$PORT_CHANGED"
    sleep 1
  fi
else
  echo "WARNING: frontier-vps (${VPS_IP}) is currently unreachable over SSH; run 'frontier on' once the server is online." >&2
fi

if (( MENU_CHANGED == 1 || MENU_BIN_CHANGED == 1 )) || ! is_agent_running "$DOMAIN" "com.frontier.menubar"; then
  rebootstrap_agent "$DOMAIN" "com.frontier.menubar" "$MENU_PLIST" "$MENU_CHANGED"
fi

# 9. Configure VS Code, Cursor, and Windsurf Remote-SSH + Claude wrapper (string-aware JSONC)
for editor_dir in \
  "$HOME/Library/Application Support/Code/User" \
  "$HOME/Library/Application Support/Cursor/User" \
  "$HOME/Library/Application Support/Windsurf/User"; do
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

echo "MAC_SETUP_OK (CLAUDE_UID=${CLAUDE_UID}, TARGET=${VPS_IP}/${EXPECTED_CF_LOC}/${EXPECTED_TZ}, VPS_REACHABLE=${VPS_REACHABLE})"
