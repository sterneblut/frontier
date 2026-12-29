#!/usr/bin/env bash
# CI-gated atomic release deployer (`iac/deploy-release.sh`)
# 1) Refuses uncommitted local changes (and auto-pulls clean ~/.frontier/app installs).
# 2) Requires local HEAD to match origin/main.
# 3) Checks GitHub Actions CI for that exact commit SHA (gh CLI or public REST fallback).
# 4) Streams `git archive "$SHA"` into a timestamped `/opt/frontier/releases/<short_sha>-<ts>/`,
#    writes `RELEASE.json`, atomically swaps `/opt/frontier/previous` and `/opt/frontier/current`,
#    syncs all configs/managed-settings safely, runs live hygiene + hook checks, and rolls back on failure.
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
SSH_KEY="${CLI_SSH_KEY:-${FRONTIER_SSH_KEY:-$HOME/.ssh/id_ed25519_frontier_vps}}"
ADMIN_USER="${CLI_ADMIN_USER:-${FRONTIER_ADMIN_USER:-ubuntu}}"

if [[ -z "$VPS_IP" ]]; then
  echo "Usage: $0 <vps_ip> (or configure CC_EXPECTED_IPV4 in ~/.frontier/target.env)" >&2
  exit 2
fi
[[ "$VPS_IP" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "Invalid IPv4: $VPS_IP" >&2; exit 2; }
[[ "$ADMIN_USER" =~ ^[a-z_][a-z0-9_-]{0,31}$ ]] || { echo "Invalid admin user: $ADMIN_USER" >&2; exit 2; }
cd "$REPO_ROOT"

if [[ ! -d "$REPO_ROOT/.git" ]]; then
  echo "DEPLOY REFUSED: ${REPO_ROOT} is not a git clone. Run 'frontier update' from a git checkout or reinstall via install.sh." >&2
  exit 10
fi

REPO_SLUG="${FRONTIER_GH_REPO:-}"
if [[ -z "$REPO_SLUG" ]]; then
  ORIGIN_URL=$(git remote get-url origin 2>/dev/null || true)
  REPO_SLUG=$(printf '%s' "$ORIGIN_URL" | sed -E 's#^.*github\.com[:/]([^/]+/[^/.]+)(\.git)?$#\1#')
fi
[[ "$REPO_SLUG" == */* ]] || { echo "Unable to detect GitHub owner/repo (set FRONTIER_GH_REPO in ~/.frontier/target.env)" >&2; exit 2; }

if [[ -n "$(git status --porcelain)" ]]; then
  echo "DEPLOY REFUSED: uncommitted local changes detected. Commit and push to GitHub first." >&2
  git status --short >&2
  exit 10
fi

git fetch -q origin main
# For one-command install clones (~/.frontier/app), fast-forward to origin/main automatically
if [[ "$REPO_ROOT" == "$HOME/.frontier/app" ]]; then
  git pull --ff-only -q origin main || true
fi

SHA=$(git rev-parse HEAD)
SHORT_SHA=$(git rev-parse --short=10 HEAD)
ORIGIN_SHA=$(git rev-parse origin/main)
if [[ "$SHA" != "$ORIGIN_SHA" ]]; then
  echo "DEPLOY REFUSED: local HEAD ($SHORT_SHA) != origin/main (${ORIGIN_SHA:0:10}). Push or pull from GitHub first." >&2
  exit 11
fi

CI_JSON=""
if command -v gh >/dev/null 2>&1; then
  CI_JSON=$(gh run list --repo "$REPO_SLUG" --commit "$SHA" --workflow ci.yml --limit 5 --json status,conclusion,url,databaseId 2>/dev/null || true)
fi
if [[ -z "$CI_JSON" || "$CI_JSON" == "[]" ]]; then
  CI_JSON=$(curl -fsSL --max-time 10 "https://api.github.com/repos/${REPO_SLUG}/actions/workflows/ci.yml/runs?head_sha=${SHA}&per_page=5" 2>/dev/null | \
    python3 -c 'import json,sys; d=json.load(sys.stdin); print(json.dumps([{"status":r.get("status"),"conclusion":r.get("conclusion"),"url":r.get("html_url"),"databaseId":r.get("id")} for r in d.get("workflow_runs",[])]))' 2>/dev/null || true)
fi
[[ -n "$CI_JSON" ]] || {
  echo "DEPLOY REFUSED: could not query GitHub Actions CI (authenticate with 'gh auth login' for private repos)." >&2
  exit 12
}
CI_URL=$(python3 - "$CI_JSON" <<'PY'
import json, sys
runs = json.loads(sys.argv[1])
for r in runs:
    if r.get("status") == "completed" and r.get("conclusion") == "success":
        print(r.get("url") or f"run:{r.get('databaseId')}")
        sys.exit(0)
sys.exit(1)
PY
) || {
  echo "DEPLOY REFUSED: GitHub Actions CI has not passed for commit $SHA on $REPO_SLUG." >&2
  echo "Runs seen: $CI_JSON" >&2
  exit 12
}

TREE_SHA256=$(git archive --format=tar "$SHA" | python3 -c 'import hashlib,sys; h=hashlib.sha256(); h.update(sys.stdin.buffer.read()); print(h.hexdigest())')
echo "=== [Deploy] Commit ${SHORT_SHA} verified by CI (${CI_URL}) ==="
echo "=== [Deploy] Archive SHA-256: ${TREE_SHA256} -> ${ADMIN_USER}@${VPS_IP} ==="

KNOWN_HOSTS="$HOME/.frontier/known_hosts"
CTRL_DIR="$(mktemp -d "${TMPDIR:-/tmp}/frontier-deploy-cm.XXXXXX")"
chmod 700 "$CTRL_DIR"
REMOTE_TAR=""
REMOTE_TAR_Q=""
DEPLOY_STARTED=0
SSH_OPTS=(-i "$SSH_KEY" -o IdentitiesOnly=yes -o BatchMode=yes -o UserKnownHostsFile="$KNOWN_HOSTS" -o StrictHostKeyChecking=yes -o ConnectTimeout=14 -o ServerAliveInterval=15 -o ServerAliveCountMax=3 -o ControlMaster=auto -o ControlPath="$CTRL_DIR/cm" -o ControlPersist=60)
cleanup_client_deploy() {
  local rc=$?
  if (( DEPLOY_STARTED == 0 )) && [[ -n "$REMOTE_TAR_Q" ]]; then
    ssh -o ConnectTimeout=4 "${SSH_OPTS[@]}" "${ADMIN_USER}@${VPS_IP}" "rm -f -- ${REMOTE_TAR_Q}" >/dev/null 2>&1 || true
  fi
  ssh -o ControlPath="$CTRL_DIR/cm" -O exit "${ADMIN_USER}@${VPS_IP}" >/dev/null 2>&1 || true
  rm -rf "$CTRL_DIR"
  return "$rc"
}
trap cleanup_client_deploy EXIT

# On macOS, prefer cc-ssh-dial.py FIRST: it routes cleanly over active VPN utun (avoiding ISP DPI/TSPU
# freezes where tiny probes pass on direct en0:22 but bulk archive transfers stall at 0 bytes) and falls
# back automatically to direct IPv4 [443, 22] when no VPN utun is active.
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
    echo "=== [Deploy] Direct :22 unreachable; tunneling admin SSH over warm ${WARM_ALIAS} ==="
    SSH_OPTS+=(-o "ProxyCommand=ssh -o BatchMode=yes -W 127.0.0.1:22 -- ${WARM_ALIAS}" -o "HostKeyAlias=${VPS_IP}")
  fi
fi
REMOTE_TAR=$(ssh "${SSH_OPTS[@]}" "${ADMIN_USER}@${VPS_IP}" 'umask 077 && mktemp "$HOME/.frontier-rel.XXXXXX.tar.gz"')
REMOTE_TAR_Q=$(python3 -c 'import shlex,sys; print(shlex.quote(sys.argv[1]))' "$REMOTE_TAR")
DEPLOY_ARGS_Q=$(python3 -c 'import shlex,sys; print(" ".join(shlex.quote(a) for a in sys.argv[1:]))' \
  "$SHA" "$SHORT_SHA" "$CI_URL" "$TREE_SHA256" "$REMOTE_TAR" "$ADMIN_USER")

git archive --format=tar.gz "$SHA" | ssh "${SSH_OPTS[@]}" "${ADMIN_USER}@${VPS_IP}" "cat > ${REMOTE_TAR_Q}"

DEPLOY_STARTED=1
set +e
ssh "${SSH_OPTS[@]}" "${ADMIN_USER}@${VPS_IP}" \
  "SUDO=''; [ \$(id -u) -eq 0 ] || SUDO=sudo; exec \$SUDO bash -s -- ${DEPLOY_ARGS_Q}" <<'REMOTE_DEPLOY'
set -euo pipefail
SHA="$1"
SHORT_SHA="$2"
CI_URL="$3"
TREE_SHA256="$4"
REMOTE_TAR="$5"
ADMIN_USER="$6"
SWAPPED=0
exec 9>/run/frontier-release.lock
flock -w 60 9 || { echo "DEPLOY ERROR: another release/settings operation is in progress" >&2; exit 1; }
STAGE_DIR="$(mktemp -d /run/frontier-deploy.XXXXXX)"
chmod 700 "$STAGE_DIR"
cleanup_deploy() {
  local rc=$?
  rm -rf "$REMOTE_TAR" "$STAGE_DIR"
  if (( rc != 0 && SWAPPED == 1 )) && [[ -L /opt/frontier/previous ]]; then
    # Server-side atomic pointer restore even if SSH disconnects mid-deploy
    local prev_t
    prev_t=$(readlink -f /opt/frontier/previous 2>/dev/null || true)
    if [[ -n "$prev_t" && -d "$prev_t" ]]; then
      ln -sfnT "$prev_t" /opt/frontier/current 2>/dev/null || true
    fi
    exit 86
  fi
  exit "$rc"
}
trap cleanup_deploy EXIT

REL_STAMP="$(date -u +%Y%m%d%H%M%S)"
REL_DIR="/opt/frontier/releases/${SHORT_SHA}-${REL_STAMP}"
install -d -m 755 -o root -g root /opt/frontier
install -d -m 700 -o root -g root /opt/frontier/releases "$REL_DIR"
install -d -m 750 -o root -g root /var/log/cc-hygiene
chmod 700 /opt/frontier/releases
chown root:root /opt/frontier/releases /var/log/cc-hygiene
chmod 750 /var/log/cc-hygiene
tar -xzf "$REMOTE_TAR" -C "$REL_DIR"
find "/home/${ADMIN_USER}" /root -maxdepth 1 -type f -name '.frontier-rel.*.tar.gz' -mmin +60 -delete 2>/dev/null || true

chmod 755 "$REL_DIR"/vps/bin/* "$REL_DIR"/iac/cc-hygiene.sh
chown -R root:root "$REL_DIR"
chmod 700 "$REL_DIR"

python3 - "$REL_DIR/RELEASE.json" "$SHA" "$SHORT_SHA" "$CI_URL" "$TREE_SHA256" <<'PY'
import datetime, json, sys
out, sha, short_sha, ci_url, digest = sys.argv[1:6]
with open(out, "w", encoding="utf-8") as f:
    json.dump({
        "commit": sha,
        "shortCommit": short_sha,
        "ciUrl": ci_url,
        "treeSha256": digest,
        "deployedAtUtc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }, f, indent=2)
    f.write("\n")
PY
chmod 644 "$REL_DIR/RELEASE.json"

PREV_TARGET=""
if [[ -L /opt/frontier/current ]]; then
  PREV_TARGET=$(readlink -f /opt/frontier/current || true)
  if [[ -n "$PREV_TARGET" && "$PREV_TARGET" != "$REL_DIR" && -d "$PREV_TARGET" ]]; then
    ln -sfn "$PREV_TARGET" /opt/frontier/previous
  fi
fi

ln -sfnT "$REL_DIR" /opt/frontier/current
SWAPPED=1
# Keep legacy hook symlinks alive only while a pre-upgrade claude-real session is still running in memory
if pgrep -u claude -f 'claude-real' >/dev/null 2>&1; then
  if [[ -n "$PREV_TARGET" && -d "$PREV_TARGET/vps-stack" ]]; then
    [[ -d "$PREV_TARGET/vps-stack/owner-mechanisms" ]] && ln -sfnT "$PREV_TARGET/vps-stack/owner-mechanisms" /opt/frontier/owner-mechanisms
    [[ -d "$PREV_TARGET/vps-stack/architect-linux" ]] && ln -sfnT "$PREV_TARGET/vps-stack/architect-linux" /opt/frontier/architect-linux
  fi
else
  rm -f /opt/frontier/owner-mechanisms /opt/frontier/architect-linux /usr/local/bin/archi /usr/local/bin/cc-whisper /usr/local/libexec/cc-hygiene-alert
fi

chown root:root /usr/local/bin /usr/local/lib 2>/dev/null || true
chmod 755 /usr/local/bin /usr/local/lib 2>/dev/null || true
install -m 755 "$REL_DIR/vps/bin/xdg-open" /usr/local/bin/xdg-open
ln -sf /usr/local/bin/xdg-open /usr/local/bin/open
ln -sf /usr/local/bin/xdg-open /usr/local/bin/to-mac
[[ -f "$REL_DIR/vps/bin/from-mac" ]] && install -m 755 "$REL_DIR/vps/bin/from-mac" /usr/local/bin/from-mac
if [[ -f "$REL_DIR/iac/configs/mosh_nodf.c" ]]; then
  if ! command -v gcc >/dev/null 2>&1; then
    DEBIAN_FRONTEND=noninteractive apt-get update -qq >/dev/null 2>&1 || true
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq gcc libc6-dev >/dev/null 2>&1 || true
  fi
  if command -v gcc >/dev/null 2>&1; then
    install -d -m 755 -o root -g root /usr/local/lib/frontier
    if gcc -shared -fPIC -O2 -Wall -Wextra "$REL_DIR/iac/configs/mosh_nodf.c" -o /usr/local/lib/frontier/.libmosh_nodf.so.new -ldl; then
      chown root:root /usr/local/lib/frontier/.libmosh_nodf.so.new
      chmod 755 /usr/local/lib/frontier/.libmosh_nodf.so.new
      mv -Tf /usr/local/lib/frontier/.libmosh_nodf.so.new /usr/local/lib/frontier/libmosh_nodf.so
    else
      rm -f /usr/local/lib/frontier/.libmosh_nodf.so.new
    fi
  fi
fi
if [[ -f "$REL_DIR/vps/bin/code" ]]; then
  install -m 755 "$REL_DIR/vps/bin/code" /usr/local/bin/code
  for _ide_link in cursor windsurf agy zed; do
    ln -sf /usr/local/bin/code "/usr/local/bin/$_ide_link"
  done
fi
install -m 755 "$REL_DIR/vps/bin/pbcopy" /usr/local/bin/pbcopy
[[ -f "$REL_DIR/vps/bin/pbpaste" ]] && install -m 755 "$REL_DIR/vps/bin/pbpaste" /usr/local/bin/pbpaste
install -m 755 "$REL_DIR/vps/bin/cc-notify" /usr/local/bin/cc-notify
install -m 755 "$REL_DIR/vps/bin/cc-prompt-guard.py" /usr/local/bin/cc-prompt-guard.py
[[ -f "$REL_DIR/vps/bin/cc-tool-guard.py" ]] && install -m 755 "$REL_DIR/vps/bin/cc-tool-guard.py" /usr/local/bin/cc-tool-guard.py
install -m 755 "$REL_DIR/vps/bin/cc-visual-inspect" /usr/local/bin/cc-visual-inspect
install -m 755 "$REL_DIR/vps/bin/cc-e2e-audit" /usr/local/bin/cc-e2e-audit
[[ -f "$REL_DIR/vps/bin/cc-cua-mcp" ]] && install -m 755 "$REL_DIR/vps/bin/cc-cua-mcp" /usr/local/bin/cc-cua-mcp
[[ -f "$REL_DIR/vps/bin/cc-x11-clip-sync.py" ]] && install -m 755 "$REL_DIR/vps/bin/cc-x11-clip-sync.py" /usr/local/bin/cc-x11-clip-sync
[[ -f "$REL_DIR/vps/bin/cc-session-relay.py" ]] && install -m 755 "$REL_DIR/vps/bin/cc-session-relay.py" /usr/local/bin/cc-session-relay
install -m 755 "$REL_DIR/iac/cc-hygiene.sh" /usr/local/bin/cc-hygiene
[[ -f "$REL_DIR/iac/configs/cc-safe-write.py" ]] && install -m 755 -o root -g root "$REL_DIR/iac/configs/cc-safe-write.py" /usr/local/libexec/cc-safe-write

# Ensure 24/7 VPS Computer Use desktop packages (openbox + AT-SPI + cua-driver) & user units
if ! command -v openbox >/dev/null 2>&1; then
  DEBIAN_FRONTEND=noninteractive apt-get update -qq >/dev/null 2>&1 || true
  DEBIAN_FRONTEND=noninteractive apt-get install -y -qq openbox at-spi2-core libatk-adaptor >/dev/null 2>&1 || true
fi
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
CLAUDE_UID=$(id -u claude)
SAFE_WRITE_BIN="$REL_DIR/iac/configs/cc-safe-write.py"
[[ -f "$SAFE_WRITE_BIN" ]] || SAFE_WRITE_BIN="/usr/local/libexec/cc-safe-write"
if [[ -f "$REL_DIR/iac/configs/cc-xvfb.service" ]]; then
  /usr/bin/python3 -I "$SAFE_WRITE_BIN" "$REL_DIR/iac/configs/cc-xvfb.service" /home/claude ".config/systemd/user/cc-xvfb.service" 644 claude:claude --dir-uid-gid claude:claude
fi
if [[ -f "$REL_DIR/iac/configs/cc-openbox.service" ]]; then
  /usr/bin/python3 -I "$SAFE_WRITE_BIN" "$REL_DIR/iac/configs/cc-openbox.service" /home/claude ".config/systemd/user/cc-openbox.service" 644 claude:claude --dir-uid-gid claude:claude
fi
if [[ -f "$REL_DIR/iac/configs/cc-x11-clip-sync.service" ]]; then
  /usr/bin/python3 -I "$SAFE_WRITE_BIN" "$REL_DIR/iac/configs/cc-x11-clip-sync.service" /home/claude ".config/systemd/user/cc-x11-clip-sync.service" 644 claude:claude --dir-uid-gid claude:claude
fi
if [[ -f "$REL_DIR/iac/configs/tmux.conf" ]]; then
  _T_TZ="UTC"
  _T_LOC="VPS"
  if [[ -r /etc/cc-hygiene/config.env ]]; then
    _T_TZ=$(awk -F= '/^EXPECTED_TZ=/{gsub(/"/,"",$2); print $2; exit}' /etc/cc-hygiene/config.env)
    _T_LOC=$(awk -F= '/^EXPECTED_CF_LOC=/{gsub(/"/,"",$2); print $2; exit}' /etc/cc-hygiene/config.env)
    _T_TZ="${_T_TZ:-UTC}"
    _T_LOC="${_T_LOC:-VPS}"
  fi
  sed \
    -e "s|__CLAUDE_UID__|${CLAUDE_UID}|g" \
    -e "s|__EXPECTED_CF_LOC__|${_T_LOC}|g" \
    -e "s|__EXPECTED_TZ__|${_T_TZ}|g" \
    "$REL_DIR/iac/configs/tmux.conf" > "$STAGE_DIR/tmux.conf"
  /usr/bin/python3 -I "$SAFE_WRITE_BIN" "$STAGE_DIR/tmux.conf" /home/claude ".tmux.conf" 644 claude:claude --dir-uid-gid claude:claude
  sudo -u claude tmux set-environment -g BROWSER "/usr/local/bin/xdg-open" 2>/dev/null || true
  sudo -u claude tmux set-option -g mouse off 2>/dev/null || true
  sudo -u claude tmux unbind-key -T copy-mode-vi MouseDragEnd1Pane 2>/dev/null || true
  sudo -u claude tmux unbind-key -T copy-mode MouseDragEnd1Pane 2>/dev/null || true
fi
sudo -u claude -H python3 -I - <<'WANTS_PY'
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
for unit in ("cc-xvfb.service", "cc-openbox.service", "cc-x11-clip-sync.service"):
    src = base / unit
    dst = wants / unit
    if src.is_file() and not src.is_symlink():
        if dst.is_symlink() or dst.is_file():
            dst.unlink(missing_ok=True)
        if not dst.exists():
            os.symlink(str(src), str(dst))
WANTS_PY
sudo -u claude XDG_RUNTIME_DIR="/run/user/${CLAUDE_UID}" systemctl --user daemon-reload 2>/dev/null || true
sudo -u claude XDG_RUNTIME_DIR="/run/user/${CLAUDE_UID}" systemctl --user enable --now cc-xvfb.service cc-openbox.service cc-x11-clip-sync.service 2>/dev/null || true
if [[ -f "$REL_DIR/vps/bin/cc-x11-clip-sync.py" ]]; then
  sudo -u claude XDG_RUNTIME_DIR="/run/user/${CLAUDE_UID}" systemctl --user restart cc-x11-clip-sync.service 2>/dev/null || true
fi
# Upgrade running Xvfb resolution to 2560x1440x24 if still on old 1280x720x24
if pgrep -u claude -a Xvfb 2>/dev/null | grep -q '1280x720x24'; then
  sudo -u claude XDG_RUNTIME_DIR="/run/user/${CLAUDE_UID}" systemctl --user restart cc-xvfb.service cc-openbox.service 2>/dev/null || true
fi
# Merge Dual-Plane Computer Use MCP servers into /home/claude/.claude.json safely as claude
sudo -u claude -H python3 -I - <<'MCP_PY'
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
if [[ -x /usr/local/bin/cua-driver && ! -d /home/claude/.claude/skills/cua-driver ]]; then
  sudo -u claude -H /usr/local/bin/cua-driver mcp-config --client claude >/dev/null 2>&1 || true
fi

CUR_TZ="UTC"
CUR_LOC=""
if [[ -r /etc/cc-hygiene/config.env ]]; then
  CUR_TZ=$(awk -F= '/^EXPECTED_TZ=/{gsub(/"/,"",$2); print $2; exit}' /etc/cc-hygiene/config.env)
  CUR_LOC=$(awk -F= '/^EXPECTED_CF_LOC=/{gsub(/"/,"",$2); print $2; exit}' /etc/cc-hygiene/config.env)
  CUR_TZ="${CUR_TZ:-UTC}"
fi
VPS_LOCALE="en_US.UTF-8"
[[ "$CUR_LOC" == "RU" ]] && VPS_LOCALE="en_US.UTF-8"

# Sync sysctl, strict DoT DNS, IPv6/ISP-DNS lock BEFORE loading nftables DNS egress pinning
if [[ -f "$REL_DIR/iac/configs/sysctl-99-cc-hygiene.conf" ]]; then
  install -m 644 "$REL_DIR/iac/configs/sysctl-99-cc-hygiene.conf" /etc/sysctl.d/99-cc-hygiene.conf
  sysctl --system >/dev/null 2>&1 || true
fi
if [[ -f "$REL_DIR/iac/configs/resolved-99-frontier.conf" ]]; then
  install -d -m 755 /etc/systemd/resolved.conf.d
  install -m 644 "$REL_DIR/iac/configs/resolved-99-frontier.conf" /etc/systemd/resolved.conf.d/99-frontier.conf
  systemctl restart systemd-resolved 2>/dev/null || true
fi
if [[ -f "$REL_DIR/iac/configs/cc-ipv6-lock.sh" ]]; then
  install -m 755 "$REL_DIR/iac/configs/cc-ipv6-lock.sh" /usr/local/libexec/cc-ipv6-lock
fi
if [[ -f "$REL_DIR/iac/configs/cc-ipv6-lock.service" ]]; then
  install -m 644 "$REL_DIR/iac/configs/cc-ipv6-lock.service" /etc/systemd/system/cc-ipv6-lock.service
fi
[[ -f "$REL_DIR/iac/configs/cc-hygiene-monitor.service" ]] && install -m 644 "$REL_DIR/iac/configs/cc-hygiene-monitor.service" /etc/systemd/system/cc-hygiene-monitor.service
[[ -f "$REL_DIR/iac/configs/cc-hygiene-monitor.timer" ]] && install -m 644 "$REL_DIR/iac/configs/cc-hygiene-monitor.timer" /etc/systemd/system/cc-hygiene-monitor.timer
[[ -f "$REL_DIR/iac/configs/cc-hygiene-asn.service" ]] && install -m 644 "$REL_DIR/iac/configs/cc-hygiene-asn.service" /etc/systemd/system/cc-hygiene-asn.service
[[ -f "$REL_DIR/iac/configs/cc-hygiene-asn.timer" ]] && install -m 644 "$REL_DIR/iac/configs/cc-hygiene-asn.timer" /etc/systemd/system/cc-hygiene-asn.timer
systemctl disable --now sapfir-architect.service sapfir-tg-proxy.service 2>/dev/null || true
rm -f /etc/systemd/system/sapfir-architect.service /etc/systemd/system/sapfir-tg-proxy.service
SSH_PORT_443=1
if ss -H -tlnp 'sport = :443' 2>/dev/null | grep -vqE 'sshd|systemd'; then
  SSH_PORT_443=0
fi
if [[ -f "$REL_DIR/iac/configs/ssh-socket-ipv4.conf" ]]; then
  install -d -m 755 /etc/systemd/system/ssh.socket.d
  rm -f /etc/systemd/system/ssh.socket.d/99-ipv4-only.conf
  if (( SSH_PORT_443 == 1 )); then
    install -m 644 "$REL_DIR/iac/configs/ssh-socket-ipv4.conf" /etc/systemd/system/ssh.socket.d/zz-frontier-ipv4.conf
  else
    printf '[Socket]\nListenStream=\nListenStream=0.0.0.0:22\n' > /etc/systemd/system/ssh.socket.d/zz-frontier-ipv4.conf
    chmod 644 /etc/systemd/system/ssh.socket.d/zz-frontier-ipv4.conf
  fi
fi
systemctl daemon-reload
systemctl reenable cc-ipv6-lock.service >/dev/null 2>&1 || true
systemctl restart cc-ipv6-lock.service
systemctl restart cc-hygiene-monitor.timer cc-hygiene-asn.timer 2>/dev/null || true

# Migrate user-level tmpfiles rule (remove root /etc/tmpfiles.d rule that tripped unsafe path transition)
rm -f /etc/tmpfiles.d/frontier-inbox.conf
python3 -I - <<'FIXCFG_PY'
import os, pwd, stat
pw = pwd.getpwnam("claude")
uid, gid = pw.pw_uid, pw.pw_gid
flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_DIRECTORY", 0)

def fix_dir(dir_fd: int, depth: int) -> None:
    if depth > 4:
        return
    st = os.fstat(dir_fd)
    if not stat.S_ISDIR(st.st_mode):
        return
    if st.st_uid == 0:
        os.fchown(dir_fd, uid, gid)
    for entry in os.scandir(dir_fd):
        try:
            est = os.lstat(entry.name, dir_fd=dir_fd)
        except OSError:
            continue
        if stat.S_ISLNK(est.st_mode):
            continue
        if stat.S_ISDIR(est.st_mode):
            try:
                sub_fd = os.open(entry.name, flags, dir_fd=dir_fd)
            except OSError:
                continue
            try:
                fix_dir(sub_fd, depth + 1)
            finally:
                os.close(sub_fd)
        elif stat.S_ISREG(est.st_mode) and est.st_uid == 0:
            try:
                f_fd = os.open(entry.name, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0), dir_fd=dir_fd)
            except OSError:
                continue
            try:
                os.fchown(f_fd, uid, gid)
            finally:
                os.close(f_fd)

try:
    h_fd = os.open("/home/claude", flags)
except OSError:
    raise SystemExit(0)
try:
    try:
        c_fd = os.open(".config", flags, dir_fd=h_fd)
    except OSError:
        raise SystemExit(0)
    try:
        if os.fstat(c_fd).st_uid == 0:
            fix_dir(c_fd, 0)
    finally:
        os.close(c_fd)
finally:
    os.close(h_fd)
FIXCFG_PY
if [[ -f "$REL_DIR/iac/configs/frontier-tmpfiles.conf" ]]; then
  CLAUDE_UID=$(id -u claude)
  sudo -u claude -H bash -lc '
set -euo pipefail
mkdir -p "$HOME/.config/user-tmpfiles.d"
cat > "$HOME/.config/user-tmpfiles.d/frontier-inbox.conf"
chmod 644 "$HOME/.config/user-tmpfiles.d/frontier-inbox.conf"
' < "$REL_DIR/iac/configs/frontier-tmpfiles.conf"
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

install -d -m 755 -o root -g root /etc/claude-code

if [[ -f "$REL_DIR/iac/configs/nftables.conf" ]] && nft -c -f "$REL_DIR/iac/configs/nftables.conf" >/dev/null 2>&1; then
  install -m 600 -o root -g root "$REL_DIR/iac/configs/nftables.conf" /etc/nftables.conf
  nft -f /etc/nftables.conf
fi

if [[ -f "$REL_DIR/iac/configs/sshd-00-frontier.conf" ]]; then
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
  if [[ -f /etc/ssh/sshd_config.d/00-frontier.conf ]]; then
    cp -p /etc/ssh/sshd_config.d/00-frontier.conf "$STAGE_DIR/00-frontier.conf.prev"
  fi
  SSH_PENALTIES=""
  if sshd -t -o "PerSourcePenalties=no" >/dev/null 2>&1; then
    SSH_PENALTIES="PerSourcePenalties no"
  fi
  python3 - "$REL_DIR/iac/configs/sshd-00-frontier.conf" "$STAGE_DIR/00-frontier.conf.new" "$ADMIN_USER" "$PERMIT_ROOT" "$CUR_TZ" "$SSH_PORT_443" "$SSH_PENALTIES" <<'PY'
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
  rm -f /etc/ssh/sshd_config.d/99-frontier.conf
  for login_log in /var/log/wtmp /var/log/btmp /var/log/lastlog /run/utmp; do
    if [[ -f "$login_log" ]]; then
      chown root:utmp "$login_log" 2>/dev/null || true
      chmod 640 "$login_log" 2>/dev/null || true
    fi
  done
  if ! sshd -t; then
    if [[ -f "$STAGE_DIR/00-frontier.conf.prev" ]]; then
      install -m 600 -o root -g root "$STAGE_DIR/00-frontier.conf.prev" /etc/ssh/sshd_config.d/00-frontier.conf
    fi
    exit 1
  fi
  systemctl daemon-reload
  if systemctl is-active --quiet ssh.socket; then
    systemctl restart ssh.socket
  fi
  systemctl reload ssh 2>/dev/null || systemctl restart ssh 2>/dev/null || true
fi

# Update /etc/environment with TZ & LANG for non-login SSH sessions
python3 - "$CUR_TZ" "$VPS_LOCALE" <<'PY'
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

# Install enterprise managed-settings.json (root-owned, unbypassable by claude)
install -d -m 755 /etc/claude-code
MANAGED_TMPL="$REL_DIR/iac/configs/managed-settings-vps.json"
SETTINGS_TMPL="$REL_DIR/iac/configs/claude-settings-vps.json"
NEW_MANAGED_SHA=""
if [[ -f "$MANAGED_TMPL" ]]; then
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
fi

cp "$REL_DIR/iac/configs/CLAUDE-vps.md" "$STAGE_DIR/CLAUDE.md"
/usr/bin/python3 -I /usr/local/libexec/cc-safe-write "$STAGE_DIR/CLAUDE.md" /home/claude ".claude/CLAUDE.md" 644 root:claude --dir-uid-gid claude:claude --immutable

if [[ -f "$SETTINGS_TMPL" && -r /etc/cc-hygiene/config.env ]]; then
  if [[ -f "$REL_DIR/iac/configs/claude-wrapper.sh" ]]; then
    sed "s|__EXPECTED_TZ__|${CUR_TZ}|g" "$REL_DIR/iac/configs/claude-wrapper.sh" > /usr/local/bin/claude
    chmod 755 /usr/local/bin/claude
  fi
  sudo -u claude -H python3 - <<'VSCODE_PY'
import json, os, tempfile
from pathlib import Path

home = Path.home()
if not home.is_symlink():
    for root_name in (".vscode-server", ".cursor-server"):
        cur = home
        safe = True
        for part in (root_name, "data", "Machine"):
            cur = cur / part
            if cur.is_symlink() or (cur.exists() and not cur.is_dir()):
                safe = False
                break
            if not cur.exists():
                cur.mkdir(mode=0o750)
        if not safe:
            continue
        cfg = cur / "settings.json"
        if cfg.is_symlink() or (cfg.exists() and not cfg.is_file()):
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
  # Render user settings strictly in Python (no sed interpolation!), preserving validated preferences
  # ONLY via O_NOFOLLOW + dir_fd root-owned reader (`cc-safe-write --read-root-owned`).
  EXISTING_SETTINGS_JSON=""
  if [[ -x /usr/local/libexec/cc-safe-write ]]; then
    EXISTING_SETTINGS_JSON=$(/usr/bin/python3 -I /usr/local/libexec/cc-safe-write --read-root-owned /home/claude ".claude/settings.json" 2>/dev/null || true)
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
  /usr/bin/python3 -I /usr/local/libexec/cc-safe-write "$STAGE_DIR/settings.json" /home/claude ".claude/settings.json" 644 root:claude --dir-uid-gid claude:claude --immutable

  python3 -I - "/etc/cc-hygiene/config.env" "$NEW_SHA" "$NEW_MANAGED_SHA" <<'PY'
import grp, os, sys, tempfile
cfg_p, s_sha, m_sha = sys.argv[1:4]
lines = open(cfg_p, encoding="utf-8").readlines()
out = []
seen_s = seen_mp = seen_ms = False
for line in lines:
    if line.startswith("EXPECTED_SETTINGS_SHA256="):
        out.append(f'EXPECTED_SETTINGS_SHA256="{s_sha}"\n')
        seen_s = True
    elif line.startswith("EXPECTED_MANAGED_SETTINGS_PATH="):
        out.append('EXPECTED_MANAGED_SETTINGS_PATH="/etc/claude-code/managed-settings.json"\n')
        seen_mp = True
    elif line.startswith("EXPECTED_MANAGED_SETTINGS_SHA256="):
        out.append(f'EXPECTED_MANAGED_SETTINGS_SHA256="{m_sha}"\n')
        seen_ms = True
    elif line.startswith("ALERT_HELPER="):
        out.append('ALERT_HELPER=""\n')
    else:
        out.append(line)
if not seen_s:
    out.append(f'EXPECTED_SETTINGS_SHA256="{s_sha}"\n')
if not seen_mp:
    out.append('EXPECTED_MANAGED_SETTINGS_PATH="/etc/claude-code/managed-settings.json"\n')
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

# Prune old releases (keep newest 5, never deleting current, previous, or active legacy hook target)
CUR_REAL=$(readlink -f /opt/frontier/current 2>/dev/null || true)
PREV_REAL=$(readlink -f /opt/frontier/previous 2>/dev/null || true)
python3 - "$CUR_REAL" "$PREV_REAL" <<'PY'
import os, shutil, sys
keep = {p for p in sys.argv[1:3] if p}
rel_root = "/opt/frontier/releases"
for legacy in ("/opt/frontier/owner-mechanisms", "/opt/frontier/architect-linux"):
    if os.path.islink(legacy):
        rp = os.path.realpath(legacy)
        if rp.startswith(rel_root + "/"):
            parts = rp[len(rel_root) + 1:].split("/", 1)
            if parts and parts[0]:
                keep.add(os.path.join(rel_root, parts[0]))
entries = []
for name in os.listdir(rel_root):
    p = os.path.join(rel_root, name)
    if os.path.isdir(p) and not os.path.islink(p):
        entries.append((os.path.getmtime(p), p))
entries.sort(reverse=True)
for _, p in entries[5:]:
    if p not in keep:
        shutil.rmtree(p, ignore_errors=True)
PY

/usr/local/bin/cc-hygiene verify
sudo -u claude -H bash -lc '
  set -euo pipefail
  OUT=$(printf "{\"tool_name\":\"Read\",\"tool_input\":{\"file_path\":\"/etc/cc-hygiene/config.env\"},\"cwd\":\"/home/claude\"}" | python3 -I /usr/local/bin/cc-tool-guard.py)
  python3 -c "import json,sys; d=json.loads(sys.argv[1]); assert d[\"hookSpecificOutput\"][\"permissionDecision\"] == \"deny\"" "$OUT"
'
cat /opt/frontier/current/RELEASE.json
echo "DEPLOY_ATOMIC_OK (${SHORT_SHA})"
REMOTE_DEPLOY
DEPLOY_RC=$?
set -e
if (( DEPLOY_RC == 86 )); then
  echo "POST-DEPLOY SMOKE FAILED after symlink swap — triggering automatic rollback." >&2
  "$SCRIPT_DIR/rollback-vps.sh" "$VPS_IP"
  exit 1
elif (( DEPLOY_RC != 0 )); then
  echo "DEPLOY FAILED before symlink swap (rc=$DEPLOY_RC); current release left untouched." >&2
  exit "$DEPLOY_RC"
fi
