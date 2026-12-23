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
SSH_OPTS=(-i "$SSH_KEY" -o IdentitiesOnly=yes -o BatchMode=yes -o UserKnownHostsFile="$KNOWN_HOSTS" -o StrictHostKeyChecking=yes -o ConnectTimeout=15)
REMOTE_TAR=$(ssh "${SSH_OPTS[@]}" "${ADMIN_USER}@${VPS_IP}" 'umask 077 && mktemp "$HOME/.frontier-rel.XXXXXX.tar.gz"')
REMOTE_TAR_Q=$(python3 -c 'import shlex,sys; print(shlex.quote(sys.argv[1]))' "$REMOTE_TAR")
DEPLOY_ARGS_Q=$(python3 -c 'import shlex,sys; print(" ".join(shlex.quote(a) for a in sys.argv[1:]))' \
  "$SHA" "$SHORT_SHA" "$CI_URL" "$TREE_SHA256" "$REMOTE_TAR" "$ADMIN_USER")

git archive --format=tar.gz "$SHA" | ssh "${SSH_OPTS[@]}" "${ADMIN_USER}@${VPS_IP}" "cat > ${REMOTE_TAR_Q}"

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
STAGE_DIR="$(mktemp -d /run/frontier-deploy.XXXXXX)"
chmod 700 "$STAGE_DIR"
cleanup_deploy() {
  local rc=$?
  rm -rf "$REMOTE_TAR" "$STAGE_DIR"
  if (( rc != 0 && SWAPPED == 1 )) && [[ -L /opt/frontier/previous ]]; then
    exit 86
  fi
  exit "$rc"
}
trap cleanup_deploy EXIT

REL_STAMP="$(date -u +%Y%m%d%H%M%S)"
REL_DIR="/opt/frontier/releases/${SHORT_SHA}-${REL_STAMP}"
install -d -m 755 /opt/frontier/releases "$REL_DIR"
tar -xzf "$REMOTE_TAR" -C "$REL_DIR"

chmod 755 "$REL_DIR"/vps-stack/owner-mechanisms/hooks/*.py "$REL_DIR"/vps-stack/architect-linux/bin/arch "$REL_DIR"/vps/bin/* "$REL_DIR"/iac/cc-hygiene.sh
(cd "$REL_DIR/vps-stack/architect-linux" && /usr/local/bin/bun install --production --frozen-lockfile --ignore-scripts) >/dev/null
chown -R root:root "$REL_DIR"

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

if [[ -L /opt/frontier/current ]]; then
  PREV_TARGET=$(readlink -f /opt/frontier/current || true)
  if [[ -n "$PREV_TARGET" && "$PREV_TARGET" != "$REL_DIR" && -d "$PREV_TARGET" ]]; then
    ln -sfn "$PREV_TARGET" /opt/frontier/previous
  fi
fi

ln -sfn "$REL_DIR" /opt/frontier/current
SWAPPED=1
rm -rf /opt/frontier/owner-mechanisms /opt/frontier/architect-linux
ln -sfn /opt/frontier/current/vps-stack/owner-mechanisms /opt/frontier/owner-mechanisms
ln -sfn /opt/frontier/current/vps-stack/architect-linux /opt/frontier/architect-linux
ln -sfn /opt/frontier/architect-linux/bin/arch /usr/local/bin/archi

chown root:root /usr/local/bin /usr/local/lib 2>/dev/null || true
chmod 755 /usr/local/bin /usr/local/lib 2>/dev/null || true
install -m 755 "$REL_DIR/vps/bin/xdg-open" /usr/local/bin/xdg-open
ln -sf /usr/local/bin/xdg-open /usr/local/bin/open
if [[ -f "$REL_DIR/vps/bin/code" ]]; then
  install -m 755 "$REL_DIR/vps/bin/code" /usr/local/bin/code
  ln -sf /usr/local/bin/code /usr/local/bin/cursor
fi
install -m 755 "$REL_DIR/vps/bin/pbcopy" /usr/local/bin/pbcopy
[[ -f "$REL_DIR/vps/bin/pbpaste" ]] && install -m 755 "$REL_DIR/vps/bin/pbpaste" /usr/local/bin/pbpaste
install -m 755 "$REL_DIR/vps/bin/cc-notify" /usr/local/bin/cc-notify
install -m 755 "$REL_DIR/vps/bin/cc-prompt-guard.py" /usr/local/bin/cc-prompt-guard.py
install -m 755 "$REL_DIR/vps/bin/cc-visual-inspect" /usr/local/bin/cc-visual-inspect
install -m 755 "$REL_DIR/vps/bin/cc-e2e-audit" /usr/local/bin/cc-e2e-audit
install -m 755 "$REL_DIR/vps/bin/cc-whisper" /usr/local/bin/cc-whisper
install -m 755 "$REL_DIR/iac/cc-hygiene.sh" /usr/local/bin/cc-hygiene
[[ -f "$REL_DIR/iac/configs/cc-hygiene-alert.sh" ]] && install -m 750 -o root -g architect "$REL_DIR/iac/configs/cc-hygiene-alert.sh" /usr/local/libexec/cc-hygiene-alert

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
[[ -f "$REL_DIR/iac/configs/sapfir-tg-proxy.service" ]] && install -m 644 "$REL_DIR/iac/configs/sapfir-tg-proxy.service" /etc/systemd/system/sapfir-tg-proxy.service
if [[ -f "$REL_DIR/iac/configs/sapfir-architect.service" ]]; then
  sed \
    -e "s|__EXPECTED_TZ__|${CUR_TZ}|g" \
    -e "s|__VPS_LOCALE__|${VPS_LOCALE}|g" \
    "$REL_DIR/iac/configs/sapfir-architect.service" > /etc/systemd/system/sapfir-architect.service
  chmod 644 /etc/systemd/system/sapfir-architect.service
fi
if [[ -f "$REL_DIR/iac/configs/ssh-socket-ipv4.conf" ]]; then
  install -d -m 755 /etc/systemd/system/ssh.socket.d
  install -m 644 "$REL_DIR/iac/configs/ssh-socket-ipv4.conf" /etc/systemd/system/ssh.socket.d/99-ipv4-only.conf
fi
systemctl daemon-reload
systemctl reenable cc-ipv6-lock.service >/dev/null 2>&1 || true
systemctl restart cc-ipv6-lock.service
systemctl restart cc-hygiene-monitor.timer cc-hygiene-asn.timer 2>/dev/null || true

# Migrate user-level tmpfiles rule (remove root /etc/tmpfiles.d rule that tripped unsafe path transition)
rm -f /etc/tmpfiles.d/frontier-inbox.conf
if [[ ! -L /home/claude && ! -L /home/claude/.config && -d /home/claude/.config && "$(stat -c %u /home/claude/.config 2>/dev/null || echo 1)" == "0" ]]; then
  chown -R --no-dereference claude:claude /home/claude/.config
fi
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

# Migrate Architect config into root/architect-owned /etc/architect-secrets/config.local.json
if [[ ! -f /etc/architect-secrets/config.local.json ]]; then
  if [[ -f /home/claude/.architect/config.local.json && ! -L /home/claude/.architect/config.local.json && "$(stat -c %u /home/claude/.architect/config.local.json 2>/dev/null || echo 9999)" == "0" ]]; then
    install -m 640 -o root -g claude /home/claude/.architect/config.local.json /etc/architect-secrets/config.local.json
  elif [[ -f "$REL_DIR/iac/configs/architect-vps.config.json" ]]; then
    install -m 640 -o root -g claude "$REL_DIR/iac/configs/architect-vps.config.json" /etc/architect-secrets/config.local.json
  fi
fi
chattr -i /home/claude/.architect/config.local.json 2>/dev/null || true
rm -f /home/claude/.architect/config.local.json

if [[ -f "$REL_DIR/iac/configs/nftables.conf" ]] && nft -c -f "$REL_DIR/iac/configs/nftables.conf" >/dev/null 2>&1; then
  install -m 644 "$REL_DIR/iac/configs/nftables.conf" /etc/nftables.conf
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
  sed \
    -e "s|__ADMIN_USER__|${ADMIN_USER}|g" \
    -e "s|__PERMIT_ROOT_LOGIN__|${PERMIT_ROOT}|g" \
    -e "s|__EXPECTED_TZ__|${CUR_TZ}|g" \
    "$REL_DIR/iac/configs/sshd-00-frontier.conf" > "$STAGE_DIR/00-frontier.conf.new"
  install -m 644 "$STAGE_DIR/00-frontier.conf.new" /etc/ssh/sshd_config.d/00-frontier.conf
  rm -f /etc/ssh/sshd_config.d/99-frontier.conf
  for login_log in /var/log/wtmp /var/log/btmp /var/log/lastlog /run/utmp; do
    if [[ -f "$login_log" ]]; then
      chown root:utmp "$login_log" 2>/dev/null || true
      chmod 640 "$login_log" 2>/dev/null || true
    fi
  done
  if ! sshd -t; then
    if [[ -f "$STAGE_DIR/00-frontier.conf.prev" ]]; then
      install -m 644 "$STAGE_DIR/00-frontier.conf.prev" /etc/ssh/sshd_config.d/00-frontier.conf
    fi
    exit 1
  fi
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
if [[ -f /home/claude/owner-voice/APPROACH.md ]]; then
  [[ -f "$REL_DIR/iac/configs/managed-settings-owner.json" ]] && MANAGED_TMPL="$REL_DIR/iac/configs/managed-settings-owner.json"
  [[ -f "$REL_DIR/iac/configs/claude-settings-owner.json" ]] && SETTINGS_TMPL="$REL_DIR/iac/configs/claude-settings-owner.json"
fi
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
  printf '{"hooks":{"Notification":[{"hooks":[{"type":"command","command":"'\''/usr/local/bin/bun'\'' '\''/opt/frontier/architect-linux/src/hook.ts'\''","timeout":15}]}]}}\n' > "$STAGE_DIR/worker-settings.json"
  install -m 644 -o root -g root "$STAGE_DIR/worker-settings.json" /etc/claude-code/worker-settings.json
fi

[[ -f "$REL_DIR/iac/configs/cc-safe-write.py" ]] && install -m 755 -o root -g root "$REL_DIR/iac/configs/cc-safe-write.py" /usr/local/libexec/cc-safe-write
cp "$REL_DIR/iac/configs/CLAUDE-vps.md" "$STAGE_DIR/CLAUDE.md"
if [[ -f /home/claude/owner-voice/APPROACH.md ]]; then
  printf '\n- Follow `/home/claude/owner-voice/APPROACH.md` (and `PYRAMID.md` if installed); managed hooks in `/etc/claude-code/managed-settings.json` enforce review gates automatically.\n' >> "$STAGE_DIR/CLAUDE.md"
fi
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
  # Render user settings strictly in Python (no sed interpolation!), preserving validated preferences
  # ONLY from an existing root-owned non-symlink settings.json.
  python3 - "$SETTINGS_TMPL" "$STAGE_DIR/settings.json" "/home/claude/.claude/settings.json" "$CUR_TZ" <<'PY'
import json, os, sys
tmpl_p, dst_p, cur_p, tz = sys.argv[1:5]
d = json.load(open(tmpl_p, encoding="utf-8"))
preserved = {}
try:
    if os.path.isfile(cur_p) and not os.path.islink(cur_p) and os.stat(cur_p).st_uid == 0:
        old = json.load(open(cur_p, encoding="utf-8"))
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
            if isinstance(old_perms, dict) and old_perms.get("defaultMode") in ("plan", "auto"):
                preserved["mode"] = old_perms["defaultMode"]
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

open(dst_p, "w", encoding="utf-8").write(json.dumps(d, indent=2, ensure_ascii=False) + "\n")
PY
  NEW_SHA=$(sha256sum "$STAGE_DIR/settings.json" | awk '{print $1}')
  /usr/bin/python3 -I /usr/local/libexec/cc-safe-write "$STAGE_DIR/settings.json" /home/claude ".claude/settings.json" 644 root:claude --dir-uid-gid claude:claude --immutable

  python3 - "/etc/cc-hygiene/config.env" "$NEW_SHA" "$NEW_MANAGED_SHA" <<'PY'
import os, sys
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
    else:
        out.append(line)
if not seen_s:
    out.append(f'EXPECTED_SETTINGS_SHA256="{s_sha}"\n')
if not seen_mp:
    out.append('EXPECTED_MANAGED_SETTINGS_PATH="/etc/claude-code/managed-settings.json"\n')
if not seen_ms:
    out.append(f'EXPECTED_MANAGED_SETTINGS_SHA256="{m_sha}"\n')
tmp = cfg_p + ".tmp"
with open(tmp, "w", encoding="utf-8") as f:
    f.writelines(out)
os.chmod(tmp, 0o640)
os.replace(tmp, cfg_p)
PY
  chown root:claude /etc/cc-hygiene/config.env
fi

# Prune old releases (keep newest 5, never deleting current or previous)
CUR_REAL=$(readlink -f /opt/frontier/current 2>/dev/null || true)
PREV_REAL=$(readlink -f /opt/frontier/previous 2>/dev/null || true)
python3 - "$CUR_REAL" "$PREV_REAL" <<'PY'
import os, shutil, sys
keep = {p for p in sys.argv[1:3] if p}
rel_root = "/opt/frontier/releases"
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

if systemctl is-active --quiet sapfir-tg-proxy.service; then
  systemctl restart sapfir-tg-proxy.service
fi
if systemctl is-active --quiet sapfir-architect.service; then
  systemctl restart sapfir-architect.service
fi

/usr/local/bin/cc-hygiene verify
sudo -u claude -H bash -lc '
  set -euo pipefail
  OUT=$(printf "{\"hook_event_name\":\"SessionStart\",\"source\":\"compact\",\"cwd\":\"/home/claude\",\"session_id\":\"deploy-smoke\"}" | python3 -I /opt/frontier/owner-mechanisms/hooks/session_memory.py)
  python3 -c "import json,sys; d=json.loads(sys.argv[1]); assert d[\"hookSpecificOutput\"][\"additionalContext\"]" "$OUT"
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
