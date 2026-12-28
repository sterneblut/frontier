#!/usr/bin/env bash
# Server migration script: encrypted backup -> clean logout on old server -> provision new server
# -> restore transcripts (excluding .claude.json and credentials) -> switch local client.
# Usage: ./iac/migrate.sh [--offline-old] <new_ip> [cf_country_code] [iana_timezone] [old_host_alias] [old_admin_alias]
set -euo pipefail

export PATH="$HOME/.local/bin:/opt/homebrew/bin:/usr/local/bin:$PATH"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

CLI_ADMIN_USER="${FRONTIER_ADMIN_USER:-}"
CLI_SSH_KEY="${FRONTIER_SSH_KEY:-}"

TARGET_ENV="$HOME/.frontier/target.env"
# shellcheck disable=SC1090
[[ -r "$TARGET_ENV" ]] && source "$TARGET_ENV"

OFFLINE_OLD=0
if [[ "${1:-}" == "--offline-old" ]]; then
  OFFLINE_OLD=1
  shift
fi

NEW_IP="${1:?Usage: migrate.sh [--offline-old] <new_ip> [cf_country_code] [iana_timezone] [old_host] [old_admin]}"
NEW_LOC="${2:-}"
NEW_TZ="${3:-}"
OLD_HOST="${4:-frontier-vps}"
OLD_ADMIN="${5:-frontier-vps-admin}"
BACKUP_ROOT="${FRONTIER_BACKUP_DIR:-$HOME/.frontier/backups}"
KEY_FILE="${FRONTIER_AGE_KEY:-$HOME/.frontier/backup-age.key}"
SSH_KEY="${CLI_SSH_KEY:-${FRONTIER_SSH_KEY:-$HOME/.ssh/id_ed25519_frontier_vps}}"
ADMIN_USER="${CLI_ADMIN_USER:-${FRONTIER_ADMIN_USER:-ubuntu}}"

# Pre-validate target parameters and verify NEW_IP reachability BEFORE touching the old server
[[ "$NEW_IP" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "Invalid target IPv4: $NEW_IP" >&2; exit 2; }
[[ "$ADMIN_USER" =~ ^[a-z_][a-z0-9_-]{0,31}$ ]] || { echo "Invalid admin user: $ADMIN_USER" >&2; exit 2; }
[[ -f "$SSH_KEY" ]] || { echo "Missing SSH private key: $SSH_KEY" >&2; exit 2; }
if [[ -n "$NEW_LOC" && ! "$NEW_LOC" =~ ^[A-Z]{2}$ ]]; then
  echo "Invalid CF country code: $NEW_LOC" >&2
  exit 2
fi
if [[ -n "$NEW_TZ" && ! "$NEW_TZ" =~ ^[A-Za-z0-9_/+.-]+$ ]]; then
  echo "Invalid timezone: $NEW_TZ" >&2
  exit 2
fi
NEW_SSH_OPTS=(-i "$SSH_KEY" -o IdentitiesOnly=yes -o ConnectTimeout=14 -o ServerAliveInterval=15 -o ServerAliveCountMax=3)
if [[ "$(uname -s)" == "Darwin" ]]; then
  DIAL_PY=""
  if [[ -r "$HOME/.frontier/bin/cc-ssh-dial.py" ]]; then
    DIAL_PY="$HOME/.frontier/bin/cc-ssh-dial.py"
  elif [[ -r "$REPO_ROOT/mac/bin/cc-ssh-dial.py" ]]; then
    DIAL_PY="$REPO_ROOT/mac/bin/cc-ssh-dial.py"
  fi
  if [[ -n "$DIAL_PY" ]]; then
    DIAL_PY_PROXY="$(/usr/bin/python3 -I -c 'import shlex,sys; print(shlex.quote(sys.argv[1]).replace("%", "%%"))' "$DIAL_PY")"
    NEW_SSH_OPTS+=(-o "ProxyCommand=/usr/bin/python3 -I ${DIAL_PY_PROXY} %h %p")
  fi
fi

echo "=== Step 0/5: Verifying SSH access to new server ${ADMIN_USER}@${NEW_IP} before touching old host ==="
ssh "${NEW_SSH_OPTS[@]}" -o BatchMode=yes -o StrictHostKeyChecking=accept-new -- "${ADMIN_USER}@${NEW_IP}" true || {
  echo "ERROR: cannot reach ${ADMIN_USER}@${NEW_IP} via SSH; old server was NOT touched." >&2
  exit 1
}

find_latest_backup() {
  python3 - "$BACKUP_ROOT" <<'PY'
import glob, os, sys
files = glob.glob(os.path.join(sys.argv[1], "vps-transcripts-*.tar.gz.age"))
files = [f for f in files if os.path.isfile(f)]
if files:
    files.sort(key=os.path.getmtime, reverse=True)
    print(files[0])
PY
}

if (( OFFLINE_OLD == 1 )); then
  echo "=== Step 1-2/5: --offline-old mode (skipping unreachable old server, requiring local encrypted backup) ==="
  LATEST_PRE="$(find_latest_backup)"
  if [[ -z "$LATEST_PRE" || ! -f "$LATEST_PRE" || ! -f "$KEY_FILE" ]]; then
    echo "ERROR: --offline-old requires an existing encrypted backup in $BACKUP_ROOT and key $KEY_FILE" >&2
    exit 1
  fi
  age -d -i "$KEY_FILE" "$LATEST_PRE" | tar -tzf - >/dev/null || {
    echo "ERROR: failed to decrypt/verify local backup $LATEST_PRE with $KEY_FILE" >&2
    exit 1
  }
  echo "Verified existing local backup: $LATEST_PRE"
  echo "IMPORTANT: Keep the old server powered off or destroyed so it never reconnects to Anthropic from the old IP."
else
  echo "=== Step 1/5: Encrypted backup of transcripts from ${OLD_HOST} ==="
  if ! "$SCRIPT_DIR/backup-logs.sh" "$OLD_HOST"; then
    echo "HINT: If the old server is permanently offline and you already have a local backup, re-run with: frontier migrate --offline-old ${NEW_IP}" >&2
    exit 1
  fi

  echo "=== Step 2/5: Stop old timers, tmux & clean Claude logout on ${OLD_HOST} ==="
  ssh -o BatchMode=yes "$OLD_ADMIN" 'SUDO=""; [ $(id -u) -eq 0 ] || SUDO="sudo"; $SUDO systemctl disable --now cc-hygiene-monitor.timer cc-hygiene-asn.timer' || {
    echo "ERROR: could not stop services on ${OLD_ADMIN}; aborting to avoid dual-IP overlap (or use --offline-old if old server is dead)." >&2
    exit 1
  }
  ssh -o BatchMode=yes "$OLD_HOST" '
    set -u
    tmux kill-server 2>/dev/null || true
    /usr/local/bin/cc-hygiene decommission
    rc=$?
    if (( rc != 0 )); then
      if [[ ! -e /home/claude/.claude/.credentials.json ]]; then
        echo "Credentials already removed on old host; continuing cleanly."
        exit 0
      fi
      exit "$rc"
    fi
    if [[ -e /home/claude/.claude/.credentials.json ]]; then
      echo "ERROR: /home/claude/.claude/.credentials.json still exists on old host." >&2
      exit 1
    fi
  ' || {
    echo "ERROR: clean Claude logout (decommission) failed on ${OLD_HOST}; aborting to prevent dual-IP overlap." >&2
    exit 1
  }
  ssh -o BatchMode=yes "$OLD_ADMIN" 'SUDO=""; [ $(id -u) -eq 0 ] || SUDO="sudo"; $SUDO loginctl disable-linger claude 2>/dev/null || true; $SUDO loginctl terminate-user claude 2>/dev/null || true' || true
fi

echo "=== Step 3/5: Provision new VPS ${NEW_IP} ==="
FRONTIER_ADMIN_USER="$ADMIN_USER" FRONTIER_SSH_KEY="$SSH_KEY" FRONTIER_CF_LOC="$NEW_LOC" FRONTIER_TZ="$NEW_TZ" \
  "$SCRIPT_DIR/bootstrap-vps.sh" "$NEW_IP" "$NEW_LOC" "$NEW_TZ"

# Pin the newly provisioned server's Ed25519 host key read over the authenticated SSH session
KNOWN_HOSTS="$HOME/.frontier/known_hosts"
mkdir -p "$HOME/.frontier" && chmod 700 "$HOME/.frontier"
touch "$KNOWN_HOSTS" && chmod 600 "$KNOWN_HOSTS"
NEW_PUB=$(ssh "${NEW_SSH_OPTS[@]}" -o BatchMode=yes -o StrictHostKeyChecking=accept-new -- "${ADMIN_USER}@${NEW_IP}" 'cat /etc/ssh/ssh_host_ed25519_key.pub' 2>/dev/null | awk '{print $1" "$2; exit}' || true)
if [[ -n "$NEW_PUB" ]]; then
  ssh-keygen -R "$NEW_IP" -f "$KNOWN_HOSTS" >/dev/null 2>&1 || true
  printf '%s %s\n' "$NEW_IP" "$NEW_PUB" >> "$KNOWN_HOSTS"
fi

# Read auto-detected CF_LOC & TZ from the newly provisioned server if omitted on CLI
if [[ -z "$NEW_LOC" || -z "$NEW_TZ" ]]; then
  RESOLVED=$(ssh "${NEW_SSH_OPTS[@]}" -o BatchMode=yes -o UserKnownHostsFile="$KNOWN_HOSTS" -o StrictHostKeyChecking=yes -- "${ADMIN_USER}@${NEW_IP}" \
    'SUDO=""; [ $(id -u) -eq 0 ] || SUDO="sudo"; $SUDO awk -F= "/^EXPECTED_(CF_LOC|TZ)=/{gsub(/\"/,\"\",\$2); print \$1\"=\"\$2}" /etc/cc-hygiene/config.env')
  while IFS='=' read -r k v; do
    case "$k" in
      EXPECTED_CF_LOC) NEW_LOC="${NEW_LOC:-$v}" ;;
      EXPECTED_TZ) NEW_TZ="${NEW_TZ:-$v}" ;;
    esac
  done <<< "$RESOLVED"
fi

echo "=== Step 4/5: Restore encrypted transcripts (excluding .claude.json, credentials & managed files) ==="
LATEST_BACKUP="$(find_latest_backup)"
if [[ -n "$LATEST_BACKUP" && -f "$LATEST_BACKUP" && -f "$KEY_FILE" ]]; then
  age -d -i "$KEY_FILE" "$LATEST_BACKUP" | \
    ssh "${NEW_SSH_OPTS[@]}" -o BatchMode=yes -o UserKnownHostsFile="$KNOWN_HOSTS" -o StrictHostKeyChecking=yes -- "claude@${NEW_IP}" \
      'tar -xzf - -C /home/claude --exclude=.claude.json --exclude=.claude/.credentials.json --exclude=.claude/settings.json --exclude=.claude/CLAUDE.md'
fi

echo "=== Step 5/5: Reset auth browser session, purge stale ControlMaster sockets & switch client ==="
AUTH_BROWSER_BIN=""
if [[ -x "$HOME/.frontier/bin/cc-auth-browser" ]]; then
  AUTH_BROWSER_BIN="$HOME/.frontier/bin/cc-auth-browser"
elif [[ -x "$REPO_ROOT/mac/bin/cc-auth-browser" ]]; then
  AUTH_BROWSER_BIN="$REPO_ROOT/mac/bin/cc-auth-browser"
elif command -v cc-auth-browser >/dev/null 2>&1; then
  AUTH_BROWSER_BIN="$(command -v cc-auth-browser)"
fi
if [[ -n "$AUTH_BROWSER_BIN" ]]; then
  "$AUTH_BROWSER_BIN" --reset-session >/dev/null 2>&1 || true
fi
ssh -O exit "$OLD_HOST" 2>/dev/null || true
rm -f "$HOME"/.frontier/cm-* "$HOME/.frontier/mirrored-ports.json" 2>/dev/null || true
if [[ "$(uname -s)" == "Darwin" ]]; then
  FRONTIER_ADMIN_USER="$ADMIN_USER" FRONTIER_SSH_KEY="$SSH_KEY" "$REPO_ROOT/mac/setup-mac.sh" "$NEW_IP" "$NEW_LOC" "$NEW_TZ"
else
  FRONTIER_ADMIN_USER="$ADMIN_USER" FRONTIER_SSH_KEY="$SSH_KEY" "$REPO_ROOT/linux/setup-linux-client.sh" "$NEW_IP" "$NEW_LOC" "$NEW_TZ"
fi

echo "MIGRATION_DONE. Wait 15 minutes before signing in so the old and new IPs do not overlap, then run: frontier login"
