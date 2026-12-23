#!/usr/bin/env bash
# Atomic VPS release rollback (`iac/rollback-vps.sh`)
# Reverts `/opt/frontier/current` -> `/opt/frontier/previous` and verifies hygiene.
set -euo pipefail

export PATH="$HOME/.local/bin:/opt/homebrew/bin:/usr/local/bin:$PATH"
TARGET_ENV="$HOME/.frontier/target.env"
# shellcheck disable=SC1090
[[ -r "$TARGET_ENV" ]] && source "$TARGET_ENV"

VPS_IP="${1:-${FRONTIER_VPS_IP:-${CC_EXPECTED_IPV4:-}}}"
SSH_KEY="${FRONTIER_SSH_KEY:-$HOME/.ssh/id_ed25519_frontier_vps}"
ADMIN_USER="${FRONTIER_ADMIN_USER:-ubuntu}"

if [[ -z "$VPS_IP" ]]; then
  echo "Usage: $0 <vps_ip> (or configure CC_EXPECTED_IPV4 in ~/.frontier/target.env)" >&2
  exit 2
fi
[[ "$VPS_IP" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "Invalid IPv4: $VPS_IP" >&2; exit 2; }
[[ "$ADMIN_USER" =~ ^[a-z_][a-z0-9_-]{0,31}$ ]] || { echo "Invalid admin user: $ADMIN_USER" >&2; exit 2; }
SSH_OPTS=(-i "$SSH_KEY" -o IdentitiesOnly=yes -o BatchMode=yes -o UserKnownHostsFile="$HOME/.frontier/known_hosts" -o StrictHostKeyChecking=yes -o ConnectTimeout=15)

ssh "${SSH_OPTS[@]}" "${ADMIN_USER}@${VPS_IP}" 'SUDO=""; [ $(id -u) -eq 0 ] || SUDO="sudo"; exec $SUDO bash -s' <<'REMOTE_RB'
set -euo pipefail
if [[ ! -L /opt/frontier/previous ]]; then
  echo "ROLLBACK ERROR: /opt/frontier/previous symlink does not exist" >&2
  exit 1
fi
PREV_DIR=$(readlink -f /opt/frontier/previous)
CUR_DIR=$(readlink -f /opt/frontier/current 2>/dev/null || true)
[[ -d "$PREV_DIR" ]] || { echo "ROLLBACK ERROR: target $PREV_DIR missing" >&2; exit 1; }

ln -sfn "$PREV_DIR" /opt/frontier/current
if [[ -n "$CUR_DIR" && "$CUR_DIR" != "$PREV_DIR" && -d "$CUR_DIR" ]]; then
  ln -sfn "$CUR_DIR" /opt/frontier/previous
fi
ln -sfn /opt/frontier/current/vps-stack/owner-mechanisms /opt/frontier/owner-mechanisms
ln -sfn /opt/frontier/current/vps-stack/architect-linux /opt/frontier/architect-linux
ln -sfn /opt/frontier/architect-linux/bin/arch /usr/local/bin/archi

install -m 755 "$PREV_DIR/vps/bin/xdg-open" /usr/local/bin/xdg-open
ln -sf /usr/local/bin/xdg-open /usr/local/bin/open
if [[ -f "$PREV_DIR/vps/bin/code" ]]; then
  install -m 755 "$PREV_DIR/vps/bin/code" /usr/local/bin/code
  ln -sf /usr/local/bin/code /usr/local/bin/cursor
fi
[[ -f "$PREV_DIR/vps/bin/pbcopy" ]] && install -m 755 "$PREV_DIR/vps/bin/pbcopy" /usr/local/bin/pbcopy
[[ -f "$PREV_DIR/vps/bin/pbpaste" ]] && install -m 755 "$PREV_DIR/vps/bin/pbpaste" /usr/local/bin/pbpaste
[[ -f "$PREV_DIR/vps/bin/cc-notify" ]] && install -m 755 "$PREV_DIR/vps/bin/cc-notify" /usr/local/bin/cc-notify
[[ -f "$PREV_DIR/vps/bin/cc-prompt-guard.py" ]] && install -m 755 "$PREV_DIR/vps/bin/cc-prompt-guard.py" /usr/local/bin/cc-prompt-guard.py
install -m 755 "$PREV_DIR/vps/bin/cc-visual-inspect" /usr/local/bin/cc-visual-inspect
install -m 755 "$PREV_DIR/vps/bin/cc-e2e-audit" /usr/local/bin/cc-e2e-audit
install -m 755 "$PREV_DIR/vps/bin/cc-whisper" /usr/local/bin/cc-whisper
install -m 755 "$PREV_DIR/iac/cc-hygiene.sh" /usr/local/bin/cc-hygiene
[[ -f "$PREV_DIR/iac/configs/cc-hygiene-alert.sh" ]] && install -m 750 -o root -g architect "$PREV_DIR/iac/configs/cc-hygiene-alert.sh" /usr/local/libexec/cc-hygiene-alert
[[ -f "$PREV_DIR/iac/configs/cc-ipv6-lock.sh" ]] && install -m 755 "$PREV_DIR/iac/configs/cc-ipv6-lock.sh" /usr/local/libexec/cc-ipv6-lock
if [[ -f "$PREV_DIR/iac/configs/cc-ipv6-lock.service" ]]; then
  install -m 644 "$PREV_DIR/iac/configs/cc-ipv6-lock.service" /etc/systemd/system/cc-ipv6-lock.service
  systemctl daemon-reload
  systemctl reenable cc-ipv6-lock.service
  systemctl restart cc-ipv6-lock.service
fi
if [[ -f "$PREV_DIR/iac/configs/sapfir-tg-proxy.service" ]]; then
  install -m 644 "$PREV_DIR/iac/configs/sapfir-tg-proxy.service" /etc/systemd/system/sapfir-tg-proxy.service
  systemctl daemon-reload
fi
if [[ -f "$PREV_DIR/iac/configs/nftables.conf" ]] && nft -c -f "$PREV_DIR/iac/configs/nftables.conf" >/dev/null 2>&1; then
  install -m 644 "$PREV_DIR/iac/configs/nftables.conf" /etc/nftables.conf
  nft -f /etc/nftables.conf
fi
[[ ! -L /home/claude && ! -L /home/claude/.claude ]] || { echo "ROLLBACK REFUSED: symlink at /home/claude or /home/claude/.claude" >&2; exit 1; }
if [[ -f "$PREV_DIR/iac/configs/CLAUDE-vps.md" ]]; then
  [[ -L /home/claude/.claude/CLAUDE.md ]] && rm -f /home/claude/.claude/CLAUDE.md
  install -m 644 -o root -g claude "$PREV_DIR/iac/configs/CLAUDE-vps.md" /home/claude/.claude/CLAUDE.md
  if [[ -f /home/claude/owner-voice/APPROACH.md ]]; then
    printf '\n- Follow `/home/claude/owner-voice/APPROACH.md` (and `PYRAMID.md` if installed); hooks in `/home/claude/.claude/settings.json` enforce review gates automatically.\n' >> /home/claude/.claude/CLAUDE.md
  fi
fi
if [[ -r /etc/cc-hygiene/config.env ]]; then
  CUR_TZ=$(awk -F= '/^EXPECTED_TZ=/{gsub(/"/,"",$2); print $2; exit}' /etc/cc-hygiene/config.env)
  CUR_TZ="${CUR_TZ:-UTC}"
  if [[ -f "$PREV_DIR/iac/configs/claude-wrapper.sh" ]]; then
    sed "s|__EXPECTED_TZ__|${CUR_TZ}|g" "$PREV_DIR/iac/configs/claude-wrapper.sh" > /usr/local/bin/claude
    chmod 755 /usr/local/bin/claude
  fi
  SETTINGS_TMPL="$PREV_DIR/iac/configs/claude-settings-vps.json"
  if [[ -f /home/claude/owner-voice/APPROACH.md && -f "$PREV_DIR/iac/configs/claude-settings-owner.json" ]]; then
    SETTINGS_TMPL="$PREV_DIR/iac/configs/claude-settings-owner.json"
  fi
  if [[ -f "$SETTINGS_TMPL" ]]; then
    CUR_LANG=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1],encoding="utf-8")).get("language") or "english")' /home/claude/.claude/settings.json 2>/dev/null || echo "english")
    chattr -i /home/claude/.claude/settings.json 2>/dev/null || true
    [[ -L /home/claude/.claude/settings.json ]] && rm -f /home/claude/.claude/settings.json
    TMP_SET="$(mktemp /tmp/frontier-rb-settings.XXXXXX)"
    sed \
      -e "s|__EXPECTED_TZ__|${CUR_TZ}|g" \
      -e "s|__CLAUDE_LANGUAGE__|${CUR_LANG}|g" \
      "$SETTINGS_TMPL" > "$TMP_SET"
    install -m 644 -o root -g claude "$TMP_SET" /home/claude/.claude/settings.json
    rm -f "$TMP_SET"
    NEW_SHA=$(sha256sum /home/claude/.claude/settings.json | awk '{print $1}')
    sed -i "s|^EXPECTED_SETTINGS_SHA256=.*|EXPECTED_SETTINGS_SHA256=\"${NEW_SHA}\"|" /etc/cc-hygiene/config.env
    chattr +i /home/claude/.claude/settings.json 2>/dev/null || true
  fi
fi

if systemctl is-active --quiet sapfir-tg-proxy.service; then
  systemctl restart sapfir-tg-proxy.service
fi
if systemctl is-active --quiet sapfir-architect.service; then
  systemctl restart sapfir-architect.service
fi

/usr/local/bin/cc-hygiene verify
echo "ROLLBACK_ACTIVE_RELEASE:"
cat /opt/frontier/current/RELEASE.json
echo "ROLLBACK_ATOMIC_OK"
REMOTE_RB
