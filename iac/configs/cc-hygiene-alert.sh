#!/usr/bin/env bash
# Root/architect-only Telegram alert helper for cc-hygiene with 30-min deduplication.
# Installed to /usr/local/libexec/cc-hygiene-alert (root:architect 0750).
set -euo pipefail
umask 077

SELF_PATH="$(realpath "${BASH_SOURCE[0]}" 2>/dev/null || echo "${BASH_SOURCE[0]}")"
if [[ "$SELF_PATH" == "/usr/local/libexec/cc-hygiene-alert" ]]; then
  TOKEN_FILE="/etc/architect-secrets/private/telegram-bot.token"
  if [[ ! -L "/etc/architect-secrets/owner.json" && -f "/etc/architect-secrets/owner.json" && -r "/etc/architect-secrets/owner.json" ]]; then
    OWNER_FILE="/etc/architect-secrets/owner.json"
  else
    OWNER_FILE="/home/claude/.architect/state/owner.json"
  fi
  DEDUP_FILE="/run/cc-hygiene/last-alert.state"
else
  TOKEN_FILE="${CC_ALERT_TOKEN_FILE:-/etc/architect-secrets/private/telegram-bot.token}"
  OWNER_FILE="${CC_ALERT_OWNER_FILE:-/home/claude/.architect/state/owner.json}"
  DEDUP_FILE="${CC_ALERT_DEDUP_FILE:-/run/cc-hygiene/last-alert.state}"
fi

MSG="${1:-cc-hygiene alert}"

[[ ! -L "$TOKEN_FILE" && -f "$TOKEN_FILE" && -r "$TOKEN_FILE" ]] || exit 0
[[ ! -L "$OWNER_FILE" && -f "$OWNER_FILE" && -r "$OWNER_FILE" ]] || exit 0

TOKEN=$(tr -d '\r\n' < "$TOKEN_FILE")
CHAT_ID=$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1], encoding="utf-8")); print(d.get("id") or d.get("chatId") or "")' "$OWNER_FILE" 2>/dev/null || true)
[[ -n "$TOKEN" && "$CHAT_ID" =~ ^-?[0-9]{1,20}$ ]] || exit 0

DEDUP_DIR="$(dirname "$DEDUP_FILE")"
mkdir -p "$DEDUP_DIR"
HASH=$(printf '%s' "$MSG" | sha256sum | awk '{print $1}')
NOW=$(date +%s)
if [[ -f "$DEDUP_FILE" ]]; then
  PREV_HASH=$(awk '{print $1}' "$DEDUP_FILE" 2>/dev/null || true)
  PREV_TS=$(awk '{print $2}' "$DEDUP_FILE" 2>/dev/null || echo 0)
  if [[ "$PREV_HASH" == "$HASH" ]] && (( NOW - PREV_TS < 1800 )); then
    exit 0
  fi
fi

# Pass URL through curl -K stdin so the bot token never appears in /proc/<pid>/cmdline.
# Record dedup state atomically ONLY after delivery succeeds.
if python3 - "$TOKEN_FILE" <<'PY' | curl -4 -fsS --max-time 8 -X POST -K - \
    --data-urlencode "chat_id=${CHAT_ID}" \
    --data-urlencode "text=${MSG}" >/dev/null 2>&1
import json, sys
tok = open(sys.argv[1], encoding="utf-8").read().strip()
print("url = " + json.dumps(f"https://api.telegram.org/bot{tok}/sendMessage"))
PY
then
  TMP_DEDUP="$(mktemp "${DEDUP_DIR}/.last-alert.XXXXXX")"
  printf '%s %s\n' "$HASH" "$NOW" > "$TMP_DEDUP"
  chmod 600 "$TMP_DEDUP"
  mv -f "$TMP_DEDUP" "$DEDUP_FILE"
fi
