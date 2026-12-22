#!/usr/bin/env bash
# Root/architect-only Telegram alert helper for cc-hygiene with 30-min deduplication.
# Installed to /usr/local/libexec/cc-hygiene-alert (root:architect 0750).
set -euo pipefail

MSG="${1:-cc-hygiene alert}"
TOKEN_FILE="/etc/architect-secrets/private/telegram-bot.token"
OWNER_FILE="/home/claude/.architect/state/owner.json"
DEDUP_FILE="/run/cc-hygiene/last-alert.state"

[[ -r "$TOKEN_FILE" && -r "$OWNER_FILE" ]] || exit 0

# Deduplicate identical alerts within 30 minutes
mkdir -p /run/cc-hygiene
HASH=$(printf '%s' "$MSG" | sha256sum | awk '{print $1}')
NOW=$(date +%s)
if [[ -f "$DEDUP_FILE" ]]; then
  PREV_HASH=$(awk '{print $1}' "$DEDUP_FILE" 2>/dev/null || true)
  PREV_TS=$(awk '{print $2}' "$DEDUP_FILE" 2>/dev/null || echo 0)
  if [[ "$PREV_HASH" == "$HASH" ]] && (( NOW - PREV_TS < 1800 )); then
    exit 0
  fi
fi
printf '%s %s\n' "$HASH" "$NOW" > "$DEDUP_FILE"

TOKEN=$(tr -d '\r\n' < "$TOKEN_FILE")
CHAT_ID=$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(d.get("id") or d.get("chatId") or "")' "$OWNER_FILE" 2>/dev/null || true)
[[ -n "$TOKEN" && -n "$CHAT_ID" ]] || exit 0

curl -4 -sS --max-time 8 -X POST "https://api.telegram.org/bot${TOKEN}/sendMessage" \
  --data-urlencode "chat_id=${CHAT_ID}" \
  --data-urlencode "text=${MSG}" >/dev/null 2>&1 || true
