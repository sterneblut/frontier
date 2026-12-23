#!/usr/bin/env bash
# Encrypted age backup of VPS Claude transcripts (~/.claude/projects, history.jsonl, owner-words)
# and Architect state (~/.architect/state).
set -euo pipefail
umask 077

export PATH="$HOME/.local/bin:/opt/homebrew/bin:/usr/local/bin:$PATH"

case "${1:-}" in
  -h|--help)
    echo "Usage: $(basename "$0") [ssh_host_alias]"
    exit 0
    ;;
esac

VPS_HOST="${1:-frontier-vps}"
if [[ "$VPS_HOST" == -* || ! "$VPS_HOST" =~ ^[A-Za-z0-9._@-]+$ ]]; then
  echo "Invalid SSH host alias: $VPS_HOST" >&2
  exit 2
fi

command -v age >/dev/null 2>&1 && command -v age-keygen >/dev/null 2>&1 || {
  echo "ERROR: 'age' is required for encrypted backups (brew install age / apt install age)." >&2
  exit 1
}
TARGET_ENV="$HOME/.frontier/target.env"
# shellcheck disable=SC1090
[[ -r "$TARGET_ENV" ]] && source "$TARGET_ENV"
BACKUP_ROOT="${FRONTIER_BACKUP_DIR:-$HOME/.frontier/backups}"
KEY_FILE="${FRONTIER_AGE_KEY:-$HOME/.frontier/backup-age.key}"
mkdir -p "$HOME/.frontier"
if ! mkdir -p "$BACKUP_ROOT" 2>/dev/null; then
  BACKUP_ROOT="$HOME/.frontier/backups"
  mkdir -p "$BACKUP_ROOT"
fi
chmod 700 "$HOME/.frontier" "$BACKUP_ROOT"

if [[ ! -f "$KEY_FILE" ]]; then
  age-keygen -o "$KEY_FILE" 2>/dev/null
  chmod 600 "$KEY_FILE"
fi
PUB_KEY=$(age-keygen -y "$KEY_FILE")

STAMP=$(date +"%Y%m%d-%H%M%S")
OUT_FILE="$BACKUP_ROOT/vps-transcripts-${STAMP}.tar.gz.age"
TMP_OUT="${OUT_FILE}.tmp"
trap 'rm -f "$TMP_OUT"' EXIT

echo "Backing up transcripts and Architect state from ${VPS_HOST} -> ${OUT_FILE}..."
ssh -o BatchMode=yes "$VPS_HOST" '
  set -euo pipefail
  cd /home/claude
  mkdir -p .claude/projects
  paths=()
  for p in .claude/projects .claude/history.jsonl .claude/owner-words .architect/state .frontier/projects.json; do
    [[ -e "$p" ]] && paths+=("$p")
  done
  tar -czf - "${paths[@]}"
' | age -r "$PUB_KEY" -o "$TMP_OUT"

age -d -i "$KEY_FILE" "$TMP_OUT" | tar -tzf - >/dev/null
mv "$TMP_OUT" "$OUT_FILE"

SIZE=$(du -h "$OUT_FILE" | awk '{print $1}')
SHA=$(python3 -c 'import hashlib,sys; h=hashlib.sha256(); f=open(sys.argv[1],"rb"); [h.update(c) for c in iter(lambda: f.read(65536), b"")]; print(h.hexdigest())' "$OUT_FILE")
echo "BACKUP_OK file=${OUT_FILE} size=${SIZE} sha256=${SHA}"
