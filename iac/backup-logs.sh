#!/usr/bin/env bash
# Encrypted age backup of VPS Claude transcripts (~/.claude/projects, history.jsonl, skills/commands/agents).
set -euo pipefail
umask 077

export PATH="$HOME/.local/bin:/opt/homebrew/bin:/usr/local/bin:$PATH"

VPS_HOST=""
OUT_OVERRIDE=""
while (( $# > 0 )); do
  case "$1" in
    -h|--help)
      echo "Usage: $(basename "$0") [--out <path.tar.gz.age>] [ssh_host_alias]"
      exit 0
      ;;
    --out)
      [[ $# -ge 2 && -n "$2" ]] || { echo "Missing value for --out" >&2; exit 2; }
      OUT_OVERRIDE="$2"
      shift 2
      ;;
    --out=*)
      OUT_OVERRIDE="${1#--out=}"
      [[ -n "$OUT_OVERRIDE" ]] || { echo "Missing value for --out" >&2; exit 2; }
      shift
      ;;
    -*)
      echo "Unknown option: $1" >&2
      exit 2
      ;;
    *)
      if [[ -z "$VPS_HOST" ]]; then
        VPS_HOST="$1"
      else
        echo "Unexpected argument: $1" >&2
        exit 2
      fi
      shift
      ;;
  esac
done

if [[ -z "$VPS_HOST" ]]; then
  SYNC_HOSTNAME=$(ssh -G frontier-vps-sync 2>/dev/null | awk '$1=="hostname"{print $2; exit}' || true)
  if [[ -n "$SYNC_HOSTNAME" && "$SYNC_HOSTNAME" != "frontier-vps-sync" ]]; then
    VPS_HOST="frontier-vps-sync"
  else
    VPS_HOST="frontier-vps"
  fi
fi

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
if [[ -n "$OUT_OVERRIDE" ]]; then
  mkdir -p "$(dirname "$OUT_OVERRIDE")"
  OUT_FILE="$OUT_OVERRIDE"
else
  OUT_FILE="$BACKUP_ROOT/vps-transcripts-${STAMP}.tar.gz.age"
fi
TMP_OUT="${OUT_FILE}.tmp.$$"
trap 'rm -f "$TMP_OUT"' EXIT

echo "Backing up transcripts from ${VPS_HOST} -> ${OUT_FILE}..."
ssh -o BatchMode=yes "$VPS_HOST" '
  set -uo pipefail
  cd /home/claude
  mkdir -p .claude/projects
  paths=()
  for p in .claude/projects .claude/history.jsonl .claude/skills .claude/commands .claude/agents; do
    [[ -e "$p" ]] && paths+=("$p")
  done
  tar --warning=no-file-changed -czf - "${paths[@]}"
  rc=$?
  if (( rc == 0 || rc == 1 )); then
    exit 0
  fi
  exit "$rc"
' | age -r "$PUB_KEY" -o "$TMP_OUT"

age -d -i "$KEY_FILE" "$TMP_OUT" | tar -tzf - >/dev/null
mv "$TMP_OUT" "$OUT_FILE"

if [[ -z "$OUT_OVERRIDE" ]]; then
  python3 - "$BACKUP_ROOT" <<'PY'
import glob, os, sys
files = [f for f in glob.glob(os.path.join(sys.argv[1], "vps-transcripts-*.tar.gz.age")) if os.path.isfile(f)]
files.sort(key=os.path.getmtime, reverse=True)
for stale in files[20:]:
    try:
        os.unlink(stale)
    except OSError:
        pass
PY
fi

SIZE=$(du -h "$OUT_FILE" | awk '{print $1}')
SHA=$(python3 -c 'import hashlib,sys; h=hashlib.sha256(); f=open(sys.argv[1],"rb"); [h.update(c) for c in iter(lambda: f.read(65536), b"")]; print(h.hexdigest())' "$OUT_FILE")
echo "BACKUP_OK file=${OUT_FILE} size=${SIZE} sha256=${SHA}"
