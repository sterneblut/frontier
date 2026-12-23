#!/usr/bin/env bash
# Reversible macOS & Linux Anthropic background channel quarantine (`status | apply | restore`).
# Dynamically discovers ALL Chromium/Mozilla NativeMessagingHosts manifests (`com.anthropic.claude*.json`)
# across every installed browser (Chrome, Canary, Chrome for Testing, Chromium, Brave, Arc, Edge,
# Opera, Vivaldi, Yandex, Firefox, etc.), plus `Claude Code URL Handler.app`, background
# `chrome-native-host` / local `claude --daemon` processes, and VS Code / Cursor extension pinning.
# Never restarts browsers or touches user logs.
set -euo pipefail

export PATH="$HOME/.frontier/bin:$HOME/.local/bin:/opt/homebrew/bin:/usr/local/bin:$PATH"

TARGET_ENV="$HOME/.frontier/target.env"
# shellcheck disable=SC1090
[[ -r "$TARGET_ENV" ]] && source "$TARGET_ENV"

BACKUP_DIR="${FRONTIER_QUARANTINE_BACKUP_DIR:-$HOME/.frontier/quarantine-backup}"
MAP_FILE="$BACKUP_DIR/manifest-map.json"
URL_HANDLER="$HOME/Applications/Claude Code URL Handler.app"
OS_NAME="$(uname -s)"

discover_manifests() {
  python3 - "$OS_NAME" "$HOME" <<'PY'
import os, pathlib, sys
os_name, home_s = sys.argv[1], sys.argv[2]
home = pathlib.Path(home_s)
MANIFEST_NAMES = (
    "com.anthropic.claude_browser_extension.json",
    "com.anthropic.claude_code_browser_extension.json",
)

# 1. Explicit direct-path probes first: macOS App-Data TCC can hide parent dirs from os.listdir()
#    while direct stat() on the known NativeMessagingHosts child path still succeeds.
if os_name == "Darwin":
    known_dirs = [
        home / "Library/Application Support/Google/Chrome/NativeMessagingHosts",
        home / "Library/Application Support/Google/Chrome Canary/NativeMessagingHosts",
        home / "Library/Application Support/Google/Chrome Beta/NativeMessagingHosts",
        home / "Library/Application Support/Google/Chrome Dev/NativeMessagingHosts",
        home / "Library/Application Support/Google/Chrome for Testing/NativeMessagingHosts",
        home / "Library/Application Support/Chromium/NativeMessagingHosts",
        home / "Library/Application Support/BraveSoftware/Brave-Browser/NativeMessagingHosts",
        home / "Library/Application Support/Arc/User Data/NativeMessagingHosts",
        home / "Library/Application Support/Microsoft Edge/NativeMessagingHosts",
        home / "Library/Application Support/Vivaldi/NativeMessagingHosts",
        home / "Library/Application Support/com.operasoftware.Opera/NativeMessagingHosts",
        home / "Library/Application Support/Yandex/YandexBrowser/NativeMessagingHosts",
        home / "Library/Application Support/Mozilla/NativeMessagingHosts",
    ]
    roots = [(home / "Library" / "Application Support", 4)]
else:
    known_dirs = [
        home / ".config/google-chrome/NativeMessagingHosts",
        home / ".config/google-chrome-beta/NativeMessagingHosts",
        home / ".config/google-chrome-unstable/NativeMessagingHosts",
        home / ".config/chromium/NativeMessagingHosts",
        home / ".config/BraveSoftware/Brave-Browser/NativeMessagingHosts",
        home / ".config/microsoft-edge/NativeMessagingHosts",
        home / ".config/vivaldi/NativeMessagingHosts",
        home / ".config/opera/NativeMessagingHosts",
        home / ".mozilla/native-messaging-hosts",
    ]
    roots = [(home / ".config", 3), (home / ".mozilla", 2)]

found = set()
for kd in known_dirs:
    for fn in MANIFEST_NAMES:
        cand = kd / fn
        try:
            if cand.is_file():
                found.add(str(cand))
        except OSError:
            pass
    try:
        if kd.is_dir():
            for fn in os.listdir(kd):
                if fn.startswith("com.anthropic.claude") and fn.endswith(".json"):
                    cand = kd / fn
                    if cand.is_file():
                        found.add(str(cand))
    except OSError:
        pass

# 2. Plus dynamic walk to catch any other installed Chromium/Mozilla derivative
for root, max_depth in roots:
    if not root.is_dir():
        continue
    base_depth = len(root.parts)
    for dirpath, dirnames, filenames in os.walk(root):
        p = pathlib.Path(dirpath)
        depth = len(p.parts) - base_depth
        dirnames[:] = [
            d for d in dirnames
            if not d.startswith("scoped_dir") and d not in ("Cache", "Code Cache", "GPUCache", "Service Worker", "IndexedDB", "Local Storage", "node_modules")
        ]
        if depth >= max_depth:
            dirnames[:] = []
        if p.name in ("NativeMessagingHosts", "native-messaging-hosts"):
            for fn in filenames:
                if fn.startswith("com.anthropic.claude") and fn.endswith(".json"):
                    found.add(str(p / fn))

for item in sorted(found):
    print(item)
PY
}

cmd="${1:-status}"

case "$cmd" in
  status)
    echo "=== Local Anthropic Channel Audit (${OS_NAME}) ==="
    active_nmh=0
    while IFS= read -r mpath; do
      [[ -n "$mpath" ]] || continue
      echo "  [ACTIVE]      NativeMessagingHost: $mpath"
      active_nmh=$((active_nmh + 1))
    done < <(discover_manifests)
    if (( active_nmh == 0 )); then
      echo "  [QUARANTINED] Browser NativeMessagingHosts: none active across installed browsers"
    fi

    if [[ "$OS_NAME" == "Darwin" ]]; then
      for sys_dir in "/Library/Google/Chrome/NativeMessagingHosts" "/Library/Application Support/Mozilla/NativeMessagingHosts"; do
        for m in "com.anthropic.claude_browser_extension.json" "com.anthropic.claude_code_browser_extension.json"; do
          if [[ -f "$sys_dir/$m" ]]; then
            echo "  [SYS ACTIVE]  System NativeMessagingHost: $sys_dir/$m"
          fi
        done
      done
    fi

    CNH=$(ps auxww | grep -E "Claude\.app/Contents/Helpers/chrome-native-host|\.claude/chrome/chrome-native-host" | grep -v grep | grep -v ssh | awk '{print $2}' || true)
    if [[ -n "$CNH" ]]; then
      echo "  [ACTIVE PROC] chrome-native-host PID(s): $CNH"
    else
      echo "  [CLEAN]       chrome-native-host not running"
    fi

    CC_DAEMON=$(ps auxww | grep -E "/\.claude/daemon|(^|/)(claude)([[:space:]]+.*)?[[:space:]]--daemon([[:space:]]|$)" | grep -v grep | grep -v ssh | awk '{print $2}' || true)
    if [[ -n "$CC_DAEMON" ]]; then
      echo "  [ACTIVE PROC] local claude daemon PID(s): $CC_DAEMON"
    else
      echo "  [CLEAN]       no local ~/.claude/daemon process running"
    fi

    if [[ "$OS_NAME" == "Darwin" ]]; then
      if pgrep -x "Claude" >/dev/null 2>&1; then
        echo "  [ACTIVE APP]  /Applications/Claude.app is running"
      else
        echo "  [STOPPED]     /Applications/Claude.app is not running"
      fi
      if [[ -d "/Applications/Claude.app" ]]; then
        echo "  [WARN URL]    /Applications/Claude.app handles claude:// links (avoid clicking claude:// URLs locally)"
      fi
      if [[ -d "$URL_HANDLER" ]]; then
        echo "  [ACTIVE APP]  ~/Applications/Claude Code URL Handler.app (will be moved into backup on apply)"
      else
        echo "  [QUARANTINED] ~/Applications/Claude Code URL Handler.app not active"
      fi
    fi

    for cfg in \
      "$HOME/Library/Application Support/Code/User/settings.json" \
      "$HOME/Library/Application Support/Cursor/User/settings.json" \
      "$HOME/.config/Code/User/settings.json" \
      "$HOME/.config/Cursor/User/settings.json"; do
      [[ -f "$cfg" ]] || continue
      if grep -q '"anthropic.claude-code"' "$cfg" 2>/dev/null; then
        echo "  [PINNED]      IDE remote.extensionKind pinned: $cfg"
      else
        echo "  [CHECK]       IDE does not pin anthropic.claude-code to workspace: $cfg"
      fi
    done
    ;;
  apply|on)
    if ! mkdir -p "$BACKUP_DIR/items" 2>/dev/null; then
      BACKUP_DIR="$HOME/.frontier/quarantine-backup"
      MAP_FILE="$BACKUP_DIR/manifest-map.json"
      mkdir -p "$BACKUP_DIR/items"
    fi
    chmod 700 "$BACKUP_DIR" "$BACKUP_DIR/items"
    MANIFEST_LIST="$(discover_manifests)"
    python3 - "$BACKUP_DIR" "$MAP_FILE" "$URL_HANDLER" "$OS_NAME" "$MANIFEST_LIST" <<'PY'
import hashlib, json, os, pathlib, shutil, sys
backup_dir, map_file, url_handler, os_name, raw_list = sys.argv[1:6]
items_dir = pathlib.Path(backup_dir) / "items"
entries = []
if os.path.isfile(map_file):
    try:
        entries = json.load(open(map_file, encoding="utf-8")).get("items") or []
    except Exception:
        entries = []
by_orig = {e["original"]: e for e in entries if isinstance(e, dict) and e.get("original")}

def save_map():
    tmp = map_file + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump({"items": list(by_orig.values())}, f, indent=2, ensure_ascii=False)
        f.write("\n")
    os.chmod(tmp, 0o600)
    os.replace(tmp, map_file)

try:
    for line in raw_list.splitlines():
        src = line.strip()
        if not src or not os.path.isfile(src):
            continue
        try:
            digest = hashlib.sha256(src.encode("utf-8")).hexdigest()[:12]
            dst = str(items_dir / f"{digest}-{os.path.basename(src)}")
            shutil.copy2(src, dst)
            os.unlink(src)
            by_orig[src] = {"original": src, "backup": dst, "kind": "file"}
            print(f"Quarantined: {src}")
        except OSError as exc:
            print(f"WARN: skipped {src}: {exc}", file=sys.stderr)

    if os_name == "Darwin" and os.path.isdir(url_handler):
        try:
            dst_app = os.path.join(backup_dir, "Claude Code URL Handler.app.quarantined")
            if os.path.exists(dst_app):
                shutil.rmtree(dst_app)
            shutil.move(url_handler, dst_app)
            by_orig[url_handler] = {"original": url_handler, "backup": dst_app, "kind": "dir"}
            print(f"Quarantined: {url_handler}")
        except OSError as exc:
            if getattr(exc, "errno", None) in (1, 13):
                print("APP_MANAGEMENT_TCC: macOS App Management blocked moving Claude Code URL Handler.app (run 'frontier quarantine on' in Terminal)", file=sys.stderr)
            else:
                print(f"WARN: skipped {url_handler}: {exc}", file=sys.stderr)
finally:
    save_map()
PY
    while IFS= read -r pid; do
      if [[ -n "$pid" ]] && kill "$pid" 2>/dev/null; then
        echo "Stopped chrome-native-host PID $pid"
      fi
    done < <(ps auxww | grep -E "Claude\.app/Contents/Helpers/chrome-native-host|\.claude/chrome/chrome-native-host" | grep -v grep | awk '{print $2}')
    while IFS= read -r pid; do
      if [[ -n "$pid" ]] && kill "$pid" 2>/dev/null; then
        echo "Stopped local claude daemon PID $pid"
      fi
    done < <(ps auxww | grep -E "/\.claude/daemon|(^|/)(claude)([[:space:]]+.*)?[[:space:]]--daemon([[:space:]]|$)" | grep -v grep | grep -v ssh | awk '{print $2}')
    echo "QUARANTINE_ON (restore anytime: frontier quarantine off)"
    ;;
  restore|off)
    if [[ ! -f "$MAP_FILE" && -f "$HOME/.frontier/quarantine-backup/manifest-map.json" ]]; then
      BACKUP_DIR="$HOME/.frontier/quarantine-backup"
      MAP_FILE="$BACKUP_DIR/manifest-map.json"
    fi
    if [[ -f "$MAP_FILE" ]]; then
      python3 - "$MAP_FILE" <<'PY'
import json, os, pathlib, shutil, sys
map_file = sys.argv[1]
data = json.load(open(map_file, encoding="utf-8"))
for item in data.get("items") or []:
    orig = item.get("original")
    bak = item.get("backup")
    kind = item.get("kind", "file")
    if not orig or not bak or not os.path.exists(bak):
        continue
    try:
        pathlib.Path(orig).parent.mkdir(parents=True, exist_ok=True)
        if kind == "dir" and os.path.isdir(bak):
            if os.path.exists(orig):
                shutil.rmtree(orig)
            shutil.copytree(bak, orig, symlinks=True)
            print(f"Restored app: {orig}")
        elif os.path.isfile(bak):
            shutil.copy2(bak, orig)
            print(f"Restored: {orig}")
    except OSError as exc:
        print(f"WARN: could not restore {orig}: {exc}", file=sys.stderr)
PY
    fi
    # Backward compatibility with pre-manifest-map backups
    if [[ "$OS_NAME" == "Darwin" ]]; then
      LEGACY_SPECS=(
        "chrome|$HOME/Library/Application Support/Google/Chrome/NativeMessagingHosts"
        "chrome-canary|$HOME/Library/Application Support/Google/Chrome Canary/NativeMessagingHosts"
        "chromium|$HOME/Library/Application Support/Chromium/NativeMessagingHosts"
        "brave|$HOME/Library/Application Support/BraveSoftware/Brave-Browser/NativeMessagingHosts"
        "arc|$HOME/Library/Application Support/Arc/User Data/NativeMessagingHosts"
        "edge|$HOME/Library/Application Support/Microsoft Edge/NativeMessagingHosts"
      )
      for spec in "${LEGACY_SPECS[@]}"; do
        bkey="${spec%%|*}"
        bdir="${spec#*|}"
        for m in "com.anthropic.claude_browser_extension.json" "com.anthropic.claude_code_browser_extension.json"; do
          if [[ ! -f "$bdir/$m" ]]; then
            if [[ -f "$BACKUP_DIR/$bkey/${m}.quarantined" ]]; then
              mkdir -p "$bdir"
              cp -p "$BACKUP_DIR/$bkey/${m}.quarantined" "$bdir/$m"
              echo "Restored (legacy ${bkey}): $m"
            elif [[ "$bkey" == "chrome" && -f "$BACKUP_DIR/${m}.quarantined" ]]; then
              mkdir -p "$bdir"
              cp -p "$BACKUP_DIR/${m}.quarantined" "$bdir/$m"
              echo "Restored (legacy chrome): $m"
            fi
          fi
        done
      done
    fi
    echo "QUARANTINE_OFF"
    ;;
  *)
    echo "Usage: cc-mac-quarantine.sh [status|on|off]" >&2
    exit 2
    ;;
esac
