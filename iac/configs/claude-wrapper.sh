#!/bin/bash -p
# Fail-closed root-owned wrapper installed at /usr/local/bin/claude (0755).
# Guarantees cc-hygiene preflight passes BEFORE the official native Claude Code binary runs.
# Also implements VS Code / Cursor `claudeCode.claudeProcessWrapper` (`wrapper <bundled_claude> <args...>`).
set -euo pipefail

if [[ -x /usr/bin/realpath ]]; then
  REALPATH_BIN="/usr/bin/realpath"
elif [[ -x /bin/realpath ]]; then
  REALPATH_BIN="/bin/realpath"
else
  REALPATH_BIN="realpath"
fi

if [[ -x /usr/bin/id ]]; then
  ID_BIN="/usr/bin/id"
else
  ID_BIN="id"
fi

if [[ -x /usr/bin/locale ]]; then
  LOCALE_BIN="/usr/bin/locale"
else
  LOCALE_BIN="locale"
fi

SELF_PATH="$("$REALPATH_BIN" "${BASH_SOURCE[0]}" 2>/dev/null || echo "${BASH_SOURCE[0]}")"

export DISPLAY="${DISPLAY:-:99}"
export TZ="__EXPECTED_TZ__"
export BROWSER="${BROWSER:-/usr/local/bin/xdg-open}"
export CC_MAC_BRIDGE_SOCK="${CC_MAC_BRIDGE_SOCK:-/run/user/$("$ID_BIN" -u)/mac-bridge.sock}"

# Normalize process locale and strip client SSH/TTY metadata so client IP or locale never leaks
unset SSH_CONNECTION SSH_CLIENT SSH_TTY LANGUAGE
while IFS= read -r _lc_var; do
  [[ -n "$_lc_var" ]] && unset "$_lc_var"
done < <(compgen -v LC_ || true)
if "$LOCALE_BIN" -a 2>/dev/null | /usr/bin/grep -Eqi '^en_US\.utf-?8$' 2>/dev/null || "$LOCALE_BIN" -a 2>/dev/null | grep -Eqi '^en_US\.utf-?8$'; then
  export LANG="en_US.UTF-8"
else
  export LANG="C.UTF-8"
fi

PROD_MODE=0
if [[ "$SELF_PATH" == "/usr/local/bin/claude" ]]; then
  PROD_MODE=1
  if [[ "$("$ID_BIN" -u)" != "0" ]]; then
    export HOME="${HOME:-/home/claude}"
  fi
  HYGIENE_BIN="/usr/local/bin/cc-hygiene"
  REAL_BIN="/usr/local/lib/frontier/claude-real"
  MANAGED_SETTINGS_PATH="/etc/claude-code/managed-settings.json"
  ALLOWED_WORKER_SETTINGS="/home/claude/.architect/state/worker-settings.json"
  PATH="/usr/local/bin:/usr/bin:/bin" "$HYGIENE_BIN" preflight
else
  HYGIENE_BIN="${CLAUDE_WRAPPER_HYGIENE_BIN:-/usr/local/bin/cc-hygiene}"
  REAL_BIN="${CLAUDE_WRAPPER_REAL_BIN:-/usr/local/lib/frontier/claude-real}"
  MANAGED_SETTINGS_PATH="${CLAUDE_WRAPPER_MANAGED_SETTINGS:-/etc/claude-code/managed-settings.json}"
  ALLOWED_WORKER_SETTINGS="${CLAUDE_WRAPPER_ALLOWED_WORKER_SETTINGS:-/home/claude/.architect/state/worker-settings.json}"
  "$HYGIENE_BIN" preflight
fi

TARGET_BIN="$REAL_BIN"
if [[ $# -ge 1 && "${1:-}" == /* && -f "$1" && -x "$1" ]]; then
  CAND_REAL="$("$REALPATH_BIN" "$1" 2>/dev/null || true)"
  if [[ "$CAND_REAL" == "$REAL_BIN" || "$CAND_REAL" == "$SELF_PATH" ]]; then
    TARGET_BIN="$REAL_BIN"
    shift
  elif (( PROD_MODE == 1 )); then
    case "$CAND_REAL" in
      /home/claude/.vscode-server/extensions/anthropic.claude-code-*/resources/native-binary/claude|\
      /home/claude/.cursor-server/extensions/anthropic.claude-code-*/resources/native-binary/claude|\
      /home/claude/.vscode-server/cli/servers/*/server/extensions/anthropic.claude-code-*/resources/native-binary/claude|\
      /home/claude/.cursor-server/cli/servers/*/server/extensions/anthropic.claude-code-*/resources/native-binary/claude)
        TARGET_BIN="$CAND_REAL"
        shift
        ;;
    esac
  elif [[ -n "${CLAUDE_WRAPPER_ALLOW_PREFIX:-}" && "$CAND_REAL" == "${CLAUDE_WRAPPER_ALLOW_PREFIX}"/*/claude ]]; then
    TARGET_BIN="$CAND_REAL"
    shift
  fi
fi

validate_worker_settings_path() {
  local cand="$1"
  [[ -n "$cand" && "$cand" == /* && ! -L "$cand" && -f "$cand" ]] || return 1
  local cand_real allow_real
  cand_real="$("$REALPATH_BIN" "$cand" 2>/dev/null || true)"
  allow_real="$("$REALPATH_BIN" "$ALLOWED_WORKER_SETTINGS" 2>/dev/null || echo "$ALLOWED_WORKER_SETTINGS")"
  [[ -n "$cand_real" && "$cand_real" == "$allow_real" ]] || return 1
  local py_bin="python3"
  [[ -x /usr/bin/python3 ]] && py_bin="/usr/bin/python3"
  "$py_bin" -I - "$cand_real" <<'PY' 2>/dev/null
import json, sys
p = sys.argv[1]
try:
    d = json.load(open(p, encoding="utf-8"))
except Exception:
    sys.exit(1)
if not isinstance(d, dict) or set(d.keys()) != {"hooks"}:
    sys.exit(1)
hooks = d.get("hooks")
if not isinstance(hooks, dict) or not hooks or not set(hooks.keys()).issubset({"Notification"}):
    sys.exit(1)
ALLOWED_CMDS = {
    "/usr/local/bin/bun /opt/frontier/architect-linux/src/hook.ts",
    "'/usr/local/bin/bun' '/opt/frontier/architect-linux/src/hook.ts'",
}
for entries in hooks.values():
    if not isinstance(entries, list) or not entries:
        sys.exit(1)
    for group in entries:
        if not isinstance(group, dict) or not isinstance(group.get("hooks"), list) or not group["hooks"]:
            sys.exit(1)
        for h in group["hooks"]:
            if not isinstance(h, dict) or h.get("type") != "command":
                sys.exit(1)
            cmd = str(h.get("command") or "").strip()
            if cmd not in ALLOWED_CMDS:
                sys.exit(1)
sys.exit(0)
PY
}

managed_settings_intact() {
  [[ -f "$MANAGED_SETTINGS_PATH" && ! -L "$MANAGED_SETTINGS_PATH" ]] || return 1
  if (( PROD_MODE == 1 )); then
    local uid
    uid="$(/usr/bin/stat -c %u "$MANAGED_SETTINGS_PATH" 2>/dev/null || echo 9999)"
    [[ "$uid" == "0" ]] || return 1
  fi
  return 0
}

# Block CLI flags that bypass root-locked managed policy/hooks while allowing Architect SDK
# (`--setting-sources` when root-owned managed-settings.json is intact) and validated worker-settings.json.
ARGS=("$@")
i=0
while (( i < ${#ARGS[@]} )); do
  _arg="${ARGS[$i]}"
  [[ "$_arg" == "--" ]] && break
  case "$_arg" in
    --restricted|--bare|--safe-mode|--managed-settings|--managed-settings=*)
      echo "CC-HYGIENE FAIL-CLOSED: ${_arg%%=*} is blocked on Frontier VPS to keep managed security hooks enforced." >&2
      exit 77
      ;;
    --setting-sources|--setting-sources=*)
      if ! managed_settings_intact; then
        echo "CC-HYGIENE FAIL-CLOSED: --setting-sources refused because managed-settings.json is missing or untrusted." >&2
        exit 77
      fi
      [[ "$_arg" == "--setting-sources" ]] && i=$((i + 1))
      ;;
    --settings=*)
      _val="${_arg#--settings=}"
      if ! managed_settings_intact || ! validate_worker_settings_path "$_val"; then
        echo "CC-HYGIENE FAIL-CLOSED: custom --settings overrides are blocked on Frontier VPS (use 'frontier settings' instead)." >&2
        exit 77
      fi
      ;;
    --settings)
      _next_idx=$((i + 1))
      _val=""
      (( _next_idx < ${#ARGS[@]} )) && _val="${ARGS[$_next_idx]}"
      if ! managed_settings_intact || ! validate_worker_settings_path "$_val"; then
        echo "CC-HYGIENE FAIL-CLOSED: custom --settings overrides are blocked on Frontier VPS (use 'frontier settings' instead)." >&2
        exit 77
      fi
      i=$((i + 1))
      ;;
  esac
  i=$((i + 1))
done

if [[ ! -x "$TARGET_BIN" ]]; then
  echo "ERROR: Official native Claude Code binary missing at $TARGET_BIN" >&2
  exit 77
fi

exec "$TARGET_BIN" "$@"
