#!/usr/bin/env bash
# Fail-closed root-owned wrapper installed at /usr/local/bin/claude (0755).
# Guarantees cc-hygiene preflight passes BEFORE the official native Claude Code binary runs.
# Also implements VS Code / Cursor `claudeCode.claudeProcessWrapper` (`wrapper <bundled_claude> <args...>`).
set -euo pipefail

SELF_PATH="$(realpath "${BASH_SOURCE[0]}" 2>/dev/null || echo "${BASH_SOURCE[0]}")"

export DISPLAY="${DISPLAY:-:99}"
export TZ="__EXPECTED_TZ__"
export BROWSER="${BROWSER:-/usr/local/bin/xdg-open}"
export CC_MAC_BRIDGE_SOCK="${CC_MAC_BRIDGE_SOCK:-/run/user/$(id -u)/mac-bridge.sock}"

# Normalize process locale and strip client SSH/TTY metadata so client IP or locale never leaks
unset SSH_CONNECTION SSH_CLIENT SSH_TTY LANGUAGE
while IFS= read -r _lc_var; do
  [[ -n "$_lc_var" ]] && unset "$_lc_var"
done < <(compgen -v LC_ || true)
if locale -a 2>/dev/null | grep -Eqi '^en_US\.utf-?8$'; then
  export LANG="en_US.UTF-8"
else
  export LANG="C.UTF-8"
fi

if [[ "$SELF_PATH" == "/usr/local/bin/claude" ]]; then
  HYGIENE_BIN="/usr/local/bin/cc-hygiene"
  REAL_BIN="/usr/local/lib/frontier/claude-real"
  PATH="/usr/local/bin:/usr/bin:/bin" "$HYGIENE_BIN" preflight
else
  HYGIENE_BIN="${CLAUDE_WRAPPER_HYGIENE_BIN:-/usr/local/bin/cc-hygiene}"
  REAL_BIN="${CLAUDE_WRAPPER_REAL_BIN:-/usr/local/lib/frontier/claude-real}"
  "$HYGIENE_BIN" preflight
fi

TARGET_BIN="$REAL_BIN"
if [[ $# -ge 1 && "${1:-}" == /*/claude && -f "$1" && -x "$1" ]]; then
  CAND_REAL="$(realpath "$1" 2>/dev/null || true)"
  if [[ "$CAND_REAL" == "$REAL_BIN" ]]; then
    TARGET_BIN="$REAL_BIN"
    shift
  elif [[ "$SELF_PATH" == "/usr/local/bin/claude" ]]; then
    case "$CAND_REAL" in
      /home/claude/.vscode-server/*/claude|/home/claude/.cursor-server/*/claude)
        TARGET_BIN="$CAND_REAL"
        shift
        ;;
    esac
  elif [[ -n "${CLAUDE_WRAPPER_ALLOW_PREFIX:-}" && "$CAND_REAL" == "${CLAUDE_WRAPPER_ALLOW_PREFIX}"/*/claude ]]; then
    TARGET_BIN="$CAND_REAL"
    shift
  fi
fi

if [[ ! -x "$TARGET_BIN" ]]; then
  echo "ERROR: Official native Claude Code binary missing at $TARGET_BIN" >&2
  exit 77
fi

exec "$TARGET_BIN" "$@"
