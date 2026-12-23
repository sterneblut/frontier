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

if [[ "$SELF_PATH" == "/usr/local/bin/claude" ]]; then
  if [[ "$("$ID_BIN" -u)" != "0" ]]; then
    export HOME="${HOME:-/home/claude}"
  fi
  HYGIENE_BIN="/usr/local/bin/cc-hygiene"
  REAL_BIN="/usr/local/lib/frontier/claude-real"
  PATH="/usr/local/bin:/usr/bin:/bin" "$HYGIENE_BIN" preflight
else
  HYGIENE_BIN="${CLAUDE_WRAPPER_HYGIENE_BIN:-/usr/local/bin/cc-hygiene}"
  REAL_BIN="${CLAUDE_WRAPPER_REAL_BIN:-/usr/local/lib/frontier/claude-real}"
  "$HYGIENE_BIN" preflight
fi

TARGET_BIN="$REAL_BIN"
if [[ $# -ge 1 && "${1:-}" == /* && -f "$1" && -x "$1" ]]; then
  CAND_REAL="$("$REALPATH_BIN" "$1" 2>/dev/null || true)"
  if [[ "$CAND_REAL" == "$REAL_BIN" || "$CAND_REAL" == "$SELF_PATH" ]]; then
    TARGET_BIN="$REAL_BIN"
    shift
  elif [[ "$SELF_PATH" == "/usr/local/bin/claude" ]]; then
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

# Block CLI settings/source overrides that would bypass root-locked settings.json & hooks
for _arg in "$@"; do
  [[ "$_arg" == "--" ]] && break
  case "$_arg" in
    --settings|--settings=*|--setting-sources|--setting-sources=*)
      echo "CC-HYGIENE FAIL-CLOSED: custom --settings / --setting-sources overrides are blocked on Frontier VPS (use 'frontier settings' instead)." >&2
      exit 77
      ;;
  esac
done

if [[ ! -x "$TARGET_BIN" ]]; then
  echo "ERROR: Official native Claude Code binary missing at $TARGET_BIN" >&2
  exit 77
fi

exec "$TARGET_BIN" "$@"
