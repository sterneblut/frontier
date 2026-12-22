#!/usr/bin/env bash
# Fail-closed root-owned wrapper installed at /usr/local/bin/claude (0755).
# Guarantees cc-hygiene preflight passes BEFORE the official native Claude Code binary runs.
set -euo pipefail

export DISPLAY="${DISPLAY:-:99}"
export TZ="${TZ:-__EXPECTED_TZ__}"

PATH="/usr/local/bin:/usr/bin:/bin" /usr/local/bin/cc-hygiene preflight

REAL_BIN="/usr/local/lib/frontier/claude-real"
if [[ ! -x "$REAL_BIN" ]]; then
  echo "ERROR: Official native Claude Code binary missing at $REAL_BIN" >&2
  exit 77
fi

exec "$REAL_BIN" "$@"
