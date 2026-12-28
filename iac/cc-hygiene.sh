#!/bin/bash -p
# Frontier fail-closed egress and settings guard (`cc-hygiene`)
# Installed to /usr/local/bin/cc-hygiene (root:root 0755).
# Ignores caller environment path overrides when invoked as the installed system binary.
set -uo pipefail

if [[ -x /usr/bin/realpath ]]; then
  REALPATH_BIN="/usr/bin/realpath"
elif [[ -x /bin/realpath ]]; then
  REALPATH_BIN="/bin/realpath"
else
  REALPATH_BIN="realpath"
fi

SELF_PATH="$("$REALPATH_BIN" "${BASH_SOURCE[0]}" 2>/dev/null || echo "${BASH_SOURCE[0]}")"
if [[ "$SELF_PATH" == "/usr/local/bin/cc-hygiene" ]]; then
  # Installed production guard: lock PATH and hardcode trusted root-owned paths
  export PATH="/usr/local/bin:/usr/bin:/bin"
  CONFIG_FILE="/etc/cc-hygiene/config.env"
  CLAUDE_JSON_PATH="/home/claude/.claude.json"
  TRACE_PRIMARY="https://api.anthropic.com/cdn-cgi/trace"
  TRACE_FALLBACK="https://www.cloudflare.com/cdn-cgi/trace"
  ROOT_CACHE_FILE="/run/cc-hygiene/preflight.ok"
  CACHE_TTL_SEC=360
else
  # Local unit-test harness mode only (when running directly from repo checkout)
  CONFIG_FILE="${CC_HYGIENE_CONFIG:-/etc/cc-hygiene/config.env}"
  CLAUDE_JSON_PATH="${CC_HYGIENE_CLAUDE_JSON:-$HOME/.claude.json}"
  TRACE_PRIMARY="${CC_HYGIENE_TRACE_URL:-https://api.anthropic.com/cdn-cgi/trace}"
  TRACE_FALLBACK="${CC_HYGIENE_FALLBACK_URL:-https://www.cloudflare.com/cdn-cgi/trace}"
  ROOT_CACHE_FILE="/nonexistent-test-cache"
  CACHE_TTL_SEC=0
fi

if [[ ! -r "$CONFIG_FILE" ]]; then
  echo "CC-HYGIENE FAIL-CLOSED: missing config $CONFIG_FILE" >&2
  exit 77
fi

# shellcheck disable=SC1090
source "$CONFIG_FILE"

MODE="${1:-verify}"
FAILURES=()

add_fail() {
  FAILURES+=("$1")
}

log_event() {
  local level="$1" msg="$2"
  local ts
  ts=$(date -u +"%Y-%m-%dT%H:%M:%SZ")
  local target="${HYGIENE_LOG:-/var/log/cc-hygiene/events.jsonl}"
  if [[ -w "$target" ]] || [[ -w "$(dirname "$target")" ]]; then
    /usr/bin/python3 -I -c 'import json,sys; print(json.dumps({"ts":sys.argv[1],"mode":sys.argv[2],"level":sys.argv[3],"msg":sys.argv[4]}, ensure_ascii=False))' \
      "$ts" "$MODE" "$level" "$msg" >> "$target" 2>/dev/null || true
  fi
  command -v logger >/dev/null 2>&1 && logger -t cc-hygiene "${level} (${MODE}): ${msg}" 2>/dev/null || true
}

send_alert() {
  local msg="$1"
  if [[ -x "${ALERT_HELPER:-}" ]]; then
    "$ALERT_HELPER" "$msg" >/dev/null 2>&1 || true
  fi
}

check_env_vars() {
  local bad_vars=(
    ANTHROPIC_BASE_URL
    ANTHROPIC_API_HOST
    ANTHROPIC_ASSETS_HOST
    ANTHROPIC_API_KEY
    ANTHROPIC_AUTH_TOKEN
    ANTHROPIC_CUSTOM_HEADERS
    ANTHROPIC_CONFIG_DIR
    ANTHROPIC_BEDROCK_BASE_URL
    ANTHROPIC_VERTEX_BASE_URL
    ANTHROPIC_FOUNDRY_BASE_URL
    ANTHROPIC_FOUNDRY_API_KEY
    ANTHROPIC_FOUNDRY_AUTH_TOKEN
    ANTHROPIC_GOOGLE_CLOUD_BASE_URL
    ANTHROPIC_AWS_BASE_URL
    ANTHROPIC_AWS_API_KEY
    ANTHROPIC_IDENTITY_TOKEN
    ANTHROPIC_IDENTITY_TOKEN_FILE
    CLAUDE_CONFIG_DIR
    CLAUDE_SECURESTORAGE_CONFIG_DIR
    CLAUDE_TRUSTED_DEVICE_TOKEN
    CLAUDE_CODE_HTTP_PROXY
    CLAUDE_CODE_HTTPS_PROXY
    CLAUDE_CODE_PROXY_URL
    CLAUDE_CODE_PROXY_HOST
    CLAUDE_CODE_PROXY_AUTHENTICATE
    CLAUDE_CODE_HOST_SOCKS_PROXY_PORT
    CLAUDE_CODE_USE_GATEWAY
    CLAUDE_CODE_USE_BEDROCK
    CLAUDE_CODE_USE_VERTEX
    CLAUDE_CODE_USE_FOUNDRY
    CLAUDE_CODE_ENABLE_GATEWAY_MODEL_DISCOVERY
    CLAUDE_CODE_GATEWAY_TOKEN
    CLAUDE_CODE_GATEWAY_TOKEN_FILE_DESCRIPTOR
    CLAUDE_CODE_API_KEY_FILE_DESCRIPTOR
    CLAUDE_CODE_CLIENT_CERT
    CLAUDE_CODE_CLIENT_KEY
    CLAUDE_CODE_CERT_STORE
    CLAUDE_CODE_ATTRIBUTION_HEADER
    CLAUDE_CODE_OAUTH_CLIENT_ID
    CLAUDE_CODE_DESIGN_OAUTH_CLIENT_ID
    CLAUDE_LOCAL_OAUTH_API_BASE
    CLAUDE_LOCAL_OAUTH_APPS_BASE
    CLAUDE_LOCAL_OAUTH_CONSOLE_BASE
    CLAUDE_REMOTE_TOOLS_BRIDGE_URL
    CLAUDE_RUNNER_API_BASE_URL
    HTTP_PROXY http_proxy
    HTTPS_PROXY https_proxy
    ALL_PROXY all_proxy
    SOCKS_PROXY socks_proxy
    NODE_EXTRA_CA_CERTS
    NODE_TLS_REJECT_UNAUTHORIZED
    SSL_CERT_FILE
    SSL_CERT_DIR
    CURL_CA_BUNDLE
    REQUESTS_CA_BUNDLE
    DENO_CERT
    LD_PRELOAD
    LD_LIBRARY_PATH
    NODE_OPTIONS
    BUN_OPTIONS
    BASH_ENV
    ENV
    PYTHONSTARTUP
    PYTHONPATH
    CLAUDE_CODE_SUBAGENT_MODEL_FORCE
    CLAUDE_CODE_OAUTH_TOKEN
    CLAUDE_CODE_SIMPLE
    CLAUDE_CODE_SAFE_MODE
    CLAUDE_CODE_ENABLE_TELEMETRY
    OTEL_METRICS_EXPORTER
    OTEL_LOGS_EXPORTER
    XDG_CONFIG_HOME
    CLAUDE_HOME
    BUN_CONFIG_CA_BUNDLE
    BUN_TLS_REJECT_UNAUTHORIZED
    FRONTIER_CUA_ALLOW_TERMINALS
    AWS_BEARER_TOKEN_BEDROCK
    ANTHROPIC_FOUNDRY_RESOURCE
    NO_PROXY no_proxy
    NODE_USE_ENV_PROXY
    TZDIR
    HOSTALIASES
    LOCPATH
    NLSPATH
    GCONV_PATH
    RES_OPTIONS
    LD_AUDIT
    CC_PROMPT_GUARD_NO_HYGIENE
    CC_PROMPT_GUARD_NO_BRIDGE
    CC_TOOL_GUARD_NO_HYGIENE
  )
  if [[ "$SELF_PATH" == "/usr/local/bin/cc-hygiene" && "$(id -u)" != "0" ]]; then
    if [[ "${HOME:-}" != "/home/claude" ]]; then
      add_fail "HOME override mismatch: HOME=${HOME:-UNSET} expected=/home/claude"
    fi
  fi
  for v in "${bad_vars[@]}"; do
    if [[ -n "${!v:-}" ]]; then
      add_fail "forbidden env var set: $v"
    fi
  done
  local otel_v
  while IFS= read -r otel_v; do
    [[ -n "$otel_v" ]] || continue
    if [[ -n "${!otel_v:-}" ]]; then
      add_fail "forbidden env var set: $otel_v"
    fi
  done < <(compgen -v OTEL_EXPORTER_OTLP_ || true)
  for v in ANTHROPIC_MODEL CLAUDE_CODE_SUBAGENT_MODEL ANTHROPIC_DEFAULT_HAIKU_MODEL ANTHROPIC_SMALL_FAST_MODEL; do
    if [[ "${!v:-}" == ocx-* ]]; then
      add_fail "third-party proxy model override in env: $v=${!v}"
    fi
  done
}

check_tz_and_ntp() {
  local cur_tz
  cur_tz=$(timedatectl show -p Timezone --value 2>/dev/null || cat /etc/timezone 2>/dev/null || echo "UNKNOWN")
  if [[ "$cur_tz" != "$EXPECTED_TZ" ]]; then
    add_fail "timezone mismatch: got=$cur_tz expected=$EXPECTED_TZ"
  fi
  if [[ -n "${TZ:-}" && "$TZ" != "$EXPECTED_TZ" ]]; then
    add_fail "process TZ override mismatch: TZ=$TZ expected=$EXPECTED_TZ"
  fi
  if [[ -n "${EXPECTED_CF_LOC:-}" && "$EXPECTED_CF_LOC" != "RU" ]]; then
    local lv
    for lv in LANG LANGUAGE; do
      if [[ "${!lv:-}" =~ (^|[_.@-])[Rr][Uu]($|[_.@-]) ]]; then
        add_fail "regional locale leak in env on ${EXPECTED_CF_LOC} server: ${lv}=${!lv}"
      fi
    done
    while IFS= read -r lv; do
      [[ -n "$lv" ]] || continue
      if [[ "${!lv:-}" =~ (^|[_.@-])[Rr][Uu]($|[_.@-]) ]]; then
        add_fail "regional locale leak in env on ${EXPECTED_CF_LOC} server: ${lv}=${!lv}"
      fi
    done < <(compgen -v LC_ || true)
  fi
  local synced
  synced=$(timedatectl show -p NTPSynchronized --value 2>/dev/null || echo "no")
  if [[ "$synced" != "yes" ]]; then
    add_fail "NTP clock not synchronized (NTPSynchronized=$synced)"
  fi
}

check_ipv6_disabled() {
  local v6_all
  v6_all=$(cat /proc/sys/net/ipv6/conf/all/disable_ipv6 2>/dev/null || echo "absent")
  if [[ "$v6_all" != "1" && "$v6_all" != "absent" ]]; then
    add_fail "kernel IPv6 not disabled (disable_ipv6=$v6_all)"
  fi
  local v6_global
  v6_global=$(ip -6 addr show scope global 2>/dev/null || true)
  if [[ -n "$v6_global" ]]; then
    add_fail "global IPv6 address still assigned"
  fi
  local v6_route
  v6_route=$(ip -6 route show default 2>/dev/null || true)
  if [[ -n "$v6_route" ]]; then
    add_fail "default IPv6 route present"
  fi
  if [[ "$MODE" != "preflight" ]]; then
    if curl -6 -fsS --max-time 3 https://www.cloudflare.com/cdn-cgi/trace >/dev/null 2>&1; then
      add_fail "LIVE IPv6 EGRESS LEAK DETECTED"
    fi
  fi
}

check_ipv4_and_cf_loc() {
  local trace=""
  trace=$(curl -4 -fsS --max-time 4 "$TRACE_PRIMARY" 2>/dev/null || curl -4 -fsS --max-time 4 "$TRACE_FALLBACK" 2>/dev/null || true)
  if [[ -z "$trace" ]]; then
    add_fail "unable to verify external IPv4 / Cloudflare trace (fail-closed)"
    return
  fi
  local got_ip got_loc
  got_ip=$(printf '%s\n' "$trace" | awk -F= '$1=="ip"{print $2; exit}')
  got_loc=$(printf '%s\n' "$trace" | awk -F= '$1=="loc"{print $2; exit}')
  if [[ "$got_ip" != "$EXPECTED_IPV4" ]]; then
    add_fail "external IPv4 mismatch: got=${got_ip:-NONE} expected=$EXPECTED_IPV4"
  fi
  if [[ -n "${EXPECTED_CF_LOC:-}" && "$got_loc" != "$EXPECTED_CF_LOC" ]]; then
    add_fail "Cloudflare CF-IPCountry mismatch: got=${got_loc:-NONE} expected=$EXPECTED_CF_LOC"
  fi
}

check_dns_clean() {
  local resolved_ip
  resolved_ip=$(getent ahostsv4 api.anthropic.com 2>/dev/null | awk '{print $1; exit}' || true)
  if [[ -z "$resolved_ip" ]]; then
    add_fail "DNS resolution failed for api.anthropic.com (IPv4)"
  elif [[ "$resolved_ip" =~ ^(0\.|127\.|10\.|169\.254\.|192\.168\.|100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.|172\.(1[6-9]|2[0-9]|3[0-1])\.) ]]; then
    add_fail "DNS hijacking detected for api.anthropic.com -> $resolved_ip"
  fi
  if [[ "$SELF_PATH" == "/usr/local/bin/cc-hygiene" ]]; then
    local resolv_real
    resolv_real="$("$REALPATH_BIN" /etc/resolv.conf 2>/dev/null || echo "")"
    if [[ "$resolv_real" != "/run/systemd/resolve/stub-resolv.conf" ]]; then
      local bad_ns
      bad_ns=$(awk '/^[[:space:]]*nameserver[[:space:]]+/{if ($2 != "127.0.0.53") print $2}' /etc/resolv.conf 2>/dev/null | tr '\n' ',' | sed 's/,$//')
      if [[ -n "$bad_ns" ]]; then
        add_fail "/etc/resolv.conf bypasses systemd-resolved stub (nameservers=$bad_ns)"
      fi
    fi
    if command -v resolvectl >/dev/null 2>&1; then
      local bad_dns
      bad_dns=$(resolvectl dns 2>/dev/null | /usr/bin/python3 -I -c '
import re, sys
allowed = {"1.1.1.1", "1.0.0.1", "9.9.9.9", "149.112.112.112", "8.8.8.8", "8.8.4.4"}
bad = []
for line in sys.stdin:
    for ip in re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", line):
        if ip not in allowed and ip not in bad:
            bad.append(ip)
print(",".join(bad))
' 2>/dev/null || true)
      if [[ -n "$bad_dns" ]]; then
        add_fail "non-allowlisted DNS resolver active in systemd-resolved ($bad_dns)"
      fi
    fi
    if [[ "$(id -u)" == "0" ]]; then
      if command -v nft >/dev/null 2>&1 && ! nft list table inet frontier_filter >/dev/null 2>&1; then
        add_fail "nftables table inet frontier_filter is not loaded"
      fi
      if command -v sshd >/dev/null 2>&1; then
        local active_acceptenv
        active_acceptenv=$(sshd -T 2>/dev/null | awk '$1=="acceptenv" && $2!="" {print $2}' | tr '\n' ',' | sed 's/,$//' || true)
        if [[ -n "$active_acceptenv" ]]; then
          add_fail "sshd still allows AcceptEnv ($active_acceptenv)"
        fi
      fi
    fi
  fi
}

check_nonclone_claude_json() {
  local cj="$CLAUDE_JSON_PATH"
  [[ -f "$cj" ]] || return 0
  local bad
  bad=$(/usr/bin/python3 -I - "$cj" "$MAC_HASH_SALT" "$MAC_FORBIDDEN_HASH_USERID" "$MAC_FORBIDDEN_HASH_ANONID" "$MAC_FORBIDDEN_HASH_MACHINEID" <<'PY'
import hashlib, json, os, sys
p, salt, h_u, h_a, h_m = sys.argv[1:6]
forbidden = {x for x in (h_u, h_a, h_m) if x}
try:
    raw = open(p, encoding="utf-8").read().strip()
    if not raw:
        sys.exit(0)
    d = json.loads(raw)
    if not isinstance(d, dict):
        print("__CORRUPT_JSON__")
        sys.exit(0)
except Exception:
    print("__CORRUPT_JSON__")
    sys.exit(0)
hits = []
for k in ("userID", "anonymousId", "machineID", "machineId"):
    v = d.get(k)
    if isinstance(v, str) and v:
        h = hashlib.sha256((salt + v).encode()).hexdigest()
        if h in forbidden:
            hits.append(k)
if hits:
    print(",".join(hits))
PY
)
  if [[ "$bad" == "__CORRUPT_JSON__" ]]; then
    add_fail "corrupt or unreadable JSON in $cj"
  elif [[ -n "$bad" ]]; then
    add_fail "cloned Mac device identifier found in $cj ($bad)"
  fi
}

check_settings_and_binary() {
  local sp="${EXPECTED_SETTINGS_PATH:-/home/claude/.claude/settings.json}"
  local sp_dir
  sp_dir="$(dirname "$sp")"
  if [[ -L "$sp_dir" || -L "$sp" ]]; then
    add_fail "symlink detected at Claude settings path ($sp)"
  elif [[ ! -r "$sp" ]]; then
    add_fail "missing Claude settings.json at $sp"
  else
    if [[ "$SELF_PATH" == "/usr/local/bin/cc-hygiene" ]]; then
      local sp_uid
      sp_uid=$(stat -c %u "$sp" 2>/dev/null || echo 9999)
      if [[ "$sp_uid" != "0" ]]; then
        add_fail "settings.json is not owned by root (uid=$sp_uid)"
      fi
    fi
    if [[ -n "${EXPECTED_SETTINGS_SHA256:-}" ]]; then
      local cur_sha
      cur_sha=$(sha256sum "$sp" | awk '{print $1}')
      if [[ "$cur_sha" != "$EXPECTED_SETTINGS_SHA256" ]]; then
        add_fail "settings.json integrity hash mismatch (tampered or drifted)"
      fi
    fi
    local bad_settings prod_mode="0"
    [[ "$SELF_PATH" == "/usr/local/bin/cc-hygiene" ]] && prod_mode="1"
    bad_settings=$(/usr/bin/python3 -I - "$sp" "$PWD" "${EXPECTED_TZ:-}" "${EXPECTED_CF_LOC:-}" "$prod_mode" <<'PY'
import json, os, re, sys
from pathlib import Path

sp = Path(sys.argv[1])
cwd_logical = Path(sys.argv[2])
expected_tz = sys.argv[3]
expected_loc = sys.argv[4]
prod_mode = (sys.argv[5] == "1")
RU_LOCALE_RE = re.compile(r"(^|[_.@-])ru($|[_.@-])", re.I)
FORBIDDEN_ENV = {
    "ANTHROPIC_BASE_URL", "ANTHROPIC_API_HOST", "ANTHROPIC_ASSETS_HOST",
    "ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_CUSTOM_HEADERS",
    "ANTHROPIC_CONFIG_DIR", "ANTHROPIC_BEDROCK_BASE_URL", "ANTHROPIC_VERTEX_BASE_URL",
    "ANTHROPIC_FOUNDRY_BASE_URL", "ANTHROPIC_FOUNDRY_API_KEY", "ANTHROPIC_FOUNDRY_AUTH_TOKEN",
    "ANTHROPIC_GOOGLE_CLOUD_BASE_URL", "ANTHROPIC_AWS_BASE_URL", "ANTHROPIC_AWS_API_KEY",
    "ANTHROPIC_IDENTITY_TOKEN", "ANTHROPIC_IDENTITY_TOKEN_FILE",
    "CLAUDE_CONFIG_DIR", "CLAUDE_SECURESTORAGE_CONFIG_DIR", "CLAUDE_TRUSTED_DEVICE_TOKEN",
    "CLAUDE_CODE_HTTP_PROXY", "CLAUDE_CODE_HTTPS_PROXY", "CLAUDE_CODE_PROXY_URL",
    "CLAUDE_CODE_PROXY_HOST", "CLAUDE_CODE_PROXY_AUTHENTICATE", "CLAUDE_CODE_HOST_SOCKS_PROXY_PORT",
    "CLAUDE_CODE_USE_GATEWAY", "CLAUDE_CODE_USE_BEDROCK", "CLAUDE_CODE_USE_VERTEX",
    "CLAUDE_CODE_USE_FOUNDRY", "CLAUDE_CODE_ENABLE_GATEWAY_MODEL_DISCOVERY",
    "CLAUDE_CODE_GATEWAY_TOKEN", "CLAUDE_CODE_GATEWAY_TOKEN_FILE_DESCRIPTOR",
    "CLAUDE_CODE_API_KEY_FILE_DESCRIPTOR", "CLAUDE_CODE_CLIENT_CERT",
    "CLAUDE_CODE_CLIENT_KEY", "CLAUDE_CODE_CERT_STORE", "CLAUDE_CODE_ATTRIBUTION_HEADER",
    "CLAUDE_CODE_OAUTH_CLIENT_ID", "CLAUDE_CODE_DESIGN_OAUTH_CLIENT_ID",
    "CLAUDE_LOCAL_OAUTH_API_BASE", "CLAUDE_LOCAL_OAUTH_APPS_BASE",
    "CLAUDE_LOCAL_OAUTH_CONSOLE_BASE", "CLAUDE_REMOTE_TOOLS_BRIDGE_URL",
    "CLAUDE_RUNNER_API_BASE_URL", "CLAUDE_CODE_SUBAGENT_MODEL_FORCE",
    "HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy",
    "SOCKS_PROXY", "socks_proxy",
    "NODE_EXTRA_CA_CERTS", "NODE_TLS_REJECT_UNAUTHORIZED", "SSL_CERT_FILE", "SSL_CERT_DIR",
    "CURL_CA_BUNDLE", "REQUESTS_CA_BUNDLE", "DENO_CERT",
    "LD_PRELOAD", "LD_LIBRARY_PATH", "NODE_OPTIONS", "BUN_OPTIONS",
    "BASH_ENV", "ENV", "PYTHONSTARTUP", "PYTHONPATH",
    "CLAUDE_CODE_OAUTH_TOKEN", "CLAUDE_CODE_SIMPLE", "CLAUDE_CODE_SAFE_MODE",
    "CLAUDE_CODE_ENABLE_TELEMETRY", "OTEL_METRICS_EXPORTER", "OTEL_LOGS_EXPORTER",
    "XDG_CONFIG_HOME", "CLAUDE_HOME", "BUN_CONFIG_CA_BUNDLE", "BUN_TLS_REJECT_UNAUTHORIZED",
    "FRONTIER_CUA_ALLOW_TERMINALS",
    "AWS_BEARER_TOKEN_BEDROCK", "ANTHROPIC_FOUNDRY_RESOURCE",
    "NO_PROXY", "no_proxy", "NODE_USE_ENV_PROXY",
    "TZDIR", "HOSTALIASES", "LOCPATH", "NLSPATH", "GCONV_PATH", "RES_OPTIONS",
    "LD_AUDIT",
    "CC_PROMPT_GUARD_NO_HYGIENE", "CC_PROMPT_GUARD_NO_BRIDGE", "CC_TOOL_GUARD_NO_HYGIENE",
}

def scan_file(path: Path, label: str) -> list[str]:
    found: list[str] = []
    if path.is_symlink():
        return [f"{label}:symlink"]
    try:
        d = json.load(open(path, encoding="utf-8"))
    except Exception as e:
        return [f"{label}:invalid JSON ({e})"]
    if not isinstance(d, dict):
        return [f"{label}:non-object JSON"]
    if d.get("disableAllHooks") is True:
        found.append(f"{label}:disableAllHooks=true")
    env_map = d.get("env") or {}
    if isinstance(env_map, dict):
        for k, v in env_map.items():
            sv = str(v or "").strip()
            if (k in FORBIDDEN_ENV or k.startswith("OTEL_EXPORTER_OTLP_")) and sv:
                found.append(f"{label}:env.{k}")
            if isinstance(v, str) and v.startswith("ocx-"):
                found.append(f"{label}:env.{k}={v}")
            if k == "DISABLE_TELEMETRY" and sv.lower() in ("0", "false", "no", "off"):
                found.append(f"{label}:env.DISABLE_TELEMETRY={sv}")
            if k == "TZ" and expected_tz and sv and sv != expected_tz:
                found.append(f"{label}:env.TZ={sv}!={expected_tz}")
            if expected_loc and expected_loc != "RU" and (k in ("LANG", "LANGUAGE") or k.startswith("LC_")) and sv:
                if RU_LOCALE_RE.search(sv):
                    found.append(f"{label}:env.{k}={sv}")
    for helper_key in ("apiKeyHelper", "otelHeadersHelper", "awsAuthRefresh"):
        if d.get(helper_key):
            found.append(f"{label}:{helper_key}")
    for mk in ("model", "fallbackModel"):
        if isinstance(d.get(mk), str) and d[mk].startswith("ocx-"):
            found.append(f"{label}:{mk}={d[mk]}")
    plugins = d.get("enabledPlugins") or {}
    if isinstance(plugins, dict) and plugins.get("ponytail@ponytail") is True:
        found.append(f"{label}:enabledPlugins.ponytail@ponytail")
    return found

hits = scan_file(sp, "settings.json")

# Scan user settings.local.json and every ancestor project .claude/settings*.json along BOTH logical $PWD and physical realpath($PWD)
seen: set[str] = {str(sp)}
aux_candidates: list[Path] = [sp.parent / "settings.local.json"]
start_dirs: list[Path] = [cwd_logical]
try:
    cwd_phys = cwd_logical.resolve()
    if str(cwd_phys) != str(cwd_logical):
        start_dirs.append(cwd_phys)
except OSError:
    pass

for start in start_dirs:
    cur = start
    for _ in range(32):
        cdir = cur / ".claude"
        if cdir.is_dir() or cdir.is_symlink():
            if cdir.is_symlink():
                hits.append(f"{cdir}:symlink")
            else:
                aux_candidates.append(cdir / "settings.json")
                aux_candidates.append(cdir / "settings.local.json")
        if cur == cur.parent:
            break
        cur = cur.parent

for cand in aux_candidates:
    key = str(cand)
    if key in seen:
        continue
    seen.add(key)
    if cand.exists() or cand.is_symlink():
        hits.extend(scan_file(cand, str(cand)))

if prod_mode:
    for ide_root in (".vscode-server", ".cursor-server"):
        mcfg = Path("/home/claude") / ide_root / "data" / "Machine" / "settings.json"
        if mcfg.is_symlink():
            hits.append(f"{mcfg}:symlink")
        elif mcfg.is_file():
            try:
                md = json.loads(mcfg.read_text(encoding="utf-8"))
                if not isinstance(md, dict) or md.get("claudeCode.claudeProcessWrapper") != "/usr/local/bin/claude":
                    hits.append(f"{mcfg}:claudeProcessWrapper tampered")
            except Exception as e:
                hits.append(f"{mcfg}:invalid JSON ({e})")

if hits:
    print(", ".join(hits))
PY
)
    if [[ -n "$bad_settings" ]]; then
      add_fail "forbidden proxy, helper, symlink, or blocked plugin entries in Claude settings ($bad_settings)"
    fi
  fi
  if [[ -n "${CLAUDE_REAL_BIN:-}" && ! -x "$CLAUDE_REAL_BIN" ]]; then
    add_fail "official Claude binary missing or non-executable at $CLAUDE_REAL_BIN"
  fi

  # Verify enterprise managed-settings.json (root-owned policy enforced even under --restricted/--setting-sources)
  local mp="${EXPECTED_MANAGED_SETTINGS_PATH:-/etc/claude-code/managed-settings.json}"
  if [[ "$SELF_PATH" == "/usr/local/bin/cc-hygiene" || -n "${EXPECTED_MANAGED_SETTINGS_SHA256:-}" ]]; then
    if [[ -L "$(dirname "$mp")" || -L "$mp" ]]; then
      add_fail "symlink detected at managed settings path ($mp)"
    elif [[ ! -r "$mp" ]]; then
      add_fail "missing managed-settings.json at $mp"
    else
      if [[ "$SELF_PATH" == "/usr/local/bin/cc-hygiene" ]]; then
        local mp_uid
        mp_uid=$(stat -c %u "$mp" 2>/dev/null || echo 9999)
        if [[ "$mp_uid" != "0" ]]; then
          add_fail "managed-settings.json is not owned by root (uid=$mp_uid)"
        fi
      fi
      if [[ -n "${EXPECTED_MANAGED_SETTINGS_SHA256:-}" ]]; then
        local cur_msha
        cur_msha=$(sha256sum "$mp" | awk '{print $1}')
        if [[ "$cur_msha" != "$EXPECTED_MANAGED_SETTINGS_SHA256" ]]; then
          add_fail "managed-settings.json integrity hash mismatch"
        fi
      fi
      local bad_managed
      bad_managed=$(/usr/bin/python3 -I - "$mp" <<'PY'
import json, sys
p = sys.argv[1]
try:
    d = json.load(open(p, encoding="utf-8"))
except Exception as e:
    print(f"invalid JSON ({e})")
    sys.exit(0)
if not isinstance(d, dict):
    print("non-object JSON")
    sys.exit(0)
errs = []
env = d.get("env") or {}
if str(env.get("DISABLE_TELEMETRY") or "") != "1":
    errs.append("missing DISABLE_TELEMETRY=1")
if str(env.get("DISABLE_AUTOUPDATER") or "") != "1":
    errs.append("missing DISABLE_AUTOUPDATER=1")
hooks = d.get("hooks") or {}
for ev in ("PreToolUse", "UserPromptSubmit"):
    groups = hooks.get(ev)
    if not isinstance(groups, list) or not groups:
        errs.append(f"missing required hook {ev}")
        continue
    cmds = []
    for g in groups:
        for h in (g.get("hooks") or []):
            cmd = str((h or {}).get("command") or "")
            if cmd:
                cmds.append(cmd)
    if not cmds or not all(("/usr/local/bin/" in c or "/opt/frontier/" in c) for c in cmds):
        errs.append(f"untrusted hook command in {ev}")
if errs:
    print(", ".join(errs))
PY
)
      if [[ -n "$bad_managed" ]]; then
        add_fail "managed-settings.json policy invalid ($bad_managed)"
      fi
    fi
  fi
}

check_asn_reputation() {
  local rev
  rev=$(echo "$EXPECTED_IPV4" | awk -F. '{print $4"."$3"."$2"."$1}')
  local zen_ip
  zen_ip=$(getent ahostsv4 "${rev}.zen.spamhaus.org" 2>/dev/null | awk '{print $1; exit}' || true)
  # Spamhaus ZEN: 127.0.0.2-11 are real listings; 127.255.255.* means public resolver refused query (NOT listed)
  if [[ "$zen_ip" =~ ^127\.0\.0\.([2-9]|1[0-1])$ ]]; then
    add_fail "IP listed in Spamhaus ZEN ($zen_ip)"
  fi
  local sc_ip
  sc_ip=$(getent ahostsv4 "${rev}.bl.spamcop.net" 2>/dev/null | awk '{print $1; exit}' || true)
  if [[ "$sc_ip" =~ ^127\.0\.0\.2$ ]]; then
    add_fail "IP listed in SpamCop ($sc_ip)"
  fi
  local trace_asn
  trace_asn=$(curl -4 -fsS --max-time 6 "$TRACE_PRIMARY" 2>/dev/null || curl -4 -fsS --max-time 6 "$TRACE_FALLBACK" 2>/dev/null || true)
  if [[ -z "$trace_asn" ]]; then
    add_fail "HTTPS Cloudflare trace unreachable over IPv4"
  else
    local t_ip t_loc t_warp
    t_ip=$(printf '%s\n' "$trace_asn" | awk -F= '$1=="ip"{print $2; exit}')
    t_loc=$(printf '%s\n' "$trace_asn" | awk -F= '$1=="loc"{print $2; exit}')
    t_warp=$(printf '%s\n' "$trace_asn" | awk -F= '$1=="warp"{print $2; exit}')
    if [[ "$t_ip" != "$EXPECTED_IPV4" ]]; then
      add_fail "HTTPS trace IPv4 mismatch: got=${t_ip:-NONE} expected=$EXPECTED_IPV4"
    fi
    if [[ -n "${EXPECTED_CF_LOC:-}" && "$t_loc" != "$EXPECTED_CF_LOC" ]]; then
      add_fail "HTTPS trace country mismatch: got=${t_loc:-NONE} expected=$EXPECTED_CF_LOC"
    fi
    if [[ -n "$t_warp" && "$t_warp" != "off" ]]; then
      add_fail "unexpected Cloudflare WARP state: warp=$t_warp"
    fi
  fi
  # HTTPS ASN/country stability check against persisted baseline (non-fatal if third-party lookup is offline)
  local asn_json=""
  asn_json=$(curl -4 -fsS --max-time 6 "https://ipwho.is/${EXPECTED_IPV4}" 2>/dev/null || true)
  if [[ -n "$asn_json" ]]; then
    local baseline_file="${ASN_BASELINE_FILE:-/var/log/cc-hygiene/asn-baseline.json}"
    local can_write="0"
    if [[ "$(id -u)" == "0" && -d "$(dirname "$baseline_file")" && -w "$(dirname "$baseline_file")" ]]; then
      can_write="1"
    fi
    local asn_err
    asn_err=$(/usr/bin/python3 -I - "$asn_json" "$baseline_file" "$EXPECTED_IPV4" "${EXPECTED_CF_LOC:-}" "$can_write" <<'PY'
import datetime, json, os, sys, tempfile
raw, base_path, exp_ip, exp_loc, can_write_s = sys.argv[1:6]
can_write = (can_write_s == "1")
try:
    d = json.loads(raw)
except Exception:
    sys.exit(0)
if not isinstance(d, dict) or d.get("success") is False:
    sys.exit(0)
conn = d.get("connection") if isinstance(d.get("connection"), dict) else {}
asn = str(conn.get("asn") or "")
org = str(conn.get("org") or conn.get("isp") or "")
cc = str(d.get("country_code") or "").upper()
if not asn and not cc:
    sys.exit(0)
errs = []
if exp_loc and cc and cc != exp_loc.upper():
    errs.append(f"geo country mismatch ({cc} != {exp_loc.upper()})")
if os.path.isfile(base_path) and not os.path.islink(base_path):
    try:
        prev = json.load(open(base_path, encoding="utf-8"))
        if isinstance(prev, dict) and prev.get("ip") == exp_ip:
            prev_asn = str(prev.get("asn") or "")
            prev_cc = str(prev.get("country") or "").upper()
            if prev_asn and asn and prev_asn != asn:
                errs.append(f"ASN changed ({prev_asn} -> {asn})")
            if prev_cc and cc and prev_cc != cc:
                errs.append(f"baseline country changed ({prev_cc} -> {cc})")
    except Exception:
        pass
elif can_write and not errs:
    payload = {
        "ip": exp_ip,
        "country": cc,
        "asn": asn,
        "org": org,
        "updatedAt": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    try:
        fd, tmp = tempfile.mkstemp(dir=os.path.dirname(base_path), prefix=".asn-baseline.")
        try:
            os.fchmod(fd, 0o640)
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(payload, f, indent=2, ensure_ascii=False)
                f.write("\n")
            os.replace(tmp, base_path)
        except Exception:
            os.unlink(tmp)
    except OSError:
        pass
if errs:
    print("; ".join(errs))
PY
)
    if [[ -n "$asn_err" ]]; then
      add_fail "ASN/country baseline drift: $asn_err"
    fi
  fi
  local code
  code=$(curl -4 -sS -o /dev/null -w "%{http_code}" --max-time 8 https://api.anthropic.com 2>/dev/null || echo "000")
  if [[ "$code" == "000" ]]; then
    add_fail "api.anthropic.com unreachable over IPv4"
  fi
}

run_checks() {
  check_env_vars
  check_tz_and_ntp
  check_ipv6_disabled
  check_dns_clean
  check_nonclone_claude_json
  check_settings_and_binary

  # Trust ONLY root-owned /run/cc-hygiene/preflight.ok written by root monitor timer
  local use_cache=0
  if [[ "$MODE" == "preflight" && -f "$ROOT_CACHE_FILE" ]]; then
    local owner now mtime age cached_line
    owner=$(stat -c %u "$ROOT_CACHE_FILE" 2>/dev/null || echo 9999)
    now=$(date +%s)
    mtime=$(stat -c %Y "$ROOT_CACHE_FILE" 2>/dev/null || echo 0)
    age=$((now - mtime))
    if [[ "$owner" == "0" ]] && (( age >= 0 && age < CACHE_TTL_SEC )); then
      cached_line=$(cat "$ROOT_CACHE_FILE" 2>/dev/null || true)
      if [[ "$cached_line" == "OK:${EXPECTED_IPV4}:${EXPECTED_CF_LOC}" ]]; then
        use_cache=1
      fi
    fi
  fi

  if (( use_cache == 0 )); then
    check_ipv4_and_cf_loc
  fi

  if [[ "$MODE" == "asn-watch" || "$MODE" == "verify" ]]; then
    check_asn_reputation
  fi
}

case "$MODE" in
  preflight|verify|asn-watch)
    run_checks
    if (( ${#FAILURES[@]} > 0 )); then
      [[ $(id -u) -eq 0 ]] && rm -f "$ROOT_CACHE_FILE" 2>/dev/null || true
      summary=$(printf '; %s' "${FAILURES[@]}")
      summary="${summary#; }"
      log_event "FAIL" "$summary"
      send_alert "CC-HYGIENE BLOCKED ($MODE on $EXPECTED_IPV4): $summary"
      echo "CC-HYGIENE FAIL-CLOSED ($MODE):" >&2
      for f in "${FAILURES[@]}"; do
        echo "  - $f" >&2
      done
      exit 77
    fi
    if [[ $(id -u) -eq 0 && "$SELF_PATH" == "/usr/local/bin/cc-hygiene" ]]; then
      mkdir -p /run/cc-hygiene
      chmod 755 /run/cc-hygiene
      TMP_CACHE="$(mktemp /run/cc-hygiene/.preflight.XXXXXX)"
      printf 'OK:%s:%s\n' "$EXPECTED_IPV4" "$EXPECTED_CF_LOC" > "$TMP_CACHE"
      chmod 644 "$TMP_CACHE"
      mv -f "$TMP_CACHE" "$ROOT_CACHE_FILE"
    fi
    if [[ "$MODE" != "preflight" ]]; then
      log_event "OK" "all checks passed ($EXPECTED_IPV4 / $EXPECTED_CF_LOC / $EXPECTED_TZ)"
      echo "CC-HYGIENE OK: IPv4=$EXPECTED_IPV4 CF_LOC=$EXPECTED_CF_LOC TZ=$EXPECTED_TZ IPv6=DISABLED DNS=CLEAN SETTINGS=INTACT"
    fi
    exit 0
    ;;
  decommission)
    echo "=== Frontier Server Decommission ==="
    echo "1. Logging out Claude Code session cleanly..."
    LOGOUT_RC=0
    "${CLAUDE_REAL_BIN:-claude}" auth logout || LOGOUT_RC=$?
    echo "2. Stopping background Claude agents..."
    "${CLAUDE_REAL_BIN:-claude}" daemon stop 2>/dev/null || true
    if (( LOGOUT_RC != 0 )); then
      if [[ ! -e /home/claude/.claude/.credentials.json ]]; then
        log_event "DECOMMISSION" "already logged out on $EXPECTED_IPV4 (credentials absent)"
        echo "3. Credentials already absent on $EXPECTED_IPV4. Wait 15 minutes before signing in on a new IP."
        exit 0
      fi
      log_event "DECOMMISSION_WARN" "auth logout exited ${LOGOUT_RC} on $EXPECTED_IPV4"
      echo "WARNING: 'claude auth logout' returned exit ${LOGOUT_RC}. Verify /home/claude/.claude/.credentials.json is removed before shutting down." >&2
      exit "$LOGOUT_RC"
    fi
    if [[ -e /home/claude/.claude/.credentials.json ]]; then
      log_event "DECOMMISSION_WARN" "credentials still present after logout on $EXPECTED_IPV4"
      echo "WARNING: /home/claude/.claude/.credentials.json still exists after logout." >&2
      exit 1
    fi
    log_event "DECOMMISSION" "clean logout completed on $EXPECTED_IPV4"
    echo "3. Clean logout complete. Wait 15 minutes before signing in on a new IP."
    exit 0
    ;;
  *)
    echo "Usage: cc-hygiene [preflight|verify|asn-watch|decommission]" >&2
    exit 2
    ;;
esac
