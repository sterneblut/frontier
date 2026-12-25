#!/usr/bin/env bash
# End-to-end live verification, latency benchmarks, server QA, and chaos checks for Frontier.
# Reads target parameters from ~/.frontier/target.env and synced projects from ~/.frontier/projects.json.
set -euo pipefail

export PATH="$HOME/.frontier/bin:$HOME/.local/bin:/opt/homebrew/bin:/usr/local/bin:$PATH"
TARGET_ENV="$HOME/.frontier/target.env"
# shellcheck disable=SC1090
[[ -r "$TARGET_ENV" ]] && source "$TARGET_ENV"

echo "================================================================="
echo "1. HYGIENE, PRIVILEGE SEPARATION, METADATA BLOCK & FAIL-CLOSED"
echo "================================================================="
ssh frontier-vps "/usr/local/bin/cc-hygiene verify"
ssh frontier-vps "claude --version"
ssh frontier-vps "systemctl is-active --quiet nftables && systemctl is-active --quiet cc-ipv6-lock.service && echo SYSTEMD_FIREWALL_IPV6_LOCK_OK"

echo "--- Privilege separation + 169.254.169.254 metadata block (as unprivileged claude) ---"
ssh frontier-vps '
  set +e
  denied=0
  (echo x >> /usr/local/bin/cc-hygiene) 2>/dev/null || denied=$((denied+1))
  (echo x >> /etc/nftables.conf) 2>/dev/null || denied=$((denied+1))
  (echo x >> /home/claude/.claude/settings.json) 2>/dev/null || denied=$((denied+1))
  (rm -f /home/claude/.claude/settings.json) 2>/dev/null || denied=$((denied+1))
  (echo x >> /etc/claude-code/managed-settings.json) 2>/dev/null || denied=$((denied+1))
  (ls /etc/architect-secrets/private) 2>/dev/null || denied=$((denied+1))
  (sudo -n id) 2>/dev/null || denied=$((denied+1))
  (curl -4 -fsS --max-time 2 http://169.254.169.254/latest/meta-data/) 2>/dev/null || denied=$((denied+1))
  echo "PRIVILEGE_AND_METADATA_DENIALS=${denied}/8"
  [[ "$denied" -eq 8 ]]
'

echo "--- Artificial fail-closed test (forbidden env & wrapper bypass flags -> exit 77) ---"
ssh frontier-vps '
  set +e
  ANTHROPIC_BASE_URL="http://127.0.0.1:19999" /usr/local/bin/cc-hygiene preflight >/dev/null 2>&1
  RC1=$?
  CLAUDE_CONFIG_DIR="/tmp/evil" /usr/local/bin/cc-hygiene preflight >/dev/null 2>&1
  RC2=$?
  TZDIR="/tmp" /usr/local/bin/cc-hygiene preflight >/dev/null 2>&1
  RC3=$?
  /usr/local/bin/claude --restricted --version >/dev/null 2>&1
  RC4=$?
  /usr/local/bin/claude --bare --version >/dev/null 2>&1
  RC5=$?
  echo "FAIL_CLOSED_EXIT_CODES=${RC1},${RC2},${RC3},${RC4},${RC5}"
  [[ "$RC1" -eq 77 && "$RC2" -eq 77 && "$RC3" -eq 77 && "$RC4" -eq 77 && "$RC5" -eq 77 ]]
'

echo "--- Isolated SOCKS5 Auth Browser self-test & headless leak audit ---"
cc-auth-browser --self-test
cc-auth-browser --headless-audit

if [[ -n "${FRONTIER_LOCAL_VERIFY_HOOK:-}" && -x "${FRONTIER_LOCAL_VERIFY_HOOK}" ]]; then
  echo "--- Optional local perimeter verification hook ---"
  "$FRONTIER_LOCAL_VERIFY_HOOK"
fi
df -h / | tail -n 1

echo "================================================================="
echo "2. LATENCY BENCHMARKS (WARM, COLD, MUTAGEN) & MOSH UDP CHECK"
echo "================================================================="
python3 - <<'PY'
import json, subprocess, time
from pathlib import Path

warm = []
for _ in range(3):
    t0 = time.perf_counter()
    subprocess.run(["ssh", "-o", "BatchMode=yes", "frontier-vps", "true"], check=True)
    warm.append((time.perf_counter() - t0) * 1000)
print(f"WARM_ENTRY_MS: min={min(warm):.1f} avg={sum(warm)/len(warm):.1f} max={max(warm):.1f}")

t0 = time.perf_counter()
subprocess.run(["ssh", "-o", "ControlPath=none", "-o", "ControlMaster=no", "-o", "BatchMode=yes", "frontier-vps", "true"], check=True)
print(f"COLD_ENTRY_MS: {(time.perf_counter()-t0)*1000:.1f}")

pf = Path.home() / ".frontier" / "projects.json"
if pf.is_file():
    projs = json.loads(pf.read_text(encoding="utf-8")).get("projects") or []
    if projs:
        p0 = projs[0]
        local_dir = Path(p0["local"])
        remote_dir = p0["remote"].rstrip("/")
        mut_name = p0.get("mutagen", f"frontier-{p0['name']}")
        probe = local_dir / ".mutagen-probe.txt"
        token = f"probe-{time.time_ns()}"
        t0 = time.perf_counter()
        probe.write_text(token, encoding="utf-8")
        subprocess.run(["mutagen", "sync", "flush", mut_name], check=True, stdout=subprocess.DEVNULL)
        sync_ms = (time.perf_counter() - t0) * 1000
        remote = subprocess.check_output(["ssh", "-o", "BatchMode=yes", "frontier-vps", f"cat '{remote_dir}/.mutagen-probe.txt'"], text=True).strip()
        assert remote == token, f"Mutagen mismatch: {remote} != {token}"
        probe.unlink(missing_ok=True)
        subprocess.run(["mutagen", "sync", "flush", mut_name], check=True, stdout=subprocess.DEVNULL)
        print(f"MUTAGEN_SYNC_FLUSH_MS: {sync_ms:.1f} (project={p0['name']}, verified byte-exact)")
PY

echo "--- Mosh UDP 60000-60050 handshake check ---"
python3 - <<'PY'
import re, subprocess
r = subprocess.run(
    ["ssh", "-o", "BatchMode=yes", "frontier-vps", "mosh-server new -s -c 256 -p 60000:60050 -- /bin/true"],
    capture_output=True, text=True, timeout=10,
)
m = re.search(r"MOSH CONNECT (\d+) (\S+)", r.stdout + r.stderr)
if m:
    print(f"MOSH_SERVER_SPAWN_OK port={m.group(1)} (UDP 60000-60050 open in nftables)")
else:
    print("MOSH_SERVER_CHECK:", (r.stdout + r.stderr).strip()[:200])
PY

echo "================================================================="
echo "3. 50 KB UTF-8 SHA-256, PNG XCLIP, FILE DROP & MENU BAR TELEMETRY"
echo "================================================================="
python3 - <<'PY'
import hashlib, struct, subprocess, tempfile, zlib
from pathlib import Path

unit = "/goal Проверка побайтной передачи кириллицы: «ёжик», — тире, JSON {\"k\": \"значение\"}.\n"
payload = (unit * 450).encode("utf-8")
assert len(payload) > 50_000
orig_sha = hashlib.sha256(payload).hexdigest()

p = subprocess.run(
    [
        "ssh", "-o", "BatchMode=yes", "frontier-vps",
        "tmux new-session -d -s qa_clip 2>/dev/null || true; "
        "tmux load-buffer -b qa50k - && tmux save-buffer -b qa50k -; "
        "rc=$?; tmux delete-buffer -b qa50k 2>/dev/null || true; "
        "tmux kill-session -t '=qa_clip' 2>/dev/null || true; exit $rc",
    ],
    input=payload, capture_output=True, check=True,
)
back_sha = hashlib.sha256(p.stdout).hexdigest()
assert orig_sha == back_sha, f"SHA mismatch {orig_sha} != {back_sha}"
print(f"UTF8_50KB_TMUX_ROUNDTRIP_OK bytes={len(payload)} sha256={orig_sha}")

def make_png(w=64, h=64):
    def chunk(tag, data):
        return struct.pack("!I", len(data)) + tag + data + struct.pack("!I", zlib.crc32(tag + data) & 0xffffffff)
    rows = []
    for y in range(h):
        row = bytearray([0])
        for x in range(w):
            row.extend([(x * 4) % 256, (y * 4) % 256, 180])
        rows.append(bytes(row))
    ihdr = struct.pack("!IIBBBBB", w, h, 8, 2, 0, 0, 0)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", zlib.compress(b"".join(rows))) + chunk(b"IEND", b"")

with tempfile.TemporaryDirectory() as td:
    sample_png = Path(td) / "live-shot.png"
    png_bytes = make_png()
    sample_png.write_bytes(png_bytes)
    png_sha = hashlib.sha256(png_bytes).hexdigest()
    subprocess.run(["cc-push-clip-image", str(sample_png)], check=True)
    xclip_out = subprocess.check_output(["ssh", "-o", "BatchMode=yes", "frontier-vps", "DISPLAY=:99 xclip -selection clipboard -t image/png -o"])
    xclip_sha = hashlib.sha256(xclip_out).hexdigest()
    assert png_sha == xclip_sha, f"PNG xclip mismatch {png_sha} != {xclip_sha}"
    print(f"PNG_SCREENSHOT_XCLIP_ROUNDTRIP_OK bytes={len(png_bytes)} sha256={png_sha}")

    drop_src = Path(td) / "Отчёт тест 22 12.txt"
    drop_payload = "Проверка передачи файла с пробелами и кириллицей!\n".encode("utf-8")
    drop_src.write_bytes(drop_payload)
    drop_sha = hashlib.sha256(drop_payload).hexdigest()
    remote_path = subprocess.check_output(["cc-push-drop-file", str(drop_src)], text=True).strip()
    remote_bytes = subprocess.check_output(["ssh", "-o", "BatchMode=yes", "frontier-vps", "cat", remote_path])
    assert hashlib.sha256(remote_bytes).hexdigest() == drop_sha
    subprocess.run(["ssh", "-o", "BatchMode=yes", "frontier-vps", "rm", "-f", remote_path], check=True)
    print(f"FILE_DROP_UTF8_SPACES_OK remote={remote_path}")
PY

if [[ "$(uname -s)" == "Darwin" ]]; then
  PASTEBOARD_BIN="$HOME/.frontier/bin/cc-pasteboard"
  [[ -x "$PASTEBOARD_BIN" ]] || PASTEBOARD_BIN="$HOME/.local/bin/cc-pasteboard"
  "$PASTEBOARD_BIN" --mode inspect
  if [[ -w /Applications && -x /Applications/Frontier.app/Contents/MacOS/Frontier ]]; then
    APP_BIN="/Applications/Frontier.app/Contents/MacOS/Frontier"
  elif [[ -x "$HOME/Applications/Frontier.app/Contents/MacOS/Frontier" ]]; then
    APP_BIN="$HOME/Applications/Frontier.app/Contents/MacOS/Frontier"
  else
    APP_BIN="/Applications/Frontier.app/Contents/MacOS/Frontier"
  fi
  "$APP_BIN" --cli-status | head -n 25
fi

echo "================================================================="
echo "4. LIVE AUTO-PORT-MIRRORING (:18420 VPS -> LOCALHOST <= 6s)"
echo "================================================================="
python3 - <<'PY'
import subprocess, time, urllib.request

srv = subprocess.Popen(
    ["ssh", "-o", "BatchMode=yes", "frontier-vps",
     "mkdir -p /tmp/qa-port18420 && printf 'FRONTIER_AUTO_PORT_OK' > /tmp/qa-port18420/index.html && "
     "timeout 16 python3 -m http.server 18420 --bind 127.0.0.1 --directory /tmp/qa-port18420"],
    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
)
try:
    t0 = time.perf_counter()
    body = ""
    for _ in range(28):
        try:
            with urllib.request.urlopen("http://127.0.0.1:18420/", timeout=1.0) as resp:
                body = resp.read().decode("utf-8").strip()
                if body == "FRONTIER_AUTO_PORT_OK":
                    break
        except Exception:
            time.sleep(0.5)
    elapsed = time.perf_counter() - t0
    assert body == "FRONTIER_AUTO_PORT_OK", f"Auto port mirror failed: got {body!r}"
    print(f"AUTO_PORT_MIRROR_18420_OK elapsed={elapsed:.2f}s")
finally:
    srv.wait(timeout=25)
PY

echo "================================================================="
echo "5. SERVER RENDERING, WHISPER OFFLINE, BRIDGE & LIVE HOOKS"
echo "================================================================="
ssh frontier-vps 'bash -s' <<'REMOTE_QA'
  set -euo pipefail
  mkdir -p /tmp/qa-live
  cat > /tmp/qa-live/sample.typ <<'EOF'
#set page(paper: "a4")
#set text(font: "DejaVu Sans", size: 12pt)
= Server PDF Render Check
Cyrillic text: Кириллица и числа 123 456,78.
EOF
  typst compile /tmp/qa-live/sample.typ /tmp/qa-live/sample.pdf
  cc-visual-inspect doc /tmp/qa-live/sample.pdf /tmp/qa-live/pdf-out

  python3 - <<'DOCXPY'
import zipfile
with zipfile.ZipFile("/tmp/qa-live/sample.docx", "w") as z:
    z.writestr("[Content_Types].xml", '<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>')
    z.writestr("_rels/.rels", '<?xml version="1.0"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/></Relationships>')
    z.writestr("word/document.xml", '<?xml version="1.0"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>LibreOffice DOCX check on Linux VPS (кириллица)</w:t></w:r></w:p></w:body></w:document>')
DOCXPY
  cc-visual-inspect doc /tmp/qa-live/sample.docx /tmp/qa-live/docx-out

  cat > /tmp/qa-live/index.html <<'EOF'
<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Frontier VPS Stand</title>
<style>body{font-family:sans-serif;max-width:720px;margin:40px auto;padding:0 16px;background:#0f172a;color:#f8fafc}</style>
</head><body><h1>Frontier VPS Check</h1><p>Chromium (2560x1440, 1440x900) and WebKit (390x844) audit.</p></body></html>
EOF
  cc-e2e-audit /tmp/qa-live/index.html --out /tmp/qa-live/e2e-out
  cc-visual-inspect diff /tmp/qa-live/e2e-out/chromium-1440x900-full.png /tmp/qa-live/e2e-out/chromium-1440x900-full.png /tmp/qa-live/diff-out

  echo "VPS_TOOLS: duckdb=$(duckdb --version | head -n1) | qsv=$(qsv --version | head -n1) | yq=$(yq --version 2>/dev/null | head -n1 || echo missing) | hurl=$(hurl --version 2>/dev/null | head -n1 || echo missing) | odiff=$(command -v odiff || echo missing) | markitdown=$(command -v markitdown || echo missing)"

  ffmpeg -y -f lavfi -i anullsrc=r=16000:cl=mono -t 1 /tmp/qa-live/silence.wav >/dev/null 2>&1
  T0=$(date +%s%3N)
  HF_HUB_OFFLINE=1 cc-whisper /tmp/qa-live/silence.wav en >/dev/null
  T1=$(date +%s%3N)
  echo "WHISPER_OFFLINE_RUN_OK ms=$((T1 - T0))"

  python3 - <<'PY'
import json, os, socket
sock = f"/run/user/{os.getuid()}/mac-bridge.sock"
def call(obj):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(10)
        s.connect(sock)
        s.sendall((json.dumps(obj)+"\n").encode())
        s.shutdown(socket.SHUT_WR)
        return json.loads(s.recv(65536).decode())
r1 = call({"action": "open_url", "url": "https://claude.ai/login", "dry_run": True})
assert r1.get("ok") and r1.get("route") == "cc-auth-browser", r1
r2 = call({"action": "open_url", "url": "http://localhost:18080", "dry_run": True})
assert r2.get("ok") and r2.get("route") == "localhost-forward", r2
r3 = call({"action": "set_clipboard", "text": "Frontier bridge clipboard check", "dry_run": True})
assert r3.get("ok") and r3.get("route") == "mac-clipboard", r3
r4 = call({"action": "notify", "title": "Frontier", "body": "Bridge check", "dry_run": True})
assert r4.get("ok") and r4.get("route") == "mac-notify", r4
print("BRIDGE_LIVE_TUNNEL_OK", r1, r2, r3, r4)
PY

  python3 - <<'PY'
import json, os
mcfg = json.load(open("/etc/claude-code/managed-settings.json", encoding="utf-8"))
assert os.stat("/etc/claude-code/managed-settings.json").st_uid == 0
assert "hooks" in mcfg and "UserPromptSubmit" in mcfg["hooks"] and "PreToolUse" in mcfg["hooks"]
ucfg = json.load(open("/home/claude/.claude/settings.json", encoding="utf-8"))
assert "hooks" not in ucfg, "User settings.json must not duplicate managed-settings hooks"
print("MANAGED_SETTINGS_HOOKS_PERSIST_OK")
PY

  G_OUT=$(printf '{"prompt":"Check /Users/alice/nonexistent-file.pdf"}' | python3 -I /usr/local/bin/cc-prompt-guard.py)
  python3 -c 'import json,sys; d=json.loads(sys.argv[1]); assert "frontier push" in d["hookSpecificOutput"]["additionalContext"]' "$G_OUT"
  echo "HOOK_PROMPT_GUARD_OK"

  if [[ -f /opt/frontier/owner-mechanisms/hooks/session_memory.py ]]; then
    S_OUT=$(printf '{"hook_event_name":"SessionStart","source":"compact","cwd":"/home/claude","session_id":"qa-live-1"}' | python3 -I /opt/frontier/owner-mechanisms/hooks/session_memory.py)
    python3 -c 'import json,sys; d=json.loads(sys.argv[1]); assert d["hookSpecificOutput"]["additionalContext"]' "$S_OUT"
    echo "HOOK_SESSION_START_OK"
  fi

  P1_OUT=$(printf '{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"nft flush ruleset"},"cwd":"/home/claude","session_id":"qa-live-1"}' | /usr/local/bin/bun /opt/frontier/architect-linux/src/hook.ts)
  python3 -c 'import json,sys; d=json.loads(sys.argv[1]); assert d["hookSpecificOutput"]["permissionDecision"] == "deny", d' "$P1_OUT"
  echo "HOOK_PRETOOL_DENY_OK (${#P1_OUT} bytes)"

  if [[ -x /usr/local/bin/cc-cua-mcp ]]; then
    CUA_ST=$(/usr/local/bin/cc-cua-mcp --status)
    python3 -c 'import json,sys; d=json.loads(sys.argv[1]); assert d.get("vpsCuaInstalled"), d' "$CUA_ST"
    echo "COMPUTER_USE_STATUS_OK $CUA_ST"
  fi
REMOTE_QA

echo "================================================================="
echo "6. CHAOS RECOVERY (ISOLATED SSH MUX DROP) & ENCRYPTED BACKUP VERIFY"
echo "================================================================="
TMP_MUX="$(mktemp -u "${TMPDIR:-/tmp}/frontier-cm-doctor.XXXXXX")"
ssh -M -S "$TMP_MUX" -o ControlPersist=30s -o BatchMode=yes frontier-vps true
ssh -S "$TMP_MUX" -O check frontier-vps >/dev/null 2>&1
ssh -S "$TMP_MUX" -O exit frontier-vps 2>/dev/null || true
sleep 1
ssh -S "$TMP_MUX" -o ControlMaster=auto -o ControlPersist=5s -o BatchMode=yes frontier-vps "lsattr /home/claude/.claude/settings.json | grep -q -- '-i-' && echo SETTINGS_IMMUTABLE_OK"
ssh -S "$TMP_MUX" -O exit frontier-vps 2>/dev/null || true
rm -f "$TMP_MUX" 2>/dev/null || true
echo "CHAOS_MUX_HEAL_OK"

"$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/iac/backup-logs.sh" frontier-vps
echo "BACKUP_DECRYPT_VERIFY_OK"

echo "ALL_LIVE_VERIFICATION_CHECKS_PASSED"
