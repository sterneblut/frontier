#!/usr/bin/env python3
"""Client-side filtered Computer Use MCP bridge (`~/.frontier/cua-mcp.sock`, 0600).

Allows remote Claude Code on the Frontier Linux VPS (over SSH reverse Unix socket
`-R /run/user/<uid>/cua-mcp.sock:~/.frontier/cua-mcp.sock`) to use the client's local
`cua-driver` (`CuaDriver.app` on macOS / native `cua-driver` on Linux) in background mode
without exposing any TCP port and without any Anthropic traffic leaving the client machine.

In-flight MCP JSON-RPC guardrails enforced on the client before reaching `cua-driver mcp`:
  1. Hard-blocks targeting Anthropic apps (`Claude.app`, `com.anthropic.*`, `claude.ai`) so
     remote sessions cannot contact Anthropic from a second IP.
  2. Hard-blocks password managers and Keychain (`1Password`, `Bitwarden`, `KeePassXC`,
     `Keychain Access`, `com.apple.Passwords`).
  3. Blocks mutating local terminal apps (`Terminal`, `Ghostty`, `WezTerm`, `iTerm`) unless
     `FRONTIER_CUA_ALLOW_TERMINALS=1`.
  4. Enforces non-intrusive background posture (`delivery_mode != "foreground"`, no
     `bring_to_front`, no `kill_app`, no desktop-scope mutating input) unless
     `FRONTIER_CUA_ALLOW_FOREGROUND=1`.
  5. Instant kill-switch via `FRONTIER_CUA_ENABLED=0` (`frontier cua off`) in target.env.
"""
from __future__ import annotations

import json
import os
import re
import shlex
import shutil
import signal
import socket
import subprocess
import sys
import threading
from pathlib import Path

HOME = Path.home()
FRONTIER_DIR = HOME / ".frontier"
SOCK_PATH = Path(os.environ.get("FRONTIER_CUA_LOCAL_SOCK") or (FRONTIER_DIR / "cua-mcp.sock"))
TARGET_ENV_FILE = FRONTIER_DIR / "target.env"
MAX_LINE_BYTES = 32 * 1024 * 1024  # 32 MiB JSON-RPC frame cap (screenshots are base64 PNGs)

BLOCKED_ANTHROPIC_RE = re.compile(
    r"(com\.anthropic\.|claude\.app|claudefordesktop|claude\s+code\s+url\s+handler|(^|[^a-z0-9])claude(\.ai|\.com)?($|[^a-z0-9]))",
    re.I,
)
BLOCKED_SECRET_APP_RE = re.compile(
    r"(com\.1password|1password|com\.bitwarden|bitwarden|org\.keepassxc|keepassxc|keychainaccess|keychain\s+access|com\.apple\.passwords|dashlane|lastpass|enpass)",
    re.I,
)
BLOCKED_TERMINAL_RE = re.compile(
    r"(com\.apple\.terminal|com\.mitchellh\.ghostty|com\.github\.wez\.wezterm|com\.googlecode\.iterm2|(^|[^a-z0-9])(terminal|ghostty|wezterm|iterm2?|kitty|alacritty|warp)($|[^a-z0-9]))",
    re.I,
)

MUTATING_TOOLS = {
    "launch_app",
    "click",
    "double_click",
    "right_click",
    "drag",
    "scroll",
    "type_text",
    "press_key",
    "hotkey",
    "set_value",
    "invoke_menu",
    "set_window_frame",
    "clipboard_write",
    "browser_click",
    "browser_type",
    "browser_navigate",
    "browser_pointer",
    "browser_select",
    "browser_set_input_files",
    "browser_download",
    "browser_dialog",
    "run_steps",
    "run_script",
    "bring_to_front",
    "kill_app",
}

DESKTOP_INPUT_TOOLS = {
    "click",
    "double_click",
    "right_click",
    "drag",
    "scroll",
    "move_cursor",
    "type_text",
    "press_key",
    "hotkey",
}


def load_target_env(env_path: Path | None = None) -> dict[str, str]:
    path = env_path or TARGET_ENV_FILE
    out: dict[str, str] = {}
    if not path.is_file():
        return out
    try:
        for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
            s = line.strip()
            if "=" in s and not s.startswith("#"):
                k, raw_v = s.split("=", 1)
                raw_v = raw_v.strip()
                try:
                    toks = shlex.split(raw_v)
                    val = toks[0] if len(toks) == 1 else raw_v.strip("\"'")
                except ValueError:
                    val = raw_v.strip("\"'")
                out[k.strip()] = val
    except OSError:
        pass
    return out


def resolve_cua_driver_bin() -> str | None:
    explicit = (os.environ.get("CUA_DRIVER_PATH") or "").strip()
    if explicit and os.path.isfile(explicit) and os.access(explicit, os.X_OK):
        return explicit
    for cand in (
        str(HOME / ".local" / "bin" / "cua-driver"),
        "/opt/homebrew/bin/cua-driver",
        "/usr/local/bin/cua-driver",
        "/Applications/CuaDriver.app/Contents/MacOS/cua-driver",
    ):
        if os.path.isfile(cand) and os.access(cand, os.X_OK):
            return cand
    return shutil.which("cua-driver")


def cua_policy_flags(env_map: dict[str, str] | None = None) -> tuple[bool, bool, bool]:
    """Return (enabled, allow_foreground, allow_terminals)."""
    tenv = env_map if env_map is not None else load_target_env()
    raw_en = os.environ.get("FRONTIER_CUA_ENABLED", tenv.get("FRONTIER_CUA_ENABLED", "1")).strip().lower()
    enabled = raw_en not in ("0", "false", "off", "no")
    raw_fg = os.environ.get("FRONTIER_CUA_ALLOW_FOREGROUND", tenv.get("FRONTIER_CUA_ALLOW_FOREGROUND", "0")).strip().lower()
    allow_fg = raw_fg in ("1", "true", "on", "yes")
    raw_term = os.environ.get("FRONTIER_CUA_ALLOW_TERMINALS", tenv.get("FRONTIER_CUA_ALLOW_TERMINALS", "0")).strip().lower()
    allow_term = raw_term in ("1", "true", "on", "yes")
    return enabled, allow_fg, allow_term


def _iter_strings(obj: object) -> list[str]:
    found: list[str] = []
    if isinstance(obj, str):
        found.append(obj)
    elif isinstance(obj, dict):
        for v in obj.values():
            found.extend(_iter_strings(v))
    elif isinstance(obj, list):
        for item in obj:
            found.extend(_iter_strings(item))
    return found


def inspect_tool_call(
    tool_name: str,
    arguments: object,
    *,
    allow_foreground: bool = False,
    allow_terminals: bool = False,
) -> str | None:
    """Return a refusal reason string if the CUA tool call violates client safety policy, else None."""
    name = (tool_name or "").strip().lower()
    args = arguments if isinstance(arguments, dict) else {}

    if not allow_foreground and name in ("bring_to_front", "kill_app"):
        return f"Frontier CUA bridge blocked '{name}' to preserve non-intrusive background control."

    if name == "run_steps":
        steps = args.get("steps")
        if isinstance(steps, list):
            for step in steps:
                if not isinstance(step, dict):
                    continue
                sub_tool = str(step.get("tool") or step.get("name") or "")
                sub_args = step.get("args") if isinstance(step.get("args"), dict) else step.get("arguments")
                err = inspect_tool_call(
                    sub_tool,
                    sub_args,
                    allow_foreground=allow_foreground,
                    allow_terminals=allow_terminals,
                )
                if err:
                    return err

    if name == "run_script":
        script_txt = str(args.get("script") or "")
        if BLOCKED_ANTHROPIC_RE.search(script_txt):
            return "Frontier CUA bridge blocked script referencing local Anthropic/Claude app (single-IP hygiene)."
        if BLOCKED_SECRET_APP_RE.search(script_txt):
            return "Frontier CUA bridge blocked script referencing Keychain or password manager."
        if not allow_terminals and BLOCKED_TERMINAL_RE.search(script_txt):
            return "Frontier CUA bridge blocked script driving local terminal apps."
        if not allow_foreground and re.search(r"\b(bring_to_front|kill_app|foreground)\b", script_txt, re.I):
            return "Frontier CUA bridge blocked foreground/kill_app operation inside run_script."

    # Inspect target app identity & URLs in arguments
    identity_fields: list[str] = []
    for key in ("bundle_id", "app", "name", "app_name", "url", "urls", "target_app"):
        if key in args:
            identity_fields.extend(_iter_strings(args[key]))
    for val in identity_fields:
        if BLOCKED_ANTHROPIC_RE.search(val):
            return (
                "Frontier CUA bridge blocked targeting local Anthropic/Claude app or claude.ai "
                "(use cc-auth-browser for claude.ai to protect single-IPv4 hygiene)."
            )
        if BLOCKED_SECRET_APP_RE.search(val):
            return "Frontier CUA bridge blocked targeting Keychain or a password manager."
        if not allow_terminals and name in MUTATING_TOOLS and BLOCKED_TERMINAL_RE.search(val):
            return (
                "Frontier CUA bridge blocked driving local terminal apps from the remote server "
                "(set FRONTIER_CUA_ALLOW_TERMINALS=1 in ~/.frontier/target.env only if explicitly needed)."
            )

    # Check foreground delivery or desktop-wide mutating input
    if not allow_foreground:
        dm = str(args.get("delivery_mode") or "").strip().lower()
        if dm == "foreground":
            return (
                "Frontier CUA bridge enforces delivery_mode='background' so remote actions never steal "
                "your cursor or window focus. Use window-targeted background actions or agent_display."
            )
        target = args.get("target")
        target_kind = str(target.get("kind") or "").strip().lower() if isinstance(target, dict) else ""
        scope = str(args.get("scope") or "").strip().lower()
        if name in DESKTOP_INPUT_TOOLS and (target_kind == "desktop" or scope == "desktop"):
            return (
                "Frontier CUA bridge blocked desktop-scope input to prevent physical cursor hijack. "
                "Target an exact window {pid, window_id} or use agent_display."
            )

    return None


def inspect_jsonrpc_message(
    msg: dict,
    *,
    enabled: bool = True,
    allow_foreground: bool = False,
    allow_terminals: bool = False,
) -> dict | None:
    """Inspect a client->server JSON-RPC request. Returns a synthetic JSON-RPC response if blocked, else None."""
    method = str(msg.get("method") or "")
    req_id = msg.get("id")
    if method != "tools/call":
        return None
    if not enabled:
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "isError": True,
                "content": [
                    {
                        "type": "text",
                        "text": "Local client Computer Use bridge is paused (`frontier cua on` to resume).",
                    }
                ],
            },
        }
    params = msg.get("params") if isinstance(msg.get("params"), dict) else {}
    tool_name = str(params.get("name") or "")
    tool_args = params.get("arguments")
    refusal = inspect_tool_call(
        tool_name,
        tool_args,
        allow_foreground=allow_foreground,
        allow_terminals=allow_terminals,
    )
    if refusal is None:
        return None
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "result": {
            "isError": True,
            "content": [{"type": "text", "text": refusal}],
        },
    }


def _send_json_line(conn: socket.socket, obj: dict, lock: threading.Lock) -> None:
    raw = (json.dumps(obj, ensure_ascii=False) + "\n").encode("utf-8")
    with lock:
        conn.sendall(raw)


def handle_connection(conn: socket.socket) -> None:
    write_lock = threading.Lock()
    proc: subprocess.Popen[bytes] | None = None
    try:
        cua_bin = resolve_cua_driver_bin()
        enabled, _, _ = cua_policy_flags()
        if not cua_bin or not enabled:
            # Answer MCP handshake / tool calls gracefully with a clear error instead of raw EOF
            rfile = conn.makefile("rb")
            for raw_line in rfile:
                if len(raw_line) > MAX_LINE_BYTES:
                    break
                s = raw_line.strip()
                if not s:
                    continue
                try:
                    msg = json.loads(s.decode("utf-8", errors="replace"))
                except Exception:
                    continue
                if not isinstance(msg, dict) or "id" not in msg:
                    continue
                why = (
                    "cua-driver is not installed on the client machine"
                    if not cua_bin
                    else "Client Computer Use bridge is paused (run: frontier cua on)"
                )
                _send_json_line(
                    conn,
                    {"jsonrpc": "2.0", "id": msg.get("id"), "error": {"code": -32001, "message": why}},
                    write_lock,
                )
            return

        proc = subprocess.Popen(
            [cua_bin, "mcp"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
        )
        assert proc.stdin is not None and proc.stdout is not None

        def pump_stdout() -> None:
            try:
                while True:
                    line = proc.stdout.readline(MAX_LINE_BYTES)
                    if not line:
                        break
                    with write_lock:
                        conn.sendall(line)
            except OSError:
                pass
            finally:
                try:
                    conn.shutdown(socket.SHUT_WR)
                except OSError:
                    pass

        t_out = threading.Thread(target=pump_stdout, daemon=True)
        t_out.start()

        rfile = conn.makefile("rb")
        for raw_line in rfile:
            if len(raw_line) > MAX_LINE_BYTES:
                break
            stripped = raw_line.strip()
            if not stripped:
                continue
            blocked_resp: dict | None = None
            try:
                msg = json.loads(stripped.decode("utf-8"))
                if isinstance(msg, dict) and msg.get("method") == "tools/call":
                    en_now, fg_now, term_now = cua_policy_flags()
                    blocked_resp = inspect_jsonrpc_message(
                        msg,
                        enabled=en_now,
                        allow_foreground=fg_now,
                        allow_terminals=term_now,
                    )
            except Exception:
                blocked_resp = None

            if blocked_resp is not None:
                if blocked_resp.get("id") is not None:
                    _send_json_line(conn, blocked_resp, write_lock)
                continue

            try:
                proc.stdin.write(raw_line)
                proc.stdin.flush()
            except OSError:
                break

        try:
            proc.stdin.close()
        except OSError:
            pass
        t_out.join(timeout=3.0)
    except OSError:
        pass
    finally:
        if proc is not None and proc.poll() is None:
            try:
                proc.terminate()
                proc.wait(timeout=2.0)
            except Exception:
                try:
                    proc.kill()
                except OSError:
                    pass
        try:
            conn.close()
        except OSError:
            pass


def status_json() -> dict:
    cua_bin = resolve_cua_driver_bin()
    enabled, allow_fg, allow_term = cua_policy_flags()
    daemon_running = False
    if cua_bin:
        try:
            r = subprocess.run([cua_bin, "status"], capture_output=True, text=True, timeout=3)
            daemon_running = r.returncode == 0 and "running" in (r.stdout + r.stderr).lower()
        except Exception:
            daemon_running = False
    sock_live = False
    if SOCK_PATH.exists():
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
                s.settimeout(0.4)
                s.connect(str(SOCK_PATH))
                sock_live = True
        except OSError:
            sock_live = False
    return {
        "installed": bool(cua_bin),
        "binary": cua_bin or "",
        "daemonRunning": daemon_running,
        "bridgeEnabled": enabled,
        "socketPath": str(SOCK_PATH),
        "socketLive": sock_live,
        "foregroundAllowed": allow_fg,
        "terminalsAllowed": allow_term,
    }


def self_test() -> int:
    # Allowed background observation & window action
    assert inspect_tool_call("get_window_state", {"pid": 123, "window_id": 456}) is None
    assert inspect_tool_call("list_apps", {}) is None
    assert inspect_tool_call("click", {"pid": 123, "window_id": 456, "delivery_mode": "background"}) is None
    assert inspect_tool_call("launch_app", {"bundle_id": "com.microsoft.Excel"}) is None
    assert inspect_tool_call(
        "run_steps",
        {"steps": [{"tool": "click", "args": {"pid": 123, "window_id": 456, "element_token": "s1:2"}}]},
    ) is None

    # Blocked targets & posture violations
    assert inspect_tool_call("launch_app", {"bundle_id": "com.anthropic.claudefordesktop"}) is not None
    assert inspect_tool_call("browser_navigate", {"tab_id": 1, "url": "https://claude.ai/login"}) is not None
    assert inspect_tool_call("launch_app", {"bundle_id": "com.1password.1password"}) is not None
    assert inspect_tool_call("launch_app", {"bundle_id": "com.apple.keychainaccess"}) is not None
    assert inspect_tool_call("launch_app", {"bundle_id": "com.apple.Terminal"}) is not None
    assert inspect_tool_call("bring_to_front", {"pid": 123}) is not None
    assert inspect_tool_call("kill_app", {"pid": 123}) is not None
    assert inspect_tool_call("click", {"pid": 123, "delivery_mode": "foreground"}) is not None
    assert inspect_tool_call("click", {"target": {"kind": "desktop", "display_id": "primary"}, "x": 10, "y": 10}) is not None
    assert inspect_tool_call(
        "run_steps",
        {"steps": [{"tool": "click", "args": {"pid": 123, "delivery_mode": "foreground"}}]},
    ) is not None
    assert inspect_tool_call("run_script", {"script": 'cua.launch_app({bundle_id: "com.apple.Terminal"})'}) is not None

    # JSON-RPC wrapper check when paused
    blocked = inspect_jsonrpc_message(
        {"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "list_apps", "arguments": {}}},
        enabled=False,
    )
    assert blocked is not None and blocked["id"] == 7 and blocked["result"]["isError"] is True
    print("CUA_BRIDGE_SELF_TEST_OK")
    return 0


def serve() -> int:
    SOCK_PATH.parent.mkdir(parents=True, exist_ok=True)
    if SOCK_PATH.parent.resolve() == FRONTIER_DIR.resolve():
        os.chmod(SOCK_PATH.parent, 0o700)
    if SOCK_PATH.exists() or SOCK_PATH.is_symlink():
        SOCK_PATH.unlink()

    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    old_umask = os.umask(0o177)
    try:
        srv.bind(str(SOCK_PATH))
    finally:
        os.umask(old_umask)
    os.chmod(SOCK_PATH, 0o600)
    srv.listen(16)
    srv.settimeout(1.0)

    stop = False

    def _on_sig(_s: int, _f: object) -> None:
        nonlocal stop
        stop = True

    signal.signal(signal.SIGTERM, _on_sig)
    signal.signal(signal.SIGINT, _on_sig)

    print(f"cc-cua-bridge listening on {SOCK_PATH}", flush=True)
    try:
        while not stop:
            try:
                conn, _ = srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=handle_connection, args=(conn,), daemon=True).start()
    finally:
        srv.close()
        try:
            SOCK_PATH.unlink()
        except OSError:
            pass
    return 0


def main() -> int:
    if "--self-test" in sys.argv:
        return self_test()
    if "--status" in sys.argv:
        print(json.dumps(status_json(), ensure_ascii=False, indent=2))
        return 0
    return serve()


if __name__ == "__main__":
    sys.exit(main())
