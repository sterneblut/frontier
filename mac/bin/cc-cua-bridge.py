#!/usr/bin/env python3
"""Client-side filtered Computer Use MCP bridge (`~/.frontier/cua-mcp.sock`, 0600).

Allows remote Claude Code on the Frontier Linux VPS (over SSH reverse Unix socket
`-R /run/user/<uid>/cua-mcp.sock:~/.frontier/cua-mcp.sock`) to use the client's local
`cua-driver` (`CuaDriver.app` on macOS / native `cua-driver` on Linux) in background mode
without exposing any TCP port and without any Anthropic traffic leaving the client machine.

In-flight MCP JSON-RPC guardrails enforced on the client before reaching `cua-driver mcp`:
  1. Stateful PID / window_id / element_token / 0.86.0 selected-PID ownership verification
     backed by local OS process metadata (`ps` / `/proc/<pid>/exe` / `lsappinfo`) so integer
     PIDs or window IDs can never bypass app restrictions.
  2. Hard-blocks targeting Anthropic apps and all 6 Anthropic domains (`Claude.app`,
     `com.anthropic.*`, `claude.ai`, `claude.com`, `anthropic.com`, `clau.de`,
     `anthropic.io`, `claude.gg`) so remote sessions cannot contact Anthropic from a second IP.
  3. Hard-blocks password managers, Keychain, Frontier.app, CuaDriver.app, System Settings,
     Script Editor, Automator, and Shortcuts.
  4. Blocks reading or mutating local terminal apps (`Terminal`, `Ghostty`, `WezTerm`, `iTerm`,
     `Kitty`, `Alacritty`, `Warp`) unless `FRONTIER_CUA_ALLOW_TERMINALS=1`.
  5. Hard-blocks clipboard reading (`clipboard_read`), local file upload (`browser_set_input_files`),
     trajectory replay (`replay_trajectory`), arbitrary JS scripts (`run_script`, unless
     `FRONTIER_CUA_ALLOW_SCRIPTS=1`), full-desktop captures (`get_desktop_state`), existing browser
     profile attachment, and local file-output arguments (`screenshot_out_file`, etc.).
  6. Supports both legacy 63-tool (`0.73.x`, including all 3 `run_steps` shapes) and consolidated
     3-tool (`0.86.0+`: `apps`, `computer`, `browser`) MCP surfaces, with fail-closed JSON-RPC
     framing (bounded line reads, no batch arrays) and zero-spawn `frontier/status` probing.
  7. Instant kill-switch via `FRONTIER_CUA_ENABLED=0` (`frontier cua off`) in target.env.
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
import urllib.parse
from pathlib import Path
from typing import Callable, Iterator

HOME = Path.home()
FRONTIER_DIR = HOME / ".frontier"
SOCK_PATH = Path(os.environ.get("FRONTIER_CUA_LOCAL_SOCK") or (FRONTIER_DIR / "cua-mcp.sock"))
TARGET_ENV_FILE = FRONTIER_DIR / "target.env"
MAX_LINE_BYTES = 32 * 1024 * 1024  # 32 MiB JSON-RPC frame cap (screenshots are base64 PNGs)

BLOCKED_ANTHROPIC_DOMAIN_RE = re.compile(
    r"(com\.anthropic\.|claude\.app|claudefordesktop|claude\s+code\s+url\s+handler|"
    r"(^|[/\\])\.claude([/\\]|$)|\.credentials\.json|"
    r"(^|[^a-z0-9_.-])([a-z0-9-]+\.)*(claude\.ai|claude\.com|anthropic\.com|clau\.de|anthropic\.io|claude\.gg)\.*($|[^a-z0-9_-]))",
    re.I,
)
BLOCKED_ANTHROPIC_RE = re.compile(
    r"(com\.anthropic\.|claude\.app|claudefordesktop|claude\s+code\s+url\s+handler|"
    r"(^|[/\\])\.claude([/\\]|$)|\.credentials\.json|"
    r"(^|[^a-z0-9_.-])([a-z0-9-]+\.)*(claude\.ai|claude\.com|anthropic\.com|clau\.de|anthropic\.io|claude\.gg)\.*($|[^a-z0-9_-])|"
    r"(^|[^a-z0-9_.-])claude($|[^a-z0-9_.-]))",
    re.I,
)
BLOCKED_FILE_URI_RE = re.compile(r"(^|[^a-z0-9+.-])file:/", re.I)
BLOCKED_DANGEROUS_URI_RE = re.compile(
    r"(?:^|[\s\"'(=,])(?:(?:javascript|vbscript):[^\s\"']|data:(?:text/html|application/xhtml|image/svg))",
    re.I,
)
BLOCKED_CLI_PROFILE_FLAG_RE = re.compile(
    r"(^|[\s=])--(user-data-dir|profile-directory|load-extension|remote-debugging-port)(=|\s|$)",
    re.I,
)
BLOCKED_LOCAL_SECRET_PATH_RE = re.compile(
    r"((^|[/\\])\.(ssh|claude|architect|frontier|gnupg|aws|kube|netrc|npmrc|env)([/\\]|$)|"
    r"/library/keychains|/library/application\s+support/(google/chrome|claude|1password|bitwarden)|"
    r"/etc/(shadow|sudoers|architect-secrets|cc-hygiene|nftables|claude-code))",
    re.I,
)
BLOCKED_SECRET_APP_RE = re.compile(
    r"(com\.1password|com\.agilebits\.onepassword\w*|1password|onepassword\d*|com\.bitwarden|bitwarden|org\.keepassxc|keepassxc|"
    r"keychainaccess|keychain\s+access|(^|[^a-z0-9_.-])keychain($|[^a-z0-9_.-])|com\.apple\.passwords|passwords\.app|"
    r"(^|[^a-z0-9_.-])passwords($|[^a-z0-9_.-])|dashlane|lastpass|enpass|"
    r"com\.frontier\.menubar|frontier\.app|(^|[^a-z0-9_.-])frontier($|[^a-z0-9_.-])|"
    r"com\.trycua\.driver|cuadriver|cua-driver|"
    r"com\.apple\.systempreferences|system\s+settings|system\s+preferences|"
    r"com\.apple\.scripteditor2|script\s+editor|com\.apple\.automator|automator|"
    r"com\.apple\.shortcuts|shortcuts\.app)",
    re.I,
)
BLOCKED_TERMINAL_RE = re.compile(
    r"(com\.apple\.terminal|com\.mitchellh\.ghostty|com\.github\.wez\.wezterm|com\.googlecode\.iterm2|"
    r"com\.microsoft\.vscode|com\.todesktop\.230313mzl4w4u92|dev\.zed\.zed|com\.raycast\.macos|"
    r"com\.runningwithcrayons\.alfred|co\.zeit\.hyper|org\.tabby|com\.raphaelamorim\.rio|com\.google\.antigravity|"
    r"(^|[^a-z0-9_.-])(terminal|ghostty|wezterm|iterm2?|kitty|alacritty|warp|"
    r"vs\s*code|visual\s+studio\s+code|cursor|zed|raycast|alfred(?:\s*\d+)?|hyper|tabby|rio|antigravity)(\.app)?($|[^a-z0-9_.-]))",
    re.I,
)

ALWAYS_BLOCKED_TOOLS = {
    "clipboard_read",
    "replay_trajectory",
    "browser_set_input_files",
    "start_recording",
    "browser_download",
    "install_ffmpeg",
    "install_extension",
}

TRUSTED_WINDOW_ENUM_TOOLS = {
    "list_windows",
    "list_apps",
    "apps",
    "launch_app",
}

TRUSTED_SNAPSHOT_TOOLS = {
    "get_window_state",
    "get_accessibility_tree",
    "parse_visual_regions",
    "computer",
    "apps",
}

STRICT_TARGET_REQUIRED_TOOLS = {
    "click",
    "double_click",
    "right_click",
    "drag",
    "scroll",
    "move_cursor",
    "type_text",
    "press_key",
    "hotkey",
    "set_value",
    "invoke_menu",
    "set_window_frame",
    "get_window_state",
    "get_accessibility_tree",
    "zoom",
    "page",
}

MUTATING_TOOLS = {
    "apps",
    "computer",
    "browser",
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

WINDOW_TARGETED_TOOLS = MUTATING_TOOLS | {
    "get_window_state",
    "get_accessibility_tree",
    "zoom",
    "page",
    "move_cursor",
    "get_browser_state",
    "browser_prepare",
    "parse_visual_regions",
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

BLOCKED_OUTPUT_KEYS = {
    "screenshot_out_file",
    "debug_image_out",
    "output_path",
    "save_path",
    "output_dir",
    "destination_root",
    "download_dir",
    "trajectory_path",
}

APP_IDENTITY_KEYS = {
    "bundle_id",
    "app",
    "name",
    "app_name",
    "target_app",
    "launch",
    "additional_arguments",
    "url",
    "urls",
}

BLOCKED_CDP_PREFIXES = (
    "network.getallcookies",
    "network.getcookies",
    "network.setcookie",
    "network.getresponsebody",
    "network.getrequestpostdata",
    "network.loadnetworkresource",
    "storage.",
    "indexeddb.",
    "domstorage.",
    "dom.setfileinputfiles",
    "dom.getouterhtml",
    "domsnapshot.",
    "page.setdownloadbehavior",
    "page.addscripttoevaluate",
    "page.getresourcecontent",
    "page.setdocumentcontent",
    "page.getnavigationhistory",
    "page.navigatetohistoryentry",
    "browser.setdownloadbehavior",
    "filesystem.",
    "runtime.",
    "debugger.",
    "target.",
    "fetch.",
)

TEXT_ENTRY_TOOLS = {
    "type_text",
    "set_value",
    "clipboard_write",
    "browser_type",
}

ALLOWED_MCP_METHODS = {
    "initialize",
    "notifications/initialized",
    "ping",
    "tools/list",
    "tools/call",
    "resources/list",
    "prompts/list",
    "notifications/cancelled",
    "frontier/status",
}


def _canonical_rpc_id(req_id: object) -> tuple[str, int | str] | None:
    if isinstance(req_id, bool) or req_id is None:
        return None
    if isinstance(req_id, int):
        return ("int", req_id)
    if isinstance(req_id, str):
        return ("str", req_id)
    return None


def _normalized_uri_probe(val: str) -> str:
    unquoted = urllib.parse.unquote(val)
    return re.sub(r"[\x00-\x20]+", "", unquoted)


class CuaBridgeSession:
    """Thread-safe per-connection state mapping window IDs, snapshots, and 0.86.0 selected PIDs."""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.window_to_pid: dict[int, int] = {}
        self.snapshot_to_pid: dict[str, int] = {}
        self.allowed_browser_tabs: set[str] = set()
        self.inflight_client_ids: set[tuple[str, int | str]] = set()
        self.pending_requests: dict[tuple[str, int | str], tuple[str, int | None]] = {}
        self.selected_pid: int | None = None

    def add_browser_tab(self, tab_id: object) -> None:
        if isinstance(tab_id, bool) or tab_id is None:
            return
        if isinstance(tab_id, (int, str)):
            s = str(tab_id).strip()
            if s:
                with self.lock:
                    self.allowed_browser_tabs.add(s)

    def has_browser_tab(self, tab_id: object) -> bool:
        if isinstance(tab_id, bool) or tab_id is None:
            return False
        if isinstance(tab_id, (int, str)):
            s = str(tab_id).strip()
            if s:
                with self.lock:
                    return s in self.allowed_browser_tabs
        return False

    def set_window_pid(self, window_id: int, pid: int, *, overwrite: bool = True) -> None:
        if window_id > 0 and pid > 0:
            with self.lock:
                if overwrite or window_id not in self.window_to_pid:
                    self.window_to_pid[window_id] = pid

    def get_window_pid(self, window_id: int) -> int | None:
        with self.lock:
            return self.window_to_pid.get(window_id)

    def set_snapshot_pid(self, snap_id: str, pid: int) -> None:
        if snap_id and pid > 0:
            with self.lock:
                self.snapshot_to_pid[snap_id] = pid

    def get_snapshot_pid(self, snap_id: str) -> int | None:
        with self.lock:
            return self.snapshot_to_pid.get(snap_id)

    def set_selected_pid(self, pid: int | None) -> None:
        with self.lock:
            self.selected_pid = pid

    def get_selected_pid(self) -> int | None:
        with self.lock:
            return self.selected_pid

    def remember_request(self, req_id: object, tool_name: str, pid: int | None) -> bool:
        if req_id is None:
            return True
        key = _canonical_rpc_id(req_id)
        if key is None:
            return False
        with self.lock:
            if key in self.inflight_client_ids or len(self.inflight_client_ids) >= 512:
                return False
            self.inflight_client_ids.add(key)
            self.pending_requests[key] = (
                tool_name.strip().lower(),
                pid if (pid is not None and pid > 0) else None,
            )
            return True

    def pop_request(self, req_id: object) -> tuple[str, int | None] | None:
        key = _canonical_rpc_id(req_id)
        if key is None:
            return None
        with self.lock:
            self.inflight_client_ids.discard(key)
            return self.pending_requests.pop(key, None)

    def detach_for_driver(
        self, req_id: object
    ) -> tuple[tuple[str, int | str] | None, tuple[str, int | None] | None]:
        """Move a validated client request out of `pending_requests` while keeping its client ID in flight."""
        key = _canonical_rpc_id(req_id)
        if key is None:
            return None, None
        with self.lock:
            meta = self.pending_requests.pop(key, None)
            self.inflight_client_ids.add(key)
            return key, meta

    def release_client_key(self, key: tuple[str, int | str] | None) -> None:
        if key is None:
            return
        with self.lock:
            self.inflight_client_ids.discard(key)
            self.pending_requests.pop(key, None)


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


def cua_allow_scripts(env_map: dict[str, str] | None = None) -> bool:
    tenv = env_map if env_map is not None else load_target_env()
    raw = os.environ.get("FRONTIER_CUA_ALLOW_SCRIPTS", tenv.get("FRONTIER_CUA_ALLOW_SCRIPTS", "0")).strip().lower()
    return raw in ("1", "true", "on", "yes")


def default_pid_lookup(pid: int) -> str | None:
    """Resolve local OS process identity (comm, command line, exe, macOS bundle ID) without TCC."""
    if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 0:
        return None
    parts: list[str] = []
    try:
        r = subprocess.run(
            ["/bin/ps", "-p", str(pid), "-o", "comm=,command="],
            capture_output=True,
            text=True,
            timeout=1.0,
        )
        if r.returncode != 0 or not r.stdout.strip():
            return None
        parts.append(r.stdout.strip())
    except Exception:
        return None

    if sys.platform.startswith("linux"):
        try:
            exe = os.readlink(f"/proc/{pid}/exe")
            if exe:
                parts.append(exe)
        except OSError:
            pass
    elif sys.platform == "darwin" and os.path.isfile("/usr/bin/lsappinfo"):
        try:
            lr = subprocess.run(
                ["/usr/bin/lsappinfo", "info", "-only", "bundleid", "-app", f"pid:{pid}"],
                capture_output=True,
                text=True,
                timeout=0.8,
            )
            if lr.returncode == 0 and lr.stdout.strip():
                parts.append(lr.stdout.strip())
        except Exception:
            pass
    return " ".join(parts)


def classify_pid(
    pid: int,
    *,
    allow_terminals: bool = False,
    pid_lookup: Callable[[int], str | None] | None = None,
) -> str | None:
    """Return a refusal string if `pid` belongs to a blocked app or cannot be verified, else None."""
    if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 0:
        return "Frontier CUA bridge refused invalid target PID."
    lookup = pid_lookup or default_pid_lookup
    identity = lookup(pid)
    if not identity:
        return f"Frontier CUA bridge refused unverifiable or exited PID {pid}."
    if BLOCKED_ANTHROPIC_RE.search(identity):
        return "Frontier CUA bridge blocked targeting a restricted local application."
    if BLOCKED_SECRET_APP_RE.search(identity):
        return (
            "Frontier CUA bridge blocked targeting Keychain, password manager, Frontier, "
            "CuaDriver, or system automation app."
        )
    if not allow_terminals and BLOCKED_TERMINAL_RE.search(identity):
        return (
            "Frontier CUA bridge blocked reading or driving local terminal apps "
            "(set FRONTIER_CUA_ALLOW_TERMINALS=1 in ~/.frontier/target.env only if explicitly needed)."
        )
    return None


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


def _iter_dicts(obj: object) -> Iterator[dict]:
    if isinstance(obj, dict):
        yield obj
        for v in obj.values():
            yield from _iter_dicts(v)
    elif isinstance(obj, list):
        for item in obj:
            yield from _iter_dicts(item)


def _as_positive_int(val: object) -> int | None:
    if isinstance(val, int) and not isinstance(val, bool) and val > 0:
        return val
    return None


def _scan_response_object(
    obj: object,
    session: CuaBridgeSession,
    fallback_pid: int | None,
    *,
    allow_win_new: bool,
    allow_win_overwrite: bool,
    allow_snap: bool,
    allow_tabs: bool = False,
) -> None:
    """Extract window_id -> pid, snapshot_id -> pid, and isolated browser tab mappings from trusted responses."""
    if isinstance(obj, dict):
        if allow_tabs:
            for tk in ("tab_id", "created_tab_id", "new_tab_id", "active_tab_id"):
                if tk in obj:
                    session.add_browser_tab(obj.get(tk))
        pid = _as_positive_int(obj.get("pid")) or _as_positive_int(obj.get("owner_pid"))
        win_id = _as_positive_int(obj.get("window_id"))
        if win_id is None and pid is not None:
            win_id = _as_positive_int(obj.get("id"))
        eff_pid = pid or fallback_pid
        if allow_win_new and win_id is not None and eff_pid is not None:
            can_overwrite = allow_win_overwrite and pid is not None
            session.set_window_pid(win_id, eff_pid, overwrite=can_overwrite)

        if allow_win_new and pid is not None and isinstance(obj.get("windows"), list):
            for w in obj["windows"]:
                if isinstance(w, dict):
                    wid = _as_positive_int(w.get("window_id")) or _as_positive_int(w.get("id"))
                    if wid is not None:
                        session.set_window_pid(wid, pid, overwrite=allow_win_overwrite)

        if allow_snap and eff_pid is not None:
            snap_id = obj.get("snapshot_id")
            if isinstance(snap_id, str) and snap_id:
                session.set_snapshot_pid(snap_id, eff_pid)
            tok = obj.get("element_token") or obj.get("token")
            if isinstance(tok, str) and ":" in tok:
                prefix = tok.split(":", 1)[0].strip()
                if prefix:
                    session.set_snapshot_pid(prefix, eff_pid)

        for v in obj.values():
            _scan_response_object(
                v,
                session,
                pid or fallback_pid,
                allow_win_new=allow_win_new,
                allow_win_overwrite=allow_win_overwrite,
                allow_snap=allow_snap,
                allow_tabs=allow_tabs,
            )
    elif isinstance(obj, list):
        for item in obj:
            _scan_response_object(
                item,
                session,
                fallback_pid,
                allow_win_new=allow_win_new,
                allow_win_overwrite=allow_win_overwrite,
                allow_snap=allow_snap,
                allow_tabs=allow_tabs,
            )


def record_response_mappings_for_tool(
    resp_obj: dict,
    session: CuaBridgeSession,
    tool_name: str,
    req_pid: int | None,
) -> None:
    """Record window/snapshot/PID ownership strictly from a trusted driver metadata response."""
    allow_win_overwrite = tool_name in TRUSTED_WINDOW_ENUM_TOOLS
    allow_win_new = allow_win_overwrite or tool_name in ("get_window_state", "get_accessibility_tree")
    allow_snap = tool_name in TRUSTED_SNAPSHOT_TOOLS
    allow_tabs = tool_name in ("browser_prepare", "browser")
    if not allow_win_new and not allow_snap and not allow_tabs:
        return
    result = resp_obj.get("result")
    if result is None:
        return
    _scan_response_object(
        result,
        session,
        req_pid,
        allow_win_new=allow_win_new,
        allow_win_overwrite=allow_win_overwrite,
        allow_snap=allow_snap,
        allow_tabs=allow_tabs,
    )
    if isinstance(result, dict) and isinstance(result.get("content"), list):
        for block in result["content"]:
            if not isinstance(block, dict):
                continue
            txt = block.get("text")
            if not isinstance(txt, str) or not txt.strip():
                continue
            s = txt.strip()
            if s.startswith("{") or s.startswith("["):
                try:
                    parsed = json.loads(s)
                    _scan_response_object(
                        parsed,
                        session,
                        req_pid,
                        allow_win_new=allow_win_new,
                        allow_win_overwrite=allow_win_overwrite,
                        allow_snap=allow_snap,
                        allow_tabs=allow_tabs,
                    )
                except Exception:
                    pass
            elif allow_snap and req_pid is not None:
                for m in re.finditer(r"(?m)^\s*snapshot_id\s*[:=]\s*(s[0-9a-fA-F]+)\b", txt):
                    session.set_snapshot_pid(m.group(1), req_pid)


def record_response_mappings(resp_obj: dict, session: CuaBridgeSession) -> None:
    """Record window/snapshot/PID ownership strictly from trusted driver metadata responses."""
    req_info = session.pop_request(resp_obj.get("id"))
    if req_info is None:
        return
    tool_name, req_pid = req_info
    record_response_mappings_for_tool(resp_obj, session, tool_name, req_pid)


def _check_identity_string(val: str, *, allow_terminals: bool, check_terminals: bool) -> str | None:
    if BLOCKED_ANTHROPIC_RE.search(val):
        return "Frontier CUA bridge blocked targeting a restricted local application or authenticated web session."
    if BLOCKED_SECRET_APP_RE.search(val):
        return (
            "Frontier CUA bridge blocked targeting Keychain, password manager, Frontier, "
            "CuaDriver, or system automation app."
        )
    if check_terminals and not allow_terminals and BLOCKED_TERMINAL_RE.search(val):
        return (
            "Frontier CUA bridge blocked reading or driving local terminal apps "
            "(set FRONTIER_CUA_ALLOW_TERMINALS=1 in ~/.frontier/target.env only if explicitly needed)."
        )
    return None


def _check_nested_hazards(args: dict, *, allow_foreground: bool, allow_terminals: bool) -> str | None:
    for d in _iter_dicts(args):
        for k in BLOCKED_OUTPUT_KEYS:
            if k in d and d[k]:
                return f"Frontier CUA bridge blocked local file output parameter '{k}'."
        if not allow_foreground and d.get("foreground_fallback") is True:
            return "Frontier CUA bridge blocked foreground_fallback=true to preserve background control."
        dm = str(d.get("delivery_mode") or "").strip().lower()
        if not allow_foreground and dm == "foreground":
            return (
                "Frontier CUA bridge enforces delivery_mode='background' so remote actions never steal "
                "your cursor or window focus. Use window-targeted background actions or agent_display."
            )
        if not allow_foreground and str(d.get("scope") or "").strip().lower() == "desktop":
            return "Frontier CUA bridge blocked scope='desktop' to preserve background window isolation."
        tgt_d = d.get("target")
        if not allow_foreground and isinstance(tgt_d, dict) and str(tgt_d.get("kind") or "").strip().lower() == "desktop":
            return "Frontier CUA bridge blocked target.kind='desktop' to preserve background window isolation."
        if "user_data_dir" in d and d["user_data_dir"]:
            return "Frontier CUA bridge blocked attaching to a local browser user_data_dir."
        strat = d.get("strategy")
        if isinstance(strat, dict) and str(strat.get("kind") or "").strip().lower() == "existing_profile":
            return "Frontier CUA bridge blocked browser_prepare with strategy.kind='existing_profile'."
        for cdp_k in ("cdp", "cdp_method"):
            if cdp_k in d and isinstance(d[cdp_k], str):
                cdp_m = d[cdp_k].strip().lower()
                if any(cdp_m.startswith(pref) for pref in BLOCKED_CDP_PREFIXES):
                    return f"Frontier CUA bridge blocked sensitive CDP method '{d[cdp_k]}'."
        for sub_key in ("wait_for", "expect", "observe"):
            sub = d.get(sub_key)
            if isinstance(sub, dict):
                for ik in APP_IDENTITY_KEYS:
                    if ik in sub:
                        for sv in _iter_strings(sub[ik]):
                            err = _check_identity_string(sv, allow_terminals=allow_terminals, check_terminals=True)
                            if err:
                                return err
    return None


def _resolve_and_check_target_ownership(
    tool_name: str,
    args: dict,
    *,
    allow_foreground: bool = False,
    allow_terminals: bool,
    session: CuaBridgeSession | None,
    pid_lookup: Callable[[int], str | None] | None,
) -> tuple[str | None, int | None]:
    """Verify ALL present pid / select / window_id / window / element_token specifiers independently."""
    resolved_pid: int | None = None

    def _bind_pid(candidate: int, label: str) -> str | None:
        nonlocal resolved_pid
        err = classify_pid(candidate, allow_terminals=allow_terminals, pid_lookup=pid_lookup)
        if err:
            return err
        if resolved_pid is not None and candidate != resolved_pid:
            return (
                f"Frontier CUA bridge refused mismatched target ownership ({label} PID {candidate} != {resolved_pid})."
            )
        resolved_pid = candidate
        return None

    for key in ("pid", "owner_pid", "select"):
        if key in args and args[key] is not None:
            pid_val = _as_positive_int(args[key])
            if pid_val is None:
                return f"Frontier CUA bridge refused invalid integer '{key}'.", None
            err = _bind_pid(pid_val, key)
            if err:
                return err, None

    # Always validate window_id and window strictly as verified integer IDs in background mode
    for wkey in ("window_id", "window"):
        if wkey in args and args[wkey] is not None:
            raw_w = args[wkey]
            if wkey == "window" and isinstance(raw_w, str):
                if not allow_foreground:
                    return (
                        "Frontier CUA bridge refused string 'window' title targeting in background mode; "
                        "pass integer window_id or pid from list_windows/apps so window ownership is verified."
                    ), None
                continue
            win_val = _as_positive_int(raw_w)
            if win_val is None:
                return f"Frontier CUA bridge refused invalid integer '{wkey}'.", None
            mapped = session.get_window_pid(win_val) if session is not None else None
            if mapped is None:
                return (
                    f"Frontier CUA bridge refused unverified {wkey}={win_val}. "
                    "Call list_windows/apps first so client app guardrails can verify window ownership."
                ), None
            err = _bind_pid(mapped, f"{wkey}={win_val}")
            if err:
                return err, None

    # Always validate element_token (`s1:4`, `s0000002a:11`) even when pid or window_id is also passed
    tok = args.get("element_token")
    if isinstance(tok, str) and tok.strip():
        prefix = tok.split(":", 1)[0].strip() if ":" in tok else ""
        mapped = session.get_snapshot_pid(prefix) if (session is not None and prefix) else None
        if mapped is None:
            return (
                "Frontier CUA bridge refused unverified element_token without a tracked snapshot PID. "
                "Call get_window_state/get_accessibility_tree with an allowed pid first."
            ), None
        err = _bind_pid(mapped, f"element_token={prefix}")
        if err:
            return err, None

    # Check nested target dict (`target: {pid, window_id, element_token, ...}`)
    target = args.get("target")
    if isinstance(target, dict):
        t_err, t_pid = _resolve_and_check_target_ownership(
            tool_name,
            target,
            allow_foreground=allow_foreground,
            allow_terminals=allow_terminals,
            session=session,
            pid_lookup=pid_lookup,
        )
        if t_err:
            return t_err, None
        if t_pid is not None:
            err = _bind_pid(t_pid, "target")
            if err:
                return err, None

    return None, resolved_pid


def _has_explicit_app_target(args: dict) -> bool:
    for k in ("bundle_id", "app", "app_name", "target_app"):
        v = args.get(k)
        if isinstance(v, str) and v.strip():
            return True
    t = args.get("target")
    if isinstance(t, dict) and _has_explicit_app_target(t):
        return True
    return False


def _iter_non_prose_strings(
    obj: object,
    *,
    current_tool: str = "",
    allow_step_override: bool = False,
) -> Iterator[str]:
    if isinstance(obj, str):
        yield obj
    elif isinstance(obj, dict):
        eff_tool = current_tool
        if allow_step_override:
            raw_t = obj.get("tool") or obj.get("name")
            if isinstance(raw_t, str) and raw_t.strip():
                eff_tool = raw_t.strip().lower()
        for k, v in obj.items():
            kl = str(k).strip().lower()
            if eff_tool in TEXT_ENTRY_TOOLS and kl in ("text", "value"):
                continue
            if allow_step_override and kl in TEXT_ENTRY_TOOLS and isinstance(v, dict):
                yield from _iter_non_prose_strings(v, current_tool=kl, allow_step_override=False)
            elif allow_step_override and kl in ("args", "arguments") and isinstance(v, dict):
                yield from _iter_non_prose_strings(v, current_tool=eff_tool, allow_step_override=False)
            else:
                yield from _iter_non_prose_strings(
                    v,
                    current_tool=eff_tool if eff_tool in TEXT_ENTRY_TOOLS else "",
                    allow_step_override=allow_step_override,
                )
    elif isinstance(obj, list):
        for item in obj:
            yield from _iter_non_prose_strings(
                item,
                current_tool=current_tool,
                allow_step_override=allow_step_override,
            )


def _has_unverified_override_key(d: dict) -> bool:
    if _has_explicit_app_target(d):
        return True
    if isinstance(d.get("window"), str) and d["window"].strip():
        return True
    t = d.get("target")
    if isinstance(t, dict) and _has_unverified_override_key(t):
        return True
    return False


def _extract_target_defaults(d: dict) -> dict:
    out: dict = {}
    for k in ("pid", "owner_pid", "window_id", "element_token"):
        if k in d and d[k] is not None:
            out[k] = d[k]
    if "window" in d and d["window"] is not None and not isinstance(d["window"], str):
        out["window"] = d["window"]
    t = d.get("target")
    if isinstance(t, dict):
        t_clean = _extract_target_defaults(t)
        if t_clean:
            out["target"] = t_clean
    return out


def _has_verified_target_key(d: dict) -> bool:
    for k in ("pid", "owner_pid", "select", "window_id", "element_token"):
        if k in d and d[k] is not None:
            return True
    if "window" in d and d["window"] is not None and not isinstance(d["window"], str):
        return True
    t = d.get("target")
    if isinstance(t, dict) and _has_verified_target_key(t):
        return True
    return False


def _merge_inherited_target(child: dict, inherited: dict) -> dict:
    if not inherited or _has_verified_target_key(child) or _has_unverified_override_key(child):
        return child
    merged = dict(inherited)
    merged.update(child)
    return merged


def _validate_check_block(
    block_name: str,
    raw_sub: object,
    inherited: dict,
    *,
    allow_foreground: bool,
    allow_terminals: bool,
    allow_scripts: bool,
    session: CuaBridgeSession | None,
    pid_lookup: Callable[[int], str | None] | None,
) -> str | None:
    if raw_sub is None:
        return None
    if block_name == "observe":
        if not isinstance(raw_sub, dict):
            return None
        merged_obs = _merge_inherited_target(raw_sub, inherited)
        return inspect_tool_call(
            "get_window_state",
            merged_obs,
            allow_foreground=allow_foreground,
            allow_terminals=allow_terminals,
            allow_scripts=allow_scripts,
            session=session,
            pid_lookup=pid_lookup,
        )
    items = [raw_sub] if isinstance(raw_sub, dict) else (raw_sub if isinstance(raw_sub, list) else [])
    for item in items:
        if not isinstance(item, dict):
            continue
        merged = _merge_inherited_target(item, inherited)
        h_err = _check_nested_hazards(merged, allow_foreground=allow_foreground, allow_terminals=allow_terminals)
        if h_err:
            return h_err
        for d in _iter_dicts(merged):
            for key in APP_IDENTITY_KEYS:
                if key in d:
                    for val in _iter_strings(d[key]):
                        err = _check_identity_string(val, allow_terminals=allow_terminals, check_terminals=True)
                        if err:
                            return err
            if isinstance(d.get("window"), str):
                err = _check_identity_string(d["window"], allow_terminals=allow_terminals, check_terminals=True)
                if err:
                    return err
        item_err, item_pid = _resolve_and_check_target_ownership(
            block_name,
            merged,
            allow_foreground=allow_foreground,
            allow_terminals=allow_terminals,
            session=session,
            pid_lookup=pid_lookup,
        )
        if item_err:
            return item_err
        if not allow_foreground and _has_unverified_override_key(merged):
            return (
                f"Frontier CUA bridge refused unverified app/window override inside '{block_name}'. "
                "Specify an allowed pid or integer window_id."
            )
        if not allow_foreground and item_pid is None:
            return (
                f"Frontier CUA bridge blocked untargeted '{block_name}' check. "
                "Specify an allowed pid or mapped window_id."
            )
    return None


def inspect_tool_call(
    tool_name: str,
    arguments: object,
    *,
    allow_foreground: bool = False,
    allow_terminals: bool = False,
    allow_scripts: bool = False,
    session: CuaBridgeSession | None = None,
    pid_lookup: Callable[[int], str | None] | None = None,
) -> str | None:
    """Return a refusal reason string if the CUA tool call violates client safety policy, else None."""
    name = (tool_name or "").strip().lower()
    args = arguments if isinstance(arguments, dict) else {}

    if name in ALWAYS_BLOCKED_TOOLS:
        return f"Frontier CUA bridge hard-blocked '{name}' to protect local clipboard, files, and client runtime."

    if name == "run_script":
        if not allow_scripts:
            return (
                "Frontier CUA bridge hard-blocked 'run_script' by default "
                "(set FRONTIER_CUA_ALLOW_SCRIPTS=1 in ~/.frontier/target.env only if explicitly needed)."
            )
        script_txt = str(args.get("script") or "")
        if BLOCKED_ANTHROPIC_RE.search(script_txt):
            return "Frontier CUA bridge blocked script referencing a restricted local application."
        if BLOCKED_SECRET_APP_RE.search(script_txt):
            return "Frontier CUA bridge blocked script referencing Keychain, password manager, or system app."
        if not allow_terminals and BLOCKED_TERMINAL_RE.search(script_txt):
            return "Frontier CUA bridge blocked script driving local terminal apps."
        if not allow_foreground and re.search(r"\b(bring_to_front|kill_app|foreground)\b", script_txt, re.I):
            return "Frontier CUA bridge blocked foreground/kill_app operation inside run_script."

    if not allow_foreground and name in ("bring_to_front", "kill_app", "get_desktop_state"):
        return f"Frontier CUA bridge blocked '{name}' to preserve non-intrusive background control."

    if not allow_foreground and name == "parse_visual_regions":
        if "pid" not in args and "window_id" not in args:
            return "Frontier CUA bridge blocked desktop-wide parse_visual_regions (specify an allowed pid/window_id)."

    # Check nested keys (output files, foreground_fallback, delivery_mode, existing_profile, wait_for/expect/observe)
    nested_err = _check_nested_hazards(args, allow_foreground=allow_foreground, allow_terminals=allow_terminals)
    if nested_err:
        return nested_err

    # Check all strings across arguments against Anthropic domains/bundles, file:/ & CLI profile flags;
    # check javascript:/vbscript:/data:text/html URIs on non-prose fields so typing prose like
    # "Book: JavaScript: The Good Parts" in type_text/browser_type/set_value/run_steps never false-positives
    for s_val in _iter_strings(args):
        norm_uri = _normalized_uri_probe(s_val)
        if BLOCKED_ANTHROPIC_DOMAIN_RE.search(s_val) or BLOCKED_ANTHROPIC_DOMAIN_RE.search(norm_uri):
            return "Frontier CUA bridge blocked targeting a restricted local application or authenticated web session."
        if BLOCKED_FILE_URI_RE.search(s_val) or BLOCKED_FILE_URI_RE.search(norm_uri):
            return "Frontier CUA bridge blocked file:/ URI access."
        if BLOCKED_CLI_PROFILE_FLAG_RE.search(s_val):
            return "Frontier CUA bridge blocked attaching to local browser profile/extension via CLI flag."
    for s_val in _iter_non_prose_strings(args, current_tool=name, allow_step_override=(name == "run_steps")):
        norm_uri = _normalized_uri_probe(s_val)
        if BLOCKED_DANGEROUS_URI_RE.search(s_val) or BLOCKED_DANGEROUS_URI_RE.search(norm_uri):
            return "Frontier CUA bridge blocked javascript:/vbscript:/data:text/html URI execution."

    # Check app identity fields, string window titles, and local secret paths across all nested dicts
    check_term = name in WINDOW_TARGETED_TOOLS
    for d in _iter_dicts(args):
        for key in APP_IDENTITY_KEYS:
            if key in d:
                for val in _iter_strings(d[key]):
                    err = _check_identity_string(val, allow_terminals=allow_terminals, check_terminals=check_term)
                    if err:
                        return err
                    if BLOCKED_LOCAL_SECRET_PATH_RE.search(val):
                        return "Frontier CUA bridge blocked access to local secret path."
                    if name in ("launch_app", "apps") and key in ("url", "urls"):
                        sv = val.strip()
                        if (sv.startswith("/") or sv.startswith("~")) and not sv.rstrip("/").lower().endswith(".app"):
                            return "Frontier CUA bridge blocked opening local file paths via launch_app/apps."
        if isinstance(d.get("window"), str):
            err = _check_identity_string(d["window"], allow_terminals=allow_terminals, check_terminals=True)
            if err:
                return err

    # Check PID / window_id / element_token ownership
    own_err, resolved_pid = _resolve_and_check_target_ownership(
        name,
        args,
        allow_foreground=allow_foreground,
        allow_terminals=allow_terminals,
        session=session,
        pid_lookup=pid_lookup,
    )
    if own_err:
        return own_err

    # Validate non-run_steps top-level observe / wait_for / expect against args defaults
    if name != "run_steps":
        top_def = _extract_target_defaults(args)
        for sub_key in ("observe", "wait_for", "expect"):
            if sub_key in args:
                sub_err = _validate_check_block(
                    sub_key,
                    args.get(sub_key),
                    top_def,
                    allow_foreground=allow_foreground,
                    allow_terminals=allow_terminals,
                    allow_scripts=allow_scripts,
                    session=session,
                    pid_lookup=pid_lookup,
                )
                if sub_err:
                    return sub_err

    # Refuse untargeted legacy window/input calls so they cannot hit whichever app is currently focused
    if not allow_foreground and name in STRICT_TARGET_REQUIRED_TOOLS:
        app_ok = name == "invoke_menu" and _has_explicit_app_target(args)
        if name != "invoke_menu" and (_has_explicit_app_target(args) or (isinstance(args.get("target"), dict) and _has_explicit_app_target(args["target"]))):
            return (
                f"Frontier CUA bridge refused ambiguous app-name selector on '{name}'. "
                "Target strictly by verified pid, integer window_id, or tracked element_token."
            )
        if resolved_pid is None and not app_ok:
            return (
                f"Frontier CUA bridge blocked untargeted '{name}'. "
                "Specify an allowed pid, mapped window_id, or tracked element_token to prevent hitting an unverified window."
            )

    # Consolidated 0.86.0+ `apps` tool: {launch, select, focus}
    if name == "apps":
        if not allow_foreground and args.get("focus") is True:
            return "Frontier CUA bridge blocked apps(focus=true) to prevent foreground window hijack."
        if session is not None:
            if "select" in args and resolved_pid is not None:
                session.set_selected_pid(resolved_pid)
            elif "launch" in args:
                session.set_selected_pid(None)

    # Consolidated 0.86.0+ `computer` tool: operates on selected PID or mapped window
    if name == "computer":
        eff_pid = resolved_pid or (session.get_selected_pid() if session is not None else None)
        if eff_pid is None:
            return (
                "Frontier CUA bridge requires selecting an allowed app via apps(select=<pid>) "
                "before invoking computer."
            )
        err = classify_pid(eff_pid, allow_terminals=allow_terminals, pid_lookup=pid_lookup)
        if err:
            return err
        actions = args.get("actions")
        if isinstance(actions, list):
            for act in actions:
                for s_val in _iter_strings(act):
                    if BLOCKED_FILE_URI_RE.search(s_val):
                        return "Frontier CUA bridge blocked file:/ URI inside computer actions."

    # Consolidated 0.86.0+ `browser` tool: {app, pid, steps: [{cdp, params} | {eval} | {tab}]}
    if name == "browser":
        steps = args.get("steps")
        if isinstance(steps, list):
            for step in steps:
                if not isinstance(step, dict):
                    continue
                if "tab" in step:
                    tab_spec = step.get("tab")
                    if isinstance(tab_spec, str) and tab_spec.strip().lower() in ("new", "create", "list"):
                        pass
                    elif isinstance(tab_spec, dict) and str(tab_spec.get("action") or "").strip().lower() in ("new", "create", "list"):
                        pass
                    else:
                        tab_target: object = tab_spec
                        if isinstance(tab_spec, dict):
                            tab_target = (
                                tab_spec.get("id")
                                if "id" in tab_spec
                                else tab_spec.get("tab_id")
                                if "tab_id" in tab_spec
                                else tab_spec.get("index")
                                if "index" in tab_spec
                                else tab_spec.get("select")
                            )
                        if session is None or not session.has_browser_tab(tab_target):
                            return (
                                "Frontier CUA bridge refused switching to an unverified pre-existing browser tab; "
                                "create an isolated tab in this session first."
                            )
                if "eval" in step:
                    if not allow_scripts:
                        return (
                            "Frontier CUA bridge blocked browser eval by default "
                            "(set FRONTIER_CUA_ALLOW_SCRIPTS=1 in ~/.frontier/target.env only if explicitly needed)."
                        )
                    ev = str(step.get("eval") or "")
                    if BLOCKED_FILE_URI_RE.search(ev):
                        return "Frontier CUA bridge blocked file:/ access inside browser eval."
                    if BLOCKED_ANTHROPIC_RE.search(ev) or BLOCKED_SECRET_APP_RE.search(ev):
                        return "Frontier CUA bridge blocked sensitive target inside browser eval."
                if "cdp" in step:
                    cdp_method = str(step.get("cdp") or "").strip().lower()
                    if any(cdp_method.startswith(pref) for pref in BLOCKED_CDP_PREFIXES):
                        return f"Frontier CUA bridge blocked sensitive CDP method '{step.get('cdp')}'."
                    for s_val in _iter_strings(step.get("params")):
                        if BLOCKED_FILE_URI_RE.search(s_val):
                            return "Frontier CUA bridge blocked file:/ URI inside browser CDP params."
                        low_s = s_val.lower()
                        unesc_s = re.sub(
                            r"\\u([0-9a-fA-F]{4})",
                            lambda m: chr(int(m.group(1), 16)),
                            s_val,
                        ).lower()
                        if any(pref in low_s or pref in unesc_s for pref in BLOCKED_CDP_PREFIXES):
                            return "Frontier CUA bridge blocked tunneled sensitive CDP method inside browser CDP params."

    # Legacy `run_steps`: normalize all 3 step shapes + top-level/last-step target inheritance + per-step checks
    if name == "run_steps":
        if not allow_foreground and _has_explicit_app_target(args):
            return (
                "Frontier CUA bridge refused top-level app-name selector on 'run_steps'. "
                "Target strictly by verified pid or integer window_id."
            )
        top_defaults = _extract_target_defaults(args)
        for sub_key in ("wait_for", "expect"):
            if sub_key in args:
                sub_err = _validate_check_block(
                    sub_key,
                    args.get(sub_key),
                    top_defaults,
                    allow_foreground=allow_foreground,
                    allow_terminals=allow_terminals,
                    allow_scripts=allow_scripts,
                    session=session,
                    pid_lookup=pid_lookup,
                )
                if sub_err:
                    return sub_err

        last_step_defaults = dict(top_defaults)
        app_allowed_subtools = {"invoke_menu", "launch_app", "apps", "browser", "browser_prepare", "get_browser_state"}
        steps = args.get("steps")
        if isinstance(steps, list):
            for step in steps:
                if not isinstance(step, dict):
                    continue
                step_err = _check_nested_hazards(step, allow_foreground=allow_foreground, allow_terminals=allow_terminals)
                if step_err:
                    return step_err
                # Validate step-level target keys directly BEFORE merging (blocks step-level string `window` & blocked `pid`)
                step_own_err, step_direct_pid = _resolve_and_check_target_ownership(
                    "run_steps",
                    step,
                    allow_foreground=allow_foreground,
                    allow_terminals=allow_terminals,
                    session=session,
                    pid_lookup=pid_lookup,
                )
                if step_own_err:
                    return step_own_err
                step_has_app = _has_explicit_app_target(step)
                step_eff_defaults = _merge_inherited_target(_extract_target_defaults(step), top_defaults)
                if "tool" in step or "name" in step:
                    sub_tool = str(step.get("tool") or step.get("name") or "")
                    if not allow_foreground and step_has_app and sub_tool.strip().lower() not in app_allowed_subtools:
                        return (
                            f"Frontier CUA bridge refused step-level app-name override on '{sub_tool}'. "
                            "Target strictly by verified pid, integer window_id, or tracked element_token."
                        )
                    if isinstance(step.get("args"), dict):
                        raw_sub_args = dict(step["args"])
                    elif isinstance(step.get("arguments"), dict):
                        raw_sub_args = dict(step["arguments"])
                    else:
                        raw_sub_args = {
                            k: v
                            for k, v in step.items()
                            if k not in ("tool", "name", "wait_for", "expect", "observe", "timeout_ms", "continue_on_error")
                        }
                    if step_has_app:
                        for ak in ("bundle_id", "app", "app_name", "target_app"):
                            if ak in step and ak not in raw_sub_args:
                                raw_sub_args[ak] = step[ak]
                    if step_direct_pid is not None and _has_verified_target_key(raw_sub_args):
                        _, sub_pid = _resolve_and_check_target_ownership(
                            sub_tool,
                            raw_sub_args,
                            allow_foreground=allow_foreground,
                            allow_terminals=allow_terminals,
                            session=session,
                            pid_lookup=pid_lookup,
                        )
                        if sub_pid is not None and sub_pid != step_direct_pid:
                            return (
                                f"Frontier CUA bridge refused mismatched step PID ({step_direct_pid}) vs action PID ({sub_pid})."
                            )
                    merged_sub = _merge_inherited_target(raw_sub_args, step_eff_defaults)
                    err = inspect_tool_call(
                        sub_tool,
                        merged_sub,
                        allow_foreground=allow_foreground,
                        allow_terminals=allow_terminals,
                        allow_scripts=allow_scripts,
                        session=session,
                        pid_lookup=pid_lookup,
                    )
                    if err:
                        return err
                    step_eff_defaults = _merge_inherited_target(_extract_target_defaults(merged_sub), step_eff_defaults)
                else:
                    sub_keys = [
                        k for k in step
                        if k not in ("wait_for", "expect", "observe", "timeout_ms", "continue_on_error", "pid", "owner_pid", "window_id", "window", "element_token", "target", "app", "bundle_id", "app_name", "target_app")
                    ]
                    if not allow_foreground and step_has_app and (not sub_keys or any(sk.strip().lower() not in app_allowed_subtools for sk in sub_keys)):
                        return (
                            "Frontier CUA bridge refused step-level app-name override inside 'run_steps'. "
                            "Target strictly by verified pid, integer window_id, or tracked element_token."
                        )
                    for k in sub_keys:
                        v = step[k]
                        raw_sub_args = dict(v) if isinstance(v, dict) else {}
                        if step_has_app:
                            for ak in ("bundle_id", "app", "app_name", "target_app"):
                                if ak in step and ak not in raw_sub_args:
                                    raw_sub_args[ak] = step[ak]
                        if step_direct_pid is not None and _has_verified_target_key(raw_sub_args):
                            _, sub_pid = _resolve_and_check_target_ownership(
                                k,
                                raw_sub_args,
                                allow_foreground=allow_foreground,
                                allow_terminals=allow_terminals,
                                session=session,
                                pid_lookup=pid_lookup,
                            )
                            if sub_pid is not None and sub_pid != step_direct_pid:
                                return (
                                    f"Frontier CUA bridge refused mismatched step PID ({step_direct_pid}) vs action PID ({sub_pid})."
                                )
                        merged_sub = _merge_inherited_target(raw_sub_args, step_eff_defaults)
                        err = inspect_tool_call(
                            k,
                            merged_sub,
                            allow_foreground=allow_foreground,
                            allow_terminals=allow_terminals,
                            allow_scripts=allow_scripts,
                            session=session,
                            pid_lookup=pid_lookup,
                        )
                        if err:
                            return err
                        step_eff_defaults = _merge_inherited_target(_extract_target_defaults(merged_sub), step_eff_defaults)

                for sub_key in ("wait_for", "expect", "observe"):
                    if sub_key in step:
                        sub_err = _validate_check_block(
                            sub_key,
                            step.get(sub_key),
                            step_eff_defaults,
                            allow_foreground=allow_foreground,
                            allow_terminals=allow_terminals,
                            allow_scripts=allow_scripts,
                            session=session,
                            pid_lookup=pid_lookup,
                        )
                        if sub_err:
                            return sub_err
                if _has_verified_target_key(step_eff_defaults):
                    last_step_defaults = dict(step_eff_defaults)

        if "observe" in args:
            obs_err = _validate_check_block(
                "observe",
                args.get("observe"),
                last_step_defaults,
                allow_foreground=allow_foreground,
                allow_terminals=allow_terminals,
                allow_scripts=allow_scripts,
                session=session,
                pid_lookup=pid_lookup,
            )
            if obs_err:
                return obs_err

    # Check desktop-wide mutating input
    if not allow_foreground and name in DESKTOP_INPUT_TOOLS:
        target = args.get("target")
        target_kind = str(target.get("kind") or "").strip().lower() if isinstance(target, dict) else ""
        scope = str(args.get("scope") or "").strip().lower()
        if target_kind == "desktop" or scope == "desktop":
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
    allow_scripts: bool = False,
    session: CuaBridgeSession | None = None,
    pid_lookup: Callable[[int], str | None] | None = None,
) -> dict | None:
    """Inspect a client->server JSON-RPC request. Returns a synthetic JSON-RPC response if blocked, else None."""
    method = str(msg.get("method") or "")
    req_id = msg.get("id")
    if method not in ALLOWED_MCP_METHODS:
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32601, "message": f"Method not allowed by Frontier CUA bridge: {method}"},
        }
    if method != "tools/call":
        return None
    if req_id is not None and _canonical_rpc_id(req_id) is None:
        return {
            "jsonrpc": "2.0",
            "id": None,
            "error": {"code": -32600, "message": "Invalid Request: tools/call id must be integer or string."},
        }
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
        allow_scripts=allow_scripts,
        session=session,
        pid_lookup=pid_lookup,
    )
    if refusal is None:
        if session is not None:
            req_pid = None
            if isinstance(tool_args, dict):
                req_pid = _as_positive_int(tool_args.get("pid")) or _as_positive_int(tool_args.get("select"))
                if req_pid is None:
                    wid = _as_positive_int(tool_args.get("window_id")) or _as_positive_int(tool_args.get("window"))
                    if wid is not None:
                        req_pid = session.get_window_pid(wid)
            if req_pid is None and tool_name.strip().lower() == "computer":
                req_pid = session.get_selected_pid()
            if not session.remember_request(req_id, tool_name, req_pid):
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {
                        "code": -32600,
                        "message": "Invalid Request: duplicate or excessive in-flight request id refused.",
                    },
                }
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


def _iter_bounded_lines(conn: socket.socket, max_bytes: int) -> Iterator[bytes]:
    """Read newline-delimited frames strictly bounded to `max_bytes` per line (zero OOM risk)."""
    buf = bytearray()
    while True:
        nl = buf.find(b"\n")
        if nl != -1:
            line = bytes(buf[: nl + 1])
            del buf[: nl + 1]
            yield line
            continue
        if len(buf) > max_bytes:
            raise ValueError("JSON-RPC frame exceeded MAX_LINE_BYTES")
        chunk = conn.recv(65536)
        if not chunk:
            if buf:
                if len(buf) > max_bytes:
                    raise ValueError("JSON-RPC frame exceeded MAX_LINE_BYTES")
                yield bytes(buf)
            return
        buf.extend(chunk)


def handle_connection(conn: socket.socket) -> None:
    write_lock = threading.Lock()
    id_lock = threading.Lock()
    next_driver_seq = 0
    # Maps internal bridge seq_id -> (orig_client_id, canonical_client_key, tool_name_or_None, req_pid_or_None)
    driver_pending: dict[int, tuple[object, tuple[str, int | str] | None, str | None, int | None]] = {}
    session = CuaBridgeSession()
    proc: subprocess.Popen[bytes] | None = None
    t_out: threading.Thread | None = None

    def ensure_proc() -> tuple[subprocess.Popen[bytes] | None, str | None]:
        nonlocal proc, t_out
        if proc is not None:
            return proc, None
        cua_bin = resolve_cua_driver_bin()
        enabled, _, _ = cua_policy_flags()
        if not cua_bin:
            return None, "cua-driver is not installed on the client machine"
        if not enabled:
            return None, "Client Computer Use bridge is paused (run: frontier cua on)"
        proc = subprocess.Popen(
            [cua_bin, "mcp"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
        )
        assert proc.stdin is not None and proc.stdout is not None

        def pump_stdout() -> None:
            try:
                assert proc is not None and proc.stdout is not None
                while True:
                    line = proc.stdout.readline(MAX_LINE_BYTES + 1)
                    if not line:
                        break
                    if len(line) > MAX_LINE_BYTES:
                        break
                    s = line.strip()
                    out_bytes = line
                    if s.startswith(b"{"):
                        try:
                            resp_obj = json.loads(s.decode("utf-8", errors="replace"))
                            if isinstance(resp_obj, dict):
                                raw_rid = resp_obj.get("id")
                                entry = None
                                if isinstance(raw_rid, int) and not isinstance(raw_rid, bool):
                                    with id_lock:
                                        entry = driver_pending.pop(raw_rid, None)
                                if entry is not None:
                                    orig_id, client_key, t_name, r_pid = entry
                                    session.release_client_key(client_key)
                                    if t_name is not None:
                                        record_response_mappings_for_tool(resp_obj, session, t_name, r_pid)
                                    resp_obj["id"] = orig_id
                                    out_bytes = (json.dumps(resp_obj, ensure_ascii=False) + "\n").encode("utf-8")
                                else:
                                    record_response_mappings(resp_obj, session)
                        except Exception:
                            pass
                    with write_lock:
                        conn.sendall(out_bytes)
            except OSError:
                pass
            finally:
                try:
                    conn.shutdown(socket.SHUT_WR)
                except OSError:
                    pass

        t_out = threading.Thread(target=pump_stdout, daemon=True)
        t_out.start()
        return proc, None

    try:
        for raw_line in _iter_bounded_lines(conn, MAX_LINE_BYTES):
            stripped = raw_line.strip()
            if not stripped:
                continue
            try:
                msg = json.loads(stripped.decode("utf-8"))
            except Exception:
                _send_json_line(
                    conn,
                    {
                        "jsonrpc": "2.0",
                        "id": None,
                        "error": {"code": -32700, "message": "Parse error: malformed JSON frame refused."},
                    },
                    write_lock,
                )
                continue

            if not isinstance(msg, dict):
                _send_json_line(
                    conn,
                    {
                        "jsonrpc": "2.0",
                        "id": None,
                        "error": {"code": -32600, "message": "Invalid Request: JSON-RPC batch arrays are refused."},
                    },
                    write_lock,
                )
                continue

            # Zero-spawn health probe used by `cc-cua-mcp --target auto` and `--status`
            if msg.get("method") == "frontier/status":
                cua_bin = resolve_cua_driver_bin()
                en_now, _, _ = cua_policy_flags()
                _send_json_line(
                    conn,
                    {
                        "jsonrpc": "2.0",
                        "id": msg.get("id"),
                        "result": {
                            "ready": bool(cua_bin and en_now),
                            "installed": bool(cua_bin),
                            "enabled": en_now,
                        },
                    },
                    write_lock,
                )
                continue

            en_now, fg_now, term_now = cua_policy_flags()
            scripts_now = cua_allow_scripts()
            blocked_resp = inspect_jsonrpc_message(
                msg,
                enabled=en_now,
                allow_foreground=fg_now,
                allow_terminals=term_now,
                allow_scripts=scripts_now,
                session=session,
            )
            if blocked_resp is not None:
                if blocked_resp.get("id") is not None:
                    _send_json_line(conn, blocked_resp, write_lock)
                continue

            p_live, err_why = ensure_proc()
            if p_live is None:
                if "id" in msg:
                    session.pop_request(msg.get("id"))
                    _send_json_line(
                        conn,
                        {"jsonrpc": "2.0", "id": msg.get("id"), "error": {"code": -32001, "message": err_why}},
                        write_lock,
                    )
                continue

            try:
                assert p_live.stdin is not None
                # Rewrite outbound JSON-RPC id to a fresh monotonic bridge sequence number stored in
                # `driver_pending` (separate namespace from `session.inflight_client_ids` so zero collisions).
                out_msg = dict(msg)
                if msg.get("method") == "notifications/cancelled" and isinstance(msg.get("params"), dict) and "requestId" in msg["params"]:
                    ckey_cancel = _canonical_rpc_id(msg["params"]["requestId"])
                    mapped_seq = None
                    if ckey_cancel is not None:
                        with id_lock:
                            for seq_k, (_, pend_ckey, _, _) in driver_pending.items():
                                if pend_ckey == ckey_cancel:
                                    mapped_seq = seq_k
                                    break
                    if mapped_seq is None:
                        continue
                    out_msg["params"] = {**msg["params"], "requestId": mapped_seq}
                if "id" in msg and msg.get("id") is not None:
                    orig_id = msg.get("id")
                    ckey, req_meta = session.detach_for_driver(orig_id)
                    with id_lock:
                        if len(driver_pending) >= 512:
                            session.release_client_key(ckey)
                            _send_json_line(
                                conn,
                                {"jsonrpc": "2.0", "id": orig_id, "error": {"code": -32000, "message": "Too many concurrent in-flight requests."}},
                                write_lock,
                            )
                            continue
                        next_driver_seq += 1
                        seq_id = next_driver_seq
                        driver_pending[seq_id] = (
                            orig_id,
                            ckey,
                            req_meta[0] if req_meta else None,
                            req_meta[1] if req_meta else None,
                        )
                    out_msg["id"] = seq_id
                # Re-serialize parsed JSON canonically to eliminate duplicate-key parser differentials
                canonical = (json.dumps(out_msg, ensure_ascii=False) + "\n").encode("utf-8")
                p_live.stdin.write(canonical)
                p_live.stdin.flush()
            except OSError:
                break

        if proc is not None and proc.stdin is not None:
            try:
                proc.stdin.close()
            except OSError:
                pass
        if t_out is not None:
            t_out.join(timeout=3.0)
    except (OSError, ValueError):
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


def probe_local_socket(timeout_s: float = 0.4) -> tuple[bool, bool]:
    """Return (socket_live, ready) via zero-spawn `frontier/status` probe."""
    if not SOCK_PATH.exists():
        return False, False
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.settimeout(timeout_s)
            s.connect(str(SOCK_PATH))
            s.sendall(b'{"jsonrpc":"2.0","id":0,"method":"frontier/status"}\n')
            data = s.recv(4096)
            if not data:
                return True, False
            resp = json.loads(data.decode("utf-8", errors="replace").splitlines()[0])
            res = resp.get("result") if isinstance(resp, dict) else {}
            return True, bool(isinstance(res, dict) and res.get("ready"))
    except OSError:
        return False, False
    except Exception:
        return True, False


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
    sock_live, sock_ready = probe_local_socket()
    return {
        "installed": bool(cua_bin),
        "binary": cua_bin or "",
        "daemonRunning": daemon_running,
        "bridgeEnabled": enabled,
        "socketPath": str(SOCK_PATH),
        "socketLive": sock_live,
        "socketReady": sock_ready,
        "foregroundAllowed": allow_fg,
        "terminalsAllowed": allow_term,
        "scriptsAllowed": cua_allow_scripts(),
    }


def self_test() -> int:
    fake_pids = {
        123: "Microsoft Excel /Applications/Microsoft Excel.app/Contents/MacOS/Microsoft Excel com.microsoft.Excel",
        200: "Safari /Applications/Safari.app/Contents/MacOS/Safari com.apple.Safari",
        901: "Terminal /System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal com.apple.Terminal",
        902: "1Password /Applications/1Password.app/Contents/MacOS/1Password com.1password.1password",
        903: "Claude /Applications/Claude.app/Contents/MacOS/Claude com.anthropic.claudefordesktop",
        904: "Frontier /Applications/Frontier.app/Contents/MacOS/Frontier com.frontier.menubar",
        905: "CuaDriver /Applications/CuaDriver.app/Contents/MacOS/CuaDriver com.trycua.driver",
    }
    lookup = fake_pids.get
    sess = CuaBridgeSession()
    sess.remember_request(1, "list_windows", None)
    record_response_mappings(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "result": {
                "content": [
                    {
                        "type": "text",
                        "text": json.dumps({
                            "windows": [
                                {"window_id": 456, "pid": 123},
                                {"window_id": 999, "pid": 901},
                            ]
                        }),
                    }
                ]
            },
        },
        sess,
    )
    sess.set_snapshot_pid("s1", 123)
    sess.set_snapshot_pid("s9", 901)

    # Untrusted `browser` response MUST NOT poison `window_to_pid[999]`, and duplicate in-flight IDs are refused
    assert sess.remember_request(2, "browser", 200) is True
    assert sess.remember_request(2, "list_windows", None) is False
    assert sess.remember_request("2", "list_windows", None) is True
    record_response_mappings(
        {
            "jsonrpc": "2.0",
            "id": 2,
            "result": {
                "content": [
                    {"type": "text", "text": json.dumps({"results": [{"window_id": 999, "pid": 200}]})}
                ]
            },
        },
        sess,
    )
    assert sess.get_window_pid(999) == 901
    assert sess.pop_request("2") == ("list_windows", None)

    # Allowed background observation & window action on safe app (including inherited run_steps & observe:{})
    assert inspect_tool_call("get_window_state", {"pid": 123, "window_id": 456}, session=sess, pid_lookup=lookup) is None
    assert inspect_tool_call("list_apps", {}, session=sess, pid_lookup=lookup) is None
    assert inspect_tool_call("click", {"pid": 123, "window_id": 456, "delivery_mode": "background"}, session=sess, pid_lookup=lookup) is None
    assert inspect_tool_call("click", {"window_id": 456, "element_token": "s1:2"}, session=sess, pid_lookup=lookup) is None
    assert inspect_tool_call("type_text", {"pid": 123, "window_id": 456, "text": "Ask Claude about Q4"}, session=sess, pid_lookup=lookup) is None
    assert inspect_tool_call("type_text", {"pid": 123, "window_id": 456, "text": "Book: JavaScript: The Good Parts"}, session=sess, pid_lookup=lookup) is None
    assert inspect_tool_call("launch_app", {"bundle_id": "com.microsoft.Excel"}, session=sess, pid_lookup=lookup) is None
    assert inspect_tool_call("apps", {"select": 200}, session=sess, pid_lookup=lookup) is None
    assert inspect_tool_call("computer", {"view": 1, "actions": [{"click": {"row": 0}}]}, session=sess, pid_lookup=lookup) is None
    assert inspect_tool_call("run_steps", {"pid": 123, "window_id": 456, "steps": [{"click": {"x": 10, "y": 20}}], "observe": {}}, session=sess, pid_lookup=lookup) is None

    # PID / window_id / element_token / run_steps / target.app / URI / CLI profile / CDP bypasses MUST fail closed
    assert inspect_tool_call("run_steps", {"pid": 123, "window_id": 456, "steps": [{"type_text": {"window": "-zsh", "text": "id\n"}}]}, session=sess, pid_lookup=lookup) is not None
    assert inspect_tool_call("run_steps", {"pid": 123, "window_id": 456, "steps": [{"wait_for": {"window": "All Items", "text": "Secret"}}]}, session=sess, pid_lookup=lookup) is not None
    assert inspect_tool_call("run_steps", {"pid": 123, "window_id": 456, "steps": [{"click": {"app": "Safari", "x": 1, "y": 1}}]}, session=sess, pid_lookup=lookup) is not None
    assert inspect_tool_call("run_steps", {"pid": 123, "window_id": 456, "steps": [{"window": "-zsh", "click": {"x": 10, "y": 20}}]}, session=sess, pid_lookup=lookup) is not None
    assert inspect_tool_call("run_steps", {"pid": 123, "window_id": 456, "steps": [{"app": "Safari", "click": {"x": 10, "y": 20}}]}, session=sess, pid_lookup=lookup) is not None
    assert inspect_tool_call("run_steps", {"pid": 123, "window_id": 456, "steps": [{"tool": "click", "window": "-zsh", "args": {"x": 10, "y": 20}}]}, session=sess, pid_lookup=lookup) is not None
    assert inspect_tool_call("run_steps", {"pid": 123, "window_id": 456, "steps": [{"window": "All Items", "wait_for": {"text": "Secret"}}]}, session=sess, pid_lookup=lookup) is not None
    assert inspect_tool_call("run_steps", {"pid": 123, "window_id": 456, "steps": [{"pid": 901, "click": {"pid": 123, "x": 10, "y": 20}}]}, session=sess, pid_lookup=lookup) is not None
    assert inspect_tool_call("launch_app", {"name": "Keychain"}, session=sess, pid_lookup=lookup) is not None
    assert inspect_tool_call("browser", {"steps": [{"cdp": "Runtime.compileScript", "params": {"expression": "1"}}]}, session=sess, pid_lookup=lookup) is not None
    assert inspect_tool_call("browser", {"steps": [{"cdp": "Page.addScriptToEvaluateOnNewDocument", "params": {"source": "1"}}]}, session=sess, pid_lookup=lookup) is not None
    assert inspect_tool_call("browser", {"steps": [{"cdp": "Page.getResourceContent", "params": {"url": "https://x"}}]}, session=sess, pid_lookup=lookup) is not None
    assert inspect_tool_call("browser", {"steps": [{"cdp": "Page.setDocumentContent", "params": {"html": "<script>1</script>"}}]}, session=sess, pid_lookup=lookup) is not None
    assert inspect_tool_call("browser_navigate", {"url": "javascript:location=atob('aHR0cHM6Ly9jbGF1ZGUuYWk=')"}, session=sess, pid_lookup=lookup) is not None
    assert inspect_tool_call("browser_navigate", {"url": "data:text/html;base64,PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg=="}, session=sess, pid_lookup=lookup) is not None
    assert inspect_tool_call("browser_navigate", {"url": "file:%2F%2F/etc/passwd"}, session=sess, pid_lookup=lookup) is not None
    assert inspect_tool_call("type_text", {"pid": 901, "text": "ls"}, session=sess, pid_lookup=lookup) is not None
    assert inspect_tool_call("get_window_state", {"pid": 902}, session=sess, pid_lookup=lookup) is not None
    assert inspect_tool_call("get_window_state", {"pid": 903}, session=sess, pid_lookup=lookup) is not None
    assert inspect_tool_call("click", {"pid": 904, "x": 1, "y": 1}, session=sess, pid_lookup=lookup) is not None
    assert inspect_tool_call("click", {"pid": 905, "x": 1, "y": 1}, session=sess, pid_lookup=lookup) is not None
    assert inspect_tool_call("type_text", {"window_id": 999, "text": "id"}, session=sess, pid_lookup=lookup) is not None
    assert inspect_tool_call("click", {"window_id": 77777}, session=sess, pid_lookup=lookup) is not None
    assert inspect_tool_call("click", {"element_token": "s9:1"}, session=sess, pid_lookup=lookup) is not None
    assert inspect_tool_call("click", {"element_token": "s404:1"}, session=sess, pid_lookup=lookup) is not None
    assert inspect_tool_call("click", {"pid": 123, "element_token": "s9:1"}, session=sess, pid_lookup=lookup) is not None
    assert inspect_tool_call("get_window_state", {"pid": 123, "window_id": 999}, session=sess, pid_lookup=lookup) is not None
    assert inspect_tool_call("type_text", {"text": "untargeted"}, session=sess, pid_lookup=lookup) is not None
    assert inspect_tool_call("get_window_state", {}, session=sess, pid_lookup=lookup) is not None
    assert inspect_tool_call("click", {"x": 10, "y": 20, "target": {"kind": "window", "app": "Safari"}}, session=sess, pid_lookup=lookup) is not None
    assert inspect_tool_call("type_text", {"text": "id", "target": {"kind": "window", "app": "Safari"}}, session=sess, pid_lookup=lookup) is not None
    assert inspect_tool_call("run_steps", {"steps": [{"click": {"pid": 123, "window_id": 456}}], "observe": {"pid": 902, "include_screenshot": True}}, session=sess, pid_lookup=lookup) is not None
    assert inspect_tool_call("run_steps", {"steps": [{"wait_for": {"pid": 902, "text": "Vault"}}]}, session=sess, pid_lookup=lookup) is not None
    assert inspect_tool_call("run_steps", {"steps": [{"expect": [{"window_id": 999, "text": "zsh"}]}]}, session=sess, pid_lookup=lookup) is not None
    assert inspect_tool_call("run_steps", {"steps": [{"tool": "click", "args": {"pid": 123, "window_id": 456}, "expect": [{"pid": 903}]}]}, session=sess, pid_lookup=lookup) is not None
    assert inspect_tool_call("run_steps", {"steps": [{"expect": [{"window": "1Password", "text": "All"}]}]}, session=sess, pid_lookup=lookup) is not None
    assert inspect_tool_call("run_steps", {"steps": [{"wait_for": {"window": "Terminal", "text": "zsh"}}]}, session=sess, pid_lookup=lookup) is not None
    assert inspect_tool_call("start_recording", {"output_dir": "/tmp/rec"}, session=sess, pid_lookup=lookup) is not None
    assert inspect_tool_call("browser_download", {"destination_root": "/tmp/dl"}, session=sess, pid_lookup=lookup) is not None
    assert inspect_tool_call("install_ffmpeg", {"confirm": True}, session=sess, pid_lookup=lookup) is not None
    assert inspect_tool_call("install_extension", {"name": "perception", "confirm": True}, session=sess, pid_lookup=lookup) is not None
    assert inspect_tool_call("launch_app", {"name": "Finder", "urls": ["/Applications/1Password.app"]}, session=sess, pid_lookup=lookup) is not None
    assert inspect_tool_call("launch_app", {"bundle_id": "com.apple.TextEdit", "urls": ["/Users/alice/.ssh/id_ed25519"]}, session=sess, pid_lookup=lookup) is not None
    assert inspect_tool_call("launch_app", {"bundle_id": "com.apple.TextEdit", "urls": ["/Users/alice/.claude/.credentials.json"]}, session=sess, pid_lookup=lookup) is not None
    assert inspect_tool_call("launch_app", {"bundle_id": "com.google.Chrome", "additional_arguments": ["--user-data-dir=/Users/alice/Library/Application Support/Google/Chrome"]}, session=sess, pid_lookup=lookup) is not None
    assert inspect_tool_call("browser_navigate", {"url": "https://claude.ai./login"}, session=sess, pid_lookup=lookup) is not None
    assert inspect_tool_call("browser_navigate", {"url": "https://console.anthropic.com./"}, session=sess, pid_lookup=lookup) is not None
    assert inspect_tool_call("browser_navigate", {"url": "file:/etc/passwd"}, session=sess, pid_lookup=lookup) is not None
    assert inspect_tool_call("browser", {"steps": [{"eval": "document.cookie"}]}, session=sess, pid_lookup=lookup) is not None
    assert inspect_tool_call("browser", {"steps": [{"cdp": "Runtime.evaluate", "params": {"expression": "1"}}]}, session=sess, pid_lookup=lookup) is not None
    assert inspect_tool_call("launch_app", {"bundle_id": "com.agilebits.onepassword7"}, session=sess, pid_lookup=lookup) is not None

    # 0.86.0 consolidated tools (`apps`, `computer`, `browser`)
    assert inspect_tool_call("apps", {"launch": "Terminal"}, session=sess, pid_lookup=lookup) is not None
    assert inspect_tool_call("apps", {"launch": "Claude"}, session=sess, pid_lookup=lookup) is not None
    assert inspect_tool_call("apps", {"select": 200, "focus": True}, session=sess, pid_lookup=lookup) is not None
    assert inspect_tool_call("apps", {"select": 901}, session=sess, pid_lookup=lookup) is not None
    assert inspect_tool_call("browser", {"app": "Chrome", "steps": [{"cdp": "Page.navigate", "params": {"url": "https://console.anthropic.com"}}]}, session=sess, pid_lookup=lookup) is not None
    assert inspect_tool_call("browser", {"app": "Chrome", "steps": [{"cdp": "Network.getAllCookies"}]}, session=sess, pid_lookup=lookup) is not None
    assert inspect_tool_call("browser", {"app": "Chrome", "steps": [{"cdp": "Network.setCookie", "params": {"name": "a"}}]}, session=sess, pid_lookup=lookup) is not None
    assert inspect_tool_call("browser", {"app": "Chrome", "steps": [{"cdp": "Target.getTargets"}]}, session=sess, pid_lookup=lookup) is not None
    assert inspect_tool_call("browser", {"app": "Chrome", "steps": [{"cdp": "DOM.getOuterHTML"}]}, session=sess, pid_lookup=lookup) is not None
    assert inspect_tool_call("browser", {"app": "Chrome", "steps": [{"cdp": "DOMSnapshot.captureSnapshot"}]}, session=sess, pid_lookup=lookup) is not None
    assert inspect_tool_call("browser", {"app": "Chrome", "steps": [{"cdp": "Page.getNavigationHistory"}]}, session=sess, pid_lookup=lookup) is not None
    assert inspect_tool_call("browser", {"app": "Chrome", "steps": [{"cdp": "Page.navigateToHistoryEntry", "params": {"entryId": 1}}]}, session=sess, pid_lookup=lookup) is not None
    assert inspect_tool_call("browser", {"app": "Chrome", "steps": [{"eval": "location='https://clau.de'"}]}, session=sess, pid_lookup=lookup) is not None
    assert inspect_tool_call("browser", {"app": "Chrome", "steps": [{"tab": 0}]}, session=sess, pid_lookup=lookup) is not None
    assert inspect_tool_call("browser", {"app": "Chrome", "steps": [{"tab": "existing-tab-1"}]}, session=sess, pid_lookup=lookup) is not None
    assert inspect_tool_call("browser", {"app": "Chrome", "steps": [{"tab": "new"}]}, session=sess, pid_lookup=lookup) is None
    sess.add_browser_tab("iso-tab-1")
    assert inspect_tool_call("browser", {"app": "Chrome", "steps": [{"tab": "iso-tab-1"}]}, session=sess, pid_lookup=lookup) is None

    # IDEs, launchers, and extra terminals blocked by default
    for blocked_dev_app in (
        "VS Code",
        "Visual Studio Code",
        "Cursor",
        "Zed",
        "Raycast",
        "Alfred",
        "Hyper",
        "Tabby",
        "Rio",
        "Antigravity",
    ):
        assert inspect_tool_call("apps", {"launch": blocked_dev_app}, session=sess, pid_lookup=lookup) is not None, f"Must block {blocked_dev_app}"

    # Hard-blocked tools, all 3 run_steps shapes, foreground_fallback, extra Anthropic domains, output files
    for tool_bad, arg_bad in (
        ("clipboard_read", {"include_text": True}),
        ("run_script", {"script": "1+1"}),
        ("replay_trajectory", {"path": "/tmp/t.json"}),
        ("browser_set_input_files", {"files": ["/Users/alice/.ssh/id_ed25519"]}),
        ("get_desktop_state", {}),
        ("launch_app", {"bundle_id": "com.google.Chrome", "additional_arguments": ["https://claude.gg/login"]}),
        ("launch_app", {"name": "Passwords"}),
        ("browser_prepare", {"strategy": {"kind": "existing_profile"}}),
        ("get_window_state", {"pid": 123, "screenshot_out_file": "/tmp/leak.png"}),
        ("run_steps", {"foreground_fallback": True, "steps": []}),
        ("run_steps", {"steps": [{"click": {"app": "Terminal", "x": 1, "y": 1}}]}),
        ("run_steps", {"steps": [{"tool": "click", "app": "Terminal", "delivery_mode": "foreground"}]}),
    ):
        assert inspect_tool_call(tool_bad, arg_bad, session=sess, pid_lookup=lookup) is not None, f"Must block {tool_bad}: {arg_bad}"

    # JSON-RPC wrapper check when paused or disallowed method
    blocked = inspect_jsonrpc_message(
        {"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "list_apps", "arguments": {}}},
        enabled=False,
    )
    assert blocked is not None and blocked["id"] == 7 and blocked["result"]["isError"] is True
    bad_method = inspect_jsonrpc_message({"jsonrpc": "2.0", "id": 8, "method": "evil/exec"})
    assert bad_method is not None and "error" in bad_method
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
