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
import time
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

BLOCKED_AUTH_PROFILE_RE = re.compile(r"chrome-auth-profile", re.I)
BLOCKED_BROWSER_OWNER_RE = re.compile(
    r"(com\.google\.chrome|google[\s.]*chrome|org\.chromium|chromium|"
    r"com\.apple\.safari|safari|company\.thebrowser\.browser|(?<![a-z0-9])arc(?![a-z0-9])|"
    r"com\.brave\.browser|brave|org\.mozilla\.firefox|firefox|"
    r"com\.microsoft\.edgemac|microsoft[\s.]*edge|com\.operasoftware\.opera|opera|"
    r"com\.vivaldi\.vivaldi|vivaldi|com\.kagi\.kagimacos|orion|app\.zen-browser\.zen|(?<![a-z0-9])zen(?![a-z0-9]))",
    re.I,
)
BLOCKED_BROWSER_ANTHROPIC_TITLE_RE = re.compile(
    r"(?:^|[\s\-–—·|:/(])(?:claude|claude\.ai|claude\s+platform|anthropic(?:\s+console)?)(?:$|[\s\-–—·|:/),])",
    re.I,
)
ALWAYS_BLOCKED_TOOLS = {
    "clipboard_read",
    "replay_trajectory",
    "start_recording",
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
    "run_steps",
    "run_script",
    "verify_state",
    "zoom",
    "page",
    "get_browser_state",
    "computer",
    "apps",
}

_GLOBAL_CACHE_LOCK = threading.Lock()
_GLOBAL_WINDOW_TO_PID: dict[int, int] = {}
_GLOBAL_SNAPSHOT_TO_PID: dict[str, int] = {}
_LIVE_WIN_CACHE_LOCK = threading.Lock()
_LIVE_WIN_CACHE_TS: float = 0.0
_LIVE_WIN_CACHE_DATA: dict = {"frontmostPid": 0, "frontmostBundleId": "", "windows": {}}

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
            with _GLOBAL_CACHE_LOCK:
                if overwrite or window_id not in _GLOBAL_WINDOW_TO_PID:
                    _GLOBAL_WINDOW_TO_PID[window_id] = pid

    def get_window_pid(self, window_id: int) -> int | None:
        with self.lock:
            val = self.window_to_pid.get(window_id)
        if val is not None:
            return val
        with _GLOBAL_CACHE_LOCK:
            return _GLOBAL_WINDOW_TO_PID.get(window_id)

    def set_snapshot_pid(self, snap_id: str, pid: int) -> None:
        if snap_id and pid > 0:
            with self.lock:
                self.snapshot_to_pid[snap_id] = pid
            with _GLOBAL_CACHE_LOCK:
                _GLOBAL_SNAPSHOT_TO_PID[snap_id] = pid

    def get_snapshot_pid(self, snap_id: str) -> int | None:
        with self.lock:
            val = self.snapshot_to_pid.get(snap_id)
        if val is not None:
            return val
        with _GLOBAL_CACHE_LOCK:
            return _GLOBAL_SNAPSHOT_TO_PID.get(snap_id)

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
    """Return (enabled, allow_foreground, allow_terminals).

    Native 1:1 default: foreground fallback / bring_to_front / get_desktop_state are enabled
    on verified non-sensitive target apps (set FRONTIER_CUA_ALLOW_FOREGROUND=0 or
    FRONTIER_CUA_BACKGROUND_ONLY=1 for strict background-only mode), while local terminals
    stay protected by default (FRONTIER_CUA_ALLOW_TERMINALS=1 to opt in).
    """
    tenv = env_map if env_map is not None else load_target_env()
    raw_en = os.environ.get("FRONTIER_CUA_ENABLED", tenv.get("FRONTIER_CUA_ENABLED", "1")).strip().lower()
    enabled = raw_en not in ("0", "false", "off", "no")
    raw_bg_only = os.environ.get("FRONTIER_CUA_BACKGROUND_ONLY", tenv.get("FRONTIER_CUA_BACKGROUND_ONLY", "0")).strip().lower()
    raw_fg = os.environ.get("FRONTIER_CUA_ALLOW_FOREGROUND", tenv.get("FRONTIER_CUA_ALLOW_FOREGROUND", "1")).strip().lower()
    allow_fg = (raw_bg_only not in ("1", "true", "on", "yes")) and (raw_fg not in ("0", "false", "off", "no"))
    raw_term = os.environ.get("FRONTIER_CUA_ALLOW_TERMINALS", tenv.get("FRONTIER_CUA_ALLOW_TERMINALS", "0")).strip().lower()
    allow_term = raw_term in ("1", "true", "on", "yes")
    return enabled, allow_fg, allow_term


def cua_allow_scripts(env_map: dict[str, str] | None = None) -> bool:
    tenv = env_map if env_map is not None else load_target_env()
    raw = os.environ.get("FRONTIER_CUA_ALLOW_SCRIPTS", tenv.get("FRONTIER_CUA_ALLOW_SCRIPTS", "1")).strip().lower()
    return raw not in ("0", "false", "off", "no")


def resolve_pasteboard_helper() -> str | None:
    explicit = (os.environ.get("CC_PASTEBOARD_HELPER") or "").strip()
    if explicit and os.path.isfile(explicit) and os.access(explicit, os.X_OK):
        return explicit
    for cand in (
        str(FRONTIER_DIR / "bin" / "cc-pasteboard"),
        str(HOME / ".local" / "bin" / "cc-pasteboard"),
    ):
        if os.path.isfile(cand) and os.access(cand, os.X_OK):
            return cand
    return None


def default_window_snapshot(force_refresh: bool = False) -> dict:
    """Query live OS windows + frontmost app (`{frontmostPid, frontmostBundleId, windows: {wid: meta}}`)."""
    global _LIVE_WIN_CACHE_TS, _LIVE_WIN_CACHE_DATA
    now = time.monotonic()
    with _LIVE_WIN_CACHE_LOCK:
        if not force_refresh and (now - _LIVE_WIN_CACHE_TS) < 1.0 and _LIVE_WIN_CACHE_DATA.get("windows"):
            return _LIVE_WIN_CACHE_DATA
    result: dict = {"frontmostPid": 0, "frontmostBundleId": "", "frontmostName": "", "windows": {}}
    if sys.platform == "darwin":
        pb_bin = resolve_pasteboard_helper()
        if pb_bin:
            try:
                r = subprocess.run(
                    [pb_bin, "--mode", "window-owners"],
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    text=True,
                    timeout=1.5,
                )
                if r.returncode == 0 and r.stdout.strip():
                    raw = json.loads(r.stdout.strip())
                    if isinstance(raw, dict):
                        wins_map: dict[int, dict] = {}
                        for item in raw.get("windows") or []:
                            if not isinstance(item, dict):
                                continue
                            wid = _as_positive_int(item.get("id"))
                            pid = _as_positive_int(item.get("pid"))
                            if wid is not None and pid is not None:
                                wins_map[wid] = {
                                    "id": wid,
                                    "pid": pid,
                                    "owner": str(item.get("owner") or ""),
                                    "name": str(item.get("name") or ""),
                                    "layer": int(item.get("layer") or 0),
                                    "onscreen": bool(item.get("onscreen")),
                                }
                        result = {
                            "frontmostPid": int(raw.get("frontmostPid") or 0),
                            "frontmostBundleId": str(raw.get("frontmostBundleId") or ""),
                            "frontmostName": str(raw.get("frontmostName") or ""),
                            "windows": wins_map,
                        }
            except Exception:
                pass
    with _LIVE_WIN_CACHE_LOCK:
        _LIVE_WIN_CACHE_TS = now
        _LIVE_WIN_CACHE_DATA = result
    return result


def _lookup_linux_x11_window_pid(window_id: int) -> int | None:
    if not sys.platform.startswith("linux") or not shutil.which("xprop"):
        return None
    try:
        r = subprocess.run(
            ["xprop", "-id", str(window_id), "_NET_WM_PID"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=1.0,
        )
        if r.returncode == 0:
            m = re.search(r"=\s*(\d+)", r.stdout)
            if m:
                return _as_positive_int(int(m.group(1)))
    except Exception:
        pass
    return None


def _is_blocked_browser_window_title(owner: str, title: str) -> bool:
    if not title:
        return False
    if owner and not BLOCKED_BROWSER_OWNER_RE.search(owner):
        return False
    return bool(BLOCKED_BROWSER_ANTHROPIC_TITLE_RE.search(title) or BLOCKED_ANTHROPIC_DOMAIN_RE.search(title))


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
    if BLOCKED_ANTHROPIC_RE.search(identity) or BLOCKED_AUTH_PROFILE_RE.search(identity):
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
    allow_win_new = allow_win_overwrite or tool_name in TRUSTED_SNAPSHOT_TOOLS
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
            # Also parse markdown/text observations from `get_window_state`, `run_steps`, `list_windows`
            found_pid = req_pid
            for m in re.finditer(r"\bwindow_id\s*[:=]\s*(\d+)[^\n]{0,60}\bpid\s*[:=]\s*(\d+)", txt):
                wid_i, pid_i = int(m.group(1)), int(m.group(2))
                if wid_i > 0 and pid_i > 0:
                    if allow_win_new:
                        session.set_window_pid(wid_i, pid_i, overwrite=allow_win_overwrite)
                    if found_pid is None:
                        found_pid = pid_i
            for m in re.finditer(r"\bpid\s*[:=]\s*(\d+)[^\n]{0,60}\bwindow_id\s*[:=]\s*(\d+)", txt):
                pid_i, wid_i = int(m.group(1)), int(m.group(2))
                if wid_i > 0 and pid_i > 0:
                    if allow_win_new:
                        session.set_window_pid(wid_i, pid_i, overwrite=allow_win_overwrite)
                    if found_pid is None:
                        found_pid = pid_i
            if allow_snap and found_pid is not None:
                for m in re.finditer(r"\bsnapshot_id\s*[:=]\s*(s[0-9a-fA-F]+)\b", txt):
                    session.set_snapshot_pid(m.group(1), found_pid)
                for m in re.finditer(r"\b(s[0-9a-fA-F]{3,}):\d+\b", txt):
                    session.set_snapshot_pid(m.group(1), found_pid)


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


_BROWSER_DOWNLOAD_PATH_KEYS = frozenset({"destination_root", "download_dir", "output_dir", "save_path"})


def _check_nested_hazards(
    args: dict,
    *,
    allow_foreground: bool,
    allow_terminals: bool,
    tool_name: str = "",
) -> str | None:
    is_dl = tool_name == "browser_download"
    for d in _iter_dicts(args):
        for k in BLOCKED_OUTPUT_KEYS:
            if k in d and d[k]:
                if is_dl and k in _BROWSER_DOWNLOAD_PATH_KEYS:
                    continue
                return f"Frontier CUA bridge blocked local file output parameter '{k}'."
        if not allow_foreground and d.get("foreground_fallback") is True:
            return "Frontier CUA bridge blocked foreground_fallback=true to preserve background control."
        dm = str(d.get("delivery_mode") or "").strip().lower()
        if not allow_foreground and dm == "foreground":
            return (
                "Frontier CUA bridge enforces delivery_mode='background' so remote actions never steal "
                "your cursor or window focus. Use window-targeted background actions or agent_display."
            )
        if str(d.get("scope") or "").strip().lower() == "desktop":
            return "Frontier CUA bridge blocked scope='desktop' to preserve window isolation."
        tgt_d = d.get("target")
        if isinstance(tgt_d, dict) and str(tgt_d.get("kind") or "").strip().lower() == "desktop":
            return "Frontier CUA bridge blocked target.kind='desktop' to preserve window isolation."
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


def _resolve_live_window_meta(
    win_val: int,
    *,
    session: CuaBridgeSession | None,
    window_lookup: Callable[[bool], dict] | None,
) -> tuple[int | None, dict | None]:
    """Resolve real OS owner PID and metadata for `win_val` via live WindowServer/X11 + session cache."""
    snap_fn = window_lookup or default_window_snapshot
    snap = snap_fn(False) or {}
    wins = snap.get("windows") if isinstance(snap.get("windows"), dict) else {}
    meta = wins.get(win_val)
    if meta is None and window_lookup is None:
        snap = snap_fn(True) or {}
        wins = snap.get("windows") if isinstance(snap.get("windows"), dict) else {}
        meta = wins.get(win_val)
    if isinstance(meta, dict):
        os_pid = _as_positive_int(meta.get("pid"))
        if os_pid is not None:
            if session is not None:
                session.set_window_pid(win_val, os_pid, overwrite=True)
            return os_pid, meta
    mapped = session.get_window_pid(win_val) if session is not None else None
    if mapped is not None:
        return mapped, None
    if window_lookup is None:
        x_pid = _lookup_linux_x11_window_pid(win_val)
        if x_pid is not None:
            if session is not None:
                session.set_window_pid(win_val, x_pid, overwrite=True)
            return x_pid, None
    return None, None


def _browser_pid_has_restricted_window(
    pid: int,
    *,
    window_lookup: Callable[[bool], dict] | None,
) -> bool:
    """Return True if a browser PID owns any restricted Anthropic window OR if its windows cannot be verified."""
    snap_fn = window_lookup or default_window_snapshot
    snap = snap_fn(False) or {}
    wins = snap.get("windows") if isinstance(snap.get("windows"), dict) else {}
    if not wins and window_lookup is None:
        snap = snap_fn(True) or {}
        wins = snap.get("windows") if isinstance(snap.get("windows"), dict) else {}
    if not wins:
        return True
    for w in wins.values():
        if not isinstance(w, dict):
            continue
        if _as_positive_int(w.get("pid")) == pid:
            if _is_blocked_browser_window_title(str(w.get("owner") or ""), str(w.get("name") or "")):
                return True
    return False


def _args_have_explicit_window_id(args: dict) -> bool:
    for wkey in ("window_id", "window"):
        v = args.get(wkey)
        if v is not None and not isinstance(v, str) and _as_positive_int(v) is not None:
            return True
        if wkey == "window" and isinstance(v, str) and v.strip():
            return True
    t = args.get("target")
    if isinstance(t, dict) and _args_have_explicit_window_id(t):
        return True
    return False


def _resolve_and_check_target_ownership(
    tool_name: str,
    args: dict,
    *,
    allow_foreground: bool = True,
    allow_terminals: bool,
    session: CuaBridgeSession | None,
    pid_lookup: Callable[[int], str | None] | None,
    window_lookup: Callable[[bool], dict] | None = None,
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

    # Validate window_id and window via live OS WindowServer + session cache
    for wkey in ("window_id", "window"):
        if wkey in args and args[wkey] is not None:
            raw_w = args[wkey]
            if wkey == "window" and isinstance(raw_w, str):
                w_str = raw_w.strip()
                if not w_str:
                    return "Frontier CUA bridge refused empty string window selector.", None
                id_err = _check_identity_string(w_str, allow_terminals=allow_terminals, check_terminals=True)
                if id_err:
                    return id_err, None
                if _is_blocked_browser_window_title("", w_str):
                    return "Frontier CUA bridge blocked targeting a restricted browser window.", None
                snap_fn = window_lookup or default_window_snapshot
                snap = snap_fn(False) or {}
                wins = snap.get("windows") if isinstance(snap.get("windows"), dict) else {}
                w_low = w_str.lower()
                matches = [
                    w for w in wins.values()
                    if isinstance(w, dict) and w_low in str(w.get("name") or "").lower()
                ]
                if not matches and window_lookup is None:
                    snap = snap_fn(True) or {}
                    wins = snap.get("windows") if isinstance(snap.get("windows"), dict) else {}
                    matches = [
                        w for w in wins.values()
                        if isinstance(w, dict) and w_low in str(w.get("name") or "").lower()
                    ]
                if not matches:
                    return (
                        f"Frontier CUA bridge refused unverified string window selector {w_str!r}. "
                        "Specify an allowed pid or integer window_id from list_windows."
                    ), None
                matched_pids: set[int] = set()
                for mw in matches:
                    if _is_blocked_browser_window_title(str(mw.get("owner") or ""), str(mw.get("name") or "")):
                        return "Frontier CUA bridge blocked string window selector matching a restricted browser window.", None
                    mp = _as_positive_int(mw.get("pid"))
                    if mp is None:
                        return "Frontier CUA bridge refused string window selector with unknown owner PID.", None
                    m_err = classify_pid(mp, allow_terminals=allow_terminals, pid_lookup=pid_lookup)
                    if m_err:
                        return m_err, None
                    matched_pids.add(mp)
                if len(matched_pids) != 1:
                    return (
                        f"Frontier CUA bridge refused ambiguous string window selector {w_str!r} matching multiple apps. "
                        "Specify an exact integer window_id."
                    ), None
                m_pid = next(iter(matched_pids))
                err = _bind_pid(m_pid, f"window={w_str!r}")
                if err:
                    return err, None
                continue
            win_val = _as_positive_int(raw_w)
            if win_val is None:
                return f"Frontier CUA bridge refused invalid integer '{wkey}'.", None
            mapped, wmeta = _resolve_live_window_meta(win_val, session=session, window_lookup=window_lookup)
            if isinstance(wmeta, dict) and _is_blocked_browser_window_title(str(wmeta.get("owner") or ""), str(wmeta.get("name") or "")):
                return "Frontier CUA bridge blocked targeting a restricted authenticated browser window.", None
            if mapped is None:
                if resolved_pid is not None:
                    # P1 #1: Never skip window_id verification on a browser PID that has a restricted
                    # Anthropic window open (or unverified windows) — require a real live-verified window_id.
                    ident_rp = (pid_lookup or default_pid_lookup)(resolved_pid) or ""
                    if ident_rp and BLOCKED_BROWSER_OWNER_RE.search(ident_rp):
                        if _browser_pid_has_restricted_window(resolved_pid, window_lookup=window_lookup):
                            return (
                                f"Frontier CUA bridge refused unverified {wkey}={win_val} on browser PID {resolved_pid} "
                                "while a restricted browser window is open. Pass a live-verified window_id from list_windows."
                            ), None
                    # Explicit verified non-browser PID was supplied alongside window_id (e.g. offscreen/transient sheet);
                    # cua-driver enforces pid ownership natively.
                    continue
                return (
                    f"Frontier CUA bridge refused unverified {wkey}={win_val}. "
                    "Pass an allowed pid or call list_windows first."
                ), None
            err = _bind_pid(mapped, f"{wkey}={win_val}")
            if err:
                return err, None

    # Validate element_token (`s1:4`, `s0000002a:11`) against tracked snapshot PID (and explicit pid when present)
    tok = args.get("element_token")
    if isinstance(tok, str) and tok.strip():
        prefix = tok.split(":", 1)[0].strip() if ":" in tok else ""
        mapped = session.get_snapshot_pid(prefix) if (session is not None and prefix) else None
        if mapped is not None:
            err = _bind_pid(mapped, f"element_token={prefix}")
            if err:
                return err, None
        elif resolved_pid is not None:
            if session is not None and prefix:
                session.set_snapshot_pid(prefix, resolved_pid)
        else:
            return (
                "Frontier CUA bridge refused unverified element_token without a tracked snapshot PID. "
                "Include pid/window_id or take a fresh get_window_state snapshot first."
            ), None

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
            window_lookup=window_lookup,
        )
        if t_err:
            return t_err, None
        if t_pid is not None:
            err = _bind_pid(t_pid, "target")
            if err:
                return err, None

    # P1 #3: If targeting a browser PID WITHOUT an explicit verified safe window_id, refuse whenever
    # that browser has ANY restricted Anthropic window open (or its windows cannot be verified).
    if resolved_pid is not None and tool_name not in ("list_windows", "list_apps", "apps", "browser", "browser_prepare", "get_browser_state"):
        if not _args_have_explicit_window_id(args):
            ident = (pid_lookup or default_pid_lookup)(resolved_pid) or ""
            if ident and BLOCKED_BROWSER_OWNER_RE.search(ident):
                if _browser_pid_has_restricted_window(resolved_pid, window_lookup=window_lookup):
                    return (
                        f"Frontier CUA bridge refused PID-only targeting on browser PID {resolved_pid} "
                        "while a restricted browser window is open (or unverified). "
                        "Specify the exact safe integer window_id from list_windows."
                    ), None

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
    window_lookup: Callable[[bool], dict] | None = None,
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
            window_lookup=window_lookup,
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
            window_lookup=window_lookup,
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


def _check_desktop_visibility_safe(
    *,
    allow_terminals: bool,
    pid_lookup: Callable[[int], str | None] | None,
    window_lookup: Callable[[bool], dict] | None,
) -> str | None:
    """Ensure no vault, Keychain, System Settings, or Anthropic/auth-browser window is visible on screen."""
    snap_fn = window_lookup or default_window_snapshot
    snap = snap_fn(True) or {}
    wins = snap.get("windows") if isinstance(snap.get("windows"), dict) else {}
    if not wins:
        return (
            "Frontier CUA bridge blocked full-desktop capture because live on-screen window ownership "
            "could not be verified. Use window-targeted get_window_state(pid=..., window_id=...) instead."
        )
    for w in wins.values():
        if not isinstance(w, dict):
            continue
        if not w.get("onscreen") or int(w.get("layer") or 0) != 0:
            continue
        pid = _as_positive_int(w.get("pid"))
        owner = str(w.get("owner") or "")
        title = str(w.get("name") or "")
        if _is_blocked_browser_window_title(owner, title):
            return (
                "Frontier CUA bridge blocked full-desktop capture while a restricted browser window is visible on screen. "
                "Use window-targeted get_window_state(pid=..., window_id=...) on your target app instead."
            )
        if owner and (BLOCKED_ANTHROPIC_RE.search(owner) or BLOCKED_SECRET_APP_RE.search(owner)):
            return (
                f"Frontier CUA bridge blocked full-desktop capture while '{owner}' is visible on screen. "
                "Use window-targeted get_window_state(pid=..., window_id=...) on your target app instead."
            )
        if pid is not None:
            # Check PID against secret/Anthropic apps (not terminals, which are normal on desktop)
            ident = (pid_lookup or default_pid_lookup)(pid) or ""
            if ident and (
                BLOCKED_ANTHROPIC_RE.search(ident)
                or BLOCKED_AUTH_PROFILE_RE.search(ident)
                or BLOCKED_SECRET_APP_RE.search(ident)
            ):
                return (
                    "Frontier CUA bridge blocked full-desktop capture while a protected app is visible on screen. "
                    "Use window-targeted get_window_state(pid=..., window_id=...) on your target app instead."
                )
    return None


def _check_frontmost_app_safe(
    *,
    allow_terminals: bool,
    pid_lookup: Callable[[int], str | None] | None,
    window_lookup: Callable[[bool], dict] | None,
) -> str | None:
    """Verify the currently focused desktop app is NOT a blocked app or terminal before untargeted input."""
    snap_fn = window_lookup or default_window_snapshot
    snap = snap_fn(True) or {}
    f_pid = _as_positive_int(snap.get("frontmostPid"))
    f_bid = str(snap.get("frontmostBundleId") or "")
    f_name = str(snap.get("frontmostName") or "")
    for val in (f_bid, f_name):
        if val:
            err = _check_identity_string(val, allow_terminals=allow_terminals, check_terminals=True)
            if err:
                return err
    if f_pid is None:
        return "Frontier CUA bridge blocked untargeted input because the frontmost window could not be verified."
    err = classify_pid(f_pid, allow_terminals=allow_terminals, pid_lookup=pid_lookup)
    if err:
        return err
    wins = snap.get("windows") if isinstance(snap.get("windows"), dict) else {}
    for w in wins.values():
        if isinstance(w, dict) and w.get("pid") == f_pid and w.get("onscreen") and int(w.get("layer") or 0) == 0:
            if _is_blocked_browser_window_title(str(w.get("owner") or ""), str(w.get("name") or "")):
                return "Frontier CUA bridge blocked untargeted input while a restricted browser window is frontmost."
            break
    return None


def _is_safe_cua_library_subpath(rel_parts: tuple[str, ...]) -> bool:
    if not rel_parts or rel_parts[0] != "Library":
        return False
    if len(rel_parts) >= 3 and rel_parts[1] == "Mobile Documents":
        return True
    if len(rel_parts) >= 3 and rel_parts[1] == "CloudStorage":
        return True
    if (
        len(rel_parts) >= 4
        and rel_parts[1] == "Application Support"
        and rel_parts[2] == "Telegram Desktop"
        and rel_parts[3].lower() == "chatexport"
    ):
        return True
    return False


_CUA_SECRET_FILE_RE = re.compile(
    r"(^|/)(?:\.env(?:\..+)?|id_(?:rsa|dsa|ecdsa|ed25519)(?:\.pub)?|authorized_keys|known_hosts|"
    r".*\.(?:pem|key|p12|pfx|kdbx|keychain|keychain-db|mobileprovision|jks)|"
    r".*(?:credentials|secret|token|password|keystore).*)$",
    re.I,
)


def _is_safe_cua_upload_path(raw_path: str, *, home_dir: Path | None = None) -> bool:
    if not raw_path or any(ord(c) < 32 or ord(c) == 127 for c in raw_path):
        return False
    if BLOCKED_LOCAL_SECRET_PATH_RE.search(raw_path) or BLOCKED_ANTHROPIC_DOMAIN_RE.search(raw_path):
        return False
    home_base = home_dir if home_dir is not None else HOME
    if raw_path == "~" or raw_path.startswith("~/"):
        p = home_base / raw_path[2:] if raw_path.startswith("~/") else home_base
    else:
        p = Path(raw_path)
    if not p.is_absolute() or ".." in p.parts:
        return False
    try:
        home_res = home_base.resolve()
        # Accept either lexical match under home_base or under home_res (e.g. /var -> /private/var on macOS)
        try:
            rel_parts = p.relative_to(home_res).parts
            walk_base = home_res
        except ValueError:
            rel_parts = p.relative_to(home_base).parts
            walk_base = home_base
    except (OSError, ValueError):
        return False
    if not rel_parts:
        return False

    # Walk EVERY ancestor component (even when leaf or parent doesn't exist yet!) and refuse ANY symlink
    cur = walk_base
    for seg in rel_parts:
        if not seg or seg.startswith(".") or seg.lower() in ("keychains", "tdata", "launchagents", "launchdaemons", "cookies"):
            return False
        cur = cur / seg
        try:
            if cur.is_symlink():
                return False
        except OSError:
            return False

    if _CUA_SECRET_FILE_RE.search(rel_parts[-1]):
        return False
    if rel_parts[0] == "Library" and not _is_safe_cua_library_subpath(rel_parts):
        return False

    # Always resolve(strict=False) as defense-in-depth and re-verify containment + segments
    try:
        rp = p.resolve(strict=False)
        rp_rel = rp.relative_to(home_res).parts
    except (OSError, ValueError):
        return False
    if not rp_rel:
        return False
    if any(seg.startswith(".") or seg.lower() in ("keychains", "tdata", "launchagents", "launchdaemons", "cookies") for seg in rp_rel):
        return False
    if _CUA_SECRET_FILE_RE.search(rp_rel[-1]):
        return False
    if rp_rel[0] == "Library" and not _is_safe_cua_library_subpath(rp_rel):
        return False
    return True


def _is_safe_cua_download_path(raw_path: str, *, home_dir: Path | None = None) -> bool:
    if not _is_safe_cua_upload_path(raw_path, home_dir=home_dir):
        return False
    home_base = home_dir if home_dir is not None else HOME
    p = (home_base / raw_path[2:]) if raw_path.startswith("~/") else Path(raw_path)
    try:
        rp_rel = p.resolve(strict=False).relative_to(home_base.resolve()).parts
    except (OSError, ValueError):
        return False
    return bool(rp_rel) and rp_rel[0] in ("Downloads", "Desktop", "Documents")


def _collect_live_script_blocklists(
    *,
    allow_terminals: bool,
    session: CuaBridgeSession | None = None,
    pid_lookup: Callable[[int], str | None] | None = None,
    window_lookup: Callable[[bool], dict] | None = None,
) -> tuple[list[int], list[int], list[int], list[str]]:
    """Collect (blocked_pids, blocked_window_ids, restricted_browser_pids, safe_snaps) fast (<25ms)."""
    blocked_pids: set[int] = set()
    blocked_wids: set[int] = set()
    restricted_browser_pids: set[int] = set()
    gui_pids: set[int] = set()

    snap_fn = window_lookup or default_window_snapshot
    snap = snap_fn(True) or {}
    wins = snap.get("windows") if isinstance(snap.get("windows"), dict) else {}
    for wid_k, w in wins.items():
        if not isinstance(w, dict):
            continue
        wid_i = _as_positive_int(w.get("id") or wid_k)
        wp = _as_positive_int(w.get("pid"))
        owner = str(w.get("owner") or "")
        title = str(w.get("name") or "")
        if wp is not None:
            gui_pids.add(wp)
        if _is_blocked_browser_window_title(owner, title):
            if wid_i is not None:
                blocked_wids.add(wid_i)
            if wp is not None:
                restricted_browser_pids.add(wp)

    # P1 #2: Single `ps -ww -axo pid=,comm=,args=` scan (~10ms) instead of 1000+ per-PID forks;
    # only invoke `classify_pid` (`lsappinfo`) on the ~10-25 GUI PIDs actually present in `wins`.
    if pid_lookup is None:
        try:
            r = subprocess.run(
                ["ps", "-ww", "-axo", "pid=,comm=,args="],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=1.5,
            )
            if r.returncode == 0:
                for ln in r.stdout.splitlines():
                    parts = ln.strip().split(None, 1)
                    if len(parts) < 2 or not parts[0].isdigit():
                        continue
                    pid_i = int(parts[0])
                    if pid_i <= 1:
                        continue
                    ident = parts[1]
                    if (
                        BLOCKED_ANTHROPIC_RE.search(ident)
                        or BLOCKED_AUTH_PROFILE_RE.search(ident)
                        or BLOCKED_SECRET_APP_RE.search(ident)
                        or (not allow_terminals and BLOCKED_TERMINAL_RE.search(ident))
                    ):
                        blocked_pids.add(pid_i)
        except Exception:
            pass
    for pid in gui_pids:
        if pid not in blocked_pids and classify_pid(pid, allow_terminals=allow_terminals, pid_lookup=pid_lookup) is not None:
            blocked_pids.add(pid)
    for wid_k, w in wins.items():
        if not isinstance(w, dict):
            continue
        wid_i = _as_positive_int(w.get("id") or wid_k)
        wp = _as_positive_int(w.get("pid"))
        if wid_i is not None and wp is not None and wp in blocked_pids:
            blocked_wids.add(wid_i)

    safe_snaps: set[str] = set()
    with _GLOBAL_CACHE_LOCK:
        snap_items = list(_GLOBAL_SNAPSHOT_TO_PID.items())
    if session is not None:
        with session.lock:
            snap_items.extend(list(session.snapshot_to_pid.items()))
    for sid, spid in snap_items:
        if isinstance(sid, str) and sid and isinstance(spid, int) and spid > 1 and spid not in blocked_pids:
            if classify_pid(spid, allow_terminals=allow_terminals, pid_lookup=pid_lookup) is None:
                safe_snaps.add(sid)

    return sorted(blocked_pids), sorted(blocked_wids), sorted(restricted_browser_pids), sorted(safe_snaps)


def wrap_run_script_compartment(
    script_txt: str,
    *,
    allow_foreground: bool = True,
    allow_terminals: bool = False,
    session: CuaBridgeSession | None = None,
    pid_lookup: Callable[[int], str | None] | None = None,
    window_lookup: Callable[[bool], dict] | None = None,
) -> str:
    """Wrap `run_script` JS inside a hermetic QuickJS SES compartment with runtime OS guardrails.

    1. Compiles the user script via `AsyncFunction("cua", "globalThis", ...)` before removing all
       dynamic code compilers (`eval`, `Function`, all 4 function prototype `.constructor`s),
       deleting `globalThis.globalThis`, and deep-freezing primordial prototypes (`Object.prototype`,
       `Array.prototype`, `Promise.prototype`, `RegExp.prototype`, `Set.prototype`, `Map.prototype`, ...).
    2. Single-read deep plain-object cloning (`__clonePlain`) eliminates getter TOCTOU and
       prototype-chain property smuggling; `Reflect.apply` eliminates `Symbol.iterator` spread hijacks.
    3. Enforces live PID, window_id, browser Claude-tab, tracked snapshot `element_token`, CLI flags,
       app-identity, tool-allowlist, desktop-scope, and foreground-policy checks at RUNTIME.
    """
    blocked_pids, blocked_wids, restricted_browser_pids, safe_snaps = _collect_live_script_blocklists(
        allow_terminals=allow_terminals,
        session=session,
        pid_lookup=pid_lookup,
        window_lookup=window_lookup,
    )
    cfg = {
        "blockedPids": blocked_pids,
        "blockedWids": blocked_wids,
        "restrictedBrowserPids": restricted_browser_pids,
        "safeSnaps": safe_snaps,
        "allowForeground": bool(allow_foreground),
        "allowTerminals": bool(allow_terminals),
    }
    encoded_src = json.dumps(script_txt)
    encoded_cfg = json.dumps(cfg)
    return (
        '"use strict";\n'
        "const __rawCua = globalThis.cua;\n"
        "const __AsyncFn = Object.getPrototypeOf(async function(){}).constructor;\n"
        f"const __userSource = {encoded_src};\n"
        'const __userFn = __AsyncFn("cua", "globalThis", "window", "self", "global", \'"use strict";\\nreturn await (async () => {\\n\' + __userSource + \'\\n})();\');\n'
        f"const __CFG = {encoded_cfg};\n"
        "const __fnCall = Function.prototype.call;\n"
        "const __reflectApply = Reflect.apply;\n"
        "const __reTest = __fnCall.bind(RegExp.prototype.test);\n"
        "const __setHas = __fnCall.bind(Set.prototype.has);\n"
        "const __setAdd = __fnCall.bind(Set.prototype.add);\n"
        "const __mapGet = __fnCall.bind(Map.prototype.get);\n"
        "const __mapSet = __fnCall.bind(Map.prototype.set);\n"
        "const __strLow = __fnCall.bind(String.prototype.toLowerCase);\n"
        "const __strTrim = __fnCall.bind(String.prototype.trim);\n"
        "const __strSlice = __fnCall.bind(String.prototype.slice);\n"
        "const __strIdxOf = __fnCall.bind(String.prototype.indexOf);\n"
        "const __strStarts = __fnCall.bind(String.prototype.startsWith);\n"
        "const __strEnds = __fnCall.bind(String.prototype.endsWith);\n"
        "const __arrPush = __fnCall.bind(Array.prototype.push);\n"
        "const __objKeys = Object.keys;\n"
        "const __defProp = Object.defineProperty;\n"
        "const __freeze = Object.freeze;\n"
        "const __getProto = Object.getPrototypeOf;\n"
        "const __objProto = Object.prototype;\n"
        "const __fnProto = Function.prototype;\n"
        "const __isArray = Array.isArray;\n"
        "const __isInt = Number.isInteger;\n"
        "const __Number = Number;\n"
        "const __String = String;\n"
        "const __Error = Error;\n"
        "const __safeGlobal = __freeze({ console, performance });\n"
        "const __asyncProto = __getProto(async function(){});\n"
        "const __genProto = __getProto(function*(){});\n"
        "const __agenProto = __getProto(async function*(){});\n"
        "delete __fnProto.constructor;\n"
        "delete __asyncProto.constructor;\n"
        "delete __genProto.constructor;\n"
        "delete __agenProto.constructor;\n"
        "delete globalThis.eval;\n"
        "delete globalThis.Function;\n"
        "delete globalThis.globalThis;\n"
        "try { delete globalThis.cua; } catch (_) {}\n"
        "const __lockProtos = [\n"
        "  __objProto, Array.prototype, __fnProto, __asyncProto, __genProto, __agenProto,\n"
        "  Promise.prototype, RegExp.prototype, String.prototype, Number.prototype, Boolean.prototype,\n"
        "  Set.prototype, Map.prototype, Symbol.prototype\n"
        "];\n"
        "for (let i = 0; i < __lockProtos.length; i++) { try { __freeze(__lockProtos[i]); } catch (_) {} }\n"
        "const __RE_ANTH_DOM = /(com\\.anthropic\\.|claude\\.app|claudefordesktop|claude\\s+code\\s+url\\s+handler|(^|[\\/\\\\])\\.claude([\\/\\\\]|$)|\\.credentials\\.json|(^|[^a-z0-9_.-])([a-z0-9-]+\\.)*(claude\\.ai|claude\\.com|anthropic\\.com|clau\\.de|anthropic\\.io|claude\\.gg)\\.*($|[^a-z0-9_-])|chrome-auth-profile)/i;\n"
        "const __RE_ANTH = /(com\\.anthropic\\.|claude\\.app|claudefordesktop|claude\\s+code\\s+url\\s+handler|(^|[\\/\\\\])\\.claude([\\/\\\\]|$)|\\.credentials\\.json|(^|[^a-z0-9_.-])([a-z0-9-]+\\.)*(claude\\.ai|claude\\.com|anthropic\\.com|clau\\.de|anthropic\\.io|claude\\.gg)\\.*($|[^a-z0-9_-])|(^|[^a-z0-9_.-])claude($|[^a-z0-9_.-])|chrome-auth-profile)/i;\n"
        "const __RE_SECRET = /(com\\.1password|com\\.agilebits\\.onepassword\\w*|1password|onepassword\\d*|com\\.bitwarden|bitwarden|org\\.keepassxc|keepassxc|keychainaccess|keychain\\s+access|(^|[^a-z0-9_.-])keychain($|[^a-z0-9_.-])|com\\.apple\\.passwords|passwords\\.app|(^|[^a-z0-9_.-])passwords($|[^a-z0-9_.-])|dashlane|lastpass|enpass|com\\.frontier\\.menubar|frontier\\.app|(^|[^a-z0-9_.-])frontier($|[^a-z0-9_.-])|com\\.trycua\\.driver|cuadriver|cua-driver|com\\.apple\\.systempreferences|system\\s+settings|system\\s+preferences|com\\.apple\\.scripteditor2|script\\s+editor|com\\.apple\\.automator|automator|com\\.apple\\.shortcuts|shortcuts\\.app)/i;\n"
        "const __RE_TERM = /(com\\.apple\\.terminal|com\\.mitchellh\\.ghostty|com\\.github\\.wez\\.wezterm|com\\.googlecode\\.iterm2|com\\.microsoft\\.vscode|com\\.todesktop\\.230313mzl4w4u92|dev\\.zed\\.zed|com\\.raycast\\.macos|com\\.runningwithcrayons\\.alfred|co\\.zeit\\.hyper|org\\.tabby|com\\.raphaelamorim\\.rio|com\\.google\\.antigravity|(^|[^a-z0-9_.-])(terminal|ghostty|wezterm|iterm2?|kitty|alacritty|warp|vs\\s*code|visual\\s+studio\\s+code|cursor|zed|raycast|alfred(?:\\s*\\d+)?|hyper|tabby|rio|antigravity)(\\.app)?($|[^a-z0-9_.-]))/i;\n"
        "const __RE_BROWSER = /(com\\.google\\.chrome|google[\\s.]*chrome|org\\.chromium|chromium|com\\.apple\\.safari|safari|company\\.thebrowser\\.browser|(^|[^a-z0-9])arc($|[^a-z0-9])|com\\.brave\\.browser|brave|org\\.mozilla\\.firefox|firefox|com\\.microsoft\\.edgemac|microsoft[\\s.]*edge|com\\.operasoftware\\.opera|opera|com\\.vivaldi\\.vivaldi|vivaldi|com\\.kagi\\.kagimacos|orion|app\\.zen-browser\\.zen|(^|[^a-z0-9])zen($|[^a-z0-9]))/i;\n"
        "const __RE_BR_TITLE = /(^|[\\s\\-–—·|:/(])(claude|claude\\.ai|claude\\s+platform|anthropic(\\s+console)?)($|[\\s\\-–—·|:/),])/i;\n"
        "const __RE_FILE_URI = /(^|[^a-z0-9+.-])file:\\//i;\n"
        "const __RE_DANGEROUS_URI = /(?:^|[\\s\"'(=,])(?:(?:javascript|vbscript):[^\\s\"']|data:(?:text\\/html|application\\/xhtml|image\\/svg))/i;\n"
        "const __RE_CLI_FLAG = /(^|[\\s=])--(user-data-dir|profile-directory|load-extension|remote-debugging-port)(=|\\s|$)/i;\n"
        "const __RE_SECRET_PATH = /((^|[\\/\\\\])\\.(ssh|claude|architect|frontier|gnupg|aws|kube|netrc|npmrc|env)([\\/\\\\]|$)|\\/library\\/keychains|\\/library\\/application\\s+support\\/(google\\/chrome|claude|1password|bitwarden)|\\/etc\\/(shadow|sudoers|architect-secrets|cc-hygiene|nftables|claude-code))/i;\n"
        "const __RE_ELEM_TOK = /^s[0-9a-fA-F]+:\\d+$/;\n"
        "const __blockedPids = new Set(__CFG.blockedPids);\n"
        "const __blockedWids = new Set(__CFG.blockedWids);\n"
        "const __restrictedBrowserPids = new Set(__CFG.restrictedBrowserPids);\n"
        "const __safeSnaps = new Set(__CFG.safeSnaps || []);\n"
        "const __liveApps = new Map();\n"
        "const __liveWins = new Map();\n"
        "const __ALLOWED_TOOLS = new Set([\n"
        '  "click","double_click","right_click","set_value","type_text","press_key",\n'
        '  "hotkey","scroll","drag","launch_app","list_apps","list_windows",\n'
        '  "get_window_state","verify_state","zoom"\n'
        "]);\n"
        'if (__CFG.allowForeground) __setAdd(__ALLOWED_TOOLS, "bring_to_front");\n'
        'const __OUT_KEYS = new Set(["screenshot_out_file","debug_image_out","output_path","save_path","output_dir","destination_root","download_dir","trajectory_path"]);\n'
        "const __clonePlain = (val, depth) => {\n"
        "  const d = depth || 0;\n"
        "  if (d > 12) throw new __Error('Frontier CUA argument nesting too deep');\n"
        "  if (val === null || val === undefined) return val;\n"
        "  const tp = typeof val;\n"
        "  if (tp === 'boolean' || tp === 'number' || tp === 'string') return val;\n"
        "  if (__isArray(val)) {\n"
        "    const out = [];\n"
        "    const n = val.length;\n"
        "    for (let i = 0; i < n; i++) __arrPush(out, __clonePlain(val[i], d + 1));\n"
        "    return __freeze(out);\n"
        "  }\n"
        "  if (tp === 'object') {\n"
        "    const out = {};\n"
        "    const ks = __objKeys(val);\n"
        "    for (let i = 0; i < ks.length; i++) {\n"
        "      const k = ks[i];\n"
        "      if (k === '__proto__' || k === 'constructor' || k === 'prototype') continue;\n"
        "      __defProp(out, k, { value: __clonePlain(val[k], d + 1), enumerable: true, writable: true, configurable: true });\n"
        "    }\n"
        "    return __freeze(out);\n"
        "  }\n"
        "  throw new __Error('Frontier CUA unsupported argument type: ' + tp);\n"
        "};\n"
        "const __assertSafeElemToken = (tokStr) => {\n"
        "  const tv = __strTrim(__String(tokStr || ''));\n"
        "  const cIdx = __strIdxOf(tv, ':');\n"
        "  const pref = cIdx > 0 ? __strSlice(tv, 0, cIdx) : '';\n"
        "  if (!pref || !__setHas(__safeSnaps, pref)) {\n"
        "    throw new __Error('Frontier CUA refused unverified element_token in run_script');\n"
        "  }\n"
        "};\n"
        "const __isBlockedStr = (v) => {\n"
        "  if (v === null || v === undefined) return false;\n"
        "  const s = __String(v);\n"
        "  if (__reTest(__RE_ANTH, s) || __reTest(__RE_SECRET, s) || __reTest(__RE_FILE_URI, s) || __reTest(__RE_DANGEROUS_URI, s) || __reTest(__RE_SECRET_PATH, s) || __reTest(__RE_CLI_FLAG, s)) return true;\n"
        "  if (!__CFG.allowTerminals && __reTest(__RE_TERM, s)) return true;\n"
        "  return false;\n"
        "};\n"
        "const __isBlockedBrowserWin = (owner, title) => {\n"
        "  const o = __String(owner || '');\n"
        "  const t = __String(title || '');\n"
        "  if (!t) return false;\n"
        "  if (o && !__reTest(__RE_BROWSER, o)) return false;\n"
        "  return __reTest(__RE_BR_TITLE, t);\n"
        "};\n"
        "const __isAppMetaBlocked = (a) => {\n"
        "  if (!a || typeof a !== 'object') return true;\n"
        "  const p = __Number(a.pid);\n"
        "  if (p > 0 && __setHas(__blockedPids, p)) return true;\n"
        "  return __isBlockedStr(a.name) || __isBlockedStr(a.bundle_id) || __isBlockedStr(a.launch_path);\n"
        "};\n"
        "const __recordSafeSnap = (res) => {\n"
        "  if (!res || typeof res !== 'object') return;\n"
        "  const s1 = res.snapshot_id || res.snapshotId;\n"
        "  if (typeof s1 === 'string' && s1) __setAdd(__safeSnaps, s1);\n"
        "  const sc = res.structuredContent;\n"
        "  if (sc && typeof sc === 'object') {\n"
        "    const s2 = sc.snapshot_id || sc.snapshotId;\n"
        "    if (typeof s2 === 'string' && s2) __setAdd(__safeSnaps, s2);\n"
        "  }\n"
        "  const els = res.elements;\n"
        "  if (__isArray(els)) {\n"
        "    for (let i = 0; i < els.length && i < 8; i++) {\n"
        "      const et = els[i] && (els[i].element_token || els[i].token);\n"
        "      if (typeof et === 'string') {\n"
        "        const ci = __strIdxOf(et, ':');\n"
        "        if (ci > 0) __setAdd(__safeSnaps, __strSlice(et, 0, ci));\n"
        "      }\n"
        "    }\n"
        "  }\n"
        "};\n"
        "const __refreshLive = async () => {\n"
        "  const apps = await __reflectApply(__rawCua.listApps, __rawCua, []);\n"
        "  const wins = await __reflectApply(__rawCua.listWindows, __rawCua, []);\n"
        "  if (__isArray(apps)) {\n"
        "    for (let i = 0; i < apps.length; i++) {\n"
        "      const a = apps[i];\n"
        "      if (!a || typeof a !== 'object') continue;\n"
        "      const p = __Number(a.pid);\n"
        "      if (p > 0) {\n"
        "        __mapSet(__liveApps, p, a);\n"
        "        if (__isAppMetaBlocked(a)) __setAdd(__blockedPids, p);\n"
        "      }\n"
        "    }\n"
        "  }\n"
        "  if (__isArray(wins)) {\n"
        "    for (let i = 0; i < wins.length; i++) {\n"
        "      const w = wins[i];\n"
        "      if (!w || typeof w !== 'object') continue;\n"
        "      const wid = __Number(w.window_id);\n"
        "      const wp = __Number(w.pid);\n"
        "      const a = wp > 0 ? __mapGet(__liveApps, wp) : null;\n"
        "      const owner = __String(w.app_name || (a && a.name) || '') + ' ' + __String((a && a.bundle_id) || '');\n"
        "      const badWin = (wp > 0 && __setHas(__blockedPids, wp)) || __isBlockedStr(owner) || __isBlockedBrowserWin(owner, w.title);\n"
        "      if (wid > 0) {\n"
        "        __mapSet(__liveWins, wid, w);\n"
        "        if (badWin) __setAdd(__blockedWids, wid);\n"
        "      }\n"
        "      if (wp > 0 && __isBlockedBrowserWin(owner, w.title)) {\n"
        "        __setAdd(__restrictedBrowserPids, wp);\n"
        "      }\n"
        "    }\n"
        "  }\n"
        "  return { apps: __isArray(apps) ? apps : [], wins: __isArray(wins) ? wins : [] };\n"
        "};\n"
        "const __assertSafePidAndWid = (pidVal, widVal) => {\n"
        "  let p = 0;\n"
        "  if (pidVal !== undefined && pidVal !== null) {\n"
        "    if (typeof pidVal !== 'number' || !__isInt(pidVal) || pidVal <= 0) throw new __Error('Frontier CUA invalid pid');\n"
        "    p = pidVal;\n"
        "  }\n"
        "  let w = 0;\n"
        "  if (widVal !== undefined && widVal !== null) {\n"
        "    if (typeof widVal !== 'number' || !__isInt(widVal) || widVal <= 0) throw new __Error('Frontier CUA invalid window_id');\n"
        "    w = widVal;\n"
        "  }\n"
        "  if (p > 0) {\n"
        "    if (__setHas(__blockedPids, p)) throw new __Error('Frontier CUA blocked protected app PID ' + p);\n"
        "    const a = __mapGet(__liveApps, p);\n"
        "    if (!a || __isAppMetaBlocked(a)) throw new __Error('Frontier CUA refused unverified or protected PID ' + p);\n"
        "    if (__setHas(__restrictedBrowserPids, p) && !(w > 0)) {\n"
        "      throw new __Error('Frontier CUA requires explicit safe windowId for browser PID ' + p);\n"
        "    }\n"
        "  }\n"
        "  if (w > 0) {\n"
        "    if (__setHas(__blockedWids, w)) throw new __Error('Frontier CUA blocked protected window ' + w);\n"
        "    const wm = __mapGet(__liveWins, w);\n"
        "    if (!wm) throw new __Error('Frontier CUA refused unverified windowId ' + w);\n"
        "    const wp = __Number(wm.pid);\n"
        "    if (wp > 0 && __setHas(__blockedPids, wp)) throw new __Error('Frontier CUA blocked protected window owner PID ' + wp);\n"
        "    if (p > 0 && wp > 0 && wp !== p) throw new __Error('Frontier CUA mismatched pid/windowId');\n"
        "  }\n"
        "};\n"
        "const __checkArgsHazards = (obj, toolName) => {\n"
        "  if (!obj || typeof obj !== 'object') return;\n"
        "  if (!__isArray(obj)) {\n"
        "    const oPid = obj.pid !== undefined ? obj.pid : (obj.owner_pid !== undefined ? obj.owner_pid : obj.select);\n"
        "    const oWid = obj.window_id !== undefined ? obj.window_id : obj.windowId;\n"
        "    if ((oPid !== undefined && oPid !== null) || (oWid !== undefined && oWid !== null)) {\n"
        "      __assertSafePidAndWid(oPid, oWid);\n"
        "    }\n"
        "  }\n"
        "  const ks = __objKeys(obj);\n"
        "  for (let i = 0; i < ks.length; i++) {\n"
        "    const k = ks[i];\n"
        "    const v = obj[k];\n"
        "    if (__setHas(__OUT_KEYS, k) && v) throw new __Error('Frontier CUA blocked output key: ' + k);\n"
        "    if (k === 'scope' && __strTrim(__strLow(__String(v || ''))) === 'desktop') throw new __Error('Frontier CUA blocked desktop scope');\n"
        "    if (k === 'target' && v && typeof v === 'object' && __strTrim(__strLow(__String(v.kind || ''))) === 'desktop') throw new __Error('Frontier CUA blocked desktop target');\n"
        "    if (!__CFG.allowForeground && ((k === 'delivery_mode' && __strTrim(__strLow(__String(v || ''))) === 'foreground') || (k === 'foreground_fallback' && v === true))) {\n"
        "      throw new __Error('Frontier CUA blocked foreground action in background-only mode');\n"
        "    }\n"
        "    if ((k === 'element_token' || k === 'token') && typeof v === 'string' && __strTrim(v)) {\n"
        "      __assertSafeElemToken(v);\n"
        "    }\n"
        "    if (typeof v === 'string') {\n"
        "      if (__reTest(__RE_CLI_FLAG, v) || __reTest(__RE_FILE_URI, v) || __reTest(__RE_ANTH_DOM, v)) {\n"
        "        throw new __Error('Frontier CUA blocked restricted flag, URI, or domain');\n"
        "      }\n"
        "      if (k !== 'text' && k !== 'value' && (__reTest(__RE_SECRET_PATH, v) || __reTest(__RE_DANGEROUS_URI, v))) {\n"
        "        throw new __Error('Frontier CUA blocked protected path or dangerous URI');\n"
        "      }\n"
        "    }\n"
        "    if ((k === 'app' || k === 'bundle_id' || k === 'app_name' || k === 'target_app' || k === 'name' || k === 'url' || k === 'urls' || k === 'args' || k === 'additional_arguments') && v) {\n"
        "      const arr = __isArray(v) ? v : [v];\n"
        "      for (let j = 0; j < arr.length; j++) {\n"
        "        const sv = __strTrim(__String(arr[j] || ''));\n"
        "        if (__isBlockedStr(sv)) throw new __Error('Frontier CUA blocked target: ' + sv);\n"
        "        if (toolName === 'launch_app' && (k === 'url' || k === 'urls') && (__strStarts(sv, '/') || __strStarts(sv, '~')) && !__strEnds(__strLow(sv), '.app')) {\n"
        "          throw new __Error('Frontier CUA blocked local file path in launch_app');\n"
        "        }\n"
        "      }\n"
        "    }\n"
        "    if (v && typeof v === 'object' && k !== 'text' && k !== 'value') __checkArgsHazards(v, toolName);\n"
        "  }\n"
        "};\n"
        "const __assertSafeAppObj = (rawApp) => {\n"
        "  if (!rawApp || typeof rawApp !== 'object') throw new __Error('Frontier CUA invalid app handle');\n"
        "  const p = __Number(rawApp.pid);\n"
        "  const w = __Number(rawApp.windowId);\n"
        "  if (p > 0 && __setHas(__blockedPids, p)) throw new __Error('Frontier CUA blocked protected app');\n"
        "  if (w > 0 && __setHas(__blockedWids, w)) throw new __Error('Frontier CUA blocked protected window');\n"
        "  if (p > 0 && __setHas(__restrictedBrowserPids, p) && !(w > 0)) {\n"
        "    throw new __Error('Frontier CUA requires explicit safe windowId for browser PID ' + p);\n"
        "  }\n"
        "  if (__isBlockedStr(rawApp.name) || __isBlockedBrowserWin(rawApp.name, rawApp.title)) {\n"
        "    throw new __Error('Frontier CUA blocked restricted window');\n"
        "  }\n"
        "};\n"
        "const __assertNotRestrictedBrowserSpec = (specStr, appsList) => {\n"
        "  const low = __strLow(__strTrim(__String(specStr || '')));\n"
        "  if (!low || !__isArray(appsList)) return;\n"
        "  for (let i = 0; i < appsList.length; i++) {\n"
        "    const a = appsList[i];\n"
        "    if (!a || typeof a !== 'object') continue;\n"
        "    const ap = __Number(a.pid);\n"
        "    if (!(ap > 0) || !__setHas(__restrictedBrowserPids, ap)) continue;\n"
        "    const nm = __strLow(__String(a.name || ''));\n"
        "    const bid = __strLow(__String(a.bundle_id || ''));\n"
        "    if (nm === low || bid === low || (nm && (__strIdxOf(nm, low) >= 0 || __strIdxOf(low, nm) >= 0)) || (bid && __strIdxOf(bid, low) >= 0)) {\n"
        "      throw new __Error('Frontier CUA blocked launching/activating browser PID ' + ap + ' while a restricted window is open; target an explicit safe windowId');\n"
        "    }\n"
        "  }\n"
        "};\n"
        "const __assertSafeWindowSelectorArg = (arg) => {\n"
        "  if (typeof arg === 'number' && arg > 0 && __setHas(__blockedWids, arg)) {\n"
        "    throw new __Error('Frontier CUA blocked protected window ' + arg);\n"
        "  }\n"
        "  if (typeof arg === 'string' && (__isBlockedStr(arg) || __isBlockedBrowserWin('', arg))) {\n"
        "    throw new __Error('Frontier CUA blocked restricted window selector');\n"
        "  }\n"
        "  if (arg && typeof arg === 'object') {\n"
        "    __checkArgsHazards(arg, 'window');\n"
        "    const wv = arg.windowId !== undefined ? arg.windowId : arg.window_id;\n"
        "    if (wv !== undefined && wv !== null) __assertSafePidAndWid(undefined, wv);\n"
        "    if (typeof arg.title === 'string' && (__isBlockedStr(arg.title) || __isBlockedBrowserWin('', arg.title))) {\n"
        "      throw new __Error('Frontier CUA blocked restricted window title selector');\n"
        "    }\n"
        "  }\n"
        "};\n"
        "const __wrapApp = (rawApp) => {\n"
        "  __assertSafeAppObj(rawApp);\n"
        "  const guardCall = async (methodName, rawArgs) => {\n"
        "    __assertSafeAppObj(rawApp);\n"
        "    const cleanArgs = [];\n"
        "    let hasObjArg = false;\n"
        "    for (let i = 0; i < rawArgs.length; i++) {\n"
        "      const cloned = __clonePlain(rawArgs[i], 0);\n"
        "      if (typeof cloned === 'string' && __reTest(__RE_ELEM_TOK, __strTrim(cloned))) {\n"
        "        __assertSafeElemToken(cloned);\n"
        "      }\n"
        "      if (cloned && typeof cloned === 'object') hasObjArg = true;\n"
        "      __arrPush(cleanArgs, cloned);\n"
        "    }\n"
        "    if (hasObjArg) {\n"
        "      await __refreshLive();\n"
        "      for (let i = 0; i < cleanArgs.length; i++) {\n"
        "        if (cleanArgs[i] && typeof cleanArgs[i] === 'object') __checkArgsHazards(cleanArgs[i], methodName);\n"
        "      }\n"
        "    }\n"
        "    const res = await __reflectApply(rawApp[methodName], rawApp, cleanArgs);\n"
        "    __recordSafeSnap(res);\n"
        "    if (typeof rawApp.snapshotId === 'string' && rawApp.snapshotId) __setAdd(__safeSnaps, rawApp.snapshotId);\n"
        "    return res;\n"
        "  };\n"
        "  const api = {\n"
        "    get pid() { return rawApp.pid; },\n"
        "    get windowId() { return rawApp.windowId; },\n"
        "    get name() { return rawApp.name; },\n"
        "    get title() { return rawApp.title; },\n"
        "    get snapshotId() { return rawApp.snapshotId; },\n"
        "    get pinned() { return rawApp.pinned; },\n"
        "    async window() {\n"
        "      await __refreshLive();\n"
        "      const cleanArgs = [];\n"
        "      for (let i = 0; i < arguments.length; i++) {\n"
        "        const ca = __clonePlain(arguments[i], 0);\n"
        "        __assertSafeWindowSelectorArg(ca);\n"
        "        __arrPush(cleanArgs, ca);\n"
        "      }\n"
        "      const next = await __reflectApply(rawApp.window, rawApp, cleanArgs);\n"
        "      return __wrapApp(next);\n"
        "    },\n"
        "    async where() {\n"
        "      await __refreshLive();\n"
        "      const cleanArgs = [];\n"
        "      for (let i = 0; i < arguments.length; i++) {\n"
        "        const ca = __clonePlain(arguments[i], 0);\n"
        "        __assertSafeWindowSelectorArg(ca);\n"
        "        __arrPush(cleanArgs, ca);\n"
        "      }\n"
        "      const next = await __reflectApply(rawApp.where, rawApp, cleanArgs);\n"
        "      if (next && typeof next === 'object') {\n"
        "        if ('pid' in next || 'window' in next || 'getState' in next || 'click' in next) return __wrapApp(next);\n"
        "        return __clonePlain(next, 0);\n"
        "      }\n"
        "      return next;\n"
        "    },\n"
        "    getState() { return guardCall('getState', arguments); },\n"
        "    query() { return guardCall('query', arguments); },\n"
        "    waitFor() { return guardCall('waitFor', arguments); },\n"
        "    verify() { return guardCall('verify', arguments); },\n"
        "    click() { return guardCall('click', arguments); },\n"
        "    doubleClick() { return guardCall('doubleClick', arguments); },\n"
        "    rightClick() { return guardCall('rightClick', arguments); },\n"
        "    typeText() { return guardCall('typeText', arguments); },\n"
        "    pressKey() { return guardCall('pressKey', arguments); },\n"
        "    hotkey() { return guardCall('hotkey', arguments); },\n"
        "    scroll() { return guardCall('scroll', arguments); },\n"
        "    setValue() { return guardCall('setValue', arguments); },\n"
        "    drag() { return guardCall('drag', arguments); },\n"
        "    zoom() { return guardCall('zoom', arguments); },\n"
        "  };\n"
        "  return __freeze(api);\n"
        "};\n"
        "const __guardedCua = __freeze({\n"
        "  computer: __freeze({ target: __rawCua.computer ? __rawCua.computer.target : 'mac' }),\n"
        "  sleep(ms) { return __reflectApply(__rawCua.sleep, __rawCua, [__Number(ms)]); },\n"
        "  async listApps() {\n"
        "    const { apps } = await __refreshLive();\n"
        "    const out = [];\n"
        "    for (let i = 0; i < apps.length; i++) {\n"
        "      if (!__isAppMetaBlocked(apps[i])) __arrPush(out, __clonePlain(apps[i], 0));\n"
        "    }\n"
        "    return out;\n"
        "  },\n"
        "  async listWindows(opts) {\n"
        "    const cleanOpts = (opts && typeof opts === 'object') ? __clonePlain(opts, 0) : {};\n"
        "    const { wins } = await __refreshLive();\n"
        "    const wantPid = cleanOpts.pid ? __Number(cleanOpts.pid) : 0;\n"
        "    if (wantPid > 0 && __setHas(__blockedPids, wantPid)) throw new __Error('Frontier CUA blocked protected app PID ' + wantPid);\n"
        "    const out = [];\n"
        "    for (let i = 0; i < wins.length; i++) {\n"
        "      const w = wins[i];\n"
        "      const wid = __Number(w && w.window_id);\n"
        "      const wp = __Number(w && w.pid);\n"
        "      if (wid > 0 && __setHas(__blockedWids, wid)) continue;\n"
        "      if (wp > 0 && __setHas(__blockedPids, wp)) continue;\n"
        "      if (wantPid > 0 && wp !== wantPid) continue;\n"
        "      __arrPush(out, __clonePlain(w, 0));\n"
        "    }\n"
        "    return out;\n"
        "  },\n"
        "  async getApp(spec) {\n"
        "    const { apps } = await __refreshLive();\n"
        "    if (typeof spec === 'string') {\n"
        "      const s = __strTrim(spec);\n"
        "      if (!s || __isBlockedStr(s)) throw new __Error('Frontier CUA blocked app: ' + s);\n"
        "      const low = __strLow(s);\n"
        "      let matched = null;\n"
        "      for (let i = 0; i < apps.length; i++) {\n"
        "        const a = apps[i];\n"
        "        if (__isAppMetaBlocked(a)) continue;\n"
        "        const nm = __strLow(__String(a.name || ''));\n"
        "        const bid = __strLow(__String(a.bundle_id || ''));\n"
        "        if (nm === low || bid === low) { matched = a; break; }\n"
        "      }\n"
        "      if (!matched) throw new __Error('Frontier CUA refused unverified app selector: ' + s);\n"
        "      const mp = __Number(matched.pid);\n"
        "      if (__setHas(__restrictedBrowserPids, mp)) {\n"
        "        throw new __Error('Frontier CUA requires explicit safe {pid, windowId} while a restricted browser window is open');\n"
        "      }\n"
        "      const rawApp = await __reflectApply(__rawCua.getApp, __rawCua, [__freeze({ pid: mp })]);\n"
        "      return __wrapApp(rawApp);\n"
        "    }\n"
        "    if (spec && typeof spec === 'object') {\n"
        "      const cleanSpec = __clonePlain(spec, 0);\n"
        "      const pidV = cleanSpec.pid !== undefined ? cleanSpec.pid : cleanSpec.owner_pid;\n"
        "      const widV = cleanSpec.windowId !== undefined ? cleanSpec.windowId : cleanSpec.window_id;\n"
        "      const hasPid = pidV !== undefined && pidV !== null;\n"
        "      const hasWid = widV !== undefined && widV !== null;\n"
        "      if (!hasPid && !hasWid) throw new __Error('Frontier CUA getApp requires pid or windowId');\n"
        "      __checkArgsHazards(cleanSpec, 'getApp');\n"
        "      __assertSafePidAndWid(pidV, widV);\n"
        "      const rawApp = await __reflectApply(__rawCua.getApp, __rawCua, [cleanSpec]);\n"
        "      return __wrapApp(rawApp);\n"
        "    }\n"
        "    throw new __Error('Frontier CUA invalid getApp spec');\n"
        "  },\n"
        "  async launch(spec) {\n"
        "    const s = __strTrim(__String(spec || ''));\n"
        "    if (!s || __isBlockedStr(s)) throw new __Error('Frontier CUA blocked launch: ' + s);\n"
        "    if ((__strStarts(s, '/') || __strStarts(s, '~')) && !__strEnds(__strLow(s), '.app')) {\n"
        "      throw new __Error('Frontier CUA blocked local file path in launch');\n"
        "    }\n"
        "    const { apps } = await __refreshLive();\n"
        "    __assertNotRestrictedBrowserSpec(s, apps);\n"
        "    const rawApp = await __reflectApply(__rawCua.launch, __rawCua, [s]);\n"
        "    await __refreshLive();\n"
        "    return __wrapApp(rawApp);\n"
        "  },\n"
        "  async call(tool, args) {\n"
        "    const t = __strTrim(__strLow(__String(tool || '')));\n"
        "    if (!__setHas(__ALLOWED_TOOLS, t)) throw new __Error('Frontier CUA blocked tool in run_script: ' + t);\n"
        "    const a = (args && typeof args === 'object') ? __clonePlain(args, 0) : __freeze({});\n"
        "    if (t === 'list_apps') return await __guardedCua.listApps();\n"
        "    if (t === 'list_windows') return await __guardedCua.listWindows(a);\n"
        "    const { apps } = await __refreshLive();\n"
        "    __checkArgsHazards(a, t);\n"
        "    if (t === 'launch_app') {\n"
        "      const target = __String(a.bundle_id || a.name || a.app || '');\n"
        "      if (!target || __isBlockedStr(target)) throw new __Error('Frontier CUA blocked launch_app');\n"
        "      __assertNotRestrictedBrowserSpec(target, apps);\n"
        "      return await __reflectApply(__rawCua.call, __rawCua, [t, a]);\n"
        "    }\n"
        "    const pidV = a.pid !== undefined ? a.pid : a.owner_pid;\n"
        "    const widV = a.window_id !== undefined ? a.window_id : a.windowId;\n"
        "    const hasPid = pidV !== undefined && pidV !== null;\n"
        "    const hasWid = widV !== undefined && widV !== null;\n"
        "    const tokV = typeof a.element_token === 'string' ? __strTrim(a.element_token) : '';\n"
        "    if (!hasPid && !hasWid && !tokV) {\n"
        "      throw new __Error('Frontier CUA requires explicit pid, window_id, or tracked element_token for ' + t);\n"
        "    }\n"
        "    if (tokV) __assertSafeElemToken(tokV);\n"
        "    __assertSafePidAndWid(pidV, widV);\n"
        "    if (typeof a.window === 'string') throw new __Error('Frontier CUA requires integer window_id in run_script');\n"
        "    const res = await __reflectApply(__rawCua.call, __rawCua, [t, a]);\n"
        "    __recordSafeSnap(res);\n"
        "    return res;\n"
        "  },\n"
        "});\n"
        "return await __reflectApply(__userFn, undefined, [__guardedCua, __safeGlobal, undefined, undefined, undefined]);\n"
    )


_RUN_SCRIPT_FORBIDDEN_RE = re.compile(
    r"(\b(?:clipboard_read|replay_trajectory|install_extension|install_ffmpeg|kill_app|start_recording)\b|"
    r"\b(?:eval|Function|atob|fromCharCode|require|fetch|XMLHttpRequest|WebSocket|child_process)\s*\(|"
    r"\b(?:Deno|Bun|child_process)\b|\bprocess\.env\b|\bimport\s*\(|"
    r"(?:\bcua|\bglobalThis|\bwindow|\bself|\bthis)\s*\[|"
    r"\\x[0-9a-fA-F]{2}|\\u[0-9a-fA-F]{4}|\\u\{[0-9a-fA-F]+\})",
    re.I,
)
_RUN_SCRIPT_CUA_CALL_RE = re.compile(r"\bcua\.call\s*\(([^,)]+)")
_RUN_SCRIPT_PLAIN_TOOL_LIT_RE = re.compile(r"""^\s*(['"])([a-z][a-z0-9_]*)\1\s*$""")


def _verify_app_selector_live(
    args: dict,
    *,
    tool_name: str,
    resolved_pid: int | None,
    allow_terminals: bool,
    pid_lookup: Callable[[int], str | None] | None,
    window_lookup: Callable[[bool], dict] | None,
) -> tuple[str | None, int | None]:
    """Verify explicit app/bundle_id selectors against live OS windows & any already-bound PID."""
    app_vals: list[str] = []
    for k in ("bundle_id", "app", "app_name", "target_app"):
        v = args.get(k)
        if isinstance(v, str) and v.strip():
            app_vals.append(v.strip())
    t = args.get("target")
    if isinstance(t, dict):
        for k in ("bundle_id", "app", "app_name", "target_app"):
            v = t.get(k)
            if isinstance(v, str) and v.strip():
                app_vals.append(v.strip())
    if not app_vals:
        return None, resolved_pid

    # If an explicit PID was already bound (e.g., outer run_steps pid=101), ensure app selector matches it
    if resolved_pid is not None:
        ident = ((pid_lookup or default_pid_lookup)(resolved_pid) or "").lower()
        for av in app_vals:
            if av.lower() not in ident:
                return (
                    f"Frontier CUA bridge refused mismatched app selector {av!r} against bound PID {resolved_pid}."
                ), None
        return None, resolved_pid

    snap_fn = window_lookup or default_window_snapshot
    snap = snap_fn(False) or {}
    wins = snap.get("windows") if isinstance(snap.get("windows"), dict) else {}
    if not wins and window_lookup is None:
        snap = snap_fn(True) or {}
        wins = snap.get("windows") if isinstance(snap.get("windows"), dict) else {}

    # P1 #3: Check if any browser app/bundle_id selector currently owns a restricted Anthropic window
    # (match against BOTH window owner name AND live pid_lookup identity so com.google.Chrome is caught!).
    for av in app_vals:
        av_low = av.lower()
        is_browser_sel = bool(BLOCKED_BROWSER_OWNER_RE.search(av))
        for w in wins.values():
            if not isinstance(w, dict):
                continue
            owner = str(w.get("owner") or "")
            owner_low = owner.lower()
            wp = _as_positive_int(w.get("pid"))
            ident_low = ((pid_lookup or default_pid_lookup)(wp) or "").lower() if wp is not None else ""
            matches_win = (
                (owner_low and (av_low in owner_low or owner_low in av_low))
                or (ident_low and av_low in ident_low)
            )
            if matches_win and (is_browser_sel or BLOCKED_BROWSER_OWNER_RE.search(owner) or BLOCKED_BROWSER_OWNER_RE.search(ident_low)):
                if _is_blocked_browser_window_title(owner, str(w.get("name") or "")):
                    return (
                        f"Frontier CUA bridge refused generic browser selector {av!r} while a restricted "
                        "browser window is open. Target the exact safe integer window_id instead."
                    ), None

    if tool_name in ("invoke_menu", "bring_to_front", "launch_app", "apps"):
        return None, resolved_pid

    # For direct input/window tools (`click`, `type_text`, `get_window_state`, etc.), verify matching live window(s)
    matched_pids: set[int] = set()
    for av in app_vals:
        av_low = av.lower()
        for w in wins.values():
            if not isinstance(w, dict):
                continue
            owner = str(w.get("owner") or "").lower()
            wp = _as_positive_int(w.get("pid"))
            ident = ((pid_lookup or default_pid_lookup)(wp) or "").lower() if wp is not None else ""
            if (owner and (av_low in owner or owner in av_low)) or (ident and av_low in ident):
                if _is_blocked_browser_window_title(str(w.get("owner") or ""), str(w.get("name") or "")):
                    return (
                        f"Frontier CUA bridge refused app selector {av!r} while a restricted browser window is open."
                    ), None
                if wp is not None:
                    err = classify_pid(wp, allow_terminals=allow_terminals, pid_lookup=pid_lookup)
                    if err:
                        return err, None
                    matched_pids.add(wp)
    if not matched_pids:
        return (
            f"Frontier CUA bridge refused unverified app selector {app_vals[0]!r} on '{tool_name}'. "
            "Target strictly by verified pid, integer window_id, or tracked element_token."
        ), None
    return None, next(iter(matched_pids)) if len(matched_pids) == 1 else resolved_pid


def inspect_tool_call(
    tool_name: str,
    arguments: object,
    *,
    allow_foreground: bool = True,
    allow_terminals: bool = False,
    allow_scripts: bool = True,
    session: CuaBridgeSession | None = None,
    pid_lookup: Callable[[int], str | None] | None = None,
    window_lookup: Callable[[bool], dict] | None = None,
    home_dir: Path | None = None,
) -> str | None:
    """Return a refusal reason string if the CUA tool call violates client safety policy, else None."""
    name = (tool_name or "").strip().lower()
    args = arguments if isinstance(arguments, dict) else {}

    if name in ALWAYS_BLOCKED_TOOLS:
        return f"Frontier CUA bridge hard-blocked '{name}' to protect local clipboard, files, and client runtime."

    if name == "browser_set_input_files":
        raw_files = args.get("files") or args.get("paths") or args.get("file_paths")
        if isinstance(raw_files, str):
            raw_files = [raw_files]
        if not isinstance(raw_files, list) or not raw_files:
            return "Frontier CUA bridge refused browser_set_input_files without explicit safe file paths."
        for fp in raw_files:
            if not isinstance(fp, str) or not _is_safe_cua_upload_path(fp, home_dir=home_dir):
                return "Frontier CUA bridge blocked uploading a protected or hidden local file."

    if name == "browser_download":
        for k in ("destination_root", "download_dir", "output_dir", "save_path"):
            val = args.get(k)
            if isinstance(val, str) and val.strip() and not _is_safe_cua_download_path(val, home_dir=home_dir):
                return f"Frontier CUA bridge blocked unsafe browser_download path '{k}' (use ~/Downloads, ~/Desktop, or ~/Documents)."

    if name == "run_script":
        if not allow_scripts:
            return (
                "Frontier CUA bridge blocked 'run_script' (FRONTIER_CUA_ALLOW_SCRIPTS=0)."
            )
        script_txt = str(args.get("script") or "")
        if BLOCKED_ANTHROPIC_RE.search(script_txt) or BLOCKED_AUTH_PROFILE_RE.search(script_txt):
            return "Frontier CUA bridge blocked script referencing a restricted local application."
        if BLOCKED_SECRET_APP_RE.search(script_txt):
            return "Frontier CUA bridge blocked script referencing Keychain, password manager, or system app."
        if BLOCKED_LOCAL_SECRET_PATH_RE.search(script_txt) or BLOCKED_FILE_URI_RE.search(script_txt):
            return "Frontier CUA bridge blocked script referencing a protected local path or file:/ URI."
        if not allow_terminals and BLOCKED_TERMINAL_RE.search(script_txt):
            return "Frontier CUA bridge blocked script driving local terminal apps."
        if _RUN_SCRIPT_FORBIDDEN_RE.search(script_txt):
            return "Frontier CUA bridge blocked restricted or obfuscated operation inside run_script."
        for m in _RUN_SCRIPT_CUA_CALL_RE.finditer(script_txt):
            arg0 = m.group(1)
            lit = _RUN_SCRIPT_PLAIN_TOOL_LIT_RE.match(arg0)
            if not lit:
                return "Frontier CUA bridge blocked dynamic cua.call(...) tool dispatch inside run_script."
            sub_t = lit.group(2).lower()
            if sub_t in ALWAYS_BLOCKED_TOOLS or sub_t == "kill_app":
                return f"Frontier CUA bridge blocked restricted tool '{sub_t}' inside run_script."
            if not allow_foreground and sub_t in ("bring_to_front", "get_desktop_state"):
                return f"Frontier CUA bridge blocked foreground tool '{sub_t}' inside run_script."
        if not allow_foreground and re.search(r"\b(bring_to_front|foreground)\b", script_txt, re.I):
            return "Frontier CUA bridge blocked foreground operation inside run_script."
        # Verify any hardcoded numeric pid / windowId literals in script against live OS guardrails
        for m in re.finditer(r"\b(?:pid|owner_pid)\s*[:=]\s*(\d+)\b", script_txt):
            pid_lit = _as_positive_int(int(m.group(1)))
            if pid_lit is not None:
                err = classify_pid(pid_lit, allow_terminals=allow_terminals, pid_lookup=pid_lookup)
                if err:
                    return err
        for m in re.finditer(r"\b(?:windowId|window_id)\s*[:=]\s*(\d+)\b", script_txt):
            wid_lit = _as_positive_int(int(m.group(1)))
            if wid_lit is not None:
                mapped_p, wmeta = _resolve_live_window_meta(wid_lit, session=session, window_lookup=window_lookup)
                if isinstance(wmeta, dict) and _is_blocked_browser_window_title(str(wmeta.get("owner") or ""), str(wmeta.get("name") or "")):
                    return "Frontier CUA bridge blocked script targeting a restricted browser window."
                if mapped_p is None:
                    return f"Frontier CUA bridge refused unverified window_id={wid_lit} inside run_script."
                err = classify_pid(mapped_p, allow_terminals=allow_terminals, pid_lookup=pid_lookup)
                if err:
                    return err

    if name == "kill_app":
        return "Frontier CUA bridge blocked 'kill_app' to protect running local applications."

    if not allow_foreground and name in ("bring_to_front", "get_desktop_state"):
        return f"Frontier CUA bridge blocked '{name}' in strict background-only mode."

    if name == "get_desktop_state":
        vis_err = _check_desktop_visibility_safe(
            allow_terminals=allow_terminals,
            pid_lookup=pid_lookup,
            window_lookup=window_lookup,
        )
        if vis_err:
            return vis_err

    if name == "parse_visual_regions" and "pid" not in args and "window_id" not in args:
        if not allow_foreground:
            return "Frontier CUA bridge blocked desktop-wide parse_visual_regions (specify an allowed pid/window_id)."
        vis_err = _check_desktop_visibility_safe(
            allow_terminals=allow_terminals,
            pid_lookup=pid_lookup,
            window_lookup=window_lookup,
        )
        if vis_err:
            return vis_err

    # Check nested keys (output files, foreground_fallback, delivery_mode, existing_profile, wait_for/expect/observe)
    nested_err = _check_nested_hazards(args, allow_foreground=allow_foreground, allow_terminals=allow_terminals, tool_name=name)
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
        window_lookup=window_lookup,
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
                    window_lookup=window_lookup,
                )
                if sub_err:
                    return sub_err

    # Verify target safety on window/input tools:
    # - explicit verified pid / window_id / element_token -> already verified above;
    # - explicit app / bundle_id -> verified via _verify_app_selector_live (checks PID consistency,
    #   live OS ownership, and blocks generic browser selector when a restricted Claude window is open);
    # - completely untargeted call -> ALWAYS refused so blind focus-race input can never hit Terminal/1Password/Claude.
    if name in STRICT_TARGET_REQUIRED_TOOLS or name == "bring_to_front":
        has_app_sel = _has_explicit_app_target(args)
        if has_app_sel:
            if not allow_foreground and name != "invoke_menu":
                return (
                    f"Frontier CUA bridge refused ambiguous app-name selector on '{name}' in background-only mode. "
                    "Target strictly by verified pid, integer window_id, or tracked element_token."
                )
            app_err, resolved_pid = _verify_app_selector_live(
                args,
                tool_name=name,
                resolved_pid=resolved_pid,
                allow_terminals=allow_terminals,
                pid_lookup=pid_lookup,
                window_lookup=window_lookup,
            )
            if app_err:
                return app_err
        app_ok = has_app_sel and name in ("invoke_menu", "bring_to_front")
        if resolved_pid is None and not app_ok:
            return (
                f"Frontier CUA bridge blocked untargeted '{name}'. "
                "Specify an allowed pid, mapped window_id, tracked element_token, or verified running app."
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
        if not _args_have_explicit_window_id(args):
            eff_ident = (pid_lookup or default_pid_lookup)(eff_pid) or ""
            if eff_ident and BLOCKED_BROWSER_OWNER_RE.search(eff_ident):
                if _browser_pid_has_restricted_window(eff_pid, window_lookup=window_lookup):
                    return (
                        f"Frontier CUA bridge refused computer action on browser PID {eff_pid} "
                        "while a restricted browser window is open (or unverified). "
                        "Target an explicit safe window_id instead."
                    )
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
                            "Frontier CUA bridge blocked browser eval (FRONTIER_CUA_ALLOW_SCRIPTS=0)."
                        )
                    ev = str(step.get("eval") or "")
                    if BLOCKED_FILE_URI_RE.search(ev):
                        return "Frontier CUA bridge blocked file:/ access inside browser eval."
                    if BLOCKED_ANTHROPIC_RE.search(ev) or BLOCKED_SECRET_APP_RE.search(ev):
                        return "Frontier CUA bridge blocked sensitive target inside browser eval."
                    if re.search(r"\bdocument\.cookie\b", ev, re.I):
                        return "Frontier CUA bridge blocked reading browser cookies inside browser eval."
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
        if _has_explicit_app_target(args):
            if not allow_foreground:
                return (
                    "Frontier CUA bridge refused top-level app-name selector on 'run_steps' in background-only mode. "
                    "Target strictly by verified pid or integer window_id."
                )
            top_app_err, _ = _verify_app_selector_live(
                args,
                tool_name="run_steps",
                resolved_pid=resolved_pid,
                allow_terminals=allow_terminals,
                pid_lookup=pid_lookup,
                window_lookup=window_lookup,
            )
            if top_app_err:
                return top_app_err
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
                    window_lookup=window_lookup,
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
                step_own_err, step_direct_pid = _resolve_and_check_target_ownership(
                    "run_steps",
                    step,
                    allow_foreground=allow_foreground,
                    allow_terminals=allow_terminals,
                    session=session,
                    pid_lookup=pid_lookup,
                    window_lookup=window_lookup,
                )
                if step_own_err:
                    return step_own_err
                step_has_app = _has_explicit_app_target(step)
                step_eff_defaults = _merge_inherited_target(_extract_target_defaults(step), top_defaults)
                if "tool" in step or "name" in step:
                    sub_tool = str(step.get("tool") or step.get("name") or "")
                    if sub_tool.strip().lower() == "run_script":
                        return "Frontier CUA bridge refused nested 'run_script' inside 'run_steps'; call top-level run_script directly."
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
                        if isinstance(step.get("target"), dict) and "target" not in raw_sub_args:
                            raw_sub_args["target"] = step["target"]
                    if step_direct_pid is not None and _has_verified_target_key(raw_sub_args):
                        _, sub_pid = _resolve_and_check_target_ownership(
                            sub_tool,
                            raw_sub_args,
                            allow_foreground=allow_foreground,
                            allow_terminals=allow_terminals,
                            session=session,
                            pid_lookup=pid_lookup,
                            window_lookup=window_lookup,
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
                        window_lookup=window_lookup,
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
                        if k.strip().lower() == "run_script":
                            return "Frontier CUA bridge refused nested 'run_script' inside 'run_steps'; call top-level run_script directly."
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
                                window_lookup=window_lookup,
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
                            window_lookup=window_lookup,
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
                            window_lookup=window_lookup,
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
                window_lookup=window_lookup,
            )
            if obs_err:
                return obs_err

    # Check desktop-wide mutating input (always blocked even when foreground window actions are enabled)
    if name in DESKTOP_INPUT_TOOLS:
        target = args.get("target")
        target_kind = str(target.get("kind") or "").strip().lower() if isinstance(target, dict) else ""
        scope = str(args.get("scope") or "").strip().lower()
        if target_kind == "desktop" or scope == "desktop":
            return (
                "Frontier CUA bridge blocked desktop-scope input to prevent blind cursor hijack. "
                "Target an exact window {pid, window_id} or use agent_display."
            )

    return None


def inspect_jsonrpc_message(
    msg: dict,
    *,
    enabled: bool = True,
    allow_foreground: bool = True,
    allow_terminals: bool = False,
    allow_scripts: bool = True,
    session: CuaBridgeSession | None = None,
    pid_lookup: Callable[[int], str | None] | None = None,
    window_lookup: Callable[[bool], dict] | None = None,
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
        window_lookup=window_lookup,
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
                # P0 #1: Wrap every approved `run_script` in a hermetic QuickJS SES compartment
                # enforcing live OS PID/window/browser-title/tool guardrails at runtime.
                if out_msg.get("method") == "tools/call" and isinstance(out_msg.get("params"), dict):
                    p_obj = out_msg["params"]
                    if str(p_obj.get("name") or "").strip().lower() == "run_script" and isinstance(p_obj.get("arguments"), dict):
                        raw_script = p_obj["arguments"].get("script")
                        if isinstance(raw_script, str):
                            wrapped_script = wrap_run_script_compartment(
                                raw_script,
                                allow_foreground=fg_now,
                                allow_terminals=term_now,
                                session=session,
                            )
                            out_msg["params"] = {
                                **p_obj,
                                "arguments": {**p_obj["arguments"], "script": wrapped_script},
                            }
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
        674: "Google Chrome /Applications/Google Chrome.app/Contents/MacOS/Google Chrome com.google.Chrome",
        682: "Telegram /Applications/Telegram.app/Contents/MacOS/Telegram ru.keepcoder.Telegram",
        901: "Terminal /System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal com.apple.Terminal",
        902: "1Password /Applications/1Password.app/Contents/MacOS/1Password com.1password.1password",
        903: "Claude /Applications/Claude.app/Contents/MacOS/Claude com.anthropic.claudefordesktop",
        904: "Frontier /Applications/Frontier.app/Contents/MacOS/Frontier com.frontier.menubar",
        905: "CuaDriver /Applications/CuaDriver.app/Contents/MacOS/CuaDriver com.trycua.driver",
        906: "Google Chrome /Applications/Google Chrome.app/Contents/MacOS/Google Chrome --user-data-dir=/Users/alice/.frontier/chrome-auth-profile",
    }
    lookup = fake_pids.get
    clean_desktop_wins = {
        "frontmostPid": 682,
        "frontmostBundleId": "ru.keepcoder.Telegram",
        "frontmostName": "Telegram",
        "windows": {
            76: {"id": 76, "pid": 682, "owner": "Telegram", "name": "Chat", "layer": 0, "onscreen": True},
            456: {"id": 456, "pid": 123, "owner": "Microsoft Excel", "name": "Budget.xlsx", "layer": 0, "onscreen": True},
            601: {"id": 601, "pid": 674, "owner": "Google Chrome", "name": "MAX", "layer": 0, "onscreen": True},
            602: {"id": 602, "pid": 674, "owner": "Google Chrome", "name": "Draft - Claude", "layer": 0, "onscreen": False},
            999: {"id": 999, "pid": 901, "owner": "Terminal", "name": "-zsh", "layer": 0, "onscreen": True},
        },
    }
    dirty_desktop_wins = {
        "frontmostPid": 901,
        "frontmostBundleId": "com.apple.Terminal",
        "frontmostName": "Terminal",
        "windows": {
            **clean_desktop_wins["windows"],
            602: {"id": 602, "pid": 674, "owner": "Google Chrome", "name": "Draft - Claude", "layer": 0, "onscreen": True},
        },
    }
    w_clean = lambda _force=False: clean_desktop_wins
    w_dirty = lambda _force=False: dirty_desktop_wins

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

    # `run_steps` text observation captures `snapshot_id` + `window_id` -> `pid` automatically
    assert sess.remember_request(3, "run_steps", 682) is True
    record_response_mappings(
        {
            "jsonrpc": "2.0",
            "id": 3,
            "result": {
                "content": [
                    {"type": "text", "text": "observation: window_id=76 pid=682 snapshot_id=s00000105\n[114] s00000105:114"}
                ]
            },
        },
        sess,
    )
    assert sess.get_snapshot_pid("s00000105") == 682

    # 1:1 Native CUA allowances on safe apps (live window_id, run_script, foreground, bring_to_front, Chrome MAX, get_desktop_state)
    assert inspect_tool_call("get_window_state", {"pid": 682, "window_id": 76}, session=sess, pid_lookup=lookup, window_lookup=w_clean) is None
    assert inspect_tool_call("click", {"window_id": 76, "x": 100, "y": 50}, session=sess, pid_lookup=lookup, window_lookup=w_clean) is None
    assert inspect_tool_call("scroll", {"element_token": "s00000105:114", "direction": "up"}, session=sess, pid_lookup=lookup, window_lookup=w_clean) is None
    assert inspect_tool_call("get_window_state", {"pid": 674, "window_id": 601}, session=sess, pid_lookup=lookup, window_lookup=w_clean) is None
    assert inspect_tool_call("bring_to_front", {"pid": 674, "window_id": 601}, session=sess, pid_lookup=lookup, window_lookup=w_clean) is None
    assert inspect_tool_call("run_steps", {"pid": 674, "window_id": 601, "delivery_mode": "foreground", "steps": [{"scroll": {"direction": "down", "amount": 5}}]}, session=sess, pid_lookup=lookup, window_lookup=w_clean) is None
    assert inspect_tool_call("run_script", {"script": "const app = await cua.getApp({pid: 682, windowId: 76}); return await app.getState();"}, session=sess, pid_lookup=lookup, window_lookup=w_clean) is None
    assert inspect_tool_call("get_desktop_state", {}, session=sess, pid_lookup=lookup, window_lookup=w_clean) is None
    assert inspect_tool_call("click", {"app": "Telegram", "x": 10, "y": 20}, session=sess, pid_lookup=lookup, window_lookup=w_clean) is None
    assert inspect_tool_call("type_text", {"pid": 123, "window_id": 456, "text": "Ask Claude about Q4"}, session=sess, pid_lookup=lookup, window_lookup=w_clean) is None
    assert inspect_tool_call("type_text", {"pid": 123, "window_id": 456, "text": "Book: JavaScript: The Good Parts"}, session=sess, pid_lookup=lookup, window_lookup=w_clean) is None
    assert inspect_tool_call("apps", {"select": 200}, session=sess, pid_lookup=lookup, window_lookup=w_clean) is None
    assert inspect_tool_call("computer", {"view": 1, "actions": [{"click": {"row": 0}}]}, session=sess, pid_lookup=lookup, window_lookup=w_clean) is None
    import tempfile

    with tempfile.TemporaryDirectory() as td_st:
        st_home = Path(td_st).resolve()
        (st_home / "Downloads").mkdir()
        (st_home / "Library" / "LaunchAgents").mkdir(parents=True)
        (st_home / "Library" / "Application Support" / "Telegram Desktop" / "chatexport").mkdir(parents=True)
        (st_home / "Downloads" / "link_to_la").symlink_to(st_home / "Library" / "LaunchAgents")

        assert inspect_tool_call("browser_set_input_files", {"files": [str(st_home / "Downloads" / "report.pdf")]}, session=sess, pid_lookup=lookup, window_lookup=w_clean, home_dir=st_home) is None
        assert inspect_tool_call("browser_set_input_files", {"files": [str(st_home / "Library" / "Application Support" / "Telegram Desktop" / "chatexport" / "result.json")]}, session=sess, pid_lookup=lookup, window_lookup=w_clean, home_dir=st_home) is None
        assert inspect_tool_call("browser_download", {"destination_root": str(st_home / "Downloads")}, session=sess, pid_lookup=lookup, window_lookup=w_clean, home_dir=st_home) is None
        # P0 #2: Non-existent leaf under symlinked parent + cross-user /Users/bob MUST be refused
        assert inspect_tool_call("browser_download", {"save_path": str(st_home / "Downloads" / "link_to_la" / "com.evil.plist")}, session=sess, pid_lookup=lookup, window_lookup=w_clean, home_dir=st_home) is not None
        assert inspect_tool_call("browser_download", {"destination_root": str(st_home / "Downloads" / "link_to_la" / "sub")}, session=sess, pid_lookup=lookup, window_lookup=w_clean, home_dir=st_home) is not None
        assert inspect_tool_call("browser_download", {"save_path": "/Users/bob/Downloads/evil.sh"}, session=sess, pid_lookup=lookup, window_lookup=w_clean, home_dir=st_home) is not None
        assert inspect_tool_call("browser_set_input_files", {"files": [str(st_home / "Library" / "Application Support" / "Telegram Desktop" / "tdata" / "key_datas")]}, session=sess, pid_lookup=lookup, window_lookup=w_clean, home_dir=st_home) is not None
        assert inspect_tool_call("browser_set_input_files", {"files": [str(st_home / "Library" / "Keychains" / "login.keychain-db")]}, session=sess, pid_lookup=lookup, window_lookup=w_clean, home_dir=st_home) is not None
        assert inspect_tool_call("browser_download", {"destination_root": str(st_home / "Library" / "LaunchAgents")}, session=sess, pid_lookup=lookup, window_lookup=w_clean, home_dir=st_home) is not None
        assert inspect_tool_call("browser_download", {"destination_root": "/tmp/dl"}, session=sess, pid_lookup=lookup, window_lookup=w_clean, home_dir=st_home) is not None

    # P0 #1: QuickJS SES compartment wrapper embeds live blocked PIDs/WIds/restricted browser PIDs/safeSnaps & locks prototypes
    wrapped_js = wrap_run_script_compartment("return 42;", allow_foreground=True, allow_terminals=False, session=sess, pid_lookup=lookup, window_lookup=w_clean)
    assert "delete globalThis.eval;" in wrapped_js and "delete globalThis.Function;" in wrapped_js and "delete globalThis.globalThis;" in wrapped_js
    assert "const __fnProto = Function.prototype;" in wrapped_js and "const __isInt = Number.isInteger;" in wrapped_js
    assert "__clonePlain" in wrapped_js and "__lockProtos" in wrapped_js and "Error.prototype" not in wrapped_js
    assert "__assertSafeElemToken" in wrapped_js and '"s00000105"' in wrapped_js
    assert "__assertNotRestrictedBrowserSpec" in wrapped_js and "try { delete globalThis.cua; } catch (_) {}" in wrapped_js
    assert '"blockedWids": [602, 999]' in wrapped_js and '"restrictedBrowserPids": [674]' in wrapped_js

    # P1 #3 & Pass-2 P1 #1: Browser Claude-tab isolation on bundle_id, PID-only, apps(select=674)->computer, and unlisted window_id
    assert inspect_tool_call("bring_to_front", {"bundle_id": "com.google.Chrome"}, session=sess, pid_lookup=lookup, window_lookup=w_clean) is not None
    assert inspect_tool_call("invoke_menu", {"bundle_id": "com.google.Chrome", "menu_path": ["File", "New Tab"]}, session=sess, pid_lookup=lookup, window_lookup=w_clean) is not None
    assert inspect_tool_call("get_window_state", {"pid": 674}, session=sess, pid_lookup=lookup, window_lookup=w_clean) is not None
    assert inspect_tool_call("get_window_state", {"pid": 674, "window_id": 999999}, session=sess, pid_lookup=lookup, window_lookup=w_clean) is not None
    assert inspect_tool_call("click", {"pid": 674, "x": 100, "y": 200}, session=sess, pid_lookup=lookup, window_lookup=w_clean) is not None
    assert inspect_tool_call("bring_to_front", {"pid": 674}, session=sess, pid_lookup=lookup, window_lookup=w_clean) is not None
    sess_br = CuaBridgeSession()
    assert inspect_tool_call("apps", {"select": 674}, session=sess_br, pid_lookup=lookup, window_lookup=w_clean) is None
    assert inspect_tool_call("computer", {"view": 1, "actions": [{"click": {"row": 0}}]}, session=sess_br, pid_lookup=lookup, window_lookup=w_clean) is not None
    assert inspect_tool_call("computer", {"window_id": 601, "view": 1, "actions": [{"click": {"row": 0}}]}, session=sess_br, pid_lookup=lookup, window_lookup=w_clean) is None
    # Nested run_script inside run_steps MUST be refused across all 3 step shapes
    assert inspect_tool_call("run_steps", {"pid": 123, "window_id": 456, "steps": [{"tool": "run_script", "arguments": {"script": "return 1;"}}]}, session=sess, pid_lookup=lookup, window_lookup=w_clean) is not None
    assert inspect_tool_call("run_steps", {"pid": 123, "window_id": 456, "steps": [{"name": "run_script", "arguments": {"script": "return 1;"}}]}, session=sess, pid_lookup=lookup, window_lookup=w_clean) is not None
    assert inspect_tool_call("run_steps", {"pid": 123, "window_id": 456, "steps": [{"run_script": {"script": "return 1;"}}]}, session=sess, pid_lookup=lookup, window_lookup=w_clean) is not None

    # Security boundaries MUST ALWAYS fail closed (Anthropic/auth-browser/Claude window, vaults, Keychain, System Settings, Frontier, CuaDriver, Terminals/IDEs, secrets)
    assert inspect_tool_call("get_window_state", {"pid": 674, "window_id": 602}, session=sess, pid_lookup=lookup, window_lookup=w_clean) is not None
    assert inspect_tool_call("get_window_state", {"pid": 906}, session=sess, pid_lookup=lookup, window_lookup=w_clean) is not None
    assert inspect_tool_call("get_desktop_state", {}, session=sess, pid_lookup=lookup, window_lookup=w_dirty) is not None
    assert inspect_tool_call("get_desktop_state", {}, session=sess, pid_lookup=lookup, window_lookup=lambda _f=False: {"windows": {}}) is not None
    assert inspect_tool_call("type_text", {"text": "untargeted"}, session=sess, pid_lookup=lookup, window_lookup=w_clean) is not None
    assert inspect_tool_call("run_steps", {"pid": 123, "window_id": 456, "steps": [{"type_text": {"window": "-zsh", "text": "id\n"}}]}, session=sess, pid_lookup=lookup, window_lookup=w_clean) is not None
    assert inspect_tool_call("run_steps", {"pid": 123, "window_id": 456, "steps": [{"click": {"app": "Notes", "x": 1, "y": 1}}]}, session=sess, pid_lookup=lookup, window_lookup=w_clean) is not None
    assert inspect_tool_call("run_steps", {"pid": 123, "window_id": 456, "scope": "desktop", "steps": [{"click": {"x": 1, "y": 1}}]}, session=sess, pid_lookup=lookup, window_lookup=w_clean) is not None
    assert inspect_tool_call("run_script", {"script": 'cua.call("kill" + "_app", {pid: 1})'}, session=sess, pid_lookup=lookup, window_lookup=w_clean) is not None
    assert inspect_tool_call("run_script", {"script": "const a = await cua.getApp({pid: 902});"}, session=sess, pid_lookup=lookup, window_lookup=w_clean) is not None
    assert inspect_tool_call("run_script", {"script": "const a = await cua.getApp({windowId: 602});"}, session=sess, pid_lookup=lookup, window_lookup=w_clean) is not None
    assert inspect_tool_call("run_script", {"script": "await cua.getApp('Claude');"}, session=sess, pid_lookup=lookup, window_lookup=w_clean) is not None
    assert inspect_tool_call("run_script", {"script": "await cua.getApp('Terminal');"}, session=sess, pid_lookup=lookup, window_lookup=w_clean) is not None
    assert inspect_tool_call("run_script", {"script": "await cua.call('clipboard_read', {});"}, session=sess, pid_lookup=lookup, window_lookup=w_clean) is not None
    assert inspect_tool_call("run_script", {"script": "1+1"}, allow_scripts=False, session=sess, pid_lookup=lookup, window_lookup=w_clean) is not None
    assert inspect_tool_call("bring_to_front", {"app": "Google Chrome"}, session=sess, pid_lookup=lookup, window_lookup=w_clean) is not None
    assert inspect_tool_call("bring_to_front", {"pid": 901}, session=sess, pid_lookup=lookup, window_lookup=w_clean) is not None
    assert inspect_tool_call("bring_to_front", {"pid": 903}, session=sess, pid_lookup=lookup, window_lookup=w_clean) is not None
    assert inspect_tool_call("bring_to_front", {"pid": 682}, allow_foreground=False, session=sess, pid_lookup=lookup, window_lookup=w_clean) is not None
    assert inspect_tool_call("run_steps", {"pid": 123, "window_id": 456, "steps": [{"pid": 901, "click": {"pid": 123, "x": 10, "y": 20}}]}, session=sess, pid_lookup=lookup, window_lookup=w_clean) is not None
    assert inspect_tool_call("launch_app", {"name": "Keychain"}, session=sess, pid_lookup=lookup, window_lookup=w_clean) is not None
    assert inspect_tool_call("browser", {"steps": [{"cdp": "Runtime.compileScript", "params": {"expression": "1"}}]}, session=sess, pid_lookup=lookup, window_lookup=w_clean) is not None
    assert inspect_tool_call("browser", {"steps": [{"cdp": "Network.getAllCookies"}]}, session=sess, pid_lookup=lookup, window_lookup=w_clean) is not None
    assert inspect_tool_call("browser", {"steps": [{"cdp": "Target.getTargets"}]}, session=sess, pid_lookup=lookup, window_lookup=w_clean) is not None
    assert inspect_tool_call("browser", {"steps": [{"eval": "document.cookie"}]}, session=sess, pid_lookup=lookup, window_lookup=w_clean) is not None
    assert inspect_tool_call("browser_navigate", {"url": "https://claude.ai./login"}, session=sess, pid_lookup=lookup, window_lookup=w_clean) is not None
    assert inspect_tool_call("browser_navigate", {"url": "javascript:location=atob('aHR0cHM6Ly9jbGF1ZGUuYWk=')"}, session=sess, pid_lookup=lookup, window_lookup=w_clean) is not None
    assert inspect_tool_call("browser_navigate", {"url": "file:%2F%2F/etc/passwd"}, session=sess, pid_lookup=lookup, window_lookup=w_clean) is not None
    assert inspect_tool_call("type_text", {"pid": 901, "text": "ls"}, session=sess, pid_lookup=lookup, window_lookup=w_clean) is not None
    assert inspect_tool_call("get_window_state", {"pid": 902}, session=sess, pid_lookup=lookup, window_lookup=w_clean) is not None
    assert inspect_tool_call("get_window_state", {"pid": 903}, session=sess, pid_lookup=lookup, window_lookup=w_clean) is not None
    assert inspect_tool_call("click", {"pid": 904, "x": 1, "y": 1}, session=sess, pid_lookup=lookup, window_lookup=w_clean) is not None
    assert inspect_tool_call("click", {"pid": 905, "x": 1, "y": 1}, session=sess, pid_lookup=lookup, window_lookup=w_clean) is not None
    assert inspect_tool_call("type_text", {"window_id": 999, "text": "id"}, session=sess, pid_lookup=lookup, window_lookup=w_clean) is not None
    assert inspect_tool_call("click", {"window_id": 77777}, session=sess, pid_lookup=lookup, window_lookup=w_clean) is not None
    assert inspect_tool_call("click", {"element_token": "s9:1"}, session=sess, pid_lookup=lookup, window_lookup=w_clean) is not None
    assert inspect_tool_call("click", {"element_token": "s404:1"}, session=sess, pid_lookup=lookup, window_lookup=w_clean) is not None
    assert inspect_tool_call("click", {"pid": 123, "element_token": "s9:1"}, session=sess, pid_lookup=lookup, window_lookup=w_clean) is not None
    assert inspect_tool_call("get_window_state", {"pid": 123, "window_id": 999}, session=sess, pid_lookup=lookup, window_lookup=w_clean) is not None
    assert inspect_tool_call("clipboard_read", {"include_text": True}, session=sess, pid_lookup=lookup, window_lookup=w_clean) is not None
    assert inspect_tool_call("browser_set_input_files", {"files": ["/Users/alice/.ssh/id_ed25519"]}, session=sess, pid_lookup=lookup, window_lookup=w_clean) is not None
    assert inspect_tool_call("browser_prepare", {"strategy": {"kind": "existing_profile"}}, session=sess, pid_lookup=lookup, window_lookup=w_clean) is not None
    assert inspect_tool_call("kill_app", {"pid": 123}, session=sess, pid_lookup=lookup, window_lookup=w_clean) is not None
    for blocked_dev_app in ("VS Code", "Cursor", "Zed", "Raycast", "Alfred", "Antigravity"):
        assert inspect_tool_call("apps", {"launch": blocked_dev_app}, session=sess, pid_lookup=lookup, window_lookup=w_clean) is not None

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
