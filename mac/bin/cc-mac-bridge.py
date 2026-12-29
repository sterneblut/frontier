#!/usr/bin/env python3
"""Frontier client-side bridge listener (`~/.frontier/mac-bridge.sock`).

Security boundaries:
  - Server-initiated actions: `open_url`, `open_synced`, `open_synced_dir`, `open_push_file`, `open_ide`,
    `set_clipboard`, `notify`, and user-confirmed `confirm_and_push_file`.
  - No silent filesystem or clipboard reads: `confirm_and_push_file` is strictly limited to
    non-hidden regular files under Desktop/Downloads/Documents/Pictures/Movies (excluding
    synced project dirs and symlinks), returns a single uniform opaque error on any denial
    (no existence oracle), serializes dialogs with Cancel as default, and re-verifies inode
    and mtime after confirmation to block TOCTOU swaps.
  - Safe-file extension allowlist blocks executables, bundles, macro formats, and active web scripts
    (.html, .htm, .svg, .app, .pkg, .terminal, etc.).
  - All claude.ai / claude.com / anthropic.com URLs route strictly to isolated SOCKS5 browser (`cc-auth-browser`).
  - Loopback/unspecified hosts require canonical localhost/127.0.0.1 and a non-protected forwarded port.
"""
from __future__ import annotations

import asyncio
import base64
import concurrent.futures
import errno
import fnmatch
import ipaddress
import json
import os
import re
import secrets
import selectors
import shlex
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unicodedata
from pathlib import Path, PurePosixPath
from urllib.parse import parse_qsl, quote, unquote, urlparse, urlsplit, urlunparse

HOME = Path.home()
FRONTIER_DIR = HOME / ".frontier"
SOCK_PATH = Path(os.environ.get("CC_MAC_BRIDGE_LOCAL_SOCK") or (FRONTIER_DIR / "mac-bridge.sock"))
LOCAL_CTL_SOCK_PATH = Path(os.environ.get("CC_MAC_BRIDGE_LOCAL_CTL_SOCK") or (FRONTIER_DIR / "mac-bridge-local.sock"))
TARGET_ENV_FILE = FRONTIER_DIR / "target.env"
PROJECTS_FILE = Path(os.environ.get("CC_BRIDGE_PROJECTS_FILE") or (FRONTIER_DIR / "projects.json"))
MIRRORED_PORTS_FILE = FRONTIER_DIR / "mirrored-ports.json"
CACHE_DIR = FRONTIER_DIR / "remote-open-cache"
DOWNLOADS_DIR = Path(os.environ.get("CC_BRIDGE_DOWNLOADS_DIR") or (HOME / "Downloads"))
SSH_ALIAS = os.environ.get("CC_SSH_ALIAS") or "frontier-vps"

MAX_CACHE_BYTES = 200 * 1024 * 1024  # 200 MiB
MAX_FILE_AGE_S = 24 * 3600
MAX_FRAME_BYTES = 70 * 1024 * 1024  # 70 MiB JSON frame cap
MAX_CLIPBOARD_BYTES = 2 * 1024 * 1024  # 2 MiB UTF-8 clipboard push cap
CONN_DEADLINE_S = 15.0
DEFAULT_PROTECTED_PORTS = {9222, 9229, 10880, 10881, 47300, 47301}
SHAREABLE_TOP_DIRS = ("Desktop", "Downloads", "Documents", "Pictures", "Movies")

SOCKS_HEAL_LOCK = threading.Lock()
_LAST_VPS_LINK_HEAL_TS = -1e9

CONFIRM_PUSH_LOCK = threading.Lock()
CONFIRM_COOLDOWN_SEC = 3.0
_LAST_CONFIRM_DENY_TS = -1e9

PULL_REQ_LOCK = threading.Lock()
_PULL_REQ_STATES: dict[str, dict] = {}

FROM_MAC_REQ_LOCK = threading.Lock()
_FROM_MAC_REQ_STATES: dict[str, dict] = {}

SHARED_DIRS_LOCK = threading.Lock()
O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)

FORBIDDEN_SHARE_SEGMENTS = {
    ".ssh", ".gnupg", ".aws", ".kube", ".claude", ".architect", ".frontier",
    ".codex", "keychains", ".netrc", ".docker",
}
FORBIDDEN_SHARE_BUNDLE_EXTS = (
    ".app", ".pkg", ".bundle", ".framework", ".dmg",
    ".keychain", ".keychain-db", ".workflow", ".action",
    ".scptd", ".prefpane", ".plugin", ".saver",
)
PROTECTED_HOME_TOP_DIRS = {
    "Desktop", "Documents", "Downloads", "Movies", "Music",
    "Pictures", "Public", "Library", "Applications",
}
SECRET_SHARE_PATTERNS = (
    ".env", ".env.*", "*.pem", "*.key", "*.p12", "*.pfx", "*.kdbx",
    "*.keychain", "*.keychain-db", "id_rsa*", "id_ed25519*", "id_ecdsa*",
    "*credentials*.json", ".netrc", ".npmrc", ".pypirc", "cookies", "cookies.sqlite*",
)
BLOCKED_SHARE_ROOTS = {
    "/", "/Users", "/System", "/Library", "/Applications", "/etc", "/var",
    "/private", "/private/etc", "/private/var", "/tmp", "/private/tmp",
    "/home", "/root", "/proc", "/sys", "/dev", "/boot", "/Volumes",
}

# Strictly non-active document/media/text formats (no .html/.htm/.svg, no legacy macro .doc/.xls/.ppt)
SAFE_OPEN_EXTS = {
    ".pdf", ".png", ".jpg", ".jpeg", ".webp", ".gif",
    ".heic", ".avif", ".bmp", ".tiff", ".epub",
    ".csv", ".tsv", ".xlsx", ".docx", ".pptx", ".odt", ".ods", ".odp", ".rtf",
    ".txt", ".md", ".json", ".jsonl", ".yaml", ".yml", ".toml", ".log", ".sql",
    ".mp4", ".mov", ".webm", ".mkv", ".mp3", ".wav", ".m4a", ".ogg", ".flac", ".aac",
}
# Extensions refused even for reveal-only ~/Downloads delivery (macOS/Windows executables & launchers)
UNSAFE_DOWNLOAD_EXTS = {
    ".app", ".pkg", ".dmg", ".command", ".action", ".workflow", ".scpt", ".scptd",
    ".terminal", ".webloc", ".inetloc", ".url", ".exe", ".msi", ".bat", ".cmd",
    ".ps1", ".vbs", ".jar", ".lnk",
}

ANTHROPIC_DOMAINS = (
    "claude.ai",
    "claude.com",
    "anthropic.com",
    "clau.de",
    "anthropic.io",
    "claude.gg",
    "claude-ai.com",
    "anthropic.ai",
)
OAUTH_REDIRECT_KEYS = {"redirect_uri", "continue", "return_to", "next", "callback", "state"}
SUPPORTED_IDE_EDITORS = ("code", "cursor", "windsurf", "agy", "zed")
SESSION_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")


def get_ssh_alias() -> str:
    env_alias = (os.environ.get("CC_SSH_ALIAS") or "").strip()
    if env_alias and re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", env_alias):
        return env_alias
    tenv = _load_target_env_map()
    t_alias = (tenv.get("CC_SSH_ALIAS") or "").strip()
    if t_alias and re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", t_alias):
        return t_alias
    return SSH_ALIAS or "frontier-vps"


def _is_quarantined_or_translocated(path_str: str) -> bool:
    """Reject AppTranslocated, ~/Downloads-hosted, or unapproved Gatekeeper-quarantined CLI binaries."""
    try:
        raw_p = Path(path_str)
        res_p = raw_p.resolve(strict=False)
    except OSError:
        return True
    s_raw = str(raw_p)
    s_res = str(res_p)
    if "/AppTranslocation/" in s_raw or "/AppTranslocation/" in s_res:
        return True
    dl_roots = []
    for base in (HOME / "Downloads", DOWNLOADS_DIR):
        try:
            dl_roots.append(base.resolve(strict=False))
        except OSError:
            pass
    for dl_root in dl_roots:
        for cand_p in (raw_p, res_p):
            try:
                cand_p.relative_to(dl_root)
                return True
            except ValueError:
                pass
    if sys.platform == "darwin" and os.path.exists("/usr/bin/xattr"):
        check_targets = [s_res]
        for anc in (res_p, *res_p.parents):
            if anc.name.lower().endswith(".app"):
                check_targets.append(str(anc))
                break
        for tgt in check_targets:
            try:
                r = subprocess.run(
                    ["/usr/bin/xattr", "-p", "com.apple.quarantine", tgt],
                    capture_output=True,
                    text=True,
                    timeout=1.5,
                )
                if r.returncode == 0 and r.stdout.strip():
                    first_hex = r.stdout.strip().split(";", 1)[0]
                    try:
                        flags = int(first_hex, 16)
                        if (flags & 0x0040) == 0:
                            return True
                    except ValueError:
                        return True
            except (subprocess.TimeoutExpired, OSError):
                continue
    return False


def resolve_ide_cli(editor: str) -> str | None:
    if editor == "code":
        candidates = [
            str(HOME / ".local/bin/code"),
            "/opt/homebrew/bin/code",
            "/usr/local/bin/code",
            "/Applications/Visual Studio Code.app/Contents/Resources/app/bin/code",
            str(HOME / "Applications/Visual Studio Code.app/Contents/Resources/app/bin/code"),
        ]
    elif editor == "cursor":
        candidates = [
            str(HOME / ".local/bin/cursor"),
            "/opt/homebrew/bin/cursor",
            "/usr/local/bin/cursor",
            "/Applications/Cursor.app/Contents/Resources/app/bin/cursor",
            str(HOME / "Applications/Cursor.app/Contents/Resources/app/bin/cursor"),
        ]
    elif editor == "windsurf":
        candidates = [
            str(HOME / ".local/bin/windsurf"),
            "/opt/homebrew/bin/windsurf",
            "/usr/local/bin/windsurf",
            "/Applications/Windsurf.app/Contents/Resources/app/bin/windsurf",
            str(HOME / "Applications/Windsurf.app/Contents/Resources/app/bin/windsurf"),
        ]
    elif editor == "agy":
        candidates = [
            str(HOME / ".local/bin/agy"),
            "/opt/homebrew/bin/agy",
            "/usr/local/bin/agy",
            "/Applications/Antigravity.app/Contents/Resources/app/bin/agy",
            str(HOME / "Applications/Antigravity.app/Contents/Resources/app/bin/agy"),
        ]
    elif editor == "zed":
        candidates = [
            str(HOME / ".local/bin/zed"),
            "/opt/homebrew/bin/zed",
            "/usr/local/bin/zed",
            "/Applications/Zed.app/Contents/MacOS/cli",
            str(HOME / "Applications/Zed.app/Contents/MacOS/cli"),
        ]
    else:
        return None
    for c in candidates:
        if os.path.isfile(c) and os.access(c, os.X_OK) and not _is_quarantined_or_translocated(c):
            return c
    found = shutil.which(editor)
    if found and not _is_quarantined_or_translocated(found):
        return found
    return None


def resolve_push_helper() -> Path:
    override = (os.environ.get("CC_PUSH_DROP_HELPER") or "").strip()
    if override:
        return Path(override)
    tcc_safe = FRONTIER_DIR / "bin" / "cc-push-drop-file"
    if tcc_safe.is_file():
        return tcc_safe
    return HOME / ".local" / "bin" / "cc-push-drop-file"


def resolve_pasteboard_helper() -> Path:
    override = (os.environ.get("CC_PASTEBOARD_HELPER") or "").strip()
    if override:
        return Path(override)
    tcc_safe = FRONTIER_DIR / "bin" / "cc-pasteboard"
    if tcc_safe.is_file():
        return tcc_safe
    return HOME / ".local" / "bin" / "cc-pasteboard"


def _shared_dirs_file() -> Path:
    override = (os.environ.get("CC_BRIDGE_SHARED_DIRS_FILE") or "").strip()
    if override:
        return Path(override)
    return Path.home() / ".frontier" / "shared-mac-dirs.json"


def _bridge_is_ru() -> bool:
    lang_val = os.environ.get("FRONTIER_LANG")
    if not lang_val:
        target_env = Path.home() / ".frontier" / "target.env"
        if target_env.is_file():
            try:
                for raw_line in target_env.read_text(encoding="utf-8", errors="ignore").splitlines():
                    if raw_line.strip().startswith("FRONTIER_LANG="):
                        lang_val = raw_line.split("=", 1)[1].strip().strip("'\"")
                        break
            except OSError:
                pass
    return (lang_val or os.environ.get("LANG") or "").lower().startswith("ru")


def is_secret_share_filename(name: str) -> bool:
    if not name or name.startswith("."):
        return True
    low = name.rstrip(". ").lower()
    if not low:
        return True
    return any(fnmatch.fnmatch(low, pat) for pat in SECRET_SHARE_PATTERNS)


def _has_forbidden_share_parts(parts: tuple[str, ...]) -> bool:
    for seg in parts:
        if not seg or seg.startswith("."):
            return True
        low = seg.rstrip(". ").lower()
        if low in FORBIDDEN_SHARE_SEGMENTS or low == "tdata":
            return True
        if any(low.endswith(ext) for ext in FORBIDDEN_SHARE_BUNDLE_EXTS):
            return True
    return False


def _is_safe_library_subpath(rel_parts: tuple[str, ...], *, for_dir: bool) -> bool:
    if len(rel_parts) < 2 or rel_parts[0] != "Library":
        return False
    # 1) macOS iCloud Drive: ~/Library/Mobile Documents/<container>/<subpath...>
    # 2) macOS FileProvider drives (Google Drive, Dropbox, OneDrive, Yandex.Disk): ~/Library/CloudStorage/<provider>/<subpath...>
    if rel_parts[1] in ("Mobile Documents", "CloudStorage"):
        if len(rel_parts) < 3:
            return False
        if for_dir and len(rel_parts) == 3:
            return False
        return True
    # 3) Telegram Desktop chat exports (strictly `chatexport`, NEVER `tdata`)
    if (
        len(rel_parts) >= 4
        and rel_parts[1] == "Application Support"
        and rel_parts[2] == "Telegram Desktop"
        and rel_parts[3] == "chatexport"
    ):
        return True
    return False


def _display_mac_path(p: Path) -> str:
    home_res = Path.home().resolve()
    try:
        rel = p.relative_to(home_res)
        return "~/" + str(rel)
    except ValueError:
        return str(p)


def _lexical_share_anchor(raw_path: str) -> tuple[Path | None, Path | None, tuple[str, ...] | None]:
    """Lexical containment check BEFORE touching disk (eliminates full-disk existence oracle)."""
    if not isinstance(raw_path, str) or not raw_path or any(
        ord(c) < 32 or ord(c) == 127 or unicodedata.category(c) in ("Cc", "Cf", "Zl", "Zp")
        for c in raw_path
    ):
        return None, None, None
    home_raw = Path.home()
    home_res = home_raw.resolve()
    exp = raw_path
    if exp == "~":
        return None, None, None
    if exp.startswith("~/"):
        exp = str(home_res) + exp[1:]
    p = Path(exp)
    if not p.is_absolute() or ".." in p.parts:
        return None, None, None
    s_norm = str(p).rstrip("/") or "/"
    if s_norm in BLOCKED_SHARE_ROOTS or s_norm in (str(home_raw), str(home_res)):
        return None, None, None

    # Check $HOME/<allowed subpath> (allows custom top-level project dirs like ~/work,
    # Desktop/Downloads/Documents children, and safe macOS Library user-data subtrees)
    rel_home: Path | None = None
    for cand_h in (home_raw, home_res):
        try:
            rel_home = p.relative_to(cand_h)
            break
        except ValueError:
            continue
    if rel_home is not None:
        if not rel_home.parts:
            return None, None, None
        if rel_home.parts[0] == "Applications":
            return None, None, None
        if rel_home.parts[0] == "Library":
            if not _is_safe_library_subpath(rel_home.parts, for_dir=False):
                return None, None, None
        elif len(rel_home.parts) == 1 and rel_home.parts[0] in PROTECTED_HOME_TOP_DIRS:
            return None, None, None
        if _has_forbidden_share_parts(rel_home.parts):
            return None, None, None
        return p, home_res, rel_home.parts

    # Allow explicit external volumes: /Volumes/<VolumeName>/<subpath...>
    if len(p.parts) >= 4 and p.parts[0] == "/" and p.parts[1] == "Volumes":
        vol_sub = p.parts[3:]
        if _has_forbidden_share_parts((p.parts[2],) + vol_sub):
            return None, None, None
        return p, Path("/Volumes") / p.parts[2], vol_sub

    return None, None, None


def validate_grantable_mac_dir(raw_path: str) -> Path | None:
    """Validate a directory eligible for persistent `from-mac` folder grant."""
    p, anchor, rel_parts = _lexical_share_anchor(raw_path)
    if p is None or anchor is None or rel_parts is None:
        return None
    home_res = Path.home().resolve()
    # Refuse bare top-level user directories (~/Desktop, ~/Downloads, etc.) as persistent grants,
    # while allowing specific project subfolders (~/Desktop/materials, ~/work, Telegram chatexport, iCloud subfolders).
    if anchor == home_res:
        if rel_parts[0] == "Applications":
            return None
        if rel_parts[0] == "Library":
            if not _is_safe_library_subpath(rel_parts, for_dir=True):
                return None
        elif len(rel_parts) == 1 and rel_parts[0] in PROTECTED_HOME_TOP_DIRS:
            return None
    try:
        if not p.exists() or p.is_symlink() or not p.is_dir():
            return None
        if has_symlink_under(anchor, p):
            return None
        resolved = p.resolve(strict=True)
        rel_res = resolved.relative_to(anchor)
    except (OSError, ValueError):
        return None
    if not rel_res.parts or _has_forbidden_share_parts(rel_res.parts):
        return None
    if anchor == home_res:
        if rel_res.parts[0] == "Applications":
            return None
        if rel_res.parts[0] == "Library":
            if not _is_safe_library_subpath(rel_res.parts, for_dir=True):
                return None
        elif len(rel_res.parts) == 1 and rel_res.parts[0] in PROTECTED_HOME_TOP_DIRS:
            return None
    for sync_root in load_synced_project_roots():
        if resolved == sync_root or sync_root in resolved.parents:
            return None
    return resolved


def load_shared_mac_dirs() -> list[Path]:
    sf = _shared_dirs_file()
    if not sf.is_file() or sf.is_symlink():
        return []
    try:
        fd = os.open(str(sf), os.O_RDONLY | O_NOFOLLOW)
        with os.fdopen(fd, "r", encoding="utf-8") as f:
            data = json.loads(f.read())
    except Exception:
        return []
    raw_dirs = data.get("dirs") if isinstance(data, dict) else None
    if not isinstance(raw_dirs, list):
        return []
    out: list[Path] = []
    seen: set[Path] = set()
    for item in raw_dirs:
        raw_p = item.get("path") if isinstance(item, dict) else (item if isinstance(item, str) else "")
        valid = validate_grantable_mac_dir(str(raw_p))
        if valid is not None and valid not in seen:
            seen.add(valid)
            out.append(valid)
    return out


def _save_shared_mac_dirs(dirs: list[Path]) -> None:
    sf = _shared_dirs_file()
    sf.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    now_ts = int(time.time())
    payload = {
        "dirs": [
            {"path": str(d), "display": _display_mac_path(d), "addedEpoch": now_ts}
            for d in sorted(set(dirs), key=lambda x: str(x).lower())
        ]
    }
    fd, tmp_name = tempfile.mkstemp(dir=str(sf.parent), prefix=".shared-mac-dirs.", suffix=".tmp")
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(json.dumps(payload, ensure_ascii=False, indent=2) + "\n")
        os.replace(tmp_name, sf)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def grant_shared_mac_dir(raw_path: str) -> Path | None:
    valid = validate_grantable_mac_dir(raw_path)
    if valid is None:
        return None
    with SHARED_DIRS_LOCK:
        cur = load_shared_mac_dirs()
        if valid not in cur:
            cur.append(valid)
            _save_shared_mac_dirs(cur)
    return valid


def revoke_shared_mac_dir(raw_path: str) -> bool:
    exp = raw_path
    if exp.startswith("~/"):
        exp = str(Path.home().resolve()) + exp[1:]
    target_norm = os.path.normpath(exp)
    target_real = os.path.realpath(exp)
    with SHARED_DIRS_LOCK:
        cur = load_shared_mac_dirs()
        kept = [d for d in cur if str(d) not in (target_norm, target_real)]
        if len(kept) == len(cur):
            return False
        _save_shared_mac_dirs(kept)
    return True


def clear_shared_mac_dirs() -> int:
    with SHARED_DIRS_LOCK:
        cur = load_shared_mac_dirs()
        _save_shared_mac_dirs([])
        return len(cur)


def validate_from_mac_candidate(
    raw_path: str,
    *,
    require_dir: bool = False,
) -> tuple[Path | None, Path | None, tuple[int, int, int, int] | None]:
    """Validate a `from-mac` path (file or directory) with zero oracle outside allowed user folders.

    Returns `(resolved_path, matched_grant_root_or_None, (st_dev, st_ino, st_size, st_mtime_ns))`.
    """
    if not isinstance(raw_path, str) or not raw_path.strip() or any(
        ord(c) < 32 or ord(c) == 127 or unicodedata.category(c) in ("Cc", "Cf", "Zl", "Zp")
        for c in raw_path
    ):
        return None, None, None
    cleaned = raw_path.strip()
    grants = load_shared_mac_dirs()

    # Resolve relative `<granted_folder_name>[/subpath]` against active grants
    if not cleaned.startswith("/") and not cleaned.startswith("~/"):
        rel_cand = Path(cleaned)
        if not rel_cand.parts or ".." in rel_cand.parts or any(pt.startswith(".") for pt in rel_cand.parts):
            return None, None, None
        first_seg = rel_cand.parts[0]
        matched_base = next((g for g in grants if g.name == first_seg), None)
        if matched_base is None:
            return None, None, None
        cleaned = str(matched_base.joinpath(*rel_cand.parts[1:]))

    p, anchor, rel_parts = _lexical_share_anchor(cleaned)
    if p is None or anchor is None or rel_parts is None:
        return None, None, None
    if is_secret_share_filename(rel_parts[-1]):
        return None, None, None

    try:
        if not p.exists() or p.is_symlink() or has_symlink_under(anchor, p):
            return None, None, None
        resolved = p.resolve(strict=True)
        rel_res = resolved.relative_to(anchor)
    except (OSError, ValueError):
        return None, None, None
    if not rel_res.parts or _has_forbidden_share_parts(rel_res.parts):
        return None, None, None
    if is_secret_share_filename(resolved.name):
        return None, None, None

    if resolved.is_dir():
        if validate_grantable_mac_dir(str(resolved)) is None:
            return None, None, None
    else:
        if require_dir or not resolved.is_file():
            return None, None, None
        home_res = Path.home().resolve()
        if anchor == home_res and len(rel_res.parts) < 2:
            return None, None, None
        if anchor == home_res and rel_res.parts[0] == "Library" and not _is_safe_library_subpath(rel_res.parts, for_dir=False):
            return None, None, None
        for sync_root in load_synced_project_roots():
            if resolved == sync_root or sync_root in resolved.parents:
                return None, None, None

    matched_grant: Path | None = None
    for g in grants:
        if resolved == g or g in resolved.parents:
            matched_grant = g
            break

    try:
        st = os.lstat(resolved)
    except OSError:
        return None, None, None
    return resolved, matched_grant, (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns)


def validate_from_mac_remote_dest(raw_dest: object) -> tuple[str | None, str | None]:
    """Validate optional server destination path for `from-mac` (strictly inside `/home/claude/`)."""
    if raw_dest is None:
        return None, None
    if not isinstance(raw_dest, str):
        return None, "invalid destination path"
    s = raw_dest.strip()
    if not s:
        return None, None
    if s.startswith("-") or any(ord(c) < 32 or ord(c) == 127 for c in s):
        return None, "invalid destination path"
    trailing_slash = s.endswith("/")
    pp = PurePosixPath(s)
    if not pp.is_absolute() or ".." in pp.parts:
        return None, "destination traversal refused"
    home_pp = PurePosixPath("/home/claude")
    try:
        rel = pp.relative_to(home_pp)
    except ValueError:
        return None, "destination must stay inside /home/claude"
    if not rel.parts:
        return "/home/claude/", None
    top = rel.parts[0]
    if top in (".claude", ".ssh", ".claude.json", ".architect"):
        return None, "destination points to a protected server directory"
    if top == ".frontier" and (len(rel.parts) < 2 or rel.parts[1] != "inbox"):
        return None, "destination points to a protected server directory"
    norm = str(pp)
    if trailing_slash and not norm.endswith("/"):
        norm += "/"
    return norm, None


def _prompt_user_from_mac_approval(
    resolved: Path,
    grant_candidate: Path | None,
    *,
    is_list: bool = False,
) -> tuple[bool, bool]:
    """Present native macOS/Linux confirmation dialog with Cancel as default button.

    Returns `(approved, grant_folder)`.
    """
    is_ru = _bridge_is_ru()
    rel_display = _display_mac_path(resolved)
    if is_list:
        prompt_msg = (
            f"Сервер Claude Code запрашивает список файлов в папке {rel_display}."
            if is_ru
            else f"Claude Code on your server wants to list files in {rel_display}."
        )
    elif resolved.is_dir():
        prompt_msg = (
            f"Отправить папку {rel_display} на сервер Claude Code?"
            if is_ru
            else f"Share folder {rel_display} with Claude Code on your server?"
        )
    else:
        try:
            size_kb = max(1, (resolved.stat().st_size + 1023) // 1024)
        except OSError:
            size_kb = 1
        size_str = f"{size_kb / 1024.0:.1f} МБ" if (size_kb >= 1024 and is_ru) else (
            f"{size_kb / 1024.0:.1f} MB" if size_kb >= 1024 else (f"{size_kb} КБ" if is_ru else f"{size_kb} KB")
        )
        prompt_msg = (
            f"Отправить файл {rel_display} ({size_str}) на сервер Claude Code?"
            if is_ru
            else f"Share {rel_display} ({size_str}) with Claude Code on your server?"
        )

    send_ui_socket_message({
        "type": "notify",
        "style": "info",
        "title": "Frontier",
        "message": prompt_msg[:220],
    })

    btn_cancel = "Отмена" if is_ru else "Cancel"
    btn_once = ("Один раз" if is_ru else "Allow Once") if grant_candidate is not None else ("Отправить" if is_ru else "Share")
    btn_grant = ""
    if grant_candidate is not None:
        gname = grant_candidate.name[:24]
        btn_grant = f"Разрешить «{gname}»" if is_ru else f"Allow “{gname}”"

    if sys.platform == "darwin":
        if btn_grant:
            script = (
                "on run argv\n"
                "tell application \"System Events\"\n"
                "  activate\n"
                "  set r to display dialog (item 1 of argv) with title \"Frontier\" "
                "buttons {(item 2 of argv), (item 3 of argv), (item 4 of argv)} "
                "default button (item 2 of argv) cancel button (item 2 of argv) giving up after 90\n"
                "end tell\n"
                "if gave up of r then return \"TIMEOUT\"\n"
                "return button returned of r\n"
                "end run"
            )
            argv = ["/usr/bin/osascript", "-e", script, "--", prompt_msg, btn_cancel, btn_once, btn_grant]
        else:
            script = (
                "on run argv\n"
                "tell application \"System Events\"\n"
                "  activate\n"
                "  set r to display dialog (item 1 of argv) with title \"Frontier\" "
                "buttons {(item 2 of argv), (item 3 of argv)} "
                "default button (item 2 of argv) cancel button (item 2 of argv) giving up after 90\n"
                "end tell\n"
                "if gave up of r then return \"TIMEOUT\"\n"
                "return button returned of r\n"
                "end run"
            )
            argv = ["/usr/bin/osascript", "-e", script, "--", prompt_msg, btn_cancel, btn_once]
        try:
            dlg = subprocess.run(argv, capture_output=True, text=True, timeout=95)
            out_btn = dlg.stdout.strip()
            if dlg.returncode == 0 and out_btn == btn_once:
                return True, False
            if dlg.returncode == 0 and btn_grant and out_btn == btn_grant:
                return True, True
        except Exception:
            pass
        return False, False

    if shutil.which("zenity"):
        try:
            dlg = subprocess.run(
                [
                    "zenity", "--question", "--no-markup", "--default-cancel",
                    "--title=Frontier", f"--text={prompt_msg}", "--timeout=90",
                ],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=95,
            )
            return (dlg.returncode == 0), False
        except Exception:
            pass
    return False, False


def _coalesce_from_mac_request(req_id: str, req_key: tuple, dry_run: bool, fn) -> dict:
    """Idempotent request coalescing across VPN NAT drops (mirrors `PULL_REQ_LOCK`)."""
    if not req_id or dry_run:
        return fn()
    now_m = time.monotonic()
    entry: dict | None = None
    with FROM_MAC_REQ_LOCK:
        stale = [
            k for k, v in _FROM_MAC_REQ_STATES.items()
            if v.get("done_ts") is not None and (now_m - float(v["done_ts"])) > 300.0
        ]
        for k in stale:
            _FROM_MAC_REQ_STATES.pop(k, None)
        if len(_FROM_MAC_REQ_STATES) > 128:
            done_items = sorted(
                ((float(v["done_ts"]), k) for k, v in _FROM_MAC_REQ_STATES.items() if v.get("done_ts") is not None)
            )
            for _, k in done_items[: max(0, len(_FROM_MAC_REQ_STATES) - 96)]:
                _FROM_MAC_REQ_STATES.pop(k, None)
        existing = _FROM_MAC_REQ_STATES.get(req_id)
        if existing is not None:
            if existing.get("key") != req_key:
                return {"ok": False, "error": "conflicting req_id"}
            if existing.get("done_ts") is not None:
                cached = existing.get("result")
                return dict(cached) if isinstance(cached, dict) else {"ok": False, "error": "in-flight request failed"}
            existing["waiter_gen"] += 1
            my_gen = existing["waiter_gen"]
            cond = existing["cond"]
            cond.notify_all()
            dl = time.monotonic() + 295.0
            while existing.get("done_ts") is None:
                if existing["waiter_gen"] != my_gen:
                    return {"ok": False, "error": "superseded by reconnect"}
                rem = dl - time.monotonic()
                if rem <= 0:
                    return {"ok": False, "error": "timed out waiting for in-flight transfer"}
                cond.wait(timeout=rem)
            cached = existing.get("result")
            return dict(cached) if isinstance(cached, dict) else {"ok": False, "error": "in-flight transfer failed"}
        entry = {
            "key": req_key,
            "cond": threading.Condition(FROM_MAC_REQ_LOCK),
            "waiter_gen": 0,
            "result": None,
            "done_ts": None,
        }
        _FROM_MAC_REQ_STATES[req_id] = entry

    final_res: dict = {"ok": False, "error": "internal from-mac error"}
    try:
        final_res = fn()
        return final_res
    finally:
        with FROM_MAC_REQ_LOCK:
            entry["result"] = final_res
            entry["done_ts"] = time.monotonic()
            entry["cond"].notify_all()


def _run_push_strict(resolved: Path, dest: str | None) -> tuple[str | None, str | None]:
    pusher = resolve_push_helper()
    if not pusher.is_file():
        return None, "cc-push-drop-file helper missing"
    cmd = [str(pusher), "--strict-share"]
    if dest:
        cmd.extend(["--dest", dest])
    cmd.extend(["--", str(resolved)])
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=280)
    except subprocess.TimeoutExpired:
        return None, "upload timed out — for multi-GB folders run 'frontier open --import' on your Mac"
    if r.returncode != 0 or not r.stdout.strip():
        err_l = (r.stderr or r.stdout or f"upload exited {r.returncode}").strip().splitlines()
        return None, (err_l[-1] if err_l else "failed to upload to server")[:200]
    raw_out = r.stdout.strip()
    try:
        parts = shlex.split(raw_out)
        rpath = parts[0] if parts else raw_out
    except ValueError:
        rpath = raw_out.strip("\"'")
    return rpath, None


def load_synced_project_roots() -> list[Path]:
    roots: list[Path] = []
    if PROJECTS_FILE.is_file():
        try:
            for p in (json.loads(PROJECTS_FILE.read_text(encoding="utf-8")).get("projects") or []):
                if p.get("local"):
                    roots.append(Path(p["local"]).resolve())
        except Exception:
            pass
    return roots


def validate_shareable_user_file(raw_path: str) -> tuple[Path | None, tuple[int, int, int, int] | None]:
    """Validate candidate file with zero filesystem existence/type oracle outside allowed user dirs.

    Returns `(resolved_path, (st_dev, st_ino, st_size, st_mtime_ns))` or `(None, None)`.
    """
    if not isinstance(raw_path, str) or not raw_path or any(
        ord(c) < 32 or ord(c) == 127 or unicodedata.category(c) in ("Cc", "Cf", "Zl", "Zp")
        for c in raw_path
    ):
        return None, None
    p = Path(raw_path)
    if not p.is_absolute() or ".." in p.parts:
        return None, None

    home_resolved = HOME.resolve()
    # Lexical containment check BEFORE touching the filesystem (eliminates full-disk oracle)
    rel_lex = None
    for candidate_home in (HOME, home_resolved):
        try:
            rel_lex = p.relative_to(candidate_home)
            break
        except ValueError:
            continue
    if rel_lex is None or len(rel_lex.parts) < 2:
        return None, None
    if rel_lex.parts[0] not in SHAREABLE_TOP_DIRS:
        return None, None
    if any(part.startswith(".") for part in rel_lex.parts):
        return None, None

    allowed_roots = [
        (home_resolved / name).resolve()
        for name in SHAREABLE_TOP_DIRS
        if (home_resolved / name).exists()
    ]
    if not allowed_roots:
        return None, None

    # Now safely check existence, symlinks, resolution, synced-project exclusion, and size
    try:
        if not p.exists() or p.is_symlink() or p.is_dir() or has_symlink_under(home_resolved, p):
            return None, None
        resolved = p.resolve(strict=True)
        rel_home = resolved.relative_to(home_resolved)
    except (OSError, ValueError):
        return None, None
    if any(part.startswith(".") for part in rel_home.parts):
        return None, None
    if not any(r in resolved.parents for r in allowed_roots):
        return None, None
    # Refuse files already inside Mutagen-synced folders (prevents VPS-driven TOCTOU swaps)
    for sync_root in load_synced_project_roots():
        if resolved == sync_root or sync_root in resolved.parents:
            return None, None
    try:
        st = resolved.stat()
    except OSError:
        return None, None
    if not resolved.is_file() or st.st_size > 50 * 1024 * 1024:
        return None, None
    return resolved, (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns)


def resolve_auth_browser() -> Path:
    if os.environ.get("CC_AUTH_BROWSER"):
        return Path(os.environ["CC_AUTH_BROWSER"])
    tcc_safe = FRONTIER_DIR / "bin" / "cc-auth-browser"
    if tcc_safe.is_file():
        return tcc_safe
    return HOME / ".local" / "bin" / "cc-auth-browser"


def load_protected_ports() -> set[int]:
    ports = set(DEFAULT_PROTECTED_PORTS)
    raw_sources = []
    if TARGET_ENV_FILE.is_file():
        for line in TARGET_ENV_FILE.read_text(encoding="utf-8", errors="ignore").splitlines():
            if line.startswith("FRONTIER_PROTECTED_PORTS="):
                raw_sources.append(line.split("=", 1)[1].strip().strip("\"'"))
    if os.environ.get("CC_PROTECTED_PORTS"):
        raw_sources.append(os.environ["CC_PROTECTED_PORTS"])
    if os.environ.get("FRONTIER_PROTECTED_PORTS"):
        raw_sources.append(os.environ["FRONTIER_PROTECTED_PORTS"])
    for raw in raw_sources:
        for tok in re.split(r"[,\s]+", raw):
            if tok.isdigit():
                ports.add(int(tok))
    return ports


def load_port_mappings() -> dict[int, int]:
    """Return `{remote_port: local_port}` from `mirrored-ports.json`."""
    out: dict[int, int] = {}
    if MIRRORED_PORTS_FILE.is_file():
        try:
            d = json.loads(MIRRORED_PORTS_FILE.read_text(encoding="utf-8"))
            raw_map = d.get("portMappings")
            if isinstance(raw_map, dict):
                for rk, lv in raw_map.items():
                    if str(rk).isdigit() and isinstance(lv, int):
                        rp, lp = int(rk), int(lv)
                        if 1024 <= rp <= 65535 and 1024 <= lp <= 65535:
                            out[rp] = lp
            for p in (d.get("ports") or []):
                if isinstance(p, int) and 1024 <= p <= 65535 and p not in out:
                    out[p] = p
        except Exception:
            pass
    return out


def load_mirrored_ports() -> set[int]:
    return set(load_port_mappings().keys())


def resolve_project_entry(project_name: str | None) -> tuple[Path | None, str | None]:
    if PROJECTS_FILE.is_file():
        try:
            projs = json.loads(PROJECTS_FILE.read_text(encoding="utf-8")).get("projects") or []
            if project_name:
                for p in projs:
                    if p.get("name") == project_name and p.get("local"):
                        mut = str(p.get("mutagen") or "").strip() or None
                        return Path(p["local"]).resolve(), mut
            elif projs and projs[0].get("local"):
                mut = str(projs[0].get("mutagen") or "").strip() or None
                return Path(projs[0]["local"]).resolve(), mut
        except Exception:
            pass
    default_root = os.environ.get("CC_BRIDGE_DEFAULT_ROOT")
    if default_root:
        return Path(default_root).resolve(), None
    return None, None


def resolve_project_root(project_name: str | None) -> Path | None:
    root, _ = resolve_project_entry(project_name)
    return root


def wait_for_synced_path(raw_target: Path, mut_name: str | None, dry_run: bool) -> bool:
    for _ in range(5):
        if raw_target.exists():
            return True
        time.sleep(0.05)
    mut_sock = Path(os.environ.get("MUTAGEN_DATA_DIRECTORY") or (Path.home() / ".mutagen")) / "daemon" / "daemon.sock"
    if not dry_run and mut_name and shutil.which("mutagen") and mut_sock.is_socket():
        try:
            subprocess.run(
                ["mutagen", "sync", "flush", mut_name],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=8,
            )
        except (subprocess.TimeoutExpired, OSError):
            pass
        for _ in range(60):
            if raw_target.exists():
                return True
            time.sleep(0.05)
    else:
        for _ in range(11):
            if raw_target.exists():
                return True
            time.sleep(0.05)
    return raw_target.exists()


def send_ui_socket_message(payload_obj: dict) -> bool:
    sock_path = FRONTIER_DIR / "ui.sock"
    if not sock_path.exists():
        return False
    payload = (json.dumps(payload_obj, ensure_ascii=False) + "\n").encode("utf-8")
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.settimeout(0.35)
            s.connect(str(sock_path))
            s.sendall(payload)
        return True
    except OSError:
        return False


def send_hud_notification(title: str, subtitle: str, style: str = "info") -> bool:
    return send_ui_socket_message({"style": style, "title": title, "subtitle": subtitle})


def open_cmd() -> str:
    if sys.platform == "darwin":
        return "/usr/bin/open"
    return shutil.which("xdg-open") or "xdg-open"


def open_path_or_url_on_desktop(target: str) -> None:
    if sys.platform == "darwin":
        spawn_detached(["/usr/bin/open", target])
        return

    def _run_linux() -> None:
        cmd = [open_cmd(), target]
        try:
            r = subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=15)
            if r.returncode != 0:
                hydrate_linux_graphical_env(force=True)
                subprocess.run([open_cmd(), target], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=15)
        except Exception:
            pass

    threading.Thread(target=_run_linux, daemon=True).start()


def reveal_path_on_desktop(target: Path) -> None:
    if sys.platform == "darwin":
        spawn_detached(["/usr/bin/open", "-R", str(target)])
        return

    def _run_linux_reveal() -> None:
        file_uri = f"file://{quote(str(target), safe='/')}"
        for _attempt in (1, 2):
            if shutil.which("gdbus"):
                try:
                    r = subprocess.run(
                        [
                            "gdbus", "call", "--session",
                            "--dest", "org.freedesktop.FileManager1",
                            "--object-path", "/org/freedesktop/FileManager1",
                            "--method", "org.freedesktop.FileManager1.ShowItems",
                            f"['{file_uri}']", "",
                        ],
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                        timeout=4,
                    )
                    if r.returncode == 0:
                        return
                except Exception:
                    pass
            if shutil.which("dbus-send"):
                try:
                    r = subprocess.run(
                        [
                            "dbus-send", "--session",
                            "--dest=org.freedesktop.FileManager1",
                            "--type=method_call",
                            "/org/freedesktop/FileManager1",
                            "org.freedesktop.FileManager1.ShowItems",
                            f"array:string:{file_uri}",
                            "string:",
                        ],
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                        timeout=4,
                    )
                    if r.returncode == 0:
                        return
                except Exception:
                    pass
            if _attempt == 1:
                hydrate_linux_graphical_env(force=True)
        open_path_or_url_on_desktop(str(target.parent if not target.is_dir() else target))

    threading.Thread(target=_run_linux_reveal, daemon=True).start()


def is_anthropic_host(host: str) -> bool:
    h = host.lower().rstrip(".")
    return h in ANTHROPIC_DOMAINS or any(h.endswith("." + d) for d in ANTHROPIC_DOMAINS)


def _deep_unquote(val: str, max_depth: int = 4) -> str:
    cur = val
    for _ in range(max_depth):
        nxt = unquote(cur)
        if nxt == cur:
            break
        cur = nxt
    return cur


def _string_contains_anthropic_target(raw: str, *, check_bare_host: bool = False) -> bool:
    if not raw:
        return False
    decoded = _deep_unquote(raw)
    for m in re.finditer(r"https?://([A-Za-z0-9._-]+)", decoded, re.I):
        if is_anthropic_host(m.group(1)):
            return True
    try:
        p = urlparse(decoded)
        if p.hostname and is_anthropic_host(p.hostname):
            return True
    except ValueError:
        pass
    if check_bare_host:
        for tok in re.findall(r"[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+", decoded):
            if is_anthropic_host(tok):
                return True
    return False


def url_targets_anthropic(url: str) -> bool:
    """Return True if URL host OR URL-decoded OAuth/redirect query/fragment targets any Anthropic domain."""
    try:
        parsed = urlparse(url)
    except ValueError:
        return False
    host = (parsed.hostname or "").lower().rstrip(".")
    if host and is_anthropic_host(host):
        return True
    if parsed.query:
        for k, v in parse_qsl(parsed.query, keep_blank_values=True):
            is_redirect_key = k.strip().lower() in OAUTH_REDIRECT_KEYS
            if _string_contains_anthropic_target(v, check_bare_host=is_redirect_key):
                return True
        if _string_contains_anthropic_target(parsed.query, check_bare_host=False):
            return True
    if parsed.fragment and _string_contains_anthropic_target(parsed.fragment, check_bare_host=False):
        return True
    return False


def is_local_or_loopback_host(host: str) -> bool:
    h = host.lower().rstrip(".")
    if h == "localhost" or h.endswith(".localhost"):
        return True
    try:
        ip4 = ipaddress.IPv4Address(socket.inet_aton(h))
        if ip4.is_loopback or ip4.is_unspecified or ip4.is_link_local:
            return True
    except OSError:
        pass
    try:
        ip = ipaddress.ip_address(h)
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
            ip = ip.ipv4_mapped
        return ip.is_loopback or ip.is_unspecified or ip.is_link_local
    except ValueError:
        return False


def resolves_to_local_or_private(host: str, port: int) -> bool:
    """Block wildcard loopback & RFC1918/private DNS rebinding bypasses (e.g. 127.0.0.1.nip.io, 10.0.0.1.sslip.io)."""
    h = host.lower().rstrip(".")
    # Fast syntactic match for well-known loopback/private DNS tricks even offline (e.g. CI/unit tests)
    if re.search(r"(^|\.)(nip\.io|sslip\.io|xip\.io|lvh\.me|localtest\.me|vcap\.me)$", h):
        if re.search(
            r"(^|[.-])(127[.-]0[.-]0[.-]1|0[.-]0[.-]0[.-]0|169[.-]254[.-]|10[.-]\d+[.-]|192[.-]168[.-]|172[.-](?:1[6-9]|2\d|3[01])[.-]|localhost|localtest|lvh|vcap)",
            h,
        ):
            return True
    try:
        infos = socket.getaddrinfo(h, port, type=socket.SOCK_STREAM)
    except OSError:
        return False
    for _, _, _, _, sockaddr in infos:
        addr_s = sockaddr[0]
        try:
            ip = ipaddress.ip_address(addr_s)
            if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
                ip = ip.ipv4_mapped
            if ip.is_loopback or ip.is_unspecified or ip.is_link_local or ip.is_private:
                return True
        except ValueError:
            continue
    return False


def has_symlink_under(root: Path, target: Path) -> bool:
    cur = target
    while True:
        if cur.is_symlink():
            return True
        if cur == root or cur == cur.parent:
            break
        cur = cur.parent
    return False


def validate_safe_file(path: Path) -> str | None:
    if path.is_symlink():
        return "symlinks are refused"
    if path.is_dir():
        return "directories and bundles are refused"
    ext = path.suffix.lower()
    if ext not in SAFE_OPEN_EXTS:
        return f"extension '{ext or '(none)'}' is not in safe allowlist"
    if any(part.lower().endswith((".app", ".pkg", ".bundle", ".framework")) for part in path.parts):
        return "application bundles are refused"
    return None


def quarantine_and_strip_exec(path: Path) -> None:
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    if os.path.exists("/usr/bin/xattr"):
        subprocess.run(
            ["/usr/bin/xattr", "-w", "com.apple.quarantine", "0081;00000000;FrontierBridge;", str(path)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=3,
        )


def sanitize_pulled_directory(dest: Path, bundle_exts: tuple[str, ...]) -> None:
    """Strip unsafe executable/bundle payloads and exec bits inside a pulled Downloads directory."""
    for dp, dns, fns in os.walk(str(dest), topdown=True, followlinks=False):
        dp_p = Path(dp)
        kept_dirs: list[str] = []
        for d in dns:
            d_p = dp_p / d
            clean_d = d.rstrip(". ").lower()
            if d_p.is_symlink() or any(clean_d.endswith(be) for be in bundle_exts):
                try:
                    if d_p.is_symlink():
                        d_p.unlink()
                    else:
                        shutil.rmtree(d_p, ignore_errors=True)
                except OSError:
                    pass
                continue
            kept_dirs.append(d)
        dns[:] = kept_dirs
        for fn in fns:
            fp = dp_p / fn
            if fp.is_symlink():
                try:
                    fp.unlink()
                except OSError:
                    pass
                continue
            clean_f = fn.rstrip(". ")
            all_exts = {s.lower() for s in Path(clean_f).suffixes} | {fp.suffix.lower()}
            if (all_exts & UNSAFE_DOWNLOAD_EXTS) or any(clean_f.lower().endswith(be) for be in bundle_exts):
                try:
                    fp.unlink()
                except OSError:
                    pass
                continue
            try:
                st_mode = fp.stat().st_mode
                os.chmod(fp, (st_mode & 0o666) & ~0o111)
            except OSError:
                pass


def prune_cache() -> None:
    if not CACHE_DIR.exists():
        return
    now = time.time()
    entries = []
    for p in CACHE_DIR.iterdir():
        if not p.is_file():
            continue
        try:
            st = p.stat()
            if now - st.st_mtime > MAX_FILE_AGE_S:
                p.unlink(missing_ok=True)
            else:
                entries.append((st.st_mtime, st.st_size, p))
        except OSError:
            pass
    entries.sort()
    total = sum(sz for _, sz, _ in entries)
    while total > MAX_CACHE_BYTES and entries:
        _, sz, p = entries.pop(0)
        try:
            p.unlink(missing_ok=True)
            total -= sz
        except OSError:
            pass


def spawn_detached(cmd: list[str]) -> None:
    proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
    threading.Thread(target=proc.wait, daemon=True).start()


def is_local_port_in_use(port: int) -> bool:
    import errno as _errno
    for family, addr in (
        (socket.AF_INET, "0.0.0.0"),
        (socket.AF_INET, "127.0.0.1"),
        (socket.AF_INET6, "::"),
        (socket.AF_INET6, "::1"),
    ):
        s = None
        try:
            s = socket.socket(family, socket.SOCK_STREAM)
            if family == socket.AF_INET6 and hasattr(socket, "IPV6_V6ONLY"):
                try:
                    s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
                except OSError:
                    pass
            s.bind((addr, port))
        except OSError as exc:
            if family == socket.AF_INET6 and exc.errno in (
                _errno.EAFNOSUPPORT,
                _errno.EADDRNOTAVAIL,
                getattr(_errno, "EPROTONOSUPPORT", -1),
            ):
                continue
            if exc.errno in (_errno.EADDRINUSE, _errno.EACCES):
                return True
            if family == socket.AF_INET:
                return True
        finally:
            if s is not None:
                try:
                    s.close()
                except OSError:
                    pass
    return False


def record_mirrored_port(remote_port: int, local_port: int | None = None) -> None:
    try:
        mappings = load_port_mappings()
        mappings[remote_port] = local_port if local_port is not None else remote_port
        FRONTIER_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(dir=str(FRONTIER_DIR), prefix=".mirrored-ports.", suffix=".tmp")
        try:
            os.fchmod(fd, 0o600)
            payload = {
                "ports": sorted(mappings.keys()),
                "portMappings": {str(rp): lp for rp, lp in sorted(mappings.items())},
                "ts": int(time.time()),
            }
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write(json.dumps(payload) + "\n")
            os.replace(tmp_name, MIRRORED_PORTS_FILE)
        except Exception:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
            raise
    except OSError:
        pass


def _pick_free_local_port(remote_port: int, protected: set[int]) -> int | None:
    if not is_local_port_in_use(remote_port):
        return remote_port
    remapped = remote_port + 10000
    for offset in range(0, 64):
        cand = remapped + offset
        if 1024 <= cand <= 65535 and cand not in protected and not is_local_port_in_use(cand):
            return cand
    for _ in range(16):
        s = None
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.bind(("127.0.0.1", 0))
            ep = int(s.getsockname()[1])
        except OSError:
            return None
        finally:
            if s is not None:
                try:
                    s.close()
                except OSError:
                    pass
        if 1024 <= ep <= 65535 and ep not in protected and not is_local_port_in_use(ep):
            return ep
    return None


def ensure_local_port_forward(remote_port: int) -> int | None:
    protected = load_protected_ports()
    if not (1024 <= remote_port <= 65535) or remote_port in protected:
        return None
    mappings = load_port_mappings()
    if remote_port in mappings:
        mapped_local = mappings[remote_port]
        if 1024 <= mapped_local <= 65535 and mapped_local not in protected and is_local_port_in_use(mapped_local):
            return mapped_local
    local_port = _pick_free_local_port(remote_port, protected)
    if local_port is None:
        return None
    alias = get_ssh_alias()
    r = subprocess.run(
        ["ssh", "-O", "forward", "-L", f"127.0.0.1:{local_port}:127.0.0.1:{remote_port}", alias],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        timeout=5,
    )
    if r.returncode == 0:
        try:
            subprocess.run(
                ["ssh", "-O", "forward", "-L", f"[::1]:{local_port}:127.0.0.1:{remote_port}", alias],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=2,
            )
        except (subprocess.TimeoutExpired, OSError):
            pass
        record_mirrored_port(remote_port, local_port)
        return local_port
    return None


def _rewrite_url_port(url: str, new_port: int) -> str:
    parsed = urlparse(url)
    host = parsed.hostname or "127.0.0.1"
    auth = ""
    if parsed.username is not None:
        auth = parsed.username
        if parsed.password is not None:
            auth += f":{parsed.password}"
        auth += "@"
    netloc = f"{auth}{host}:{new_port}"
    return urlunparse((parsed.scheme, netloc, parsed.path, parsed.params, parsed.query, parsed.fragment))


def handle_payload(req: dict, *, local_only: bool = False) -> dict:
    global _LAST_CONFIRM_DENY_TS
    action = req.get("action")
    dry_run = bool(req.get("dry_run")) or os.environ.get("CC_BRIDGE_DRY_RUN") == "1"
    protected_ports = load_protected_ports()

    if action == "ping":
        return {"ok": True, "pong": True}

    if action == "open_url":
        url = str(req.get("url") or "").strip()
        try:
            parsed = urlparse(url)
            port = parsed.port
        except ValueError:
            return {"ok": False, "error": "invalid url or port"}
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            return {"ok": False, "error": "invalid url"}
        host = parsed.hostname.lower().rstrip(".")

        if url_targets_anthropic(url):
            if dry_run:
                return {"ok": True, "route": "cc-auth-browser", "url": url}
            auth_bin = resolve_auth_browser()
            if not auth_bin.is_file():
                return {"ok": False, "error": f"isolated browser helper missing: {auth_bin}"}
            try:
                r = subprocess.run([str(auth_bin), url], capture_output=True, text=True, timeout=35)
            except subprocess.TimeoutExpired:
                return {"ok": False, "error": "isolated browser preflight timed out"}
            if r.returncode != 0:
                msg = (r.stderr or r.stdout or f"isolated browser exited {r.returncode}").strip().splitlines()[-1][:240]
                return {"ok": False, "error": msg}
            return {"ok": True, "route": "cc-auth-browser"}

        if is_local_or_loopback_host(host) or resolves_to_local_or_private(host, port or (443 if parsed.scheme == "https" else 80)):
            if host not in ("localhost", "127.0.0.1"):
                return {"ok": False, "error": f"non-canonical local host '{host}' is refused"}
            if port is None or port in protected_ports or not (1024 <= port <= 65535):
                return {"ok": False, "error": f"port {port} is protected or invalid"}
            if dry_run:
                mappings = load_port_mappings()
                mapped_p = mappings.get(port, port)
                out_url = _rewrite_url_port(url, mapped_p) if mapped_p != port else url
                return {"ok": True, "route": "localhost-forward", "port": mapped_p, "remote_port": port, "url": out_url}
            local_p = ensure_local_port_forward(port)
            if local_p is None:
                return {"ok": False, "error": f"failed to forward localhost:{port}"}
            out_url = _rewrite_url_port(url, local_p) if local_p != port else url
            open_path_or_url_on_desktop(out_url)
            return {"ok": True, "route": "localhost-forward", "port": local_p, "remote_port": port, "url": out_url}

        if dry_run:
            return {"ok": True, "route": "mac-open-url", "url": url}
        open_path_or_url_on_desktop(url)
        return {"ok": True, "route": "mac-open-url"}

    if action == "open_synced":
        proj_root, mut_name = resolve_project_entry(req.get("project"))
        if proj_root is None:
            return {"ok": False, "error": "synced project root not registered"}
        reveal = bool(req.get("reveal"))
        rel = str(req.get("rel_path") or "").lstrip("/")
        if not rel or ".." in Path(rel).parts:
            return {"ok": False, "error": "path escapes project root"}
        raw_target = proj_root / rel
        if not wait_for_synced_path(raw_target, mut_name, dry_run):
            return {"ok": False, "error": "synced file not yet present locally"}
        if has_symlink_under(proj_root, raw_target):
            return {"ok": False, "error": "symlinks are refused"}
        try:
            target = raw_target.resolve(strict=True)
            target.relative_to(proj_root)
        except (OSError, ValueError):
            return {"ok": False, "error": "path escapes project root"}
        if reveal:
            if target.is_dir():
                return {"ok": False, "error": "directories and bundles are refused"}
            if any(part.lower().endswith((".app", ".pkg", ".bundle", ".framework")) for part in target.parts):
                return {"ok": False, "error": "application bundles are refused"}
        else:
            err = validate_safe_file(raw_target) or validate_safe_file(target)
            if err:
                return {"ok": False, "error": err}
        if dry_run:
            return {"ok": True, "route": "reveal-synced" if reveal else "open-synced", "path": str(target)}
        if reveal:
            reveal_path_on_desktop(target)
        else:
            open_path_or_url_on_desktop(str(target))
        return {"ok": True, "route": "reveal-synced" if reveal else "open-synced", "path": str(target)}

    if action == "deliver_and_open_synced":
        proj_root, _ = resolve_project_entry(req.get("project"))
        if proj_root is None:
            return {"ok": False, "error": "synced project root not registered"}
        reveal = bool(req.get("reveal"))
        rel = str(req.get("rel_path") or "").lstrip("/")
        rel_p = Path(rel)
        if not rel or rel_p.is_absolute() or ".." in rel_p.parts:
            return {"ok": False, "error": "path escapes project root"}
        if any(part.startswith(".") for part in rel_p.parts):
            return {"ok": False, "error": "hidden paths and dotfiles are refused for direct delivery"}
        bundle_exts = (".app", ".pkg", ".bundle", ".framework", ".workflow", ".action", ".scptd", ".prefpane", ".plugin", ".saver")
        if any(part.rstrip(". ").lower().endswith(bundle_exts) for part in rel_p.parts):
            return {"ok": False, "error": "application bundles are refused"}
        clean_name = rel_p.name.rstrip(". ")
        if not clean_name or rel_p.name != clean_name:
            return {"ok": False, "error": "invalid filename"}
        ext = Path(clean_name).suffix.lower()
        all_exts = {s.lower() for s in Path(clean_name).suffixes} | {rel_p.suffix.lower()}
        if not reveal and ext not in SAFE_OPEN_EXTS:
            return {"ok": False, "error": f"extension '{ext or '(none)'}' is not in safe allowlist"}
        if reveal and (ext in UNSAFE_DOWNLOAD_EXTS or (all_exts & UNSAFE_DOWNLOAD_EXTS)):
            return {"ok": False, "error": f"extension '{ext}' is refused for safety"}
        b64 = str(req.get("data_b64") or "")
        try:
            data = base64.b64decode(b64, validate=True)
        except Exception:
            return {"ok": False, "error": "invalid base64"}
        if len(data) > 50 * 1024 * 1024:
            return {"ok": False, "error": "payload too large"}
        # Walk every ancestor component under proj_root and refuse any symlink
        cur = proj_root
        for part in rel_p.parts[:-1]:
            cur = cur / part
            if cur.is_symlink():
                return {"ok": False, "error": "symlinks are refused"}
            if cur.exists() and not cur.is_dir():
                return {"ok": False, "error": "invalid parent directory"}
        raw_target = proj_root / rel_p
        if raw_target.is_symlink():
            return {"ok": False, "error": "symlinks are refused"}
        created_new = False
        if not raw_target.exists():
            raw_target.parent.mkdir(parents=True, exist_ok=True)
            if has_symlink_under(proj_root, raw_target.parent):
                return {"ok": False, "error": "symlinks are refused"}
            fd, tmp_name = tempfile.mkstemp(dir=str(raw_target.parent), prefix=".frontier-deliver.")
            try:
                os.fchmod(fd, 0o644)
                with os.fdopen(fd, "wb") as f:
                    f.write(data)
                try:
                    os.link(tmp_name, str(raw_target))
                    created_new = True
                except FileExistsError:
                    pass
                finally:
                    try:
                        os.unlink(tmp_name)
                    except OSError:
                        pass
            except Exception:
                try:
                    os.unlink(tmp_name)
                except OSError:
                    pass
                raise
        if raw_target.is_symlink() or has_symlink_under(proj_root, raw_target):
            return {"ok": False, "error": "symlinks are refused"}
        try:
            target = raw_target.resolve(strict=True)
            target.relative_to(proj_root)
        except (OSError, ValueError):
            return {"ok": False, "error": "path escapes project root"}
        if target.is_dir():
            return {"ok": False, "error": "directories and bundles are refused"}
        if not reveal:
            ferr = validate_safe_file(raw_target) or validate_safe_file(target)
            if ferr:
                return {"ok": False, "error": ferr}
        if created_new and os.path.exists("/usr/bin/xattr"):
            try:
                os.chmod(target, 0o644)
                subprocess.run(
                    ["/usr/bin/xattr", "-w", "com.apple.quarantine", "0081;00000000;FrontierBridge;", str(target)],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=3,
                )
            except OSError:
                pass
        if dry_run:
            return {"ok": True, "route": "deliver-reveal-synced" if reveal else "deliver-open-synced", "path": str(target), "bytes": len(data)}
        if reveal:
            reveal_path_on_desktop(target)
        else:
            open_path_or_url_on_desktop(str(target))
        return {"ok": True, "route": "deliver-reveal-synced" if reveal else "deliver-open-synced", "path": str(target), "bytes": len(data)}

    if action == "open_synced_dir":
        proj_root, mut_name = resolve_project_entry(req.get("project"))
        if proj_root is None:
            return {"ok": False, "error": "synced project root not registered"}
        reveal = bool(req.get("reveal"))
        rel = str(req.get("rel_path") or "").lstrip("/")
        if ".." in Path(rel).parts:
            return {"ok": False, "error": "path escapes project root"}
        raw_target = proj_root if rel in ("", ".") else (proj_root / rel)
        if not wait_for_synced_path(raw_target, mut_name, dry_run):
            return {"ok": False, "error": "synced directory not yet present locally"}
        if raw_target != proj_root and has_symlink_under(proj_root, raw_target):
            return {"ok": False, "error": "symlinks are refused"}
        try:
            target = raw_target.resolve(strict=True)
            target.relative_to(proj_root)
        except (OSError, ValueError):
            return {"ok": False, "error": "path escapes project root"}
        if not target.is_dir():
            return {"ok": False, "error": "target is not a directory"}
        if any(part.lower().endswith((".app", ".pkg", ".bundle", ".framework")) for part in target.parts):
            return {"ok": False, "error": "application bundles are refused"}
        if dry_run:
            return {"ok": True, "route": "reveal-synced-dir" if reveal else "open-synced-dir", "path": str(target)}
        if reveal:
            reveal_path_on_desktop(target)
        else:
            open_path_or_url_on_desktop(str(target))
        return {"ok": True, "route": "reveal-synced-dir" if reveal else "open-synced-dir", "path": str(target)}

    if action == "save_to_downloads":
        norm_filename = unicodedata.normalize("NFC", str(req.get("filename") or "file.bin"))
        cleaned_base = Path(norm_filename).name.rstrip(". ")
        raw_obj = Path(cleaned_base or "file.bin")
        raw_ext = re.sub(r"[^A-Za-z0-9.]+", "", raw_obj.suffix.lower())[:12]
        raw_stem = re.sub(r"[^A-Za-z0-9._\-\u0400-\u04FF ()]+", "_", raw_obj.stem)[:110].strip("._ ") or "file"
        assembled_p = Path(f"{raw_stem}{raw_ext}")
        all_dl_exts = {s.lower() for s in assembled_p.suffixes} | {raw_ext}
        if raw_ext in UNSAFE_DOWNLOAD_EXTS or (all_dl_exts & UNSAFE_DOWNLOAD_EXTS):
            return {"ok": False, "error": f"extension '{assembled_p.suffix.lower() or raw_ext}' is refused for safety"}
        b64 = str(req.get("data_b64") or "")
        try:
            data = base64.b64decode(b64, validate=True)
        except Exception:
            return {"ok": False, "error": "invalid base64"}
        if len(data) > 50 * 1024 * 1024:
            return {"ok": False, "error": "payload too large"}
        dl_dir = Path(os.environ.get("CC_BRIDGE_DOWNLOADS_DIR") or str(DOWNLOADS_DIR))
        if dl_dir.is_symlink():
            return {"ok": False, "error": "downloads directory is a symlink"}
        dl_dir.mkdir(parents=True, exist_ok=True)
        dest = None
        for idx in range(1, 200):
            cand_name = f"{raw_stem}{raw_ext}" if idx == 1 else f"{raw_stem} ({idx}){raw_ext}"
            cand = dl_dir / cand_name
            try:
                fd = os.open(str(cand), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            except FileExistsError:
                continue
            try:
                with os.fdopen(fd, "wb") as f:
                    f.write(data)
            except Exception:
                cand.unlink(missing_ok=True)
                raise
            dest = cand
            break
        if dest is None:
            return {"ok": False, "error": "could not allocate unique filename in Downloads"}
        quarantine_and_strip_exec(dest)
        if dry_run:
            return {"ok": True, "route": "mac-downloads", "path": str(dest), "bytes": len(data)}
        reveal_path_on_desktop(dest)
        return {"ok": True, "route": "mac-downloads", "path": str(dest), "bytes": len(data)}

    if action == "pull_to_downloads":
        remote_path = str(req.get("remote_path") or "").strip()
        is_dir = bool(req.get("is_dir"))
        if not remote_path or not remote_path.startswith("/") or any(c in remote_path for c in ("\x00", "\r", "\n")):
            return {"ok": False, "error": "invalid remote path"}
        norm_rem = remote_path.rstrip("/")
        if not norm_rem or ".." in Path(norm_rem).parts:
            return {"ok": False, "error": "invalid remote path"}
        raw_name = unicodedata.normalize("NFC", Path(norm_rem).name).rstrip(". ")
        if not raw_name or raw_name.startswith("."):
            return {"ok": False, "error": "invalid filename"}
        raw_obj = Path(raw_name)
        raw_ext = "" if is_dir else re.sub(r"[^A-Za-z0-9.]+", "", raw_obj.suffix.lower())[:12]
        raw_stem = re.sub(r"[^A-Za-z0-9._\-\u0400-\u04FF ()]+", "_", raw_obj.name if is_dir else raw_obj.stem)[:110].strip("._ ") or "item"
        bundle_exts = (".app", ".pkg", ".bundle", ".framework", ".workflow", ".action", ".scptd", ".prefpane", ".plugin", ".saver")
        if any(raw_name.lower().endswith(be) for be in bundle_exts):
            return {"ok": False, "error": "application bundles are refused"}
        assembled_p = Path(f"{raw_stem}{raw_ext}")
        all_dl_exts = {s.lower() for s in assembled_p.suffixes} | ({raw_ext} if raw_ext else set())
        if not is_dir and (raw_ext in UNSAFE_DOWNLOAD_EXTS or (all_dl_exts & UNSAFE_DOWNLOAD_EXTS)):
            return {"ok": False, "error": f"extension '{assembled_p.suffix.lower() or raw_ext}' is refused for safety"}
        raw_req_id = str(req.get("req_id") or "").strip()
        req_id = raw_req_id if re.fullmatch(r"[0-9a-f]{16,64}", raw_req_id) else ""
        pull_entry: dict | None = None
        if req_id and not dry_run:
            now_m = time.monotonic()
            with PULL_REQ_LOCK:
                stale = [
                    k for k, v in _PULL_REQ_STATES.items()
                    if v.get("done_ts") is not None and (now_m - float(v["done_ts"])) > 300.0
                ]
                for k in stale:
                    _PULL_REQ_STATES.pop(k, None)
                if len(_PULL_REQ_STATES) > 128:
                    done_items = sorted(
                        ((float(v["done_ts"]), k) for k, v in _PULL_REQ_STATES.items() if v.get("done_ts") is not None)
                    )
                    for _, k in done_items[: max(0, len(_PULL_REQ_STATES) - 96)]:
                        _PULL_REQ_STATES.pop(k, None)
                existing = _PULL_REQ_STATES.get(req_id)
                if existing is not None:
                    if existing.get("key") != (norm_rem, is_dir):
                        return {"ok": False, "error": "conflicting req_id"}
                    if existing.get("done_ts") is not None:
                        cached_res = existing.get("result")
                        if isinstance(cached_res, dict):
                            return dict(cached_res)
                        return {"ok": False, "error": "in-flight download failed"}
                    # Supersede any prior dead-socket waiter so flapping tunnels never pin >1 waiter per req_id
                    existing["waiter_gen"] += 1
                    my_gen = existing["waiter_gen"]
                    cond = existing["cond"]
                    cond.notify_all()
                    deadline_w = time.monotonic() + 290.0
                    while existing.get("done_ts") is None:
                        if existing["waiter_gen"] != my_gen:
                            return {"ok": False, "error": "superseded by reconnect"}
                        rem_w = deadline_w - time.monotonic()
                        if rem_w <= 0:
                            return {"ok": False, "error": "timed out waiting for in-flight download"}
                        cond.wait(timeout=rem_w)
                    cached_res = existing.get("result")
                    if isinstance(cached_res, dict):
                        return dict(cached_res)
                    return {"ok": False, "error": "timed out waiting for in-flight download"}
                else:
                    pull_entry = {
                        "key": (norm_rem, is_dir),
                        "cond": threading.Condition(PULL_REQ_LOCK),
                        "waiter_gen": 0,
                        "result": None,
                        "done_ts": None,
                    }
                    _PULL_REQ_STATES[req_id] = pull_entry

        def _exec_pull() -> dict:
            dl_dir = Path(os.environ.get("CC_BRIDGE_DOWNLOADS_DIR") or str(DOWNLOADS_DIR))
            if dl_dir.is_symlink():
                return {"ok": False, "error": "downloads directory is a symlink"}
            dl_dir.mkdir(parents=True, exist_ok=True)
            dest = None
            for idx in range(1, 200):
                cand_name = f"{raw_stem}{raw_ext}" if idx == 1 else f"{raw_stem} ({idx}){raw_ext}"
                cand = dl_dir / cand_name
                try:
                    if is_dir:
                        os.mkdir(str(cand), 0o700)
                    else:
                        fd = os.open(str(cand), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                        os.close(fd)
                    dest = cand
                    break
                except FileExistsError:
                    continue
            if dest is None:
                return {"ok": False, "error": "could not allocate unique destination in Downloads"}
            if dry_run:
                try:
                    if is_dir:
                        dest.rmdir()
                    else:
                        dest.unlink(missing_ok=True)
                except OSError:
                    pass
                return {"ok": True, "route": "pull-downloads", "path": str(dest), "remote_path": norm_rem, "is_dir": is_dir}
            if not shutil.which("rsync"):
                try:
                    dest.rmdir() if is_dir else dest.unlink(missing_ok=True)
                except OSError:
                    pass
                return {"ok": False, "error": "rsync is not installed on client"}
            sync_host = SSH_ALIAS
            try:
                g_out = subprocess.check_output(["ssh", "-G", "frontier-vps-sync"], stdin=subprocess.DEVNULL, stderr=subprocess.DEVNULL, text=True, timeout=3)
                for ln in g_out.splitlines():
                    ps = ln.split(None, 1)
                    if len(ps) == 2 and ps[0].lower() == "hostname" and ps[1].strip() and ps[1].strip() != "frontier-vps-sync":
                        sync_host = "frontier-vps-sync"
                        break
            except Exception:
                pass
            is_openrsync = False
            try:
                v_out = subprocess.check_output(["rsync", "--version"], stderr=subprocess.STDOUT, text=True, timeout=3)
                is_openrsync = "openrsync" in v_out.lower()
            except Exception:
                pass
            rem_src_raw = f"{norm_rem}/" if is_dir else norm_rem
            rem_spec = f"{sync_host}:{shlex.quote(rem_src_raw)}" if is_openrsync else f"{sync_host}:{rem_src_raw}"
            prot = [] if is_openrsync else ["-s"]
            dst_arg = f"{str(dest)}/" if is_dir else str(dest)
            cmd = [
                "rsync", "-rltz", "--partial", "--no-perms", *prot, "--safe-links", "--no-devices", "--no-specials",
                "-e", "ssh -o BatchMode=yes -o ConnectTimeout=14",
                "--", rem_spec, dst_arg,
            ]
            pull_deadline = time.monotonic() + 280.0
            r = None
            ok_codes = (0, 23, 24) if is_dir else (0,)
            for attempt in range(4):
                rem_s = int(pull_deadline - time.monotonic())
                if rem_s < 10:
                    shutil.rmtree(dest, ignore_errors=True) if is_dir else dest.unlink(missing_ok=True)
                    return {"ok": False, "error": "download timed out — run 'frontier pull' directly for multi-GB transfers"}
                try:
                    r = subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=rem_s)
                except subprocess.TimeoutExpired:
                    shutil.rmtree(dest, ignore_errors=True) if is_dir else dest.unlink(missing_ok=True)
                    return {"ok": False, "error": "download timed out — run 'frontier pull' directly for multi-GB transfers"}
                if r.returncode in ok_codes:
                    break
                if r.returncode in (12, 30, 255) and attempt < 3 and (time.monotonic() + 12.0) < pull_deadline:
                    time.sleep(1.0)
                    continue
                break
            if r is None or r.returncode not in ok_codes:
                shutil.rmtree(dest, ignore_errors=True) if is_dir else dest.unlink(missing_ok=True)
                err_s = ((r.stderr or r.stdout) if r is not None else "rsync failed").strip().splitlines()
                return {"ok": False, "error": (err_s[-1] if err_s else f"rsync exited {r.returncode if r is not None else 1}")[:200]}
            try:
                if is_dir:
                    sanitize_pulled_directory(dest, bundle_exts)
                    if os.path.exists("/usr/bin/xattr"):
                        subprocess.run(
                            ["/usr/bin/xattr", "-r", "-w", "com.apple.quarantine", "0081;00000000;FrontierBridge;", str(dest)],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=45, check=False,
                        )
                else:
                    quarantine_and_strip_exec(dest)
            except Exception as post_exc:
                shutil.rmtree(dest, ignore_errors=True) if is_dir else dest.unlink(missing_ok=True)
                return {"ok": False, "error": f"post-download sanitization failed: {post_exc}"[:200]}
            reveal_path_on_desktop(dest)
            return {"ok": True, "route": "pull-downloads", "path": str(dest), "is_dir": is_dir}

        if pull_entry is None:
            return _exec_pull()
        final_res: dict = {"ok": False, "error": "internal pull error"}
        try:
            final_res = _exec_pull()
            return final_res
        finally:
            with PULL_REQ_LOCK:
                pull_entry["result"] = final_res
                pull_entry["done_ts"] = time.monotonic()
                pull_entry["cond"].notify_all()

    if action == "open_push_file":
        norm_filename = unicodedata.normalize("NFC", str(req.get("filename") or "file.bin"))
        raw_obj = Path(Path(norm_filename).name)
        raw_ext = re.sub(r"[^A-Za-z0-9.]+", "", raw_obj.suffix.lower())[:10]
        raw_stem = re.sub(r"[^A-Za-z0-9._\-\u0400-\u04FF]+", "_", raw_obj.stem)[:110].strip("._") or "file"
        safe_name = f"{raw_stem}{raw_ext}" if raw_ext else raw_stem
        ext = Path(safe_name).suffix.lower()
        if ext not in SAFE_OPEN_EXTS:
            return {"ok": False, "error": f"extension '{ext or '(none)'}' is not in safe allowlist"}
        b64 = str(req.get("data_b64") or "")
        try:
            data = base64.b64decode(b64, validate=True)
        except Exception:
            return {"ok": False, "error": "invalid base64"}
        if len(data) > 50 * 1024 * 1024:
            return {"ok": False, "error": "payload too large"}
        CACHE_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
        try:
            os.chmod(CACHE_DIR, 0o700)
        except OSError:
            pass
        prune_cache()
        dest = CACHE_DIR / f"{time.time_ns()}-{safe_name}"
        fd = os.open(str(dest), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            with os.fdopen(fd, "wb") as f:
                f.write(data)
        except Exception:
            dest.unlink(missing_ok=True)
            raise
        quarantine_and_strip_exec(dest)
        if dry_run:
            return {"ok": True, "route": "open-pushed-cache", "path": str(dest), "bytes": len(data)}
        open_path_or_url_on_desktop(str(dest))
        return {"ok": True, "route": "open-pushed-cache", "path": str(dest), "bytes": len(data)}

    if action == "set_clipboard":
        text = req.get("text")
        if not isinstance(text, str):
            return {"ok": False, "error": "text must be a string"}
        raw_bytes = text.encode("utf-8")
        if len(raw_bytes) > MAX_CLIPBOARD_BYTES:
            return {"ok": False, "error": "clipboard payload exceeds 2 MiB cap"}
        if dry_run:
            return {"ok": True, "route": "mac-clipboard", "bytes": len(raw_bytes)}
        env = {**os.environ, "LANG": "en_US.UTF-8", "LC_ALL": "en_US.UTF-8"}
        if sys.platform == "darwin":
            subprocess.run(
                ["/usr/bin/pbcopy"],
                input=raw_bytes,
                env=env,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=4,
                check=True,
            )
        elif os.environ.get("WAYLAND_DISPLAY") and shutil.which("wl-copy"):
            subprocess.run(["wl-copy"], input=raw_bytes, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=4, check=True)
        elif os.environ.get("DISPLAY") and shutil.which("xclip"):
            subprocess.run(["xclip", "-selection", "clipboard"], input=raw_bytes, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=4, check=True)
        else:
            return {"ok": False, "error": "no clipboard utility found"}
        return {"ok": True, "route": "mac-clipboard", "bytes": len(raw_bytes)}

    if action == "open_ide":
        editor = str(req.get("editor") or "").strip().lower()
        if editor not in SUPPORTED_IDE_EDITORS:
            return {"ok": False, "error": f"unsupported editor: {editor}"}

        def validate_ide_remote_path(val: object) -> tuple[str | None, str | None]:
            if (
                not isinstance(val, str)
                or not val
                or val.startswith("-")
                or any(ord(c) < 32 or ord(c) == 127 for c in val)
            ):
                return None, "invalid remote path"
            pp_obj = PurePosixPath(val)
            if ".." in pp_obj.parts or not pp_obj.is_absolute():
                return None, "path traversal refused"
            try:
                pp_obj.relative_to(allowed_ide_root)
            except ValueError:
                return None, f"remote path must be inside {allowed_ide_root}"
            return str(pp_obj), None

        allowed_ide_root = PurePosixPath(os.environ.get("FRONTIER_IDE_ALLOW_ROOT") or "/home/claude")
        norm_path, path_err = validate_ide_remote_path(req.get("remote_path"))
        if path_err or norm_path is None:
            return {"ok": False, "error": path_err or "invalid remote path"}

        diff_raw = req.get("diff_remote_path")
        norm_diff_path: str | None = None
        if diff_raw is not None:
            norm_diff_path, diff_err = validate_ide_remote_path(diff_raw)
            if diff_err or norm_diff_path is None:
                return {"ok": False, "error": diff_err or "invalid diff path"}

        target_type = str(req.get("target_type") or "file")
        if target_type not in ("dir", "file"):
            return {"ok": False, "error": "invalid target_type"}
        line = req.get("line")
        col = req.get("col")
        if line is not None and (not isinstance(line, int) or isinstance(line, bool) or not (1 <= line <= 1_000_000)):
            return {"ok": False, "error": "invalid line number"}
        if col is not None and (not isinstance(col, int) or isinstance(col, bool) or not (1 <= col <= 1_000_000)):
            return {"ok": False, "error": "invalid column number"}
        window_mode = str(req.get("window_mode") or "").strip().lower()
        if window_mode not in ("", "new", "reuse"):
            window_mode = ""

        alias = get_ssh_alias()
        cli_bin = resolve_ide_cli(editor)
        if not cli_bin and not dry_run:
            # macOS fallback: open via IDE Remote-SSH URI when CLI is not installed in PATH
            if sys.platform == "darwin" and norm_diff_path is None:
                scheme_map = {
                    "code": "vscode",
                    "cursor": "cursor",
                    "windsurf": "windsurf",
                    "agy": "antigravity",
                    "zed": "zed",
                }
                scheme = scheme_map[editor]
                enc_path = quote(norm_path, safe="/:")
                suffix = f":{line}:{col or 1}" if (target_type == "file" and line is not None) else ""
                if editor == "zed":
                    uri = f"zed://ssh/{quote(alias, safe='')}{enc_path}{suffix}"
                else:
                    uri = f"{scheme}://vscode-remote/ssh-remote+{quote(alias, safe='')}{enc_path}{suffix}"
                spawn_detached(["/usr/bin/open", uri])
                return {"ok": True, "route": f"ide-{editor}-uri"}
            return {"ok": False, "error": f"{editor} CLI not found on client"}

        cli_cmd = cli_bin or editor
        win_flags: list[str] = []
        if window_mode == "new":
            win_flags = ["-n"] if editor == "zed" else ["--new-window"]
        elif window_mode == "reuse":
            win_flags = ["-r"] if editor == "zed" else ["--reuse-window"]

        if editor == "zed":
            loc = f"{norm_path}:{line}:{col or 1}" if (target_type == "file" and line is not None) else norm_path
            argv = [cli_cmd, *win_flags, f"ssh://{alias}{loc}"]
        elif norm_diff_path is not None:
            argv = [cli_cmd, *win_flags, "--remote", f"ssh-remote+{alias}", "--diff", norm_path, norm_diff_path]
        elif target_type == "file" and line is not None:
            argv = [cli_cmd, *win_flags, "--remote", f"ssh-remote+{alias}", "--goto", f"{norm_path}:{line}:{col or 1}"]
        else:
            argv = [cli_cmd, *win_flags, "--remote", f"ssh-remote+{alias}", norm_path]
        if dry_run:
            return {"ok": True, "route": f"ide-{editor}", "argv": argv}
        spawn_detached(argv)
        return {"ok": True, "route": f"ide-{editor}"}

    if action == "confirm_and_push_file":
        raw_path = str(req.get("path") or "")
        resolved, snap = validate_shareable_user_file(raw_path)
        if resolved is None or snap is None:
            # Uniform opaque denial prevents any filesystem existence/type/size oracle
            return {"ok": False, "error": "file cannot be shared"}
        if dry_run:
            return {"ok": True, "route": "confirm-and-push-file", "local_path": str(resolved)}

        if time.monotonic() - _LAST_CONFIRM_DENY_TS < CONFIRM_COOLDOWN_SEC:
            return {"ok": False, "error": "file cannot be shared"}
        if not CONFIRM_PUSH_LOCK.acquire(blocking=False):
            return {"ok": False, "error": "file cannot be shared"}

        try:
            size_kb = max(1, (snap[2] + 1023) // 1024)
            rel_display = "~/" + str(resolved.relative_to(HOME.resolve()))
            lang_val = os.environ.get("FRONTIER_LANG")
            if not lang_val:
                target_env = HOME / ".frontier" / "target.env"
                if target_env.is_file():
                    try:
                        for raw_line in target_env.read_text(encoding="utf-8", errors="ignore").splitlines():
                            if raw_line.strip().startswith("FRONTIER_LANG="):
                                lang_val = raw_line.split("=", 1)[1].strip().strip("'\"")
                                break
                    except OSError:
                        pass
            is_ru = (lang_val or os.environ.get("LANG") or "").lower().startswith("ru")
            prompt_msg = (
                f"Отправить файл {rel_display} ({size_kb} КБ) на сервер Claude Code?"
                if is_ru
                else f"Share {rel_display} ({size_kb} KB) with Claude Code on your server?"
            )
            btn_cancel = "Отмена" if is_ru else "Cancel"
            btn_ok = "Отправить" if is_ru else "Share"

            approved = False
            if sys.platform == "darwin":
                # Present via System Events so the prompt appears in front of the active terminal
                # without leaving background Focus issues; Cancel is ALWAYS the default button.
                script = (
                    "on run argv\n"
                    "tell application \"System Events\"\n"
                    "  activate\n"
                    "  set r to display dialog (item 1 of argv) with title \"Frontier\" "
                    "buttons {(item 2 of argv), (item 3 of argv)} default button (item 2 of argv) cancel button (item 2 of argv) giving up after 20\n"
                    "end tell\n"
                    "if gave up of r then return \"TIMEOUT\"\n"
                    "return button returned of r\n"
                    "end run"
                )
                try:
                    dlg = subprocess.run(
                        ["/usr/bin/osascript", "-e", script, "--", prompt_msg, btn_cancel, btn_ok],
                        capture_output=True,
                        text=True,
                        timeout=22,
                    )
                    approved = dlg.returncode == 0 and dlg.stdout.strip() == btn_ok
                except Exception:
                    approved = False
            elif shutil.which("zenity"):
                try:
                    dlg = subprocess.run(
                        [
                            "zenity", "--question", "--no-markup", "--default-cancel",
                            "--title=Frontier", f"--text={prompt_msg}", "--timeout=20",
                        ],
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                        timeout=22,
                    )
                    approved = dlg.returncode == 0
                except Exception:
                    approved = False
            if not approved:
                _LAST_CONFIRM_DENY_TS = time.monotonic()
                return {"ok": False, "error": "file share declined or timed out"}

            # Post-dialog TOCTOU re-validation: exact same inode, size, and mtime
            resolved_after, snap_after = validate_shareable_user_file(raw_path)
            if resolved_after != resolved or snap_after != snap:
                return {"ok": False, "error": "file changed during confirmation"}

            pusher = resolve_push_helper()
            if not pusher.is_file():
                return {"ok": False, "error": "cc-push-drop-file helper missing"}
            r = subprocess.run([str(pusher), "--", str(resolved_after)], capture_output=True, text=True, timeout=18)
            if r.returncode != 0 or not r.stdout.strip():
                return {"ok": False, "error": "failed to upload file to server"}
            raw_out = r.stdout.strip()
            try:
                parts = shlex.split(raw_out)
                remote_path = parts[0] if parts else raw_out
            except ValueError:
                remote_path = raw_out.strip("\"'")
            return {"ok": True, "route": "confirm-and-push-file", "remote_path": remote_path}
        finally:
            CONFIRM_PUSH_LOCK.release()

    if action == "notify":
        def _clean_text(s: str) -> str:
            s = re.sub(r"[\r\n\t]+", " ", s)
            s = "".join(ch for ch in s if unicodedata.category(ch) not in ("Cc", "Cf"))
            return re.sub(r" {2,}", " ", s).strip()

        title = (_clean_text(str(req.get("title") or "Frontier")) or "Frontier")[:80]
        subtitle = _clean_text(str(req.get("subtitle") or ""))[:120]
        raw_msg = req.get("message") if req.get("message") is not None else req.get("body")
        body = _clean_text(str(raw_msg or ""))[:240]
        raw_session = str(req.get("session") or "").strip()
        session = raw_session if SESSION_NAME_RE.fullmatch(raw_session) else ""
        if dry_run:
            out_n: dict[str, object] = {"ok": True, "route": "mac-notify", "title": title, "body": body, "message": body}
            if subtitle:
                out_n["subtitle"] = subtitle
            if session:
                out_n["session"] = session
            return out_n
        if sys.platform == "darwin":
            ui_payload: dict[str, str] = {
                "type": "notify",
                "style": "info",
                "title": title,
                "message": body,
            }
            if subtitle:
                ui_payload["subtitle"] = subtitle
            if session:
                ui_payload["session"] = session
            delivered_ui = send_ui_socket_message(ui_payload)
            if not delivered_ui:
                script = "on run argv\ndisplay notification (item 1 of argv) with title (item 2 of argv)\nend run"
                spawn_detached(["/usr/bin/osascript", "-e", script, "--", body, title])
        elif shutil.which("notify-send"):
            spawn_detached(["notify-send", "--", title, body])
        return {"ok": True, "route": "mac-notify"}

    if action == "start_qr_proxy":
        if not local_only:
            return {"ok": False, "error": "start_qr_proxy is restricted to local client control"}
        remote_port_raw = req.get("remote_port")
        if not isinstance(remote_port_raw, int) or isinstance(remote_port_raw, bool):
            return {"ok": False, "error": "invalid remote_port"}
        remote_port = int(remote_port_raw)
        if not (1024 <= remote_port <= 65535) or remote_port in protected_ports:
            return {"ok": False, "error": f"port {remote_port} is protected or invalid"}

        mappings = load_port_mappings()
        local_port_raw = req.get("local_port")
        if local_port_raw is None:
            local_port = mappings.get(remote_port, remote_port)
        elif isinstance(local_port_raw, int) and not isinstance(local_port_raw, bool):
            local_port = int(local_port_raw)
        else:
            return {"ok": False, "error": "invalid local_port"}

        if not (1024 <= local_port <= 65535) or local_port in protected_ports:
            return {"ok": False, "error": f"local_port {local_port} is protected or invalid"}

        allow_unlisted = os.environ.get("CC_QR_PROXY_ALLOW_ANY_LOCAL") == "1"
        if not allow_unlisted and not dry_run:
            allowed_locals = set(mappings.values())
            expected_local = mappings.get(remote_port)
            if expected_local is not None:
                if local_port != expected_local:
                    return {"ok": False, "error": f"local_port {local_port} does not match mirrored port for {remote_port}"}
            elif local_port not in allowed_locals:
                return {"ok": False, "error": f"port {remote_port} is not currently mirrored"}

        lan_ip_raw = str(req.get("lan_ip") or "").strip()
        lan_ip = lan_ip_raw or detect_local_lan_ipv4()
        if not lan_ip or not is_valid_local_lan_ipv4(lan_ip):
            return {"ok": False, "error": f"invalid or non-local LAN IPv4: '{lan_ip_raw}'"}

        if dry_run:
            tok = secrets.token_hex(16)
            return {
                "ok": True,
                "url": f"http://{lan_ip}:0/_fqr_{tok}/",
                "proxy_port": 0,
                "remote_port": remote_port,
                "local_port": local_port,
                "lan_ip": lan_ip,
            }

        try:
            return QR_PROXY_MANAGER.start_proxy(
                remote_port=remote_port,
                local_port=local_port,
                lan_ip=lan_ip,
            )
        except Exception as exc:
            return {"ok": False, "error": f"failed to start QR proxy: {exc}"}

    if action == "stop_qr_proxy":
        if not local_only:
            return {"ok": False, "error": "stop_qr_proxy is restricted to local client control"}
        rp_raw = req.get("remote_port")
        if rp_raw is not None:
            if not isinstance(rp_raw, int) or isinstance(rp_raw, bool):
                return {"ok": False, "error": "invalid remote_port"}
            stopped = QR_PROXY_MANAGER.stop_proxy(int(rp_raw))
        else:
            stopped = QR_PROXY_MANAGER.stop_proxy(None)
        return {"ok": True, "stopped": stopped}

    if action == "list_qr_proxies":
        if not local_only:
            return {"ok": False, "error": "list_qr_proxies is restricted to local client control"}
        return {"ok": True, "ports": QR_PROXY_MANAGER.list_ports()}

    if action == "list_shared_dirs":
        if not local_only:
            return {"ok": False, "error": "list_shared_dirs is restricted to local client control"}
        dirs = load_shared_mac_dirs()
        return {
            "ok": True,
            "dirs": [{"path": str(d), "name": d.name, "display": _display_mac_path(d)} for d in dirs],
        }

    if action == "grant_shared_dir":
        if not local_only:
            return {"ok": False, "error": "grant_shared_dir is restricted to local client control"}
        raw_p = str(req.get("path") or "")
        granted = grant_shared_mac_dir(raw_p)
        if granted is None:
            return {"ok": False, "error": "directory is not eligible for server access"}
        return {"ok": True, "path": str(granted), "display": _display_mac_path(granted)}

    if action == "revoke_shared_dir":
        if not local_only:
            return {"ok": False, "error": "revoke_shared_dir is restricted to local client control"}
        raw_p = str(req.get("path") or "")
        removed = revoke_shared_mac_dir(raw_p)
        return {"ok": True, "removed": removed}

    if action == "clear_shared_dirs":
        if not local_only:
            return {"ok": False, "error": "clear_shared_dirs is restricted to local client control"}
        count = clear_shared_mac_dirs()
        return {"ok": True, "cleared": count}

    if action == "list_from_mac":
        raw_path = str(req.get("path") or "").strip()
        if not raw_path:
            dirs = load_shared_mac_dirs()
            return {
                "ok": True,
                "route": "from-mac-grants",
                "mode": "grants",
                "grants": [{"name": d.name, "display": _display_mac_path(d)} for d in dirs],
            }
        resolved, matched_grant, _ = validate_from_mac_candidate(raw_path, require_dir=True)
        if resolved is None:
            return {"ok": False, "error": "path is not accessible"}
        if dry_run:
            return {
                "ok": True,
                "route": "from-mac-list-granted" if matched_grant else "from-mac-list-confirm",
                "display": _display_mac_path(resolved),
                "granted": matched_grant is not None,
            }
        raw_req_id = str(req.get("req_id") or "").strip()
        req_id = raw_req_id if re.fullmatch(r"[0-9a-f]{16,64}", raw_req_id) else ""

        def _exec_list() -> dict:
            global _LAST_CONFIRM_DENY_TS
            folder_granted_now = False
            if matched_grant is None:
                if time.monotonic() - _LAST_CONFIRM_DENY_TS < CONFIRM_COOLDOWN_SEC:
                    return {"ok": False, "error": "path is not accessible"}
                if not CONFIRM_PUSH_LOCK.acquire(blocking=False):
                    return {"ok": False, "error": "another share request is already waiting for approval"}
                try:
                    approved, grant_folder = _prompt_user_from_mac_approval(resolved, resolved, is_list=True)
                    if not approved:
                        _LAST_CONFIRM_DENY_TS = time.monotonic()
                        return {"ok": False, "error": "folder access declined or timed out"}
                    if grant_folder:
                        folder_granted_now = grant_shared_mac_dir(str(resolved)) is not None
                finally:
                    CONFIRM_PUSH_LOCK.release()
            # Re-verify directory post-approval
            resolved_now, _, _ = validate_from_mac_candidate(str(resolved), require_dir=True)
            if resolved_now != resolved:
                return {"ok": False, "error": "directory changed during confirmation"}
            entries: list[dict] = []
            try:
                with os.scandir(resolved_now) as it:
                    for ent in it:
                        nm = ent.name
                        if is_secret_share_filename(nm) or _has_forbidden_share_parts((nm,)):
                            continue
                        try:
                            if ent.is_symlink():
                                continue
                            st = ent.stat(follow_symlinks=False)
                            if ent.is_dir(follow_symlinks=False):
                                entries.append({"name": nm, "type": "dir", "size": 0, "mtime": int(st.st_mtime)})
                            elif ent.is_file(follow_symlinks=False):
                                entries.append({"name": nm, "type": "file", "size": int(st.st_size), "mtime": int(st.st_mtime)})
                        except OSError:
                            continue
            except OSError:
                return {"ok": False, "error": "could not list directory"}
            entries.sort(key=lambda e: (0 if e["type"] == "dir" else 1, str(e["name"]).lower()))
            return {
                "ok": True,
                "route": "from-mac-list",
                "mode": "entries",
                "display": _display_mac_path(resolved_now),
                "granted": (matched_grant is not None) or folder_granted_now,
                "entries": entries[:500],
                "truncated": len(entries) > 500,
            }

        return _coalesce_from_mac_request(req_id, ("list", str(resolved)), dry_run, _exec_list)

    if action == "request_from_mac":
        raw_path = str(req.get("path") or "").strip()
        dest, dest_err = validate_from_mac_remote_dest(req.get("dest"))
        if dest_err:
            return {"ok": False, "error": dest_err}
        resolved, matched_grant, snap = validate_from_mac_candidate(raw_path, require_dir=False)
        if resolved is None or snap is None:
            return {"ok": False, "error": "path is not accessible"}
        if dry_run:
            return {
                "ok": True,
                "route": "from-mac-granted" if matched_grant else "from-mac-confirm",
                "local_path": str(resolved),
                "is_dir": resolved.is_dir(),
                "granted": matched_grant is not None,
                "dest": dest or "",
            }
        raw_req_id = str(req.get("req_id") or "").strip()
        req_id = raw_req_id if re.fullmatch(r"[0-9a-f]{16,64}", raw_req_id) else ""

        def _exec_req() -> dict:
            global _LAST_CONFIRM_DENY_TS
            folder_granted_now = False
            if matched_grant is None:
                if time.monotonic() - _LAST_CONFIRM_DENY_TS < CONFIRM_COOLDOWN_SEC:
                    return {"ok": False, "error": "path is not accessible"}
                if not CONFIRM_PUSH_LOCK.acquire(blocking=False):
                    return {"ok": False, "error": "another share request is already waiting for approval"}
                try:
                    grant_cand = resolved if resolved.is_dir() else validate_grantable_mac_dir(str(resolved.parent))
                    approved, grant_folder = _prompt_user_from_mac_approval(resolved, grant_cand, is_list=False)
                    if not approved:
                        _LAST_CONFIRM_DENY_TS = time.monotonic()
                        return {"ok": False, "error": "file share declined or timed out"}
                    # Post-dialog TOCTOU re-validation
                    resolved_after, _, snap_after = validate_from_mac_candidate(str(resolved), require_dir=resolved.is_dir())
                    if resolved_after != resolved or snap_after is None:
                        return {"ok": False, "error": "path changed during confirmation"}
                    if resolved.is_file() and snap_after != snap:
                        return {"ok": False, "error": "file changed during confirmation"}
                    if resolved.is_dir() and snap_after[:2] != snap[:2]:
                        return {"ok": False, "error": "directory changed during confirmation"}
                    if grant_folder and grant_cand is not None:
                        folder_granted_now = grant_shared_mac_dir(str(grant_cand)) is not None
                finally:
                    CONFIRM_PUSH_LOCK.release()
            else:
                resolved_after, _, _ = validate_from_mac_candidate(str(resolved), require_dir=resolved.is_dir())
                if resolved_after != resolved:
                    return {"ok": False, "error": "path is not accessible"}

            remote_path, push_err = _run_push_strict(resolved, dest)
            if push_err or not remote_path:
                return {"ok": False, "error": push_err or "failed to upload to server"}
            return {
                "ok": True,
                "route": "from-mac-granted" if matched_grant else "from-mac-confirmed",
                "remote_path": remote_path,
                "is_dir": resolved.is_dir(),
                "folder_granted": folder_granted_now,
            }

        return _coalesce_from_mac_request(req_id, ("req", str(resolved), dest or ""), dry_run, _exec_req)

    if action == "pick_from_mac":
        dest, dest_err = validate_from_mac_remote_dest(req.get("dest"))
        if dest_err:
            return {"ok": False, "error": dest_err}
        raw_prompt = str(req.get("prompt") or "")
        clean_prompt = re.sub(r"[\r\n\t]+", " ", raw_prompt)
        clean_prompt = "".join(ch for ch in clean_prompt if unicodedata.category(ch) not in ("Cc", "Cf")).strip()[:160]
        if dry_run:
            return {"ok": True, "route": "from-mac-pick", "dest": dest or "", "prompt": clean_prompt}
        raw_req_id = str(req.get("req_id") or "").strip()
        req_id = raw_req_id if re.fullmatch(r"[0-9a-f]{16,64}", raw_req_id) else ""

        def _exec_pick() -> dict:
            if not CONFIRM_PUSH_LOCK.acquire(blocking=False):
                return {"ok": False, "error": "another share request is already waiting for approval"}
            picked_paths: list[str] = []
            try:
                if sys.platform == "darwin":
                    pb_bin = resolve_pasteboard_helper()
                    if not pb_bin.is_file():
                        return {"ok": False, "error": "cc-pasteboard helper missing"}
                    cmd = [str(pb_bin), "--mode", "pick-paths"]
                    if clean_prompt:
                        cmd.extend(["--prompt", clean_prompt])
                    try:
                        r = subprocess.run(cmd, capture_output=True, text=True, timeout=125)
                    except subprocess.TimeoutExpired:
                        return {"ok": False, "error": "file picker timed out"}
                    try:
                        res = json.loads((r.stdout or "").strip() or "{}")
                    except Exception:
                        res = {}
                    if r.returncode != 0 or not res.get("ok"):
                        return {"ok": False, "error": "file picker cancelled"}
                    raw_list = res.get("paths")
                    if isinstance(raw_list, list):
                        picked_paths = [str(x) for x in raw_list[:20] if isinstance(x, str)]
                elif shutil.which("zenity"):
                    zcmd = ["zenity", "--file-selection", "--multiple", "--separator=\n", "--title=Frontier"]
                    try:
                        r = subprocess.run(zcmd, capture_output=True, text=True, timeout=125)
                    except subprocess.TimeoutExpired:
                        return {"ok": False, "error": "file picker timed out"}
                    if r.returncode != 0 or not r.stdout.strip():
                        return {"ok": False, "error": "file picker cancelled"}
                    picked_paths = [ln.strip() for ln in r.stdout.splitlines() if ln.strip()][:20]
                else:
                    return {"ok": False, "error": "no graphical file picker available on client"}
            finally:
                CONFIRM_PUSH_LOCK.release()

            if not picked_paths:
                return {"ok": False, "error": "no eligible files or folders selected"}
            eff_dest = dest
            if eff_dest and len(picked_paths) > 1 and not eff_dest.endswith("/"):
                eff_dest += "/"
            uploaded: list[str] = []
            for p_raw in picked_paths:
                resolved, _, _ = validate_from_mac_candidate(p_raw, require_dir=False)
                if resolved is None:
                    continue
                rpath, perr = _run_push_strict(resolved, eff_dest)
                if perr or not rpath:
                    return {"ok": False, "error": perr or "failed to upload selected path"}
                uploaded.append(rpath)
            if not uploaded:
                return {"ok": False, "error": "selected paths are not eligible for sharing"}
            return {"ok": True, "route": "from-mac-picked", "remote_paths": uploaded}

        return _coalesce_from_mac_request(req_id, ("pick", dest or "", clean_prompt), dry_run, _exec_pick)

    return {"ok": False, "error": f"unsupported action: {action}"}


def handle_connection(conn: socket.socket, *, local_only: bool = False) -> None:
    with conn:
        deadline = time.monotonic() + CONN_DEADLINE_S
        chunks = []
        total = 0
        try:
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError("connection deadline exceeded")
                conn.settimeout(remaining)
                buf = conn.recv(65536)
                if not buf:
                    break
                total += len(buf)
                if total > MAX_FRAME_BYTES:
                    raise ValueError("frame exceeds 70 MiB cap")
                chunks.append(buf)
                if b"\n" in buf:
                    break
            raw = b"".join(chunks).decode("utf-8", errors="replace").strip()
            req = json.loads(raw) if raw else {}
            if sys.platform.startswith("linux") and not os.environ.get("DISPLAY") and not os.environ.get("WAYLAND_DISPLAY"):
                hydrate_linux_graphical_env()
            resp = handle_payload(req, local_only=local_only)
        except Exception as e:
            resp = {"ok": False, "error": str(e)}
        try:
            conn.settimeout(5.0)
            conn.sendall((json.dumps(resp, ensure_ascii=False) + "\n").encode("utf-8"))
        except OSError:
            pass


_LAST_LINUX_ENV_HYDRATE_TS = -1e9


def hydrate_linux_graphical_env(force: bool = False) -> None:
    global _LAST_LINUX_ENV_HYDRATE_TS
    if not sys.platform.startswith("linux"):
        return
    if not force and (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")):
        return
    now = time.monotonic()
    if not force and (now - _LAST_LINUX_ENV_HYDRATE_TS < 5.0):
        return
    _LAST_LINUX_ENV_HYDRATE_TS = now
    if not shutil.which("systemctl"):
        return
    try:
        out = subprocess.check_output(["systemctl", "--user", "show-environment"], text=True, timeout=3)
    except Exception:
        return
    for line in out.splitlines():
        if "=" not in line:
            continue
        k, v = line.split("=", 1)
        if k in ("DISPLAY", "WAYLAND_DISPLAY", "XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS") and v:
            if force or not os.environ.get(k):
                os.environ[k] = v


_RFC1918_NETS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
)


def is_valid_local_lan_ipv4(ip_str: str) -> bool:
    """Return True iff `ip_str` is a non-loopback RFC1918 private IPv4 genuinely bound on this host."""
    try:
        ip = ipaddress.IPv4Address(ip_str)
    except ValueError:
        return False
    if ip.is_loopback or ip.is_link_local or ip.is_unspecified or ip.is_multicast:
        return False
    if not any(ip in net for net in _RFC1918_NETS):
        return False
    # Verify this IPv4 is actually bound to a local interface on this machine via non-connecting bind
    s = None
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.bind((ip_str, 0))
        return True
    except OSError:
        return False
    finally:
        if s is not None:
            try:
                s.close()
            except OSError:
                pass


_IGNORED_LAN_IF_PREFIXES = (
    "utun", "tun", "tap", "wg", "tailscale", "awdl", "llw", "bridge",
    "docker", "br-", "veth", "virbr", "lo",
)


def _is_rfc1918_unicast(ip_str: str) -> bool:
    try:
        ip = ipaddress.IPv4Address(ip_str)
    except ValueError:
        return False
    if ip.is_loopback or ip.is_link_local or ip.is_unspecified or ip.is_multicast:
        return False
    return any(ip in net for net in _RFC1918_NETS)


def parse_lan_ipv4_from_ifconfig(text: str) -> str | None:
    """Parse BSD/macOS `ifconfig` output, skipping VPN/virtual interfaces (`utun*`, `awdl*`, `bridge*`, etc.)."""
    preferred: str | None = None
    en_fallback: str | None = None
    other_fallback: str | None = None
    cur_if = ""
    cur_ok = False
    for raw in text.splitlines():
        m_if = re.match(r"^([A-Za-z0-9._-]+):\s+flags=[0-9a-fx]+<([^>]*)>", raw)
        if m_if:
            cur_if = m_if.group(1)
            flags = set(m_if.group(2).split(","))
            if_l = cur_if.lower()
            cur_ok = (
                "UP" in flags
                and "RUNNING" in flags
                and "LOOPBACK" not in flags
                and not any(if_l.startswith(pref) for pref in _IGNORED_LAN_IF_PREFIXES)
            )
            continue
        if not cur_ok:
            continue
        m_in = re.match(r"^\s+inet\s+(\d+\.\d+\.\d+\.\d+)\b", raw)
        if not m_in:
            continue
        cand = m_in.group(1)
        if not _is_rfc1918_unicast(cand):
            continue
        if cur_if == "en0":
            preferred = cand
        elif cur_if.startswith("en") and en_fallback is None:
            en_fallback = cand
        elif other_fallback is None:
            other_fallback = cand
    return preferred or en_fallback or other_fallback


def parse_lan_ipv4_from_ip_addr(text: str) -> str | None:
    """Parse Linux `ip -4 -o addr show up scope global` output, skipping VPN/container interfaces."""
    preferred: str | None = None
    fallback: str | None = None
    for raw in text.splitlines():
        m = re.match(r"^\d+:\s+([A-Za-z0-9._@-]+)\s+inet\s+(\d+\.\d+\.\d+\.\d+)/\d+", raw.strip())
        if not m:
            continue
        if_name = m.group(1).split("@", 1)[0]
        if_l = if_name.lower()
        if any(if_l.startswith(pref) for pref in _IGNORED_LAN_IF_PREFIXES):
            continue
        cand = m.group(2)
        if not _is_rfc1918_unicast(cand):
            continue
        if if_l.startswith(("wlan", "wlp", "eth", "enp", "eno")):
            if preferred is None:
                preferred = cand
        elif fallback is None:
            fallback = cand
    return preferred or fallback


def detect_local_lan_ipv4() -> str | None:
    """Detect a physical LAN RFC1918 IPv4 bound on this host, skipping VPN tunnels (`utun*`, `wg*`, etc.)."""
    if sys.platform == "darwin":
        for en_if in ("en0", "en1"):
            try:
                out = subprocess.check_output(
                    ["/usr/sbin/ipconfig", "getifaddr", en_if],
                    stdin=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    text=True,
                    timeout=1.5,
                ).strip()
                if out and is_valid_local_lan_ipv4(out):
                    return out
            except Exception:
                pass
        try:
            if_out = subprocess.check_output(
                ["/sbin/ifconfig"],
                stdin=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                text=True,
                timeout=2.0,
            )
            cand = parse_lan_ipv4_from_ifconfig(if_out)
            if cand and is_valid_local_lan_ipv4(cand):
                return cand
        except Exception:
            pass
    elif sys.platform.startswith("linux"):
        try:
            ip_out = subprocess.check_output(
                ["ip", "-4", "-o", "addr", "show", "up", "scope", "global"],
                stdin=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                text=True,
                timeout=2.0,
            )
            cand = parse_lan_ipv4_from_ip_addr(ip_out)
            if cand and is_valid_local_lan_ipv4(cand):
                return cand
        except Exception:
            pass

    # Last-resort fallback when interface enumerators are unavailable
    for probe_target in (("192.168.255.255", 9), ("172.31.255.255", 9), ("10.255.255.255", 9)):
        s = None
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect(probe_target)
            cand = s.getsockname()[0]
            if is_valid_local_lan_ipv4(cand):
                return cand
        except OSError:
            continue
        finally:
            if s is not None:
                try:
                    s.close()
                except OSError:
                    pass
    return None


def _extract_cookie_value(cookie_headers: list[str], name: str) -> str:
    prefix = f"{name}="
    for hdr in cookie_headers:
        for part in hdr.split(";"):
            item = part.strip()
            if item.startswith(prefix):
                return item[len(prefix):].strip()
    return ""


def _strip_cookie_name(cookie_headers: list[str], name: str) -> str:
    prefix = f"{name}="
    kept: list[str] = []
    for hdr in cookie_headers:
        for part in hdr.split(";"):
            item = part.strip()
            if item and not item.startswith(prefix):
                kept.append(item)
    return "; ".join(kept)


def _rewrite_referer_header(referer_val: str, lan_ip: str, proxy_port: int, remote_port: int) -> str:
    try:
        p = urlparse(referer_val)
    except ValueError:
        return referer_val
    if p.hostname == lan_ip and (p.port == proxy_port or p.port is None):
        return urlunparse(("http", f"localhost:{remote_port}", p.path, p.params, p.query, p.fragment))
    return referer_val


class _QRProxyEntry:
    def __init__(
        self,
        *,
        remote_port: int,
        local_port: int,
        lan_ip: str,
        proxy_port: int,
        token: str,
        server: asyncio.AbstractServer,
        idle_sec: float,
    ) -> None:
        self.remote_port = remote_port
        self.local_port = local_port
        self.lan_ip = lan_ip
        self.proxy_port = proxy_port
        self.token = token
        self.server = server
        self.idle_sec = idle_sec
        self.last_activity = [time.monotonic()]
        self.watchdog_task: asyncio.Task | None = None


class _QRProxyManager:
    """Pure-stdlib asyncio HTTP+WebSocket reverse proxy manager for instant `<20ms` LAN QR previews."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._loop: asyncio.AbstractEventLoop | None = None
        self._thread: threading.Thread | None = None
        self._entries: dict[int, _QRProxyEntry] = {}

    def _ensure_loop(self) -> asyncio.AbstractEventLoop:
        with self._lock:
            if self._loop is not None and self._loop.is_running():
                return self._loop
            ready = threading.Event()
            loop_holder: list[asyncio.AbstractEventLoop] = []

            def _runner() -> None:
                lp = asyncio.new_event_loop()
                asyncio.set_event_loop(lp)
                loop_holder.append(lp)
                ready.set()
                lp.run_forever()

            t = threading.Thread(target=_runner, daemon=True)
            t.start()
            ready.wait(timeout=2.0)
            self._thread = t
            self._loop = loop_holder[0]
            return self._loop

    async def _close_entry(self, remote_port: int) -> bool:
        entry = self._entries.pop(remote_port, None)
        if entry is None:
            return False
        if entry.watchdog_task is not None and not entry.watchdog_task.done():
            entry.watchdog_task.cancel()
        entry.server.close()
        try:
            await asyncio.wait_for(entry.server.wait_closed(), timeout=1.0)
        except Exception:
            pass
        return True

    async def _handle_client(
        self,
        entry: _QRProxyEntry,
        c_reader: asyncio.StreamReader,
        c_writer: asyncio.StreamWriter,
    ) -> None:
        u_writer: asyncio.StreamWriter | None = None
        try:
            raw_head = bytearray()
            while b"\r\n\r\n" not in raw_head:
                chunk = await asyncio.wait_for(c_reader.read(8192), timeout=15.0)
                if not chunk:
                    return
                raw_head.extend(chunk)
                if len(raw_head) > 65536:
                    c_writer.write(b"HTTP/1.1 431 Request Header Fields Too Large\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    await c_writer.drain()
                    return

            head_end = raw_head.index(b"\r\n\r\n")
            head_bytes = bytes(raw_head[:head_end])
            leftover = bytes(raw_head[head_end + 4:])
            lines = head_bytes.split(b"\r\n")
            if not lines:
                return
            # Reject bare CR/LF or control chars in request line or headers (blocks header smuggling)
            bad_ctl = False
            for idx_l, raw_l in enumerate(lines):
                if b"\r" in raw_l or b"\n" in raw_l:
                    bad_ctl = True
                    break
                for b_val in raw_l:
                    if (b_val < 0x20 and (idx_l == 0 or b_val != 0x09)) or b_val == 0x7F:
                        bad_ctl = True
                        break
                if bad_ctl:
                    break
            if bad_ctl:
                c_writer.write(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                await c_writer.drain()
                return
            try:
                req_line = lines[0].decode("latin-1")
                method, target, version = req_line.split(" ", 2)
                if not re.fullmatch(r"[A-Z]{1,16}", method) or not target or " " in target or not version.startswith("HTTP/1."):
                    raise ValueError("invalid request line")
            except ValueError:
                c_writer.write(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                await c_writer.drain()
                return

            headers: list[tuple[str, str]] = []
            cookie_hdrs: list[str] = []
            is_websocket = False
            for raw_line in lines[1:]:
                if b":" not in raw_line:
                    c_writer.write(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    await c_writer.drain()
                    return
                k_b, v_b = raw_line.split(b":", 1)
                k = k_b.decode("latin-1").strip()
                v = v_b.decode("latin-1").strip()
                if not k or any(ch.isspace() for ch in k):
                    c_writer.write(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    await c_writer.drain()
                    return
                kl = k.lower()
                if kl == "cookie":
                    cookie_hdrs.append(v)
                elif kl == "upgrade" and v.lower() == "websocket":
                    is_websocket = True
                headers.append((k, v))

            split_t = urlsplit(target)
            path_only = split_t.path or "/"
            token_prefix = f"/_fqr_{entry.token}"

            # 1. Entry URL `/_fqr_<tok>/...` sets HttpOnly cookie and 302-redirects to `/` (or same-origin remainder)
            if path_only == token_prefix or path_only.startswith(token_prefix + "/"):
                rest = path_only[len(token_prefix):]
                if "\\" in rest:
                    c_writer.write(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    await c_writer.drain()
                    return
                # Normalize leading slashes strictly to a single `/` to prevent protocol-relative open redirects (`//evil.example`)
                rest = "/" + rest.lstrip("/")
                if split_t.query:
                    rest = f"{rest}?{split_t.query}"
                entry.last_activity[0] = time.monotonic()
                resp = (
                    f"HTTP/1.1 302 Found\r\n"
                    f"Location: {rest}\r\n"
                    f"Set-Cookie: _fqr={entry.token}; Path=/; HttpOnly; SameSite=Lax\r\n"
                    f"Cache-Control: no-store\r\n"
                    f"Content-Length: 0\r\n"
                    f"Connection: close\r\n\r\n"
                ).encode("latin-1")
                c_writer.write(resp)
                await c_writer.drain()
                return

            # 2. Authenticate via `_fqr` cookie (or `_fqr` query param) on BOTH HTTP and WebSocket Upgrade
            presented = _extract_cookie_value(cookie_hdrs, "_fqr")
            if not presented and split_t.query:
                for qk, qv in parse_qsl(split_t.query, keep_blank_values=True):
                    if qk == "_fqr":
                        presented = qv
                        break
            if not presented or not secrets.compare_digest(presented, entry.token):
                c_writer.write(
                    b"HTTP/1.1 403 Forbidden\r\n"
                    b"Content-Type: text/plain; charset=utf-8\r\n"
                    b"Content-Length: 10\r\n"
                    b"Cache-Control: no-store\r\n"
                    b"Connection: close\r\n\r\n"
                    b"Forbidden\n"
                )
                await c_writer.drain()
                return

            entry.last_activity[0] = time.monotonic()

            # 3. Rewrite Host, Origin, Referer for Vite 6+ allowedHosts & HMR WebSocket compatibility
            out_headers: list[tuple[str, str]] = []
            saw_host = False
            cleaned_cookie = _strip_cookie_name(cookie_hdrs, "_fqr")
            emitted_cookie = False
            for k, v in headers:
                kl = k.lower()
                if kl == "host":
                    if not saw_host:
                        out_headers.append(("Host", f"localhost:{entry.remote_port}"))
                        saw_host = True
                elif kl == "origin":
                    out_headers.append(("Origin", f"http://localhost:{entry.remote_port}"))
                elif kl == "referer":
                    out_headers.append(("Referer", _rewrite_referer_header(v, entry.lan_ip, entry.proxy_port, entry.remote_port)))
                elif kl == "cookie":
                    if cleaned_cookie and not emitted_cookie:
                        out_headers.append(("Cookie", cleaned_cookie))
                        emitted_cookie = True
                elif not is_websocket and kl in ("connection", "keep-alive", "proxy-connection"):
                    continue
                else:
                    out_headers.append((k, v))
            if not saw_host:
                out_headers.insert(0, ("Host", f"localhost:{entry.remote_port}"))
            if not is_websocket:
                out_headers.append(("Connection", "close"))

            try:
                u_reader, u_writer = await asyncio.wait_for(
                    asyncio.open_connection("127.0.0.1", entry.local_port),
                    timeout=5.0,
                )
            except (OSError, asyncio.TimeoutError):
                c_writer.write(
                    b"HTTP/1.1 502 Bad Gateway\r\n"
                    b"Content-Type: text/plain; charset=utf-8\r\n"
                    b"Content-Length: 12\r\n"
                    b"Connection: close\r\n\r\n"
                    b"Bad Gateway\n"
                )
                await c_writer.drain()
                return

            req_out = f"{method} {target} {version}\r\n" + "".join(f"{k}: {v}\r\n" for k, v in out_headers) + "\r\n"
            u_writer.write(req_out.encode("latin-1") + leftover)
            await u_writer.drain()

            t1 = asyncio.create_task(_pipe_one_way(c_reader, u_writer, entry.last_activity, idle_timeout_s=entry.idle_sec))
            t2 = asyncio.create_task(_pipe_one_way(u_reader, c_writer, entry.last_activity, idle_timeout_s=entry.idle_sec))
            await asyncio.gather(t1, t2, return_exceptions=True)
        except (OSError, asyncio.TimeoutError, asyncio.CancelledError):
            pass
        finally:
            for w in (u_writer, c_writer):
                if w is not None:
                    w.close()
                    try:
                        await w.wait_closed()
                    except Exception:
                        pass

    async def _start_coro(self, remote_port: int, local_port: int, lan_ip: str, idle_sec: float) -> dict:
        await self._close_entry(remote_port)
        token = secrets.token_hex(16)
        entry_box: list[_QRProxyEntry] = []

        async def _cb(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
            if entry_box:
                await self._handle_client(entry_box[0], r, w)

        server = await asyncio.start_server(_cb, host=lan_ip, port=0, reuse_address=True, backlog=64)
        proxy_port = int(server.sockets[0].getsockname()[1])
        entry = _QRProxyEntry(
            remote_port=remote_port,
            local_port=local_port,
            lan_ip=lan_ip,
            proxy_port=proxy_port,
            token=token,
            server=server,
            idle_sec=idle_sec,
        )
        entry_box.append(entry)

        async def _idle_watchdog() -> None:
            step = min(5.0, max(0.05, idle_sec / 4.0))
            try:
                while True:
                    await asyncio.sleep(step)
                    if (time.monotonic() - entry.last_activity[0]) >= idle_sec:
                        closed = await self._close_entry(remote_port)
                        if closed:
                            try:
                                send_ui_socket_message({"type": "qr_proxy_stopped", "remote_port": remote_port})
                            except Exception:
                                pass
                        return
            except asyncio.CancelledError:
                return

        entry.watchdog_task = asyncio.create_task(_idle_watchdog())
        self._entries[remote_port] = entry
        return {
            "ok": True,
            "url": f"http://{lan_ip}:{proxy_port}/_fqr_{token}/",
            "proxy_port": proxy_port,
            "remote_port": remote_port,
            "local_port": local_port,
            "lan_ip": lan_ip,
        }

    def start_proxy(
        self,
        *,
        remote_port: int,
        local_port: int,
        lan_ip: str,
        idle_sec: float | None = None,
    ) -> dict:
        if idle_sec is None:
            raw_idle = os.environ.get("CC_QR_PROXY_IDLE_SEC") or "1800"
            try:
                idle_sec = max(0.2, float(raw_idle))
            except ValueError:
                idle_sec = 1800.0
        else:
            idle_sec = max(0.2, float(idle_sec))
        loop = self._ensure_loop()
        fut = asyncio.run_coroutine_threadsafe(
            self._start_coro(remote_port, local_port, lan_ip, idle_sec),
            loop,
        )
        return fut.result(timeout=3.0)

    def stop_proxy(self, remote_port: int | None = None) -> list[int]:
        loop = self._loop
        if loop is None or not loop.is_running():
            return []

        async def _stop_coro() -> list[int]:
            if remote_port is not None:
                return [remote_port] if await self._close_entry(remote_port) else []
            ports = list(self._entries.keys())
            stopped: list[int] = []
            for p in ports:
                if await self._close_entry(p):
                    stopped.append(p)
            return stopped

        fut = asyncio.run_coroutine_threadsafe(_stop_coro(), loop)
        return fut.result(timeout=3.0)

    def list_ports(self) -> list[int]:
        loop = self._loop
        if loop is None or not loop.is_running():
            return []

        async def _list_coro() -> list[int]:
            return sorted(self._entries.keys())

        fut = asyncio.run_coroutine_threadsafe(_list_coro(), loop)
        return fut.result(timeout=2.0)


QR_PROXY_MANAGER = _QRProxyManager()


def _load_target_env_map() -> dict[str, str]:
    out: dict[str, str] = {}
    if TARGET_ENV_FILE.is_file():
        for raw in TARGET_ENV_FILE.read_text(encoding="utf-8", errors="ignore").splitlines():
            s = raw.strip()
            if "=" in s and not s.startswith("#"):
                k, v = s.split("=", 1)
                v = v.strip()
                try:
                    toks = shlex.split(v)
                    val = toks[0] if len(toks) == 1 else v.strip("\"'")
                except ValueError:
                    val = v.strip("\"'")
                out[k.strip()] = val
    return out


def _is_ipv6_literal(host_bytes: bytes) -> bool:
    try:
        h = host_bytes.decode("ascii", errors="strict").strip()
    except UnicodeDecodeError:
        return False
    if h.startswith("[") and h.endswith("]"):
        h = h[1:-1]
    if ":" not in h:
        return False
    try:
        return isinstance(ipaddress.ip_address(h.split("%", 1)[0]), ipaddress.IPv6Address)
    except ValueError:
        return False


def _poke_vps_link_sigusr1() -> bool:
    import signal as _sig

    if not hasattr(_sig, "SIGUSR1"):
        return False
    hp = FRONTIER_DIR / "vps-link-health.json"
    try:
        if not hp.is_file() or hp.is_symlink():
            return False
        data = json.loads(hp.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            return False
        pid = data.get("pid")
        if not isinstance(pid, int) or pid <= 1:
            return False
        upd = float(data.get("updatedEpoch") or 0.0)
        ps = subprocess.run(
            ["ps", "-ww", "-o", "args=", "-p", str(pid)],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=1.5,
        )
        if ps.returncode != 0 or "cc-vps-link" not in ps.stdout:
            return False
        os.kill(pid, _sig.SIGUSR1)
        if upd > 0.0 and (time.time() - upd) <= 90.0:
            return True
        poll_dl = time.monotonic() + 0.80
        while time.monotonic() < poll_dl:
            time.sleep(0.05)
            try:
                if not hp.is_file() or hp.is_symlink():
                    continue
                d2 = json.loads(hp.read_text(encoding="utf-8"))
                if not isinstance(d2, dict) or d2.get("pid") != pid:
                    return False
                upd2 = float(d2.get("updatedEpoch") or 0.0)
                if upd2 > 0.0 and (time.time() - upd2) <= 10.0:
                    return True
            except Exception:
                continue
        return False
    except Exception:
        return False


def trigger_vps_link_heal(min_interval_s: float = 10.0) -> bool:
    """Debounced non-destructive poke (SIGUSR1) of vps-link, falling back to service restart only if dead."""
    global _LAST_VPS_LINK_HEAL_TS
    with SOCKS_HEAL_LOCK:
        now = time.monotonic()
        if (now - _LAST_VPS_LINK_HEAL_TS) < min_interval_s:
            return False
        _LAST_VPS_LINK_HEAL_TS = now

    def _run() -> None:
        try:
            if _poke_vps_link_sigusr1():
                return
            if sys.platform == "darwin":
                subprocess.run(
                    ["/bin/launchctl", "kickstart", "-k", f"gui/{os.getuid()}/com.frontier.vps-link"],
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=5,
                )
            elif shutil.which("systemctl"):
                subprocess.run(
                    ["systemctl", "--user", "restart", "frontier-vps-link.service"],
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=5,
                )
        except Exception:
            pass

    threading.Thread(target=_run, daemon=True).start()
    return True


async def _async_read_socks5_reply(reader: asyncio.StreamReader, timeout: float) -> tuple[int, bytes]:
    hdr = await asyncio.wait_for(reader.readexactly(4), timeout=timeout)
    if hdr[0] != 0x05:
        raise OSError(f"invalid SOCKS5 reply version: {hdr[0]}")
    rep = hdr[1]
    atyp = hdr[3]
    if atyp == 0x01:
        rest = await asyncio.wait_for(reader.readexactly(6), timeout=timeout)
    elif atyp == 0x03:
        alen = await asyncio.wait_for(reader.readexactly(1), timeout=timeout)
        rest = alen + await asyncio.wait_for(reader.readexactly(alen[0] + 2), timeout=timeout)
    elif atyp == 0x04:
        rest = await asyncio.wait_for(reader.readexactly(18), timeout=timeout)
    else:
        raise OSError(f"invalid SOCKS5 reply atyp: {atyp}")
    return rep, hdr + rest


async def _pipe_one_way(
    src: asyncio.StreamReader,
    dst: asyncio.StreamWriter,
    last_activity: list[float],
    idle_timeout_s: float = 300.0,
) -> None:
    try:
        while True:
            try:
                chunk = await asyncio.wait_for(src.read(65536), timeout=30.0)
            except asyncio.TimeoutError:
                if (time.monotonic() - last_activity[0]) >= idle_timeout_s:
                    break
                continue
            if not chunk:
                break
            last_activity[0] = time.monotonic()
            dst.write(chunk)
            await dst.drain()
    except (ConnectionError, OSError, asyncio.CancelledError):
        pass
    finally:
        try:
            if dst.can_write_eof():
                dst.write_eof()
        except (OSError, RuntimeError):
            pass


async def _handle_socks5_stream(
    c_reader: asyncio.StreamReader,
    c_writer: asyncio.StreamWriter,
    upstream_host: str,
    upstream_port: int,
    *,
    sem: asyncio.Semaphore,
    total_deadline_s: float = 14.0,
    reply_timeout_s: float = 12.0,
    idle_timeout_s: float = 300.0,
    heal_cb=None,
) -> None:
    """Fail-closed asyncio SOCKS5 gateway (`127.0.0.1:10880` -> `127.0.0.1:10881`).

    Never connects directly to any external network.
    Separates local tunnel failures (Phase A: upstream refused/closed/unresponsive) from remote
    destination latency (Phase B: slow third-party host), so one slow site NEVER kills healthy vps-link.
    """
    u_writer: asyncio.StreamWriter | None = None
    try:
        async with sem:
            sock = c_writer.get_extra_info("socket")
            if sock is not None:
                try:
                    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                except OSError:
                    pass

            # 1. SOCKS5 client greeting
            hdr = await asyncio.wait_for(c_reader.readexactly(2), timeout=5.0)
            if hdr[0] != 0x05:
                return
            nmethods = hdr[1]
            if nmethods > 0:
                methods = await asyncio.wait_for(c_reader.readexactly(nmethods), timeout=5.0)
                if 0x00 not in methods:
                    c_writer.write(b"\x05\xff")
                    await c_writer.drain()
                    return
            c_writer.write(b"\x05\x00")
            await c_writer.drain()

            # 2. Read single SOCKS5 request header
            req_hdr = await asyncio.wait_for(c_reader.readexactly(4), timeout=5.0)
            if req_hdr[0] != 0x05:
                return
            cmd = req_hdr[1]
            atyp = req_hdr[3]
            if atyp == 0x01:
                req_rest = await asyncio.wait_for(c_reader.readexactly(6), timeout=5.0)
            elif atyp == 0x03:
                alen = await asyncio.wait_for(c_reader.readexactly(1), timeout=5.0)
                host_and_port = await asyncio.wait_for(c_reader.readexactly(alen[0] + 2), timeout=5.0)
                if _is_ipv6_literal(host_and_port[:alen[0]]):
                    # Fail-closed IPv6 literal rejection at the gateway
                    c_writer.write(b"\x05\x08\x00\x01\x00\x00\x00\x00\x00\x00")
                    await c_writer.drain()
                    return
                req_rest = alen + host_and_port
            elif atyp == 0x04:
                _ = await asyncio.wait_for(c_reader.readexactly(18), timeout=5.0)
                # Fail-closed IPv6 rejection at the gateway
                c_writer.write(b"\x05\x08\x00\x01\x00\x00\x00\x00\x00\x00")
                await c_writer.drain()
                return
            else:
                c_writer.write(b"\x05\x08\x00\x01\x00\x00\x00\x00\x00\x00")
                await c_writer.drain()
                return

            if cmd != 0x01:
                c_writer.write(b"\x05\x07\x00\x01\x00\x00\x00\x00\x00\x00")
                await c_writer.drain()
                return

            raw_connect_req = req_hdr + req_rest

            # 3. Connect strictly to local upstream SSH SOCKS5 (`127.0.0.1:10881`)
            deadline = time.monotonic() + max(0.5, total_deadline_s)
            healed_once = False
            raw_reply: bytes | None = None
            rep_code = 0x01
            u_reader: asyncio.StreamReader | None = None

            while time.monotonic() < deadline:
                rem = deadline - time.monotonic()
                if rem <= 0.05:
                    break
                cand_r: asyncio.StreamReader | None = None
                cand_w: asyncio.StreamWriter | None = None
                # Phase A: local tunnel connect + local SOCKS5 greeting (proves vps-link process is up)
                try:
                    cand_r, cand_w = await asyncio.wait_for(
                        asyncio.open_connection(upstream_host, upstream_port),
                        timeout=min(1.5, rem),
                    )
                    usock = cand_w.get_extra_info("socket")
                    if usock is not None:
                        try:
                            usock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                        except OSError:
                            pass
                    cand_w.write(b"\x05\x01\x00")
                    await cand_w.drain()
                    ack = await asyncio.wait_for(cand_r.readexactly(2), timeout=min(2.0, rem))
                    if ack != b"\x05\x00":
                        raise OSError("upstream SOCKS5 rejected no-auth")
                except (OSError, asyncio.IncompleteReadError, asyncio.TimeoutError):
                    if cand_w is not None:
                        cand_w.close()
                        try:
                            await cand_w.wait_closed()
                        except Exception:
                            pass
                    if heal_cb is not None and not healed_once:
                        healed_once = True
                        try:
                            heal_cb()
                        except Exception:
                            pass
                    sleep_for = min(0.25, max(0.0, deadline - time.monotonic()))
                    if sleep_for > 0:
                        await asyncio.sleep(sleep_for)
                    continue

                # Phase B: send CONNECT through live local upstream to VPS
                try:
                    cand_w.write(raw_connect_req)
                    await cand_w.drain()
                    rep_code, raw_reply = await _async_read_socks5_reply(
                        cand_r,
                        timeout=min(reply_timeout_s, max(0.3, deadline - time.monotonic())),
                    )
                    u_reader, u_writer = cand_r, cand_w
                    break
                except asyncio.TimeoutError:
                    # Remote destination timed out while local vps-link socket stayed open:
                    # NEVER kill healthy vps-link (would sever all tabs, mac-bridge & cua-mcp).
                    cand_w.close()
                    try:
                        await cand_w.wait_closed()
                    except Exception:
                        pass
                    raw_reply = b"\x05\x04\x00\x01\x00\x00\x00\x00\x00\x00"
                    rep_code = 0x04
                    break
                except (OSError, asyncio.IncompleteReadError):
                    # Upstream vps-link closed/reset mid-CONNECT (tunnel just died): heal & retry
                    cand_w.close()
                    try:
                        await cand_w.wait_closed()
                    except Exception:
                        pass
                    if heal_cb is not None and not healed_once:
                        healed_once = True
                        try:
                            heal_cb()
                        except Exception:
                            pass
                    sleep_for = min(0.25, max(0.0, deadline - time.monotonic()))
                    if sleep_for > 0:
                        await asyncio.sleep(sleep_for)

            if raw_reply is None:
                c_writer.write(b"\x05\x01\x00\x01\x00\x00\x00\x00\x00\x00")
                await c_writer.drain()
                return

            c_writer.write(raw_reply)
            await c_writer.drain()
            if rep_code != 0x00 or u_reader is None or u_writer is None:
                return

            last_act = [time.monotonic()]
            t1 = asyncio.create_task(_pipe_one_way(c_reader, u_writer, last_act, idle_timeout_s=idle_timeout_s))
            t2 = asyncio.create_task(_pipe_one_way(u_reader, c_writer, last_act, idle_timeout_s=idle_timeout_s))
            await asyncio.gather(t1, t2, return_exceptions=True)
    except (OSError, asyncio.IncompleteReadError, asyncio.TimeoutError, asyncio.CancelledError):
        pass
    finally:
        for w in (u_writer, c_writer):
            if w is not None:
                w.close()
                try:
                    await w.wait_closed()
                except Exception:
                    pass


def start_socks5_supervisor(
    listen_port: int,
    upstream_port: int,
    *,
    stop_event: threading.Event | None = None,
    total_deadline_s: float = 14.0,
    reply_timeout_s: float = 12.0,
    idle_timeout_s: float = 300.0,
    heal_cb=None,
) -> tuple[threading.Thread, int | None]:
    """Start fail-closed asyncio SOCKS5 supervisor on `127.0.0.1:<listen_port>` -> `127.0.0.1:<upstream_port>`."""
    bound_port: list[int | None] = [None]
    ready_ev = threading.Event()

    def _run() -> None:
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)

        async def _serve_loop() -> None:
            server = None
            sem = asyncio.Semaphore(256)
            cb = heal_cb if heal_cb is not None else trigger_vps_link_heal
            while stop_event is None or not stop_event.is_set():
                try:
                    server = await asyncio.start_server(
                        lambda r, w: _handle_socks5_stream(
                            r,
                            w,
                            "127.0.0.1",
                            upstream_port,
                            sem=sem,
                            total_deadline_s=total_deadline_s,
                            reply_timeout_s=reply_timeout_s,
                            idle_timeout_s=idle_timeout_s,
                            heal_cb=cb,
                        ),
                        host="127.0.0.1",
                        port=listen_port,
                        reuse_address=True,
                        backlog=128,
                    )
                    actual_port = server.sockets[0].getsockname()[1] if server.sockets else listen_port
                    bound_port[0] = actual_port
                    ready_ev.set()
                    print(
                        f"cc-mac-bridge SOCKS5 supervisor listening on 127.0.0.1:{actual_port} -> 127.0.0.1:{upstream_port}",
                        flush=True,
                    )
                    break
                except OSError as exc:
                    if exc.errno == errno.EADDRINUSE:
                        await asyncio.sleep(0.4)
                        continue
                    ready_ev.set()
                    return
            if server is None:
                ready_ev.set()
                return
            try:
                async with server:
                    while stop_event is None or not stop_event.is_set():
                        await asyncio.sleep(0.15)
            finally:
                server.close()
                try:
                    await asyncio.wait_for(server.wait_closed(), timeout=1.0)
                except Exception:
                    pass

        try:
            loop.run_until_complete(_serve_loop())
        finally:
            pending = asyncio.all_tasks(loop)
            for task in pending:
                task.cancel()
            if pending:
                loop.run_until_complete(asyncio.gather(*pending, return_exceptions=True))
            loop.close()

    t = threading.Thread(target=_run, daemon=True)
    t.start()
    ready_ev.wait(timeout=2.0)
    return t, bound_port[0]


def serve() -> None:
    hydrate_linux_graphical_env()
    prune_cache()
    enable_socks = os.environ.get("CC_MAC_BRIDGE_DISABLE_SOCKS") != "1" and (
        os.environ.get("CC_MAC_BRIDGE_ENABLE_SOCKS") == "1"
        or (os.environ.get("CC_BRIDGE_DRY_RUN") != "1" and not os.environ.get("CC_MAC_BRIDGE_LOCAL_SOCK"))
    )
    if enable_socks:
        try:
            tenv = _load_target_env_map()
            listen_port = int(os.environ.get("CC_AUTH_SOCKS_PORT") or tenv.get("CC_AUTH_SOCKS_PORT") or "10880")
            upstream_port = int(
                os.environ.get("CC_UPSTREAM_SOCKS_PORT")
                or tenv.get("CC_UPSTREAM_SOCKS_PORT")
                or str(listen_port + 1)
            )
            if 1024 <= listen_port <= 65535 and 1024 <= upstream_port <= 65535 and listen_port != upstream_port:
                start_socks5_supervisor(listen_port, upstream_port)
        except ValueError:
            pass

    def _bind_unix_sock(path: Path) -> socket.socket:
        path.parent.mkdir(parents=True, exist_ok=True)
        if path.parent.resolve() == FRONTIER_DIR.resolve():
            os.chmod(path.parent, 0o700)
        if path.exists() or path.is_symlink():
            path.unlink()
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        old_umask = os.umask(0o177)
        try:
            s.bind(str(path))
        finally:
            os.umask(old_umask)
        os.chmod(path, 0o600)
        s.listen(16)
        return s

    srv = _bind_unix_sock(SOCK_PATH)
    ctl_srv: socket.socket | None = None
    if LOCAL_CTL_SOCK_PATH.resolve() != SOCK_PATH.resolve():
        ctl_srv = _bind_unix_sock(LOCAL_CTL_SOCK_PATH)
    print(f"cc-mac-bridge listening on {SOCK_PATH}", flush=True)

    sel = selectors.DefaultSelector()
    sel.register(srv, selectors.EVENT_READ, data=False)
    if ctl_srv is not None:
        sel.register(ctl_srv, selectors.EVENT_READ, data=True)

    with concurrent.futures.ThreadPoolExecutor(max_workers=12) as pool:
        while True:
            for key, _ in sel.select():
                sock_obj = key.fileobj
                assert isinstance(sock_obj, socket.socket)
                conn, _ = sock_obj.accept()
                pool.submit(handle_connection, conn, local_only=bool(key.data))


def _run_share_cli(argv: list[str]) -> int:
    sub = argv[0] if argv else "list"
    rest = argv[1:]
    ru = _bridge_is_ru()
    if sub in ("list", "status"):
        as_json = "--json" in rest
        dirs = load_shared_mac_dirs()
        if as_json:
            print(json.dumps([{"path": str(d), "name": d.name, "display": _display_mac_path(d)} for d in dirs], ensure_ascii=False, indent=2))
            return 0
        if not dirs:
            print(
                "Нет папок Mac с постоянным доступом для сервера (добавить: frontier share add <папка>)."
                if ru
                else "No Mac folders pre-shared with the server (add one: frontier share add <dir>)."
            )
            return 0
        for d in dirs:
            print(f"{_display_mac_path(d)}\t{d}")
        return 0
    if sub == "add":
        if not rest:
            sys.stderr.write("Usage: frontier share add <local_dir>\n")
            return 2
        granted = grant_shared_mac_dir(rest[0])
        if granted is None:
            sys.stderr.write(
                "Эту папку нельзя открыть для сервера (выберите конкретную рабочую папку проекта, не системную и не скрытую).\n"
                if ru
                else "Refusing directory (choose a specific non-hidden project/materials folder, not a system or top-level home directory).\n"
            )
            return 2
        print(
            f"Серверу разрешён доступ (только чтение через from-mac): {_display_mac_path(granted)}"
            if ru
            else f"Server granted read-only from-mac access: {_display_mac_path(granted)}"
        )
        return 0
    if sub in ("remove", "revoke", "rm"):
        if not rest:
            sys.stderr.write("Usage: frontier share remove <local_dir>\n")
            return 2
        removed = revoke_shared_mac_dir(rest[0])
        if not removed:
            sys.stderr.write("Папка не найдена в списке разрешённых.\n" if ru else "Folder not found in shared list.\n")
            return 1
        print("Доступ закрыт." if ru else "Folder access revoked.")
        return 0
    if sub == "clear":
        cnt = clear_shared_mac_dirs()
        print(f"Закрыт доступ к папкам: {cnt}" if ru else f"Revoked folder grants: {cnt}")
        return 0
    sys.stderr.write("Usage: frontier share [list [--json]|add <local_dir>|remove <local_dir>|clear]\n")
    return 2


if __name__ == "__main__":
    if len(sys.argv) >= 2 and sys.argv[1] == "--share-cli":
        raise SystemExit(_run_share_cli(sys.argv[2:]))
    serve()
