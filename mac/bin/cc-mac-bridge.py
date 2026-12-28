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
import ipaddress
import json
import os
import re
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
from urllib.parse import quote, urlparse

HOME = Path.home()
FRONTIER_DIR = HOME / ".frontier"
SOCK_PATH = Path(os.environ.get("CC_MAC_BRIDGE_LOCAL_SOCK") or (FRONTIER_DIR / "mac-bridge.sock"))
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

# Strictly non-active document/media/text formats (no .html/.htm/.svg, no legacy macro .doc/.xls/.ppt)
SAFE_OPEN_EXTS = {
    ".pdf", ".png", ".jpg", ".jpeg", ".webp", ".gif",
    ".csv", ".tsv", ".xlsx", ".docx", ".pptx", ".odt", ".ods", ".odp", ".rtf",
    ".txt", ".md", ".json", ".jsonl", ".yaml", ".yml", ".toml", ".log", ".sql",
    ".mp4", ".mov", ".mp3", ".wav", ".m4a",
}
# Extensions refused even for reveal-only ~/Downloads delivery (macOS/Windows executables & launchers)
UNSAFE_DOWNLOAD_EXTS = {
    ".app", ".pkg", ".dmg", ".command", ".action", ".workflow", ".scpt", ".scptd",
    ".terminal", ".webloc", ".inetloc", ".url", ".exe", ".msi", ".bat", ".cmd",
    ".ps1", ".vbs", ".jar", ".lnk",
}


def resolve_ide_cli(editor: str) -> str | None:
    if editor == "code":
        candidates = [
            str(HOME / ".local/bin/code"),
            "/opt/homebrew/bin/code",
            "/usr/local/bin/code",
            "/Applications/Visual Studio Code.app/Contents/Resources/app/bin/code",
            str(HOME / "Applications/Visual Studio Code.app/Contents/Resources/app/bin/code"),
            str(HOME / "Downloads/Visual Studio Code.app/Contents/Resources/app/bin/code"),
        ]
    elif editor == "cursor":
        candidates = [
            str(HOME / ".local/bin/cursor"),
            "/opt/homebrew/bin/cursor",
            "/usr/local/bin/cursor",
            "/Applications/Cursor.app/Contents/Resources/app/bin/cursor",
            str(HOME / "Applications/Cursor.app/Contents/Resources/app/bin/cursor"),
        ]
    else:
        return None
    for c in candidates:
        if os.path.isfile(c) and os.access(c, os.X_OK):
            return c
    return shutil.which(editor)


def resolve_push_helper() -> Path:
    tcc_safe = FRONTIER_DIR / "bin" / "cc-push-drop-file"
    if tcc_safe.is_file():
        return tcc_safe
    return HOME / ".local" / "bin" / "cc-push-drop-file"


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


def load_mirrored_ports() -> set[int]:
    if MIRRORED_PORTS_FILE.is_file():
        try:
            d = json.loads(MIRRORED_PORTS_FILE.read_text(encoding="utf-8"))
            return {int(p) for p in (d.get("ports") or []) if isinstance(p, int)}
        except Exception:
            pass
    return set()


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


def send_hud_notification(title: str, subtitle: str, style: str = "info") -> bool:
    sock_path = FRONTIER_DIR / "ui.sock"
    if not sock_path.exists():
        return False
    payload = (json.dumps({"style": style, "title": title, "subtitle": subtitle}, ensure_ascii=False) + "\n").encode("utf-8")
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.settimeout(0.3)
            s.connect(str(sock_path))
            s.sendall(payload)
        return True
    except OSError:
        return False


def open_cmd() -> str:
    if sys.platform == "darwin":
        return "/usr/bin/open"
    return shutil.which("xdg-open") or "xdg-open"


def is_anthropic_host(host: str) -> bool:
    h = host.lower().rstrip(".")
    domains = ("claude.ai", "claude.com", "anthropic.com", "clau.de", "anthropic.io", "claude.gg")
    return h in domains or any(h.endswith("." + d) for d in domains)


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


def record_mirrored_port(port: int) -> None:
    try:
        ports = load_mirrored_ports()
        ports.add(port)
        FRONTIER_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(dir=str(FRONTIER_DIR), prefix=".mirrored-ports.", suffix=".tmp")
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write(json.dumps({"ports": sorted(ports), "ts": int(time.time())}) + "\n")
            os.replace(tmp_name, MIRRORED_PORTS_FILE)
        except Exception:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
            raise
    except OSError:
        pass


def ensure_local_port_forward(port: int) -> bool:
    if not (1024 <= port <= 65535) or port in load_protected_ports():
        return False
    if port in load_mirrored_ports():
        return True
    if is_local_port_in_use(port):
        return False
    r = subprocess.run(
        ["ssh", "-O", "forward", "-L", f"127.0.0.1:{port}:127.0.0.1:{port}", SSH_ALIAS],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        timeout=5,
    )
    if r.returncode == 0:
        record_mirrored_port(port)
        return True
    return False


def handle_payload(req: dict) -> dict:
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

        if is_anthropic_host(host):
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
            if not dry_run:
                if not ensure_local_port_forward(port):
                    return {"ok": False, "error": f"failed to forward localhost:{port}"}
                spawn_detached([open_cmd(), url])
            return {"ok": True, "route": "localhost-forward", "port": port, "url": url}

        if dry_run:
            return {"ok": True, "route": "mac-open-url", "url": url}
        spawn_detached([open_cmd(), url])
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
        if reveal and sys.platform == "darwin":
            spawn_detached(["/usr/bin/open", "-R", str(target)])
        elif reveal:
            spawn_detached([open_cmd(), str(target.parent)])
        else:
            spawn_detached([open_cmd(), str(target)])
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
        if reveal and sys.platform == "darwin":
            spawn_detached(["/usr/bin/open", "-R", str(target)])
        elif reveal:
            spawn_detached([open_cmd(), str(target.parent)])
        else:
            spawn_detached([open_cmd(), str(target)])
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
        if reveal and sys.platform == "darwin":
            spawn_detached(["/usr/bin/open", "-R", str(target)])
        else:
            spawn_detached([open_cmd(), str(target)])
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
        if sys.platform == "darwin":
            spawn_detached(["/usr/bin/open", "-R", str(dest)])
        else:
            spawn_detached([open_cmd(), str(dl_dir)])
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
            if sys.platform == "darwin":
                spawn_detached(["/usr/bin/open", "-R", str(dest)])
            else:
                spawn_detached([open_cmd(), str(dl_dir)])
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
        spawn_detached([open_cmd(), str(dest)])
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
        if editor not in ("code", "cursor"):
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

        cli_bin = resolve_ide_cli(editor)
        if not cli_bin and not dry_run:
            # macOS fallback: open via vscode:// or cursor:// Remote-SSH URI when CLI is not installed in PATH
            if sys.platform == "darwin" and norm_diff_path is None:
                scheme = "vscode" if editor == "code" else "cursor"
                enc_path = quote(norm_path, safe="/:")
                suffix = f":{line}:{col or 1}" if (target_type == "file" and line is not None) else ""
                uri = f"{scheme}://vscode-remote/ssh-remote+{quote(SSH_ALIAS, safe='')}{enc_path}{suffix}"
                spawn_detached(["/usr/bin/open", uri])
                return {"ok": True, "route": f"ide-{editor}-uri"}
            return {"ok": False, "error": f"{editor} CLI not found on client"}
        cli_cmd = cli_bin or editor
        if norm_diff_path is not None:
            argv = [cli_cmd, "--remote", f"ssh-remote+{SSH_ALIAS}", "--diff", norm_path, norm_diff_path]
        elif target_type == "file" and line is not None:
            argv = [cli_cmd, "--remote", f"ssh-remote+{SSH_ALIAS}", "--goto", f"{norm_path}:{line}:{col or 1}"]
        else:
            argv = [cli_cmd, "--remote", f"ssh-remote+{SSH_ALIAS}", norm_path]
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
        body = _clean_text(str(req.get("body") or ""))[:240]
        if dry_run:
            return {"ok": True, "route": "mac-notify", "title": title, "body": body}
        if sys.platform == "darwin":
            send_hud_notification(title, body, style="info")
            script = "on run argv\ndisplay notification (item 1 of argv) with title (item 2 of argv)\nend run"
            spawn_detached(["/usr/bin/osascript", "-e", script, "--", body, title])
        elif shutil.which("notify-send"):
            spawn_detached(["notify-send", "--", title, body])
        return {"ok": True, "route": "mac-notify"}

    return {"ok": False, "error": f"unsupported action: {action}"}


def handle_connection(conn: socket.socket) -> None:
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
            resp = handle_payload(req)
        except Exception as e:
            resp = {"ok": False, "error": str(e)}
        try:
            conn.settimeout(5.0)
            conn.sendall((json.dumps(resp, ensure_ascii=False) + "\n").encode("utf-8"))
        except OSError:
            pass


_LAST_LINUX_ENV_HYDRATE_TS = -1e9


def hydrate_linux_graphical_env() -> None:
    global _LAST_LINUX_ENV_HYDRATE_TS
    if not sys.platform.startswith("linux"):
        return
    if os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY"):
        return
    now = time.monotonic()
    if now - _LAST_LINUX_ENV_HYDRATE_TS < 5.0:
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
        if k in ("DISPLAY", "WAYLAND_DISPLAY", "XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS") and v and not os.environ.get(k):
            os.environ[k] = v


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


def trigger_vps_link_heal(min_interval_s: float = 6.0) -> bool:
    """Debounced non-blocking restart of vps-link when upstream SOCKS5 is genuinely down."""
    global _LAST_VPS_LINK_HEAL_TS
    with SOCKS_HEAL_LOCK:
        now = time.monotonic()
        if (now - _LAST_VPS_LINK_HEAL_TS) < min_interval_s:
            return False
        _LAST_VPS_LINK_HEAL_TS = now

    def _run() -> None:
        try:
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
    print(f"cc-mac-bridge listening on {SOCK_PATH}", flush=True)

    with concurrent.futures.ThreadPoolExecutor(max_workers=12) as pool:
        while True:
            conn, _ = srv.accept()
            pool.submit(handle_connection, conn)


if __name__ == "__main__":
    serve()
