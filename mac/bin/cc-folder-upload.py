#!/usr/bin/env python3
"""Detached, terminal-crash-proof resumable one-way folder uploader (`cc-folder-upload.py`).

Design invariants:
  1. Never ties a multi-gigabyte upload to the lifetime of Terminal.app or any shell tab:
     `--start <local_dir>` spawns a detached (`start_new_session=True`, `SIGHUP`-ignored)
     `--daemon <slug>` worker holding an exclusive `flock` in `~/.frontier/transfers/<slug>.lock`.
  2. Resumes the exact same local source directory in-place instead of creating `<slug>-2`
     duplicates: stores a privacy-safe SHA-256 origin fingerprint in
     `/home/claude/.frontier/imports/<slug>.json` (outside the project tree so `git status`
     stays clean) and also matches legacy pre-registry folders when >=50% of remote top-level
     entries overlap with the local source folder.
  3. Deduplicates concurrent launches for the same source folder (`reusedRunning: True`),
     enforces pre-flight VPS disk headroom (`ENOSPC` exit 28), survives Wi-Fi/VPN drops with
     automatic `rsync -azP --partial` resume retries (compatible with macOS Apple `openrsync`
     and GNU `rsync 3.x`), and publishes live progress JSON for `Frontier.app` and `frontier upload`.
"""
from __future__ import annotations

import errno
import fcntl
import hashlib
import json
import os
import re
import secrets
import select
import shlex
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unicodedata
from pathlib import Path

SSH_ALIAS = os.environ.get("CC_SSH_ALIAS") or "frontier-vps"


def frontier_dir() -> Path:
    override = (os.environ.get("FRONTIER_DIR") or "").strip()
    return Path(override) if override else (Path.home() / ".frontier")


def ui_sock_path() -> Path:
    return frontier_dir() / "ui.sock"

EXCLUDED_NAMES = (
    ".DS_Store",
    "node_modules",
    ".venv",
    "__pycache__",
    ".next",
    ".turbo",
    ".pytest_cache",
    ".mypy_cache",
)
EXCLUDED_SET = set(EXCLUDED_NAMES)

TRANSIENT_RSYNC_CODES = (10, 12, 23, 24, 30, 35, 255)
PARTIAL_RSYNC_CODES = (23, 24)
FATAL_RSYNC_MARKERS = (
    "no space left on device",
    "enospc",
    "disk quota exceeded",
    "permission denied",
)
O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
SLUG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")
RATE_RE = re.compile(r"([0-9]+(?:[.,][0-9]+)?[kKMGTP]?B/s)")
ETA_RE = re.compile(r"\b(\d+:\d{2}:\d{2})\b")
CHECK_RE = re.compile(r"(?:to-check|to-chk|ir-chk)=(\d+)/(\d+)")

CYR_MAP = {
    "а": "a", "б": "b", "в": "v", "г": "g", "д": "d", "е": "e", "ё": "e",
    "ж": "zh", "з": "z", "и": "i", "й": "y", "к": "k", "л": "l", "м": "m",
    "н": "n", "о": "o", "п": "p", "р": "r", "с": "s", "т": "t", "у": "u",
    "ф": "f", "х": "kh", "ц": "ts", "ч": "ch", "ш": "sh", "щ": "shch",
    "ъ": "", "ы": "y", "ь": "", "э": "e", "ю": "yu", "я": "ya",
    "і": "i", "ї": "yi", "є": "ye", "ґ": "g", "ў": "u",
}

BLOCKED_ROOTS = {
    "/", "/Users", "/System", "/Library", "/Applications", "/etc", "/var",
    "/private", "/private/etc", "/private/var", "/tmp", "/private/tmp",
    "/home", "/root", "/proc", "/sys", "/dev", "/boot", "/Volumes",
}
BLOCKED_PREFIXES = (
    "/System", "/Library", "/etc", "/private/etc", "/proc", "/sys", "/dev",
)
PROTECTED_TOP_DIRS = {
    "Desktop", "Documents", "Downloads", "Movies", "Music",
    "Pictures", "Public", "Library", "Applications",
}
FORBIDDEN_SEGMENTS = {
    ".ssh", ".gnupg", ".aws", ".kube", ".claude", ".architect", ".frontier",
    ".codex", "Keychains", ".netrc", ".docker",
}
FORBIDDEN_SUFFIXES = (".app", ".pkg", ".bundle", ".keychain", ".keychain-db")


def transfers_dir() -> Path:
    override = (os.environ.get("FRONTIER_TRANSFERS_DIR") or "").strip()
    base = Path(override) if override else (frontier_dir() / "transfers")
    base.mkdir(mode=0o700, parents=True, exist_ok=True)
    try:
        os.chmod(base, 0o700)
    except OSError:
        pass
    return base


def is_ru_lang() -> bool:
    lang = (os.environ.get("FRONTIER_LANG") or "").strip()
    if not lang:
        tenv = frontier_dir() / "target.env"
        if tenv.is_file():
            try:
                for line in tenv.read_text(encoding="utf-8", errors="ignore").splitlines():
                    if line.strip().startswith("FRONTIER_LANG="):
                        lang = line.split("=", 1)[1].strip().strip("'\"")
                        break
            except OSError:
                pass
    if not lang:
        lang = os.environ.get("LC_ALL") or os.environ.get("LANG") or ""
    return lang.lower().startswith("ru")


def format_bytes(n: int) -> str:
    val = float(max(0, int(n)))
    ru = is_ru_lang()
    units = ("Б", "КБ", "МБ", "ГБ", "ТБ") if ru else ("B", "KB", "MB", "GB", "TB")
    for idx, u in enumerate(units):
        if val < 1024.0 or idx == len(units) - 1:
            if idx == 0:
                return f"{int(val)} {u}"
            return f"{val:.1f} {u}"
        val /= 1024.0
    return f"{val:.1f}"


def ensure_client_id(fdir: Path | None = None) -> str:
    p = (fdir or frontier_dir()) / "client.id"
    p.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    if p.is_file() and not p.is_symlink():
        cur = re.sub(r"[^0-9a-f]", "", p.read_text(encoding="utf-8", errors="ignore"))[:16]
        if len(cur) == 16:
            return cur
    cid = secrets.token_hex(8)
    fd, tmp_name = tempfile.mkstemp(dir=str(p.parent), prefix=".client.id.", suffix=".tmp")
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(cid + "\n")
            f.flush()
        try:
            os.link(tmp_name, str(p))
            return cid
        except FileExistsError:
            cur = re.sub(r"[^0-9a-f]", "", p.read_text(encoding="utf-8", errors="ignore"))[:16]
            return cur if len(cur) == 16 else cid
    finally:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass


def translit_slug(name: str) -> str:
    norm_s = unicodedata.normalize("NFKC", name)
    out = []
    for ch in norm_s:
        low = ch.lower()
        if low in CYR_MAP:
            rep = CYR_MAP[low]
            if ch.isupper() and rep:
                rep = rep[0].upper() + rep[1:]
            out.append(rep)
        else:
            out.append(ch)
    ascii_s = unicodedata.normalize("NFKD", "".join(out)).encode("ascii", "ignore").decode("ascii")
    slug = re.sub(r"[^A-Za-z0-9-]+", "-", ascii_s).strip("-")
    slug = re.sub(r"-{2,}", "-", slug)[:48].strip("-")
    if slug and SLUG_RE.fullmatch(slug):
        return slug
    return "proj-" + hashlib.sha1(name.encode("utf-8")).hexdigest()[:8]


def validate_local_upload_dir(raw_local: str, home_dir: Path | None = None) -> tuple[str, str]:
    """Validate local source directory; returns `(realpath, slug)` or raises `ValueError`."""
    home_s = os.path.realpath(str(home_dir or Path.home()))
    exp = os.path.expanduser(raw_local)
    abs_p = os.path.abspath(exp)
    if abs_p == home_s or abs_p in BLOCKED_ROOTS or any(abs_p.startswith(b + "/") for b in BLOCKED_PREFIXES):
        raise ValueError(f"Refusing system or home root directory: {abs_p}")
    p = Path(exp)
    try:
        if p.is_symlink():
            raise ValueError(f"Refusing symlinked directory: {raw_local}")
        if not p.is_dir():
            raise ValueError(f"Directory not found: {raw_local}")
    except OSError as exc:
        raise ValueError(f"Cannot access directory {raw_local}: {exc}") from exc
    rp = os.path.realpath(str(p))
    if rp == home_s or rp in BLOCKED_ROOTS or any(rp.startswith(b + "/") for b in BLOCKED_PREFIXES):
        raise ValueError(f"Refusing system or home root directory: {rp}")
    try:
        rel_parts = Path(rp).relative_to(Path(home_s)).parts
    except ValueError:
        rel_parts = Path(rp).parts[1:]
    if not rel_parts:
        raise ValueError(f"Refusing home root directory: {rp}")
    if rp.startswith(home_s + "/") and len(rel_parts) == 1 and rel_parts[0] in PROTECTED_TOP_DIRS:
        raise ValueError(f"Refusing top-level user directory: {rp}")
    if rp.startswith(home_s + "/") and rel_parts[0] in ("Library", "Applications"):
        raise ValueError(f"Refusing protected macOS Library/Applications directory: {rp}")
    if any(seg in FORBIDDEN_SEGMENTS or seg.startswith(".") for seg in rel_parts):
        raise ValueError(f"Refusing hidden or sensitive directory: {rp}")
    if any(seg.lower().endswith(FORBIDDEN_SUFFIXES) for seg in rel_parts):
        raise ValueError(f"Refusing application or keychain bundle directory: {rp}")
    base = os.path.basename(rp)
    if not base or base.startswith("."):
        raise ValueError(f"Refusing hidden directory: {rp}")
    return rp, translit_slug(base)


def compute_origin_id(src_real: str, client_id: str) -> str:
    return hashlib.sha256(f"{client_id}:{src_real}".encode("utf-8")).hexdigest()[:24]


def compute_local_tree_stats(src_real: str) -> tuple[int, int, dict]:
    """Compute excluded-aware `(total_bytes, total_files, match_meta)` quickly via `os.scandir`."""
    total_bytes = 0
    total_files = 0
    top_entries: list[str] = []
    sample_file_sizes: dict[str, int] = {}
    has_git = False
    git_head = ""

    git_head_p = os.path.join(src_real, ".git", "HEAD")
    if os.path.isfile(git_head_p) and not os.path.islink(git_head_p):
        has_git = True
        try:
            with open(git_head_p, "r", encoding="utf-8", errors="ignore") as f:
                git_head = f.read(256).strip()
        except OSError:
            git_head = ""

    stack: list[tuple[str, int, str]] = [(src_real, 0, "")]
    while stack:
        cur_dir, depth, rel_prefix = stack.pop()
        try:
            with os.scandir(cur_dir) as it:
                for ent in it:
                    name = ent.name
                    if name in EXCLUDED_SET:
                        continue
                    if depth == 0 and len(top_entries) < 2000:
                        top_entries.append(name)
                    try:
                        if ent.is_symlink():
                            continue
                        if ent.is_dir(follow_symlinks=False):
                            next_rel = f"{rel_prefix}/{name}" if rel_prefix else name
                            stack.append((ent.path, depth + 1, next_rel))
                        elif ent.is_file(follow_symlinks=False):
                            sz = int(ent.stat(follow_symlinks=False).st_size)
                            total_bytes += sz
                            total_files += 1
                            if depth <= 1 and len(sample_file_sizes) < 200 and not name.startswith(".") and not rel_prefix.startswith("."):
                                rkey = f"{rel_prefix}/{name}" if rel_prefix else name
                                sample_file_sizes[rkey] = sz
                    except OSError:
                        continue
        except OSError:
            continue
    top_entries.sort()
    meta = {
        "topNames": top_entries,
        "sampleFileSizes": sample_file_sizes,
        "hasGit": has_git,
        "gitHead": git_head,
    }
    return total_bytes, total_files, meta


def atomic_write_json(path: Path, data: dict) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=str(path.parent), prefix=f".{path.name}.", suffix=".tmp")
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(json.dumps(data, ensure_ascii=False) + "\n")
        os.replace(tmp_name, path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def is_transfer_locked(lock_path: Path) -> bool:
    """Non-blocking probe: returns True iff a live daemon currently holds `flock(LOCK_EX)` on `lock_path`."""
    if not lock_path.is_file() or lock_path.is_symlink():
        return False
    fd = -1
    try:
        fd = os.open(str(lock_path), os.O_RDWR | O_NOFOLLOW)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return True
        except OSError as exc:
            if exc.errno in (errno.EAGAIN, errno.EACCES, errno.EWOULDBLOCK):
                return True
            return False
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        except OSError:
            pass
        return False
    except OSError:
        return False
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass


def parse_rsync_progress_line(line: str) -> tuple[str | None, str | None, tuple[int, int] | None]:
    """Parse Apple `openrsync -P` (comma or dot decimals) and GNU `rsync 3.x` progress lines."""
    rate: str | None = None
    eta: str | None = None
    chk: tuple[int, int] | None = None
    m_rate = RATE_RE.search(line)
    if m_rate:
        rate = m_rate.group(1).replace(",", ".")
    m_eta = ETA_RE.search(line)
    if m_eta:
        eta = m_eta.group(1)
    m_chk = CHECK_RE.search(line)
    if m_chk:
        rem, tot = int(m_chk.group(1)), int(m_chk.group(2))
        if tot > 0 and 0 <= rem <= tot:
            chk = (rem, tot)
    return rate, eta, chk


def send_ui_notification(title: str, message: str, *, style: str = "success") -> None:
    sock_p = ui_sock_path()
    if not sock_p.exists():
        return
    for payload in (
        {"style": style, "title": title, "subtitle": message},
        {"type": "notify", "title": title, "message": message},
    ):
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
                s.settimeout(0.25)
                s.connect(str(sock_p))
                s.sendall((json.dumps(payload, ensure_ascii=False) + "\n").encode("utf-8"))
        except OSError:
            pass


def _evict_dead_mux(alias: str) -> None:
    try:
        subprocess.run(
            ["ssh", "-n", "-O", "exit", alias],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=2.0,
        )
    except Exception:
        pass


REMOTE_RESOLVER_PY = r"""
import fcntl, json, os, re, shutil, subprocess, sys, tempfile, time

slug = sys.argv[1]
origin_id = sys.argv[2]
projects_root = sys.argv[3]
imports_dir = sys.argv[4]

if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}", slug):
    sys.exit(2)
if not re.fullmatch(r"[0-9a-f]{16,64}", origin_id):
    sys.exit(2)

try:
    raw_in = json.loads(sys.stdin.read() or "{}")
    if isinstance(raw_in, list):
        local_meta = {"topNames": raw_in, "sampleFileSizes": {}, "hasGit": False, "gitHead": ""}
    elif isinstance(raw_in, dict):
        local_meta = raw_in
    else:
        local_meta = {}
except Exception:
    local_meta = {}
local_top_set = {str(x) for x in (local_meta.get("topNames") or []) if isinstance(x, str) and x}
local_sizes = local_meta.get("sampleFileSizes") if isinstance(local_meta.get("sampleFileSizes"), dict) else {}
local_has_git = bool(local_meta.get("hasGit"))
local_git_head = str(local_meta.get("gitHead") or "").strip()

os.makedirs(projects_root, exist_ok=True)
os.makedirs(imports_dir, mode=0o700, exist_ok=True)
try:
    os.chmod(imports_dir, 0o700)
except OSError:
    pass

def _atomic_write(p, obj):
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(p), prefix=".imp.", suffix=".tmp")
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(json.dumps(obj) + "\n")
        os.replace(tmp, p)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise

def _dir_bytes(path):
    if not os.path.isdir(path):
        return 0, 0
    apparent = 0
    blocks = 0
    try:
        r = subprocess.run(["du", "-sb", path], stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30)
        if r.returncode == 0 and r.stdout.strip():
            apparent = int(r.stdout.split()[0])
    except Exception:
        pass
    if apparent == 0:
        try:
            r2 = subprocess.run(["du", "-sk", path], stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30)
            if r2.returncode == 0 and r2.stdout.strip():
                blocks = int(r2.stdout.split()[0]) * 1024
        except Exception:
            pass
    if apparent == 0 and blocks > 0:
        apparent = blocks
    if blocks == 0 and apparent > 0:
        blocks = apparent
    return apparent, blocks

lock_path = os.path.join(imports_dir, ".alloc.lock")
lfd = os.open(lock_path, os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0), 0o600)
try:
    fcntl.flock(lfd, fcntl.LOCK_EX)
    cands = [slug] + [f"{slug}-{i}" for i in range(2, 65)]
    chosen_slug = ""
    mode = ""

    # 1. Exact origin match in imports registry
    for c in cands:
        mp = os.path.join(imports_dir, f"{c}.json")
        dp = os.path.join(projects_root, c)
        if os.path.isfile(mp) and not os.path.islink(mp):
            try:
                rec = json.loads(open(mp, encoding="utf-8").read())
            except Exception:
                rec = None
            if isinstance(rec, dict) and rec.get("origin") == origin_id:
                if not os.path.islink(dp) and (not os.path.exists(dp) or os.path.isdir(dp)):
                    os.makedirs(dp, exist_ok=True)
                    chosen_slug = c
                    mode = "resumed"
                    break

    # 2. Legacy untagged folder match on primary slug (e.g. partial transfer from before origin registry)
    #    Defend unrelated VPS repos: never clobber an untagged .git repo unless .git/HEAD matches,
    #    and require exact (relpath, st_size) equality on >= 1 regular file for non-empty directories.
    if not chosen_slug:
        dp0 = os.path.join(projects_root, slug)
        mp0 = os.path.join(imports_dir, f"{slug}.json")
        if os.path.isdir(dp0) and not os.path.islink(dp0) and not os.path.exists(mp0):
            try:
                rem_top = [e for e in os.listdir(dp0) if e != ".DS_Store"]
            except OSError:
                rem_top = []
            if not rem_top:
                chosen_slug = slug
                mode = "resumed"
            elif local_top_set:
                git_ok = True
                rem_git_head_p = os.path.join(dp0, ".git", "HEAD")
                if os.path.exists(os.path.join(dp0, ".git")):
                    if not local_has_git or not os.path.isfile(rem_git_head_p) or os.path.islink(rem_git_head_p):
                        git_ok = False
                    else:
                        try:
                            rem_head = open(rem_git_head_p, encoding="utf-8", errors="ignore").read(256).strip()
                            if not rem_head or rem_head != local_git_head:
                                git_ok = False
                        except OSError:
                            git_ok = False
                overlap = len(set(rem_top) & local_top_set)
                size_match = False
                if git_ok and overlap >= max(1, (len(rem_top) + 1) // 2) and local_sizes:
                    for rkey, want_sz in local_sizes.items():
                        if not isinstance(rkey, str) or not isinstance(want_sz, int):
                            continue
                        if rkey.startswith("/") or ".." in rkey.split("/"):
                            continue
                        cand_f = os.path.join(dp0, rkey)
                        try:
                            if not os.path.islink(cand_f) and os.path.isfile(cand_f):
                                if int(os.lstat(cand_f).st_size) == want_sz:
                                    size_match = True
                                    break
                        except OSError:
                            continue
                if git_ok and size_match:
                    chosen_slug = slug
                    mode = "resumed"

    # 3. Fresh allocation (genuinely different source folder -> <slug> or <slug>-2...)
    if not chosen_slug:
        for c in cands:
            dp = os.path.join(projects_root, c)
            mp = os.path.join(imports_dir, f"{c}.json")
            if not os.path.lexists(dp) and not os.path.lexists(mp):
                os.makedirs(dp, exist_ok=True)
                chosen_slug = c
                mode = "created"
                break
        if not chosen_slug:
            sys.stderr.write("No free project slot available\n")
            sys.exit(1)

    remote_dir = os.path.join(projects_root, chosen_slug)
    _atomic_write(
        os.path.join(imports_dir, f"{chosen_slug}.json"),
        {"origin": origin_id, "slug": chosen_slug, "updatedEpoch": int(time.time())},
    )
    existing_app, existing_blk = _dir_bytes(remote_dir)
    avail = int(shutil.disk_usage(projects_root).free)
    print(json.dumps({
        "slug": chosen_slug,
        "remoteDir": remote_dir,
        "mode": mode,
        "existingBytes": existing_app,
        "existingDiskBytes": existing_blk,
        "availBytes": avail,
    }))
finally:
    try:
        fcntl.flock(lfd, fcntl.LOCK_UN)
    except OSError:
        pass
    os.close(lfd)
""".strip()


def resolve_remote_destination(
    slug: str,
    origin_id: str,
    local_meta: dict,
    ssh_alias: str = SSH_ALIAS,
) -> dict:
    local_root = (os.environ.get("FRONTIER_UPLOAD_REMOTE_ROOT") or "").strip()
    stdin_payload = json.dumps(local_meta, ensure_ascii=False)
    if local_root:
        proj_root = os.path.join(local_root, "projects")
        imp_dir = os.path.join(local_root, ".frontier", "imports")
        r = subprocess.run(
            [sys.executable, "-I", "-c", REMOTE_RESOLVER_PY, slug, origin_id, proj_root, imp_dir],
            input=stdin_payload,
            capture_output=True,
            text=True,
            timeout=25,
        )
        if r.returncode != 0:
            raise RuntimeError(r.stderr.strip() or f"local resolver failed ({r.returncode})")
        return json.loads(r.stdout.strip())

    remote_cmd = (
        f"/usr/bin/python3 -I -c {shlex.quote(REMOTE_RESOLVER_PY)} "
        f"{shlex.quote(slug)} {shlex.quote(origin_id)} "
        f"/home/claude/projects /home/claude/.frontier/imports"
    )
    r = subprocess.run(
        ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=14", ssh_alias, remote_cmd],
        input=stdin_payload,
        capture_output=True,
        text=True,
        timeout=30,
    )
    if r.returncode == 255:
        _evict_dead_mux(ssh_alias)
        r = subprocess.run(
            ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=14", ssh_alias, remote_cmd],
            input=stdin_payload,
            capture_output=True,
            text=True,
            timeout=30,
        )
    if r.returncode != 0 or not r.stdout.strip():
        raise RuntimeError(r.stderr.strip() or f"ssh resolver failed (exit {r.returncode})")
    data = json.loads(r.stdout.strip())
    rdir = str(data.get("remoteDir") or "")
    if not rdir.startswith("/home/claude/projects/"):
        raise RuntimeError(f"unexpected remote path: {rdir}")
    return data


def resolve_sync_host(ssh_alias: str) -> str:
    try:
        out = subprocess.check_output(
            ["ssh", "-G", "frontier-vps-sync"],
            stdin=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=3.0,
        )
        for line in out.splitlines():
            parts = line.split(None, 1)
            if len(parts) == 2 and parts[0].lower() == "hostname":
                h = parts[1].strip()
                if h and h != "frontier-vps-sync":
                    return "frontier-vps-sync"
    except Exception:
        pass
    return ssh_alias


def _probe_remote_dir_bytes(remote_dir: str, ssh_alias: str, local_mode: bool) -> int | None:
    try:
        if local_mode:
            r = subprocess.run(
                ["du", "-sk", remote_dir],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=8.0,
            )
            if r.returncode == 0 and r.stdout.strip():
                return int(r.stdout.split()[0]) * 1024
            return None
        q = shlex.quote(remote_dir)
        r = subprocess.run(
            [
                "ssh",
                "-n",
                "-o", "BatchMode=yes",
                "-o", "ConnectTimeout=6",
                ssh_alias,
                f"out=$(du -sb -- {q} 2>/dev/null) && printf 'B %s\\n' \"$out\" || (out=$(du -sk -- {q} 2>/dev/null) && printf 'K %s\\n' \"$out\")",
            ],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=15.0,
        )
        if r.returncode == 0 and r.stdout.strip():
            parts = r.stdout.strip().split()
            if len(parts) >= 2 and parts[1].isdigit():
                val = int(parts[1])
                return val * 1024 if parts[0] == "K" else val
    except Exception:
        pass
    return None


def cmd_start(raw_local: str) -> int:
    try:
        src_real, base_slug = validate_local_upload_dir(raw_local)
    except ValueError as exc:
        sys.stderr.write(f"{exc}\n")
        return 2

    cid = ensure_client_id()
    origin_id = compute_origin_id(src_real, cid)
    tdir = transfers_dir()

    # 1. Deduplicate against any already-running detached transfer for the exact same source folder
    for jf in sorted(tdir.glob("*.json")):
        if jf.is_symlink() or not jf.is_file():
            continue
        try:
            rec = json.loads(jf.read_text(encoding="utf-8"))
        except Exception:
            continue
        if not isinstance(rec, dict) or rec.get("origin") != origin_id:
            continue
        slug_c = str(rec.get("slug") or "")
        if not SLUG_RE.fullmatch(slug_c):
            continue
        if is_transfer_locked(tdir / f"{slug_c}.lock"):
            print(json.dumps({
                "ok": True,
                "slug": slug_c,
                "remoteDir": rec.get("remoteDir", ""),
                "pid": rec.get("pid", 0),
                "mode": "running",
                "reusedRunning": True,
                "percent": rec.get("percent", 0),
                "transferredBytes": rec.get("transferredBytes", 0),
                "totalBytes": rec.get("totalBytes", 0),
            }, ensure_ascii=False))
            return 0

    total_bytes, total_files, local_meta = compute_local_tree_stats(src_real)
    try:
        rem = resolve_remote_destination(base_slug, origin_id, local_meta, SSH_ALIAS)
    except Exception as exc:
        sys.stderr.write(f"Could not prepare remote folder: {exc}\n")
        return 1

    target_slug = str(rem["slug"])
    remote_dir = str(rem["remoteDir"])
    mode = str(rem.get("mode") or "created")
    existing_bytes = int(rem.get("existingBytes") or 0)
    existing_disk = int(rem.get("existingDiskBytes") or existing_bytes)
    avail_bytes = int(rem.get("availBytes") or 0)

    # Pre-flight VPS disk headroom check (skip only when FRONTIER_UPLOAD_SKIP_DISK_CHECK=1)
    if os.environ.get("FRONTIER_UPLOAD_SKIP_DISK_CHECK") != "1":
        min_free_override = os.environ.get("FRONTIER_UPLOAD_TEST_AVAIL_BYTES")
        if min_free_override and min_free_override.isdigit():
            avail_bytes = int(min_free_override)
        needed_delta = max(0, total_bytes - max(existing_bytes, existing_disk))
        reserve = 512 * 1024 * 1024
        if avail_bytes < (1024 * 1024 * 1024) or avail_bytes < (needed_delta + reserve):
            if is_ru_lang():
                sys.stderr.write(
                    f"Недостаточно места на сервере: нужно ещё ~{format_bytes(needed_delta + reserve)}, "
                    f"свободно {format_bytes(avail_bytes)}.\n"
                )
            else:
                sys.stderr.write(
                    f"Not enough free disk space on server: need ~{format_bytes(needed_delta + reserve)} more, "
                    f"available {format_bytes(avail_bytes)}.\n"
                )
            return 28

    lock_p = tdir / f"{target_slug}.lock"
    state_p = tdir / f"{target_slug}.json"
    start_lock_p = tdir / f".{target_slug}.start.lock"
    start_fd = os.open(str(start_lock_p), os.O_CREAT | os.O_RDWR | O_NOFOLLOW, 0o600)
    try:
        try:
            os.fchmod(start_fd, 0o600)
        except OSError:
            pass
        fcntl.flock(start_fd, fcntl.LOCK_EX)

        if is_transfer_locked(lock_p):
            cur = {}
            try:
                cur = json.loads(state_p.read_text(encoding="utf-8"))
            except Exception:
                cur = {}
            print(json.dumps({
                "ok": True,
                "slug": target_slug,
                "remoteDir": remote_dir,
                "pid": cur.get("pid", 0),
                "mode": "running",
                "reusedRunning": True,
                "percent": cur.get("percent", 0),
                "transferredBytes": cur.get("transferredBytes", existing_bytes),
                "totalBytes": cur.get("totalBytes", total_bytes),
            }, ensure_ascii=False))
            return 0

        init_transferred = min(total_bytes, existing_bytes) if total_bytes > 0 else 0
        init_pct = min(99, int(init_transferred * 100 // max(1, total_bytes))) if total_bytes > 0 else 0
        now_ts = int(time.time())
        init_state = {
            "slug": target_slug,
            "origin": origin_id,
            "localDir": src_real,
            "remoteDir": remote_dir,
            "sshAlias": SSH_ALIAS,
            "mode": mode,
            "pid": 0,
            "rsyncPid": 0,
            "state": "starting",
            "percent": init_pct,
            "transferredBytes": init_transferred,
            "totalBytes": total_bytes,
            "totalFiles": total_files,
            "rateText": "",
            "etaText": "",
            "currentFile": "",
            "attempts": 0,
            "startedEpoch": now_ts,
            "updatedEpoch": now_ts,
            "error": "",
        }
        atomic_write_json(state_p, init_state)

        daemon_env = dict(os.environ)
        daemon_env["LC_ALL"] = "en_US.UTF-8"
        daemon_env["LANG"] = "en_US.UTF-8"
        proc = subprocess.Popen(
            [sys.executable, "-I", os.path.realpath(__file__), "--daemon", target_slug],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            env=daemon_env,
            start_new_session=True,
            close_fds=True,
        )

        dl = time.monotonic() + 3.0
        final_rec = dict(init_state)
        final_rec["pid"] = proc.pid
        while time.monotonic() < dl:
            try:
                rec = json.loads(state_p.read_text(encoding="utf-8"))
                if isinstance(rec, dict) and rec.get("pid") == proc.pid and rec.get("state") in ("running", "done", "failed"):
                    final_rec = rec
                    break
            except Exception:
                pass
            if proc.poll() is not None:
                break
            time.sleep(0.04)
    finally:
        try:
            fcntl.flock(start_fd, fcntl.LOCK_UN)
        except OSError:
            pass
        os.close(start_fd)

    print(json.dumps({
        "ok": final_rec.get("state") != "failed",
        "slug": target_slug,
        "remoteDir": remote_dir,
        "pid": final_rec.get("pid", proc.pid),
        "mode": mode,
        "reusedRunning": False,
        "percent": final_rec.get("percent", init_pct),
        "transferredBytes": final_rec.get("transferredBytes", init_transferred),
        "totalBytes": total_bytes,
    }, ensure_ascii=False))
    return 0


def cmd_daemon(slug: str) -> int:
    if not SLUG_RE.fullmatch(slug):
        return 2
    if hasattr(signal, "SIGHUP"):
        signal.signal(signal.SIGHUP, signal.SIG_IGN)

    tdir = transfers_dir()
    lock_p = tdir / f"{slug}.lock"
    state_p = tdir / f"{slug}.json"
    log_p = tdir / f"{slug}.log"
    cancel_p = tdir / f"{slug}.cancel"

    lock_fd = os.open(str(lock_p), os.O_CREAT | os.O_RDWR | O_NOFOLLOW, 0o600)
    try:
        os.fchmod(lock_fd, 0o600)
    except OSError:
        pass
    try:
        fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        os.close(lock_fd)
        return 0

    try:
        cancel_p.unlink()
    except OSError:
        pass

    stop_requested = False
    active_rsync: subprocess.Popen[bytes] | None = None
    rsync_lock = threading.Lock()

    def _kill_rsync() -> None:
        with rsync_lock:
            p = active_rsync
        if p is None or p.poll() is not None:
            return
        try:
            os.killpg(p.pid, signal.SIGTERM)
        except OSError:
            try:
                p.terminate()
            except OSError:
                pass
        dl = time.monotonic() + 0.4
        while time.monotonic() < dl:
            if p.poll() is not None:
                return
            time.sleep(0.02)
        try:
            os.killpg(p.pid, signal.SIGKILL)
        except OSError:
            try:
                p.kill()
            except OSError:
                pass

    def _on_stop(_signum: int, _frame: object) -> None:
        # Strictly async-signal-safe: never acquire threading.Lock or sleep inside signal context.
        nonlocal stop_requested
        stop_requested = True

    signal.signal(signal.SIGTERM, _on_stop)
    signal.signal(signal.SIGINT, _on_stop)

    try:
        state = json.loads(state_p.read_text(encoding="utf-8"))
        if not isinstance(state, dict):
            return 1
    except Exception:
        return 1

    src_real = str(state.get("localDir") or "")
    remote_dir = str(state.get("remoteDir") or "")
    ssh_alias = str(state.get("sshAlias") or SSH_ALIAS)
    local_mode = (os.environ.get("FRONTIER_UPLOAD_LOCAL_RSYNC") == "1")
    total_bytes = max(0, int(state.get("totalBytes") or 0))
    transferred = max(0, int(state.get("transferredBytes") or 0))
    state["pid"] = os.getpid()
    state["state"] = "running"
    state["updatedEpoch"] = int(time.time())
    atomic_write_json(state_p, state)

    sync_host = "" if local_mode else resolve_sync_host(ssh_alias)
    dest_spec = (remote_dir.rstrip("/") + "/") if local_mode else f"{sync_host}:{remote_dir.rstrip('/')}/"
    rsync_bin = os.environ.get("FRONTIER_RSYNC_BIN") or shutil.which("rsync") or "/usr/bin/rsync"

    probe_stop = threading.Event()
    state_lock = threading.Lock()
    last_write_mono = [time.monotonic()]

    def _flush_state(force: bool = False) -> None:
        now_m = time.monotonic()
        if not force and (now_m - last_write_mono[0]) < 0.8:
            return
        last_write_mono[0] = now_m
        with state_lock:
            state["updatedEpoch"] = int(time.time())
            snap = dict(state)
        try:
            atomic_write_json(state_p, snap)
        except OSError:
            pass

    def _remote_size_poller() -> None:
        while not probe_stop.wait(timeout=10.0):
            if stop_requested:
                break
            b = _probe_remote_dir_bytes(remote_dir, ssh_alias, local_mode)
            if b is not None:
                with state_lock:
                    cur_t = max(int(state.get("transferredBytes") or 0), b)
                    if total_bytes > 0:
                        cur_t = min(total_bytes, cur_t)
                        state["percent"] = min(99, int(cur_t * 100 // max(1, total_bytes)))
                    state["transferredBytes"] = cur_t
                _flush_state(force=True)

    poller = threading.Thread(target=_remote_size_poller, daemon=True)
    poller.start()

    max_retries = 60
    consec_fails = 0
    attempt = 0
    final_rc = 1
    last_err = ""

    try:
        while not stop_requested:
            attempt += 1
            with state_lock:
                state["attempts"] = attempt
                prev_attempt_bytes = int(state.get("transferredBytes") or 0)
            _flush_state(force=True)

            cmd = [
                rsync_bin,
                "-azP",
                "--partial",
                "--safe-links",
                "--no-devices",
                "--no-specials",
            ]
            for ex in EXCLUDED_NAMES:
                cmd.append(f"--exclude={ex}")
            if not local_mode:
                cmd.extend(["-e", "ssh -o BatchMode=yes -o ConnectTimeout=14"])
            cmd.extend(["--", src_real.rstrip("/") + "/", dest_spec])

            try:
                p = subprocess.Popen(
                    cmd,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    start_new_session=True,
                    close_fds=True,
                )
            except OSError as exc:
                last_err = str(exc)
                final_rc = 127
                break

            with rsync_lock:
                active_rsync = p
            with state_lock:
                state["rsyncPid"] = p.pid
            _flush_state(force=True)

            assert p.stdout is not None
            out_fd = p.stdout.fileno()
            os.set_blocking(out_fd, False)
            buf = bytearray()
            tail_lines: list[str] = []

            try:
                if log_p.is_file() and log_p.stat().st_size > 2 * 1024 * 1024:
                    try:
                        log_p.unlink()
                    except OSError:
                        pass
                log_fd = os.open(str(log_p), os.O_WRONLY | os.O_CREAT | os.O_APPEND | O_NOFOLLOW, 0o600)
                try:
                    os.fchmod(log_fd, 0o600)
                except OSError:
                    pass
                with os.fdopen(log_fd, "ab") as log_f:
                    while True:
                        if stop_requested or cancel_p.exists():
                            stop_requested = True
                            _kill_rsync()
                            break
                        try:
                            rr, _, _ = select.select([out_fd], [], [], 0.25)
                        except OSError as exc:
                            if exc.errno == errno.EINTR:
                                continue
                            break
                        if out_fd in rr:
                            try:
                                chunk = os.read(out_fd, 16384)
                            except BlockingIOError:
                                continue
                            except OSError:
                                chunk = b""
                            if not chunk:
                                break
                            buf.extend(chunk)
                            while True:
                                idx_r = buf.find(b"\r")
                                idx_n = buf.find(b"\n")
                                idxs = [i for i in (idx_r, idx_n) if i != -1]
                                if not idxs:
                                    break
                                cut = min(idxs)
                                raw_ln = bytes(buf[:cut])
                                del buf[: cut + 1]
                                ln = raw_ln.decode("utf-8", errors="replace").strip()
                                if not ln:
                                    continue
                                if len(tail_lines) >= 20:
                                    tail_lines.pop(0)
                                tail_lines.append(ln)
                                rate, eta, chk = parse_rsync_progress_line(ln)
                                changed = False
                                with state_lock:
                                    if rate:
                                        state["rateText"] = rate
                                        changed = True
                                    if eta:
                                        state["etaText"] = eta
                                        changed = True
                                    if chk is not None:
                                        rem_f, tot_f = chk
                                        if total_bytes == 0 and tot_f > 0:
                                            state["percent"] = min(99, int((tot_f - rem_f) * 100 // tot_f))
                                            changed = True
                                    elif rate is None and eta is None and not ln.startswith(("sending ", "sent ", "total ", "building ")):
                                        if "/" in ln or "." in ln:
                                            state["currentFile"] = ln[:120]
                                            changed = True
                                if changed:
                                    _flush_state(force=False)
                                if idx_n != -1 and cut == idx_n:
                                    try:
                                        log_f.write((ln + "\n").encode("utf-8", errors="ignore"))
                                    except OSError:
                                        pass
                        elif p.poll() is not None:
                            break
            finally:
                try:
                    p.stdout.close()
                except OSError:
                    pass
                rc = p.wait()
                with rsync_lock:
                    active_rsync = None
                with state_lock:
                    state["rsyncPid"] = 0

            if stop_requested:
                final_rc = 130
                break
            if rc == 0:
                final_rc = 0
                break

            # Re-measure remote size after drop; reset failure budget if bytes advanced
            b_now = _probe_remote_dir_bytes(remote_dir, ssh_alias, local_mode)
            if b_now is not None:
                with state_lock:
                    cur_t = max(int(state.get("transferredBytes") or 0), b_now)
                    if total_bytes > 0:
                        cur_t = min(total_bytes, cur_t)
                        state["percent"] = min(99, int(cur_t * 100 // max(1, total_bytes)))
                    state["transferredBytes"] = cur_t
            with state_lock:
                progressed = int(state.get("transferredBytes") or 0) > prev_attempt_bytes
            if progressed:
                consec_fails = 0
            else:
                consec_fails += 1

            last_err = tail_lines[-1][:180] if tail_lines else f"rsync exit {rc}"
            tail_joined_low = "\n".join(tail_lines).lower()
            is_fatal_err = any(m in tail_joined_low for m in FATAL_RSYNC_MARKERS)
            retry_limit = 2 if (rc in PARTIAL_RSYNC_CODES and not progressed) else max_retries
            if not is_fatal_err and rc in TRANSIENT_RSYNC_CODES and consec_fails <= retry_limit:
                backoff = min(12.0, float(1 << min(4, consec_fails - 1))) if consec_fails > 0 else 1.5
                with state_lock:
                    state["error"] = f"retrying ({rc}): {last_err}"
                _flush_state(force=True)
                sleep_dl = time.monotonic() + backoff
                while not stop_requested and not cancel_p.exists() and time.monotonic() < sleep_dl:
                    time.sleep(0.1)
                if cancel_p.exists():
                    stop_requested = True
                continue

            final_rc = rc
            break
    finally:
        probe_stop.set()
        poller.join(timeout=1.5)
        try:
            cancel_p.unlink()
        except OSError:
            pass
        with state_lock:
            state["rsyncPid"] = 0
            if stop_requested:
                state["state"] = "cancelled"
                state["error"] = ""
            elif final_rc == 0:
                state["state"] = "done"
                state["percent"] = 100
                if total_bytes > 0:
                    state["transferredBytes"] = total_bytes
                state["rateText"] = ""
                state["etaText"] = "0:00:00"
                state["error"] = ""
            else:
                state["state"] = "failed"
                state["error"] = last_err or f"exit {final_rc}"
            state["updatedEpoch"] = int(time.time())
            final_snap = dict(state)
        try:
            atomic_write_json(state_p, final_snap)
        except OSError:
            pass
        if final_snap.get("state") == "done" and not local_mode:
            if is_ru_lang():
                send_ui_notification(
                    f"Папка загружена: {slug}",
                    f"{remote_dir} ({format_bytes(total_bytes)})",
                    style="success",
                )
            else:
                send_ui_notification(
                    f"Folder uploaded: {slug}",
                    f"{remote_dir} ({format_bytes(total_bytes)})",
                    style="success",
                )
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_UN)
        except OSError:
            pass
        os.close(lock_fd)

    return 0 if final_rc == 0 else final_rc


def cmd_watch(slug: str, allow_bg_continue: bool = False) -> int:
    if not SLUG_RE.fullmatch(slug):
        sys.stderr.write(f"Invalid transfer slug: {slug}\n")
        return 2
    tdir = transfers_dir()
    state_p = tdir / f"{slug}.json"
    lock_p = tdir / f"{slug}.lock"
    if not state_p.is_file():
        sys.stderr.write(f"Transfer not found: {slug}\n")
        return 1

    ru = is_ru_lang()
    detached = False

    def _on_detach(_signum: int, _frame: object) -> None:
        nonlocal detached
        detached = True

    signal.signal(signal.SIGINT, _on_detach)
    if hasattr(signal, "SIGHUP"):
        signal.signal(signal.SIGHUP, _on_detach)
    signal.signal(signal.SIGTERM, _on_detach)

    is_tty = sys.stdout.isatty()
    last_line = ""
    while not detached:
        try:
            rec = json.loads(state_p.read_text(encoding="utf-8"))
        except Exception:
            time.sleep(0.25)
            continue
        st = str(rec.get("state") or "")
        pct = int(rec.get("percent") or 0)
        done_b = int(rec.get("transferredBytes") or 0)
        tot_b = int(rec.get("totalBytes") or 0)
        rate = str(rec.get("rateText") or "")
        rate_part = f" · {rate}" if rate else ""
        if ru:
            line = f"↑ {slug}: {pct}% ({format_bytes(done_b)} / {format_bytes(tot_b)}{rate_part})"
        else:
            line = f"↑ {slug}: {pct}% ({format_bytes(done_b)} / {format_bytes(tot_b)}{rate_part})"
        if line != last_line:
            if is_tty:
                sys.stdout.write(f"\r\033[K{line}")
            else:
                sys.stdout.write(line + "\n")
            sys.stdout.flush()
            last_line = line

        if st == "done":
            if is_tty:
                sys.stdout.write("\n")
                sys.stdout.flush()
            return 0
        if st in ("failed", "cancelled", "interrupted"):
            if is_tty:
                sys.stdout.write("\n")
                sys.stdout.flush()
            err = str(rec.get("error") or st)
            sys.stderr.write(f"{slug}: {err}\n")
            return 1
        if st in ("running", "starting") and not is_transfer_locked(lock_p):
            # Re-read once in case daemon just finished cleanly between read and lock probe
            try:
                rec2 = json.loads(state_p.read_text(encoding="utf-8"))
                if rec2.get("state") == "done":
                    if is_tty:
                        sys.stdout.write("\n")
                        sys.stdout.flush()
                    return 0
            except Exception:
                pass
            time.sleep(0.3)
            if not is_transfer_locked(lock_p):
                try:
                    rec3 = json.loads(state_p.read_text(encoding="utf-8"))
                    if rec3.get("state") == "done":
                        if is_tty:
                            sys.stdout.write("\n")
                        return 0
                except Exception:
                    pass
                sys.stderr.write(f"\n{slug}: transfer interrupted\n")
                return 1
        time.sleep(0.4)

    if is_tty:
        sys.stdout.write("\n")
    if ru:
        sys.stderr.write(f"Загрузка «{slug}» продолжается в фоне (остановить: frontier upload cancel {slug}).\n")
    else:
        sys.stderr.write(f"Upload '{slug}' continues in background (stop: frontier upload cancel {slug}).\n")
    return 0 if allow_bg_continue else 0


def cmd_list(as_json: bool = False) -> int:
    tdir = transfers_dir()
    rows: list[dict] = []
    for jf in sorted(tdir.glob("*.json")):
        if jf.is_symlink() or not jf.is_file():
            continue
        try:
            rec = json.loads(jf.read_text(encoding="utf-8"))
        except Exception:
            continue
        if not isinstance(rec, dict):
            continue
        slug = str(rec.get("slug") or "")
        if not SLUG_RE.fullmatch(slug):
            continue
        if rec.get("state") in ("running", "starting") and not is_transfer_locked(tdir / f"{slug}.lock"):
            # Re-read once to avoid clobbering a just-finished `done` or freshly-starting daemon
            try:
                rec2 = json.loads(jf.read_text(encoding="utf-8"))
            except Exception:
                rec2 = rec
            if isinstance(rec2, dict):
                rec = rec2
            st_cur = str(rec.get("state") or "")
            upd_age = int(time.time()) - int(rec.get("updatedEpoch") or 0)
            if (
                st_cur in ("running", "starting")
                and not (st_cur == "starting" and upd_age < 5)
                and not is_transfer_locked(tdir / f"{slug}.lock")
            ):
                rec["state"] = "interrupted"
                try:
                    atomic_write_json(jf, rec)
                except OSError:
                    pass
        rows.append(rec)

    if as_json:
        print(json.dumps(rows, ensure_ascii=False, indent=2))
        return 0
    if not rows:
        print("Активных загрузок нет." if is_ru_lang() else "No folder uploads.")
        return 0
    for r in rows:
        slug = r.get("slug", "")
        st = r.get("state", "")
        pct = int(r.get("percent") or 0)
        done_b = int(r.get("transferredBytes") or 0)
        tot_b = int(r.get("totalBytes") or 0)
        rate = str(r.get("rateText") or "")
        rate_s = f" · {rate}" if (rate and st == "running") else ""
        print(f"{slug:<24} {st:<12} {pct:>3}%  {format_bytes(done_b)} / {format_bytes(tot_b)}{rate_s}  -> {r.get('remoteDir', '')}")
    return 0


def _pid_is_upload_daemon(pid: int, slug: str) -> bool:
    if pid <= 1 or pid == os.getpid():
        return False
    try:
        r = subprocess.run(
            ["ps", "-ww", "-o", "args=", "-p", str(pid)],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=2.0,
        )
        if r.returncode != 0:
            return False
        cmd = r.stdout.strip()
        if not cmd or "cc-folder-upload.py" not in cmd:
            return False
        return bool(re.search(rf"--daemon\s+{re.escape(slug)}(?:\s|$)", cmd))
    except Exception:
        return False


def _pid_is_transfer_rsync(rpid: int, expected_ppid: int, remote_dir: str) -> bool:
    if rpid <= 1 or rpid == os.getpid() or expected_ppid <= 1:
        return False
    try:
        r = subprocess.run(
            ["ps", "-ww", "-o", "ppid=,args=", "-p", str(rpid)],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=2.0,
        )
        if r.returncode != 0:
            return False
        line = r.stdout.strip()
        if not line:
            return False
        parts = line.split(None, 1)
        if len(parts) < 2 or not parts[0].isdigit():
            return False
        actual_ppid = int(parts[0])
        if actual_ppid != expected_ppid:
            return False
        cmd = parts[1]
        if remote_dir:
            norm_rem = remote_dir.rstrip("/") + "/"
            if norm_rem in cmd:
                return True
        return "rsync" in cmd
    except Exception:
        return False


def cmd_cancel(slug: str) -> int:
    if not SLUG_RE.fullmatch(slug):
        sys.stderr.write(f"Invalid transfer slug: {slug}\n")
        return 2
    tdir = transfers_dir()
    state_p = tdir / f"{slug}.json"
    lock_p = tdir / f"{slug}.lock"
    cancel_p = tdir / f"{slug}.cancel"
    if not state_p.is_file() or state_p.is_symlink():
        sys.stderr.write(f"Transfer not found: {slug}\n")
        return 1
    try:
        rec = json.loads(state_p.read_text(encoding="utf-8"))
    except Exception:
        return 1

    # Always drop a cooperative 0600 cancel sentinel (works even in restricted sandboxes without `ps`)
    try:
        cfd = os.open(str(cancel_p), os.O_WRONLY | os.O_CREAT | os.O_TRUNC | O_NOFOLLOW, 0o600)
        os.close(cfd)
    except OSError:
        pass

    pid = int(rec.get("pid") or 0)
    rpid = int(rec.get("rsyncPid") or 0)
    remote_dir = str(rec.get("remoteDir") or "")
    if is_transfer_locked(lock_p):
        daemon_ok = _pid_is_upload_daemon(pid, slug)
        rsync_ok = _pid_is_transfer_rsync(rpid, pid, remote_dir)
        if daemon_ok:
            try:
                os.kill(pid, signal.SIGTERM)
            except OSError:
                pass
        if rsync_ok:
            try:
                os.killpg(rpid, signal.SIGTERM)
            except OSError:
                try:
                    os.kill(rpid, signal.SIGTERM)
                except OSError:
                    pass

        dl = time.monotonic() + 2.0
        while time.monotonic() < dl:
            if not is_transfer_locked(lock_p):
                break
            time.sleep(0.05)
        else:
            if is_transfer_locked(lock_p):
                if _pid_is_transfer_rsync(rpid, pid, remote_dir):
                    try:
                        os.killpg(rpid, signal.SIGKILL)
                    except OSError:
                        try:
                            os.kill(rpid, signal.SIGKILL)
                        except OSError:
                            pass
                if _pid_is_upload_daemon(pid, slug):
                    try:
                        os.killpg(pid, signal.SIGKILL)
                    except OSError:
                        try:
                            os.kill(pid, signal.SIGKILL)
                        except OSError:
                            pass

    try:
        cancel_p.unlink()
    except OSError:
        pass
    try:
        rec = json.loads(state_p.read_text(encoding="utf-8"))
    except Exception:
        pass
    if isinstance(rec, dict) and rec.get("state") != "done":
        rec["state"] = "cancelled"
        rec["rsyncPid"] = 0
        rec["updatedEpoch"] = int(time.time())
        atomic_write_json(state_p, rec)
    return 0


def self_test() -> int:
    # 1. openrsync comma & GNU dot progress parsing
    r1, e1, c1 = parse_rsync_progress_line("          11454 100%   67,88MB/s   00:00:00 (xfer#1, to-check=0/1)")
    assert r1 == "67.88MB/s" and e1 == "00:00:00" and c1 == (0, 1), (r1, e1, c1)
    r2, e2, c2 = parse_rsync_progress_line("  5,242,880  42%   14.20MB/s    0:01:23 (xfr#3, to-chk=12/50)")
    assert r2 == "14.20MB/s" and e2 == "0:01:23" and c2 == (12, 50), (r2, e2, c2)
    r3, e3, c3 = parse_rsync_progress_line("     32,768  10%  450.20kB/s    0:00:01")
    assert r3 == "450.20kB/s" and e3 == "0:00:01" and c3 is None, (r3, e3, c3)

    with tempfile.TemporaryDirectory() as td:
        root = Path(td).resolve()
        home = root / "home"
        proj_a = home / "Desktop" / "лендос сапфир"
        proj_b = home / "Work" / "лендос сапфир"
        proj_a.mkdir(parents=True)
        proj_b.mkdir(parents=True)
        (home / "Desktop" / ".hidden").mkdir()
        (home / ".ssh" / "keys").mkdir(parents=True)
        (home / "Library" / "Keychains").mkdir(parents=True)

        # 2. Validation boundaries (macOS & Linux system roots)
        for bad in (home, home / "Desktop", home / "Desktop" / ".hidden", home / ".ssh" / "keys", home / "Library" / "Keychains", Path("/home"), Path("/proc")):
            try:
                validate_local_upload_dir(str(bad), home_dir=home)
                raise AssertionError(f"Expected refusal for {bad}")
            except ValueError:
                pass
        rp_a, slug_a = validate_local_upload_dir(str(proj_a), home_dir=home)
        assert slug_a == "lendos-sapfir", slug_a

        # Populate proj_a (with excluded node_modules) and pre-seed legacy untagged remote folder
        (proj_a / "index.html").write_bytes(b"A" * 4096)
        (proj_a / "data.bin").write_bytes(b"B" * 8192)
        (proj_a / "node_modules").mkdir()
        (proj_a / "node_modules" / "skip.js").write_bytes(b"X" * 50000)

        (proj_b / "other.txt").write_bytes(b"Z" * 1024)

        remote_root = root / "remote"
        legacy_dir = remote_root / "projects" / "lendos-sapfir"
        legacy_dir.mkdir(parents=True)
        # Pre-seed already uploaded file (legacy untagged resume scenario!)
        shutil.copy2(proj_a / "index.html", legacy_dir / "index.html")

        tdir = root / "transfers"
        old_env = {
            k: os.environ.get(k)
            for k in (
                "HOME",
                "FRONTIER_DIR",
                "FRONTIER_TRANSFERS_DIR",
                "FRONTIER_UPLOAD_REMOTE_ROOT",
                "FRONTIER_UPLOAD_LOCAL_RSYNC",
                "FRONTIER_UPLOAD_TEST_AVAIL_BYTES",
            )
        }
        os.environ["HOME"] = str(home)
        os.environ["FRONTIER_DIR"] = str(home / ".frontier")
        os.environ["FRONTIER_TRANSFERS_DIR"] = str(tdir)
        os.environ["FRONTIER_UPLOAD_REMOTE_ROOT"] = str(remote_root)
        os.environ["FRONTIER_UPLOAD_LOCAL_RSYNC"] = "1"
        try:
            # 3. Pre-flight low-disk refusal (ENOSPC = 28)
            os.environ["FRONTIER_UPLOAD_TEST_AVAIL_BYTES"] = str(100 * 1024 * 1024)
            rc_enospc = cmd_start(str(proj_a))
            assert rc_enospc == 28, f"Expected ENOSPC exit 28, got {rc_enospc}"
            os.environ.pop("FRONTIER_UPLOAD_TEST_AVAIL_BYTES", None)

            # 4. Resume legacy untagged `/projects/lendos-sapfir` (MUST NOT create lendos-sapfir-2!)
            r_start = subprocess.run(
                [sys.executable, "-I", os.path.realpath(__file__), "--start", str(proj_a)],
                capture_output=True,
                text=True,
                timeout=15,
            )
            assert r_start.returncode == 0, r_start.stderr
            res1 = json.loads(r_start.stdout.strip())
            assert res1["slug"] == "lendos-sapfir", f"Legacy folder must resume in-place, got {res1}"
            assert res1["mode"] == "resumed", res1
            assert not (remote_root / "projects" / "lendos-sapfir-2").exists()

            # Wait for detached daemon to finish
            rc_w = cmd_watch("lendos-sapfir")
            assert rc_w == 0
            assert (legacy_dir / "data.bin").read_bytes() == b"B" * 8192
            assert not (legacy_dir / "node_modules").exists(), "node_modules must be excluded"

            # 5. Re-running --start on same proj_a reuses exact origin in-place (still NO -2!)
            r_start2 = subprocess.run(
                [sys.executable, "-I", os.path.realpath(__file__), "--start", str(proj_a)],
                capture_output=True,
                text=True,
                timeout=15,
            )
            assert r_start2.returncode == 0, r_start2.stderr
            res2 = json.loads(r_start2.stdout.strip())
            assert res2["slug"] == "lendos-sapfir" and res2["mode"] == "resumed", res2
            assert cmd_watch("lendos-sapfir") == 0

            # 6. Genuinely DIFFERENT folder with same basename allocates lendos-sapfir-2
            r_start_b = subprocess.run(
                [sys.executable, "-I", os.path.realpath(__file__), "--start", str(proj_b)],
                capture_output=True,
                text=True,
                timeout=15,
            )
            assert r_start_b.returncode == 0, r_start_b.stderr
            res_b = json.loads(r_start_b.stdout.strip())
            assert res_b["slug"] == "lendos-sapfir-2" and res_b["mode"] == "created", res_b
            assert cmd_watch("lendos-sapfir-2") == 0
            assert (remote_root / "projects" / "lendos-sapfir-2" / "other.txt").read_bytes() == b"Z" * 1024

            # 7. Unrelated untagged remote git repo with same boilerplate filenames MUST NOT be clobbered
            unrelated_rem = remote_root / "projects" / "my-app"
            (unrelated_rem / ".git").mkdir(parents=True)
            (unrelated_rem / ".git" / "HEAD").write_text("ref: refs/heads/prod\n", encoding="utf-8")
            (unrelated_rem / "README.md").write_text("unrelated server project\n", encoding="utf-8")
            local_app = home / "Work" / "my-app"
            (local_app / ".git").mkdir(parents=True)
            (local_app / ".git" / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
            (local_app / "README.md").write_text("local laptop app\n", encoding="utf-8")
            r_app = subprocess.run(
                [sys.executable, "-I", os.path.realpath(__file__), "--start", str(local_app)],
                capture_output=True,
                text=True,
                timeout=15,
            )
            assert r_app.returncode == 0, r_app.stderr
            res_app = json.loads(r_app.stdout.strip())
            assert res_app["slug"] == "my-app-2" and res_app["mode"] == "created", f"Must not clobber unrelated untagged repo: {res_app}"
            assert cmd_watch("my-app-2") == 0
            assert (unrelated_rem / "README.md").read_text(encoding="utf-8") == "unrelated server project\n"
        finally:
            for k, v in old_env.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v

    print("CC_FOLDER_UPLOAD_SELF_TEST_OK")
    return 0


def main() -> int:
    args = sys.argv[1:]
    if not args or args[0] in ("-h", "--help"):
        print("Usage: cc-folder-upload.py --start <local_dir> | --watch <slug> [--allow-bg-continue] | --list [--json] | --cancel <slug> | --self-test")
        return 0
    if args[0] == "--self-test":
        return self_test()
    if args[0] == "--start" and len(args) >= 2:
        return cmd_start(args[1])
    if args[0] == "--daemon" and len(args) >= 2:
        return cmd_daemon(args[1])
    if args[0] == "--watch" and len(args) >= 2:
        return cmd_watch(args[1], allow_bg_continue=("--allow-bg-continue" in args[2:]))
    if args[0] == "--list":
        return cmd_list(as_json=("--json" in args[1:]))
    if args[0] == "--cancel" and len(args) >= 2:
        return cmd_cancel(args[1])
    sys.stderr.write(f"Unknown arguments: {' '.join(args)}\n")
    return 2


if __name__ == "__main__":
    sys.exit(main())
