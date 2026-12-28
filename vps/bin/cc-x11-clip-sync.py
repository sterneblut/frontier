#!/usr/bin/env python3
"""Event-driven X11 DISPLAY=:99 CLIPBOARD -> client clipboard push daemon.

Claude Code on Linux writes copied text (OAuth `(c to copy)`, `/copy`, `ctrl+x c`)
directly to X11 `CLIPBOARD` on `DISPLAY=:99` via its native Rust `x11rb` addon.
This daemon listens for `XFixesSelectionNotify` events (0% idle CPU) and forwards
UTF-8 text (<= 2 MiB) push-only to the client machine via `mac-bridge.sock`,
strictly ignoring binary image targets (`image/png`, etc.) pushed from the client
and deduplicating writes already pushed by `/usr/local/bin/pbcopy`.
"""
from __future__ import annotations

import ctypes
import ctypes.util
import hashlib
import json
import os
import socket
import subprocess
import sys
import time
from pathlib import Path

SOCK_PATH = os.environ.get("CC_MAC_BRIDGE_SOCK") or f"/run/user/{os.getuid()}/mac-bridge.sock"
PBCOPY_SHA_PATH = Path(os.environ.get("CC_PBCOPY_SHA_PATH") or f"/run/user/{os.getuid()}/cc-pbcopy.sha256")
DISPLAY = os.environ.get("DISPLAY") or ":99"
MAX_BYTES = 2 * 1024 * 1024
IMAGE_TARGET_PREFIXES = ("image/",)
IMAGE_EXACT_TARGETS = {"PIXMAP", "BITMAP"}
TEXT_TARGETS = {"UTF8_STRING", "STRING", "TEXT", "text/plain", "text/plain;charset=utf-8"}


def pick_text_target(targets: list[str]) -> str | None:
    """Return best text target (preferring UTF8_STRING) iff TARGETS advertise non-image text."""
    clean = [t.strip() for t in targets if t.strip()]
    if not clean:
        return None
    for t in clean:
        low = t.lower()
        if any(low.startswith(pref) for pref in IMAGE_TARGET_PREFIXES) or t in IMAGE_EXACT_TARGETS:
            return None
    for wanted in ("UTF8_STRING", "text/plain;charset=utf-8", "text/plain", "STRING", "TEXT"):
        for t in clean:
            if t == wanted or t.lower() == wanted.lower():
                return t
    for t in clean:
        if t.lower().startswith("text/plain"):
            return t
    return None


def should_sync_targets(targets: list[str]) -> bool:
    """Return True iff X11 TARGETS advertise UTF-8/plain text and no binary image payload."""
    return pick_text_target(targets) is not None


def was_recently_pushed_by_pbcopy(digest: str, sha_path: Path | None = None, max_age_s: float = 5.0) -> bool:
    p = sha_path or PBCOPY_SHA_PATH
    try:
        st = p.stat()
        if (time.time() - st.st_mtime) > max_age_s:
            return False
        recorded = p.read_text(encoding="utf-8", errors="ignore").strip()
        return bool(recorded) and recorded == digest
    except OSError:
        return False


def _retry_budget_s(sock_path: str) -> float:
    raw = os.environ.get("CC_BRIDGE_RETRY_SEC")
    if raw is not None:
        try:
            return max(0.0, float(raw))
        except ValueError:
            return 0.0
    return 4.5 if sock_path.startswith("/run/user/") else 0.3


def push_text_to_client(text: str, sock_path: str | None = None) -> bool:
    sp = sock_path or SOCK_PATH
    raw = (json.dumps({"action": "set_clipboard", "text": text}, ensure_ascii=False) + "\n").encode("utf-8")
    deadline = time.monotonic() + _retry_budget_s(sp)
    while True:
        try:
            if not os.path.exists(sp):
                raise FileNotFoundError(sp)
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
                s.settimeout(8.0)
                s.connect(sp)
                s.sendall(raw)
                s.shutdown(socket.SHUT_WR)
                chunks = []
                while True:
                    buf = s.recv(65536)
                    if not buf:
                        break
                    chunks.append(buf)
            resp_txt = b"".join(chunks).decode("utf-8", errors="replace").strip()
            if not resp_txt:
                raise ConnectionResetError("empty response")
            return bool(json.loads(resp_txt).get("ok"))
        except OSError:
            if time.monotonic() >= deadline:
                return False
            time.sleep(0.25)
        except ValueError:
            return False


def read_x11_clipboard_text(display: str = DISPLAY) -> tuple[str | None, str | None]:
    """Read current X11 CLIPBOARD UTF-8 text if TARGETS are non-image text. Returns (text, sha256)."""
    env = {**os.environ, "DISPLAY": display}
    try:
        rt = subprocess.run(
            ["xclip", "-selection", "clipboard", "-t", "TARGETS", "-o"],
            env=env,
            capture_output=True,
            text=True,
            timeout=1.5,
        )
        if rt.returncode != 0:
            return None, None
        targets = rt.stdout.splitlines()
        best_target = pick_text_target(targets)
        if not best_target:
            return None, None
        rd = subprocess.run(
            ["xclip", "-selection", "clipboard", "-t", best_target, "-o"],
            env=env,
            capture_output=True,
            timeout=2.0,
        )
        if rd.returncode != 0 or not rd.stdout or len(rd.stdout) > MAX_BYTES:
            return None, None
        try:
            text = rd.stdout.decode("utf-8")
        except UnicodeDecodeError:
            if best_target in ("STRING", "TEXT"):
                text = rd.stdout.decode("latin-1")
            else:
                return None, None
        if not text:
            return None, None
        return text, hashlib.sha256(text.encode("utf-8")).hexdigest()
    except (subprocess.TimeoutExpired, OSError):
        return None, None


def _sync_once(
    last_sha: str | None,
    *,
    last_push_ts: float = 0.0,
    event_driven: bool = False,
) -> tuple[str | None, float]:
    text, digest = read_x11_clipboard_text()
    if text is None or digest is None:
        return last_sha, last_push_ts
    now = time.monotonic()
    if event_driven:
        # On explicit XFixesSelectionNotify events, allow re-copying the same text after Mac clipboard changed;
        # only suppress bursts within 0.5s or our own pbcopy mirror.
        if digest == last_sha and (now - last_push_ts) < 0.5:
            return last_sha, last_push_ts
    else:
        if digest == last_sha:
            return last_sha, last_push_ts
    if was_recently_pushed_by_pbcopy(digest):
        return digest, now
    if push_text_to_client(text):
        return digest, now
    return last_sha, last_push_ts


def _run_xfixes_loop(initial_sha: str | None) -> bool:
    """Block on XFixesSelectionNotify for CLIPBOARD (0% idle CPU). Returns False if XFixes unavailable."""
    x11_name = ctypes.util.find_library("X11") or "libX11.so.6"
    xfixes_name = ctypes.util.find_library("Xfixes") or "libXfixes.so.3"
    try:
        x11 = ctypes.CDLL(x11_name)
        xfixes = ctypes.CDLL(xfixes_name)
    except OSError:
        return False

    x11.XOpenDisplay.argtypes = [ctypes.c_char_p]
    x11.XOpenDisplay.restype = ctypes.c_void_p
    x11.XDefaultRootWindow.argtypes = [ctypes.c_void_p]
    x11.XDefaultRootWindow.restype = ctypes.c_ulong
    x11.XInternAtom.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_int]
    x11.XInternAtom.restype = ctypes.c_ulong
    x11.XFlush.argtypes = [ctypes.c_void_p]
    x11.XFlush.restype = ctypes.c_int
    x11.XNextEvent.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
    x11.XNextEvent.restype = ctypes.c_int
    x11.XCloseDisplay.argtypes = [ctypes.c_void_p]
    x11.XCloseDisplay.restype = ctypes.c_int

    xfixes.XFixesQueryExtension.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_int), ctypes.POINTER(ctypes.c_int)]
    xfixes.XFixesQueryExtension.restype = ctypes.c_int
    xfixes.XFixesSelectSelectionInput.argtypes = [ctypes.c_void_p, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong]
    xfixes.XFixesSelectSelectionInput.restype = None

    dpy = x11.XOpenDisplay(DISPLAY.encode("utf-8"))
    if not dpy:
        return False
    try:
        ev_base = ctypes.c_int(0)
        err_base = ctypes.c_int(0)
        if not xfixes.XFixesQueryExtension(dpy, ctypes.byref(ev_base), ctypes.byref(err_base)):
            return False
        root = x11.XDefaultRootWindow(dpy)
        clip_atom = x11.XInternAtom(dpy, b"CLIPBOARD", 0)
        # XFixesSetSelectionOwnerNotifyMask == (1 << 0) == 1
        xfixes.XFixesSelectSelectionInput(dpy, root, clip_atom, 1)
        x11.XFlush(dpy)

        # XEvent union is <= 192 bytes on 64-bit Linux (24 * c_long)
        # XFixesSelectionNotify == 0 in <X11/extensions/xfixeswire.h>
        ev_buf = (ctypes.c_long * 24)()
        last_sha = initial_sha
        last_push_ts = 0.0
        while True:
            x11.XNextEvent(dpy, ctypes.byref(ev_buf))
            ev_type = ctypes.c_int.from_buffer(ev_buf).value
            if ev_type == ev_base.value:
                last_sha, last_push_ts = _sync_once(last_sha, last_push_ts=last_push_ts, event_driven=True)
    finally:
        try:
            x11.XCloseDisplay(dpy)
        except Exception:
            pass
    return True


def self_test() -> int:
    import tempfile
    import threading

    assert should_sync_targets(["TARGETS", "UTF8_STRING", "STRING"]) is True
    assert pick_text_target(["TARGETS", "STRING", "UTF8_STRING"]) == "UTF8_STRING"
    assert pick_text_target(["TARGETS", "text/plain;charset=utf-8"]) == "text/plain;charset=utf-8"
    assert should_sync_targets(["TARGETS", "image/png"]) is False
    assert should_sync_targets(["TARGETS", "UTF8_STRING", "image/png"]) is False
    assert should_sync_targets([]) is False

    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        sha_f = td_p / "cc-pbcopy.sha256"
        sample = "https://claude.ai/oauth/authorize?code=test-кириллица"
        dig = hashlib.sha256(sample.encode("utf-8")).hexdigest()
        assert was_recently_pushed_by_pbcopy(dig, sha_path=sha_f) is False
        sha_f.write_text(dig + "\n", encoding="utf-8")
        assert was_recently_pushed_by_pbcopy(dig, sha_path=sha_f) is True

        # Verify delayed Unix socket retry pushes text byte-exact
        sock_p = td_p / "bridge.sock"
        received: list[dict] = []

        def delayed_server() -> None:
            time.sleep(0.35)
            srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            srv.bind(str(sock_p))
            srv.listen(2)
            srv.settimeout(3.0)
            try:
                conn, _ = srv.accept()
                with conn:
                    conn.settimeout(3.0)
                    bufs = []
                    while True:
                        part = conn.recv(65536)
                        if not part:
                            break
                        bufs.append(part)
                    data = b"".join(bufs).decode("utf-8")
                    received.append(json.loads(data.strip()))
                    conn.sendall(b'{"ok": true}\n')
                    try:
                        conn.shutdown(socket.SHUT_WR)
                    except OSError:
                        pass
            finally:
                srv.close()

        t = threading.Thread(target=delayed_server, daemon=True)
        t.start()
        prev_retry = os.environ.get("CC_BRIDGE_RETRY_SEC")
        os.environ["CC_BRIDGE_RETRY_SEC"] = "2.5"
        try:
            ok = push_text_to_client(sample, sock_path=str(sock_p))
        finally:
            if prev_retry is None:
                os.environ.pop("CC_BRIDGE_RETRY_SEC", None)
            else:
                os.environ["CC_BRIDGE_RETRY_SEC"] = prev_retry
        t.join(timeout=3.0)
        assert ok is True
        assert received == [{"action": "set_clipboard", "text": sample}], received

    print("CC_X11_CLIP_SYNC_SELF_TEST_OK")
    return 0


def main() -> int:
    if len(sys.argv) == 2 and sys.argv[1] == "--self-test":
        return self_test()

    # Snapshot initial X11 clipboard without pushing stale boot-time content
    _, initial_sha = read_x11_clipboard_text()
    if _run_xfixes_loop(initial_sha):
        return 0

    # Fallback loop if libXfixes is unavailable
    last_sha = initial_sha
    last_push_ts = 0.0
    while True:
        time.sleep(1.0)
        last_sha, last_push_ts = _sync_once(last_sha, last_push_ts=last_push_ts, event_driven=False)


if __name__ == "__main__":
    raise SystemExit(main())
