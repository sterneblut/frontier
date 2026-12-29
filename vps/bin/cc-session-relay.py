#!/usr/bin/env python3
"""Lossless sequenced roaming PTY session broker (`cc-session-relay`).

Installed at `/usr/local/bin/cc-session-relay` (root:root 0755).
Holds a per-tab local PTY attached to `tmux` on the Linux server and exposes a
binary framed byte-stream over a `0600` Unix socket in `/run/user/<uid>/`:
  - Survives arbitrary SSH TCP drops, cellular stalls, and server-side VPN NAT exit rotations
    without ever detaching the `tmux` client PTY, losing keystrokes, or flashing the screen.
  - Supports speculative Make-Before-Break handover: when a fresh SSH carrier authenticates
    with the same `tab` + 256-bit `key` (and matching OS `SO_PEERCRED` UID), the broker
    cleanly supersedes the old carrier (`FT_SUPERSEDED`), replays exact missed server bytes
    from its 1 MiB rolling ring buffer, and deduplicates replayed client stdin bytes.
  - Continuously drains PTY output into the rolling ring even when detached (e.g. laptop lid
    closed) so `tmux` / Claude Code never blocks on a full kernel PTY buffer.
"""
from __future__ import annotations

import errno
import fcntl
import hashlib
import hmac
import json
import os
import pty
import re
import secrets
import select
import shutil
import signal
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import termios
import time
from pathlib import Path

MAGIC = b"FRLY1\n"
FRAME_HDR_FMT = "!BI"
FRAME_HDR_LEN = struct.calcsize(FRAME_HDR_FMT)
MAX_FRAME_LEN = 131072
RING_CAPACITY = 1024 * 1024
PTY_TX_CAP = 256 * 1024
HANDSHAKE_TIMEOUT_S = 5.0
IDLE_DETACH_GC_S = 24 * 3600.0
EXIT_TOMBSTONE_S = 20.0

FT_HELLO = 0x01
FT_WELCOME = 0x02
FT_DATA_C2S = 0x03
FT_DATA_S2C = 0x04
FT_PING = 0x05
FT_PONG = 0x06
FT_WINCH = 0x07
FT_EXIT = 0x08
FT_SUPERSEDED = 0x09
FT_CLOSE = 0x0A

TAB_RE = re.compile(r"^[A-Za-z0-9_-]{8,64}$")
SESS_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")
KEY_RE = re.compile(r"^[0-9a-f]{64}$")
ENTRY_NAME_RE = re.compile(r"^frontier-entry-[A-Za-z0-9_-]{1,64}\.sh$")


def _is_installed() -> bool:
    try:
        return os.path.realpath(__file__).startswith("/usr/local/bin/")
    except OSError:
        return False


def _runtime_dir(explicit: str | None = None) -> Path:
    if explicit and not _is_installed():
        p = Path(explicit)
        p.mkdir(mode=0o700, parents=True, exist_ok=True)
        return p
    if not _is_installed():
        env_dir = (os.environ.get("FRONTIER_RELAY_RUN_DIR") or "").strip()
        if env_dir:
            p = Path(env_dir)
            p.mkdir(mode=0o700, parents=True, exist_ok=True)
            return p
    uid = os.getuid()
    for cand in (Path(f"/run/user/{uid}"), Path(f"/tmp/frontier-u{uid}"), Path.home() / ".frontier" / "run"):
        try:
            if cand.is_symlink():
                continue
            if cand.exists():
                st = os.lstat(cand)
                if stat.S_ISDIR(st.st_mode) and st.st_uid == uid:
                    try:
                        os.chmod(cand, 0o700)
                    except OSError:
                        pass
                    return cand
            else:
                cand.mkdir(mode=0o700, parents=True, exist_ok=True)
                st = os.lstat(cand)
                if stat.S_ISDIR(st.st_mode) and not stat.S_ISLNK(st.st_mode) and st.st_uid == uid:
                    return cand
        except OSError:
            continue
    fallback = Path.home() / ".frontier" / "run"
    fallback.mkdir(mode=0o700, parents=True, exist_ok=True)
    return fallback


def pack_frame(ftype: int, payload: bytes = b"") -> bytes:
    if len(payload) > MAX_FRAME_LEN:
        raise ValueError(f"frame payload too large: {len(payload)}")
    return struct.pack(FRAME_HDR_FMT, ftype, len(payload)) + payload


def try_pop_frame(buf: bytearray) -> tuple[int, bytes] | None:
    if len(buf) < FRAME_HDR_LEN:
        return None
    ftype, flen = struct.unpack(FRAME_HDR_FMT, buf[:FRAME_HDR_LEN])
    if flen > MAX_FRAME_LEN:
        raise ValueError(f"frame length exceeds limit: {flen}")
    total = FRAME_HDR_LEN + flen
    if len(buf) < total:
        return None
    payload = bytes(buf[FRAME_HDR_LEN:total])
    del buf[:total]
    return ftype, payload


def verify_peer_uid(conn: socket.socket) -> bool:
    """Verify connecting Unix peer has identical UID via SO_PEERCRED (Linux) / LOCAL_PEERCRED (Darwin)."""
    uid = os.getuid()
    if sys.platform.startswith("linux"):
        so_peercred = getattr(socket, "SO_PEERCRED", 17)
        try:
            raw = conn.getsockopt(socket.SOL_SOCKET, so_peercred, struct.calcsize("3i"))
            _, peer_uid, _ = struct.unpack("3i", raw)
            return peer_uid == uid
        except OSError:
            return False
    if sys.platform == "darwin":
        try:
            # SOL_LOCAL (0), LOCAL_PEERCRED (1) -> struct xucred { u_int cr_version; uid_t cr_uid; ... }
            raw = conn.getsockopt(0, 1, 8)
            _, peer_uid = struct.unpack("II", raw)
            return peer_uid == uid
        except OSError:
            return False
    return False


def _set_pty_winsize(fd: int, rows: int, cols: int, xpix: int = 0, ypix: int = 0) -> None:
    r = max(1, min(1000, int(rows)))
    c = max(1, min(1000, int(cols)))
    xp = max(0, min(65535, int(xpix)))
    yp = max(0, min(65535, int(ypix)))
    try:
        fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", r, c, xp, yp))
    except OSError:
        pass


def _resolve_safe_entry_path(rdir: Path, raw_entry: str, entry_script: str) -> Path | None:
    """Validate/ensure staged entry script strictly inside allowlisted non-symlink runtime dirs."""
    uid = os.getuid()
    allowed_dirs: list[Path] = []
    for cand in (rdir, Path(f"/run/user/{uid}"), Path(f"/tmp/frontier-u{uid}"), Path.home() / ".frontier" / "run"):
        try:
            if cand.exists():
                st = os.lstat(cand)
                if stat.S_ISDIR(st.st_mode) and not stat.S_ISLNK(st.st_mode) and st.st_uid == uid:
                    rp = cand.resolve()
                    if rp not in allowed_dirs:
                        allowed_dirs.append(rp)
        except OSError:
            continue

    target: Path | None = None
    if not raw_entry:
        if not entry_script:
            return None
        target = rdir / f"frontier-entry-inline-{secrets.token_hex(6)}.sh"
    else:
        p = Path(raw_entry)
        if not p.is_absolute() or not ENTRY_NAME_RE.fullmatch(p.name):
            return None
        if ".." in p.parts:
            return None
        parent = p.parent
        parent_allowed = False
        try:
            if parent.exists():
                pst = os.lstat(parent)
                if stat.S_ISDIR(pst.st_mode) and not stat.S_ISLNK(pst.st_mode) and pst.st_uid == uid:
                    if parent.resolve() in allowed_dirs:
                        parent_allowed = True
                        target = parent.resolve() / p.name
        except OSError:
            parent_allowed = False
        if not parent_allowed:
            # Stale cached path (e.g. /tmp/frontier-u1001 wiped after VPS reboot): materialize safely under rdir
            if not entry_script:
                return None
            target = rdir / p.name

    assert target is not None
    if target.exists():
        try:
            st = os.lstat(target)
            if stat.S_ISREG(st.st_mode) and not stat.S_ISLNK(st.st_mode) and st.st_uid == uid:
                return target
            return None
        except OSError:
            return None

    if not entry_script or len(entry_script) > 256 * 1024:
        return None
    fd, tmp_name = tempfile.mkstemp(dir=str(target.parent), prefix=f".{target.name}.", suffix=".tmp")
    try:
        os.fchmod(fd, 0o700)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            if not entry_script.startswith("#!"):
                f.write("#!/usr/bin/env bash\n")
                f.write('touch -- "$0" 2>/dev/null || true\n')
                f.write("unset LD_PRELOAD FRONTIER_BOOT_HYGIENE_OK\n")
            f.write(entry_script)
            if not entry_script.endswith("\n"):
                f.write("\n")
        os.replace(tmp_name, target)
        return target
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        return None


class _RingBuffer:
    """Monotonic 64-bit byte-offset rolling ring buffer."""

    def __init__(self, capacity: int = RING_CAPACITY) -> None:
        self.capacity = capacity
        self.base = 0
        self.head = 0
        self.buf = bytearray()

    def append(self, data: bytes) -> int:
        seq = self.head
        if not data:
            return seq
        self.buf.extend(data)
        self.head += len(data)
        overflow = len(self.buf) - self.capacity
        if overflow > 0:
            del self.buf[:overflow]
            self.base += overflow
        return seq

    def slice_from(self, offset: int) -> tuple[int, bytes, bool]:
        """Return (actual_start_seq, bytes, resync_required)."""
        if offset >= self.head:
            return self.head, b"", False
        if offset < self.base:
            return self.base, bytes(self.buf), True
        idx = offset - self.base
        return offset, bytes(self.buf[idx:]), False


def run_daemon(sock_path_str: str, tab_tok: str, rdir_str: str) -> int:
    rdir = Path(rdir_str)
    sock_path = Path(sock_path_str)
    try:
        sock_path.unlink()
    except OSError:
        pass

    prev_umask = os.umask(0o177)
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        srv.bind(str(sock_path))
        os.chmod(sock_path, 0o600)
        srv.listen(8)
        srv.setblocking(False)
    finally:
        os.umask(prev_umask)

    stop_requested = False

    def _on_sig(_signum: int, _frame: object) -> None:
        nonlocal stop_requested
        stop_requested = True

    signal.signal(signal.SIGTERM, _on_sig)
    signal.signal(signal.SIGINT, _on_sig)
    if hasattr(signal, "SIGHUP"):
        signal.signal(signal.SIGHUP, signal.SIG_IGN)

    session_key: str | None = None
    child_proc: subprocess.Popen[bytes] | None = None
    child_pid: int = -1
    pty_fd: int = -1
    cur_winsize: tuple[int, int] = (0, 0)
    ring = _RingBuffer(RING_CAPACITY)
    srv_rx_seq = 0
    pty_tx_buf = bytearray()
    child_exit_code: int | None = None
    child_exited_mono: float | None = None
    exit_delivered = False
    closed_by_client = False

    active_cli: socket.socket | None = None
    active_rx = bytearray()
    active_tx = bytearray()
    last_client_seen = time.monotonic()
    created_mono = time.monotonic()

    # Pending unauthenticated connections: sock -> (rx_buf, accepted_mono)
    pending: dict[socket.socket, tuple[bytearray, float]] = {}

    def close_sock(s: socket.socket) -> None:
        try:
            s.close()
        except OSError:
            pass

    def drop_active(send_superseded: bool = False) -> None:
        nonlocal active_cli, last_client_seen
        if active_cli is None:
            return
        # Never write FT_SUPERSEDED mid-frame when active_tx still holds partial unsent bytes
        if send_superseded and not active_tx:
            try:
                active_cli.sendall(pack_frame(FT_SUPERSEDED, b""))
            except OSError:
                pass
        close_sock(active_cli)
        active_cli = None
        active_rx.clear()
        active_tx.clear()
        last_client_seen = time.monotonic()

    def queue_to_active(frame_bytes: bytes) -> None:
        if active_cli is None:
            return
        active_tx.extend(frame_bytes)

    def enqueue_data_s2c(seq: int, data: bytes) -> None:
        if active_cli is None or not data:
            return
        mv = memoryview(data)
        off = 0
        chunk_max = 32768
        while off < len(data):
            piece = bytes(mv[off : off + chunk_max])
            hdr = struct.pack("!QQ", seq + off, srv_rx_seq)
            queue_to_active(pack_frame(FT_DATA_S2C, hdr + piece))
            off += len(piece)

    def spawn_pty_child(hello: dict) -> tuple[bool, str]:
        nonlocal child_proc, child_pid, pty_fd, cur_winsize
        rows = max(1, min(1000, int(hello.get("rows") or 40)))
        cols = max(1, min(1000, int(hello.get("cols") or 136)))
        term = str(hello.get("term") or "xterm-256color").strip() or "xterm-256color"
        if len(term) > 64 or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in term):
            term = "xterm-256color"

        test_cmd = hello.get("test_cmd")
        if not _is_installed() and isinstance(test_cmd, list) and test_cmd and all(isinstance(x, str) for x in test_cmd):
            argv = [str(x) for x in test_cmd]
        else:
            raw_entry = str(hello.get("entry") or "").strip()
            entry_script = str(hello.get("entry_script") or "")
            if raw_entry or entry_script:
                resolved = _resolve_safe_entry_path(rdir, raw_entry, entry_script)
                if resolved is None:
                    return False, "invalid entry script path"
                argv = ["/bin/bash", str(resolved), tab_tok]
            else:
                argv = ["/bin/bash", "-l"]

        m_fd, s_fd = pty.openpty()
        _set_pty_winsize(m_fd, rows, cols)
        _set_pty_winsize(s_fd, rows, cols)
        child_env = dict(os.environ)
        child_env["TERM"] = term
        child_env.setdefault("COLORTERM", "truecolor")
        child_env.pop("FRONTIER_RELAY_RUN_DIR", None)

        def _preexec() -> None:
            os.setsid()
            try:
                fcntl.ioctl(0, termios.TIOCSCTTY, 0)
            except OSError:
                pass

        try:
            proc = subprocess.Popen(
                argv,
                stdin=s_fd,
                stdout=s_fd,
                stderr=s_fd,
                env=child_env,
                close_fds=True,
                preexec_fn=_preexec,
            )
        except OSError as exc:
            os.close(m_fd)
            os.close(s_fd)
            return False, f"spawn failed: {exc}"
        os.close(s_fd)
        os.set_blocking(m_fd, False)
        child_proc = proc
        child_pid = proc.pid
        pty_fd = m_fd
        cur_winsize = (rows, cols)
        return True, ""

    def handle_hello(cli: socket.socket, payload: bytes) -> None:
        nonlocal session_key, active_cli, cur_winsize, last_client_seen
        try:
            hello = json.loads(payload.decode("utf-8"))
            if not isinstance(hello, dict):
                raise ValueError("bad hello")
        except Exception:
            try:
                cli.sendall(pack_frame(FT_WELCOME, json.dumps({"ok": False, "code": "BAD_HELLO"}).encode("utf-8")))
            except OSError:
                pass
            close_sock(cli)
            return

        tab = str(hello.get("tab") or "")
        key = str(hello.get("key") or "")
        if tab != tab_tok or not KEY_RE.fullmatch(key):
            try:
                cli.sendall(pack_frame(FT_WELCOME, json.dumps({"ok": False, "code": "AUTH_FAIL"}).encode("utf-8")))
            except OSError:
                pass
            close_sock(cli)
            return

        if session_key is None:
            ok, err = spawn_pty_child(hello)
            if not ok:
                try:
                    cli.sendall(pack_frame(FT_WELCOME, json.dumps({"ok": False, "code": "SPAWN_FAIL", "error": err}).encode("utf-8")))
                except OSError:
                    pass
                close_sock(cli)
                return
            session_key = key
            mode = "created"
        else:
            if not hmac.compare_digest(session_key, key):
                try:
                    cli.sendall(pack_frame(FT_WELCOME, json.dumps({"ok": False, "code": "AUTH_FAIL"}).encode("utf-8")))
                except OSError:
                    pass
                close_sock(cli)
                return
            mode = "resumed"
            # Atomically supersede any previous carrier (Make-Before-Break)
            drop_active(send_superseded=True)

        active_cli = cli
        active_rx.clear()
        active_tx.clear()
        last_client_seen = time.monotonic()

        rx_off = max(0, int(hello.get("rx_off") or 0))
        start_seq, replay_bytes, resync = ring.slice_from(rx_off)
        welcome = {
            "ok": True,
            "mode": mode,
            "client_tx_ack": srv_rx_seq,
            "srv_base": ring.base,
            "srv_head": ring.head,
            "resync": resync,
        }
        queue_to_active(pack_frame(FT_WELCOME, json.dumps(welcome).encode("utf-8")))
        if replay_bytes:
            enqueue_data_s2c(start_seq, replay_bytes)

        # Apply updated window size ONLY if dimensions actually changed
        if pty_fd >= 0 and child_exit_code is None:
            new_r = max(1, min(1000, int(hello.get("rows") or cur_winsize[0] or 40)))
            new_c = max(1, min(1000, int(hello.get("cols") or cur_winsize[1] or 136)))
            if (new_r, new_c) != cur_winsize:
                cur_winsize = (new_r, new_c)
                _set_pty_winsize(pty_fd, new_r, new_c)
                if child_pid > 0:
                    try:
                        os.killpg(child_pid, signal.SIGWINCH)
                    except OSError:
                        pass
            elif resync and child_pid > 0:
                # Client missed >1 MiB while asleep: trigger a clean single redraw
                try:
                    os.killpg(child_pid, signal.SIGWINCH)
                except OSError:
                    pass

        if child_exit_code is not None:
            queue_to_active(pack_frame(FT_EXIT, struct.pack("!i", child_exit_code)))

    def handle_active_frame(ftype: int, payload: bytes) -> None:
        nonlocal srv_rx_seq, cur_winsize, pty_fd, child_exit_code, child_exited_mono, closed_by_client
        if ftype == FT_DATA_C2S:
            if len(payload) < 16:
                return
            seq, _ack_srv = struct.unpack("!QQ", payload[:16])
            raw = payload[16:]
            if not raw:
                return
            if seq < srv_rx_seq:
                skip = srv_rx_seq - seq
                if skip >= len(raw):
                    # Already received; send lightweight PONG/ACK so client trims its ring
                    queue_to_active(pack_frame(FT_PONG, struct.pack("!QQ", 0, srv_rx_seq)))
                    return
                raw = raw[skip:]
            elif seq > srv_rx_seq:
                # Out-of-order gap (should not happen on TCP); report exact expected offset
                queue_to_active(pack_frame(FT_PONG, struct.pack("!QQ", 0, srv_rx_seq)))
                return
            # Backpressure is enforced on active_cli rlist (`len(pty_tx_buf) < PTY_TX_CAP`),
            # so never silently drop already-decoded frames (preserves exact sequence continuity)
            pty_tx_buf.extend(raw)
            srv_rx_seq += len(raw)
            queue_to_active(pack_frame(FT_PONG, struct.pack("!QQ", 0, srv_rx_seq)))
        elif ftype == FT_PING:
            if len(payload) == 16:
                ts_us, _ = struct.unpack("!QQ", payload)
                queue_to_active(pack_frame(FT_PONG, struct.pack("!QQ", ts_us, srv_rx_seq)))
        elif ftype == FT_WINCH:
            if len(payload) == 8 and pty_fd >= 0 and child_exit_code is None:
                rows, cols, xpix, ypix = struct.unpack("!HHHH", payload)
                if (rows, cols) != cur_winsize:
                    cur_winsize = (rows, cols)
                    _set_pty_winsize(pty_fd, rows, cols, xpix, ypix)
                    if child_pid > 0:
                        try:
                            os.killpg(child_pid, signal.SIGWINCH)
                        except OSError:
                            pass
        elif ftype == FT_CLOSE:
            # Explicit local window close (`Cmd+W` / red X / SIGHUP):
            # Always detach the tmux client cleanly (`session_attached -> 0`), then auto-close ONLY
            # genuinely unused <60s scratch sessions with 0 prompts and 0 working jobs. Any real
            # session (started conversation, running agent/workflow, or >=60s) stays alive 24/7 in background.
            closed_by_client = True
            pty_tx_buf.clear()
            if pty_fd >= 0:
                try:
                    os.close(pty_fd)
                except OSError:
                    pass
                pty_fd = -1
            if child_proc is not None and child_proc.poll() is None:
                if child_pid > 0:
                    try:
                        os.killpg(child_pid, signal.SIGHUP)
                    except OSError:
                        pass
                try:
                    child_proc.wait(timeout=0.15)
                except subprocess.TimeoutExpired:
                    if child_pid > 0:
                        try:
                            os.killpg(child_pid, signal.SIGTERM)
                        except OSError:
                            pass
                    try:
                        child_proc.wait(timeout=0.15)
                    except subprocess.TimeoutExpired:
                        if child_pid > 0:
                            try:
                                os.killpg(child_pid, signal.SIGKILL)
                            except OSError:
                                pass
                        try:
                            child_proc.wait(timeout=0.5)
                        except Exception:
                            pass
            handle_window_close_tab(
                rdir,
                tab_tok,
                self_daemon_pid=os.getpid(),
                child_pid=child_pid,
            )
            if child_exit_code is None:
                child_exit_code = 0
                child_exited_mono = time.monotonic()
            queue_to_active(pack_frame(FT_EXIT, struct.pack("!i", child_exit_code)))

    def reap_child_if_exited() -> None:
        nonlocal child_exit_code, child_exited_mono, pty_fd
        if child_proc is None or child_exit_code is not None:
            return
        rc_raw = child_proc.poll()
        if rc_raw is None:
            return
        # Drain any trailing PTY bytes before marking exit
        if pty_fd >= 0:
            for _ in range(32):
                try:
                    data = os.read(pty_fd, 65536)
                    if not data:
                        break
                    seq = ring.append(data)
                    enqueue_data_s2c(seq, data)
                except OSError:
                    break
            try:
                os.close(pty_fd)
            except OSError:
                pass
            pty_fd = -1
        child_exit_code = (128 + (-rc_raw)) if rc_raw < 0 else int(rc_raw)
        child_exited_mono = time.monotonic()
        if active_cli is not None:
            queue_to_active(pack_frame(FT_EXIT, struct.pack("!i", child_exit_code)))

    try:
        while not stop_requested:
            now = time.monotonic()
            reap_child_if_exited()

            # Expire stale unauthenticated pending sockets
            for psock, (_, ts_acc) in list(pending.items()):
                if (now - ts_acc) >= HANDSHAKE_TIMEOUT_S:
                    pending.pop(psock, None)
                    close_sock(psock)

            # Never initialized within 15s of daemon spawn -> exit cleanly
            if session_key is None and (now - created_mono) >= 15.0:
                break

            # Child exited: keep short tombstone for in-flight roaming carriers, then exit cleanly
            if child_exit_code is not None and child_exited_mono is not None:
                if active_cli is None and not pending:
                    grace = 0.0 if (closed_by_client and exit_delivered) else (2.0 if exit_delivered else EXIT_TOMBSTONE_S)
                    if (now - child_exited_mono) >= grace:
                        break

            # Detached for >24h -> cleanly SIGHUP tmux attach (leaves tmux session running!) and exit
            if active_cli is None and session_key is not None and child_exit_code is None:
                if (now - last_client_seen) >= IDLE_DETACH_GC_S:
                    if child_pid > 0:
                        try:
                            os.killpg(child_pid, signal.SIGHUP)
                        except OSError:
                            pass
                    break

            rlist: list[object] = [srv]
            wlist: list[object] = []
            for psock in pending:
                rlist.append(psock)
            if pty_fd >= 0:
                # Always drain PTY into rolling ring even when detached (or while active_tx < 2 MiB)
                if active_cli is None or len(active_tx) < 2 * 1024 * 1024:
                    rlist.append(pty_fd)
                if pty_tx_buf:
                    wlist.append(pty_fd)
            if active_cli is not None:
                if len(pty_tx_buf) < PTY_TX_CAP:
                    rlist.append(active_cli)
                if active_tx:
                    wlist.append(active_cli)

            try:
                rr, ww, _ = select.select(rlist, wlist, [], 0.2)
            except OSError as exc:
                if exc.errno == errno.EINTR:
                    continue
                break

            if srv in rr:
                try:
                    cli, _ = srv.accept()
                    cli.setblocking(False)
                    if not verify_peer_uid(cli) or len(pending) >= 8:
                        close_sock(cli)
                    else:
                        pending[cli] = (bytearray(), time.monotonic())
                except OSError:
                    pass

            for psock in list(pending.keys()):
                if psock not in rr:
                    continue
                pbuf, _ = pending[psock]
                try:
                    chunk = psock.recv(65536)
                except BlockingIOError:
                    continue
                except OSError:
                    chunk = b""
                if not chunk:
                    pending.pop(psock, None)
                    close_sock(psock)
                    continue
                pbuf.extend(chunk)
                try:
                    fr = try_pop_frame(pbuf)
                except ValueError:
                    pending.pop(psock, None)
                    close_sock(psock)
                    continue
                if fr is not None:
                    pending.pop(psock, None)
                    ftype, payload = fr
                    if ftype == FT_HELLO:
                        handle_hello(psock, payload)
                        if active_cli is psock and pbuf:
                            active_rx.extend(pbuf)
                            try:
                                while True:
                                    pfr = try_pop_frame(active_rx)
                                    if pfr is None:
                                        break
                                    handle_active_frame(pfr[0], pfr[1])
                            except ValueError:
                                drop_active(send_superseded=False)
                    else:
                        close_sock(psock)

            if pty_fd >= 0 and pty_fd in rr:
                try:
                    data = os.read(pty_fd, 65536)
                except BlockingIOError:
                    data = None
                except OSError as exc:
                    if exc.errno in (errno.EINTR, errno.EAGAIN, errno.EWOULDBLOCK):
                        data = None
                    else:
                        data = b""
                if data == b"":
                    try:
                        os.close(pty_fd)
                    except OSError:
                        pass
                    pty_fd = -1
                    reap_child_if_exited()
                elif data:
                    seq = ring.append(data)
                    enqueue_data_s2c(seq, data)

            if pty_fd >= 0 and pty_fd in ww and pty_tx_buf:
                try:
                    n = os.write(pty_fd, pty_tx_buf)
                    if n > 0:
                        del pty_tx_buf[:n]
                except BlockingIOError:
                    pass
                except OSError as exc:
                    if exc.errno not in (errno.EINTR, errno.EAGAIN, errno.EWOULDBLOCK):
                        pty_tx_buf.clear()

            if active_cli is not None and active_cli in rr:
                try:
                    chunk = active_cli.recv(65536)
                except BlockingIOError:
                    chunk = None
                except OSError:
                    chunk = b""
                if chunk == b"":
                    drop_active(send_superseded=False)
                elif chunk:
                    active_rx.extend(chunk)
                    try:
                        while True:
                            fr = try_pop_frame(active_rx)
                            if fr is None:
                                break
                            handle_active_frame(fr[0], fr[1])
                    except ValueError:
                        drop_active(send_superseded=False)

            if active_cli is not None and active_cli in ww and active_tx:
                try:
                    n = active_cli.send(active_tx)
                    if n > 0:
                        del active_tx[:n]
                        if child_exit_code is not None and not active_tx:
                            exit_delivered = True
                            # Close write side cleanly so carrier finishes without waiting for idle keepalive
                            drop_active(send_superseded=False)
                except BlockingIOError:
                    pass
                except OSError as exc:
                    if exc.errno not in (errno.EINTR, errno.EAGAIN, errno.EWOULDBLOCK):
                        drop_active(send_superseded=False)
    finally:
        drop_active(send_superseded=False)
        for psock in list(pending.keys()):
            close_sock(psock)
        pending.clear()
        close_sock(srv)
        if pty_fd >= 0:
            try:
                os.close(pty_fd)
            except OSError:
                pass
        if stop_requested and child_proc is not None and child_proc.poll() is None:
            if child_pid > 0:
                try:
                    os.killpg(child_pid, signal.SIGHUP)
                except OSError:
                    pass
            try:
                child_proc.wait(timeout=0.25)
            except subprocess.TimeoutExpired:
                if child_pid > 0:
                    try:
                        os.killpg(child_pid, signal.SIGTERM)
                    except OSError:
                        pass
                try:
                    child_proc.wait(timeout=0.15)
                except Exception:
                    pass
        try:
            sock_path.unlink()
        except OSError:
            pass
        _gc_stale_locks(rdir)
    return 0


def _read_exact_fd(fd: int, n: int, deadline: float) -> bytes | None:
    out = bytearray()
    while len(out) < n:
        rem = deadline - time.monotonic()
        if rem <= 0:
            return None
        try:
            rr, _, _ = select.select([fd], [], [], min(0.25, rem))
        except OSError as exc:
            if exc.errno == errno.EINTR:
                continue
            return None
        if fd not in rr:
            continue
        try:
            chunk = os.read(fd, n - len(out))
        except BlockingIOError:
            continue
        except OSError as exc:
            if exc.errno in (errno.EINTR, errno.EAGAIN, errno.EWOULDBLOCK):
                continue
            return None
        if not chunk:
            return None
        out.extend(chunk)
    return bytes(out)


def _recv_exact_sock(sock: socket.socket, n: int, deadline: float) -> bytes | None:
    out = bytearray()
    while len(out) < n:
        rem = deadline - time.monotonic()
        if rem <= 0:
            return None
        try:
            rr, _, _ = select.select([sock], [], [], min(0.25, rem))
        except OSError as exc:
            if exc.errno == errno.EINTR:
                continue
            return None
        if sock not in rr:
            continue
        try:
            chunk = sock.recv(n - len(out))
        except BlockingIOError:
            continue
        except OSError:
            return None
        if not chunk:
            return None
        out.extend(chunk)
    return bytes(out)


def _write_all_fd(fd: int, data: bytes) -> bool:
    mv = memoryview(data)
    while mv:
        try:
            n = os.write(fd, mv)
            mv = mv[n:]
        except BlockingIOError:
            try:
                select.select([], [fd], [], 0.2)
            except OSError:
                return False
        except OSError as exc:
            if exc.errno == errno.EINTR:
                continue
            if exc.errno in (errno.EAGAIN, errno.EWOULDBLOCK):
                try:
                    select.select([], [fd], [], 0.2)
                except OSError:
                    return False
                continue
            return False
    return True


def _relay_paths(rdir: Path, tab_tok: str) -> tuple[Path, Path]:
    """Build AF_UNIX socket & lock paths safely under macOS 104-byte / Linux 108-byte sun_path limits."""
    sock_p = rdir / f"fr-{tab_tok}.sock"
    lock_p = rdir / f"fr-{tab_tok}.lock"
    if len(str(sock_p).encode("utf-8")) > 96:
        digest = hashlib.sha256(tab_tok.encode("utf-8")).hexdigest()[:16]
        sock_p = rdir / f"fr-{digest}.sock"
        lock_p = rdir / f"fr-{digest}.lock"
    return sock_p, lock_p


def _gc_stale_locks(rdir: Path, min_age_s: float = 600.0) -> int:
    """Safely remove stale orphan `fr-*.lock` files (>min_age_s old with no matching `.sock`)."""
    removed = 0
    uid = os.getuid()
    now_wall = time.time()
    o_nofollow = getattr(os, "O_NOFOLLOW", 0)
    try:
        entries = list(rdir.glob("fr-*.lock"))
    except OSError:
        return 0
    for lock_p in entries:
        try:
            st = os.lstat(lock_p)
            if not stat.S_ISREG(st.st_mode) or stat.S_ISLNK(st.st_mode) or st.st_uid != uid:
                continue
            if (now_wall - st.st_mtime) < min_age_s:
                continue
            sock_p = lock_p.with_suffix(".sock")
            if sock_p.exists() or sock_p.is_symlink():
                continue
            fd = os.open(str(lock_p), os.O_RDONLY | o_nofollow)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                fst = os.fstat(fd)
                lst = os.lstat(lock_p)
                if (
                    stat.S_ISREG(fst.st_mode)
                    and stat.S_ISREG(lst.st_mode)
                    and not stat.S_ISLNK(lst.st_mode)
                    and fst.st_uid == uid
                    and (lst.st_dev, lst.st_ino) == (fst.st_dev, fst.st_ino)
                    and (time.time() - fst.st_mtime) >= min_age_s
                    and not sock_p.exists()
                    and not sock_p.is_symlink()
                ):
                    os.unlink(lock_p)
                    removed += 1
            except OSError:
                continue
            finally:
                try:
                    fcntl.flock(fd, fcntl.LOCK_UN)
                except OSError:
                    pass
                os.close(fd)
        except OSError:
            continue
    return removed


def _find_daemon_pids_for_tab(tab_tok: str) -> list[int]:
    """Return PIDs of running `cc-session-relay --daemon ... --tab <tab_tok>` owned by current UID."""
    uid = os.getuid()
    my_pid = os.getpid()
    pids: list[int] = []
    if sys.platform.startswith("linux") and os.path.isdir("/proc"):
        try:
            for ent in os.listdir("/proc"):
                if not ent.isdigit():
                    continue
                pid_i = int(ent)
                if pid_i <= 1 or pid_i == my_pid:
                    continue
                pdir = f"/proc/{ent}"
                try:
                    if os.stat(pdir).st_uid != uid:
                        continue
                    raw = open(f"{pdir}/cmdline", "rb").read()
                except OSError:
                    continue
                argv = [a.decode("utf-8", errors="ignore") for a in raw.split(b"\x00") if a]
                if not argv or "--daemon" not in argv or "--tab" not in argv:
                    continue
                if not any("cc-session-relay" in a for a in argv):
                    continue
                try:
                    if argv[argv.index("--tab") + 1] == tab_tok:
                        pids.append(pid_i)
                except IndexError:
                    continue
        except OSError:
            pass
        return pids
    try:
        r = subprocess.run(
            ["ps", "-ww", "-eo", "pid=,uid=,args="],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=2.0,
        )
        if r.returncode == 0:
            needle = f"--tab {tab_tok}"
            for ln in r.stdout.splitlines():
                parts = ln.strip().split(None, 2)
                if len(parts) < 3 or not parts[0].isdigit() or not parts[1].isdigit():
                    continue
                pid_i, p_uid, cmdline = int(parts[0]), int(parts[1]), parts[2]
                if pid_i <= 1 or pid_i == my_pid or p_uid != uid:
                    continue
                if "cc-session-relay" in cmdline and "--daemon" in cmdline and (
                    cmdline.endswith(needle) or f"{needle} " in cmdline
                ):
                    pids.append(pid_i)
    except Exception:
        pass
    return pids


def _stop_pids_gracefully(pids: list[int], wait_s: float = 0.25) -> None:
    if not pids:
        return
    live: list[int] = []
    for p in pids:
        try:
            os.kill(p, signal.SIGTERM)
            live.append(p)
        except OSError:
            pass
    if not live:
        return
    dl = time.monotonic() + wait_s
    while time.monotonic() < dl:
        still = []
        for p in live:
            try:
                os.kill(p, 0)
                still.append(p)
            except OSError:
                pass
        if not still:
            return
        live = still
        time.sleep(0.025)
    for p in live:
        try:
            os.kill(p, signal.SIGKILL)
        except OSError:
            pass


def _proc_starttime(pid: int) -> str | None:
    """Read Linux /proc/<pid>/stat field 22 (starttime) to guard against PID reuse."""
    if not (sys.platform.startswith("linux") and os.path.isdir("/proc")):
        return None
    try:
        raw = open(f"/proc/{pid}/stat", encoding="utf-8", errors="ignore").read()
        rp = raw.rfind(")")
        if rp == -1:
            return None
        fields = raw[rp + 2 :].split()
        # After ') ', field[0] is state (field 3), so field 22 (starttime) is index 19
        return fields[19] if len(fields) > 19 else None
    except OSError:
        return None


def _kill_tmux_session_clean(
    rdir: Path,
    tgt: str,
    *,
    skip_if_keep_bg: bool = True,
    skip_if_other_clients: bool = True,
    wait_for_detach_s: float = 0.0,
    ignore_client_pids: set[int] | None = None,
) -> bool:
    """Gracefully SIGHUP pane process groups and terminate tmux session `=tgt`."""
    if not SESS_RE.fullmatch(tgt):
        return False
    tmux_bin = shutil.which("tmux")
    if not tmux_bin:
        return False
    try:
        has = subprocess.run(
            [tmux_bin, "has-session", "-t", f"={tgt}"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=2.0,
        )
        if has.returncode != 0:
            for aux in (rdir / f"frontier-rc-{tgt}", rdir / f"frontier-claim-{tgt}"):
                try:
                    aux.unlink()
                except OSError:
                    pass
            return True

        if skip_if_keep_bg:
            bg = subprocess.run(
                [tmux_bin, "show-options", "-t", f"={tgt}", "-qv", "@frontier_keep_bg"],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=2.0,
            )
            if bg.returncode == 0 and bg.stdout.strip() == "1":
                return False

        if skip_if_other_clients:
            ignore = ignore_client_pids or set()
            detach_dl = time.monotonic() + max(0.0, wait_for_detach_s)
            while True:
                cli_r = subprocess.run(
                    [tmux_bin, "list-clients", "-t", f"={tgt}", "-F", "#{client_pid}"],
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    text=True,
                    timeout=2.0,
                )
                other_live = 0
                if cli_r.returncode == 0:
                    for ln in cli_r.stdout.splitlines():
                        s = ln.strip()
                        if not s.isdigit():
                            continue
                        cpid = int(s)
                        if cpid <= 1 or cpid in ignore:
                            continue
                        try:
                            os.kill(cpid, 0)
                            other_live += 1
                        except OSError:
                            pass
                if other_live == 0:
                    break
                if time.monotonic() >= detach_dl:
                    return False
                time.sleep(0.03)

        panes_r = subprocess.run(
            [tmux_bin, "list-panes", "-t", f"={tgt}", "-F", "#{pane_pid}"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=2.0,
        )
        pane_records: list[tuple[int, str | None]] = []
        if panes_r.returncode == 0:
            for ln in panes_r.stdout.splitlines():
                s = ln.strip()
                if s.isdigit() and int(s) > 1:
                    pp = int(s)
                    pane_records.append((pp, _proc_starttime(pp)))

        # Send SIGHUP to pane process groups first (identical to closing a local macOS Terminal window)
        for ppid, _ in pane_records:
            try:
                os.killpg(ppid, signal.SIGHUP)
            except OSError:
                try:
                    os.kill(ppid, signal.SIGHUP)
                except OSError:
                    pass

        dl = time.monotonic() + 0.25
        while time.monotonic() < dl:
            chk = subprocess.run(
                [tmux_bin, "has-session", "-t", f"={tgt}"],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=1.5,
            )
            if chk.returncode != 0:
                break
            time.sleep(0.03)
        else:
            subprocess.run(
                [tmux_bin, "kill-session", "-t", f"={tgt}"],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=2.0,
            )
            uid = os.getuid()
            for ppid, orig_st in pane_records:
                if sys.platform.startswith("linux") and os.path.isdir("/proc"):
                    try:
                        if os.stat(f"/proc/{ppid}").st_uid != uid:
                            continue
                    except OSError:
                        continue
                    cur_st = _proc_starttime(ppid)
                    if orig_st is not None and cur_st != orig_st:
                        continue
                try:
                    os.killpg(ppid, signal.SIGTERM)
                except OSError:
                    try:
                        os.kill(ppid, signal.SIGTERM)
                    except OSError:
                        pass

        for aux in (rdir / f"frontier-rc-{tgt}", rdir / f"frontier-claim-{tgt}"):
            try:
                aux.unlink()
            except OSError:
                pass
        return True
    except Exception:
        return False


_IDLE_SCAFFOLD_COMMS = {
    "bash",
    "zsh",
    "sh",
    "dash",
    "fish",
    "claude",
    "claude-real",
    "cc-cua-mcp",
    "cua-driver",
    "npm",
    "playwright-mcp",
}


def _pane_has_working_descendants(pane_pids: list[int]) -> bool:
    """Return True if any tmux pane has active non-MCP child jobs (or if proc scan is unavailable)."""
    if not pane_pids:
        return False
    uid = os.getuid()
    children_by_ppid: dict[int, list[int]] = {}
    info_by_pid: dict[int, tuple[str, str]] = {}
    if sys.platform.startswith("linux") and os.path.isdir("/proc"):
        try:
            for ent in os.listdir("/proc"):
                if not ent.isdigit():
                    continue
                p_i = int(ent)
                pdir = f"/proc/{ent}"
                try:
                    if os.stat(pdir).st_uid != uid:
                        continue
                    stat_txt = open(f"{pdir}/stat", encoding="utf-8", errors="ignore").read()
                    rp = stat_txt.rfind(")")
                    if rp == -1:
                        continue
                    fields = stat_txt[rp + 2 :].split()
                    if len(fields) < 2 or not fields[1].isdigit():
                        continue
                    ppid = int(fields[1])
                    comm = open(f"{pdir}/comm", encoding="utf-8", errors="ignore").read().strip()
                    cmd = open(f"{pdir}/cmdline", "rb").read().replace(b"\x00", b" ").decode("utf-8", errors="ignore").strip()
                    children_by_ppid.setdefault(ppid, []).append(p_i)
                    info_by_pid[p_i] = (comm, cmd)
                except OSError:
                    continue
        except OSError:
            return True
    else:
        try:
            r = subprocess.run(
                ["ps", "-ww", "-eo", "pid=,ppid=,uid=,comm=,args="],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=2.0,
            )
            if r.returncode != 0:
                return True
            for ln in r.stdout.splitlines():
                parts = ln.strip().split(None, 4)
                if len(parts) < 5 or not parts[0].isdigit() or not parts[1].isdigit() or not parts[2].isdigit():
                    continue
                p_i, pp_i, p_u, comm, cmd = int(parts[0]), int(parts[1]), int(parts[2]), parts[3], parts[4]
                if p_u != uid:
                    continue
                children_by_ppid.setdefault(pp_i, []).append(p_i)
                info_by_pid[p_i] = (os.path.basename(comm), cmd)
        except Exception:
            return True

    pane_set = set(pane_pids)
    for root_pid in pane_pids:
        stack: list[tuple[int, int]] = [(c, root_pid) for c in children_by_ppid.get(root_pid, ())]
        seen: set[int] = {root_pid}
        while stack:
            cur, parent_pid = stack.pop()
            if cur in seen:
                continue
            seen.add(cur)
            comm, cmd = info_by_pid.get(cur, ("", ""))
            parent_comm = info_by_pid.get(parent_pid, ("", ""))[0]
            cl = comm.lower()
            # A subshell spawned directly under claude-real is an active Bash tool / background task
            if parent_comm.lower() in ("claude", "claude-real") and cl in ("bash", "sh", "zsh", "dash"):
                if "playwright-mcp" not in cmd:
                    return True
            if cl == "node" and "playwright-mcp" in cmd:
                pass
            elif cl == "sh" and "playwright-mcp" in cmd:
                pass
            elif cl not in _IDLE_SCAFFOLD_COMMS:
                return True
            elif cl in ("bash", "sh", "zsh", "dash") and cur not in pane_set and parent_pid not in pane_set:
                if "playwright-mcp" not in cmd:
                    return True
            for ch in children_by_ppid.get(cur, ()):
                stack.append((ch, cur))
    return False


def _has_recent_claude_user_turn(pane_cwds: list[str], created_ts: float) -> bool:
    """Return True if any Claude Code transcript for `pane_cwds` recorded a user turn since `created_ts - 2`."""
    proj_base = Path.home() / ".claude" / "projects"
    if not proj_base.is_dir():
        return False
    norm_cwds: set[str] = set()
    cand_dirs: set[Path] = set()
    for raw_cwd in pane_cwds:
        if not raw_cwd:
            continue
        try:
            rc = os.path.realpath(raw_cwd)
        except OSError:
            rc = raw_cwd
        norm_cwds.add(rc)
        norm_cwds.add(raw_cwd)
        enc = re.sub(r"[^A-Za-z0-9]", "-", rc)
        d = proj_base / enc
        if d.is_dir():
            cand_dirs.add(d)
    cutoff = created_ts - 2.0
    try:
        search_dirs = list(cand_dirs) if cand_dirs else [p for p in proj_base.iterdir() if p.is_dir()]
    except OSError:
        return True
    for d in search_dirs:
        try:
            for jf in d.glob("*.jsonl"):
                try:
                    st = jf.stat()
                except OSError:
                    continue
                if st.st_mtime < cutoff:
                    continue
                with open(jf, "r", encoding="utf-8", errors="ignore") as f:
                    head = f.read(131072)
                if cand_dirs or not norm_cwds or any(c in head for c in norm_cwds):
                    if '"type":"user"' in head or '"type": "user"' in head:
                        return True
        except OSError:
            continue
    return False


def is_unused_scratch_session(
    tgt: str,
    *,
    ignore_client_pids: set[int] | None = None,
    max_scratch_age_s: float = 60.0,
) -> bool:
    """Return True ONLY when `tgt` is a <60s unused scratch tab with zero prompts, jobs, or other viewers.

    Fail-safe: returns False (keeps session alive 24/7 in background) on any ambiguity or error.
    """
    if not SESS_RE.fullmatch(tgt):
        return False
    tmux_bin = shutil.which("tmux")
    if not tmux_bin:
        return False
    try:
        bg = subprocess.run(
            [tmux_bin, "show-options", "-t", f"={tgt}", "-qv", "@frontier_keep_bg"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=2.0,
        )
        if bg.returncode == 0 and bg.stdout.strip() == "1":
            return False

        ignore = ignore_client_pids or set()
        cli_r = subprocess.run(
            [tmux_bin, "list-clients", "-t", f"={tgt}", "-F", "#{client_pid}"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=2.0,
        )
        if cli_r.returncode != 0:
            return False
        for ln in cli_r.stdout.splitlines():
            s = ln.strip()
            if not s.isdigit():
                continue
            cpid = int(s)
            if cpid <= 1 or cpid in ignore:
                continue
            try:
                os.kill(cpid, 0)
                return False
            except OSError:
                pass

        age_r = subprocess.run(
            [tmux_bin, "display-message", "-p", "-t", f"={tgt}", "#{session_created}"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=2.0,
        )
        if age_r.returncode != 0 or not age_r.stdout.strip().isdigit():
            return False
        created_ts = float(int(age_r.stdout.strip()))
        if (time.time() - created_ts) >= max_scratch_age_s:
            return False

        panes_r = subprocess.run(
            [tmux_bin, "list-panes", "-t", f"={tgt}", "-F", "#{pane_pid}\t#{pane_current_path}"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=2.0,
        )
        if panes_r.returncode != 0:
            return False
        pane_pids: list[int] = []
        pane_cwds: list[str] = []
        for ln in panes_r.stdout.splitlines():
            cols = ln.split("\t")
            if cols and cols[0].strip().isdigit() and int(cols[0].strip()) > 1:
                pane_pids.append(int(cols[0].strip()))
            if len(cols) >= 2 and cols[1].strip():
                pane_cwds.append(cols[1].strip())
        if len(pane_pids) > 1:
            return False
        if _pane_has_working_descendants(pane_pids):
            return False
        if _has_recent_claude_user_turn(pane_cwds, created_ts):
            return False
        return True
    except Exception:
        return False


def detach_tab_relay(rdir: Path, tab_tok: str) -> bool:
    """Detach orphaned relay daemon for `tab_tok` (`session_attached -> 0`) WITHOUT killing the tmux session."""
    if not TAB_RE.fullmatch(tab_tok):
        return False
    sock_p, _ = _relay_paths(rdir, tab_tok)
    daemons = _find_daemon_pids_for_tab(tab_tok)
    if daemons:
        _stop_pids_gracefully(daemons, wait_s=0.35)
    for aux in (sock_p, rdir / f"frontier-tab-{tab_tok}", rdir / f"frontier-tabrc-{tab_tok}"):
        try:
            aux.unlink()
        except OSError:
            pass
    _gc_stale_locks(rdir)
    return True


def handle_window_close_tab(
    rdir: Path,
    tab_tok: str,
    *,
    self_daemon_pid: int = -1,
    child_pid: int = -1,
) -> bool:
    """Smart native window close (`FT_CLOSE`): keep real 24/7 sessions alive in background, discard unused <60s scratch tabs."""
    if not TAB_RE.fullmatch(tab_tok):
        return False
    uid = os.getuid()
    tab_file = rdir / f"frontier-tab-{tab_tok}"
    tabrc_file = rdir / f"frontier-tabrc-{tab_tok}"
    tgt = ""
    try:
        st = os.lstat(tab_file)
        if stat.S_ISREG(st.st_mode) and not stat.S_ISLNK(st.st_mode) and st.st_uid == uid:
            raw = tab_file.read_text(encoding="utf-8", errors="ignore").strip()
            tgt = re.sub(r"[^A-Za-z0-9_-]", "", raw)[:64]
    except OSError:
        tgt = ""

    for aux in (tab_file, tabrc_file):
        try:
            aux.unlink()
        except OSError:
            pass

    if tgt:
        ignore = {p for p in (self_daemon_pid, child_pid) if p > 1}
        if is_unused_scratch_session(tgt, ignore_client_pids=ignore):
            _kill_tmux_session_clean(
                rdir,
                tgt,
                skip_if_keep_bg=True,
                skip_if_other_clients=True,
                wait_for_detach_s=0.15,
                ignore_client_pids=ignore,
            )

    _gc_stale_locks(rdir)
    return True


def terminate_tab_session(
    rdir: Path,
    tab_tok: str,
    *,
    self_daemon_pid: int = -1,
    child_pid: int = -1,
    skip_if_keep_bg: bool = True,
) -> bool:
    """Cleanly terminate relay daemon and unviewed tmux session bound to `tab_tok`."""
    if not TAB_RE.fullmatch(tab_tok):
        return False
    uid = os.getuid()
    sock_p, _ = _relay_paths(rdir, tab_tok)
    stopped_daemons = False
    if self_daemon_pid < 0:
        daemons = _find_daemon_pids_for_tab(tab_tok)
        if daemons:
            stopped_daemons = True
            _stop_pids_gracefully(daemons, wait_s=0.30)
        try:
            sock_p.unlink()
        except OSError:
            pass

    tab_file = rdir / f"frontier-tab-{tab_tok}"
    tabrc_file = rdir / f"frontier-tabrc-{tab_tok}"
    tgt = ""
    try:
        st = os.lstat(tab_file)
        if stat.S_ISREG(st.st_mode) and not stat.S_ISLNK(st.st_mode) and st.st_uid == uid:
            raw = tab_file.read_text(encoding="utf-8", errors="ignore").strip()
            tgt = re.sub(r"[^A-Za-z0-9_-]", "", raw)[:64]
    except OSError:
        tgt = ""

    for aux in (tab_file, tabrc_file):
        try:
            aux.unlink()
        except OSError:
            pass

    if tgt:
        ignore = {p for p in (self_daemon_pid, child_pid) if p > 1}
        _kill_tmux_session_clean(
            rdir,
            tgt,
            skip_if_keep_bg=skip_if_keep_bg,
            skip_if_other_clients=True,
            wait_for_detach_s=0.35 if stopped_daemons else 0.0,
            ignore_client_pids=ignore,
        )

    _gc_stale_locks(rdir)
    return True


def kill_named_session(rdir: Path, sess_name: str) -> bool:
    """Explicitly terminate named tmux session and any relay daemons attached to it."""
    if not SESS_RE.fullmatch(sess_name):
        return False
    uid = os.getuid()
    try:
        for tf in list(rdir.glob("frontier-tab-*")):
            try:
                st = os.lstat(tf)
                if not stat.S_ISREG(st.st_mode) or stat.S_ISLNK(st.st_mode) or st.st_uid != uid:
                    continue
                val = re.sub(r"[^A-Za-z0-9_-]", "", tf.read_text(encoding="utf-8", errors="ignore").strip())[:64]
                if val != sess_name:
                    continue
                tok = tf.name[len("frontier-tab-") :]
                if TAB_RE.fullmatch(tok):
                    daemons = _find_daemon_pids_for_tab(tok)
                    _stop_pids_gracefully(daemons, wait_s=0.30)
                    sp, _ = _relay_paths(rdir, tok)
                    try:
                        sp.unlink()
                    except OSError:
                        pass
                    try:
                        (rdir / f"frontier-tabrc-{tok}").unlink()
                    except OSError:
                        pass
                try:
                    tf.unlink()
                except OSError:
                    pass
            except OSError:
                continue
    except OSError:
        pass
    ok = _kill_tmux_session_clean(
        rdir,
        sess_name,
        skip_if_keep_bg=False,
        skip_if_other_clients=False,
    )
    _gc_stale_locks(rdir)
    return ok


def run_connector(explicit_rdir: str | None = None) -> int:
    """Stdio carrier bridge invoked over `ssh -T`: connects/spawns broker and pumps binary frames."""
    rdir = _runtime_dir(explicit_rdir)
    in_fd = sys.stdin.fileno()
    out_fd = sys.stdout.fileno()
    try:
        os.set_blocking(in_fd, False)
        os.set_blocking(out_fd, False)
    except OSError:
        pass

    dl = time.monotonic() + HANDSHAKE_TIMEOUT_S
    hdr = _read_exact_fd(in_fd, FRAME_HDR_LEN, dl)
    if hdr is None:
        return 2
    ftype, flen = struct.unpack(FRAME_HDR_FMT, hdr)
    if ftype != FT_HELLO or flen <= 0 or flen > MAX_FRAME_LEN:
        return 2
    hello_payload = _read_exact_fd(in_fd, flen, dl)
    if hello_payload is None:
        return 2
    try:
        hello = json.loads(hello_payload.decode("utf-8"))
        if not isinstance(hello, dict):
            return 2
    except Exception:
        return 2

    tab_tok = str(hello.get("tab") or "")
    key = str(hello.get("key") or "")
    if not TAB_RE.fullmatch(tab_tok) or not KEY_RE.fullmatch(key):
        _write_all_fd(out_fd, MAGIC + pack_frame(FT_WELCOME, json.dumps({"ok": False, "code": "AUTH_FAIL"}).encode("utf-8")))
        return 1

    sock_path, lock_path = _relay_paths(rdir, tab_tok)
    o_nofollow = getattr(os, "O_NOFOLLOW", 0)
    lock_fd = -1
    for _ in range(16):
        fd_try = os.open(str(lock_path), os.O_CREAT | os.O_RDWR | o_nofollow, 0o600)
        try:
            os.fchmod(fd_try, 0o600)
        except OSError:
            pass
        try:
            fcntl.flock(fd_try, fcntl.LOCK_EX)
            fst = os.fstat(fd_try)
            lst = os.lstat(lock_path)
            if (fst.st_dev, fst.st_ino) == (lst.st_dev, lst.st_ino) and stat.S_ISREG(lst.st_mode):
                try:
                    os.utime(fd_try, None)
                except OSError:
                    try:
                        os.utime(str(lock_path), None)
                    except OSError:
                        pass
                lock_fd = fd_try
                break
        except OSError:
            pass
        try:
            fcntl.flock(fd_try, fcntl.LOCK_UN)
        except OSError:
            pass
        os.close(fd_try)
    if lock_fd < 0:
        return 1

    sock: socket.socket | None = None
    welcome_frame = b""
    try:

        def _try_connect() -> socket.socket | None:
            if not sock_path.exists():
                return None
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            try:
                s.settimeout(2.0)
                s.connect(str(sock_path))
                s.setblocking(False)
                return s
            except OSError:
                try:
                    s.close()
                except OSError:
                    pass
                return None

        sock = _try_connect()
        if sock is None:
            if hello.get("allow_create", True) is False:
                _write_all_fd(
                    out_fd,
                    MAGIC + pack_frame(FT_WELCOME, json.dumps({"ok": False, "code": "NOT_FOUND"}).encode("utf-8")),
                )
                return 0
            try:
                sock_path.unlink()
            except OSError:
                pass
            _gc_stale_locks(rdir)
            daemon_cmd = [
                sys.executable,
                "-I",
                os.path.realpath(__file__),
                "--daemon",
                str(sock_path),
                "--tab",
                tab_tok,
                "--rdir",
                str(rdir),
            ]
            subprocess.Popen(
                daemon_cmd,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                start_new_session=True,
                close_fds=True,
            )
            spawn_dl = time.monotonic() + 4.0
            while time.monotonic() < spawn_dl:
                sock = _try_connect()
                if sock is not None:
                    break
                time.sleep(0.02)
            if sock is None:
                _write_all_fd(
                    out_fd,
                    MAGIC + pack_frame(FT_WELCOME, json.dumps({"ok": False, "code": "DAEMON_TIMEOUT"}).encode("utf-8")),
                )
                return 1

        # Forward initial HELLO frame and wait for WELCOME BEFORE releasing flock
        sock.setblocking(True)
        sock.settimeout(4.0)
        sock.sendall(hdr + hello_payload)
        sock.setblocking(False)
        w_dl = time.monotonic() + 4.0
        w_hdr = _recv_exact_sock(sock, FRAME_HDR_LEN, w_dl)
        if w_hdr is None:
            return 1
        w_type, w_len = struct.unpack(FRAME_HDR_FMT, w_hdr)
        if w_len > MAX_FRAME_LEN:
            return 1
        w_body = _recv_exact_sock(sock, w_len, w_dl) if w_len > 0 else b""
        if w_body is None:
            return 1
        welcome_frame = w_hdr + w_body
        w_ok = False
        if w_type == FT_WELCOME:
            try:
                w_ok = bool(json.loads(w_body.decode("utf-8")).get("ok"))
            except Exception:
                w_ok = False
    finally:
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_UN)
        except OSError:
            pass
        os.close(lock_fd)

    if sock is None:
        return 1
    if not _write_all_fd(out_fd, MAGIC + welcome_frame):
        sock.close()
        return 0
    if not w_ok:
        sock.close()
        return 0

    # Bidirectional non-blocking byte pump between SSH stdio and broker Unix socket
    to_sock = bytearray()
    to_out = bytearray()
    in_eof = False
    sock_eof = False
    sock_shut_wr = False
    try:
        while True:
            if in_eof and not to_sock and not sock_shut_wr:
                sock_shut_wr = True
                try:
                    sock.shutdown(socket.SHUT_WR)
                except OSError:
                    pass
            if sock_eof and not to_out:
                return 0
            if in_eof and not to_sock and not to_out:
                return 0
            rlist: list[object] = []
            wlist: list[object] = []
            if not in_eof and len(to_sock) < 262144:
                rlist.append(in_fd)
            if not sock_eof and len(to_out) < 262144:
                rlist.append(sock)
            if to_sock:
                wlist.append(sock)
            if to_out:
                wlist.append(out_fd)
            if not rlist and not wlist:
                return 0
            try:
                rr, ww, _ = select.select(rlist, wlist, [], 1.0)
            except OSError as exc:
                if exc.errno == errno.EINTR:
                    continue
                return 0
            if in_fd in rr:
                try:
                    data = os.read(in_fd, 65536)
                except BlockingIOError:
                    data = None
                except OSError as exc:
                    if exc.errno in (errno.EINTR, errno.EAGAIN, errno.EWOULDBLOCK):
                        data = None
                    else:
                        data = b""
                if data == b"":
                    in_eof = True
                elif data:
                    to_sock.extend(data)
            if sock in rr:
                try:
                    data = sock.recv(65536)
                except BlockingIOError:
                    data = None
                except OSError as exc:
                    if exc.errno in (errno.EINTR, errno.EAGAIN, errno.EWOULDBLOCK):
                        data = None
                    else:
                        data = b""
                if data == b"":
                    sock_eof = True
                elif data:
                    to_out.extend(data)
            if sock in ww and to_sock:
                try:
                    n = sock.send(to_sock)
                    if n > 0:
                        del to_sock[:n]
                except BlockingIOError:
                    pass
                except OSError as exc:
                    if exc.errno not in (errno.EINTR, errno.EAGAIN, errno.EWOULDBLOCK):
                        return 0
            if out_fd in ww and to_out:
                try:
                    n = os.write(out_fd, to_out)
                    if n > 0:
                        del to_out[:n]
                except BlockingIOError:
                    pass
                except OSError as exc:
                    if exc.errno not in (errno.EINTR, errno.EAGAIN, errno.EWOULDBLOCK):
                        return 0
    finally:
        try:
            sock.close()
        except OSError:
            pass


def self_test() -> int:
    def _read_magic_and_frame(p: subprocess.Popen[bytes], timeout_s: float = 4.0) -> tuple[int, bytes]:
        assert p.stdout is not None
        fd = p.stdout.fileno()
        os.set_blocking(fd, False)
        dl = time.monotonic() + timeout_s
        m = _read_exact_fd(fd, len(MAGIC), dl)
        assert m == MAGIC, f"Bad magic: {m!r}"
        h = _read_exact_fd(fd, FRAME_HDR_LEN, dl)
        assert h is not None
        ft, fl = struct.unpack(FRAME_HDR_FMT, h)
        b = _read_exact_fd(fd, fl, dl) if fl else b""
        assert b is not None
        return ft, b

    def _read_next_frame(p: subprocess.Popen[bytes], timeout_s: float = 4.0) -> tuple[int, bytes]:
        assert p.stdout is not None
        fd = p.stdout.fileno()
        dl = time.monotonic() + timeout_s
        h = _read_exact_fd(fd, FRAME_HDR_LEN, dl)
        assert h is not None, "Timed out reading frame header"
        ft, fl = struct.unpack(FRAME_HDR_FMT, h)
        b = _read_exact_fd(fd, fl, dl) if fl else b""
        assert b is not None, "Timed out reading frame body"
        return ft, b

    with tempfile.TemporaryDirectory() as td:
        rdir = Path(td)
        script_under_test = Path(__file__).resolve()
        if _is_installed():
            # Keep /usr/local/bin/cc-session-relay production guards (`_is_installed() == True`) intact
            # by running the isolated self-test against a temporary 0700 copy inside `td`.
            copied = rdir / "cc-session-relay-selftest.py"
            shutil.copyfile(str(script_under_test), str(copied))
            os.chmod(copied, 0o700)
            script_under_test = copied
        tab = "selftest_" + secrets.token_hex(6)
        key = secrets.token_hex(32)
        wrong_key = secrets.token_hex(32)

        # 0. Verify stale lock GC removes >600s orphan locks while preserving fresh/active ones
        stale_lk = rdir / "fr-staleorphan01.lock"
        fresh_lk = rdir / "fr-freshorphan02.lock"
        live_lk = rdir / "fr-livesock03.lock"
        live_sk = rdir / "fr-livesock03.sock"
        for p_tmp in (stale_lk, fresh_lk, live_lk, live_sk):
            p_tmp.write_bytes(b"")
        old_ts = time.time() - 900.0
        os.utime(stale_lk, (old_ts, old_ts))
        os.utime(live_lk, (old_ts, old_ts))
        gc_n = _gc_stale_locks(rdir, min_age_s=600.0)
        assert gc_n == 1 and not stale_lk.exists() and fresh_lk.exists() and live_lk.exists(), (gc_n, stale_lk.exists(), fresh_lk.exists(), live_lk.exists())
        for p_tmp in (fresh_lk, live_lk, live_sk):
            p_tmp.unlink()

        # 1. Start Carrier A running interactive Python echo/exit script inside broker PTY
        child_py = (
            "import sys\n"
            "sys.stdout.write('READY_PTY\\n')\n"
            "sys.stdout.flush()\n"
            "for ln in sys.stdin:\n"
            "  s = ln.strip()\n"
            "  if s == 'BURST':\n"
            "    sys.stdout.write('B' * (1200 * 1024) + '\\nBURST_DONE\\n')\n"
            "    sys.stdout.flush()\n"
            "  elif s == 'QUIT42':\n"
            "    sys.stdout.write('BYE42\\n')\n"
            "    sys.stdout.flush()\n"
            "    sys.exit(42)\n"
            "  else:\n"
            "    sys.stdout.write('ECHO:' + s + '\\n')\n"
            "    sys.stdout.flush()\n"
        )
        hello_a = {
            "v": 1,
            "tab": tab,
            "key": key,
            "rx_off": 0,
            "rows": 32,
            "cols": 100,
            "term": "xterm-256color",
            "test_cmd": [sys.executable, "-u", "-c", child_py],
        }
        p_a = subprocess.Popen(
            [sys.executable, "-I", str(script_under_test), "--connect", "--rdir", str(rdir)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        assert p_a.stdin is not None and p_a.stdout is not None
        p_a.stdin.write(pack_frame(FT_HELLO, json.dumps(hello_a).encode("utf-8")))
        p_a.stdin.flush()
        ft, body = _read_magic_and_frame(p_a)
        assert ft == FT_WELCOME
        w_a = json.loads(body.decode("utf-8"))
        assert w_a["ok"] is True and w_a["mode"] == "created" and w_a["client_tx_ack"] == 0, w_a

        # Read READY_PTY
        srv_rx_text = bytearray()
        srv_seq = 0
        dl = time.monotonic() + 4.0
        while b"READY_PTY" not in srv_rx_text and time.monotonic() < dl:
            ft, body = _read_next_frame(p_a, timeout_s=2.0)
            if ft == FT_DATA_S2C:
                seq, _ = struct.unpack("!QQ", body[:16])
                data = body[16:]
                assert seq == srv_seq, (seq, srv_seq)
                srv_seq += len(data)
                srv_rx_text.extend(data)
        assert b"READY_PTY" in srv_rx_text

        # Send line 1 on Carrier A
        msg1 = b"FIRST_LINE\n"
        p_a.stdin.write(pack_frame(FT_DATA_C2S, struct.pack("!QQ", 0, srv_seq) + msg1))
        p_a.stdin.flush()
        while b"ECHO:FIRST_LINE" not in srv_rx_text and time.monotonic() < dl:
            ft, body = _read_next_frame(p_a, timeout_s=2.0)
            if ft == FT_DATA_S2C:
                seq, ack_cli = struct.unpack("!QQ", body[:16])
                srv_seq = seq + len(body[16:])
                srv_rx_text.extend(body[16:])
        assert b"ECHO:FIRST_LINE" in srv_rx_text

        # 2. Wrong session key MUST be rejected without disturbing Carrier A
        p_bad = subprocess.Popen(
            [sys.executable, "-I", str(script_under_test), "--connect", "--rdir", str(rdir)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        assert p_bad.stdin is not None
        p_bad.stdin.write(pack_frame(FT_HELLO, json.dumps({**hello_a, "key": wrong_key}).encode("utf-8")))
        p_bad.stdin.flush()
        ft_bad, body_bad = _read_magic_and_frame(p_bad)
        assert ft_bad == FT_WELCOME
        assert json.loads(body_bad.decode("utf-8")).get("ok") is False
        p_bad.wait(timeout=3.0)

        # 3. Make-Before-Break Carrier B connects while Carrier A is STILL open -> A gets FT_SUPERSEDED,
        #    B resumes seamlessly, deduplicates replayed msg1, and accepts msg2 without losing a byte!
        p_b = subprocess.Popen(
            [sys.executable, "-I", str(script_under_test), "--connect", "--rdir", str(rdir)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        assert p_b.stdin is not None
        p_b.stdin.write(pack_frame(FT_HELLO, json.dumps({**hello_a, "rx_off": srv_seq}).encode("utf-8")))
        p_b.stdin.flush()
        ft_b, body_b = _read_magic_and_frame(p_b)
        assert ft_b == FT_WELCOME
        w_b = json.loads(body_b.decode("utf-8"))
        assert w_b["ok"] is True and w_b["mode"] == "resumed" and w_b["client_tx_ack"] == len(msg1), w_b

        # Carrier A must receive FT_SUPERSEDED and exit cleanly
        got_sup = False
        dl_sup = time.monotonic() + 3.0
        while time.monotonic() < dl_sup:
            try:
                ft_old, _ = _read_next_frame(p_a, timeout_s=1.0)
                if ft_old == FT_SUPERSEDED:
                    got_sup = True
                    break
            except AssertionError:
                break
        assert got_sup, "Old carrier did not receive FT_SUPERSEDED on Make-Before-Break handover"
        p_a.stdin.close()
        p_a.wait(timeout=3.0)

        # Deliberately replay msg1 + append msg2 at offset 0 -> dedup MUST skip msg1 and run ONLY msg2!
        msg2 = b"SECOND_AFTER_ROAM\n"
        p_b.stdin.write(pack_frame(FT_DATA_C2S, struct.pack("!QQ", 0, srv_seq) + msg1 + msg2))
        p_b.stdin.flush()
        out_b = bytearray()
        dl_b = time.monotonic() + 4.0
        while b"ECHO:SECOND_AFTER_ROAM" not in out_b and time.monotonic() < dl_b:
            ft, body = _read_next_frame(p_b, timeout_s=2.0)
            if ft == FT_DATA_S2C:
                seq, _ = struct.unpack("!QQ", body[:16])
                srv_seq = seq + len(body[16:])
                out_b.extend(body[16:])
        assert b"ECHO:SECOND_AFTER_ROAM" in out_b
        assert b"ECHO:FIRST_LINE" not in out_b, f"Duplicate replay leaked into PTY: {out_b!r}"

        # 4. Detached >1.2 MiB burst MUST drain continuously without deadlocking PTY, then resume with resync=True
        p_b.stdin.write(pack_frame(FT_DATA_C2S, struct.pack("!QQ", len(msg1) + len(msg2), srv_seq) + b"BURST\n"))
        p_b.stdin.flush()
        p_b.stdin.close()
        p_b.wait(timeout=3.0)
        time.sleep(0.35)

        p_c = subprocess.Popen(
            [sys.executable, "-I", str(script_under_test), "--connect", "--rdir", str(rdir)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        assert p_c.stdin is not None
        p_c.stdin.write(pack_frame(FT_HELLO, json.dumps({**hello_a, "rx_off": srv_seq}).encode("utf-8")))
        p_c.stdin.flush()
        ft_c, body_c = _read_magic_and_frame(p_c)
        assert ft_c == FT_WELCOME
        w_c = json.loads(body_c.decode("utf-8"))
        assert w_c["ok"] is True and w_c["resync"] is True, w_c

        # 5. Clean child exit code propagation (42 -> FT_EXIT(42))
        tx_off = int(w_c["client_tx_ack"])
        p_c.stdin.write(pack_frame(FT_DATA_C2S, struct.pack("!QQ", tx_off, int(w_c["srv_head"])) + b"QUIT42\n"))
        p_c.stdin.flush()
        got_exit: int | None = None
        dl_e = time.monotonic() + 5.0
        while time.monotonic() < dl_e:
            ft, body = _read_next_frame(p_c, timeout_s=3.0)
            if ft == FT_EXIT:
                got_exit = struct.unpack("!i", body)[0]
                break
        assert got_exit == 42, f"Expected FT_EXIT(42), got {got_exit}"
        p_c.stdin.close()
        p_c.wait(timeout=3.0)

        # 6. FT_CLOSE terminates child immediately, delivers FT_EXIT(0), and removes relay socket
        tab_cl = "closetest_" + secrets.token_hex(4)
        key_cl = secrets.token_hex(32)
        hello_cl = {
            "v": 1,
            "tab": tab_cl,
            "key": key_cl,
            "rx_off": 0,
            "rows": 24,
            "cols": 80,
            "term": "xterm-256color",
            "test_cmd": [sys.executable, "-u", "-c", "import sys, time; print('CL_READY', flush=True); time.sleep(60)"],
        }
        p_cl = subprocess.Popen(
            [sys.executable, "-I", str(script_under_test), "--connect", "--rdir", str(rdir)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        assert p_cl.stdin is not None and p_cl.stdout is not None
        p_cl.stdin.write(pack_frame(FT_HELLO, json.dumps(hello_cl).encode("utf-8")))
        p_cl.stdin.flush()
        ft_cl, body_cl = _read_magic_and_frame(p_cl)
        assert ft_cl == FT_WELCOME and json.loads(body_cl.decode("utf-8")).get("ok") is True
        p_cl.stdin.write(pack_frame(FT_CLOSE, b""))
        p_cl.stdin.flush()
        got_cl_exit: int | None = None
        dl_cl = time.monotonic() + 3.0
        while time.monotonic() < dl_cl:
            ft_x, body_x = _read_next_frame(p_cl, timeout_s=2.0)
            if ft_x == FT_EXIT:
                got_cl_exit = struct.unpack("!i", body_x)[0]
                break
        assert got_cl_exit == 0, f"Expected FT_EXIT(0) on FT_CLOSE, got {got_cl_exit}"
        p_cl.stdin.close()
        p_cl.wait(timeout=3.0)
        sp_cl, _ = _relay_paths(rdir, tab_cl)
        dl_un = time.monotonic() + 2.0
        while sp_cl.exists() and time.monotonic() < dl_un:
            time.sleep(0.02)
        assert not sp_cl.exists(), f"Relay socket still existed after FT_CLOSE: {sp_cl}"

    print("CC_SESSION_RELAY_SELF_TEST_OK")
    return 0


def main() -> int:
    args = sys.argv[1:]
    cmd = args[0] if args else ""
    if hasattr(signal, "SIGHUP") and cmd != "--daemon":
        signal.signal(signal.SIGHUP, signal.SIG_IGN)
    if args == ["--self-test"]:
        return self_test()
    if cmd == "--connect":
        rdir = None
        if "--rdir" in args[1:]:
            idx = args.index("--rdir", 1)
            if idx + 1 < len(args):
                rdir = args[idx + 1]
        return run_connector(rdir)
    if cmd in ("--detach-tab", "--reap-tab"):
        if len(args) < 2:
            return 2
        tab_tok = args[1]
        rdir = None
        if "--rdir" in args[2:]:
            idx = args.index("--rdir", 2)
            if idx + 1 < len(args):
                rdir = args[idx + 1]
        return 0 if detach_tab_relay(_runtime_dir(rdir), tab_tok) else 2
    if cmd == "--kill-session":
        if len(args) < 2:
            return 2
        sess_name = args[1]
        rdir = None
        if "--rdir" in args[2:]:
            idx = args.index("--rdir", 2)
            if idx + 1 < len(args):
                rdir = args[idx + 1]
        return 0 if kill_named_session(_runtime_dir(rdir), sess_name) else 2
    if cmd == "--daemon":
        try:
            sock_p = args[1]
            tab = args[args.index("--tab", 2) + 1]
            rdir = args[args.index("--rdir", 2) + 1]
        except (ValueError, IndexError):
            return 2
        return run_daemon(sock_p, tab, rdir)
    sys.stderr.write("Usage: cc-session-relay [--connect | --detach-tab <tok> | --kill-session <name> | --self-test]\n")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
