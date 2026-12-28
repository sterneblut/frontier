#!/usr/bin/env python3
"""Local client-side PTY wrapper for Frontier interactive SSH/Mosh sessions.

Provides zero-button, zero-polling, exfiltration-proof native UX in EVERY terminal
(Terminal.app, Ghostty, WezTerm, iTerm2, VS Code integrated terminal, Linux terminals):
  1. On Ctrl+V (0x16) outside bracketed paste: checks local clipboard ON DEMAND.
     - Clipboard image -> streams PNG to VPS DISPLAY=:99 xclip (waits for TARGETS ACK),
       then forwards 0x16 into THIS exact PTY so Claude Code attaches [Image #N] with zero race.
     - Finder/file-manager file URLs -> maps synced paths or uploads to ~/.frontier/inbox/
       and bracketed-pastes the remote paths into THIS exact PTY.
     - Plain text / password manager / empty -> forwards 0x16 untouched (<1ms).
  2. On local Finder drag-and-drop (\x1b[200~ ... \x1b[201~):
     - Because bytes on local stdin come physically from the user's keyboard/mouse (unforgeable
       by the remote VPS), existing regular local files under $HOME (excluding secret paths)
       are uploaded automatically to ~/.frontier/inbox/ (or mapped if synced) and rewritten
       in-flight inside the bracketed paste — supporting 1 or many dropped files with zero dialogs.
     - Pastes >64 KiB or plain prose stream straight through byte-exact without stalling.
"""
from __future__ import annotations

import errno
import fcntl
import json
import os
import pty
import re
import select
import shlex
import shutil
import signal
import socket
import struct
import subprocess
import sys
import termios
import time
import tty
from pathlib import Path
from typing import Callable

DARWIN_IP_BOUND_IF = 25
UTUN_RE = re.compile(r"^utun\d+$")
# Strictly > Mosh 3.0s idle server HEARTBEAT_INTERVAL + global RTT + jitter so idle sessions never rebind/stall
MOSH_UDP_REBIND_STALL_S = 4.2

BRACKET_START = b"\x1b[200~"
BRACKET_END = b"\x1b[201~"
CONNECTED_OSC_MARKERS = (
    b"\x1b]0;[VPS \xc2\xb7",
    b"\x1b]1;[VPS \xc2\xb7",
    b"\x1b]2;[VPS \xc2\xb7",
)
MAX_DROP_PASTE_BYTES = 65536
ESC_HOLD_TIMEOUT_S = 0.03
DROP_PASTE_TIMEOUT_S = 0.25

FRONTIER_DIR = Path.home() / ".frontier"
UI_SOCK = FRONTIER_DIR / "ui.sock"
PROJECTS_FILE = FRONTIER_DIR / "projects.json"

FORBIDDEN_DIR_SEGMENTS = {
    ".ssh", ".claude", ".aws", ".gnupg", ".frontier", ".kube",
    ".docker", ".npm", ".pki", ".local",
}
FORBIDDEN_BASENAMES = {
    ".env", ".env.local", ".env.production", ".env.development",
    ".credentials.json", ".netrc", ".npmrc", ".pypirc",
    "id_rsa", "id_ed25519", "id_ecdsa", "known_hosts", "authorized_keys",
}


def is_ru_lang() -> bool:
    lang = os.environ.get("FRONTIER_LANG") or ""
    if not lang:
        tenv = FRONTIER_DIR / "target.env"
        if tenv.is_file():
            try:
                for line in tenv.read_text(encoding="utf-8", errors="ignore").splitlines():
                    if line.strip().startswith("FRONTIER_LANG="):
                        lang = line.split("=", 1)[1].strip().strip("'\"")
                        break
            except OSError:
                pass
    if not lang:
        lang = os.environ.get("LANG") or ""
    return lang.lower().startswith("ru")


def send_ui_hud(style: str, title: str, subtitle: str = "") -> None:
    """Best-effort non-blocking notification to Frontier.app native HUD socket (~/.frontier/ui.sock)."""
    if not UI_SOCK.exists():
        return
    try:
        payload = json.dumps(
            {"style": style, "title": title, "subtitle": subtitle},
            ensure_ascii=False,
        ) + "\n"
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.settimeout(0.15)
            s.connect(str(UI_SOCK))
            s.sendall(payload.encode("utf-8"))
    except OSError:
        pass


def resolve_helper(name: str) -> str | None:
    for cand in (
        FRONTIER_DIR / "bin" / name,
        Path(__file__).resolve().parent / name,
        Path.home() / ".local" / "bin" / name,
    ):
        if cand.is_file() and os.access(str(cand), os.X_OK):
            return str(cand)
    return shutil.which(name)


def load_synced_local_roots(projects_file: Path | None = None) -> list[Path]:
    pf = projects_file or PROJECTS_FILE
    roots: list[Path] = []
    if pf.is_file():
        try:
            for item in json.loads(pf.read_text(encoding="utf-8")).get("projects") or []:
                loc = str(item.get("local") or "").strip()
                if loc:
                    roots.append(Path(os.path.realpath(loc)))
        except Exception:
            pass
    return roots


def is_inside_any_root(path: Path, roots: list[Path]) -> bool:
    for r in roots:
        try:
            path.relative_to(r)
            return True
        except ValueError:
            continue
    return False


def classify_dropped_files(
    inner_text: str,
    home_dir: Path | None = None,
    synced_roots: list[Path] | None = None,
) -> list[Path] | None:
    """Return list of valid dropped local files/folders if and only if inner_text is purely local paths."""
    stripped = inner_text.strip()
    if not stripped or "\n" in stripped or "\r" in stripped:
        return None
    if len(stripped) > 16384:
        return None
    tokens: list[str] | None = None
    # Handle single unquoted local paths with spaces or apostrophes (e.g. Finder Opt+Cmd+C / Copy Path)
    if not stripped.startswith("-") and (stripped.startswith("/") or stripped.startswith("~/")):
        direct_cand = Path(os.path.expanduser(stripped))
        try:
            if not direct_cand.is_symlink() and (direct_cand.is_file() or direct_cand.is_dir()):
                tokens = [stripped]
        except OSError:
            pass
    if tokens is None:
        try:
            tokens = shlex.split(stripped)
        except ValueError:
            return None
    if not tokens or len(tokens) > 20:
        return None

    real_home = Path(os.path.realpath(str(home_dir or Path.home())))
    roots = synced_roots if synced_roots is not None else load_synced_local_roots()
    out: list[Path] = []
    protected_top_dirs = {
        "Desktop", "Documents", "Downloads", "Movies", "Music", "Pictures", "Public", "Library", "Applications",
    }
    for raw_tok in tokens:
        if not raw_tok or raw_tok.startswith("-"):
            return None
        cand_str = os.path.expanduser(raw_tok)
        if not cand_str.startswith("/"):
            return None
        cand_path = Path(cand_str)
        try:
            is_f = cand_path.is_file()
            is_d = cand_path.is_dir()
            if cand_path.is_symlink() or not (is_f or is_d):
                return None
            real_p = Path(os.path.realpath(str(cand_path)))
            rel = real_p.relative_to(real_home)
        except (OSError, ValueError):
            return None

        parts = rel.parts
        if not parts:
            return None
        # Refuse dropping entire top-level user roots (~/Desktop, ~/Documents, ~/Library, etc.)
        if is_d and len(parts) == 1 and parts[0] in protected_top_dirs:
            return None

        # Always allow already-synced project files (mapped to remote path without upload);
        # for unsynced local paths, strictly block secrets, dotfiles, bundles, and macOS Library.
        if not (is_f and is_inside_any_root(real_p, roots)):
            if parts[0] in ("Library", "Applications"):
                return None
            if any(seg in FORBIDDEN_DIR_SEGMENTS for seg in parts):
                return None
            if len(parts) >= 2 and parts[0] == ".config" and parts[1] == "gh":
                return None
            if any(seg.startswith(".") for seg in parts):
                return None
            if real_p.name in FORBIDDEN_BASENAMES:
                return None
            if any(seg.lower().endswith((".app", ".pkg", ".bundle", ".keychain", ".keychain-db")) for seg in parts):
                return None

        out.append(real_p)
    return out


def parse_darwin_vpn_utun(netstat_output: str) -> str | None:
    """Parse macOS `netstat -rn -f inet` for an active `0/1 -> utunN` split-VPN tunnel."""
    for line in netstat_output.splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[0] == "0/1":
            if len(parts) >= 4 and UTUN_RE.match(parts[3]):
                return parts[3]
            for tok in parts[1:5]:
                if UTUN_RE.match(tok):
                    return tok
    return None


def detect_darwin_vpn_utun() -> str | None:
    if sys.platform != "darwin":
        return None
    try:
        out = subprocess.check_output(
            ["/usr/sbin/netstat", "-rn", "-f", "inet"],
            text=True,
            stderr=subprocess.DEVNULL,
            timeout=0.8,
        )
    except Exception:
        return None
    return parse_darwin_vpn_utun(out)


class _MoshUdpRelay:
    """Zero-daemon localhost UDP relay that binds Mosh SSP datagrams to active macOS VPN `utunN`.

    Avoids ISP DPI/TSPU 16-20 KiB UDP freezes when a split-VPN installs a `/32` host route
    for the VPS IP out `en0`, while transparently rebinding to a fresh ephemeral UDP socket
    across VPN NAT rotations, Wi-Fi <-> hotspot handoffs, or VPN on/off toggles.
    Steady-state overhead: 0 threads, 0 subprocesses (netstat is only queried on startup,
    kernel socket error, or >= 4.2s of unacknowledged client TX, strictly > Mosh 3.0s heartbeat).
    """

    def __init__(self, remote_host: str, remote_port: int, *, force_relay: bool = False) -> None:
        self.remote_host = remote_host
        self.remote_port = remote_port
        self.force_relay = force_relay
        self.locked_client_addr: tuple[str, int] | None = None
        self.candidate_client_addr: tuple[str, int] | None = None
        self.bound_utun: str | None = None
        self.unacked_tx_since: float | None = None
        self.first_unacked_tx_since: float | None = None
        self.last_rebind_ts: float = 0.0
        self.rebind_count: int = 0
        self.stalled_rebinds: int = 0
        self.rx_packets: int = 0

        self.local_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.local_sock.setblocking(False)
        try:
            os.set_inheritable(self.local_sock.fileno(), False)
        except OSError:
            pass
        self.local_sock.bind(("127.0.0.1", 0))
        self.local_port: int = int(self.local_sock.getsockname()[1])

        self.rem_sock: socket.socket | None = None
        self.rebind(time.monotonic())

    def _open_rem_sock(self) -> socket.socket:
        is_loopback = self.remote_host == "localhost" or self.remote_host.startswith("127.")
        utun = detect_darwin_vpn_utun() if (sys.platform == "darwin" and not is_loopback) else None
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.setblocking(False)
        try:
            os.set_inheritable(s.fileno(), False)
        except OSError:
            pass
        try:
            if utun and sys.platform == "darwin":
                ifindex = socket.if_nametoindex(utun)
                s.setsockopt(socket.IPPROTO_IP, DARWIN_IP_BOUND_IF, struct.pack("I", ifindex))
            s.connect((self.remote_host, self.remote_port))
            self.bound_utun = utun
            return s
        except OSError:
            try:
                s.close()
            except OSError:
                pass
            if utun is not None and detect_darwin_vpn_utun() is None:
                # VPN just dropped between detect and bind: retry unbound cleanly
                s2 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                s2.setblocking(False)
                try:
                    os.set_inheritable(s2.fileno(), False)
                except OSError:
                    pass
                s2.connect((self.remote_host, self.remote_port))
                self.bound_utun = None
                return s2
            raise

    def rebind(self, now: float) -> bool:
        self.last_rebind_ts = now
        try:
            new_s = self._open_rem_sock()
        except OSError:
            return False
        old_s = self.rem_sock
        self.rem_sock = new_s
        self.unacked_tx_since = None
        self.rebind_count += 1
        if old_s is not None:
            try:
                old_s.close()
            except OSError:
                pass
        return True

    def select_fds(self) -> list[socket.socket]:
        fds: list[socket.socket] = [self.local_sock]
        if self.rem_sock is not None:
            fds.append(self.rem_sock)
        return fds

    def handle_local_readable(self, now: float) -> None:
        for _ in range(32):
            try:
                data, addr = self.local_sock.recvfrom(4096)
            except BlockingIOError:
                return
            except OSError:
                return
            if not data or addr[0] != "127.0.0.1" or not (16 <= len(data) <= 2048):
                continue
            if self.locked_client_addr is not None:
                if addr != self.locked_client_addr:
                    continue
            else:
                self.candidate_client_addr = addr
            if self.rem_sock is None:
                if (now - self.last_rebind_ts) < 1.0 or not self.rebind(now):
                    continue
            assert self.rem_sock is not None
            try:
                self.rem_sock.send(data)
                if self.unacked_tx_since is None:
                    self.unacked_tx_since = now
                if self.first_unacked_tx_since is None:
                    self.first_unacked_tx_since = now
            except OSError as exc:
                if exc.errno in (errno.EAGAIN, errno.EWOULDBLOCK, errno.EINTR, errno.ENOBUFS, errno.ECONNREFUSED):
                    continue
                if (now - self.last_rebind_ts) >= 1.0 and self.rebind(now) and self.rem_sock is not None:
                    try:
                        self.rem_sock.send(data)
                        if self.unacked_tx_since is None:
                            self.unacked_tx_since = now
                        if self.first_unacked_tx_since is None:
                            self.first_unacked_tx_since = now
                    except OSError:
                        pass

    def handle_rem_readable(self, now: float) -> None:
        if self.rem_sock is None:
            return
        for _ in range(32):
            try:
                data = self.rem_sock.recv(4096)
            except BlockingIOError:
                return
            except OSError as exc:
                if exc.errno in (errno.EAGAIN, errno.EWOULDBLOCK, errno.EINTR, errno.ECONNREFUSED):
                    return
                if (now - self.last_rebind_ts) >= 1.0:
                    self.rebind(now)
                return
            if not data:
                return
            self.rx_packets += 1
            self.unacked_tx_since = None
            self.first_unacked_tx_since = None
            self.stalled_rebinds = 0
            if self.locked_client_addr is None and self.candidate_client_addr is not None:
                self.locked_client_addr = self.candidate_client_addr
            if self.locked_client_addr is not None:
                try:
                    self.local_sock.sendto(data, self.locked_client_addr)
                except OSError:
                    pass

    def maybe_rebind_stalled(self, now: float) -> None:
        if (
            self.unacked_tx_since is not None
            and (now - self.unacked_tx_since) >= MOSH_UDP_REBIND_STALL_S
            and (now - self.last_rebind_ts) >= MOSH_UDP_REBIND_STALL_S
        ):
            self.stalled_rebinds += 1
            self.rebind(now)

    def is_stalled(self, now: float, stall_timeout_s: float) -> bool:
        return (
            stall_timeout_s > 0.0
            and self.first_unacked_tx_since is not None
            and (now - self.first_unacked_tx_since) >= stall_timeout_s
            and self.stalled_rebinds >= 2
        )

    def close(self) -> None:
        for s in (self.local_sock, self.rem_sock):
            if s is not None:
                try:
                    s.close()
                except OSError:
                    pass
        self.rem_sock = None


def run_helper_draining_pty(
    cmd: list[str],
    timeout_s: float,
    master_fd: int | None = None,
    udp_relay: _MoshUdpRelay | None = None,
) -> tuple[int, str]:
    """Run a local helper subprocess while continuously draining master_fd -> stdout so streaming TUI never stalls."""
    if master_fd is None:
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout_s)
            return r.returncode, r.stdout
        except (subprocess.TimeoutExpired, OSError):
            return 1, ""

    try:
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    except OSError:
        return 1, ""

    assert proc.stdout is not None
    out_fd = proc.stdout.fileno()
    os.set_blocking(out_fd, False)
    chunks = bytearray()
    out_eof = False
    deadline = time.monotonic() + timeout_s

    while True:
        if proc.poll() is not None and out_eof:
            break
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            proc.kill()
            try:
                proc.wait(timeout=1)
            except Exception:
                pass
            break
        rlist: list[object] = [master_fd] if out_eof else [master_fd, out_fd]
        rem_sock_snap = udp_relay.rem_sock if udp_relay is not None else None
        if udp_relay is not None:
            rlist.append(udp_relay.local_sock)
            if rem_sock_snap is not None:
                rlist.append(rem_sock_snap)
        try:
            ready, _, _ = select.select(rlist, [], [], min(0.05, remaining))
        except OSError as exc:
            if exc.errno == errno.EINTR:
                continue
            break
        now_h = time.monotonic()
        if udp_relay is not None:
            if udp_relay.local_sock in ready:
                udp_relay.handle_local_readable(now_h)
            if rem_sock_snap is not None and rem_sock_snap in ready and udp_relay.rem_sock is rem_sock_snap:
                udp_relay.handle_rem_readable(now_h)
        if master_fd in ready:
            try:
                pty_data = os.read(master_fd, 65536)
                if pty_data:
                    write_all(1, pty_data)
            except OSError:
                pass
        if out_fd in ready:
            try:
                b = os.read(out_fd, 65536)
                if not b:
                    out_eof = True
                else:
                    chunks.extend(b)
            except BlockingIOError:
                pass
            except OSError:
                out_eof = True
        if proc.poll() is not None and not out_eof:
            try:
                while True:
                    b = os.read(out_fd, 65536)
                    if not b:
                        out_eof = True
                        break
                    chunks.extend(b)
            except BlockingIOError:
                pass
            except OSError:
                out_eof = True

    try:
        proc.stdout.close()
    except OSError:
        pass
    rc = proc.wait(timeout=1) if proc.poll() is None else (proc.returncode or 0)
    return rc, chunks.decode("utf-8", errors="replace")


def push_dropped_files(
    files: list[Path],
    pusher: str | None = None,
    master_fd: int | None = None,
    udp_relay: _MoshUdpRelay | None = None,
) -> list[str] | None:
    helper = pusher or resolve_helper("cc-push-drop-file")
    if not helper:
        return None
    remote_paths: list[str] = []
    for f in files:
        to_s = 120.0 if (f.is_dir() or (f.is_file() and f.stat().st_size > 10 * 1024 * 1024)) else 25.0
        rc, out = run_helper_draining_pty([helper, "--", str(f)], timeout_s=to_s, master_fd=master_fd, udp_relay=udp_relay)
        if rc != 0 or not out.strip():
            return None
        remote_paths.append(out.strip())
    return remote_paths


def write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    while view:
        try:
            n = os.write(fd, view)
            view = view[n:]
        except OSError as exc:
            if exc.errno == errno.EINTR:
                continue
            if exc.errno == errno.EAGAIN:
                try:
                    select.select([], [fd], [], 0.1)
                except OSError:
                    pass
                continue
            return


def handle_ctrl_v(
    enqueue: Callable[[bytes], None],
    master_fd: int | None = None,
    udp_relay: _MoshUdpRelay | None = None,
) -> None:
    ru = is_ru_lang()
    if sys.platform == "darwin":
        pb_bin = resolve_helper("cc-pasteboard")
        if not pb_bin:
            enqueue(b"\x16")
            return
        rc, raw_out = run_helper_draining_pty(
            [pb_bin, "--mode", "smart-paste"], timeout_s=15.0, master_fd=master_fd, udp_relay=udp_relay
        )
        out = raw_out.strip() if rc == 0 else ""
        if out == "IMAGE_PUSHED":
            send_ui_hud("success", "Скриншот вставлен" if ru else "Screenshot pasted")
            enqueue(b"\x16")
            return
        if out == "IMAGE_FAILED":
            send_ui_hud("warning", "Не удалось вставить скриншот" if ru else "Screenshot paste failed")
            return
        if out.startswith("FILES:"):
            paths = out[6:].strip()
            if paths:
                send_ui_hud("success", "Файл добавлен в промпт" if ru else "File attached to prompt")
                enqueue(BRACKET_START + (paths + " ").encode("utf-8") + BRACKET_END)
                return
        enqueue(b"\x16")
        return

    # Linux Wayland / X11 on-demand clipboard check on Ctrl+V
    types_raw = ""
    if os.environ.get("WAYLAND_DISPLAY") and shutil.which("wl-paste"):
        try:
            types_raw = subprocess.run(["wl-paste", "--list-types"], capture_output=True, text=True, timeout=2).stdout
        except Exception:
            types_raw = ""
    elif os.environ.get("DISPLAY") and shutil.which("xclip"):
        try:
            types_raw = subprocess.run(
                ["xclip", "-selection", "clipboard", "-t", "TARGETS", "-o"],
                capture_output=True,
                text=True,
                timeout=2,
            ).stdout
        except Exception:
            types_raw = ""

    lines = [ln.strip() for ln in types_raw.splitlines() if ln.strip()]
    if not lines or "x-kde-passwordManagerHint" in lines:
        enqueue(b"\x16")
        return

    if "text/uri-list" in lines:
        uri_raw = ""
        try:
            if os.environ.get("WAYLAND_DISPLAY") and shutil.which("wl-paste"):
                uri_raw = subprocess.run(["wl-paste", "--type", "text/uri-list"], capture_output=True, text=True, timeout=2).stdout
            elif os.environ.get("DISPLAY") and shutil.which("xclip"):
                uri_raw = subprocess.run(["xclip", "-selection", "clipboard", "-t", "text/uri-list", "-o"], capture_output=True, text=True, timeout=2).stdout
        except Exception:
            uri_raw = ""
        from urllib.parse import unquote, urlparse
        raw_paths: list[str] = []
        for ln in uri_raw.splitlines():
            s = ln.strip()
            if s.startswith("file://"):
                parsed = urlparse(s)
                if parsed.hostname not in (None, "", "localhost"):
                    continue
                p_str = unquote(parsed.path)
                if p_str:
                    raw_paths.append(shlex.quote(p_str))
        valid_files = classify_dropped_files(" ".join(raw_paths[:20])) if raw_paths else None
        if valid_files:
            pushed = push_dropped_files(valid_files, master_fd=master_fd, udp_relay=udp_relay)
            if pushed:
                enqueue(BRACKET_START + (" ".join(pushed) + " ").encode("utf-8") + BRACKET_END)
                return

    text_idx = next((i for i, t in enumerate(lines) if t == "text/plain" or t.startswith("text/plain;")), None)
    img_idx = next((i for i, t in enumerate(lines) if t == "image/png"), None)
    if img_idx is not None and (text_idx is None or img_idx < text_idx):
        clip_bin = resolve_helper("cc-push-clip-image")
        if clip_bin:
            run_helper_draining_pty([clip_bin], timeout_s=15.0, master_fd=master_fd, udp_relay=udp_relay)
    enqueue(b"\x16")


def sync_winsize(src_fd: int, dst_fd: int) -> None:
    try:
        ws = fcntl.ioctl(src_fd, termios.TIOCGWINSZ, struct.pack("HHHH", 0, 0, 0, 0))
        fcntl.ioctl(dst_fd, termios.TIOCSWINSZ, ws)
    except OSError:
        pass


def run_pty(
    cmd: list[str],
    connect_timeout_s: float | None = None,
    mosh_udp: tuple[str, int] | None = None,
    mosh_force_relay: bool = False,
    mosh_stall_timeout_s: float = 0.0,
) -> int:
    exec_cmd = list(cmd)
    if not (os.isatty(0) and os.isatty(1)):
        if mosh_udp is not None:
            exec_cmd.extend([mosh_udp[0], str(mosh_udp[1])])
        os.execvp(exec_cmd[0], exec_cmd)

    udp_relay: _MoshUdpRelay | None = None
    if mosh_udp is not None:
        r_host, r_port = mosh_udp
        if sys.platform == "darwin" or mosh_force_relay:
            try:
                udp_relay = _MoshUdpRelay(r_host, r_port, force_relay=mosh_force_relay)
                exec_cmd.extend(["127.0.0.1", str(udp_relay.local_port)])
            except OSError:
                udp_relay = None
                exec_cmd.extend([r_host, str(r_port)])
        else:
            exec_cmd.extend([r_host, str(r_port)])

    old_tty = termios.tcgetattr(0)
    try:
        pid, master_fd = pty.fork()
    except Exception:
        if udp_relay is not None:
            udp_relay.close()
        raise
    if pid == 0:
        if udp_relay is not None:
            udp_relay.close()
        try:
            os.execvp(exec_cmd[0], exec_cmd)
        except OSError as exc:
            sys.stderr.write(f"cc-pty-wrap: exec failed: {exc}\n")
            os._exit(127)

    # Never keep Mosh session key in parent env (would leak into helper subprocesses)
    os.environ.pop("MOSH_KEY", None)
    sync_winsize(0, master_fd)
    os.set_blocking(master_fd, False)

    def _on_winch(_signum: int, _frame: object) -> None:
        sync_winsize(0, master_fd)
        try:
            os.kill(pid, signal.SIGWINCH)
        except OSError:
            pass

    prev_winch = signal.signal(signal.SIGWINCH, _on_winch)
    stop_requested = False

    def _on_term(signum: int, _frame: object) -> None:
        nonlocal stop_requested
        stop_requested = True
        try:
            os.kill(pid, signum)
        except OSError:
            pass

    prev_term = signal.signal(signal.SIGTERM, _on_term)
    prev_hup = signal.signal(signal.SIGHUP, _on_term)
    child_status: int | None = None
    start_mono = time.monotonic()
    connect_timed_out = False

    connected_flag_path = (os.environ.get("FRONTIER_CONNECTED_FLAG") or "").strip()
    connected_marked = False
    connected_tail = b""

    def check_connected_marker(chunk: bytes) -> None:
        nonlocal connected_marked, connected_tail
        if connected_marked or not chunk:
            return
        if not connected_flag_path and connect_timeout_s is None:
            return
        combined = connected_tail + chunk
        if any(m in combined for m in CONNECTED_OSC_MARKERS):
            connected_marked = True
            connected_tail = b""
            if connected_flag_path:
                try:
                    Path(connected_flag_path).parent.mkdir(parents=True, exist_ok=True)
                    Path(connected_flag_path).write_text("1\n", encoding="utf-8")
                except OSError:
                    pass
        else:
            keep = max(len(m) for m in CONNECTED_OSC_MARKERS) - 1
            connected_tail = combined[-keep:] if len(combined) >= keep else combined

    tx_buf = bytearray()

    def queue_master(data: bytes) -> None:
        if data:
            tx_buf.extend(data)

    in_paste = False
    passthrough_paste = False
    passthrough_tail = b""
    paste_buf = bytearray()
    paste_start_ts = 0.0
    pending_esc = bytearray()
    esc_ts = 0.0
    stdin_eof = False

    def flush_pending_esc() -> None:
        nonlocal pending_esc
        if pending_esc:
            queue_master(bytes(pending_esc))
            pending_esc.clear()

    def process_input_bytes(raw: bytes) -> None:
        nonlocal in_paste, passthrough_paste, passthrough_tail, paste_buf, paste_start_ts, pending_esc, esc_ts
        buf = bytes(pending_esc) + raw
        pending_esc.clear()
        i = 0
        n = len(buf)
        ru = is_ru_lang()

        while i < n:
            if passthrough_paste:
                combined = passthrough_tail + buf[i:]
                end_pos = combined.find(BRACKET_END)
                if end_pos != -1:
                    advance = end_pos + len(BRACKET_END) - len(passthrough_tail)
                    if advance > 0:
                        queue_master(buf[i : i + advance])
                        i += advance
                    passthrough_tail = b""
                    passthrough_paste = False
                else:
                    queue_master(buf[i:])
                    keep = len(BRACKET_END) - 1
                    passthrough_tail = combined[-keep:] if len(combined) >= keep else combined
                    i = n
                continue

            if in_paste:
                paste_buf.extend(buf[i:])
                i = n
                end_pos = paste_buf.find(BRACKET_END)
                if end_pos != -1:
                    inner = bytes(paste_buf[:end_pos])
                    trailing = bytes(paste_buf[end_pos + len(BRACKET_END) :])
                    paste_buf.clear()
                    in_paste = False
                    rewritten: bytes | None = None
                    try:
                        inner_text = inner.decode("utf-8")
                    except UnicodeDecodeError:
                        inner_text = ""
                    files = classify_dropped_files(inner_text) if inner_text else None
                    if files:
                        pushed = push_dropped_files(files, master_fd=master_fd, udp_relay=udp_relay)
                        if pushed:
                            rewritten = (" ".join(pushed) + " ").encode("utf-8")
                            label = (
                                f"Передано файлов: {len(pushed)}" if len(pushed) > 1 else f"Файл передан: {files[0].name}"
                            ) if ru else (
                                f"Uploaded {len(pushed)} files" if len(pushed) > 1 else f"Uploaded {files[0].name}"
                            )
                            send_ui_hud("success", label)
                    queue_master(BRACKET_START + (rewritten if rewritten is not None else inner) + BRACKET_END)
                    if trailing:
                        process_input_bytes(trailing)
                elif len(paste_buf) > MAX_DROP_PASTE_BYTES:
                    keep = len(BRACKET_END) - 1
                    passthrough_tail = bytes(paste_buf[-keep:]) if len(paste_buf) >= keep else bytes(paste_buf)
                    queue_master(BRACKET_START + bytes(paste_buf))
                    paste_buf.clear()
                    in_paste = False
                    passthrough_paste = True
                continue

            # Normal mode: look for next Ctrl+V (0x16) or ESC (0x1b)
            next_ctrl_v = buf.find(b"\x16", i)
            next_esc = buf.find(b"\x1b", i)
            candidates = [p for p in (next_ctrl_v, next_esc) if p != -1]
            if not candidates:
                queue_master(buf[i:])
                break
            pos = min(candidates)
            if pos > i:
                queue_master(buf[i:pos])
                i = pos

            if buf[i : i + 1] == b"\x16":
                handle_ctrl_v(queue_master, master_fd=master_fd, udp_relay=udp_relay)
                i += 1
                continue

            # buf[i] == 0x1b: check if it starts or could be a prefix of BRACKET_START
            rem = buf[i:]
            if rem.startswith(BRACKET_START):
                in_paste = True
                paste_buf.clear()
                paste_start_ts = time.monotonic()
                i += len(BRACKET_START)
                continue
            if len(rem) < len(BRACKET_START) and BRACKET_START.startswith(rem):
                pending_esc.extend(rem)
                esc_ts = time.monotonic()
                break
            # Regular escape sequence (arrows, Shift+Enter, Alt+key, etc.) -> queue ESC and continue
            queue_master(b"\x1b")
            i += 1

    try:
        tty.setraw(0)
        while not stop_requested:
            timeout = 0.2
            if pending_esc:
                timeout = min(timeout, max(0.005, ESC_HOLD_TIMEOUT_S - (time.monotonic() - esc_ts)))
            if in_paste:
                timeout = min(timeout, max(0.01, DROP_PASTE_TIMEOUT_S - (time.monotonic() - paste_start_ts)))

            rlist: list[object] = [master_fd] if (stdin_eof or len(tx_buf) >= 262144) else [0, master_fd]
            rem_sock_snap = udp_relay.rem_sock if udp_relay is not None else None
            if udp_relay is not None:
                rlist.append(udp_relay.local_sock)
                if rem_sock_snap is not None:
                    rlist.append(rem_sock_snap)
            wlist = [master_fd] if tx_buf else []
            try:
                r_ready, w_ready, _ = select.select(rlist, wlist, [], timeout)
            except OSError as exc:
                if exc.errno == errno.EINTR:
                    continue
                break

            now = time.monotonic()
            if udp_relay is not None:
                if udp_relay.local_sock in r_ready:
                    udp_relay.handle_local_readable(now)
                if rem_sock_snap is not None and rem_sock_snap in r_ready and udp_relay.rem_sock is rem_sock_snap:
                    udp_relay.handle_rem_readable(now)
                udp_relay.maybe_rebind_stalled(now)
            stalled_udp = (
                udp_relay is not None
                and mosh_stall_timeout_s > 0.0
                and udp_relay.is_stalled(now, mosh_stall_timeout_s)
            )
            # Once the server has answered at least one UDP datagram (rx_packets > 0), UDP 60000:60050 is
            # proven open; allow up to 15s for cold remote tmux/shell startup before timing out connect.
            eff_connect_timeout = (
                max(connect_timeout_s, 15.0)
                if (udp_relay is not None and udp_relay.rx_packets > 0 and connect_timeout_s is not None)
                else connect_timeout_s
            )
            if stalled_udp or (eff_connect_timeout is not None and not connected_marked and (now - start_mono) >= eff_connect_timeout):
                connect_timed_out = True
                try:
                    os.kill(pid, signal.SIGTERM)
                except OSError:
                    pass
                kill_deadline = time.monotonic() + 0.25
                while time.monotonic() < kill_deadline:
                    try:
                        wpid, wstatus = os.waitpid(pid, os.WNOHANG)
                        if wpid == pid:
                            child_status = wstatus
                            break
                    except ChildProcessError:
                        child_status = 0
                        break
                    time.sleep(0.02)
                if child_status is None:
                    try:
                        os.kill(pid, signal.SIGKILL)
                    except OSError:
                        pass
                break
            if pending_esc and (now - esc_ts) >= ESC_HOLD_TIMEOUT_S:
                flush_pending_esc()
            if in_paste and (now - paste_start_ts) >= DROP_PASTE_TIMEOUT_S:
                keep = len(BRACKET_END) - 1
                passthrough_tail = bytes(paste_buf[-keep:]) if len(paste_buf) >= keep else bytes(paste_buf)
                queue_master(BRACKET_START + bytes(paste_buf))
                paste_buf.clear()
                in_paste = False
                passthrough_paste = True

            if master_fd in r_ready:
                try:
                    data = os.read(master_fd, 65536)
                except OSError as exc:
                    if exc.errno in (errno.EINTR, errno.EAGAIN):
                        data = None
                    elif exc.errno in (errno.EIO, errno.EBADF):
                        break
                    else:
                        break
                if data is not None:
                    if not data:
                        break
                    check_connected_marker(data)
                    write_all(1, data)

            if master_fd in w_ready and tx_buf:
                try:
                    written = os.write(master_fd, tx_buf)
                    if written > 0:
                        del tx_buf[:written]
                except OSError as exc:
                    if exc.errno not in (errno.EINTR, errno.EAGAIN):
                        break

            if 0 in r_ready:
                try:
                    data = os.read(0, 65536)
                except OSError as exc:
                    if exc.errno == errno.EINTR:
                        continue
                    break
                if not data:
                    stdin_eof = True
                    continue
                process_input_bytes(data)

            # Propagate child SIGTSTP (e.g., OpenSSH `~^Z`) so suspending ssh never wedges the terminal
            try:
                wpid, wstatus = os.waitpid(pid, os.WNOHANG | os.WUNTRACED)
                if wpid == pid:
                    if os.WIFSTOPPED(wstatus):
                        termios.tcsetattr(0, termios.TCSADRAIN, old_tty)
                        os.kill(os.getpid(), signal.SIGTSTP)
                        tty.setraw(0)
                        sync_winsize(0, master_fd)
                        try:
                            os.kill(pid, signal.SIGCONT)
                        except OSError:
                            pass
                    elif os.WIFEXITED(wstatus) or os.WIFSIGNALED(wstatus):
                        # Drain any remaining buffered child output before leaving the PTY loop
                        for _ in range(32):
                            try:
                                rr, _, _ = select.select([master_fd], [], [], 0.02)
                                if not rr:
                                    break
                                tail_data = os.read(master_fd, 65536)
                                if not tail_data:
                                    break
                                write_all(1, tail_data)
                            except OSError:
                                break
                        child_status = wstatus
                        break
            except ChildProcessError:
                break
    finally:
        termios.tcsetattr(0, termios.TCSADRAIN, old_tty)
        signal.signal(signal.SIGWINCH, prev_winch)
        signal.signal(signal.SIGTERM, prev_term)
        signal.signal(signal.SIGHUP, prev_hup)
        try:
            os.close(master_fd)
        except OSError:
            pass
        if udp_relay is not None:
            udp_relay.close()

    if child_status is None:
        _, status = os.waitpid(pid, 0)
    else:
        status = child_status
    if connect_timed_out:
        # Leave alternate screen buffer, reset scroll margins & erase Mosh blue banner before TCP SSH takeover
        write_all(1, b"\x1b[?1049l\x1b[r\x1b[0m\x1b[2J\x1b[H\x1b[?25h")
        return 75
    if os.WIFEXITED(status):
        return os.WEXITSTATUS(status)
    if os.WIFSIGNALED(status):
        return 128 + os.WTERMSIG(status)
    return 1


def self_test() -> int:
    import tempfile

    with tempfile.TemporaryDirectory() as td:
        home = Path(td).resolve()
        (home / "Desktop").mkdir()
        (home / "Downloads").mkdir()
        (home / ".ssh").mkdir()
        (home / ".claude").mkdir()
        (home / "Library" / "Keychains").mkdir(parents=True)
        proj = home / "work" / "proj"
        proj.mkdir(parents=True)

        f1 = home / "Desktop" / "Скриншот 2026-12-23.png"
        f2 = home / "Downloads" / "report (final).pdf"
        f_synced = proj / ".env.example"
        f_secret_ssh = home / ".ssh" / "id_ed25519"
        f_secret_cc = home / ".claude" / ".credentials.json"
        f_secret_env = home / "Desktop" / ".env"
        f_keychain = home / "Library" / "Keychains" / "login.keychain-db"
        f_sym = home / "Desktop" / "sym.png"

        for fp in (f1, f2, f_synced, f_secret_ssh, f_secret_cc, f_secret_env, f_keychain):
            fp.write_bytes(b"data")
        f_sym.symlink_to(f_secret_ssh)

        # 1. Single and multi-file drag-and-drop with Cyrillic & spaces -> recognized
        single = classify_dropped_files(shlex.quote(str(f1)), home_dir=home, synced_roots=[proj])
        assert single == [f1], f"Expected {[f1]}, got {single}"

        multi = classify_dropped_files(
            f"{shlex.quote(str(f1))} {shlex.quote(str(f2))}",
            home_dir=home,
            synced_roots=[proj],
        )
        assert multi == [f1, f2], f"Expected {[f1, f2]}, got {multi}"

        # 2. Synced project file allowed
        synced = classify_dropped_files(shlex.quote(str(f_synced)), home_dir=home, synced_roots=[proj])
        assert synced == [f_synced], f"Expected synced file, got {synced}"

        # 2b. Safe subfolder drag-and-drop allowed; top-level roots & .app bundles refused
        safe_sub = home / "Desktop" / "Отчёты 2026"
        safe_sub.mkdir()
        evil_app = home / "Desktop" / "Evil.app"
        evil_app.mkdir()
        assert classify_dropped_files(shlex.quote(str(safe_sub)), home_dir=home, synced_roots=[proj]) == [safe_sub]
        for bad_dir in (home, home / "Desktop", home / ".ssh", evil_app):
            assert classify_dropped_files(shlex.quote(str(bad_dir)), home_dir=home, synced_roots=[proj]) is None

        # 3. Secret files, symlinks, dotfiles, and plain prose -> MUST return None
        for bad in (
            shlex.quote(str(f_secret_ssh)),
            shlex.quote(str(f_secret_cc)),
            shlex.quote(str(f_secret_env)),
            shlex.quote(str(f_keychain)),
            shlex.quote(str(f_sym)),
            f"Please inspect {shlex.quote(str(f1))}",
            "plain text /goal кириллица",
            "/etc/hosts",
        ):
            res = classify_dropped_files(bad, home_dir=home, synced_roots=[proj])
            assert res is None, f"Must reject/pass-through {bad!r}, got {res}"

    # 4. Darwin utun parser & _MoshUdpRelay bidirectional >100 KiB transfer, peer lock, and mid-stream rebind
    assert parse_darwin_vpn_utun("0/1 10.64.0.1 UGSc utun7\n") == "utun7"
    assert parse_darwin_vpn_utun("0/1 utun4 UScg utun4\n") == "utun4"
    assert parse_darwin_vpn_utun("default 192.168.1.1 UGScg en0\n") is None

    echo_srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    echo_srv.bind(("127.0.0.1", 0))
    echo_srv.setblocking(False)
    echo_port = echo_srv.getsockname()[1]

    relay = _MoshUdpRelay("127.0.0.1", echo_port, force_relay=True)
    cli = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    cli.bind(("127.0.0.1", 0))
    cli.setblocking(False)
    stray = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    stray.bind(("127.0.0.1", 0))
    stray.setblocking(False)

    try:
        total_rx = 0
        rem_addrs: set[tuple[str, int]] = set()
        for idx in range(110):
            if idx == 55:
                relay.unacked_tx_since = time.monotonic() - 10.0
                assert relay.rebind(time.monotonic())
                assert relay.unacked_tx_since is None, "rebind() must reset unacked_tx_since"
            pkt = f"PKT{idx:04d}:".encode("ascii") + (b"M" * 1024)
            cli.sendto(pkt, ("127.0.0.1", relay.local_port))
            if idx == 10:
                stray.sendto(b"STRAY_SHOULD_BE_IGNORED_1234567890", ("127.0.0.1", relay.local_port))
            dl = time.monotonic() + 2.0
            got = None
            while time.monotonic() < dl and got is None:
                fds = [echo_srv, cli] + relay.select_fds()
                rr, _, _ = select.select(fds, [], [], 0.05)
                now_t = time.monotonic()
                if relay.local_sock in rr:
                    relay.handle_local_readable(now_t)
                if echo_srv in rr:
                    d, src = echo_srv.recvfrom(4096)
                    rem_addrs.add(src)
                    echo_srv.sendto(d, src)
                if relay.rem_sock is not None and relay.rem_sock in rr:
                    relay.handle_rem_readable(now_t)
                if cli in rr:
                    got, _ = cli.recvfrom(4096)
            assert got == pkt, f"Packet {idx} mismatch"
            total_rx += len(got)
        assert total_rx > 100_000, f"Expected >100KB echoed, got {total_rx}"
        assert relay.rx_packets >= 110, f"Expected >=110 rx_packets, got {relay.rx_packets}"
        assert len(rem_addrs) >= 2, f"Expected fresh upstream UDP source port after rebind, got {rem_addrs}"
        assert relay.locked_client_addr == cli.getsockname()

        # 5a. Healthy idle Mosh 3.0s heartbeat cadence (< MOSH_UDP_REBIND_STALL_S=4.2s) must NOT rebind or stall
        t_idle = time.monotonic()
        relay.first_unacked_tx_since = t_idle - 3.3
        relay.unacked_tx_since = t_idle - 3.3
        relay.last_rebind_ts = t_idle - 10.0
        relay.stalled_rebinds = 0
        relay.maybe_rebind_stalled(t_idle)
        assert relay.stalled_rebinds == 0 and not relay.is_stalled(t_idle, 10.5), "3.3s idle heartbeat must not rebind"

        # 5b. Genuine mid-session UDP blackhole across 2 full 4.2s rebind windows (>= 10.5s) -> is_stalled() True
        t_base = time.monotonic()
        relay.first_unacked_tx_since = t_base - 11.0
        relay.unacked_tx_since = t_base - 4.5
        relay.last_rebind_ts = t_base - 4.5
        relay.stalled_rebinds = 0
        relay.maybe_rebind_stalled(t_base)
        assert relay.stalled_rebinds == 1 and not relay.is_stalled(t_base, 10.5)
        relay.unacked_tx_since = t_base - 4.5
        relay.last_rebind_ts = t_base - 4.5
        relay.maybe_rebind_stalled(t_base)
        assert relay.stalled_rebinds == 2 and relay.is_stalled(t_base, 10.5), "2 stalled rebinds over 10.5s must trigger failover"
        # Incoming server reply resets stall state cleanly
        cli.sendto(b"RECOVERY_PKT_123456", ("127.0.0.1", relay.local_port))
        dl = time.monotonic() + 2.0
        while time.monotonic() < dl and relay.first_unacked_tx_since is not None:
            rr, _, _ = select.select([echo_srv, cli] + relay.select_fds(), [], [], 0.05)
            nt = time.monotonic()
            if relay.local_sock in rr:
                relay.handle_local_readable(nt)
            if echo_srv in rr:
                d, src = echo_srv.recvfrom(4096)
                echo_srv.sendto(d, src)
            if relay.rem_sock is not None and relay.rem_sock in rr:
                relay.handle_rem_readable(nt)
            if cli in rr:
                cli.recvfrom(4096)
        assert relay.first_unacked_tx_since is None and relay.stalled_rebinds == 0 and not relay.is_stalled(time.monotonic(), 10.5)
    finally:
        relay.close()
        echo_srv.close()
        cli.close()
        stray.close()

    print("PTY_WRAP_SELF_TEST_OK")
    return 0


def parse_mosh_udp_arg(raw: str) -> tuple[str, int]:
    host, sep, port_s = raw.rpartition(":")
    if not sep or not host or not port_s.isdigit():
        raise ValueError(f"Invalid --mosh-udp target: {raw!r} (expected <ipv4>:<port>)")
    port = int(port_s)
    if not (1 <= port <= 65535):
        raise ValueError(f"Invalid --mosh-udp port: {port}")
    return host, port


def main() -> int:
    args = sys.argv[1:]
    if not args or args[0] in ("-h", "--help"):
        print("Usage: cc-pty-wrap.py [--self-test] [--connect-timeout <sec>] [--mosh-udp <host>:<port>] [--mosh-stall-timeout <sec>] [--mosh-force-relay] -- <command> [args...]")
        return 0
    if args[0] == "--self-test":
        return self_test()
    connect_timeout_s: float | None = None
    mosh_udp: tuple[str, int] | None = None
    mosh_force_relay = False
    mosh_stall_timeout_s: float = 0.0
    while args and args[0] != "--":
        if args[0] == "--connect-timeout" and len(args) >= 2:
            try:
                connect_timeout_s = max(0.2, float(args[1]))
            except ValueError:
                print(f"Invalid --connect-timeout: {args[1]}", file=sys.stderr)
                return 2
            args = args[2:]
        elif args[0] == "--mosh-udp" and len(args) >= 2:
            try:
                mosh_udp = parse_mosh_udp_arg(args[1])
            except ValueError as exc:
                print(str(exc), file=sys.stderr)
                return 2
            args = args[2:]
        elif args[0] == "--mosh-stall-timeout" and len(args) >= 2:
            try:
                mosh_stall_timeout_s = max(0.0, float(args[1]))
            except ValueError:
                print(f"Invalid --mosh-stall-timeout: {args[1]}", file=sys.stderr)
                return 2
            args = args[2:]
        elif args[0] == "--mosh-force-relay":
            mosh_force_relay = True
            args = args[1:]
        else:
            break
    if args and args[0] == "--":
        args = args[1:]
    if not args:
        print("Usage: cc-pty-wrap.py [--connect-timeout <sec>] [--mosh-udp <host>:<port>] [--mosh-stall-timeout <sec>] -- <command> [args...]", file=sys.stderr)
        return 2
    return run_pty(
        args,
        connect_timeout_s=connect_timeout_s,
        mosh_udp=mosh_udp,
        mosh_force_relay=mosh_force_relay,
        mosh_stall_timeout_s=mosh_stall_timeout_s,
    )


if __name__ == "__main__":
    sys.exit(main())
