#!/usr/bin/env python3
"""VPS status probe and automatic localhost dev-port forwarder (`cc-port-watcher.py`).

Runs one lightweight SSH probe every 2 seconds over the warm ControlMaster to:
  1) discover real user TCP dev servers listening on IPv4 (127.0.0.1/0.0.0.0) or dual-stack IPv6
     under `claude` on the VPS, attributing each listening socket inode via `/proc/<pid>/fd/*`
     so internal Claude Code sockets (OAuth callback `:39321`, `--ide` lockfile servers,
     `cua-driver`, VS Code/Cursor server, Chromium CDP, `sshd`, `mutagen-agent`) are NEVER
     mirrored onto the client or exposed to LAN QR previews;
  2) collect root-verified `/run/cc-hygiene/preflight.ok` state, rich `tmux` session metadata
     (name, attached state, cwd, active command), Architect/tg-proxy systemd states, VPS disk/load,
     Mutagen status/conflicts (without ever auto-spawning a Mutagen daemon), CUA bridge state, and RTT;
  3) atomically write `~/.frontier/runtime-status.json` (`0600`) so `Frontier.app` and
     `frontier status` open immediately without spawning SSH on every click.
"""
from __future__ import annotations

import errno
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
from pathlib import Path

SSH_ALIAS = os.environ.get("CC_SSH_ALIAS") or "frontier-vps"
FRONTIER_DIR = Path.home() / ".frontier"
PORTS_STATE_FILE = FRONTIER_DIR / "mirrored-ports.json"
RUNTIME_STATUS_FILE = FRONTIER_DIR / "runtime-status.json"
TARGET_ENV_FILE = FRONTIER_DIR / "target.env"
CUA_SOCK_FILE = FRONTIER_DIR / "cua-mcp.sock"
POLL_SEC = float(os.environ.get("CC_PORT_POLL_SEC") or "3.0")

DEFAULT_PROTECTED_PORTS = {9222, 9229, 10880, 10881, 47300, 47301}
IPV4_BIND_HEX = ("0100007F", "00000000")
IPV6_DUAL_BIND_HEX = (
    "00000000000000000000000000000000",
    "0000000000000000FFFF00000100007F",
)

INTERNAL_PORT_COMMS = {
    "claude",
    "claude-real",
    "cua-driver",
    "cc-cua-mcp",
    "sshd",
    "sshd-session",
    "mutagen-agent",
    "xvfb",
    "openbox",
    "dbus-daemon",
    "at-spi-bus-laun",
    "at-spi2-registr",
    "chrome",
    "chromium",
    "headless_shell",
    "lightpanda",
}

REMOTE_PROBE_PY = r"""
import glob, json, os, shutil, subprocess, sys, time

uid = os.getuid()
INTERNAL_COMMS = {
    "claude", "claude-real", "cua-driver", "cc-cua-mcp",
    "sshd", "sshd-session", "mutagen-agent",
    "xvfb", "openbox", "dbus-daemon", "at-spi-bus-laun", "at-spi2-registr",
    "chrome", "chromium", "headless_shell", "lightpanda",
}

# Reap any orphaned mosh-server PIDs passed by dead client tombstones before scanning tmux
_reaped_mosh = []
for _arg in sys.argv[1:]:
    if not _arg.isdigit():
        continue
    _spid = int(_arg)
    if _spid <= 1:
        continue
    _pdir = f"/proc/{_spid}"
    try:
        if os.stat(_pdir).st_uid != uid:
            continue
        _comm = open(f"{_pdir}/comm", encoding="utf-8", errors="ignore").read().strip()
        if _comm == "mosh-server":
            os.kill(_spid, 15)
            _reaped_mosh.append(_spid)
    except OSError:
        pass
if _reaped_mosh:
    _dl = time.monotonic() + 0.10
    while time.monotonic() < _dl:
        if not any(os.path.exists(f"/proc/{_p}") for _p in _reaped_mosh):
            break
        time.sleep(0.02)
    for _spid in _reaped_mosh:
        _pdir = f"/proc/{_spid}"
        try:
            if os.stat(_pdir).st_uid != uid:
                continue
            _comm = open(f"{_pdir}/comm", encoding="utf-8", errors="ignore").read().strip()
            if _comm == "mosh-server":
                os.kill(_spid, 9)
        except OSError:
            pass

# Collect IDE lockfile ports (~/.claude/ide/<port>.lock)
ide_ports = set()
for lf in glob.glob(os.path.expanduser("~/.claude/ide/*.lock")):
    base = os.path.basename(lf)[:-5]
    if base.isdigit():
        ide_ports.add(int(base))

# Map listening socket inodes -> (comm, exe, cmdline), process tree & count claude processes in one /proc pass
inode_owners = {}
claude_procs = 0
claude_pids = set()
children_by_ppid = {}
try:
    for entry in os.listdir("/proc"):
        if not entry.isdigit():
            continue
        pdir = f"/proc/{entry}"
        try:
            st = os.stat(pdir)
            if st.st_uid != uid:
                continue
            pid_i = int(entry)
            comm = open(f"{pdir}/comm", encoding="utf-8", errors="ignore").read().strip()
            try:
                stat_txt = open(f"{pdir}/stat", encoding="utf-8", errors="ignore").read()
                rp = stat_txt.rfind(")")
                if rp != -1:
                    ppid_i = int(stat_txt[rp + 2:].split()[1])
                    children_by_ppid.setdefault(ppid_i, []).append(pid_i)
            except (OSError, ValueError, IndexError):
                pass
            try:
                exe = os.readlink(f"{pdir}/exe")
            except OSError:
                exe = ""
            if comm in ("claude", "claude-real") or "/usr/local/lib/frontier/" in exe:
                claude_procs += 1
                claude_pids.add(pid_i)
            try:
                cmdline = open(f"{pdir}/cmdline", "rb").read().replace(b"\x00", b" ").decode("utf-8", "ignore")
            except OSError:
                cmdline = ""
            is_int_proc = (
                comm.lower() in INTERNAL_COMMS
                or "/.vscode-server/" in exe or "/.cursor-server/" in exe
                or "/opt/frontier/" in exe or "/usr/local/lib/frontier/" in exe
                or "/.vscode-server/" in cmdline or "/.cursor-server/" in cmdline
                or "/usr/local/lib/frontier/" in cmdline or "frontier-auth-probe" in cmdline
                or "--remote-debugging-port" in cmdline
            )
            fd_dir = f"{pdir}/fd"
            try:
                for fd_name in os.listdir(fd_dir):
                    try:
                        link = os.readlink(f"{fd_dir}/{fd_name}")
                    except OSError:
                        continue
                    if link.startswith("socket:[") and link.endswith("]"):
                        inode = link[8:-1]
                        prev = inode_owners.get(inode)
                        if prev is None or (is_int_proc and not prev[3]):
                            inode_owners[inode] = (comm, exe, cmdline, is_int_proc)
            except OSError:
                pass
        except OSError:
            continue
except OSError:
    pass

def is_internal_owner(port, inode):
    if port in ide_ports:
        return True
    info = inode_owners.get(inode)
    if not info:
        # Fail closed when socket inode cannot be attributed (e.g. PR_SET_DUMPABLE=0 or fd race)
        return True
    comm, exe, cmdline, is_int_proc = info
    if is_int_proc:
        return True
    cl = comm.lower()
    if cl in INTERNAL_COMMS:
        return True
    if "/.vscode-server/" in exe or "/.cursor-server/" in exe or "/opt/frontier/" in exe or "/usr/local/lib/frontier/" in exe:
        return True
    if "/.vscode-server/" in cmdline or "/.cursor-server/" in cmdline or "/usr/local/lib/frontier/" in cmdline or "frontier-auth-probe" in cmdline:
        return True
    if "--remote-debugging-port" in cmdline:
        return True
    return False

port_owners = {}

def scan_proc(path, allowed_hex):
    try:
        with open(path, 'r') as f:
            next(f, None)
            for line in f:
                parts = line.split()
                if len(parts) < 10:
                    continue
                try:
                    local_addr, state, sock_uid, inode = parts[1], parts[3], int(parts[7]), parts[9]
                    if state != '0A' or sock_uid != uid:
                        continue
                    ip_hex, port_hex = local_addr.split(':')
                    port = int(port_hex, 16)
                    if ip_hex.upper() in allowed_hex and 1024 <= port <= 65535:
                        if is_internal_owner(port, inode):
                            continue
                        info = inode_owners.get(inode)
                        owner = info[0] if info else ""
                        if port not in port_owners or not port_owners[port]:
                            port_owners[port] = owner
                except (ValueError, IndexError):
                    continue
    except OSError:
        pass

scan_proc('/proc/net/tcp', ('0100007F', '00000000'))
bindv6only = "1"
try:
    bindv6only = open('/proc/sys/net/ipv6/bindv6only').read().strip()
except OSError:
    bindv6only = "0"
if bindv6only == "0":
    scan_proc('/proc/net/tcp6', (
        '00000000000000000000000000000000',
        '0000000000000000FFFF00000100007F',
    ))
else:
    scan_proc('/proc/net/tcp6', ('0000000000000000FFFF00000100007F',))

hyg_ok = False
hyg_line = "preflight.ok missing"
hyg_age = -1
pf = "/run/cc-hygiene/preflight.ok"
if os.path.isfile(pf):
    try:
        st = os.stat(pf)
        hyg_age = int(time.time() - st.st_mtime)
        hyg_line = open(pf, encoding="utf-8").read().strip()
        hyg_ok = (st.st_uid == 0 and hyg_line.startswith("OK:") and 0 <= hyg_age < 600)
    except OSError:
        pass

def has_claude_descendant(root_pid):
    if root_pid <= 0:
        return False
    stack = [root_pid]
    seen = set()
    while stack:
        cur = stack.pop()
        if cur in seen:
            continue
        seen.add(cur)
        if cur in claude_pids:
            return True
        stack.extend(children_by_ppid.get(cur, ()))
    return False

tmux_sessions = []
tmux_details = []
tmux_clients = 0
try:
    rp = subprocess.run(
        ["tmux", "list-panes", "-a", "-F", "#{session_name}\t#{session_attached}\t#{window_active}\t#{pane_active}\t#{pane_current_path}\t#{pane_current_command}\t#{pane_pid}"],
        capture_output=True, text=True, timeout=2,
    )
    if rp.returncode == 0 and rp.stdout.strip():
        by_sess = {}
        order = []
        for line in rp.stdout.splitlines():
            if not line.strip():
                continue
            cols = line.split("\t")
            sname = cols[0].strip()
            if not sname:
                continue
            att = int(cols[1]) if len(cols) > 1 and cols[1].isdigit() else 0
            w_act = cols[2].strip() == "1" if len(cols) > 2 else False
            p_act = cols[3].strip() == "1" if len(cols) > 3 else False
            cwd = cols[4].strip() if len(cols) > 4 else ""
            cmd = cols[5].strip() if len(cols) > 5 else ""
            pane_pid = int(cols[6]) if len(cols) > 6 and cols[6].isdigit() else 0
            pane_has_claude = (cmd in ("claude", "claude-real")) or has_claude_descendant(pane_pid)
            if sname not in by_sess:
                order.append(sname)
                by_sess[sname] = {
                    "name": sname,
                    "attached": att,
                    "cwd": cwd,
                    "command": cmd,
                    "hasClaude": pane_has_claude,
                    "_prio": (2 if (w_act and p_act) else (1 if w_act else 0)),
                    "_claudePrio": (2 if (pane_has_claude and w_act and p_act) else (1 if pane_has_claude else 0)),
                }
            else:
                cur = by_sess[sname]
                cur["attached"] = max(cur["attached"], att)
                c_prio = 2 if (pane_has_claude and w_act and p_act) else (1 if pane_has_claude else 0)
                a_prio = 2 if (w_act and p_act) else (1 if w_act else 0)
                if pane_has_claude:
                    cur["hasClaude"] = True
                    if c_prio > cur["_claudePrio"]:
                        cur["_claudePrio"] = c_prio
                        cur["cwd"] = cwd
                        cur["command"] = cmd
                elif cur["_claudePrio"] == 0 and a_prio > cur["_prio"]:
                    cur["_prio"] = a_prio
                    cur["cwd"] = cwd
                    cur["command"] = cmd
        for sname in order:
            tmux_sessions.append(sname)
            d = by_sess[sname]
            tmux_details.append({"name": d["name"], "attached": d["attached"], "cwd": d["cwd"], "command": d["command"], "hasClaude": d["hasClaude"]})
    else:
        r = subprocess.run(
            ["tmux", "list-sessions", "-F", "#{session_name}\t#{session_attached}\t#{pane_current_path}\t#{pane_current_command}\t#{pane_pid}"],
            capture_output=True, text=True, timeout=2,
        )
        if r.returncode == 0:
            for line in r.stdout.splitlines():
                if not line.strip():
                    continue
                cols = line.split("\t")
                sname = cols[0].strip()
                if not sname:
                    continue
                tmux_sessions.append(sname)
                att = int(cols[1]) if len(cols) > 1 and cols[1].isdigit() else 0
                cwd = cols[2].strip() if len(cols) > 2 else ""
                cmd = cols[3].strip() if len(cols) > 3 else ""
                pane_pid = int(cols[4]) if len(cols) > 4 and cols[4].isdigit() else 0
                has_claude = (cmd in ("claude", "claude-real")) or has_claude_descendant(pane_pid)
                tmux_details.append({"name": sname, "attached": att, "cwd": cwd, "command": cmd, "hasClaude": has_claude})
    rc = subprocess.run(["tmux", "list-clients", "-F", "#{client_tty}"], capture_output=True, text=True, timeout=2)
    if rc.returncode == 0:
        tmux_clients = len([c for c in rc.stdout.splitlines() if c.strip()])
except Exception:
    pass

arch_state, tg_state = "unknown", "unknown"
try:
    ru = subprocess.run(
        ["systemctl", "is-active", "sapfir-architect.service", "sapfir-tg-proxy.service"],
        capture_output=True, text=True, timeout=2,
    )
    ulines = [ln.strip() for ln in ru.stdout.splitlines() if ln.strip()]
    if len(ulines) >= 1:
        arch_state = ulines[0]
    if len(ulines) >= 2:
        tg_state = ulines[1]
except Exception:
    pass

usage = shutil.disk_usage("/")
load1 = os.getloadavg()[0] if hasattr(os, "getloadavg") else 0.0

cred_path = "/home/claude/.claude/.credentials.json"
claude_logged_in = False
try:
    claude_logged_in = os.path.isfile(cred_path) and os.path.getsize(cred_path) > 10
except OSError:
    claude_logged_in = False

bridge_sock_present = False
bsock_path = f"/run/user/{uid}/mac-bridge.sock"
if os.path.exists(bsock_path):
    try:
        import socket as _sk
        with _sk.socket(_sk.AF_UNIX, _sk.SOCK_STREAM) as _s:
            _s.settimeout(2.5)
            _s.connect(bsock_path)
            _s.sendall(b'{"action":"ping"}\n')
            _s.shutdown(_sk.SHUT_WR)
            _resp = _s.recv(512)
            bridge_sock_present = b'"ok": true' in _resp or b'"ok":true' in _resp
    except OSError:
        bridge_sock_present = False

print(json.dumps({
    "ports": sorted(port_owners.keys()),
    "portOwners": {str(k): v for k, v in sorted(port_owners.items()) if v},
    "bridgeSockPresent": bridge_sock_present,
    "hygieneOk": hyg_ok,
    "hygieneLine": hyg_line,
    "hygieneAgeSec": hyg_age,
    "tmuxSessions": tmux_sessions,
    "tmuxSessionDetails": tmux_details,
    "tmuxClientsCount": tmux_clients,
    "claudeProcesses": claude_procs,
    "claudeLoggedIn": claude_logged_in,
    "architectState": arch_state,
    "tgProxyState": tg_state,
    "diskFreeGb": round(usage.free / (1024 ** 3), 1),
    "load1": round(load1, 2),
}))
""".strip()


def filter_proc_ports_with_owners(
    tcp_text: str,
    tcp6_text: str,
    uid: int,
    inode_owners: dict[str, tuple[str, str, str] | list[tuple[str, str, str]]],
    ide_ports: set[int] | None = None,
) -> dict[int, str]:
    """Pure-Python testable port-attribution filter excluding internal Claude/IDE/daemon listeners."""
    blocked_ide = ide_ports or set()

    def _entry_is_internal(comm: str, exe: str, cmdline: str) -> bool:
        if comm.lower() in INTERNAL_PORT_COMMS:
            return True
        if "/.vscode-server/" in exe or "/.cursor-server/" in exe or "/opt/frontier/" in exe or "/usr/local/lib/frontier/" in exe:
            return True
        if "/.vscode-server/" in cmdline or "/.cursor-server/" in cmdline or "/usr/local/lib/frontier/" in cmdline or "frontier-auth-probe" in cmdline:
            return True
        if "--remote-debugging-port" in cmdline:
            return True
        return False

    def _is_internal(port: int, inode: str) -> tuple[bool, str]:
        if port in blocked_ide:
            return True, ""
        raw = inode_owners.get(inode)
        if not raw:
            # Fail closed on unattributed sockets (e.g. PR_SET_DUMPABLE=0 or fd read race)
            return True, ""
        entries = raw if isinstance(raw, list) else [raw]
        first_comm = ""
        for comm, exe, cmdline in entries:
            if not first_comm and comm:
                first_comm = comm
            if _entry_is_internal(comm, exe, cmdline):
                return True, comm
        return False, first_comm

    out: dict[int, str] = {}
    for text, allowed_hex in ((tcp_text, IPV4_BIND_HEX), (tcp6_text, IPV6_DUAL_BIND_HEX)):
        for line in text.splitlines()[1:]:
            parts = line.split()
            if len(parts) < 10:
                continue
            try:
                local_addr, state, sock_uid, inode = parts[1], parts[3], int(parts[7]), parts[9]
                if state != "0A" or sock_uid != uid:
                    continue
                ip_hex, port_hex = local_addr.split(":")
                port = int(port_hex, 16)
                if ip_hex.upper() in allowed_hex and 1024 <= port <= 65535:
                    internal, owner = _is_internal(port, inode)
                    if internal:
                        continue
                    out[port] = owner
            except (ValueError, IndexError):
                continue
    return out


def parse_proc_net_ports(tcp_text: str, tcp6_text: str, uid: int) -> tuple[set[int], set[int]]:
    """Extract listening IPv4 ports and dual-stack IPv6 candidate ports owned by `uid`."""
    def _scan(text: str, allowed_hex: tuple[str, ...]) -> set[int]:
        out: set[int] = set()
        for line in text.splitlines()[1:]:
            parts = line.split()
            if len(parts) < 8:
                continue
            try:
                local_addr, state, sock_uid = parts[1], parts[3], int(parts[7])
                if state != "0A" or sock_uid != uid:
                    continue
                ip_hex, port_hex = local_addr.split(":")
                port = int(port_hex, 16)
                if ip_hex.upper() in allowed_hex and 1024 <= port <= 65535:
                    out.add(port)
            except (ValueError, IndexError):
                continue
        return out

    return _scan(tcp_text, IPV4_BIND_HEX), _scan(tcp6_text, IPV6_DUAL_BIND_HEX)


def load_target_env(env_path: Path | None = None) -> dict[str, str]:
    path = env_path or TARGET_ENV_FILE
    env: dict[str, str] = {}
    if path.is_file():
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
                env[k.strip()] = val
    return env


def load_protected_ports(target_env: dict[str, str] | None = None) -> set[int]:
    ports = set(DEFAULT_PROTECTED_PORTS)
    env = target_env if target_env is not None else load_target_env()
    for raw in (env.get("FRONTIER_PROTECTED_PORTS", ""), os.environ.get("CC_PROTECTED_PORTS", ""), os.environ.get("FRONTIER_PROTECTED_PORTS", "")):
        for tok in re.split(r"[,\s]+", raw):
            if tok.isdigit():
                ports.add(int(tok))
    return ports


def is_local_port_bound(port: int) -> bool:
    """Detect whether ANY local IPv4/IPv6 listener (including 0.0.0.0 / ::) occupies <port>."""
    for family, host in (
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
            s.bind((host, port))
        except OSError as exc:
            if family == socket.AF_INET6 and exc.errno in (
                errno.EAFNOSUPPORT,
                errno.EADDRNOTAVAIL,
                getattr(errno, "EPROTONOSUPPORT", -1),
            ):
                continue
            if exc.errno in (errno.EADDRINUSE, errno.EACCES):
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


def is_loopback_listening(port: int) -> bool:
    s = None
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(0.25)
        return s.connect_ex(("127.0.0.1", port)) == 0
    except OSError:
        return False
    finally:
        if s is not None:
            try:
                s.close()
            except OSError:
                pass


def resolve_shell_helper() -> Path | None:
    for cand in (
        FRONTIER_DIR / "bin" / "frontier-shell",
        Path(__file__).resolve().parent / "frontier-shell",
        Path.home() / ".local" / "bin" / "frontier-shell",
    ):
        if cand.is_file() and os.access(cand, os.X_OK):
            return cand
    return None


def filter_allowed_ports(raw_ports: list[int], protected: set[int] | None = None) -> set[int]:
    blocked = protected if protected is not None else load_protected_ports()
    return {int(p) for p in raw_ports if isinstance(p, int) and 1024 <= p <= 65535 and p not in blocked}


_CONSEC_PROBE_TIMEOUTS = 0


def _resolve_control_path() -> Path | None:
    try:
        out = subprocess.check_output(
            ["ssh", "-G", SSH_ALIAS],
            text=True,
            stderr=subprocess.DEVNULL,
            timeout=2.0,
        )
        for ln in out.splitlines():
            parts = ln.split(None, 1)
            if len(parts) == 2 and parts[0].lower() == "controlpath":
                raw = parts[1].strip()
                if raw and raw.lower() != "none":
                    return Path(os.path.expanduser(raw))
    except Exception:
        pass
    return None


def _evict_dead_control_master() -> None:
    """Clear zombie SSH ControlMaster socket for SSH_ALIAS with flock + 3s freshness guard."""
    import fcntl

    FRONTIER_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
    lock_path = FRONTIER_DIR / "reconnect.lock"
    fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR, 0o600)
    try:
        os.fchmod(fd, 0o600)
    except OSError:
        pass
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        cm = _resolve_control_path()
        if cm is not None and cm.exists():
            try:
                if (time.time() - cm.stat().st_mtime) < 3.0:
                    return
            except OSError:
                pass
        try:
            subprocess.run(
                ["ssh", "-O", "exit", SSH_ALIAS],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=2.0,
            )
        except Exception:
            pass
        try:
            chk = subprocess.run(
                ["ssh", "-O", "check", SSH_ALIAS],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=1.5,
            )
            if chk.returncode == 0:
                return
        except Exception:
            pass
        if cm is not None:
            try:
                if cm.exists() or cm.is_symlink():
                    cm.unlink()
            except OSError:
                pass
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        except OSError:
            pass
        os.close(fd)


def _collect_dead_mosh_tombstones() -> list[tuple[Path, str]]:
    """Return (tombstone_path, mosh_spid) for .mosh tombstones whose local terminal client PID is dead."""
    cdir = FRONTIER_DIR / "clients"
    if not cdir.is_dir():
        return []
    dead: list[tuple[Path, str]] = []
    try:
        for p in cdir.glob("*.mosh"):
            stem = p.stem
            if not stem.isdigit():
                continue
            local_pid = int(stem)
            if local_pid <= 1:
                continue
            alive = True
            try:
                os.kill(local_pid, 0)
            except ProcessLookupError:
                alive = False
            except PermissionError:
                alive = True
            except OSError:
                alive = True
            if alive:
                continue
            try:
                spid = p.read_text(encoding="utf-8", errors="ignore").strip()
            except OSError:
                continue
            if spid.isdigit() and int(spid) > 1:
                dead.append((p, spid))
            else:
                try:
                    p.unlink()
                except OSError:
                    pass
    except OSError:
        pass
    return dead


def run_remote_probe() -> tuple[bool, int | None, dict]:
    global _CONSEC_PROBE_TIMEOUTS
    tombstones = _collect_dead_mosh_tombstones()[:32]
    remote_cmd = "python3 -"
    if tombstones:
        spids = sorted({sp for _, sp in tombstones})
        remote_cmd = "python3 - " + " ".join(spids)
    t0 = time.perf_counter()
    try:
        r = subprocess.run(
            ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", SSH_ALIAS, remote_cmd],
            input=REMOTE_PROBE_PY,
            capture_output=True,
            text=True,
            timeout=14,
        )
        rtt_ms = int((time.perf_counter() - t0) * 1000)
        if r.returncode != 0 or not r.stdout.strip():
            if r.returncode == 255:
                _CONSEC_PROBE_TIMEOUTS = 0
                _evict_dead_control_master()
            return False, None, {}
        _CONSEC_PROBE_TIMEOUTS = 0
        for tp, _ in tombstones:
            try:
                tp.unlink()
            except OSError:
                pass
        return True, rtt_ms, json.loads(r.stdout.strip())
    except subprocess.TimeoutExpired:
        _CONSEC_PROBE_TIMEOUTS += 1
        if _CONSEC_PROBE_TIMEOUTS >= 2:
            _CONSEC_PROBE_TIMEOUTS = 0
            _evict_dead_control_master()
        return False, None, {}
    except Exception:
        return False, None, {}


def parse_mutagen_status(output: str) -> str:
    statuses: list[str] = []
    conflicts = 0
    in_frontier = False
    for line in output.splitlines():
        s = line.strip()
        if s.startswith("---"):
            in_frontier = False
        elif s.startswith("Name:"):
            in_frontier = s.split(":", 1)[1].strip().startswith("frontier-")
        elif in_frontier and s.startswith("Status:"):
            statuses.append(s.split(":", 1)[1].strip())
        elif in_frontier and s.startswith("Conflicts:"):
            conflicts += 1
    if not statuses:
        return "Stopped"
    if len(statuses) == 1:
        base = statuses[0]
    else:
        degraded = [st for st in statuses if not st.lower().startswith("watching")]
        if degraded:
            base = f"{len(statuses)} projects ({degraded[0]})"
        else:
            base = f"{len(statuses)} synced ({statuses[0]})"
    if conflicts > 0:
        return f"{base} [CONFLICT]"
    return base


def local_mutagen_status() -> str:
    mut_dir = Path(os.environ.get("MUTAGEN_DATA_DIRECTORY") or (Path.home() / ".mutagen"))
    if not (mut_dir / "daemon" / "daemon.sock").exists():
        return "Stopped"
    try:
        r = subprocess.run(["mutagen", "sync", "list"], capture_output=True, text=True, timeout=3)
        return parse_mutagen_status(r.stdout)
    except Exception:
        return "Stopped"


def parse_tmux_panes_output(raw: str, has_claude_fn) -> tuple[list[str], list[dict]]:
    """Aggregate `tmux list-panes -a` lines into per-session summaries preserving multi-pane hasClaude."""
    by_sess: dict[str, dict] = {}
    order: list[str] = []
    for line in raw.splitlines():
        if not line.strip():
            continue
        cols = line.split("\t")
        sname = cols[0].strip()
        if not sname:
            continue
        att = int(cols[1]) if len(cols) > 1 and cols[1].isdigit() else 0
        w_act = cols[2].strip() == "1" if len(cols) > 2 else False
        p_act = cols[3].strip() == "1" if len(cols) > 3 else False
        cwd = cols[4].strip() if len(cols) > 4 else ""
        cmd = cols[5].strip() if len(cols) > 5 else ""
        pane_pid = int(cols[6]) if len(cols) > 6 and cols[6].isdigit() else 0
        pane_has_claude = (cmd in ("claude", "claude-real")) or bool(has_claude_fn(pane_pid))
        if sname not in by_sess:
            order.append(sname)
            by_sess[sname] = {
                "name": sname,
                "attached": att,
                "cwd": cwd,
                "command": cmd,
                "hasClaude": pane_has_claude,
                "_prio": (2 if (w_act and p_act) else (1 if w_act else 0)),
                "_claudePrio": (2 if (pane_has_claude and w_act and p_act) else (1 if pane_has_claude else 0)),
            }
        else:
            cur = by_sess[sname]
            cur["attached"] = max(cur["attached"], att)
            c_prio = 2 if (pane_has_claude and w_act and p_act) else (1 if pane_has_claude else 0)
            a_prio = 2 if (w_act and p_act) else (1 if w_act else 0)
            if pane_has_claude:
                cur["hasClaude"] = True
                if c_prio > cur["_claudePrio"]:
                    cur["_claudePrio"] = c_prio
                    cur["cwd"] = cwd
                    cur["command"] = cmd
            elif cur["_claudePrio"] == 0 and a_prio > cur["_prio"]:
                cur["_prio"] = a_prio
                cur["cwd"] = cwd
                cur["command"] = cmd
    details = [
        {
            "name": by_sess[s]["name"],
            "attached": by_sess[s]["attached"],
            "cwd": by_sess[s]["cwd"],
            "command": by_sess[s]["command"],
            "hasClaude": by_sess[s]["hasClaude"],
        }
        for s in order
    ]
    return order, details


def _detect_darwin_vpn_utun() -> str | None:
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
    for line in out.splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[0] == "0/1":
            if len(parts) >= 4 and re.fullmatch(r"utun\d+", parts[3]):
                return parts[3]
            for tok in parts[1:5]:
                if re.fullmatch(r"utun\d+", tok):
                    return tok
    return None


def measure_network_rtt_ms(target_ip: str) -> int | None:
    """Measure real network ICMP RTT along the active VPN utun (when split-VPN is active) or default path."""
    if not target_ip or not re.fullmatch(r"\d+\.\d+\.\d+\.\d+", target_ip):
        return None
    cmds: list[list[str]] = []
    if sys.platform == "darwin":
        utun = _detect_darwin_vpn_utun()
        if utun:
            cmds.append(["/sbin/ping", "-c", "1", "-t", "2", "-b", utun, target_ip])
        cmds.append(["/sbin/ping", "-c", "1", "-t", "2", target_ip])
    else:
        cmds.append(["ping", "-4", "-c", "1", "-W", "2", target_ip])
    for ping_cmd in cmds:
        try:
            r = subprocess.run(ping_cmd, capture_output=True, text=True, timeout=2.5)
            if r.returncode == 0:
                m = re.search(r"time[=<]\s*([0-9]+(?:\.[0-9]+)?)\s*ms", r.stdout)
                if m:
                    return max(1, int(round(float(m.group(1)))))
        except Exception:
            continue
    return None


def local_claude_channels() -> tuple[bool, bool]:
    """Return (desktop_app_running, browser_ext_running) on the local client."""
    app_running = False
    ext_running = False
    try:
        r = subprocess.run(["ps", "-axo", "args="], capture_output=True, text=True, timeout=2)
        if r.returncode == 0:
            for line in r.stdout.splitlines():
                s = line.lstrip()
                if s.startswith(("ssh ", "/usr/bin/ssh ")):
                    continue
                if "/Applications/Claude.app/Contents/MacOS/Claude" in s:
                    app_running = True
                if (
                    "Claude.app/Contents/Helpers/chrome-native-host" in s
                    or ".claude/chrome/chrome-native-host" in s
                ):
                    ext_running = True
    except Exception:
        pass
    return app_running, ext_running


def local_claude_process_running() -> bool:
    return local_claude_channels()[0]


def local_cua_state(target_env: dict[str, str]) -> tuple[bool, bool, bool]:
    installed = any(
        os.path.isfile(p) and os.access(p, os.X_OK)
        for p in (
            str(Path.home() / ".local" / "bin" / "cua-driver"),
            "/opt/homebrew/bin/cua-driver",
            "/usr/local/bin/cua-driver",
            "/Applications/CuaDriver.app/Contents/MacOS/cua-driver",
        )
    ) or bool(shutil.which("cua-driver"))
    raw_en = target_env.get("FRONTIER_CUA_ENABLED", "1").strip().lower()
    enabled = raw_en not in ("0", "false", "off", "no")
    sock_live = False
    if CUA_SOCK_FILE.exists():
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
                s.settimeout(0.25)
                s.connect(str(CUA_SOCK_FILE))
                s.sendall(b'{"jsonrpc":"2.0","id":0,"method":"frontier/status"}\n')
                _ = s.recv(1024)
                sock_live = True
        except OSError:
            sock_live = False
    return installed, enabled, sock_live


def local_quarantine_active(home_dir: Path | None = None, platform_name: str | None = None) -> bool:
    """Direct-probe known browser NativeMessagingHosts and URL handler without walking TCC roots."""
    base = home_dir or Path.home()
    plat = platform_name or sys.platform
    manifest_names = (
        "com.anthropic.claude_browser_extension.json",
        "com.anthropic.claude_code_browser_extension.json",
    )
    if plat == "darwin":
        known_dirs = [
            base / "Library/Application Support/Google/Chrome/NativeMessagingHosts",
            base / "Library/Application Support/Google/Chrome Canary/NativeMessagingHosts",
            base / "Library/Application Support/Google/Chrome Beta/NativeMessagingHosts",
            base / "Library/Application Support/Google/Chrome Dev/NativeMessagingHosts",
            base / "Library/Application Support/Google/Chrome for Testing/NativeMessagingHosts",
            base / "Library/Application Support/Chromium/NativeMessagingHosts",
            base / "Library/Application Support/BraveSoftware/Brave-Browser/NativeMessagingHosts",
            base / "Library/Application Support/Arc/User Data/NativeMessagingHosts",
            base / "Library/Application Support/Microsoft Edge/NativeMessagingHosts",
            base / "Library/Application Support/Vivaldi/NativeMessagingHosts",
            base / "Library/Application Support/com.operasoftware.Opera/NativeMessagingHosts",
            base / "Library/Application Support/Yandex/YandexBrowser/NativeMessagingHosts",
            base / "Library/Application Support/Mozilla/NativeMessagingHosts",
        ]
        try:
            if (base / "Applications" / "Claude Code URL Handler.app").exists():
                return False
        except OSError:
            pass
    else:
        known_dirs = [
            base / ".config/google-chrome/NativeMessagingHosts",
            base / ".config/google-chrome-beta/NativeMessagingHosts",
            base / ".config/google-chrome-unstable/NativeMessagingHosts",
            base / ".config/chromium/NativeMessagingHosts",
            base / ".config/BraveSoftware/Brave-Browser/NativeMessagingHosts",
            base / ".config/microsoft-edge/NativeMessagingHosts",
            base / ".config/vivaldi/NativeMessagingHosts",
            base / ".config/opera/NativeMessagingHosts",
            base / ".mozilla/native-messaging-hosts",
        ]

    for kd in known_dirs:
        for fn in manifest_names:
            try:
                if (kd / fn).is_file():
                    return False
            except OSError:
                pass
        try:
            if kd.is_dir():
                for entry in os.listdir(kd):
                    if entry.startswith("com.anthropic.claude") and entry.endswith(".json"):
                        return False
        except OSError:
            pass
    return True


def atomic_write_json(path: Path, obj: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=str(path.parent), prefix=f".{path.name}.", suffix=".tmp")
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(json.dumps(obj, ensure_ascii=False, indent=2) + "\n")
        os.replace(tmp_name, path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def load_initial_forwarded() -> set[int]:
    if PORTS_STATE_FILE.is_file():
        try:
            d = json.loads(PORTS_STATE_FILE.read_text(encoding="utf-8"))
            return {
                int(p)
                for p in (d.get("ports") or [])
                if isinstance(p, int) and 1024 <= p <= 65535 and is_loopback_listening(p)
            }
        except Exception:
            pass
    return set()


def _safe_int_port(raw: str | None, default: int) -> int:
    if not raw:
        return default
    try:
        v = int(raw.strip())
        return v if 1024 <= v <= 65535 else default
    except ValueError:
        return default


def _restart_service_bg(darwin_label: str, linux_unit: str) -> None:
    def _run() -> None:
        try:
            if sys.platform == "darwin":
                subprocess.run(
                    ["/bin/launchctl", "kickstart", "-k", f"gui/{os.getuid()}/{darwin_label}"],
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=5,
                )
            elif shutil.which("systemctl"):
                subprocess.run(
                    ["systemctl", "--user", "restart", linux_unit],
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=5,
                )
        except Exception:
            pass

    threading.Thread(target=_run, daemon=True).start()


def main() -> None:
    forwarded: set[int] = load_initial_forwarded()
    once = "--once" in sys.argv
    local_tick = 0
    mut_status = "Checking..."
    q_active = False
    claude_app_running = False
    claude_ext_running = False
    claude_local_running = False
    net_rtt_ms: int | None = None
    cua_installed = False
    cua_enabled = True
    cua_live = False
    consecutive_failures = 0
    consec_bridge_failures = 0
    consec_local_socks_failures = 0
    last_heal_ts = -1e9
    last_vps_link_kick_ts = -1e9
    last_mac_bridge_kick_ts = -1e9

    while True:
        tenv = load_target_env()
        target_ip = tenv.get("CC_EXPECTED_IPV4", "")
        target_loc = tenv.get("CC_EXPECTED_CF_LOC", "VPS")
        protected = load_protected_ports(tenv)
        socks_port = _safe_int_port(tenv.get("CC_AUTH_SOCKS_PORT") or os.environ.get("CC_AUTH_SOCKS_PORT"), 10880)
        upstream_socks_port = _safe_int_port(
            tenv.get("CC_UPSTREAM_SOCKS_PORT") or os.environ.get("CC_UPSTREAM_SOCKS_PORT"),
            socks_port + 1,
        )

        online, rtt_ms, data = run_remote_probe()
        if online:
            consecutive_failures = 0
            now_mono = time.monotonic()
            bridge_ok = bool(data.get("bridgeSockPresent", True))
            upstream_ok = is_loopback_listening(upstream_socks_port)
            if is_loopback_listening(socks_port):
                consec_local_socks_failures = 0
            else:
                consec_local_socks_failures += 1
            if not once and consec_local_socks_failures >= 2 and (now_mono - last_mac_bridge_kick_ts) >= 25.0:
                consec_local_socks_failures = 0
                last_mac_bridge_kick_ts = now_mono
                _restart_service_bg("com.frontier.mac-bridge", "frontier-mac-bridge.service")
            if bridge_ok and upstream_ok:
                consec_bridge_failures = 0
            else:
                consec_bridge_failures += 1
            if not once and consec_bridge_failures >= 2 and (now_mono - last_vps_link_kick_ts) >= 25.0:
                consec_bridge_failures = 0
                last_vps_link_kick_ts = now_mono
                _restart_service_bg("com.frontier.vps-link", "frontier-vps-link.service")
        else:
            consecutive_failures += 1
            consec_bridge_failures = 0
            consec_local_socks_failures = 0
            now_mono = time.monotonic()
            # Serialized, non-forced heal (never spams raw TCP [preauth] probes to sshd or kills healthy vps-link)
            if not once and consecutive_failures >= 2 and target_ip and (now_mono - last_heal_ts) >= 20.0:
                last_heal_ts = now_mono
                shell_bin = resolve_shell_helper()
                if shell_bin is not None:
                    try:
                        subprocess.run(
                            [str(shell_bin), "--reconnect", "--no-restart-watcher"],
                            stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL,
                            timeout=18,
                        )
                    except (subprocess.TimeoutExpired, OSError):
                        pass
                online, rtt_ms, data = run_remote_probe()
                if online:
                    consecutive_failures = 0
        vps_ports = filter_allowed_ports(data.get("ports", []), protected) if online else set()
        raw_owners = data.get("portOwners") if online and isinstance(data.get("portOwners"), dict) else {}

        # Evict phantom forwards (e.g., ControlMaster restarted or Mac rebooted) before diffing
        for p in list(forwarded):
            if not is_loopback_listening(p):
                forwarded.discard(p)

        for p in list(forwarded - vps_ports):
            try:
                subprocess.run(
                    ["ssh", "-O", "cancel", "-L", f"127.0.0.1:{p}:127.0.0.1:{p}", SSH_ALIAS],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=4,
                )
            except (subprocess.TimeoutExpired, OSError):
                pass
            forwarded.discard(p)

        for p in sorted(vps_ports - forwarded):
            if is_local_port_bound(p):
                continue
            try:
                r = subprocess.run(
                    ["ssh", "-O", "forward", "-L", f"127.0.0.1:{p}:127.0.0.1:{p}", SSH_ALIAS],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=5,
                )
                if r.returncode == 0:
                    forwarded.add(p)
            except (subprocess.TimeoutExpired, OSError):
                pass

        if once or local_tick % 5 == 0:
            mut_status = local_mutagen_status()
            claude_app_running, claude_ext_running = local_claude_channels()
            claude_local_running = claude_app_running
            q_active = local_quarantine_active()
            cua_installed, cua_enabled, cua_live = local_cua_state(tenv)
            if online and target_ip:
                ping_ms = measure_network_rtt_ms(target_ip)
                if ping_ms is not None:
                    net_rtt_ms = ping_ms
            elif not online:
                net_rtt_ms = None
            err_log = FRONTIER_DIR / "vps-link.err.log"
            try:
                if err_log.is_file() and err_log.stat().st_size > 262_144:
                    with open(err_log, "r+b") as f:
                        f.seek(-16_384, os.SEEK_END)
                        tail = f.read()
                        f.seek(0)
                        f.write(tail)
                        f.truncate(len(tail))
            except OSError:
                pass
        local_tick += 1

        hyg_ok = bool(data.get("hygieneOk", False)) if online else False
        hyg_summary = (
            f"OK ({target_ip or 'VPS'} · {target_loc} · IPv6 OFF)"
            if hyg_ok
            else ("VPS offline" if not online else f"CHECK: {data.get('hygieneLine', 'no cache')[:60]}")
        )
        raw_sessions = data.get("tmuxSessions", []) if online else []
        tmux_sessions = [
            s for s in raw_sessions
            if isinstance(s, str) and re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", s)
        ]
        raw_details = data.get("tmuxSessionDetails", []) if online else []
        tmux_details = []
        for item in raw_details:
            if not isinstance(item, dict):
                continue
            name = str(item.get("name") or "")
            if not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", name):
                continue
            tmux_details.append({
                "name": name,
                "attached": int(item.get("attached") or 0),
                "cwd": str(item.get("cwd") or "")[:240],
                "command": str(item.get("command") or "")[:64],
                "hasClaude": bool(item.get("hasClaude", False)),
            })
        port_owners = {
            str(p): str(raw_owners.get(str(p), ""))[:32]
            for p in sorted(forwarded)
            if raw_owners.get(str(p))
        }
        now_ts = int(time.time())
        reported_rtt = net_rtt_ms if (online and net_rtt_ms is not None) else (rtt_ms if online else None)

        atomic_write_json(PORTS_STATE_FILE, {"ports": sorted(forwarded), "ts": now_ts})
        atomic_write_json(
            RUNTIME_STATUS_FILE,
            {
                "online": online,
                "rttMs": reported_rtt,
                "targetIp": target_ip or "—",
                "targetLoc": target_loc,
                "hygieneOk": hyg_ok,
                "hygieneSummary": hyg_summary,
                "mutagenStatus": mut_status,
                "quarantineActive": q_active,
                "localClaudeRunning": claude_local_running,
                "localClaudeAppRunning": claude_app_running,
                "localBrowserExtRunning": claude_ext_running,
                "cuaInstalled": cua_installed,
                "cuaBridgeEnabled": cua_enabled,
                "cuaBridgeLive": cua_live,
                "mirroredPorts": sorted(forwarded),
                "portOwners": port_owners,
                "vpsAgentsCount": len(tmux_sessions),
                "claudeProcesses": data.get("claudeProcesses") if online else 0,
                "claudeLoggedIn": bool(data.get("claudeLoggedIn", False)) if online else None,
                "tmuxSessions": tmux_sessions,
                "tmuxSessionDetails": tmux_details,
                "tmuxClientsCount": int(data.get("tmuxClientsCount", 0)) if online else 0,
                "architectState": data.get("architectState", "unknown") if online else "offline",
                "tgProxyState": data.get("tgProxyState", "unknown") if online else "offline",
                "diskFreeGb": data.get("diskFreeGb") if online else None,
                "load1": data.get("load1") if online else None,
                "updatedAt": time.strftime("%H:%M:%S"),
                "updatedEpoch": now_ts,
            },
        )

        if once:
            break
        sleep_s = POLL_SEC if online else min(10.0, POLL_SEC + consecutive_failures * 2.0)
        time.sleep(sleep_s)


if __name__ == "__main__":
    main()
