#!/usr/bin/env python3
"""VPS status probe and automatic localhost dev-port forwarder (`cc-port-watcher.py`).

Runs one lightweight SSH probe every 2 seconds over the warm ControlMaster to:
  1) discover real user TCP dev servers listening on IPv4 (127.0.0.1/0.0.0.0) or dual-stack IPv6
     under `claude` on the VPS, attributing each listening socket inode via `/proc/<pid>/fd/*`
     so internal Claude Code sockets (OAuth callback `:39321`, `--ide` lockfile servers,
     `cua-driver`, VS Code/Cursor server, Chromium CDP, `sshd`) are NEVER
     mirrored onto the client or exposed to LAN QR previews;
  2) collect root-verified `/run/cc-hygiene/preflight.ok` state, rich `tmux` session metadata
     (name, attached state, cwd, active command), VPS disk/load, CUA bridge state, and RTT;
  3) atomically write `~/.frontier/runtime-status.json` (`0600`) so `Frontier.app` and
     `frontier status` open immediately without spawning SSH on every click.
"""
from __future__ import annotations

import errno
import json
import os
import re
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
from pathlib import Path

SSH_ALIAS = os.environ.get("CC_SSH_ALIAS") or "frontier-vps"
FRONTIER_DIR = Path.home() / ".frontier"
PORTS_STATE_FILE = FRONTIER_DIR / "mirrored-ports.json"
RUNTIME_STATUS_FILE = FRONTIER_DIR / "runtime-status.json"
VPS_LINK_HEALTH_FILE = FRONTIER_DIR / "vps-link-health.json"
TARGET_ENV_FILE = FRONTIER_DIR / "target.env"
CUA_SOCK_FILE = FRONTIER_DIR / "cua-mcp.sock"
POLL_SEC = float(os.environ.get("CC_PORT_POLL_SEC") or "5.0")

DEFAULT_PROTECTED_PORTS = {9222, 9229, 10880, 10881, 47300, 47301}
_TTY_PREWARM_LOCK = threading.Lock()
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
import glob, json, os, shutil, stat, subprocess, sys, time

uid = os.getuid()
INTERNAL_COMMS = {
    "claude", "claude-real", "cua-driver", "cc-cua-mcp",
    "sshd", "sshd-session", "mutagen-agent",
    "xvfb", "openbox", "dbus-daemon", "at-spi-bus-laun", "at-spi2-registr",
    "chrome", "chromium", "headless_shell", "lightpanda",
}

stream_interval = 0.0
args = list(sys.argv[1:])
reap_args = []
reap_tabs = []
_i = 0
while _i < len(args):
    if args[_i] == "--stream" and _i + 1 < len(args):
        try:
            stream_interval = max(1.0, float(args[_i + 1]))
        except ValueError:
            stream_interval = 5.0
        _i += 2
    elif args[_i] in ("--detach-tab", "--reap-tab") and _i + 1 < len(args):
        _tok = args[_i + 1]
        if 8 <= len(_tok) <= 64 and all(c.isalnum() or c in "_-" for c in _tok):
            reap_tabs.append(_tok)
        _i += 2
    else:
        reap_args.append(args[_i])
        _i += 1

# Detach orphaned relay daemons for closed/crashed client tabs BEFORE scanning tmux
# (flips session_attached 1 -> 0 so reopen reattaches 1:1 without killing 24/7 sessions!)
if reap_tabs and os.path.isfile("/usr/local/bin/cc-session-relay") and os.access("/usr/local/bin/cc-session-relay", os.X_OK):
    for _tok in reap_tabs[:32]:
        try:
            subprocess.run(
                ["/usr/local/bin/cc-session-relay", "--detach-tab", _tok],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=3.0,
            )
        except Exception:
            pass

# Reap any orphaned mosh-server PIDs passed by dead client tombstones before scanning tmux
_reaped_mosh = []
for _arg in reap_args:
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

def collect_snapshot():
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
                    or "/.vscode-server/" in exe or "/.cursor-server/" in exe or "/.windsurf-server/" in exe
                    or "/opt/frontier/" in exe or "/usr/local/lib/frontier/" in exe
                    or "/.vscode-server/" in cmdline or "/.cursor-server/" in cmdline or "/.windsurf-server/" in cmdline
                    or "/usr/local/lib/frontier/" in cmdline or "frontier-auth-probe" in cmdline
                    or "--remote-debugging-port" in cmdline
                    or "--serve-html" in cmdline or "/usr/local/bin/xdg-open" in cmdline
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
        if "/.vscode-server/" in exe or "/.cursor-server/" in exe or "/.windsurf-server/" in exe or "/opt/frontier/" in exe or "/usr/local/lib/frontier/" in exe:
            return True
        if "/.vscode-server/" in cmdline or "/.cursor-server/" in cmdline or "/.windsurf-server/" in cmdline or "/usr/local/lib/frontier/" in cmdline or "frontier-auth-probe" in cmdline:
            return True
        if "--remote-debugging-port" in cmdline or "--serve-html" in cmdline or "/usr/local/bin/xdg-open" in cmdline:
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

    usage = shutil.disk_usage("/")
    load1 = os.getloadavg()[0] if hasattr(os, "getloadavg") else 0.0

    cred_path = "/home/claude/.claude/.credentials.json"
    claude_logged_in = False
    try:
        claude_logged_in = os.path.isfile(cred_path) and os.path.getsize(cred_path) > 10
    except OSError:
        claude_logged_in = False

    claude_email = ""
    if claude_logged_in:
        cj_path = "/home/claude/.claude.json"
        try:
            if os.path.isfile(cj_path) and not os.path.islink(cj_path):
                cj_data = json.load(open(cj_path, encoding="utf-8"))
                oa = cj_data.get("oauthAccount") if isinstance(cj_data, dict) else None
                em = oa.get("emailAddress") if isinstance(oa, dict) else None
                if isinstance(em, str):
                    em = em.strip()
                    if 0 < len(em) <= 120 and all(ord(ch) >= 0x20 and ord(ch) != 0x7F for ch in em):
                        claude_email = em
        except Exception:
            claude_email = ""

    # 0ms local stat check on symlinked reverse sockets (never boomerang across WAN behind Chrome traffic;
    # end-to-end tunnel liveness is tracked in-band by cc-vps-link PING/PONG in vps-link-health.json)
    def _is_live_unix_sock(p):
        try:
            return stat.S_ISSOCK(os.stat(p).st_mode)
        except OSError:
            return False

    bridge_sock_present = _is_live_unix_sock(f"/run/user/{uid}/mac-bridge.sock")
    cua_sock_present = _is_live_unix_sock(f"/run/user/{uid}/cua-mcp.sock")

    server_projects = []
    _home_real = os.path.realpath("/home/claude")
    _proj_seen = set()
    _proj_rows = []
    _proj_root = os.path.join(_home_real, "projects")
    if os.path.isdir(_proj_root):
        try:
            for _en in os.listdir(_proj_root):
                if not _en or _en.startswith(".") or any(ord(c) < 0x20 or ord(c) == 0x7F for c in _en):
                    continue
                _full = os.path.join(_proj_root, _en)
                if os.path.islink(_full) or not os.path.isdir(_full):
                    continue
                _rp = os.path.realpath(_full)
                if not _rp.startswith(_home_real + "/"):
                    continue
                try:
                    _mt = os.path.getmtime(_full)
                except OSError:
                    _mt = 0.0
                if _rp not in _proj_seen:
                    _proj_seen.add(_rp)
                    _proj_rows.append((_mt, _en, _full))
        except OSError:
            pass
    _skip_home = {"projects", "owner-voice", "snap"}
    try:
        for _en in os.listdir(_home_real):
            if not _en or _en.startswith(".") or _en in _skip_home or any(ord(c) < 0x20 or ord(c) == 0x7F for c in _en):
                continue
            _full = os.path.join(_home_real, _en)
            if os.path.islink(_full) or not os.path.isdir(_full):
                continue
            _rp = os.path.realpath(_full)
            if not _rp.startswith(_home_real + "/"):
                continue
            try:
                _has_content = os.path.exists(os.path.join(_full, ".git")) or bool(os.listdir(_full))
                _mt = os.path.getmtime(_full)
            except OSError:
                continue
            if _has_content and _rp not in _proj_seen:
                _proj_seen.add(_rp)
                _proj_rows.append((_mt, _en, _full))
    except OSError:
        pass
    _proj_rows.sort(key=lambda x: (-x[0], x[1].lower()))
    server_projects = [{"name": n[:80], "path": p[:240]} for _, n, p in _proj_rows[:25]]

    return {
        "ports": sorted(port_owners.keys()),
        "portOwners": {str(k): v for k, v in sorted(port_owners.items()) if v},
        "bridgeSockPresent": bridge_sock_present,
        "cuaSockPresent": cua_sock_present,
        "hygieneOk": hyg_ok,
        "hygieneLine": hyg_line,
        "hygieneAgeSec": hyg_age,
        "tmuxSessions": tmux_sessions,
        "tmuxSessionDetails": tmux_details,
        "tmuxClientsCount": tmux_clients,
        "claudeProcesses": claude_procs,
        "claudeLoggedIn": claude_logged_in,
        "claudeEmail": claude_email,
        "serverProjects": server_projects,
        "diskFreeGb": round(usage.free / (1024 ** 3), 1),
        "load1": round(load1, 2),
    }

if stream_interval > 0.0:
    while True:
        try:
            sys.stdout.write(json.dumps(collect_snapshot()) + "\n")
            sys.stdout.flush()
        except BrokenPipeError:
            break
        time.sleep(stream_interval)
else:
    print(json.dumps(collect_snapshot()))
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
        if "/.vscode-server/" in exe or "/.cursor-server/" in exe or "/.windsurf-server/" in exe or "/opt/frontier/" in exe or "/usr/local/lib/frontier/" in exe:
            return True
        if "/.vscode-server/" in cmdline or "/.cursor-server/" in cmdline or "/.windsurf-server/" in cmdline or "/usr/local/lib/frontier/" in cmdline or "frontier-auth-probe" in cmdline:
            return True
        if "--remote-debugging-port" in cmdline or "--serve-html" in cmdline or "/usr/local/bin/xdg-open" in cmdline:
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


def is_control_master_alive(alias: str | None = None) -> bool:
    """Verify SSH ControlMaster health via `ssh -n -O check` without touching user dev servers."""
    target = alias or SSH_ALIAS
    try:
        r = subprocess.run(
            ["ssh", "-n", "-O", "check", target],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=2.0,
        )
        return r.returncode == 0
    except (subprocess.TimeoutExpired, OSError):
        return False


def pick_local_port_for_remote(
    remote_port: int,
    protected: set[int],
    used_locals: set[int],
    is_bound_fn=is_local_port_bound,
) -> int | None:
    """Choose a local bind port for `remote_port`: prefer identical port, remap to `p + 10000` (or next free) on collision."""
    if not (1024 <= remote_port <= 65535) or remote_port in protected:
        return None
    if remote_port not in used_locals and not is_bound_fn(remote_port):
        return remote_port
    candidates: list[int] = []
    remapped = remote_port + 10000
    if 1024 <= remapped <= 65535:
        candidates.append(remapped)
    for offset in range(1, 64):
        cand = remapped + offset
        if 1024 <= cand <= 65535:
            candidates.append(cand)
    for cand in candidates:
        if cand in protected or cand in used_locals:
            continue
        if not is_bound_fn(cand):
            return cand
    # Last resort: ask OS for a free ephemeral port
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
        if 1024 <= ep <= 65535 and ep not in protected and ep not in used_locals and not is_bound_fn(ep):
            return ep
    return None


def cap_frontier_logs(
    frontier_dir: Path | None = None,
    *,
    max_bytes: int = 5 * 1024 * 1024,
    keep_bytes: int = 1 * 1024 * 1024,
) -> int:
    """Safely tail-truncate any `~/.frontier/*.log` exceeding `max_bytes` down to `keep_bytes` in place."""
    base = frontier_dir or FRONTIER_DIR
    trimmed = 0
    if not base.is_dir():
        return 0
    for log_path in base.glob("*.log"):
        try:
            if log_path.is_symlink() or not log_path.is_file():
                continue
            sz = log_path.stat().st_size
            if sz <= max_bytes:
                continue
            with open(log_path, "r+b") as f:
                f.seek(-min(keep_bytes, sz), os.SEEK_END)
                tail = f.read()
                f.seek(0)
                f.write(tail)
                f.truncate(len(tail))
            trimmed += 1
        except OSError:
            continue
    return trimmed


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


def sanitize_server_projects(raw_projects: object) -> list[dict[str, str]]:
    """Validate discovered server project entries so only safe /home/claude/... directories reach the UI."""
    if not isinstance(raw_projects, list):
        return []
    out: list[dict[str, str]] = []
    seen_paths: set[str] = set()
    for item in raw_projects[:40]:
        if not isinstance(item, dict):
            continue
        name = str(item.get("name") or "").strip()
        path = str(item.get("path") or "").strip()
        if not name or len(name) > 80 or "/" in name or name in (".", "..") or name.startswith("."):
            continue
        if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in name):
            continue
        if not path.startswith("/home/claude/") or len(path) > 240:
            continue
        if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in path):
            continue
        parts = path.split("/")
        if ".." in parts or "." in parts:
            continue
        if path in seen_paths:
            continue
        seen_paths.add(path)
        out.append({"name": name, "path": path})
        if len(out) >= 25:
            break
    return out


_CONSEC_PROBE_TIMEOUTS = 0


def _resolve_control_path(alias: str = SSH_ALIAS) -> Path | None:
    try:
        out = subprocess.check_output(
            ["ssh", "-G", alias],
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


def _evict_dead_control_master(alias: str = SSH_ALIAS) -> None:
    """Clear zombie SSH ControlMaster socket for `alias` with flock + 3s freshness guard."""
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
        cm = _resolve_control_path(alias)
        if cm is not None and cm.exists():
            try:
                if (time.time() - cm.stat().st_mtime) < 3.0:
                    return
            except OSError:
                pass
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
        try:
            chk = subprocess.run(
                ["ssh", "-n", "-O", "check", alias],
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


def reconcile_client_leases(
    clients_dir: Path | None = None,
    ps_rows: list[tuple[int, int, str]] | None = None,
) -> tuple[int, int]:
    """Sweep dead per-PID client artifacts and backfill `tab-<tok>.json` for live pre-upgrade tabs.

    Returns `(cleaned_files, adopted_tabs)`.
    Strictly requires `ppid in live_shell_pids` (a live `<ppid>.lease` inside `clients_dir`)
    before adopting any `cc-pty-wrap` child so unrelated/test processes are never touched.
    """
    cdir = clients_dir if clients_dir is not None else (FRONTIER_DIR / "clients")
    try:
        if cdir.is_symlink() or not cdir.is_dir():
            return 0, 0
        # Snapshot directory entries BEFORE invoking `ps` so any newly launched `frontier-shell`
        # writing `<pid>.lease` / `entry-<pid>.sh` concurrently can never be absent from `ps`.
        entries = sorted(cdir.iterdir())
    except OSError:
        return 0, 0

    proc_by_pid: dict[int, tuple[int, str]] = {}
    ps_ok = False
    if ps_rows is not None:
        ps_ok = True
        for p_i, pp_i, a_s in ps_rows:
            if int(p_i) > 1:
                proc_by_pid[int(p_i)] = (int(pp_i), str(a_s))
    else:
        try:
            r = subprocess.run(
                ["ps", "-ww", "-u", str(os.getuid()), "-o", "pid=,ppid=,args="],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=2.0,
            )
            if r.returncode == 0:
                for ln in r.stdout.splitlines():
                    parts = ln.strip().split(None, 2)
                    if len(parts) == 3 and parts[0].isdigit() and parts[1].isdigit():
                        p_i = int(parts[0])
                        if p_i > 1:
                            proc_by_pid[p_i] = (int(parts[1]), parts[2])
                ps_ok = bool(proc_by_pid)
        except Exception:
            ps_ok = False

    def _is_live_frontier_proc(pid: int) -> bool:
        if pid <= 1:
            return False
        if ps_ok:
            info = proc_by_pid.get(pid)
            return bool(info and ("frontier-shell" in info[1] or "cc-pty-wrap" in info[1]))
        try:
            os.kill(pid, 0)
            return True
        except ProcessLookupError:
            return False
        except OSError:
            return True

    live_shell_pids: set[int] = set()
    cleaned = 0

    for p in entries:
        name = p.name
        is_link = False
        try:
            is_link = p.is_symlink()
        except OSError:
            continue
        if name.endswith(".lease") and p.stem.isdigit():
            pid = int(p.stem)
            if not is_link and _is_live_frontier_proc(pid):
                live_shell_pids.add(pid)
            else:
                try:
                    p.unlink()
                    cleaned += 1
                except OSError:
                    pass
            continue
        m_conn = re.fullmatch(r"conn-(\d+)\.ok", name)
        if m_conn:
            if is_link or not _is_live_frontier_proc(int(m_conn.group(1))):
                try:
                    p.unlink()
                    cleaned += 1
                except OSError:
                    pass
            continue
        m_ent = re.fullmatch(r"entry-(\d+)\.sh", name)
        if m_ent:
            if is_link or not _is_live_frontier_proc(int(m_ent.group(1))):
                try:
                    p.unlink()
                    cleaned += 1
                except OSError:
                    pass
            continue

    adopted = 0
    if ps_ok and live_shell_pids:
        for pid, (ppid, args) in sorted(proc_by_pid.items()):
            if ppid not in live_shell_pids:
                continue
            if "cc-pty-wrap" not in args:
                continue
            if "frontier-login" in args or "frontier-entry-login-" in args:
                continue
            tok = ""
            m_tok = re.search(r"(?:^|\s)--tab-token(?:=|\s+)([A-Za-z0-9_-]{8,64})(?:\s|$)", args)
            if m_tok:
                tok = m_tok.group(1)
            elif "--roaming-ssh" in args or "--mosh-udp" in args:
                m_ent_tok = re.search(
                    r"frontier-entry-[A-Za-z0-9_-]+\.sh['\"]?\s+['\"]?([0-9a-f]{16})['\"]?(?:\s|$|\|)",
                    args,
                )
                if m_ent_tok:
                    tok = m_ent_tok.group(1)
            if not tok or not re.fullmatch(r"[A-Za-z0-9_-]{8,64}", tok):
                continue
            lp = cdir / f"tab-{tok}.json"
            if lp.exists() or lp.is_symlink():
                continue
            payload = {"tab": tok, "pid": ppid, "closed": False, "ts": int(time.time())}
            fd = -1
            tmp_name = ""
            try:
                fd, tmp_name = tempfile.mkstemp(dir=str(cdir), prefix=f".tab-{tok}.", suffix=".tmp")
                os.fchmod(fd, 0o600)
                with os.fdopen(fd, "w", encoding="utf-8") as f:
                    fd = -1
                    f.write(json.dumps(payload) + "\n")
                # Non-destructive atomic publish: fails with FileExistsError if cc-pty-wrap concurrently
                # wrote tab-<tok>.json (e.g. closed=True on Cmd+W), never clobbering it.
                try:
                    os.link(tmp_name, str(lp))
                    adopted += 1
                except FileExistsError:
                    pass
            except OSError:
                if fd >= 0:
                    try:
                        os.close(fd)
                    except OSError:
                        pass
            finally:
                if tmp_name:
                    try:
                        os.unlink(tmp_name)
                    except OSError:
                        pass

    return cleaned, adopted


def _collect_dead_tab_leases(clients_dir: Path | None = None) -> list[tuple[Path, str]]:
    """Return (lease_path, tab_token) for local terminal leases whose window closed or crashed."""
    cdir = clients_dir if clients_dir is not None else (FRONTIER_DIR / "clients")
    if not cdir.is_dir():
        return []
    dead: list[tuple[Path, str]] = []
    try:
        for p in sorted(cdir.glob("tab-*.json")):
            try:
                if p.is_symlink() or not p.is_file():
                    continue
                d = json.loads(p.read_text(encoding="utf-8"))
                if not isinstance(d, dict):
                    p.unlink()
                    continue
            except Exception:
                try:
                    p.unlink()
                except OSError:
                    pass
                continue
            tab_tok = str(d.get("tab") or "").strip()
            pid = d.get("pid")
            closed = bool(d.get("closed"))
            if not re.fullmatch(r"[A-Za-z0-9_-]{8,64}", tab_tok):
                try:
                    p.unlink()
                except OSError:
                    pass
                continue
            if closed:
                dead.append((p, tab_tok))
                continue
            if not isinstance(pid, int) or pid <= 1:
                dead.append((p, tab_tok))
                continue
            alive = True
            try:
                os.kill(pid, 0)
            except ProcessLookupError:
                alive = False
            except PermissionError:
                alive = True
            except OSError:
                alive = True
            if alive:
                # Guard against PID reuse across crashes or Mac reboots
                try:
                    ps = subprocess.run(
                        ["ps", "-ww", "-o", "args=", "-p", str(pid)],
                        stdin=subprocess.DEVNULL,
                        capture_output=True,
                        text=True,
                        timeout=1.5,
                    )
                    if ps.returncode != 0 or ("cc-pty-wrap" not in ps.stdout and "frontier-shell" not in ps.stdout):
                        alive = False
                except Exception:
                    pass
            if not alive:
                dead.append((p, tab_tok))
    except OSError:
        pass
    return dead


def run_remote_probe() -> tuple[bool, int | None, dict]:
    global _CONSEC_PROBE_TIMEOUTS
    tombstones = _collect_dead_mosh_tombstones()[:32]
    dead_tabs = _collect_dead_tab_leases()[:32]
    cmd_parts = ["python3", "-"]
    if tombstones:
        cmd_parts.extend(sorted({sp for _, sp in tombstones}))
    if dead_tabs:
        for tok in sorted({t for _, t in dead_tabs}):
            cmd_parts.extend(["--detach-tab", tok])
    remote_cmd = " ".join(cmd_parts)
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
        for lp, _ in dead_tabs:
            try:
                lp.unlink()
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
            ["/sbin/route", "-n", "get", "-net", "0.0.0.0/1"],
            text=True,
            stderr=subprocess.DEVNULL,
            timeout=0.4,
        )
        for line in out.splitlines():
            m = re.match(r"^\s*interface:\s*(utun\d+)\s*$", line)
            if m:
                return m.group(1)
    except Exception:
        pass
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


def _read_vps_link_health() -> dict:
    try:
        if not VPS_LINK_HEALTH_FILE.is_file() or VPS_LINK_HEALTH_FILE.is_symlink():
            return {}
        data = json.loads(VPS_LINK_HEALTH_FILE.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _poke_vps_link_sigusr1() -> bool:
    """Send SIGUSR1 to live cc-vps-link supervisor for non-destructive in-process probe/heal.

    Handles post-sleep >90s staleness by polling whether SIGUSR1 refreshes updatedEpoch within
    0.80s; returns False only if the process is absent or genuinely deadlocked.
    """
    if not hasattr(signal, "SIGUSR1"):
        return False
    h = _read_vps_link_health()
    pid = h.get("pid")
    if not isinstance(pid, int) or pid <= 1:
        return False
    upd = float(h.get("updatedEpoch") or 0.0)
    try:
        ps = subprocess.run(
            ["ps", "-ww", "-o", "args=", "-p", str(pid)],
            capture_output=True,
            text=True,
            timeout=1.5,
        )
        if ps.returncode != 0 or "cc-vps-link" not in ps.stdout:
            return False
        os.kill(pid, signal.SIGUSR1)
        if upd > 0.0 and (time.time() - upd) <= 90.0:
            return True
        poll_dl = time.monotonic() + 0.80
        while time.monotonic() < poll_dl:
            time.sleep(0.05)
            h2 = _read_vps_link_health()
            if not h2:
                continue
            if h2.get("pid") != pid:
                return False
            upd2 = float(h2.get("updatedEpoch") or 0.0)
            if upd2 > 0.0 and (time.time() - upd2) <= 10.0:
                return True
        return False
    except OSError:
        return False
    except Exception:
        return False


class _PersistentStatusStream:
    """Single long-lived `ssh -T frontier-vps python3 - --stream <sec>` reader (0 forks/min steady state)."""

    def __init__(self, interval_s: float) -> None:
        self.interval_s = max(2.0, interval_s)
        self.proc: subprocess.Popen[bytes] | None = None
        self.buf = bytearray()
        self.first_line_pending = False

    def close(self) -> None:
        p = self.proc
        self.proc = None
        self.buf.clear()
        self.first_line_pending = False
        if p is None:
            return
        if p.stdin is not None:
            try:
                p.stdin.close()
            except OSError:
                pass
        if p.poll() is None:
            try:
                p.terminate()
                p.wait(timeout=0.5)
            except Exception:
                try:
                    p.kill()
                    p.wait(timeout=1.0)
                except Exception:
                    pass
        if p.stdout is not None:
            try:
                p.stdout.close()
            except OSError:
                pass

    def _ensure_started(self) -> bool:
        if self.proc is not None and self.proc.poll() is None:
            return True
        self.close()
        try:
            proc = subprocess.Popen(
                [
                    "ssh",
                    "-T",
                    "-o", "BatchMode=yes",
                    "-o", "ConnectTimeout=12",
                    SSH_ALIAS,
                    f"python3 - --stream {self.interval_s:.1f}",
                ],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                close_fds=True,
            )
            self.proc = proc
            assert proc.stdin is not None and proc.stdout is not None
            proc.stdin.write((REMOTE_PROBE_PY + "\n").encode("utf-8"))
            proc.stdin.flush()
            proc.stdin.close()
            os.set_blocking(proc.stdout.fileno(), False)
            self.first_line_pending = True
            return True
        except OSError:
            self.close()
            return False

    def next_snapshot(self, timeout_s: float) -> tuple[bool, int | None, dict]:
        t0 = time.perf_counter()
        if not self._ensure_started():
            return False, None, {}
        assert self.proc is not None and self.proc.stdout is not None
        fd = self.proc.stdout.fileno()
        deadline = time.monotonic() + max(2.0, timeout_s)
        while time.monotonic() < deadline:
            nl = self.buf.find(b"\n")
            if nl != -1:
                line = bytes(self.buf[:nl]).decode("utf-8", errors="replace").strip()
                del self.buf[: nl + 1]
                if not line:
                    continue
                try:
                    obj = json.loads(line)
                    if isinstance(obj, dict):
                        # Only measure RTT on initial launch; subsequent lines wait ~5s stream cadence
                        rtt_ms = max(1, int((time.perf_counter() - t0) * 1000)) if self.first_line_pending else None
                        self.first_line_pending = False
                        return True, rtt_ms, obj
                except Exception:
                    continue
            rem = deadline - time.monotonic()
            if rem <= 0:
                break
            try:
                rr, _, _ = select.select([fd], [], [], min(0.5, rem))
            except OSError as exc:
                if exc.errno == errno.EINTR:
                    continue
                break
            if fd in rr:
                try:
                    chunk = os.read(fd, 65536)
                except BlockingIOError:
                    continue
                except OSError as exc:
                    if exc.errno in (errno.EINTR, errno.EAGAIN, errno.EWOULDBLOCK):
                        continue
                    chunk = b""
                if not chunk:
                    try:
                        rc = self.proc.wait(timeout=0.35)
                    except subprocess.TimeoutExpired:
                        rc = self.proc.poll()
                    self.close()
                    if rc == 255:
                        _evict_dead_control_master()
                    return False, None, {}
                self.buf.extend(chunk)
        self.close()
        return False, None, {}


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


def load_initial_forwarded() -> dict[int, int]:
    """Load prior remote->local port mappings that are still locally bound under an active ControlMaster."""
    if not PORTS_STATE_FILE.is_file() or not is_control_master_alive():
        return {}
    out: dict[int, int] = {}
    try:
        d = json.loads(PORTS_STATE_FILE.read_text(encoding="utf-8"))
        raw_map = d.get("portMappings")
        if isinstance(raw_map, dict):
            for rk, lv in raw_map.items():
                if str(rk).isdigit() and isinstance(lv, int):
                    rp, lp = int(rk), int(lv)
                    if 1024 <= rp <= 65535 and 1024 <= lp <= 65535 and is_local_port_bound(lp):
                        out[rp] = lp
        for p in (d.get("ports") or []):
            if isinstance(p, int) and 1024 <= p <= 65535 and p not in out and is_local_port_bound(p):
                out[p] = p
    except Exception:
        return {}
    return out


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
    forwarded: dict[int, int] = load_initial_forwarded()
    once = "--once" in sys.argv
    local_tick = 0
    claude_app_running = False
    claude_ext_running = False
    claude_local_running = False
    net_rtt_ms: int | None = None
    last_ping_ts = -1e9
    cua_installed = False
    cua_enabled = True
    cua_live = False
    consecutive_failures = 0
    consec_bridge_failures = 0
    consec_local_socks_failures = 0
    last_heal_ts = -1e9
    last_vps_link_poke_ts = -1e9
    last_vps_link_kick_ts = -1e9
    last_mac_bridge_kick_ts = -1e9
    stream = None if once else _PersistentStatusStream(POLL_SEC)

    try:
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

            if once or local_tick % 5 == 0:
                reconcile_client_leases()

            used_stream = False
            if once or _collect_dead_mosh_tombstones() or _collect_dead_tab_leases():
                online, rtt_ms, data = run_remote_probe()
            else:
                assert stream is not None
                used_stream = True
                online, rtt_ms, data = stream.next_snapshot(timeout_s=max(16.0, POLL_SEC * 3.0))
            cua_remote_ok = bool(data.get("cuaSockPresent", False)) if online else False
            vlink_health = _read_vps_link_health()
            if online:
                consecutive_failures = 0
                now_mono = time.monotonic()
                bridge_ok = bool(data.get("bridgeSockPresent", True))
                upstream_ok = is_local_port_bound(upstream_socks_port)
                vlink_alive = bool(vlink_health.get("alive", True))
                vlink_last_pong = float(vlink_health.get("lastPongEpoch") or 0.0)
                vlink_fresh = (not vlink_health) or (vlink_alive and (time.time() - vlink_last_pong) < 45.0)
                if is_local_port_bound(socks_port):
                    consec_local_socks_failures = 0
                else:
                    consec_local_socks_failures += 1
                if not once and consec_local_socks_failures >= 2 and (now_mono - last_mac_bridge_kick_ts) >= 30.0:
                    consec_local_socks_failures = 0
                    last_mac_bridge_kick_ts = now_mono
                    _restart_service_bg("com.frontier.mac-bridge", "frontier-mac-bridge.service")
                cua_expected_live = cua_installed and cua_enabled and cua_live
                cua_healthy = (not cua_expected_live) or cua_remote_ok
                if bridge_ok and upstream_ok and cua_healthy and vlink_fresh:
                    consec_bridge_failures = 0
                else:
                    consec_bridge_failures += 1
                if not once and consec_bridge_failures >= 2:
                    if (now_mono - last_vps_link_poke_ts) >= 25.0:
                        last_vps_link_poke_ts = now_mono
                        if _poke_vps_link_sigusr1():
                            consec_bridge_failures = 0
                        elif (now_mono - last_vps_link_kick_ts) >= 60.0:
                            consec_bridge_failures = 0
                            last_vps_link_kick_ts = now_mono
                            _restart_service_bg("com.frontier.vps-link", "frontier-vps-link.service")
            else:
                consecutive_failures += 1
                consec_bridge_failures = 0
                consec_local_socks_failures = 0
                now_mono = time.monotonic()
                if not once and consecutive_failures >= 2 and target_ip and (now_mono - last_heal_ts) >= 30.0:
                    last_heal_ts = now_mono
                    _poke_vps_link_sigusr1()
                    _evict_dead_control_master(SSH_ALIAS)
                    shell_bin = resolve_shell_helper()
                    if shell_bin is not None:
                        try:
                            subprocess.run(
                                [str(shell_bin), "--reconnect", "--no-restart-watcher"],
                                stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL,
                                timeout=22,
                            )
                        except (subprocess.TimeoutExpired, OSError):
                            pass
                    online, rtt_ms, data = run_remote_probe()
                    cua_remote_ok = bool(data.get("cuaSockPresent", False)) if online else False
                    if online:
                        consecutive_failures = 0
            vps_ports = filter_allowed_ports(data.get("ports", []), protected) if online else set()
            raw_owners = data.get("portOwners") if online and isinstance(data.get("portOwners"), dict) else {}

            # Verify ControlMaster + non-connecting local bind check (zero synthetic TCP connect() probes!)
            if forwarded and not is_control_master_alive():
                forwarded.clear()
            for rp, lp in list(forwarded.items()):
                if not is_local_port_bound(lp):
                    forwarded.pop(rp, None)

            for rp in list(set(forwarded.keys()) - vps_ports):
                lp = forwarded.get(rp, rp)
                for bind_host in ("127.0.0.1", "[::1]"):
                    try:
                        subprocess.run(
                            ["ssh", "-O", "cancel", "-L", f"{bind_host}:{lp}:127.0.0.1:{rp}", SSH_ALIAS],
                            stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL,
                            timeout=4,
                        )
                    except (subprocess.TimeoutExpired, OSError):
                        pass
                forwarded.pop(rp, None)

            for rp in sorted(vps_ports - set(forwarded.keys())):
                lp = pick_local_port_for_remote(rp, protected, set(forwarded.values()))
                if lp is None:
                    continue
                try:
                    r = subprocess.run(
                        ["ssh", "-O", "forward", "-L", f"127.0.0.1:{lp}:127.0.0.1:{rp}", SSH_ALIAS],
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                        timeout=5,
                    )
                    if r.returncode == 0:
                        forwarded[rp] = lp
                        try:
                            subprocess.run(
                                ["ssh", "-O", "forward", "-L", f"[::1]:{lp}:127.0.0.1:{rp}", SSH_ALIAS],
                                stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL,
                                timeout=3,
                            )
                        except (subprocess.TimeoutExpired, OSError):
                            pass
                except (subprocess.TimeoutExpired, OSError):
                    pass

            if online:
                v_rtt = vlink_health.get("rttMs")
                v_ts = float(vlink_health.get("lastPongEpoch") or 0.0)
                if isinstance(v_rtt, int) and v_rtt > 0 and (time.time() - v_ts) < 35.0:
                    net_rtt_ms = v_rtt

            if once or local_tick % 5 == 0:
                claude_app_running, claude_ext_running = local_claude_channels()
                claude_local_running = claude_app_running
                cua_installed, cua_enabled, cua_live = local_cua_state(tenv)
                if online and target_ip:
                    now_p = time.monotonic()
                    if net_rtt_ms is None or (now_p - last_ping_ts) >= 60.0:
                        last_ping_ts = now_p
                        ping_ms = measure_network_rtt_ms(target_ip)
                        if ping_ms is not None:
                            net_rtt_ms = ping_ms
                    if not once and tenv.get("FRONTIER_WRAP_CLAUDE", "1") != "0" and SSH_ALIAS == "frontier-vps":
                        ssh_cfg = Path.home() / ".ssh" / "config"
                        try:
                            has_tty_host = ssh_cfg.is_file() and bool(
                                re.search(r"(?m)^\s*Host\s+frontier-vps-tty(?:\s|$)", ssh_cfg.read_text(encoding="utf-8", errors="ignore"))
                            )
                        except OSError:
                            has_tty_host = False
                        if has_tty_host and _TTY_PREWARM_LOCK.acquire(blocking=False):
                            def _prewarm_cm_tty() -> None:
                                try:
                                    chk = subprocess.run(
                                        ["ssh", "-n", "-O", "check", "frontier-vps-tty"],
                                        stdin=subprocess.DEVNULL,
                                        stdout=subprocess.DEVNULL,
                                        stderr=subprocess.DEVNULL,
                                        timeout=2,
                                    )
                                    if chk.returncode == 0:
                                        return
                                    # Only spawn warm cm-tty if check explicitly returned non-zero (never evict live tty mux on timeout!)
                                    subprocess.run(
                                        ["ssh", "-n", "-o", "BatchMode=yes", "-o", "ConnectTimeout=12", "frontier-vps-tty", "true"],
                                        stdin=subprocess.DEVNULL,
                                        stdout=subprocess.DEVNULL,
                                        stderr=subprocess.DEVNULL,
                                        timeout=16,
                                    )
                                except Exception:
                                    pass
                                finally:
                                    _TTY_PREWARM_LOCK.release()

                            threading.Thread(target=_prewarm_cm_tty, daemon=True).start()
                elif not online:
                    net_rtt_ms = None
                cap_frontier_logs(FRONTIER_DIR)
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
            mirrored_remote_ports = sorted(forwarded.keys())
            port_mappings = {str(rp): lp for rp, lp in sorted(forwarded.items())}
            port_owners = {
                str(p): str(raw_owners.get(str(p), ""))[:32]
                for p in mirrored_remote_ports
                if raw_owners.get(str(p))
            }
            now_ts = int(time.time())
            reported_rtt = net_rtt_ms if (online and net_rtt_ms is not None) else (rtt_ms if online else None)

            raw_email = data.get("claudeEmail") if (online and data.get("claudeLoggedIn")) else ""
            claude_email = ""
            if isinstance(raw_email, str):
                em = raw_email.strip()
                if 0 < len(em) <= 120 and all(ord(ch) >= 0x20 and ord(ch) != 0x7F for ch in em):
                    claude_email = em

            server_projects = sanitize_server_projects(data.get("serverProjects")) if online else []

            atomic_write_json(
                PORTS_STATE_FILE,
                {"ports": mirrored_remote_ports, "portMappings": port_mappings, "ts": now_ts},
            )
            atomic_write_json(
                RUNTIME_STATUS_FILE,
                {
                    "online": online,
                    "rttMs": reported_rtt,
                    "targetIp": target_ip or "—",
                    "targetLoc": target_loc,
                    "hygieneOk": hyg_ok,
                    "hygieneSummary": hyg_summary,
                    "localClaudeRunning": claude_local_running,
                    "localClaudeAppRunning": claude_app_running,
                    "localBrowserExtRunning": claude_ext_running,
                    "cuaInstalled": cua_installed,
                    "cuaBridgeEnabled": cua_enabled,
                    "cuaBridgeLive": cua_live,
                    "cuaRemoteSockLive": cua_remote_ok,
                    "mirroredPorts": mirrored_remote_ports,
                    "portMappings": port_mappings,
                    "portOwners": port_owners,
                    "vpsAgentsCount": len(tmux_sessions),
                    "claudeProcesses": data.get("claudeProcesses") if online else 0,
                    "claudeLoggedIn": bool(data.get("claudeLoggedIn", False)) if online else None,
                    "claudeEmail": claude_email,
                    "serverProjects": server_projects,
                    "tmuxSessions": tmux_sessions,
                    "tmuxSessionDetails": tmux_details,
                    "tmuxClientsCount": int(data.get("tmuxClientsCount", 0)) if online else 0,
                    "diskFreeGb": data.get("diskFreeGb") if online else None,
                    "load1": data.get("load1") if online else None,
                    "updatedAt": time.strftime("%H:%M:%S"),
                    "updatedEpoch": now_ts,
                },
            )

            if once:
                break
            if not used_stream or not online:
                sleep_s = POLL_SEC if online else min(10.0, POLL_SEC + consecutive_failures * 2.0)
                time.sleep(sleep_s)
    finally:
        if stream is not None:
            stream.close()


if __name__ == "__main__":
    main()
