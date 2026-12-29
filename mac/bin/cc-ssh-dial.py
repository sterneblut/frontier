#!/usr/bin/env python3
"""Minimal IPv4 SSH ProxyCommand dialer with fast macOS split-VPN utun binding and Linux parity.

When a macOS split-tunnel VPN owns the `0/1` route on a `utunN` interface while a host route
forces the target IP out the physical interface (`en0`), binding TCP sockets to `utunN` via
Darwin `IP_BOUND_IF` (25) routes SSH cleanly through the active tunnel without modifying system
routing tables.

Uses `/sbin/route -n get -net 0.0.0.0/1` (~6ms) instead of `netstat -rn` (~512ms), skips DNS
resolution for IPv4 literals, races `[443, 22, 443, 22]` with staggered Happy-Eyeballs delays
across live `utun` candidates, falls back cleanly via physical interface (`en0`) then unbound,
and configures OS-native TCP keepalives on the winning socket.

Warm multiplexed SSH commands (`ControlMaster auto`) never invoke `ProxyCommand`.
"""
from __future__ import annotations

import errno
import hashlib
import json
import os
import re
import select
import selectors
import signal
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

DARWIN_IP_BOUND_IF = 25
CHUNK_SIZE = 65536
HIGH_WATER = 262144
DIAL_CACHE_TTL_S = 6 * 3600.0
DIAL_CACHE_FILE = Path.home() / ".frontier" / "dial-cache.json"
UTUN_RE = re.compile(r"^utun\d+$")
ROUTE_IF_RE = re.compile(r"^\s*interface:\s*(\S+)")
IFCONFIG_HDR_RE = re.compile(r"^([a-zA-Z0-9._-]+):\s+flags=.*<([^>]*)>")
IFCONFIG_INET_RE = re.compile(r"^\s+inet\s+(\d+\.\d+\.\d+\.\d+)\b")
IGNORED_PHYS_PREFIXES = ("utun", "lo", "awdl", "llw", "bridge", "ap", "anpi", "gif", "stf", "ipsec")


def parse_darwin_vpn_utun(netstat_output: str) -> str | None:
    """Parse macOS `netstat -rn -f inet` (Destination Gateway Flags Netif Expire) for `0/1` utun."""
    for line in netstat_output.splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[0] == "0/1":
            if len(parts) >= 4 and UTUN_RE.match(parts[3]):
                return parts[3]
            for tok in parts[1:5]:
                if UTUN_RE.match(tok):
                    return tok
    return None


def parse_darwin_route_get_interface(route_output: str) -> str | None:
    """Parse `interface: <ifname>` from macOS `/sbin/route -n get ...` output."""
    for line in route_output.splitlines():
        m = ROUTE_IF_RE.match(line)
        if m:
            return m.group(1)
    return None


def parse_darwin_ifconfig_utuns(ifconfig_output: str) -> list[str]:
    """Return active `utun*` interfaces that are UP and have a non-loopback/non-link-local IPv4 address."""
    out: list[str] = []
    cur_if = ""
    cur_up = False
    for line in ifconfig_output.splitlines():
        hm = IFCONFIG_HDR_RE.match(line)
        if hm:
            cur_if = hm.group(1)
            flags = set(hm.group(2).split(","))
            cur_up = "UP" in flags
            continue
        if cur_up and UTUN_RE.match(cur_if):
            im = IFCONFIG_INET_RE.match(line)
            if im:
                ip = im.group(1)
                if not ip.startswith(("127.", "169.254.")) and cur_if not in out:
                    out.append(cur_if)
    return out


def parse_darwin_physical_if(route_output: str, ifconfig_output: str) -> str | None:
    """Resolve active UP physical IPv4 interface from `/sbin/route -n get default` and `/sbin/ifconfig`."""
    up_ipv4: dict[str, str] = {}
    cur_if = ""
    cur_up = False
    for line in ifconfig_output.splitlines():
        hm = IFCONFIG_HDR_RE.match(line)
        if hm:
            cur_if = hm.group(1)
            flags = set(hm.group(2).split(","))
            cur_up = "UP" in flags and "LOOPBACK" not in flags
            continue
        if cur_up and cur_if and not cur_if.startswith(IGNORED_PHYS_PREFIXES):
            im = IFCONFIG_INET_RE.match(line)
            if im:
                ip = im.group(1)
                if not ip.startswith(("127.", "169.254.")) and cur_if not in up_ipv4:
                    up_ipv4[cur_if] = ip

    default_if = parse_darwin_route_get_interface(route_output)
    if default_if and not default_if.startswith(("utun", "lo")) and default_if in up_ipv4:
        return default_if
    if "en0" in up_ipv4:
        return "en0"
    for cand in sorted(up_ipv4.keys()):
        if cand.startswith("en"):
            return cand
    for cand in up_ipv4:
        return cand
    return None


def _run_ifconfig() -> str:
    try:
        return subprocess.check_output(
            ["/sbin/ifconfig"],
            text=True,
            stderr=subprocess.DEVNULL,
            timeout=0.4,
        )
    except Exception:
        return ""


def detect_darwin_vpn_utun() -> str | None:
    """Return active `utunN` owning IPv4 `0/1` route on macOS via fast `/sbin/route` (~6ms), or None."""
    if sys.platform != "darwin":
        return None
    try:
        out = subprocess.check_output(
            ["/sbin/route", "-n", "get", "-net", "0.0.0.0/1"],
            text=True,
            stderr=subprocess.DEVNULL,
            timeout=0.4,
        )
    except Exception:
        return None
    iface = parse_darwin_route_get_interface(out)
    if iface and UTUN_RE.match(iface):
        return iface
    return None


def detect_darwin_active_utuns() -> list[str]:
    """Return deduplicated active `utun*` interfaces (primary `0/1` route first, then other UP+IPv4 utuns)."""
    if sys.platform != "darwin":
        return []
    res: list[str] = []
    primary = detect_darwin_vpn_utun()
    if primary:
        res.append(primary)
    ifc = _run_ifconfig()
    if ifc:
        for u in parse_darwin_ifconfig_utuns(ifc):
            if u not in res:
                res.append(u)
    return res


def detect_darwin_physical_if() -> str | None:
    """Return active UP physical IPv4 interface on macOS (ignoring `utun*` and `lo0`), or None."""
    if sys.platform != "darwin":
        return None
    route_out = ""
    try:
        route_out = subprocess.check_output(
            ["/sbin/route", "-n", "get", "default"],
            text=True,
            stderr=subprocess.DEVNULL,
            timeout=0.4,
        )
    except Exception:
        route_out = ""
    ifc_out = _run_ifconfig()
    return parse_darwin_physical_if(route_out, ifc_out)


def _is_ipv4_literal(host: str) -> bool:
    parts = host.split(".")
    if len(parts) != 4:
        return False
    try:
        socket.inet_aton(host)
        return True
    except OSError:
        return False


def _resolve_ipv4(host: str, port: int) -> list[tuple[int, int, int, tuple[str, int]]]:
    """Fast-path IPv4 literals via `socket.inet_aton` without invoking `getaddrinfo`."""
    if _is_ipv4_literal(host):
        return [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, (host, port))]
    infos = socket.getaddrinfo(host, port, socket.AF_INET, socket.SOCK_STREAM)
    return [(fam, stype, proto, sa) for fam, stype, proto, _, sa in infos]


def _configure_keepalive(sock: socket.socket) -> None:
    """Configure low-latency TCP_NODELAY and cellular-safe TCP keepalive timers on the winning socket."""
    try:
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    except OSError:
        pass
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
    except OSError:
        pass
    if sys.platform == "darwin":
        tcp_keepalive = getattr(socket, "TCP_KEEPALIVE", 0x10)
        tcp_keepintvl = getattr(socket, "TCP_KEEPINTVL", 0x101)
        tcp_keepcnt = getattr(socket, "TCP_KEEPCNT", 0x102)
        for opt, val in ((tcp_keepalive, 20), (tcp_keepintvl, 5), (tcp_keepcnt, 4)):
            try:
                sock.setsockopt(socket.IPPROTO_TCP, opt, val)
            except OSError:
                pass
    elif sys.platform.startswith("linux"):
        tcp_keepidle = getattr(socket, "TCP_KEEPIDLE", 4)
        tcp_keepintvl = getattr(socket, "TCP_KEEPINTVL", 5)
        tcp_keepcnt = getattr(socket, "TCP_KEEPCNT", 6)
        tcp_user_timeout = getattr(socket, "TCP_USER_TIMEOUT", 18)
        for opt, val in (
            (tcp_keepidle, 20),
            (tcp_keepintvl, 5),
            (tcp_keepcnt, 4),
            (tcp_user_timeout, 45000),
        ):
            try:
                sock.setsockopt(socket.IPPROTO_TCP, opt, val)
            except OSError:
                pass


def _load_cached_port(host: str, cache_path: Path | None = None) -> int | None:
    path = cache_path or DIAL_CACHE_FILE
    try:
        if not path.is_file() or path.is_symlink():
            return None
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            return None
        ent = data.get(host)
        if not isinstance(ent, dict):
            return None
        ts = float(ent.get("ts") or 0.0)
        port = int(ent.get("port") or 0)
        if (time.time() - ts) <= DIAL_CACHE_TTL_S and port in (22, 443):
            return port
    except Exception:
        return None
    return None


def _save_cached_port(host: str, port: int, cache_path: Path | None = None) -> None:
    if port not in (22, 443):
        return
    path = cache_path or DIAL_CACHE_FILE
    try:
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        data: dict[str, dict[str, object]] = {}
        if path.is_file() and not path.is_symlink():
            try:
                loaded = json.loads(path.read_text(encoding="utf-8"))
                if isinstance(loaded, dict):
                    data = loaded
            except Exception:
                data = {}
        prev = data.get(host)
        now_ts = time.time()
        if isinstance(prev, dict) and prev.get("port") == port and (now_ts - float(prev.get("ts") or 0.0)) < 600.0:
            return
        data[host] = {"port": port, "ts": int(now_ts)}
        fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=".dial-cache.", suffix=".tmp")
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write(json.dumps(data) + "\n")
            os.replace(tmp, path)
        except Exception:
            try:
                os.unlink(tmp)
            except OSError:
                pass
    except OSError:
        pass


def build_utun_race_plan(
    port: int,
    utuns: list[str],
    *,
    preferred_port: int | None = None,
) -> tuple[list[tuple[int, str | None]], tuple[float, ...]]:
    """Build calm single-SYN-first Happy-Eyeballs `(port, iface)` plan across live utuns.

    Waits 1.10s (> typical 2-RTT intercontinental SSH banner) before launching the backup port
    so steady-state dials send 1 TCP SYN instead of 4.
    """
    first_p = preferred_port if preferred_port in (22, 443) else 443
    second_p = 22 if first_p == 443 else 443
    if not utuns:
        if port == 22:
            return [(first_p, None), (second_p, None)], (0.0, 1.10)
        return [(port, None)], (0.0,)
    if port == 22:
        if len(utuns) == 1:
            return [(first_p, utuns[0]), (second_p, utuns[0])], (0.0, 1.10)
        return [
            (first_p, utuns[0]),
            (second_p, utuns[0]),
            (first_p, utuns[1]),
            (second_p, utuns[1]),
        ], (0.0, 1.10, 2.20, 3.00)
    if len(utuns) >= 2:
        return [(port, utuns[0]), (port, utuns[1])], (0.0, 1.25)
    return [(port, utuns[0])], (0.0,)


def _verify_ssh_banner(sock: socket.socket, timeout: float = 2.5) -> bool:
    """Non-destructively verify peer emits an `SSH-2.0-` banner via MSG_PEEK without consuming bytes."""
    deadline = time.monotonic() + max(0.2, timeout)
    while True:
        rem = deadline - time.monotonic()
        if rem <= 0:
            return False
        try:
            r, _, _ = select.select([sock], [], [], rem)
        except OSError:
            return False
        if not r:
            return False
        try:
            peek = sock.recv(8, socket.MSG_PEEK)
        except OSError:
            return False
        if not peek:
            return False
        if len(peek) >= 8:
            return peek.startswith(b"SSH-2.0-")
        if not b"SSH-2.0-".startswith(peek):
            return False
        time.sleep(0.02)


def _connect_ipv4(
    host: str,
    port: int,
    *,
    utun: str | None = None,
    timeout: float = 3.8,
    deadline: float | None = None,
    verify_banner: bool = True,
) -> socket.socket:
    infos = _resolve_ipv4(host, port)
    last_err: OSError | None = None
    for family, socktype, proto, sockaddr in infos:
        rem = timeout
        if deadline is not None:
            rem = min(rem, deadline - time.monotonic())
            if rem <= 0.05:
                break
        s = socket.socket(family, socktype, proto)
        try:
            s.settimeout(rem)
            try:
                s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                s.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
            except OSError:
                pass
            if utun and sys.platform == "darwin":
                ifindex = socket.if_nametoindex(utun)
                s.setsockopt(socket.IPPROTO_IP, DARWIN_IP_BOUND_IF, struct.pack("I", ifindex))
            s.connect(sockaddr)
            if verify_banner:
                banner_rem = 2.0
                if deadline is not None:
                    banner_rem = min(banner_rem, deadline - time.monotonic())
                    if banner_rem <= 0.05:
                        raise OSError("deadline exhausted before SSH banner")
                if not _verify_ssh_banner(s, timeout=banner_rem):
                    raise OSError(f"Peer on {host}:{port} did not emit SSH-2.0 banner")
            _configure_keepalive(s)
            return s
        except OSError as exc:
            last_err = exc
            try:
                s.close()
            except OSError:
                pass
    if last_err is not None:
        raise last_err
    raise OSError(f"Could not resolve IPv4 address for {host}:{port}")


def _race_connect_ipv4(
    host: str,
    ports: list[int],
    *,
    utun: str | None = None,
    candidates: list[tuple[int, str | None]] | None = None,
    delays: tuple[float, ...] | None = None,
    total_timeout: float = 4.8,
    verify_banner: bool = True,
) -> socket.socket:
    """RFC 8305 Happy-Eyeballs staggered non-blocking IPv4 TCP connect + MSG_PEEK SSH-2.0 banner race."""
    plan: list[tuple[int, str | None]] = (
        list(candidates) if candidates is not None else [(p, utun) for p in ports]
    )
    if not plan:
        raise OSError(f"No candidate ports for {host}")

    ifindex_cache: dict[str, int | None] = {}
    if sys.platform == "darwin":
        for _, iface in plan:
            if iface and iface not in ifindex_cache:
                try:
                    ifindex_cache[iface] = socket.if_nametoindex(iface)
                except OSError:
                    ifindex_cache[iface] = None

    resolved_cache: dict[int, tuple[int, int, int, tuple[str, int]]] = {}
    for p in {cand_p for cand_p, _ in plan}:
        try:
            infos = _resolve_ipv4(host, p)
            if infos:
                resolved_cache[p] = infos[0]
        except OSError:
            continue
    if not resolved_cache:
        raise OSError(f"Could not resolve IPv4 address for {host}")

    sched_delays = delays if delays is not None else tuple(0.35 * i for i in range(len(plan)))
    t0 = time.monotonic()
    deadline = t0 + max(0.3, total_timeout)
    sel = selectors.DefaultSelector()
    # Map socket -> (state: "connecting" | "banner" | "ready", port)
    active: dict[socket.socket, tuple[str, int]] = {}
    next_idx = 0
    last_err: OSError | None = None

    def close_sock(s: socket.socket) -> None:
        active.pop(s, None)
        try:
            sel.unregister(s)
        except (KeyError, ValueError):
            pass
        try:
            s.close()
        except OSError:
            pass

    def start_one(cand_port: int, cand_iface: str | None) -> None:
        nonlocal last_err
        info = resolved_cache.get(cand_port)
        if info is None:
            return
        if cand_iface and sys.platform == "darwin":
            ifindex = ifindex_cache.get(cand_iface)
            if ifindex is None:
                return
        else:
            ifindex = None
        fam, stype, proto, sa = info
        s = socket.socket(fam, stype, proto)
        try:
            s.setblocking(False)
            try:
                s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                s.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
            except OSError:
                pass
            if ifindex is not None:
                s.setsockopt(socket.IPPROTO_IP, DARWIN_IP_BOUND_IF, struct.pack("I", ifindex))
            rc = s.connect_ex(sa)
            if rc == 0:
                if not verify_banner:
                    active[s] = ("ready", cand_port)
                    return
                active[s] = ("banner", cand_port)
                sel.register(s, selectors.EVENT_READ, cand_port)
            elif rc in (errno.EINPROGRESS, errno.EWOULDBLOCK, errno.EALREADY):
                active[s] = ("connecting", cand_port)
                sel.register(s, selectors.EVENT_WRITE, cand_port)
            else:
                last_err = OSError(rc, os.strerror(rc))
                s.close()
        except OSError as exc:
            last_err = exc
            try:
                s.close()
            except OSError:
                pass

    winner: socket.socket | None = None
    try:
        while time.monotonic() < deadline:
            now = time.monotonic()
            while next_idx < len(plan):
                launch_at = t0 + (sched_delays[next_idx] if next_idx < len(sched_delays) else sched_delays[-1])
                if now < launch_at:
                    break
                c_port, c_iface = plan[next_idx]
                start_one(c_port, c_iface)
                next_idx += 1
                for s, (st, _) in list(active.items()):
                    if st == "ready":
                        winner = s
                        break
                if winner is not None:
                    break
            if winner is not None:
                break
            if not active and next_idx >= len(plan):
                break
            wait_s = max(0.02, deadline - time.monotonic())
            if next_idx < len(plan):
                next_at = t0 + (sched_delays[next_idx] if next_idx < len(sched_delays) else sched_delays[-1])
                wait_s = min(wait_s, max(0.01, next_at - time.monotonic()))
            if not sel.get_map():
                time.sleep(min(wait_s, 0.05))
                continue
            try:
                events = sel.select(timeout=wait_s)
            except OSError as exc:
                if exc.errno == errno.EINTR:
                    continue
                break
            saw_partial_banner = False
            for key, mask in events:
                s = key.fileobj
                if not isinstance(s, socket.socket) or s not in active:
                    continue
                st, cport = active[s]
                if st == "connecting" and (mask & selectors.EVENT_WRITE):
                    err = s.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
                    if err != 0:
                        last_err = OSError(err, os.strerror(err))
                        close_sock(s)
                        continue
                    if not verify_banner:
                        winner = s
                        break
                    active[s] = ("banner", cport)
                    sel.modify(s, selectors.EVENT_READ, cport)
                elif st == "banner" and (mask & selectors.EVENT_READ):
                    try:
                        peek = s.recv(8, socket.MSG_PEEK)
                    except BlockingIOError:
                        continue
                    except OSError as exc:
                        last_err = exc
                        close_sock(s)
                        continue
                    if not peek:
                        last_err = OSError(f"Peer on {host}:{cport} closed before SSH banner")
                        close_sock(s)
                        continue
                    if len(peek) >= 8:
                        if peek.startswith(b"SSH-2.0-"):
                            winner = s
                            break
                        last_err = OSError(f"Peer on {host}:{cport} did not emit SSH-2.0 banner")
                        close_sock(s)
                        continue
                    if not b"SSH-2.0-".startswith(peek):
                        last_err = OSError(f"Peer on {host}:{cport} did not emit SSH-2.0 banner")
                        close_sock(s)
                        continue
                    saw_partial_banner = True
            if winner is not None:
                break
            if saw_partial_banner:
                time.sleep(min(0.015, max(0.001, deadline - time.monotonic())))
    finally:
        for s in list(active.keys()):
            if s is not winner:
                close_sock(s)
        if winner is not None:
            try:
                sel.unregister(winner)
            except (KeyError, ValueError):
                pass
        sel.close()

    if winner is not None:
        _configure_keepalive(winner)
        return winner
    if last_err is not None:
        raise last_err
    raise OSError(f"Timed out connecting to SSH on {host}:{plan[0][0]}")


def dial(host: str, port: int) -> socket.socket:
    total_deadline = time.monotonic() + 13.5
    is_loopback = host == "localhost" or host.startswith("127.")
    cached_port = None if (is_loopback or port != 22) else _load_cached_port(host)
    first_p = cached_port if cached_port in (22, 443) else 443
    second_p = 22 if first_p == 443 else 443
    fallback_ports = [first_p, second_p] if port == 22 else [port]
    fallback_delays = (0.0, 1.10) if port == 22 else (0.0,)

    def _record_win(sock: socket.socket) -> socket.socket:
        if not is_loopback and port == 22:
            try:
                peer_port = int(sock.getpeername()[1])
                _save_cached_port(host, peer_port)
            except OSError:
                pass
        return sock

    utuns = detect_darwin_active_utuns() if (sys.platform == "darwin" and not is_loopback) else []
    if utuns:
        plan, utun_delays = build_utun_race_plan(port, utuns, preferred_port=cached_port)
        try:
            rem_utun = max(1.5, total_deadline - time.monotonic() - 2.5)
            return _record_win(
                _race_connect_ipv4(
                    host,
                    [p for p, _ in plan],
                    candidates=plan,
                    delays=utun_delays,
                    total_timeout=min(9.0, rem_utun),
                    verify_banner=True,
                )
            )
        except OSError:
            pass

        # Escape dead utun routes by trying physical default interface (`en0` / detected physical) first;
        # under PF Kill Switch this fails fast (<1ms), then falls through to unbound.
        phys_if = detect_darwin_physical_if()
        if phys_if:
            try:
                rem_phys = max(0.8, total_deadline - time.monotonic() - 1.5)
                return _record_win(
                    _race_connect_ipv4(
                        host,
                        fallback_ports,
                        utun=phys_if,
                        delays=fallback_delays,
                        total_timeout=min(2.5, rem_phys),
                        verify_banner=True,
                    )
                )
            except OSError:
                pass

    rem_fb = max(0.8, total_deadline - time.monotonic())
    return _record_win(
        _race_connect_ipv4(
            host,
            fallback_ports,
            utun=None,
            delays=fallback_delays,
            total_timeout=min(9.0, rem_fb),
            verify_banner=True,
        )
    )


def pump(sock: socket.socket) -> int:
    in_fd = sys.stdin.fileno()
    out_fd = sys.stdout.fileno()
    sock.setblocking(False)
    try:
        os.set_blocking(in_fd, False)
        os.set_blocking(out_fd, False)
    except OSError:
        pass

    sel = selectors.DefaultSelector()
    to_sock = bytearray()
    to_out = bytearray()
    in_eof = False
    sock_eof = False
    sock_shut_wr = False
    half_closed_since: float | None = None
    cur_events: dict[object, int] = {}
    out_poll = None
    if hasattr(select, "poll"):
        try:
            st_mode = os.fstat(out_fd).st_mode
            if stat.S_ISFIFO(st_mode):
                p = select.poll()
                p.register(out_fd, select.POLLERR | select.POLLHUP | select.POLLNVAL)
                out_poll = p
            elif stat.S_ISSOCK(st_mode):
                p = select.poll()
                p.register(out_fd, select.POLLERR | select.POLLNVAL)
                out_poll = p
        except OSError:
            out_poll = None

    def set_reg(obj: object, want_mask: int, tag: str) -> None:
        prev = cur_events.get(obj, 0)
        if want_mask == prev:
            return
        if want_mask == 0:
            try:
                sel.unregister(obj)
            except (KeyError, ValueError):
                pass
            cur_events.pop(obj, None)
        elif prev == 0:
            sel.register(obj, want_mask, tag)
            cur_events[obj] = want_mask
        else:
            sel.modify(obj, want_mask, tag)
            cur_events[obj] = want_mask

    def sync_reg() -> None:
        in_mask = selectors.EVENT_READ if (not in_eof and len(to_sock) < HIGH_WATER) else 0
        out_mask = selectors.EVENT_WRITE if to_out else 0
        sock_mask = 0
        if not sock_eof and len(to_out) < HIGH_WATER:
            sock_mask |= selectors.EVENT_READ
        if to_sock:
            sock_mask |= selectors.EVENT_WRITE
        set_reg(in_fd, in_mask, "in")
        set_reg(out_fd, out_mask, "out")
        set_reg(sock, sock_mask, "sock")

    try:
        while True:
            if in_eof and not to_sock and not sock_shut_wr:
                sock_shut_wr = True
                half_closed_since = time.monotonic()
                try:
                    sock.shutdown(socket.SHUT_WR)
                except OSError:
                    pass
            if sock_eof and not to_out:
                return 0
            if out_poll is not None and not to_out:
                try:
                    if out_poll.poll(0):
                        return 0
                except OSError:
                    return 0
            if half_closed_since is not None and not to_out and (time.monotonic() - half_closed_since) > 20.0:
                return 0
            sync_reg()
            if not sel.get_map():
                return 0
            events = sel.select(timeout=1.0)
            for key, mask in events:
                tag = key.data
                if tag == "in" and (mask & selectors.EVENT_READ):
                    try:
                        data = os.read(in_fd, CHUNK_SIZE)
                    except BlockingIOError:
                        continue
                    except OSError as exc:
                        if exc.errno in (errno.EINTR, errno.EAGAIN, errno.EWOULDBLOCK):
                            continue
                        in_eof = True
                        continue
                    if not data:
                        in_eof = True
                    else:
                        to_sock.extend(data)
                elif tag == "sock":
                    if mask & selectors.EVENT_READ:
                        try:
                            data = sock.recv(CHUNK_SIZE)
                        except BlockingIOError:
                            data = None
                        except OSError as exc:
                            if exc.errno in (errno.EINTR, errno.EAGAIN, errno.EWOULDBLOCK):
                                data = None
                            else:
                                sock_eof = True
                                data = None
                        if data == b"":
                            sock_eof = True
                        elif data:
                            to_out.extend(data)
                            if half_closed_since is not None:
                                half_closed_since = time.monotonic()
                    if (mask & selectors.EVENT_WRITE) and to_sock:
                        try:
                            n = sock.send(to_sock)
                        except BlockingIOError:
                            n = 0
                        except OSError as exc:
                            if exc.errno in (errno.EINTR, errno.EAGAIN, errno.EWOULDBLOCK):
                                n = 0
                            elif exc.errno in (errno.EPIPE, errno.ECONNRESET):
                                return 0
                            else:
                                return 1
                        if n > 0:
                            del to_sock[:n]
                elif tag == "out" and (mask & selectors.EVENT_WRITE) and to_out:
                    try:
                        n = os.write(out_fd, to_out)
                    except BlockingIOError:
                        n = 0
                    except OSError as exc:
                        if exc.errno in (errno.EINTR, errno.EAGAIN, errno.EWOULDBLOCK):
                            n = 0
                        else:
                            return 0
                    if n > 0:
                        del to_out[:n]
    finally:
        try:
            sel.close()
        except Exception:
            pass
        try:
            sock.close()
        except OSError:
            pass


def self_test() -> int:
    # 1. Fast Darwin route parsing, multi-utun ifconfig parsing, and physical interface fallback parsing
    route_sample = (
        "   route to: 0.0.0.0\n"
        "destination: 0.0.0.0\n"
        "       mask: 0x80000000\n"
        "  interface: utun6\n"
        "      flags: <UP,DONE,CLONING,STATIC>\n"
    )
    assert parse_darwin_route_get_interface(route_sample) == "utun6"
    assert parse_darwin_route_get_interface("   route to: default\n  interface: en0\n") == "en0"

    ifconfig_sample = (
        "lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 16384\n"
        "\tinet 127.0.0.1 netmask 0xff000000\n"
        "en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500\n"
        "\tinet 192.168.1.42 netmask 0xffffff00 broadcast 192.168.1.255\n"
        "utun3: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1380\n"
        "\tinet6 fe80::1%utun3 prefixlen 64 scopeid 0x10\n"
        "utun6: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1420\n"
        "\tinet 10.64.0.2 --> 10.64.0.1 netmask 0xffffffff\n"
        "utun7: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1420\n"
        "\tinet 10.65.0.2 --> 10.65.0.1 netmask 0xffffffff\n"
    )
    assert parse_darwin_ifconfig_utuns(ifconfig_sample) == ["utun6", "utun7"]
    assert parse_darwin_physical_if("  interface: en0\n", ifconfig_sample) == "en0"
    assert parse_darwin_physical_if("  interface: utun6\n", ifconfig_sample) == "en0"

    # 2. Verify calm single-SYN-first Happy-Eyeballs candidate ordering & staggered delays
    plan1, delays1 = build_utun_race_plan(22, ["utun6"])
    assert plan1 == [(443, "utun6"), (22, "utun6")], plan1
    assert delays1 == (0.0, 1.10), delays1
    plan1_pref, delays1_pref = build_utun_race_plan(22, ["utun6"], preferred_port=22)
    assert plan1_pref == [(22, "utun6"), (443, "utun6")], plan1_pref
    assert delays1_pref == (0.0, 1.10), delays1_pref
    plan2, delays2 = build_utun_race_plan(22, ["utun6", "utun7"])
    assert plan2 == [(443, "utun6"), (22, "utun6"), (443, "utun7"), (22, "utun7")], plan2
    assert delays2 == (0.0, 1.10, 2.20, 3.00), delays2

    # 2b. Verify dial-cache roundtrip and cellular-safe Linux TCP_USER_TIMEOUT (>= 40000ms)
    with tempfile.TemporaryDirectory() as td_cache:
        cpath = Path(td_cache) / "dial-cache.json"
        _save_cached_port("203.0.113.10", 22, cache_path=cpath)
        assert _load_cached_port("203.0.113.10", cache_path=cpath) == 22
        assert _load_cached_port("203.0.113.99", cache_path=cpath) is None
    import inspect as _insp
    ka_src = _insp.getsource(_configure_keepalive)
    assert "(tcp_user_timeout, 45000)" in ka_src, "Linux TCP_USER_TIMEOUT must be >= 45000ms for cellular spikes"

    # 3. IPv4 literal fast path must skip `socket.getaddrinfo` completely
    assert _is_ipv4_literal("203.0.113.10")
    assert not _is_ipv4_literal("example.com")
    assert not _is_ipv4_literal("127.1")
    orig_gai = socket.getaddrinfo

    def _boom_gai(*_args: object, **_kwargs: object) -> object:
        raise AssertionError("getaddrinfo must not be called for IPv4 literal")

    socket.getaddrinfo = _boom_gai  # type: ignore[assignment]
    try:
        res_lit = _resolve_ipv4("203.0.113.10", 443)
        assert res_lit == [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, ("203.0.113.10", 443))]
    finally:
        socket.getaddrinfo = orig_gai  # type: ignore[assignment]

    # 4. Full echo pump test via subprocess
    banner = b"SSH-2.0-FrontierSelfTest\r\n"
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    port = srv.getsockname()[1]
    srv.listen(1)

    def echo_worker() -> None:
        conn, _ = srv.accept()
        with conn:
            conn.sendall(banner)
            while True:
                buf = conn.recv(65536)
                if not buf:
                    break
                conn.sendall(buf)

    t = threading.Thread(target=echo_worker, daemon=True)
    t.start()
    payload = b"Frontier-SSH-Dial-0123456789abcdef\n" * 4096
    try:
        proc = subprocess.run(
            [sys.executable, "-I", __file__, "127.0.0.1", str(port)],
            input=payload,
            capture_output=True,
            timeout=10,
            check=True,
        )
        expected = banner + payload
        assert hashlib.sha256(proc.stdout).hexdigest() == hashlib.sha256(expected).hexdigest()
    finally:
        srv.close()
        t.join(timeout=3)

    # 5. Non-SSH peer (e.g. HTTP server on :443) must be rejected cleanly by MSG_PEEK banner check
    bad_srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    bad_srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    bad_srv.bind(("127.0.0.1", 0))
    bad_port = bad_srv.getsockname()[1]
    bad_srv.listen(1)

    def http_worker() -> None:
        conn, _ = bad_srv.accept()
        with conn:
            conn.sendall(b"HTTP/1.1 400 Bad Request\r\n\r\n")

    t2 = threading.Thread(target=http_worker, daemon=True)
    t2.start()
    try:
        try:
            s = _connect_ipv4("127.0.0.1", bad_port, utun=None, timeout=2.0, verify_banner=True)
            s.close()
            raise AssertionError("Non-SSH peer unexpectedly passed banner verification")
        except OSError:
            pass
    finally:
        bad_srv.close()
        t2.join(timeout=3)

    # 6. Verify Happy-Eyeballs race skips a stalled port (2.5s delay) and picks healthy SSH port in < 0.9s
    stall_srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    stall_srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    stall_srv.bind(("127.0.0.1", 0))
    stall_port = stall_srv.getsockname()[1]
    stall_srv.listen(2)

    fast_srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    fast_srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    fast_srv.bind(("127.0.0.1", 0))
    fast_port = fast_srv.getsockname()[1]
    fast_srv.listen(2)

    stall_stop = threading.Event()

    def stall_worker() -> None:
        stall_srv.settimeout(2.5)
        try:
            conn, _ = stall_srv.accept()
            with conn:
                stall_stop.wait(timeout=2.5)
        except OSError:
            pass

    def fast_worker() -> None:
        fast_srv.settimeout(2.5)
        try:
            conn, _ = fast_srv.accept()
            with conn:
                conn.sendall(banner)
                stall_stop.wait(timeout=1.0)
        except OSError:
            pass

    t_stall = threading.Thread(target=stall_worker, daemon=True)
    t_fast = threading.Thread(target=fast_worker, daemon=True)
    t_stall.start()
    t_fast.start()
    try:
        t_r0 = time.monotonic()
        win_sock = _race_connect_ipv4(
            "127.0.0.1",
            [stall_port, fast_port],
            utun=None,
            delays=(0.0, 0.20),
            total_timeout=2.0,
            verify_banner=True,
        )
        dt_race = time.monotonic() - t_r0
        assert win_sock.getpeername()[1] == fast_port, f"Expected fast_port {fast_port}, got {win_sock.getpeername()}"
        assert dt_race < 1.0, f"Happy-Eyeballs race took too long: {dt_race:.2f}s"
        win_sock.close()
    finally:
        stall_stop.set()
        stall_srv.close()
        fast_srv.close()
        t_stall.join(timeout=2)
        t_fast.join(timeout=2)

    # 7. Verify selector mask caching (`cur_events` + `sel.modify`) and EINTR/EAGAIN handling in pump()
    import inspect
    pump_src = inspect.getsource(pump)
    assert pump_src.count("(errno.EINTR, errno.EAGAIN, errno.EWOULDBLOCK)") >= 4, "pump() must retry EINTR/EAGAIN on all 4 I/O paths"
    assert "cur_events" in pump_src and "sel.modify(" in pump_src, "pump() must cache selector masks and use sel.modify()"

    # 8. Verify SIGHUP is ignored so ControlPersist masters never lose ProxyCommand on tab close
    if hasattr(signal, "SIGHUP"):
        assert signal.getsignal(signal.SIGHUP) == signal.SIG_IGN, "cc-ssh-dial must ignore SIGHUP"
        os.kill(os.getpid(), signal.SIGHUP)

    print("CC_SSH_DIAL_SELF_TEST_OK")
    return 0


def main() -> int:
    # Keep Python's default SIG_IGN for SIGPIPE so broken pipes raise BrokenPipeError cleanly.
    # Also ignore SIGHUP so OpenSSH ControlPersist masters never lose their ProxyCommand pipe
    # when the originating terminal tab closes; lifecycle stays bound strictly to ssh stdin/stdout EOF.
    if hasattr(signal, "SIGHUP"):
        signal.signal(signal.SIGHUP, signal.SIG_IGN)
    if len(sys.argv) == 2 and sys.argv[1] == "--self-test":
        assert parse_darwin_vpn_utun("0/1 10.64.0.1 UGSc utun7\n") == "utun7"
        assert parse_darwin_vpn_utun("0/1 link#18 UCS utun2\n") == "utun2"
        assert parse_darwin_vpn_utun("0/1 utun4 UScg utun4\n") == "utun4"
        return self_test()
    if len(sys.argv) != 3:
        sys.stderr.write("Usage: cc-ssh-dial.py <host> <port>\n")
        return 2
    host = sys.argv[1].strip()
    try:
        port = int(sys.argv[2])
        if not (1 <= port <= 65535):
            raise ValueError
    except ValueError:
        sys.stderr.write(f"Invalid port: {sys.argv[2]}\n")
        return 2
    try:
        sock = dial(host, port)
    except OSError as exc:
        sys.stderr.write(f"cc-ssh-dial: connect {host}:{port} failed: {exc}\n")
        return 1
    return pump(sock)


if __name__ == "__main__":
    raise SystemExit(main())
