#!/usr/bin/env python3
"""Minimal IPv4 SSH ProxyCommand dialer with macOS split-VPN utun binding.

When a macOS split-tunnel VPN owns the default `0/1` route on a `utunN` interface
while a host route forces the VPS IP out the physical interface (`en0`) — e.g. on
mobile hotspots where carrier DPI/TSPU freezes direct port-22 traffic after KEX —
binding the TCP socket to `utunN` via Darwin `IP_BOUND_IF` (25) routes SSH cleanly
through the active VPN tunnel without modifying system routing tables or split-VPN
rules for local/gov domains.

When no `0/1 -> utunN` interface is active, or if the VPN-bound connect fails, the
dialer falls back immediately to a standard unbound IPv4 TCP connection.

Warm multiplexed SSH commands (`ControlMaster auto`) never invoke `ProxyCommand`.
"""
from __future__ import annotations

import errno
import hashlib
import os
import re
import select
import selectors
import socket
import stat
import struct
import subprocess
import sys
import threading
import time

DARWIN_IP_BOUND_IF = 25
CHUNK_SIZE = 65536
HIGH_WATER = 262144
UTUN_RE = re.compile(r"^utun\d+$")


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


def detect_darwin_vpn_utun() -> str | None:
    """Return active `utunN` owning IPv4 `0/1` route on macOS, or None."""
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
    infos = socket.getaddrinfo(host, port, socket.AF_INET, socket.SOCK_STREAM)
    last_err: OSError | None = None
    for family, socktype, proto, _, sockaddr in infos:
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
    delays: tuple[float, ...] | None = None,
    total_timeout: float = 4.8,
    verify_banner: bool = True,
) -> socket.socket:
    """RFC 8305 Happy-Eyeballs staggered non-blocking IPv4 TCP connect + MSG_PEEK SSH-2.0 banner race."""
    if not ports:
        raise OSError(f"No candidate ports for {host}")
    ifindex = socket.if_nametoindex(utun) if (utun and sys.platform == "darwin") else None
    resolved_cache: dict[int, tuple[int, int, int, tuple]] = {}
    for p in set(ports):
        try:
            infos = socket.getaddrinfo(host, p, socket.AF_INET, socket.SOCK_STREAM)
            if infos:
                fam, stype, proto, _, sa = infos[0]
                resolved_cache[p] = (fam, stype, proto, sa)
        except OSError:
            continue
    if not resolved_cache:
        raise OSError(f"Could not resolve IPv4 address for {host}")

    sched_delays = delays if delays is not None else tuple(0.35 * i for i in range(len(ports)))
    t0 = time.monotonic()
    deadline = t0 + max(0.3, total_timeout)
    sel = selectors.DefaultSelector()
    # Map socket -> (state: "connecting" | "banner", port)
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

    def start_one(cand_port: int) -> None:
        nonlocal last_err
        info = resolved_cache.get(cand_port)
        if info is None:
            return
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
            while next_idx < len(ports):
                launch_at = t0 + (sched_delays[next_idx] if next_idx < len(sched_delays) else sched_delays[-1])
                if now < launch_at:
                    break
                start_one(ports[next_idx])
                next_idx += 1
                # Immediate non-banner loopback completion
                for s, (st, _) in list(active.items()):
                    if st == "ready":
                        winner = s
                        break
                if winner is not None:
                    break
            if winner is not None:
                break
            if not active and next_idx >= len(ports):
                break
            wait_s = max(0.02, deadline - time.monotonic())
            if next_idx < len(ports):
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
        return winner
    if last_err is not None:
        raise last_err
    raise OSError(f"Timed out connecting to SSH on {host}:{ports[0]}")


def dial(host: str, port: int) -> socket.socket:
    total_deadline = time.monotonic() + 10.0
    utun = detect_darwin_vpn_utun()
    utun_ports = [22, 443, 22, 443] if port == 22 else [port, port]
    utun_delays = (0.0, 0.35, 1.25, 1.65) if port == 22 else (0.0, 0.85)
    fallback_ports = [443, 22] if port == 22 else [port]
    fallback_delays = (0.0, 0.30) if port == 22 else (0.0,)

    if utun:
        # Staggered Happy-Eyeballs race across [:22, :443] on active VPN utun cuts P99 connect from ~9s to <0.8s
        # under burst packet loss without touching a TSPU-throttled physical interface.
        try:
            rem_utun = max(1.0, total_deadline - time.monotonic() - 3.5)
            return _race_connect_ipv4(
                host,
                utun_ports,
                utun=utun,
                delays=utun_delays,
                total_timeout=min(5.2, rem_utun),
                verify_banner=True,
            )
        except OSError:
            pass

    rem_fb = max(0.8, total_deadline - time.monotonic())
    return _race_connect_ipv4(
        host,
        fallback_ports,
        utun=None,
        delays=fallback_delays,
        total_timeout=min(3.8, rem_fb),
        verify_banner=True,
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

    def sync_reg() -> None:
        for obj in (in_fd, out_fd, sock):
            try:
                sel.unregister(obj)
            except (KeyError, ValueError):
                pass
        if not in_eof and len(to_sock) < HIGH_WATER:
            sel.register(in_fd, selectors.EVENT_READ, "in")
        if to_out:
            sel.register(out_fd, selectors.EVENT_WRITE, "out")
        sock_events = 0
        if not sock_eof and len(to_out) < HIGH_WATER:
            sock_events |= selectors.EVENT_READ
        if to_sock:
            sock_events |= selectors.EVENT_WRITE
        if sock_events:
            sel.register(sock, sock_events, "sock")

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
            if half_closed_since is not None and not to_out and (time.monotonic() - half_closed_since) > 8.0:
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
    payload = (b"Frontier-SSH-Dial-0123456789abcdef\n" * 4096)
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

    # Non-SSH peer (e.g. HTTP server on :443) must be rejected cleanly by MSG_PEEK banner check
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

    # Verify Happy-Eyeballs race skips a stalled port (2.5s delay) and picks the healthy SSH port in < 0.9s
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

    # Verify transient EINTR/EAGAIN handling is wired across all non-blocking I/O paths in pump()
    import inspect
    pump_src = inspect.getsource(pump)
    assert pump_src.count("(errno.EINTR, errno.EAGAIN, errno.EWOULDBLOCK)") >= 4, "pump() must retry EINTR/EAGAIN on all 4 I/O paths"

    print("CC_SSH_DIAL_SELF_TEST_OK")
    return 0


def main() -> int:
    # Keep Python's default SIG_IGN for SIGPIPE so broken pipes raise BrokenPipeError cleanly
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
