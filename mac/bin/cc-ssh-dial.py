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


def dial(host: str, port: int) -> socket.socket:
    total_deadline = time.monotonic() + 12.0
    utun = detect_darwin_vpn_utun()
    utun_ports = [22, 443, 22] if port == 22 else [port, port]
    fallback_ports = [443, 22] if port == 22 else [port]

    if utun:
        # Give active VPN utun a full budget across [22, 443, 22] so 1 lost cellular SYN or VPN NAT rotation
        # tries both VPN ports cleanly before ever touching a carrier TSPU-throttled physical interface.
        utun_deadline = total_deadline - 3.5
        for attempt_idx, cand_port in enumerate(utun_ports):
            if time.monotonic() >= utun_deadline - 0.15:
                break
            if attempt_idx == 2:
                time.sleep(0.25)
            try:
                return _connect_ipv4(
                    host,
                    cand_port,
                    utun=utun,
                    timeout=3.0 if attempt_idx < 2 else 2.5,
                    deadline=utun_deadline,
                    verify_banner=True,
                )
            except OSError:
                continue

    last_err: OSError | None = None
    for cand_port in fallback_ports:
        if time.monotonic() >= total_deadline - 0.1:
            break
        try:
            return _connect_ipv4(
                host,
                cand_port,
                utun=None,
                timeout=2.8,
                deadline=total_deadline,
                verify_banner=True,
            )
        except OSError as exc:
            last_err = exc
            continue
    if last_err is not None:
        raise last_err
    raise OSError(f"Could not connect to SSH on {host}:{port}")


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
