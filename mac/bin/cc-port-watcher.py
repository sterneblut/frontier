#!/usr/bin/env python3
"""VPS status probe and automatic localhost dev-port forwarder (`cc-port-watcher.py`).

Runs one lightweight SSH probe every 4 seconds over the warm ControlMaster to:
  1) discover TCP dev ports listening on IPv4 (127.0.0.1/0.0.0.0) or dual-stack IPv6
     (:: / ::ffff:127.0.0.1 when bindv6only=0) under `claude` on the VPS and forward them
     to client `127.0.0.1:<port>` via `ssh -O forward` / `ssh -O cancel`
     (evicting phantom forwards if ControlMaster restarted and skipping protected/busy ports);
  2) collect root-verified `/run/cc-hygiene/preflight.ok` state, active `tmux` sessions,
     Architect/tg-proxy systemd states, VPS disk free GiB, load, Mutagen status/conflicts, and RTT;
  3) atomically write `~/.frontier/runtime-status.json` (`0600`) so `Frontier.app` and
     `frontier status` open immediately without spawning SSH on every click.
"""
from __future__ import annotations

import errno
import json
import os
import re
import shlex
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

SSH_ALIAS = os.environ.get("CC_SSH_ALIAS") or "frontier-vps"
FRONTIER_DIR = Path.home() / ".frontier"
PORTS_STATE_FILE = FRONTIER_DIR / "mirrored-ports.json"
RUNTIME_STATUS_FILE = FRONTIER_DIR / "runtime-status.json"
TARGET_ENV_FILE = FRONTIER_DIR / "target.env"
POLL_SEC = float(os.environ.get("CC_PORT_POLL_SEC") or "2.0")

DEFAULT_PROTECTED_PORTS = {9222, 9229, 10880, 47300, 47301}
IPV4_BIND_HEX = ("0100007F", "00000000")
# Only :: (dual-stack when bindv6only=0) and ::ffff:127.0.0.1 accept IPv4 127.0.0.1 connections
IPV6_DUAL_BIND_HEX = (
    "00000000000000000000000000000000",
    "0000000000000000FFFF00000100007F",
)

REMOTE_PROBE_PY = r"""
import json, os, shutil, subprocess, time

uid = os.getuid()
v4_ports = set()
v6_ports = set()

def scan_proc(path, allowed_hex, dest):
    try:
        with open(path, 'r') as f:
            next(f, None)
            for line in f:
                parts = line.split()
                if len(parts) < 8:
                    continue
                try:
                    local_addr, state, sock_uid = parts[1], parts[3], int(parts[7])
                    if state != '0A' or sock_uid != uid:
                        continue
                    ip_hex, port_hex = local_addr.split(':')
                    port = int(port_hex, 16)
                    if ip_hex.upper() in allowed_hex and 1024 <= port <= 65535:
                        dest.add(port)
                except (ValueError, IndexError):
                    continue
    except OSError:
        pass

scan_proc('/proc/net/tcp', ('0100007F', '00000000'), v4_ports)
bindv6only = "1"
try:
    bindv6only = open('/proc/sys/net/ipv6/bindv6only').read().strip()
except OSError:
    bindv6only = "0"
if bindv6only == "0":
    scan_proc('/proc/net/tcp6', (
        '00000000000000000000000000000000',
        '0000000000000000FFFF00000100007F',
    ), v6_ports)
else:
    scan_proc('/proc/net/tcp6', ('0000000000000000FFFF00000100007F',), v6_ports)

ports = v4_ports | v6_ports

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

tmux_sessions = []
tmux_clients = 0
try:
    r = subprocess.run(["tmux", "list-sessions", "-F", "#{session_name}"], capture_output=True, text=True, timeout=2)
    if r.returncode == 0:
        tmux_sessions = [s.strip() for s in r.stdout.splitlines() if s.strip()]
    rc = subprocess.run(["tmux", "list-clients", "-F", "#{client_tty}"], capture_output=True, text=True, timeout=2)
    if rc.returncode == 0:
        tmux_clients = len([c for c in rc.stdout.splitlines() if c.strip()])
except Exception:
    pass

def unit_state(name):
    try:
        r = subprocess.run(["systemctl", "is-active", name], capture_output=True, text=True, timeout=2)
        return (r.stdout.strip() or "inactive")
    except Exception:
        return "unknown"

usage = shutil.disk_usage("/")
load1 = os.getloadavg()[0] if hasattr(os, "getloadavg") else 0.0

claude_procs = 0
try:
    for entry in os.listdir("/proc"):
        if not entry.isdigit():
            continue
        try:
            st = os.stat(f"/proc/{entry}")
            if st.st_uid != uid:
                continue
            comm = open(f"/proc/{entry}/comm", encoding="utf-8", errors="ignore").read().strip()
            if comm in ("claude", "claude-real"):
                claude_procs += 1
        except OSError:
            continue
except OSError:
    pass

cred_path = "/home/claude/.claude/.credentials.json"
claude_logged_in = False
try:
    claude_logged_in = os.path.isfile(cred_path) and os.path.getsize(cred_path) > 10
except OSError:
    claude_logged_in = False

print(json.dumps({
    "ports": sorted(ports),
    "hygieneOk": hyg_ok,
    "hygieneLine": hyg_line,
    "hygieneAgeSec": hyg_age,
    "tmuxSessions": tmux_sessions,
    "tmuxClientsCount": tmux_clients,
    "claudeProcesses": claude_procs,
    "claudeLoggedIn": claude_logged_in,
    "architectState": unit_state("sapfir-architect.service"),
    "tgProxyState": unit_state("sapfir-tg-proxy.service"),
    "diskFreeGb": round(usage.free / (1024 ** 3), 1),
    "load1": round(load1, 2),
}))
""".strip()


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
    """Detect whether ANY local IPv4/IPv6 listener (including 0.0.0.0 / ::) occupies <port>.

    Deliberately omits SO_REUSEADDR so macOS/BSD wildcard listeners (0.0.0.0:<port> / :::<port>)
    are detected and never silently shadowed by SSH -L 127.0.0.1:<port> forwards.
    """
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
    """Check specifically whether 127.0.0.1:<port> is actively accepting connections (phantom-forward eviction)."""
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


def is_tcp_reachable(host: str, port: int = 22, timeout: float = 1.5) -> bool:
    if not host:
        return False
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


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


def run_remote_probe() -> tuple[bool, int | None, dict]:
    t0 = time.perf_counter()
    try:
        r = subprocess.run(
            ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=4", SSH_ALIAS, "python3 -"],
            input=REMOTE_PROBE_PY,
            capture_output=True,
            text=True,
            timeout=6,
        )
        rtt_ms = int((time.perf_counter() - t0) * 1000)
        if r.returncode != 0 or not r.stdout.strip():
            return False, None, {}
        return True, rtt_ms, json.loads(r.stdout.strip())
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
    try:
        r = subprocess.run(["mutagen", "sync", "list"], capture_output=True, text=True, timeout=3)
        return parse_mutagen_status(r.stdout)
    except Exception:
        return "Stopped"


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
    if home_dir is None:
        try:
            r = subprocess.run(["ps", "auxww"], capture_output=True, text=True, timeout=2)
            if r.returncode == 0:
                for line in r.stdout.splitlines():
                    if "ssh" in line:
                        continue
                    if (
                        "Claude.app/Contents/Helpers/chrome-native-host" in line
                        or ".claude/chrome/chrome-native-host" in line
                        or "/Applications/Claude.app/Contents/MacOS/Claude" in line
                    ):
                        return False
        except Exception:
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


def main() -> None:
    forwarded: set[int] = load_initial_forwarded()
    once = "--once" in sys.argv
    local_tick = 0
    mut_status = "Checking..."
    q_active = False
    consecutive_failures = 0
    last_heal_ts = 0.0

    while True:
        tenv = load_target_env()
        target_ip = tenv.get("CC_EXPECTED_IPV4", "")
        target_loc = tenv.get("CC_EXPECTED_CF_LOC", "VPS")
        protected = load_protected_ports(tenv)

        online, rtt_ms, data = run_remote_probe()
        if online:
            consecutive_failures = 0
        else:
            consecutive_failures += 1
            now_mono = time.monotonic()
            # Headless stale-ControlMaster recovery (works on Linux & when Frontier.app is closed)
            if not once and consecutive_failures >= 2 and target_ip and (now_mono - last_heal_ts) >= 15.0:
                if is_tcp_reachable(target_ip, 22, timeout=1.5):
                    last_heal_ts = now_mono
                    shell_bin = resolve_shell_helper()
                    if shell_bin is not None:
                        try:
                            subprocess.run(
                                [str(shell_bin), "--reconnect", "--force", "--no-restart-watcher"],
                                stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL,
                                timeout=12,
                            )
                        except (subprocess.TimeoutExpired, OSError):
                            pass
                    online, rtt_ms, data = run_remote_probe()
                    if online:
                        consecutive_failures = 0
        vps_ports = filter_allowed_ports(data.get("ports", []), protected) if online else set()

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
            q_active = local_quarantine_active()
            # Keep background tunnel error log bounded in-place so launchd's open O_APPEND fd keeps writing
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
        now_ts = int(time.time())

        atomic_write_json(PORTS_STATE_FILE, {"ports": sorted(forwarded), "ts": now_ts})
        atomic_write_json(
            RUNTIME_STATUS_FILE,
            {
                "online": online,
                "rttMs": rtt_ms,
                "targetIp": target_ip or "—",
                "targetLoc": target_loc,
                "hygieneOk": hyg_ok,
                "hygieneSummary": hyg_summary,
                "mutagenStatus": mut_status,
                "quarantineActive": q_active,
                "mirroredPorts": sorted(forwarded),
                "vpsAgentsCount": len(tmux_sessions),
                "claudeProcesses": data.get("claudeProcesses") if online else 0,
                "claudeLoggedIn": bool(data.get("claudeLoggedIn", False)) if online else None,
                "tmuxSessions": tmux_sessions,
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
        time.sleep(POLL_SEC)


if __name__ == "__main__":
    main()
