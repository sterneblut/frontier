#!/usr/bin/env python3
"""Sequential Stop hook orchestrator for Frontier VPS.

Solves the Claude Code 2.1.333+ parallel Stop hook race condition (documented in
https://code.claude.com/docs/en/hooks.md: "When an event fires, its matching hooks
run in parallel"):
  1. Runs PYRAMID stop_gate.decide(inp) FIRST (blocks unlooked visual/text/shell edits,
     forbidden completion wording, unverified claims, and harvests Telegram owner words).
  2. If stop_gate blocks, IMMEDIATELY emits {"decision": "block", ...} and NEVER forwards
     the unfinished draft to sapfir-architect (/hook/stop or /hook/any/stop).
  3. Only when stop_gate returns clean ([]) does it forward the finished turn to
     sapfir-architect on 127.0.0.1:<hookPort>.
"""
from __future__ import annotations

import json
import os
import sys
import urllib.error
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import common as C  # noqa: E402
import stop_gate as SG  # noqa: E402


def read_hook_secret() -> str:
    candidates = []
    if os.environ.get("ARCH_SECRETS_DIR"):
        candidates.append(os.path.join(os.environ["ARCH_SECRETS_DIR"], "hook.secret"))
    if os.environ.get("ARCH_STATE_DIR"):
        candidates.append(os.path.join(os.environ["ARCH_STATE_DIR"], "hook-secret"))
    candidates.extend([
        "/etc/architect-secrets/hook.secret",
        "/var/lib/architect/state/hook-secret",
    ])
    for path in candidates:
        try:
            with open(path, encoding="utf-8") as f:
                val = f.read().strip()
                if val:
                    return val
        except OSError:
            continue
    return ""


def resolve_state_dir() -> str:
    if os.environ.get("ARCH_STATE_DIR"):
        return os.environ["ARCH_STATE_DIR"]
    if os.environ.get("ARCH_DATA"):
        return os.path.join(os.environ["ARCH_DATA"], "state")
    return os.path.expanduser("~/.architect/state")


def architect_route(inp: dict) -> str:
    state_dir = resolve_state_dir()
    sid = inp.get("session_id") or ""
    try:
        with open(os.path.join(state_dir, "workers.json"), encoding="utf-8") as f:
            workers = json.load(f)
        if sid and sid in workers:
            return "/hook/stop"
    except Exception:
        pass
    return "/hook/any/stop"


def resolve_hook_port() -> str:
    if os.environ.get("ARCH_HOOK_PORT"):
        return os.environ["ARCH_HOOK_PORT"]
    cfg_path = os.environ.get("ARCH_CONFIG") or os.path.expanduser("~/.architect/config.local.json")
    try:
        with open(cfg_path, encoding="utf-8") as f:
            port = json.load(f).get("hookPort")
            if isinstance(port, int) and 1024 <= port <= 65535:
                return str(port)
    except Exception:
        pass
    return "47300"


def host_is_alive(pid_file: str) -> bool:
    try:
        pid = int(open(pid_file, encoding="utf-8").read().strip())
        if pid <= 1:
            return False
        os.kill(pid, 0)
        return True
    except (OSError, ValueError):
        return False


def forward_to_architect(inp: dict) -> dict | None:
    state_dir = resolve_state_dir()
    pid_file = os.path.join(state_dir, "host.pid")
    if not os.environ.get("ARCH_HOOK_FORCE_URL") and not host_is_alive(pid_file):
        return None
    secret = read_hook_secret()
    if not secret:
        return None
    port = resolve_hook_port()
    base_url = os.environ.get("ARCH_HOOK_FORCE_URL") or f"http://127.0.0.1:{port}"
    url = base_url.rstrip("/") + architect_route(inp)
    req = urllib.request.Request(
        url,
        data=json.dumps(inp, ensure_ascii=False).encode("utf-8"),
        headers={"content-type": "application/json", "x-arch-secret": secret},
        method="POST",
    )
    timeout = float(os.environ.get("ARCH_STOP_FORWARD_TIMEOUT", "7200"))
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace").strip()
            return json.loads(raw) if raw else None
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError):
        return None


def main() -> None:
    try:
        inp = C.read_input()
        # Step 1: Run PYRAMID stop_gate strictly FIRST
        reasons = SG.decide(inp)
        if reasons:
            C.append(os.path.join(C.BASE, "gates.jsonl"), {
                "ts": C.now(),
                "event": inp.get("hook_event_name") or "Stop",
                "session": (inp.get("session_id") or "")[:8],
                "cwd": inp.get("cwd"),
                "rules": [r for r, _ in reasons],
            })
            C.emit({"decision": "block", "reason": "\n".join(t for _, t in reasons)})
            return

        # Step 2: Only after stop_gate passes clean, notify Architect host
        arch_reply = forward_to_architect(inp)
        if isinstance(arch_reply, dict) and arch_reply:
            C.emit(arch_reply)
    except Exception:
        pass


if __name__ == "__main__":
    main()
