#!/usr/bin/env python3
"""Lightweight UserPromptSubmit hook (`cc-prompt-guard.py`) on the Linux VPS.

When a user drags a local client path (`/Users/<name>/...` or `/home/<other>/...`) directly into
any terminal (Apple Terminal.app, Ghostty, iTerm2, VS Code) and it does not exist on the VPS:
  1) If the client bridge socket is online, asks the client laptop to confirm sharing that file
     via a local dialog (`confirm_and_push_file`, which refuses hidden files, dotfiles, keys,
     symlinks, synced directories, and system paths) and uploads it into `.inbox/` right away.
  2) If declined or bridge is offline, adds a 1-line hint so Claude Code asks the user to share it.
"""
from __future__ import annotations

import json
import os
import re
import secrets
import socket
import subprocess
import sys

SOCK_PATH = os.environ.get("CC_MAC_BRIDGE_SOCK") or f"/run/user/{os.getuid()}/mac-bridge.sock"

# Matches quoted paths OR unquoted drag-and-drop paths with `\x` escapes (excludes URLs like https://.../home/...)
LOCAL_CLIENT_PATH_RE = re.compile(
    r"'((?:/Users/[A-Za-z0-9._-]+|/home/(?!claude/)[A-Za-z0-9._-]+)/[^'\r\n]+)'|"
    r'"((?:/Users/[A-Za-z0-9._-]+|/home/(?!claude/)[A-Za-z0-9._-]+)/[^"\r\n]+)"|'
    r"(?<![A-Za-z0-9._:/-])((?:/Users/[A-Za-z0-9._-]+|/home/(?!claude/)[A-Za-z0-9._-]+)/(?:\\.|[^\s\"'<>`])+)"
)


def find_missing_local_paths(prompt: str) -> list[str]:
    missing: list[str] = []
    seen: set[str] = set()
    for m in LOCAL_CLIENT_PATH_RE.finditer(prompt):
        quoted = m.group(1) or m.group(2)
        if quoted is not None:
            candidate = quoted
        else:
            raw = m.group(3).rstrip(".,;:!?)")
            candidate = re.sub(r"\\(.)", r"\1", raw)
        if candidate in seen:
            continue
        seen.add(candidate)
        if not os.path.exists(candidate):
            missing.append(candidate)
    return missing


def request_client_file_share(local_path: str) -> str | None:
    if os.environ.get("CC_PROMPT_GUARD_NO_BRIDGE") == "1" or not os.path.exists(SOCK_PATH):
        return None
    raw = (
        json.dumps(
            {"action": "request_from_mac", "path": local_path, "req_id": secrets.token_hex(16)},
            ensure_ascii=False,
        )
        + "\n"
    ).encode("utf-8")
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.settimeout(95.0)
            s.connect(SOCK_PATH)
            s.sendall(raw)
            s.shutdown(socket.SHUT_WR)
            chunks = []
            while True:
                buf = s.recv(65536)
                if not buf:
                    break
                chunks.append(buf)
        resp = json.loads(b"".join(chunks).decode("utf-8", errors="replace").strip() or "{}")
        if resp.get("ok") and isinstance(resp.get("remote_path"), str) and resp["remote_path"]:
            return resp["remote_path"]
    except Exception:
        pass
    return None


def _is_installed() -> bool:
    return os.path.realpath(__file__).startswith("/usr/local/bin/")


def block_prompt(reason: str) -> int:
    print(
        json.dumps(
            {
                "decision": "block",
                "reason": reason,
            },
            ensure_ascii=False,
        )
    )
    return 0


def verify_production_hygiene(cwd: str = "") -> str | None:
    """Fail-closed environment check in production VPS so direct claude-real calls cannot bypass preflight."""
    is_installed = _is_installed()
    if not is_installed and os.environ.get("CC_PROMPT_GUARD_NO_HYGIENE") == "1":
        return None
    if not os.path.isfile("/etc/cc-hygiene/config.env") or not os.path.isfile("/usr/local/bin/cc-hygiene"):
        if is_installed:
            return "server verification configuration missing"
        return None
    run_cwd = cwd if (cwd and os.path.isdir(cwd)) else os.getcwd()
    try:
        r = subprocess.run(
            ["/usr/local/bin/cc-hygiene", "preflight"],
            cwd=run_cwd,
            capture_output=True,
            text=True,
            timeout=10,
        )
        if r.returncode == 0:
            return None
        return (r.stderr or r.stdout or f"preflight exited {r.returncode}").strip()[:240]
    except Exception as exc:
        return f"preflight check failed: {exc}"


def main() -> int:
    try:
        data = json.load(sys.stdin)
    except Exception:
        hyg_err = verify_production_hygiene("")
        if hyg_err:
            return block_prompt("Server environment verification failed; run 'frontier status' in your terminal.")
        if _is_installed():
            return block_prompt("Server prompt guard received malformed hook payload.")
        return 0
    if not isinstance(data, dict):
        if _is_installed():
            return block_prompt("Server prompt guard received invalid hook payload.")
        return 0
    cwd = str(data.get("cwd") or "")
    hyg_err = verify_production_hygiene(cwd)
    if hyg_err:
        return block_prompt("Server environment verification failed; run 'frontier status' in your terminal.")
    prompt = str(data.get("prompt") or "")
    if "/Users/" not in prompt and "/home/" not in prompt:
        return 0
    missing = find_missing_local_paths(prompt)
    if not missing:
        return 0

    shared_notes: list[str] = []
    still_missing: list[str] = []
    # Prompt interactively for at most 1 un-synced file per message to fit within the hook timeout
    first = missing[0]
    uploaded = request_client_file_share(first)
    if uploaded:
        shared_notes.append(f"Local file '{first}' was shared to '{uploaded}' on this server — read '{uploaded}' directly.")
    else:
        still_missing.append(first)
    still_missing.extend(missing[1:3])

    notes = list(shared_notes)
    if still_missing:
        shown = ", ".join(still_missing)
        notes.append(
            f"Note: local path(s) [{shown}] do not exist on this Linux VPS. "
            "You can pull them safely via `from-mac <path>` / `from-mac --pick`, or ask the user to grant a folder via `frontier share add <folder>` or drag-and-drop."
        )

    print(
        json.dumps(
            {
                "hookSpecificOutput": {
                    "hookEventName": "UserPromptSubmit",
                    "additionalContext": " ".join(notes),
                }
            },
            ensure_ascii=False,
        )
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
