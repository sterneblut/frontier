#!/usr/bin/env python3
"""Fail-closed PreToolUse guard (`cc-tool-guard.py`) on the Linux VPS.

Installed at `/usr/local/bin/cc-tool-guard.py` (root:root 0755) and wired into
`/etc/claude-code/managed-settings.json`:
  1. Verifies `/usr/local/bin/cc-hygiene preflight` before every tool call in production
     so IPv4/IPv6/DNS/TZ/settings drift or direct `claude-real` invocations fail closed.
  2. Denies reads/writes/commands (including symlink & ~user indirections) targeting server
     hygiene, firewall, SSH, managed settings, OAuth credentials, dedicated GitHub SSH keys,
     or direct `claude-real` bypasses, without false-positiving on benign Grep patterns or
     normal Git/pytest commands.
  3. Provides defense-in-depth on `mcp__cua*` tool calls aligned with client `cc-cua-bridge.py`,
     denying interactions with Claude.app, all Anthropic domains, password managers/Keychain,
     local terminals, Frontier/CuaDriver, clipboard reads, and foreground focus stealing.
"""
from __future__ import annotations

import json
import os
import posixpath
import re
import subprocess
import sys

PROTECTED_PATH_PREFIXES = (
    "/etc/cc-hygiene",
    "/etc/nftables.conf",
    "/etc/claude-code",
    "/etc/ssh/sshd_config",
    "/opt/frontier",
    "/usr/local/bin/cc-hygiene",
    "/usr/local/bin/cc-tool-guard.py",
    "/usr/local/bin/cc-prompt-guard.py",
    "/usr/local/bin/claude",
    "/usr/local/lib/frontier/claude-real",
    "/home/claude/.claude/settings.json",
    "/home/claude/.claude/.credentials.json",
    "/home/claude/.ssh/id_",
)

PROTECTED_EXACT_ROOTS = {"/", "/etc", "/home/claude/.ssh"}

PROTECTED_BASENAME_RE = re.compile(
    r"(?:^|/)(?:\.credentials\.json|id_ed25519(?:_github)?|id_rsa|id_ecdsa)(?:$|\s|['\"`;&|])"
)

BASH_PROTECTED_RE = re.compile(
    r"(?:/etc/cc-hygiene|/etc/nftables\.conf|/etc/claude-code|/etc/ssh/sshd_config|"
    r"/opt/frontier|/usr/local/bin/cc-hygiene|/usr/local/bin/cc-tool-guard\.py|"
    r"/usr/local/bin/cc-prompt-guard\.py|/usr/local/lib/frontier/claude-real|"
    r"\.claude/settings\.json|\.claude/\.credentials\.json|\.ssh/id_(?:ed25519|rsa|ecdsa)|"
    r"(?:/home/claude|~(?:claude)?)/\.ssh(?:/|\s|$|['\"`;&|])|"
    r"(?:/home/claude|~(?:claude)?)/\.claude/\.cred)"
)

BASH_SYMLINK_PROTECTED_RE = re.compile(
    r"(?:^|[;&|(\n`])\s*(?:(?:sudo|command|exec|env)\s+(?:-[A-Za-z]+\s+|\w+=\S+\s+)*)*(?:/usr/bin/|/bin/)?ln\b"
    r"[^\n;&|]*(?:/etc(?:/|\s|$)|/opt/frontier|\.ssh(?:/|\s|$)|\.claude(?:/|\s|$))"
)

BASH_PRIV_CMD_RE = re.compile(
    r"(?:^|[;&|(\n`])\s*(?:(?:sudo|command|exec|env)\s+(?:-[A-Za-z]+\s+|\w+=\S+\s+)*)*"
    r"(?:/usr/sbin/|/sbin/|/usr/bin/|/bin/)?(?:nft|nftables|iptables|ip6tables|chattr|sysctl)\b"
)

CUA_FORBIDDEN_APPS_RE = re.compile(
    r"\b(?:claude(?:\.app)?|com\.anthropic\.claudefordesktop|1password|bitwarden|"
    r"keepass(?:xc)?|keychain(?:\s+access)?|com\.apple\.keychainaccess|"
    r"com\.apple\.passwords|lastpass|dashlane|nordpass|proton\s*pass|"
    r"frontier(?:\.app)?|com\.frontier\.menubar|cuadriver(?:\.app)?|com\.trycua\.driver|"
    r"system\s+settings|system\s+preferences|com\.apple\.systempreferences|"
    r"script\s+editor|automator|shortcuts)\b",
    re.I,
)

CUA_TERMINAL_APPS_RE = re.compile(
    r"\b(?:terminal(?:\.app)?|com\.apple\.terminal|ghostty|com\.mitchellh\.ghostty|"
    r"wezterm|com\.github\.wez\.wezterm|iterm2?|com\.googlecode\.iterm2|"
    r"kitty|net\.kovidgoyal\.kitty|alacritty|org\.alacritty|warp|dev\.warp\.warp-stable)\b",
    re.I,
)

CUA_FORBIDDEN_URLS_RE = re.compile(
    r"(?:https?://)?(?:[a-z0-9-]+\.)?(?:claude\.ai|claude\.com|anthropic\.com|clau\.de|anthropic\.io|claude\.gg)(?:[:/?#]|$)",
    re.I,
)

CUA_BLOCKED_TOOLS = {
    "bring_to_front",
    "clipboard_read",
    "browser_set_input_files",
    "replay_trajectory",
    "get_desktop_state",
}

CUA_APP_KEYS = (
    "app",
    "app_name",
    "target_app",
    "bundle_id",
    "bundle_identifier",
    "app_id",
    "application",
    "process_name",
    "window_title",
    "title",
    "launch",
    "name",
)

CUA_URL_KEYS = ("url", "target_url", "href", "navigate_url", "urls")


def _is_installed() -> bool:
    return os.path.realpath(__file__).startswith("/usr/local/bin/")


def deny(reason: str) -> int:
    print(
        json.dumps(
            {
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": "deny",
                    "permissionDecisionReason": f"Frontier security guard: {reason}",
                }
            },
            ensure_ascii=False,
        )
    )
    return 0


def verify_production_hygiene(cwd: str) -> str | None:
    installed = _is_installed()
    if not installed and os.environ.get("CC_TOOL_GUARD_NO_HYGIENE") == "1":
        return None
    has_cfg = os.path.isfile("/etc/cc-hygiene/config.env")
    has_bin = os.path.isfile("/usr/local/bin/cc-hygiene")
    if not has_cfg or not has_bin:
        if installed:
            return "cc-hygiene binary or config missing in production"
        return None
    run_cwd = cwd if (cwd and os.path.isdir(cwd)) else None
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
        return (r.stderr or r.stdout or f"cc-hygiene exited {r.returncode}").strip()[:240]
    except Exception as exc:
        return f"cc-hygiene check failed: {exc}"


def _candidate_variants(raw: str, cwd: str) -> list[str]:
    s = raw.strip()
    if not s:
        return []
    forms: list[str] = []
    if s == "~" or s == "~claude":
        forms.append("/home/claude")
    elif s.startswith("~/"):
        forms.append("/home/claude/" + s[2:])
    elif s.startswith("~claude/"):
        forms.append("/home/claude/" + s[len("~claude/"):])
    exp = os.path.expanduser(s)
    if exp not in forms:
        forms.append(exp)
    if s not in forms:
        forms.append(s)

    out: list[str] = []
    for f in forms:
        if not f.startswith("/") and cwd:
            f = posixpath.join(cwd, f)
        norm = posixpath.normpath(f)
        if norm not in out:
            out.append(norm)
        try:
            real = os.path.realpath(norm)
            if real:
                if real not in out:
                    out.append(real)
                if sys.platform == "darwin" and real.startswith("/private/"):
                    unpriv = real[len("/private"):]
                    if unpriv not in out:
                        out.append(unpriv)
        except OSError:
            pass
    return out


def _matches_protected(norm: str) -> bool:
    for pref in PROTECTED_PATH_PREFIXES:
        if pref.endswith("_"):
            if norm.startswith(pref):
                return True
        elif norm == pref or norm.startswith(pref + "/"):
            return True
    if norm in PROTECTED_EXACT_ROOTS:
        return True
    if PROTECTED_BASENAME_RE.search(norm):
        return True
    return False


def _is_protected_path(raw: str, cwd: str) -> str | None:
    for cand in _candidate_variants(raw, cwd):
        if _matches_protected(cand):
            return cand
    return None


def _check_app_value(val: str, allow_terminals: bool) -> str | None:
    if CUA_FORBIDDEN_APPS_RE.search(val):
        return f"CUA interaction with '{val}' is blocked"
    if not allow_terminals and CUA_TERMINAL_APPS_RE.search(val):
        return f"CUA interaction with terminal '{val}' is blocked"
    return None


def check_cua_tool(tool_name: str, tool_input: dict) -> str | None:
    short = tool_name.split("__")[-1].lower()
    if short in CUA_BLOCKED_TOOLS:
        return f"CUA tool '{short}' is blocked"
    allow_terminals = os.environ.get("FRONTIER_CUA_ALLOW_TERMINALS") == "1"

    def _inspect_dict(d: dict) -> str | None:
        act = str(d.get("action") or d.get("tool") or "").strip().lower()
        if act in CUA_BLOCKED_TOOLS:
            return f"CUA action '{act}' is blocked"
        if d.get("focus") is True or d.get("foreground_fallback") is True:
            return "foreground focus stealing is blocked"
        dm = d.get("delivery_mode")
        if isinstance(dm, str) and dm.strip() and dm.strip().lower() != "background":
            return f"delivery_mode='{dm}' is blocked (background only)"
        for app_key in CUA_APP_KEYS:
            val = d.get(app_key)
            if isinstance(val, str) and val.strip():
                hit = _check_app_value(val, allow_terminals)
                if hit:
                    return hit
        for url_key in CUA_URL_KEYS:
            val = d.get(url_key)
            if isinstance(val, str) and CUA_FORBIDDEN_URLS_RE.search(val):
                return "CUA navigation to restricted authenticated web session is blocked"
            if isinstance(val, list):
                for u in val:
                    if isinstance(u, str) and CUA_FORBIDDEN_URLS_RE.search(u):
                        return "CUA navigation to restricted authenticated web session is blocked"
        for k, v in d.items():
            if k in ("text", "type_text", "value", "label", "wait_for"):
                continue
            if isinstance(v, dict):
                hit = _inspect_dict(v)
                if hit:
                    return hit
            elif isinstance(v, list):
                for item in v:
                    if isinstance(item, dict):
                        hit = _inspect_dict(item)
                        if hit:
                            return hit
        return None

    return _inspect_dict(tool_input)


def evaluate(data: dict) -> str | None:
    tool_name = str(data.get("tool_name") or "")
    tool_input = data.get("tool_input")
    if not isinstance(tool_input, dict):
        tool_input = {}
    cwd = str(data.get("cwd") or "")

    hyg_err = verify_production_hygiene(cwd)
    if hyg_err:
        return "server environment verification failed; ask the user to run 'frontier status'"

    if tool_name in ("Read", "Edit", "Write", "MultiEdit", "NotebookEdit"):
        for key in ("file_path", "path", "notebook_path"):
            val = tool_input.get(key)
            if isinstance(val, str) and val.strip():
                hit = _is_protected_path(val, cwd)
                if hit:
                    return f"access to protected path '{hit}' is denied"
    elif tool_name == "Glob":
        for key in ("path", "pattern"):
            val = tool_input.get(key)
            if isinstance(val, str) and val.strip():
                hit = _is_protected_path(val, cwd)
                if hit:
                    return f"access to protected path '{hit}' is denied"
        base_p = str(tool_input.get("path") or cwd or "")
        pat = tool_input.get("pattern")
        if isinstance(pat, str) and pat.strip():
            joined = posixpath.join(base_p, pat) if base_p else pat
            hit = _is_protected_path(joined, cwd)
            if hit:
                return f"access to protected path '{hit}' is denied"
    elif tool_name == "Grep":
        # Inspect only path and glob (NEVER the regex `pattern`, which may legitimately search for "/etc" or "id_ed25519")
        for key in ("path", "glob"):
            val = tool_input.get(key)
            if isinstance(val, str) and val.strip():
                hit = _is_protected_path(val, cwd)
                if hit:
                    return f"access to protected path '{hit}' is denied"
        base_p = str(tool_input.get("path") or cwd or "")
        glb = tool_input.get("glob")
        if isinstance(glb, str) and glb.strip():
            joined = posixpath.join(base_p, glb) if base_p else glb
            hit = _is_protected_path(joined, cwd)
            if hit:
                return f"access to protected path '{hit}' is denied"

    if tool_name == "Bash":
        cmd = str(tool_input.get("command") or "")
        if BASH_PROTECTED_RE.search(cmd) or BASH_SYMLINK_PROTECTED_RE.search(cmd):
            return "command references a protected system configuration or credential path"
        if BASH_PRIV_CMD_RE.search(cmd):
            return "command attempts to modify firewall, immutability, or kernel network settings"

    if tool_name.startswith("mcp__cua"):
        cua_err = check_cua_tool(tool_name, tool_input)
        if cua_err:
            return cua_err

    return None


def main() -> int:
    try:
        data = json.load(sys.stdin)
    except Exception:
        hyg_err = verify_production_hygiene("")
        if hyg_err:
            return deny("server environment verification failed; ask the user to run 'frontier status'")
        if _is_installed():
            return deny("malformed PreToolUse hook payload")
        return 0
    if not isinstance(data, dict):
        if _is_installed():
            return deny("invalid PreToolUse hook payload")
        return 0
    err = evaluate(data)
    if err:
        return deny(err)
    return 0


if __name__ == "__main__":
    sys.exit(main())
