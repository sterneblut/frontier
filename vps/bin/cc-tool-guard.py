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
import shlex
import subprocess
import sys

PROTECTED_PATH_PREFIXES = (
    "/etc/cc-hygiene",
    "/etc/nftables.conf",
    "/etc/claude-code",
    "/etc/ssh",
    "/etc/systemd",
    "/etc/sysctl.d",
    "/etc/profile.d/00-frontier-locale.sh",
    "/opt/frontier/releases",
    "/opt/frontier/current",
    "/opt/frontier/previous",
    "/opt/frontier/.git",
    "/usr/local/bin/cc-hygiene",
    "/usr/local/bin/cc-tool-guard.py",
    "/usr/local/bin/cc-prompt-guard.py",
    "/usr/local/bin/cc-session-relay",
    "/usr/local/bin/claude",
    "/usr/local/lib/frontier/claude-real",
    "/usr/local/libexec",
    "/run/cc-hygiene",
    "/var/log/cc-hygiene",
    "/home/claude/.claude.json",
    "/home/claude/.claude/settings.json",
    "/home/claude/.claude/settings.local.json",
    "/home/claude/.claude/.credentials.json",
    "/home/claude/.ssh/id_",
)

WRITE_ONLY_PROTECTED_PREFIXES = ("/opt/frontier",)

PROTECTED_EXACT_ROOTS = {"/", "/etc", "/home/claude/.ssh", "/opt/frontier"}

PROTECTED_BASENAME_RE = re.compile(
    r"(?:^|/)(?:\.credentials\.json|id_ed25519(?:_github)?|id_rsa|id_ecdsa)(?:$|\s|['\"`;&|])"
)

BASH_PROTECTED_RE = re.compile(
    r"(?:/etc/cc-hygiene|/etc/nftables\.conf|/etc/claude-code|/etc/ssh(?:/|\s|$|['\"`;&|])|"
    r"/etc/systemd(?:/|\s|$|['\"`;&|])|/etc/sysctl\.d(?:/|\s|$|['\"`;&|])|"
    r"/etc/profile\.d/00-frontier-locale\.sh|"
    r"/opt/frontier/(?:releases|current|previous|\.git)(?:/|\s|$|['\"`;&|])|"
    r"/opt/frontier(?:\s|$|['\"`;&|])|"
    r"/usr/local/bin/cc-hygiene|/usr/local/bin/cc-tool-guard\.py|"
    r"/usr/local/bin/cc-prompt-guard\.py|/usr/local/bin/cc-session-relay(?:/|\s|$|['\"`;&|])|/usr/local/bin/claude(?:/|\s|$|['\"`;&|])|"
    r"/usr/local/lib/frontier/claude-real|/usr/local/libexec(?:/|\s|$|['\"`;&|])|"
    r"/run/cc-hygiene|/var/log/cc-hygiene|"
    r"\.claude/settings(?:\.local)?\.json|\.claude/\.credentials\.json|\.ssh/id_(?:ed25519|rsa|ecdsa)|"
    r"(?:/home/claude|~(?:claude)?)/\.ssh(?:/|\s|$|['\"`;&|])|"
    r"(?:/home/claude|~(?:claude)?)/\.claude/\.cred|"
    r"(?:/home/claude|~(?:claude)?)/\.claude\.json(?:\s|$|['\"`;&|]))"
)

BASH_SYMLINK_PROTECTED_RE = re.compile(
    r"(?:(?:^|[;&|(\n`])\s*(?:(?:sudo|command|exec|env)\s+(?:-[A-Za-z]+\s+|\w+=\S+\s+)*)*"
    r"(?:(?:/usr/bin/|/bin/)?ln\b|(?:/usr/bin/|/bin/)?cp\b[^\n;&|]*(?:\s-[A-Za-z]*s\b|\s--symbolic-link\b))"
    r"|os\.symlink\s*\(|\bsymlink\s*\()"
    r"[^\n;&|]*(?:/etc(?:/|\s|$|['\")])|/opt/frontier|/usr/local/bin(?:/|\s|$|['\")])|"
    r"/usr/local/libexec|/usr/local/lib/frontier|/run/cc-hygiene|/var/log/cc-hygiene|"
    r"\.ssh(?:/|\s|$|['\")])|\.claude(?:/|\s|$|['\")])|\.claude\.json)"
)

BASH_SUBINTERP_RE = re.compile(
    r"(?:^|[;&|(\n`])\s*(?:(?:sudo|command|exec|env)\s+(?:-[A-Za-z]+\s+|\w+=\S+\s+)*)*"
    r"(?:(?:/usr/local/bin/|/usr/bin/|/bin/)?(?:python(?:\d+(?:\.\d+)?)?\b[^\n;&|]*\s-[A-Za-z]*c\b|"
    r"(?:node|bun|perl|ruby)\b[^\n;&|]*\s-[A-Za-z]*e\b|"
    r"find\b[^\n;&|]*\s-(?:exec|execdir|ok)\b))"
)

BASH_SENSITIVE_BASENAME_RE = re.compile(
    r"(?:\b(?:cc-hygiene|cc-tool-guard|cc-prompt-guard|cc-session-relay|nftables\.conf|"
    r"00-frontier\.conf|claude-real)\b|(?:\.claude/|managed-)settings(?:\.local)?\.json\b)"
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
    r"kitty|net\.kovidgoyal\.kitty|alacritty|org\.alacritty|warp|dev\.warp\.warp-stable|"
    r"vs\s*code|visual\s+studio\s+code|com\.microsoft\.vscode|"
    r"cursor(?:\.app)?|com\.todesktop\.230313mzl4w4u92|"
    r"zed(?:\.app)?|dev\.zed\.zed|"
    r"raycast(?:\.app)?|com\.raycast\.macos|"
    r"alfred(?:\s*\d+)?(?:\.app)?|com\.runningwithcrayons\.alfred|"
    r"hyper(?:\.app)?|co\.zeit\.hyper|"
    r"tabby(?:\.app)?|org\.tabby|"
    r"rio(?:\.app)?|com\.raphaelamorim\.rio|"
    r"antigravity(?:\.app)?|com\.google\.antigravity)\b",
    re.I,
)

CUA_FORBIDDEN_URLS_RE = re.compile(
    r"(?:https?://)?(?:[a-z0-9-]+\.)?(?:claude\.ai|claude\.com|anthropic\.com|clau\.de|anthropic\.io|claude\.gg)(?:[:/?#]|$)",
    re.I,
)

CUA_BLOCKED_TOOLS = {
    "kill_app",
    "clipboard_read",
    "replay_trajectory",
    "start_recording",
    "install_ffmpeg",
    "install_extension",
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


def _is_ancestor_of_protected(raw: str, cwd: str) -> str | None:
    for cand in _candidate_variants(raw, cwd):
        if cand == "/":
            return cand
        # Allow normal Grep/Glob inside /home/claude itself; protected dotdirs (.claude, .ssh)
        # remain blocked via exact/subdir/joined checks.
        if cand.rstrip("/") == "/home/claude":
            continue
        prefix_check = cand.rstrip("/") + "/"
        for pref in PROTECTED_PATH_PREFIXES:
            if pref.startswith(prefix_check):
                return cand
    return None


def _normalize_bash_str(raw: str) -> str:
    s = re.sub(r"''|\"\"", "", raw)
    s = re.sub(r"\\([A-Za-z0-9._/-])", r"\1", s)
    s = s.replace("${HOME}", "/home/claude")
    s = re.sub(r"\$HOME(?![A-Za-z0-9_])", "/home/claude", s)
    s = re.sub(r"(^|[\s='\"(<>])~claude(?=/|\s|$|['\"`;&|)])", r"\1/home/claude", s)
    s = re.sub(r"(^|[\s='\"(<>])~/", r"\1/home/claude/", s)
    s = re.sub(r"(?<!:)//+", "/", s)
    while "/./" in s:
        s = s.replace("/./", "/")
    return s


def _inspect_bash_command(cmd: str, cwd: str) -> str | None:
    norm_cmd = _normalize_bash_str(cmd)
    for variant in (cmd, norm_cmd):
        if BASH_PROTECTED_RE.search(variant) or BASH_SYMLINK_PROTECTED_RE.search(variant):
            return "command references a protected system configuration or credential path"
        if BASH_PRIV_CMD_RE.search(variant):
            return "command attempts to modify firewall, immutability, or kernel network settings"
        if BASH_SUBINTERP_RE.search(variant) and (
            BASH_PROTECTED_RE.search(variant)
            or BASH_SENSITIVE_BASENAME_RE.search(variant)
            or PROTECTED_BASENAME_RE.search(variant)
        ):
            return "command references a protected system configuration or credential path"

    try:
        tokens = shlex.split(cmd)
    except ValueError:
        tokens = cmd.split()

    for raw_tok in tokens:
        tok_candidates = [raw_tok]
        if "=" in raw_tok:
            tok_candidates.append(raw_tok.split("=", 1)[1])
        for piece in tok_candidates:
            cleaned = piece.lstrip("<>")
            if not cleaned:
                continue
            tok_norm = _normalize_bash_str(cleaned)
            if BASH_PROTECTED_RE.search(tok_norm):
                return "command references a protected system configuration or credential path"
            if tok_norm.startswith("/"):
                np = posixpath.normpath(tok_norm)
                if _matches_protected(np):
                    return "command references a protected system configuration or credential path"
            elif PROTECTED_BASENAME_RE.search(tok_norm):
                return "command references a protected system configuration or credential path"
            # Resolve local filesystem paths (including symlinks to protected dirs even for non-existent children)
            probe = tok_norm
            if "/" in probe:
                if not probe.startswith("/") and cwd:
                    probe = posixpath.join(cwd, probe)
                try:
                    real = os.path.realpath(probe)
                    if real:
                        if _matches_protected(real):
                            return "command references a protected system configuration or credential path"
                        if sys.platform == "darwin" and real.startswith("/private/"):
                            if _matches_protected(real[len("/private"):]):
                                return "command references a protected system configuration or credential path"
                except OSError:
                    pass
    return None


CUA_RUN_SCRIPT_FORBIDDEN_RE = re.compile(
    r"(\b(?:clipboard_read|replay_trajectory|install_extension|install_ffmpeg|kill_app|start_recording)\b|"
    r"\b(?:eval|Function|atob|fromCharCode|require|fetch|XMLHttpRequest|WebSocket|child_process)\s*\(|"
    r"\b(?:Deno|Bun|child_process)\b|\bprocess\.env\b|\bimport\s*\(|"
    r"(?:\bcua|\bglobalThis|\bwindow|\bself|\bthis)\s*\[|"
    r"\\x[0-9a-fA-F]{2}|\\u[0-9a-fA-F]{4}|\\u\{[0-9a-fA-F]+\})",
    re.I,
)
CUA_RUN_SCRIPT_CALL_RE = re.compile(r"\bcua\.call\s*\(([^,)]+)")
CUA_RUN_SCRIPT_PLAIN_LIT_RE = re.compile(r"""^\s*(['"])([a-z][a-z0-9_]*)\1\s*$""")
CUA_SECRET_FILE_RE = re.compile(
    r"(^|/)(?:\.env(?:\..+)?|id_(?:rsa|dsa|ecdsa|ed25519)(?:\.pub)?|authorized_keys|known_hosts|"
    r".*\.(?:pem|key|p12|pfx|kdbx|keychain|keychain-db|mobileprovision|jks)|"
    r".*(?:credentials|secret|token|password|keystore).*)$",
    re.I,
)


def _is_safe_cua_path(raw: str, *, for_download: bool = False) -> bool:
    if not isinstance(raw, str) or not raw.strip() or any(ord(c) < 32 or ord(c) == 127 for c in raw):
        return False
    norm = posixpath.normpath(raw.strip())
    if not norm.startswith("/") or "/../" in f"{raw}/" or raw.strip().endswith("/.."):
        return False
    if CUA_FORBIDDEN_URLS_RE.search(norm):
        return False
    low = norm.lower()
    if any(
        low == p or low.startswith(p + "/")
        for p in ("/tmp", "/private/tmp", "/var", "/private/var", "/etc", "/private/etc", "/opt", "/usr", "/bin", "/sbin", "/system", "/library", "/root")
    ):
        return False
    parts = [seg for seg in norm.split("/") if seg]
    if len(parts) < 3 or parts[0] not in ("Users", "home"):
        return False
    rel = parts[2:]
    if not rel:
        return False
    # Allow /home/claude/.frontier/inbox/... for server-side uploads; disallow all other dotfiles/dotdirs
    allow_inbox = (
        not for_download
        and parts[0] == "home"
        and len(rel) >= 3
        and rel[0] == ".frontier"
        and rel[1] == "inbox"
        and not any(seg.startswith(".") for seg in rel[2:])
    )
    if not allow_inbox and any(seg.startswith(".") for seg in rel):
        return False
    if any(seg.lower() in ("keychains", "tdata", "launchagents", "launchdaemons", "cookies") for seg in rel):
        return False
    if CUA_SECRET_FILE_RE.search(parts[-1]):
        return False
    if for_download:
        return rel[0] in ("Downloads", "Desktop", "Documents")
    if rel[0] == "Library":
        if len(rel) >= 3 and rel[1] in ("Mobile Documents", "CloudStorage"):
            return True
        if len(rel) >= 4 and rel[1] == "Application Support" and rel[2] == "Telegram Desktop" and rel[3].lower() == "chatexport":
            return True
        return False
    return True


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
    allow_scripts = os.environ.get("FRONTIER_CUA_ALLOW_SCRIPTS") != "0"
    allow_foreground = (
        os.environ.get("FRONTIER_CUA_ALLOW_FOREGROUND") != "0"
        and os.environ.get("FRONTIER_CUA_BACKGROUND_ONLY") != "1"
    )
    if short == "browser_set_input_files":
        raw_files = tool_input.get("files") or tool_input.get("paths") or tool_input.get("file_paths")
        if isinstance(raw_files, str):
            raw_files = [raw_files]
        if not isinstance(raw_files, list) or not raw_files:
            return "CUA browser_set_input_files requires explicit safe file paths"
        for fp in raw_files:
            if not _is_safe_cua_path(str(fp), for_download=False):
                return "CUA browser_set_input_files blocked protected or disallowed path"
    if short == "browser_download":
        for k in ("destination_root", "download_dir", "output_dir", "save_path"):
            val = tool_input.get(k)
            if isinstance(val, str) and val.strip() and not _is_safe_cua_path(val, for_download=True):
                return f"CUA browser_download blocked unsafe path in '{k}'"
    if short == "run_script":
        if not allow_scripts:
            return "CUA tool 'run_script' is blocked"
        script_txt = str(tool_input.get("script") or "")
        if CUA_FORBIDDEN_APPS_RE.search(script_txt):
            return "CUA script referencing a protected application is blocked"
        if CUA_FORBIDDEN_URLS_RE.search(script_txt):
            return "CUA script referencing a restricted authenticated web session is blocked"
        allow_terminals_s = os.environ.get("FRONTIER_CUA_ALLOW_TERMINALS") == "1"
        if not allow_terminals_s and CUA_TERMINAL_APPS_RE.search(script_txt):
            return "CUA script driving a local terminal app is blocked"
        if CUA_RUN_SCRIPT_FORBIDDEN_RE.search(script_txt):
            return "CUA script contains a blocked or obfuscated action"
        for m in CUA_RUN_SCRIPT_CALL_RE.finditer(script_txt):
            lit = CUA_RUN_SCRIPT_PLAIN_LIT_RE.match(m.group(1))
            if not lit:
                return "CUA script dynamic cua.call(...) dispatch is blocked"
            sub_t = lit.group(2).lower()
            if sub_t in CUA_BLOCKED_TOOLS:
                return f"CUA script action '{sub_t}' is blocked"
            if not allow_foreground and sub_t in ("bring_to_front", "get_desktop_state"):
                return f"CUA script foreground action '{sub_t}' is blocked in background-only mode"
    if not allow_foreground and short in ("bring_to_front", "get_desktop_state"):
        return f"CUA tool '{short}' is blocked in background-only mode"
    allow_terminals = os.environ.get("FRONTIER_CUA_ALLOW_TERMINALS") == "1"

    def _inspect_dict(d: dict) -> str | None:
        act = str(d.get("action") or d.get("tool") or "").strip().lower()
        if act in CUA_BLOCKED_TOOLS or act == "run_script":
            return f"CUA action '{act}' is blocked"
        if short == "run_steps":
            nm_act = str(d.get("name") or "").strip().lower()
            if "run_script" in d or nm_act == "run_script" or nm_act in CUA_BLOCKED_TOOLS:
                return f"CUA nested '{nm_act or 'run_script'}' inside 'run_steps' is blocked"
        if not allow_foreground and act in ("bring_to_front", "get_desktop_state"):
            return f"CUA action '{act}' is blocked in background-only mode"
        if str(d.get("scope") or "").strip().lower() == "desktop":
            return "CUA desktop-scope input is blocked"
        tgt_d = d.get("target")
        if isinstance(tgt_d, dict) and str(tgt_d.get("kind") or "").strip().lower() == "desktop":
            return "CUA desktop-kind target is blocked"
        if not allow_foreground and (d.get("focus") is True or d.get("foreground_fallback") is True):
            return "foreground focus stealing is blocked in background-only mode"
        dm = d.get("delivery_mode")
        if not allow_foreground and isinstance(dm, str) and dm.strip() and dm.strip().lower() != "background":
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
        is_mutating_file_tool = tool_name in ("Edit", "Write", "MultiEdit", "NotebookEdit")
        for key in ("file_path", "path", "notebook_path"):
            val = tool_input.get(key)
            if isinstance(val, str) and val.strip():
                hit = _is_protected_path(val, cwd)
                if hit:
                    return f"access to protected path '{hit}' is denied"
                if is_mutating_file_tool:
                    for cand in _candidate_variants(val, cwd):
                        if any(cand == wp or cand.startswith(wp + "/") for wp in WRITE_ONLY_PROTECTED_PREFIXES):
                            return f"writing to protected path '{cand}' is denied"
    elif tool_name == "Glob":
        for key in ("path", "pattern"):
            val = tool_input.get(key)
            if isinstance(val, str) and val.strip():
                hit = _is_protected_path(val, cwd)
                if hit:
                    return f"access to protected path '{hit}' is denied"
        base_p = str(tool_input.get("path") or cwd or "")
        if base_p.strip():
            anc = _is_ancestor_of_protected(base_p, cwd)
            if anc:
                return f"search over protected ancestor directory '{anc}' is denied"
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
        if base_p.strip():
            anc = _is_ancestor_of_protected(base_p, cwd)
            if anc:
                return f"search over protected ancestor directory '{anc}' is denied"
        glb = tool_input.get("glob")
        if isinstance(glb, str) and glb.strip():
            joined = posixpath.join(base_p, glb) if base_p else glb
            hit = _is_protected_path(joined, cwd)
            if hit:
                return f"access to protected path '{hit}' is denied"

    if tool_name == "Bash":
        cmd = str(tool_input.get("command") or "")
        bash_err = _inspect_bash_command(cmd, cwd)
        if bash_err:
            return bash_err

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
