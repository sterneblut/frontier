#!/usr/bin/env python3
"""Contract & fail-closed unit tests for cc-hygiene.sh, cc-mac-bridge.py, and cc-port-watcher.py."""
from __future__ import annotations

import base64
import hashlib
import importlib.machinery
import importlib.util
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
HYGIENE = REPO / "iac" / "cc-hygiene.sh"
BRIDGE_PATH = REPO / "mac" / "bin" / "cc-mac-bridge.py"
WATCHER_PATH = REPO / "mac" / "bin" / "cc-port-watcher.py"


def load_mod(name: str, path: Path):
    loader = importlib.machinery.SourceFileLoader(name, str(path))
    spec = importlib.util.spec_from_loader(name, loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


bridge = load_mod("cc_mac_bridge", BRIDGE_PATH)
watcher = load_mod("cc_port_watcher", WATCHER_PATH)


class TestHygieneAndBridge(unittest.TestCase):
    def test_bridge_routes_all_anthropic_domains_exclusively_to_auth_browser(self):
        os.environ["CC_BRIDGE_DRY_RUN"] = "1"
        for url in (
            "https://claude.ai/oauth/authorize?client_id=test",
            "https://auth.claude.ai/login",
            "https://claude.com/pricing",
            "https://code.claude.com/docs",
            "https://anthropic.com/legal",
            "https://console.anthropic.com/settings",
            "https://clau.de/chat",
            "https://api.anthropic.io/v1",
            "https://claude.gg/join",
        ):
            r = bridge.handle_payload({"action": "open_url", "url": url})
            self.assertTrue(r["ok"], url)
            self.assertEqual(r["route"], "cc-auth-browser", url)

    def test_bridge_rejects_protected_ports_and_loopback_bypasses(self):
        os.environ["CC_BRIDGE_DRY_RUN"] = "0"
        os.environ["CC_PROTECTED_PORTS"] = "8070,8076,9233,55484"
        try:
            for port in (9222, 9229, 9233, 8070, 8076, 10880, 47300, 47301, 55484):
                r = bridge.handle_payload({"action": "open_url", "url": f"http://localhost:{port}/"})
                self.assertFalse(r["ok"], f"Protected port {port} should be rejected")
            for bypass_url in (
                "http://localhost.:9222/",
                "http://127.0.0.2:9222/",
                "http://127.0.0.2:3000/",
                "http://127.1:9222/",
                "http://127.1:3000/",
                "http://0177.0.0.1:9222/",
                "http://0x7f.1:9222/",
                "http://0:9222/",
                "http://0.0.0.0:9222/",
                "http://169.254.169.254:3000/",
                "http://[::1]:3000/",
                "http://[::ffff:127.0.0.1]:9222/",
                "http://2130706433:9222/",
                "http://localhost/",
                "http://127.0.0.1:0/",
            ):
                r = bridge.handle_payload({"action": "open_url", "url": bypass_url})
                self.assertFalse(r["ok"], f"Loopback bypass {bypass_url} must be rejected")
        finally:
            os.environ.pop("CC_PROTECTED_PORTS", None)
            os.environ["CC_BRIDGE_DRY_RUN"] = "1"

    def test_bridge_blocks_executable_extensions_on_push_and_synced(self):
        os.environ["CC_BRIDGE_DRY_RUN"] = "1"
        with tempfile.TemporaryDirectory() as td:
            os.environ["CC_BRIDGE_DEFAULT_ROOT"] = td
            try:
                for bad_name in ("evil.terminal", "run.command", "drop.app", "install.pkg", "hack.scpt", "script.sh", "payload.dmg", "xss.svg", "redir.html", "redir.htm", "macro.doc"):
                    r1 = bridge.handle_payload({
                        "action": "open_push_file",
                        "filename": bad_name,
                        "data_b64": base64.b64encode(b"#!/bin/sh\necho pwn\n").decode("ascii"),
                    })
                    self.assertFalse(r1["ok"], f"{bad_name} must be blocked on push")

                    (Path(td) / bad_name).write_bytes(b"test")
                    r2 = bridge.handle_payload({"action": "open_synced", "rel_path": bad_name})
                    self.assertFalse(r2["ok"], f"{bad_name} must be blocked on synced")
            finally:
                os.environ.pop("CC_BRIDGE_DEFAULT_ROOT", None)

    def test_bridge_multi_project_open_synced_and_blocks_traversal(self):
        os.environ["CC_BRIDGE_DRY_RUN"] = "1"
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            proj_a = td_p / "proj-a"
            proj_a.mkdir()
            pdf = proj_a / "report.pdf"
            pdf.write_bytes(b"%PDF-1.4\n")
            pf = td_p / "projects.json"
            pf.write_text(json.dumps({"projects": [{"name": "proj-a", "local": str(proj_a), "remote": "/home/claude/projects/proj-a"}]}), encoding="utf-8")
            prev = bridge.PROJECTS_FILE
            bridge.PROJECTS_FILE = pf
            try:
                ok = bridge.handle_payload({"action": "open_synced", "project": "proj-a", "rel_path": "report.pdf"})
                self.assertTrue(ok["ok"], ok)
                self.assertEqual(Path(ok["path"]).resolve(), pdf.resolve())

                bad = bridge.handle_payload({"action": "open_synced", "project": "proj-a", "rel_path": "../../../../etc/passwd"})
                self.assertFalse(bad["ok"])
                self.assertIn("escapes", bad["error"])
            finally:
                bridge.PROJECTS_FILE = prev

    def test_bridge_blocks_unsupported_pull_actions(self):
        os.environ["CC_BRIDGE_DRY_RUN"] = "1"
        r = bridge.handle_payload({"action": "read_mac_file", "path": "/Users/alice/.claude.json"})
        self.assertFalse(r["ok"])

    def test_bridge_notify_action_dry_run(self):
        os.environ["CC_BRIDGE_DRY_RUN"] = "1"
        r = bridge.handle_payload({"action": "notify", "title": "Frontier\nTest", "body": "Проверка \"уведомления\""})
        self.assertTrue(r["ok"])
        self.assertEqual(r["route"], "mac-notify")
        self.assertNotIn("\n", r["title"])

    def test_bridge_push_file_byte_exact_and_safe_filename(self):
        os.environ["CC_BRIDGE_DRY_RUN"] = "1"
        sample = "Проверка кириллицы и бинарных байтов \x00\xff\n".encode("utf-8")
        r = bridge.handle_payload({
            "action": "open_push_file",
            "filename": "../../отчёт-тест.pdf",
            "data_b64": base64.b64encode(sample).decode("ascii"),
        })
        self.assertTrue(r["ok"])
        out_path = Path(r["path"])
        try:
            self.assertEqual(out_path.parent, bridge.CACHE_DIR)
            self.assertEqual(out_path.read_bytes(), sample)
            self.assertEqual(out_path.stat().st_mode & 0o111, 0)
        finally:
            out_path.unlink(missing_ok=True)

        # Long filenames (>130 chars) must truncate the stem while preserving the safe extension
        long_r = bridge.handle_payload({
            "action": "open_push_file",
            "filename": ("very-long-report-name-" * 8) + ".pdf",
            "data_b64": base64.b64encode(b"%PDF-1.4\n").decode("ascii"),
        })
        self.assertTrue(long_r["ok"], long_r)
        long_out = Path(long_r["path"])
        try:
            self.assertEqual(long_out.suffix, ".pdf")
            self.assertLessEqual(len(long_out.name), 150)
        finally:
            long_out.unlink(missing_ok=True)

    def test_port_watcher_filters_protected_and_privileged_ports(self):
        raw = [22, 80, 443, 3000, 5173, 8070, 8076, 9222, 9229, 9233, 10880, 18420, 47300, 47301, 55484, 70000]
        protected = {8070, 8076, 9222, 9229, 9233, 10880, 47300, 47301, 55484}
        allowed = watcher.filter_allowed_ports(raw, protected=protected)
        self.assertEqual(allowed, {3000, 5173, 18420})

    def test_port_watcher_parses_shlex_target_env_dual_stack_ports_and_multi_browser_quarantine(self):
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            env_f = td_p / "target.env"
            env_f.write_text(
                "CC_EXPECTED_IPV4='203.0.113.10'\n"
                "CC_EXPECTED_CF_LOC='DE'\n"
                "FRONTIER_REPO_PATH='/Users/alice/My Frontier'\n"
                "FRONTIER_PROTECTED_PORTS=\"8080, 9222\"\n",
                encoding="utf-8",
            )
            parsed = watcher.load_target_env(env_f)
            self.assertEqual(parsed["CC_EXPECTED_IPV4"], "203.0.113.10")
            self.assertEqual(parsed["CC_EXPECTED_CF_LOC"], "DE")
            self.assertEqual(parsed["FRONTIER_REPO_PATH"], "/Users/alice/My Frontier")
            self.assertIn(8080, watcher.load_protected_ports(parsed))

            # /proc/net/tcp (3000 = 0x0BB8 on 127.0.0.1) + /proc/net/tcp6 (5173 = 0x1435 on ::)
            tcp_sample = (
                "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid\n"
                "   0: 0100007F:0BB8 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1001\n"
                "   1: 0100007F:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0\n"
            )
            tcp6_sample = (
                "  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid\n"
                "   0: 00000000000000000000000000000000:1435 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000  1001\n"
                "   1: 0000000000000000FFFF00000100007F:1F90 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000  1001\n"
            )
            v4, v6 = watcher.parse_proc_net_ports(tcp_sample, tcp6_sample, 1001)
            self.assertEqual(v4, {3000})
            self.assertEqual(v6, {5173, 8080})

    def test_cc_status_human_and_json_modes(self):
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            fdir = td_p / ".frontier"
            fdir.mkdir()
            import time
            sample = {
                "online": True,
                "rttMs": 28,
                "targetIp": "203.0.113.10",
                "targetLoc": "DE",
                "hygieneOk": True,
                "hygieneSummary": "OK (203.0.113.10 · DE · IPv6 OFF)",
                "mirroredPorts": [3000, 5173],
                "vpsAgentsCount": 2,
                "tmuxSessions": ["frontier", "api"],
                "diskFreeGb": 84.2,
                "load1": 0.14,
                "updatedAt": "12:00:00",
                "updatedEpoch": int(time.time()),
            }
            (fdir / "runtime-status.json").write_text(json.dumps(sample), encoding="utf-8")
            env = {**os.environ, "HOME": str(td_p), "FRONTIER_LANG": "en"}
            p_human = subprocess.run([str(REPO / "mac" / "bin" / "frontier-shell"), "--status"], env=env, text=True, capture_output=True)
            self.assertEqual(p_human.returncode, 0, p_human.stderr)
            self.assertIn("203.0.113.10 (DE)", p_human.stdout)
            self.assertIn(":3000, :5173", p_human.stdout)
            self.assertIn("frontier, api", p_human.stdout)
            self.assertNotIn("Architect", p_human.stdout)
            self.assertNotIn("Sync", p_human.stdout)

            p_json = subprocess.run([str(REPO / "mac" / "bin" / "frontier-shell"), "--status", "--json"], env=env, text=True, capture_output=True)
            self.assertEqual(p_json.returncode, 0, p_json.stderr)
            self.assertEqual(json.loads(p_json.stdout)["rttMs"], 28)

    def test_hygiene_fail_closed_on_forbidden_env_and_cloned_machine_id(self):
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            fake_cj = td_p / ".claude.json"
            fake_cj.write_text(json.dumps({"machineID": "client-device-id-123"}), encoding="utf-8")
            h_mac = hashlib.sha256(b"test-salt:client-device-id-123").hexdigest()
            fake_settings = td_p / "settings.json"
            fake_settings.write_text('{"env":{}}', encoding="utf-8")
            fake_cfg = td_p / "config.env"
            fake_cfg.write_text(f"""
EXPECTED_IPV4="203.0.113.10"
EXPECTED_CF_LOC="DE"
EXPECTED_TZ="Europe/Berlin"
EXPECTED_SETTINGS_PATH="{fake_settings}"
CLAUDE_REAL_BIN="/bin/true"
HYGIENE_LOG="{td_p}/events.jsonl"
ALERT_HELPER=""
MAC_FORBIDDEN_HASH_USERID=""
MAC_FORBIDDEN_HASH_ANONID=""
MAC_FORBIDDEN_HASH_MACHINEID="{h_mac}"
MAC_HASH_SALT="test-salt:"
EXPECTED_SETTINGS_SHA256=""
""", encoding="utf-8")
            env = os.environ.copy()
            env["CC_HYGIENE_CONFIG"] = str(fake_cfg)
            env["CC_HYGIENE_CLAUDE_JSON"] = str(fake_cj)
            env["ANTHROPIC_BASE_URL"] = "http://127.0.0.1:19999"
            env["CLAUDE_CONFIG_DIR"] = "/tmp/evil-config"
            env["ANTHROPIC_API_KEY"] = "sk-ant-fake"
            env["ANTHROPIC_MODEL"] = "ocx-gpt-5"
            env["CLAUDE_CODE_PROXY_URL"] = "http://127.0.0.1:8888"
            env["ANTHROPIC_CUSTOM_HEADERS"] = "X-Spoof: 1"
            p = subprocess.run(["bash", str(HYGIENE), "preflight"], env=env, text=True, capture_output=True)
            self.assertEqual(p.returncode, 77)
            self.assertIn("ANTHROPIC_BASE_URL", p.stderr)
            self.assertIn("CLAUDE_CONFIG_DIR", p.stderr)
            self.assertIn("ANTHROPIC_API_KEY", p.stderr)
            self.assertIn("CLAUDE_CODE_PROXY_URL", p.stderr)
            self.assertIn("ANTHROPIC_CUSTOM_HEADERS", p.stderr)
            self.assertIn("third-party proxy model override", p.stderr)
            self.assertIn("cloned Mac device identifier", p.stderr)

            # Structural JSON scan must catch \uXXXX unicode-escaped forbidden keys in settings.json
            fake_settings.write_text('{"env":{"\\u0041NTHROPIC_BASE_URL":"http://127.0.0.1:9999"}}', encoding="utf-8")
            clean_env = {k: v for k, v in env.items() if k not in (
                "ANTHROPIC_BASE_URL", "CLAUDE_CONFIG_DIR", "ANTHROPIC_API_KEY",
                "ANTHROPIC_MODEL", "CLAUDE_CODE_PROXY_URL", "ANTHROPIC_CUSTOM_HEADERS",
            )}
            fake_cj.write_text("{corrupt json", encoding="utf-8")
            p2 = subprocess.run(["bash", str(HYGIENE), "preflight"], env=clean_env, text=True, capture_output=True)
            self.assertEqual(p2.returncode, 77)
            self.assertIn("env.ANTHROPIC_BASE_URL", p2.stderr)
            self.assertIn("corrupt or unreadable JSON", p2.stderr)

    def test_claude_settings_templates_parse_and_reference_existing_hooks(self):
        # User settings template holds user-tunable prefs without duplicating hooks managed by root
        raw_user = (REPO / "iac" / "configs" / "claude-settings-vps.json").read_text(encoding="utf-8")
        raw_user = raw_user.replace("__EXPECTED_TZ__", "UTC").replace("__CLAUDE_LANGUAGE__", "english")
        user_data = json.loads(raw_user)
        self.assertNotIn("hooks", user_data, "claude-settings-vps.json must not duplicate hooks from managed-settings")
        self.assertEqual(user_data["env"]["TZ"], "UTC")
        self.assertNotIn("ARCH_CONFIG", user_data["env"])

        # Root-owned managed-settings template enforces PreToolUse + UserPromptSubmit guards and security env
        raw_mgr = (REPO / "iac" / "configs" / "managed-settings-vps.json").read_text(encoding="utf-8")
        raw_mgr = raw_mgr.replace("__EXPECTED_TZ__", "UTC")
        data = json.loads(raw_mgr)
        self.assertIn("hooks", data)
        self.assertEqual(data["env"]["TZ"], "UTC")
        self.assertEqual(data["env"]["DISABLE_TELEMETRY"], "1")
        self.assertEqual(data["env"]["DISABLE_AUTOUPDATER"], "1")
        self.assertEqual(data["attribution"], {"commit": "", "pr": ""})
        self.assertIn("PreToolUse", data["hooks"])
        self.assertIn("UserPromptSubmit", data["hooks"])
        pt_cmds = [h["command"] for grp in data["hooks"]["PreToolUse"] for h in grp["hooks"]]
        up_cmds = [h["command"] for grp in data["hooks"]["UserPromptSubmit"] for h in grp["hooks"]]
        self.assertTrue(any("cc-tool-guard.py" in c for c in pt_cmds))
        self.assertTrue(any("cc-prompt-guard.py" in c for c in up_cmds))

    def test_bridge_set_clipboard_utf8_cap_and_no_pull(self):
        os.environ["CC_BRIDGE_DRY_RUN"] = "1"
        ok = bridge.handle_payload({"action": "set_clipboard", "text": "Привет, буфер! 123"})
        self.assertTrue(ok["ok"], ok)
        self.assertEqual(ok["route"], "mac-clipboard")
        self.assertEqual(ok["bytes"], len("Привет, буфер! 123".encode("utf-8")))

        too_big = bridge.handle_payload({"action": "set_clipboard", "text": "a" * (2 * 1024 * 1024 + 5)})
        self.assertFalse(too_big["ok"])

        no_pull = bridge.handle_payload({"action": "get_clipboard"})
        self.assertFalse(no_pull["ok"])

    def test_vps_pbcopy_and_cc_notify_over_unix_socket(self):
        with tempfile.TemporaryDirectory() as td:
            sock = Path(td) / "bridge.sock"
            env = {**os.environ, "CC_MAC_BRIDGE_LOCAL_SOCK": str(sock), "CC_BRIDGE_DRY_RUN": "1"}
            srv = subprocess.Popen(
                ["python3", str(BRIDGE_PATH)],
                env=env,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            try:
                for _ in range(40):
                    if sock.exists():
                        break
                    import time
                    time.sleep(0.05)
                self.assertTrue(sock.exists(), "Bridge socket did not appear")
                cli_env = {**os.environ, "CC_MAC_BRIDGE_SOCK": str(sock)}
                cli_env.pop("DISPLAY", None)

                p_copy = subprocess.run(
                    ["python3", str(REPO / "vps" / "bin" / "pbcopy")],
                    input="Побайтный тест кириллицы\n".encode("utf-8"),
                    env=cli_env,
                    capture_output=True,
                )
                self.assertEqual(p_copy.returncode, 0, p_copy.stderr)

                p_notify = subprocess.run(
                    ["python3", str(REPO / "vps" / "bin" / "cc-notify"), "Frontier", "Build passed"],
                    env=cli_env,
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(p_notify.returncode, 0, p_notify.stderr)
            finally:
                srv.terminate()
                srv.wait(timeout=5)

    def test_prompt_guard_hints_on_missing_mac_path_only(self):
        guard = str(REPO / "vps" / "bin" / "cc-prompt-guard.py")
        p_miss = subprocess.run(
            ["python3", "-I", guard],
            input=json.dumps({"prompt": r"Look at /Users/alice/Downloads/My\ Report.pdf please"}),
            text=True,
            capture_output=True,
        )
        self.assertEqual(p_miss.returncode, 0)
        out = json.loads(p_miss.stdout)
        ctx = out["hookSpecificOutput"]["additionalContext"]
        self.assertIn("/Users/alice/Downloads/My Report.pdf", ctx)
        self.assertIn("from-mac", ctx)
        self.assertIn("frontier share", ctx)

        p_quoted = subprocess.run(
            ["python3", "-I", guard],
            input=json.dumps({"prompt": "Check '/Users/alice/My Project/Draft (1).pdf' and /Users/alice/Downloads/Doc\\ \\(2\\).pdf"}),
            text=True,
            capture_output=True,
        )
        self.assertEqual(p_quoted.returncode, 0)
        q_ctx = json.loads(p_quoted.stdout)["hookSpecificOutput"]["additionalContext"]
        self.assertIn("/Users/alice/My Project/Draft (1).pdf", q_ctx)
        self.assertIn("/Users/alice/Downloads/Doc (2).pdf", q_ctx)

        p_linux = subprocess.run(
            ["python3", "-I", guard],
            input=json.dumps({"prompt": "Open /home/alice/Downloads/spec.pdf and /home/claude/frontier/README.md"}),
            text=True,
            capture_output=True,
        )
        self.assertEqual(p_linux.returncode, 0)
        l_ctx = json.loads(p_linux.stdout)["hookSpecificOutput"]["additionalContext"]
        self.assertIn("/home/alice/Downloads/spec.pdf", l_ctx)
        self.assertNotIn("/home/claude/frontier/README.md", l_ctx)

        p_plain = subprocess.run(
            ["python3", "-I", guard],
            input=json.dumps({"prompt": "Run pytest on tests/test_api.py"}),
            text=True,
            capture_output=True,
        )
        self.assertEqual(p_plain.returncode, 0)
        self.assertEqual(p_plain.stdout.strip(), "")

    def test_ssh_remote_arg_passing_has_no_outer_positional_bug(self):
        import re as _re
        import shlex as _shlex

        # 1. Static guard: forbid OpenSSH outer-shell `"$1"` traps across all repo shell scripts
        bad_pattern = _re.compile(r"ssh\b[^\n]*'[^']*\$1[^']*'\s+--\s+")
        script_paths = [
            REPO / "bin" / "frontier",
            *sorted((REPO / "iac").glob("*.sh")),
            *sorted((REPO / "linux").glob("*.sh")),
            *sorted((REPO / "mac").glob("*.sh")),
            *sorted((REPO / "mac" / "bin").glob("*")),
            *sorted((REPO / "tests").glob("*.sh")),
        ]
        for sp in script_paths:
            if not sp.is_file() or sp.suffix == ".py":
                continue
            txt = sp.read_text(encoding="utf-8", errors="ignore")
            self.assertIsNone(bad_pattern.search(txt), f"Unsafe OpenSSH outer $1 pattern in {sp}")

        # 2. Dynamic OpenSSH-accurate mock test: OpenSSH concatenates remote argv with spaces into /bin/sh -c
        adversarial = ["O'Brien", "/Users/alice/My Project (1)", "Отчёт №1", "$HOME", "`id`"]
        quoted = " ".join(_shlex.quote(a) for a in adversarial)
        remote_cmd = f"exec bash -s -- {quoted}"
        script_body = 'for a in "$@"; do printf "%s\\n" "$a"; done\n'
        p = subprocess.run(["/bin/sh", "-c", remote_cmd], input=script_body, text=True, capture_output=True)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(p.stdout.splitlines(), adversarial)

    def test_linux_client_setup_dry_run_creates_systemd_and_ssh_config(self):
        with tempfile.TemporaryDirectory() as td:
            env = {**os.environ, "HOME": td}
            p = subprocess.run(
                ["bash", str(REPO / "linux" / "setup-linux-client.sh"), "--dry-run", "203.0.113.10", "DE", "Europe/Berlin"],
                env=env,
                text=True,
                capture_output=True,
            )
            self.assertEqual(p.returncode, 0, p.stderr)
            self.assertIn("LINUX_CLIENT_SETUP_OK", p.stdout)
            td_p = Path(td)
            self.assertTrue((td_p / ".frontier" / "target.env").is_file())
            self.assertTrue((td_p / ".frontier" / "bin" / "cc-smart-paste").is_file())
            self.assertTrue((td_p / ".frontier" / "docs" / "cheatsheet.pdf").is_file())
            self.assertTrue((td_p / ".config" / "systemd" / "user" / "frontier-mac-bridge.service").is_file())
            self.assertTrue((td_p / ".config" / "systemd" / "user" / "frontier-vps-link.service").is_file())
            self.assertTrue((td_p / ".config" / "systemd" / "user" / "frontier-port-watcher.service").is_file())
            ssh_cfg = (td_p / ".ssh" / "config").read_text(encoding="utf-8")
            self.assertIn("ControlPath ~/.frontier/cm-%r@%h:%p", ssh_cfg)
            self.assertTrue((td_p / ".frontier" / "completions" / "_frontier").is_file())
            self.assertTrue((td_p / ".frontier" / "completions" / "frontier.bash").is_file())
            self.assertTrue((td_p / ".frontier" / "shell" / "init.zsh").is_file())
            self.assertTrue((td_p / ".frontier" / "shell" / "init.bash").is_file())
            self.assertFalse((td_p / ".local" / "bin" / "cc").exists(), "~/.local/bin/cc must not shadow /usr/bin/cc")
            self.assertFalse((td_p / ".frontier" / "bin" / "cc").exists(), "~/.frontier/bin/cc must not exist")
            desktop_file = td_p / ".local" / "share" / "applications" / "frontier.desktop"
            self.assertTrue(desktop_file.is_file())
            self.assertIn("frontier-shell", desktop_file.read_text(encoding="utf-8"))

    def test_bridge_open_ide_validation_and_code_shim_over_socket(self):
        os.environ["CC_BRIDGE_DRY_RUN"] = "1"
        ok_code = bridge.handle_payload({
            "action": "open_ide",
            "editor": "code",
            "target_type": "file",
            "remote_path": "/home/claude/projects/api/src/app.ts",
            "line": 42,
            "col": 7,
        })
        self.assertTrue(ok_code["ok"], ok_code)
        self.assertEqual(ok_code["route"], "ide-code")
        self.assertIn("--goto", ok_code["argv"])
        self.assertIn("/home/claude/projects/api/src/app.ts:42:7", ok_code["argv"])

        ok_cur = bridge.handle_payload({
            "action": "open_ide",
            "editor": "cursor",
            "target_type": "dir",
            "remote_path": "/home/claude/frontier",
        })
        self.assertTrue(ok_cur["ok"], ok_cur)
        self.assertEqual(ok_cur["route"], "ide-cursor")

        ok_diff = bridge.handle_payload({
            "action": "open_ide",
            "editor": "code",
            "target_type": "file",
            "remote_path": "/home/claude/projects/api/a.ts",
            "diff_remote_path": "/home/claude/projects/api/b.ts",
        })
        self.assertTrue(ok_diff["ok"], ok_diff)
        self.assertIn("--diff", ok_diff["argv"])
        self.assertEqual(ok_diff["argv"][-2:], ["/home/claude/projects/api/a.ts", "/home/claude/projects/api/b.ts"])

        for bad_req in (
            {"action": "open_ide", "editor": "vim", "target_type": "file", "remote_path": "/home/claude/a"},
            {"action": "open_ide", "editor": "code", "target_type": "file", "remote_path": "/etc/passwd"},
            {"action": "open_ide", "editor": "code", "target_type": "file", "remote_path": "/home/claude2/a"},
            {"action": "open_ide", "editor": "code", "target_type": "file", "remote_path": "/home/claude/../etc/passwd"},
            {"action": "open_ide", "editor": "code", "target_type": "file", "remote_path": "/home/claude/a", "diff_remote_path": "/etc/passwd"},
            {"action": "open_ide", "editor": "code", "target_type": "file", "remote_path": "/home/claude/a", "diff_remote_path": "-n"},
            {"action": "open_ide", "editor": "code", "target_type": "file", "remote_path": "-n"},
            {"action": "open_ide", "editor": "code", "target_type": "file", "remote_path": "/home/claude/a\nb"},
            {"action": "open_ide", "editor": "code", "target_type": "file", "remote_path": "/home/claude/a", "line": 0},
            {"action": "open_ide", "editor": "code", "target_type": "file", "remote_path": "/home/claude/a", "line": True},
        ):
            res = bridge.handle_payload(bad_req)
            self.assertFalse(res["ok"], f"Should reject {bad_req}")

        # End-to-end vps/bin/code over Unix socket with dry-run bridge (goto, --diff, multi-file, value flags)
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            sock = td_p / "bridge.sock"
            proj = td_p / "proj"
            proj.mkdir()
            app_file = proj / "app.py"
            app_file.write_text("print('hi')\n", encoding="utf-8")
            other_file = proj / "other.py"
            other_file.write_text("print('bye')\n", encoding="utf-8")
            srv_env = {
                **os.environ,
                "CC_MAC_BRIDGE_LOCAL_SOCK": str(sock),
                "CC_BRIDGE_DRY_RUN": "1",
                "FRONTIER_IDE_ALLOW_ROOT": str(td_p.resolve()),
            }
            srv = subprocess.Popen(
                ["python3", str(BRIDGE_PATH)],
                env=srv_env,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            try:
                import time
                for _ in range(40):
                    if sock.exists():
                        break
                    time.sleep(0.05)
                self.assertTrue(sock.exists())
                cli_env = {**os.environ, "CC_MAC_BRIDGE_SOCK": str(sock), "FRONTIER_IDE_ALLOW_ROOT": str(td_p.resolve())}
                p = subprocess.run(
                    ["python3", str(REPO / "vps" / "bin" / "code"), "-g", f"{app_file}:10:2"],
                    env=cli_env,
                    text=True,
                    capture_output=True,
                )
                self.assertEqual(p.returncode, 0, p.stderr)

                p_diff = subprocess.run(
                    ["python3", str(REPO / "vps" / "bin" / "code"), "-d", str(app_file), str(other_file)],
                    env=cli_env,
                    text=True,
                    capture_output=True,
                )
                self.assertEqual(p_diff.returncode, 0, p_diff.stderr)

                p_multi = subprocess.run(
                    ["python3", str(REPO / "vps" / "bin" / "code"), "--locale", "en-US", str(app_file), str(other_file)],
                    env=cli_env,
                    text=True,
                    capture_output=True,
                )
                self.assertEqual(p_multi.returncode, 0, p_multi.stderr)
            finally:
                srv.terminate()
                srv.wait(timeout=5)

    def test_bridge_confirm_and_push_file_containment_and_secret_denials(self):
        os.environ["CC_BRIDGE_DRY_RUN"] = "1"
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td).resolve()
            (td_p / "Desktop").mkdir()
            (td_p / "Downloads").mkdir()
            (td_p / ".ssh").mkdir()
            (td_p / ".claude").mkdir()
            (td_p / "Library").mkdir()

            ok_file = td_p / "Desktop" / "report.pdf"
            ok_file.write_bytes(b"%PDF-1.4\n")
            dot_file = td_p / "Desktop" / ".env"
            dot_file.write_text("SECRET=1\n", encoding="utf-8")
            ssh_key = td_p / ".ssh" / "id_ed25519"
            ssh_key.write_text("PRIVATE\n", encoding="utf-8")
            claude_creds = td_p / ".claude" / ".credentials.json"
            claude_creds.write_text("{}\n", encoding="utf-8")
            lib_file = td_p / "Library" / "secret.db"
            lib_file.write_text("db\n", encoding="utf-8")
            sym_escape = td_p / "Downloads" / "link.pdf"
            sym_escape.symlink_to(ssh_key)

            prev_home = bridge.HOME
            prev_pf = bridge.PROJECTS_FILE
            synced_dir = td_p / "Desktop" / "synced-proj"
            synced_dir.mkdir()
            synced_file = synced_dir / "code.py"
            synced_file.write_text("x=1\n", encoding="utf-8")
            pf = td_p / "projects.json"
            pf.write_text(json.dumps({"projects": [{"name": "synced-proj", "local": str(synced_dir), "remote": "/home/claude/projects/synced-proj"}]}), encoding="utf-8")
            bridge.HOME = td_p
            bridge.PROJECTS_FILE = pf
            try:
                ok = bridge.handle_payload({"action": "confirm_and_push_file", "path": str(ok_file)})
                self.assertTrue(ok["ok"], ok)
                self.assertEqual(ok["route"], "confirm-and-push-file")

                # Every denial must return ONE identical opaque error (zero existence/type oracle)
                denied_errors = set()
                for denied in (
                    dot_file,
                    ssh_key,
                    claude_creds,
                    lib_file,
                    sym_escape,
                    synced_file,
                    td_p / "Desktop",
                    td_p / "Desktop" / "missing.pdf",
                    Path("/etc/hosts"),
                    Path("/etc/definitely-does-not-exist-frontier"),
                ):
                    r = bridge.handle_payload({"action": "confirm_and_push_file", "path": str(denied)})
                    self.assertFalse(r["ok"], f"confirm_and_push_file must reject {denied}")
                    denied_errors.add(r["error"])
                self.assertEqual(denied_errors, {"file cannot be shared"})
            finally:
                bridge.HOME = prev_home
                bridge.PROJECTS_FILE = prev_pf

    def test_claude_plugin_manifests_and_shell_completions(self):
        plugin = json.loads((REPO / ".claude-plugin" / "plugin.json").read_text(encoding="utf-8"))
        self.assertEqual(plugin["name"], "frontier")
        self.assertEqual(plugin["version"], "0.1.0")
        self.assertIn("api.anthropic.com", (plugin.get("network") or {}).get("hosts", []))
        self.assertNotIn("api.telegram.org", (plugin.get("network") or {}).get("hosts", []))
        market = json.loads((REPO / ".claude-plugin" / "marketplace.json").read_text(encoding="utf-8"))
        self.assertEqual(market["plugins"][0]["name"], "frontier")
        self.assertEqual(market["plugins"][0]["version"], "0.1.0")
        self.assertTrue((REPO / "skills" / "connect" / "SKILL.md").is_file())
        self.assertTrue((REPO / "skills" / "off" / "SKILL.md").is_file())

        import re as _re
        for sh_kind, marker in (("zsh", "#compdef frontier"), ("bash", "complete -F _frontier_completions frontier")):
            p = subprocess.run(
                ["bash", str(REPO / "bin" / "frontier"), "completion", sh_kind],
                text=True,
                capture_output=True,
            )
            self.assertEqual(p.returncode, 0, p.stderr)
            self.assertIn(marker, p.stdout)
            for kept in ("connect", "push", "pull", "update", "rollback", "upgrade-claude", "cua", "wrap"):
                self.assertIn(kept, p.stdout)
            for removed in ("sync", "quarantine", "settings", "telegram", "dictate", "paste"):
                if sh_kind == "zsh":
                    self.assertNotIn(f"'{removed}:", p.stdout)
                else:
                    self.assertIsNone(_re.search(rf"\b{_re.escape(removed)}\b", p.stdout), f"Unexpected {removed} in bash completion")

    def test_bridge_auth_browser_error_propagation_and_repo_templates(self):
        with tempfile.TemporaryDirectory() as td:
            fake_auth = Path(td) / "fake-auth-browser"
            fake_auth.write_text("#!/bin/sh\necho 'FAIL-CLOSED: SOCKS5 tunnel down' >&2\nexit 77\n", encoding="utf-8")
            fake_auth.chmod(0o755)
            prev_dry = os.environ.get("CC_BRIDGE_DRY_RUN")
            prev_auth = os.environ.get("CC_AUTH_BROWSER")
            os.environ["CC_BRIDGE_DRY_RUN"] = "0"
            os.environ["CC_AUTH_BROWSER"] = str(fake_auth)
            try:
                res = bridge.handle_payload({"action": "open_url", "url": "https://claude.ai/oauth/authorize"})
                self.assertFalse(res["ok"])
                self.assertIn("SOCKS5 tunnel down", res["error"])
            finally:
                if prev_dry is None:
                    os.environ.pop("CC_BRIDGE_DRY_RUN", None)
                else:
                    os.environ["CC_BRIDGE_DRY_RUN"] = prev_dry
                if prev_auth is None:
                    os.environ.pop("CC_AUTH_BROWSER", None)
                else:
                    os.environ["CC_AUTH_BROWSER"] = prev_auth

        # Governance templates & safe public settings defaults
        self.assertTrue((REPO / ".github" / "PULL_REQUEST_TEMPLATE.md").is_file())
        for name in ("bug_report.yml", "feature_request.yml", "config.yml"):
            self.assertTrue((REPO / ".github" / "ISSUE_TEMPLATE" / name).is_file())
        vps_cfg = json.loads((REPO / "iac" / "configs" / "claude-settings-vps.json").read_text(encoding="utf-8"))
        self.assertNotIn("skipAutoPermissionPrompt", vps_cfg)
        self.assertNotIn("permissions", vps_cfg)
        self.assertEqual(vps_cfg.get("enabledPlugins"), {})

    def test_port_watcher_is_local_port_bound_ignores_disabled_ipv6_and_detects_bound_ipv4(self):
        import errno as _errno
        import socket as _socket

        real_socket = watcher.socket.socket

        class NoIPv6Socket:
            def __new__(cls, family=_socket.AF_INET, *args, **kwargs):
                if family == _socket.AF_INET6:
                    raise OSError(_errno.EAFNOSUPPORT, "Address family not supported")
                return real_socket(family, *args, **kwargs)

        with real_socket(_socket.AF_INET, _socket.SOCK_STREAM) as occupied:
            occupied.bind(("127.0.0.1", 0))
            occupied.listen(1)
            busy_port = occupied.getsockname()[1]

            with real_socket(_socket.AF_INET, _socket.SOCK_STREAM) as probe:
                probe.bind(("127.0.0.1", 0))
                free_port = probe.getsockname()[1]

            watcher.socket.socket = NoIPv6Socket
            try:
                self.assertFalse(watcher.is_local_port_bound(free_port))
                self.assertTrue(watcher.is_local_port_bound(busy_port))
            finally:
                watcher.socket.socket = real_socket

    def test_bridge_confirm_push_concurrency_lock_and_toctou_rejection(self):
        import threading as _threading
        import time as _time

        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td).resolve()
            (td_p / "Desktop").mkdir()
            target = td_p / "Desktop" / "draft.txt"
            target.write_text("v1\n", encoding="utf-8")

            prev_home = bridge.HOME
            prev_pf = bridge.PROJECTS_FILE
            prev_dry = os.environ.get("CC_BRIDGE_DRY_RUN")
            prev_lang = os.environ.get("FRONTIER_LANG")
            prev_run = bridge.subprocess.run
            prev_which = bridge.shutil.which
            prev_deny_ts = bridge._LAST_CONFIRM_DENY_TS
            bridge.HOME = td_p
            bridge.PROJECTS_FILE = td_p / "projects.json"
            bridge._LAST_CONFIRM_DENY_TS = -1e9
            os.environ["CC_BRIDGE_DRY_RUN"] = "0"
            os.environ["FRONTIER_LANG"] = "en"
            bridge.shutil.which = lambda name: "/usr/bin/zenity" if name == "zenity" else prev_which(name)

            entered = _threading.Event()
            release = _threading.Event()
            push_called = []

            class FakeProc:
                def __init__(self, rc=0, stdout=""):
                    self.returncode = rc
                    self.stdout = stdout
                    self.stderr = ""

            def fake_run(cmd, *args, **kwargs):
                cmd0 = str(cmd[0])
                if "osascript" in cmd0 or "zenity" in cmd0 or "kdialog" in cmd0:
                    entered.set()
                    release.wait(timeout=5)
                    # Simulate TOCTOU file replacement while confirmation dialog was open
                    target.write_text("replaced-during-dialog\n", encoding="utf-8")
                    return FakeProc(0, "Share")
                push_called.append(cmd)
                return FakeProc(0, "/home/claude/.frontier/inbox/draft.txt")

            bridge.subprocess.run = fake_run
            try:
                res1 = {}

                def run_first():
                    res1["val"] = bridge.handle_payload({"action": "confirm_and_push_file", "path": str(target)})

                t = _threading.Thread(target=run_first)
                t.start()
                self.assertTrue(entered.wait(timeout=5), "First dialog did not start")

                # Overlapping second call must be rejected immediately by CONFIRM_PUSH_LOCK (uniform opaque error)
                res2 = bridge.handle_payload({"action": "confirm_and_push_file", "path": str(target)})
                self.assertFalse(res2["ok"])
                self.assertEqual(res2["error"], "file cannot be shared")

                release.set()
                t.join(timeout=5)
                self.assertFalse(res1["val"]["ok"])
                self.assertIn("changed during confirmation", res1["val"]["error"])
                self.assertEqual(push_called, [], "TOCTOU-mutated file must never be pushed")
            finally:
                bridge.subprocess.run = prev_run
                bridge.shutil.which = prev_which
                bridge.HOME = prev_home
                bridge.PROJECTS_FILE = prev_pf
                bridge._LAST_CONFIRM_DENY_TS = prev_deny_ts
                if prev_dry is None:
                    os.environ.pop("CC_BRIDGE_DRY_RUN", None)
                else:
                    os.environ["CC_BRIDGE_DRY_RUN"] = prev_dry
                if prev_lang is None:
                    os.environ.pop("FRONTIER_LANG", None)
                else:
                    os.environ["FRONTIER_LANG"] = prev_lang

    def test_shell_integration_preserves_system_cc_and_pipes_claude_fail_closed(self):
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            fake_bin = td_p / "fake-bin"
            fake_bin.mkdir()
            ssh_log = td_p / "ssh.json"
            fake_ssh = fake_bin / "ssh"
            fake_ssh.write_text(
                "#!/usr/bin/env python3\n"
                "import json, os, sys\n"
                "stdin_data = sys.stdin.read()\n"
                "open(os.environ['FAKE_SSH_LOG'], 'w', encoding='utf-8').write(json.dumps({'argv': sys.argv[1:], 'stdin': stdin_data}))\n"
                "if os.environ.get('FAKE_SSH_OFFLINE') == '1':\n"
                "    sys.exit(255)\n"
                "print('REMOTE_CLAUDE_OK:' + stdin_data.strip())\n",
                encoding="utf-8",
            )
            fake_ssh.chmod(0o755)

            fdir = td_p / ".frontier"
            (fdir / "bin").mkdir(parents=True)
            (fdir / "shell").mkdir(parents=True)
            (fdir / "target.env").write_text("CC_EXPECTED_IPV4='203.0.113.10'\nFRONTIER_WRAP_CLAUDE='1'\n", encoding="utf-8")
            (fdir / "bin" / "frontier-shell").write_text((REPO / "mac" / "bin" / "frontier-shell").read_text(encoding="utf-8"), encoding="utf-8")
            (fdir / "bin" / "frontier-shell").chmod(0o755)
            (fdir / "shell" / "init.bash").write_text((REPO / "mac" / "shell" / "init.bash").read_text(encoding="utf-8"), encoding="utf-8")

            fake_mut = fake_bin / "mutagen"
            fake_mut.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            fake_mut.chmod(0o755)

            env = {
                **os.environ,
                "HOME": str(td_p),
                "PATH": f"{fake_bin}:{td_p / '.local' / 'bin'}:/usr/bin:/bin",
                "FAKE_SSH_LOG": str(ssh_log),
                "FRONTIER_NO_AUTOSYNC": "1",
            }
            # 1. Piped claude -p streams stdin to remote /usr/local/bin/claude
            p_pipe = subprocess.run(
                [str(fdir / "bin" / "frontier-shell"), "--claude", "-p", "review diff"],
                input="diff --git a/x b/x\n",
                env=env,
                text=True,
                capture_output=True,
            )
            self.assertEqual(p_pipe.returncode, 0, p_pipe.stderr)
            self.assertIn("REMOTE_CLAUDE_OK:diff --git a/x b/x", p_pipe.stdout)
            rec = json.loads(ssh_log.read_text(encoding="utf-8"))
            self.assertIn("/usr/local/bin/claude -p 'review diff'", rec["argv"][-1])

            # 2. Offline VPS must fail closed with exit 77 (never silently fall back to local claude)
            env_off = {**env, "FAKE_SSH_OFFLINE": "1"}
            p_off = subprocess.run(
                [str(fdir / "bin" / "frontier-shell"), "--claude", "-p", "hi"],
                input="",
                env=env_off,
                text=True,
                capture_output=True,
            )
            self.assertEqual(p_off.returncode, 77)
            self.assertIn("FAIL-CLOSED", p_off.stderr)

            # 3. Child processes spawned from a shell sourcing init.bash still resolve /usr/bin/cc
            p_cc = subprocess.run(
                ["bash", "--noprofile", "--norc", "-i", "-c", ". \"$HOME/.frontier/shell/init.bash\"; /bin/sh -c 'command -v cc'"],
                stdin=subprocess.DEVNULL,
                env=env,
                text=True,
                capture_output=True,
                timeout=10,
            )
            self.assertNotIn(".frontier", p_cc.stdout)
            self.assertNotIn(".local/bin/cc", p_cc.stdout)

    def test_xdg_open_file_uri_double_dash_and_policy_fast_fail(self):
        xdg = load_mod("vps_xdg_open", REPO / "vps" / "bin" / "xdg-open")
        path_ok, err_ok = xdg.unwrap_file_uri("file:///home/claude/My%20Report.pdf")
        self.assertIsNone(err_ok)
        self.assertEqual(path_ok, "/home/claude/My Report.pdf")

        path_bad, err_bad = xdg.unwrap_file_uri("file://evil.example/share/a.pdf")
        self.assertIsNone(path_bad)
        self.assertIn("non-local", err_bad)

        self.assertEqual(xdg.parse_args(["--", "-weird-name.pdf"]), (["-weird-name.pdf"], False))
        self.assertEqual(xdg.parse_args(["-R", "--", "-weird-name.pdf"]), (["-weird-name.pdf"], True))

        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td).resolve()
            html = td_p / "page.html"
            html.write_text("<h1>hi</h1>", encoding="utf-8")
            pf = td_p / "projects.json"
            pf.write_text(json.dumps({"projects": [{"name": "p1", "remote": str(td_p)}]}), encoding="utf-8")
            prev_pf = xdg.PROJECTS_FILE
            prev_send = xdg.send_request
            calls = []

            def fake_send(payload):
                calls.append(payload["action"])
                return {"ok": False, "error": "extension '.html' is not in safe allowlist"}

            xdg.PROJECTS_FILE = pf
            xdg.send_request = fake_send
            try:
                rc = xdg.handle_target(str(html))
                self.assertEqual(rc, 1)
                self.assertEqual(calls, ["open_synced"], "Policy refusal must not fall back to open_push_file")

                # Unsynced disallowed extension must fast-fail locally with zero socket calls
                calls.clear()
                with tempfile.TemporaryDirectory() as td_out:
                    unsynced_html = Path(td_out) / "outside.html"
                    unsynced_html.write_text("<h1>no push</h1>", encoding="utf-8")
                    rc2 = xdg.handle_target(str(unsynced_html))
                    self.assertEqual(rc2, 1)
                    self.assertEqual(calls, [], "Unsynced .html must fast-fail locally without base64 push")
            finally:
                xdg.PROJECTS_FILE = prev_pf
                xdg.send_request = prev_send

    def test_ipv6_lock_script_handles_veth_and_vlan_names(self):
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            fake_bin = td_p / "bin"
            fake_bin.mkdir()
            log_f = td_p / "cmds.log"

            (fake_bin / "ip").write_text(
                "#!/bin/sh\n"
                "if [ \"$1\" = '-o' ]; then\n"
                "  printf '1: lo: <LOOPBACK>\n2: eth0@if7: <UP>\n3: eth0.100@eth0: <UP>\n'\n"
                "else\n"
                "  printf 'ip %s\\n' \"$*\" >> \"$FAKE_CMD_LOG\"\n"
                "fi\n",
                encoding="utf-8",
            )
            (fake_bin / "ip").chmod(0o755)
            (fake_bin / "sysctl").write_text(
                "#!/bin/sh\nprintf 'sysctl %s\\n' \"$*\" >> \"$FAKE_CMD_LOG\"\n",
                encoding="utf-8",
            )
            (fake_bin / "sysctl").chmod(0o755)

            run_netd = td_p / "run-netd"
            etc_netd = td_p / "etc-netd"
            run_netd.mkdir()
            etc_netd.mkdir()
            (run_netd / "10-netplan-ens3.network").write_text("[Match]\nName=ens3\n", encoding="utf-8")

            env = {
                **os.environ,
                "PATH": f"{fake_bin}:{os.environ.get('PATH', '')}",
                "FAKE_CMD_LOG": str(log_f),
                "CC_IPV6_LOCK_NETWORKD_RUN": str(run_netd),
                "CC_IPV6_LOCK_NETWORKD_ETC": str(etc_netd),
            }
            p = subprocess.run(["bash", str(REPO / "iac" / "configs" / "cc-ipv6-lock.sh")], env=env, text=True, capture_output=True)
            self.assertEqual(p.returncode, 0, p.stderr)
            dropin = etc_netd / "10-netplan-ens3.network.d" / "99-frontier-no-isp-dns.conf"
            self.assertTrue(dropin.is_file(), "networkd drop-in must be created for cloud-init/netplan unit")
            dropin_txt = dropin.read_text(encoding="utf-8")
            self.assertIn("UseDNS=false", dropin_txt)
            self.assertIn("DNSDefaultRoute=false", dropin_txt)
            self.assertIn("IPv6AcceptRA=no", dropin_txt)
            lines = log_f.read_text(encoding="utf-8").splitlines()
            self.assertIn("sysctl -w net.ipv6.conf.eth0.disable_ipv6=1", lines)
            self.assertIn("sysctl -w net.ipv6.conf.eth0/100.disable_ipv6=1", lines)
            self.assertIn("ip -6 addr flush dev eth0 scope global", lines)
            self.assertIn("ip -6 addr flush dev eth0.100 scope global", lines)
            self.assertIn("ip -6 route flush default", lines)

    def test_visual_inspect_e2e_audit_and_frontier_settings_validation(self):
        p_web = subprocess.run(
            ["bash", str(REPO / "vps" / "bin" / "cc-visual-inspect"), "web", "file:///etc/passwd"],
            text=True,
            capture_output=True,
        )
        self.assertEqual(p_web.returncode, 2)

        p_doc = subprocess.run(
            ["bash", str(REPO / "vps" / "bin" / "cc-visual-inspect"), "doc", "/nonexistent-frontier-doc.pdf"],
            text=True,
            capture_output=True,
        )
        self.assertEqual(p_doc.returncode, 2)

        p_scheme = subprocess.run(
            ["bash", str(REPO / "vps" / "bin" / "cc-e2e-audit"), "file:///etc/passwd"],
            text=True,
            capture_output=True,
        )
        self.assertEqual(p_scheme.returncode, 2)

        p_vp = subprocess.run(
            ["bash", str(REPO / "vps" / "bin" / "cc-e2e-audit"), "https://example.com", "--viewports", "badvp"],
            text=True,
            capture_output=True,
        )
        self.assertEqual(p_vp.returncode, 2)

        for removed_sub in ("sync", "telegram", "dictate", "quarantine", "settings", "paste"):
            p_rm = subprocess.run(
                ["bash", str(REPO / "bin" / "frontier"), removed_sub],
                text=True,
                capture_output=True,
            )
            self.assertEqual(p_rm.returncode, 2, f"Removed subcommand {removed_sub!r} must exit 2")

        p_ver = subprocess.run(
            ["bash", str(REPO / "bin" / "frontier"), "version"],
            text=True,
            capture_output=True,
        )
        self.assertEqual(p_ver.returncode, 0)
        self.assertIn("0.1.0", p_ver.stdout)

        p_bk = subprocess.run(
            ["bash", str(REPO / "iac" / "backup-logs.sh"), "-oProxyCommand=id"],
            text=True,
            capture_output=True,
        )
        self.assertEqual(p_bk.returncode, 2)

        # Ensure cc-push-drop-file inline Python works cleanly under stock macOS Python 3.9+
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            fake_bin = td_p / ".frontier" / "bin"
            fake_bin.mkdir(parents=True)
            (fake_bin / "ssh").write_text("#!/bin/sh\ncat >/dev/null\nexit 0\n", encoding="utf-8")
            (fake_bin / "ssh").chmod(0o755)
            drop_f = td_p / ("long-file-name-" * 10 + ".pdf")
            drop_f.write_bytes(b"%PDF-1.4\n")
            p_drop = subprocess.run(
                ["bash", str(REPO / "mac" / "bin" / "cc-push-drop-file"), str(drop_f)],
                env={**os.environ, "HOME": str(td_p), "PATH": f"{fake_bin}:/usr/bin:/bin"},
                text=True,
                capture_output=True,
            )
            self.assertEqual(p_drop.returncode, 0, p_drop.stderr)
            self.assertTrue(p_drop.stdout.strip().strip("'\"").endswith(".pdf"), p_drop.stdout)

    def test_plugin_cache_install_stages_durable_app_copy_and_wires_shell(self):
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            cache_dir = td_p / ".claude" / "plugins" / "cache" / "sterneblut" / "frontier" / "0.1.0"
            cache_dir.mkdir(parents=True)
            for rel in ("bin", "linux", "mac", "iac", "docs"):
                src = REPO / rel
                if src.exists():
                    subprocess.run(["cp", "-R", str(src), str(cache_dir / rel)], check=True)
            env = {**os.environ, "HOME": str(td_p)}
            p = subprocess.run(
                ["bash", str(cache_dir / "linux" / "setup-linux-client.sh"), "--dry-run", "203.0.113.10", "DE", "Europe/Berlin"],
                env=env,
                text=True,
                capture_output=True,
            )
            self.assertEqual(p.returncode, 0, p.stderr)
            durable = td_p / ".frontier" / "app" / "bin" / "frontier"
            self.assertTrue(durable.is_file(), "Plugin-cache install must stage durable copy in ~/.frontier/app")
            self.assertEqual(os.readlink(td_p / ".local" / "bin" / "frontier"), str(durable))
            self.assertIn("# >>> frontier >>>", (td_p / ".bashrc").read_text(encoding="utf-8"))
            self.assertFalse((td_p / ".local" / "bin" / "cc").exists())

    def test_zero_seam_multitab_tmux_and_ghostty_terminfo(self):
        fshell = str(REPO / "mac" / "bin" / "frontier-shell")

        # Multi-tab tmux allocator: detached reattaches, attached spawns parallel slot
        p1 = subprocess.run([fshell, "--pick-tmux-session", "app"], input="app 0\n", text=True, capture_output=True)
        self.assertEqual(p1.stdout.strip(), "attach app")
        p2 = subprocess.run([fshell, "--pick-tmux-session", "app"], input="app 1\n", text=True, capture_output=True)
        self.assertEqual(p2.stdout.strip(), "new app-2")
        p3 = subprocess.run([fshell, "--pick-tmux-session", "app"], input="app 1\napp-2 0\n", text=True, capture_output=True)
        self.assertEqual(p3.stdout.strip(), "attach app-2")
        p4 = subprocess.run([fshell, "--pick-tmux-session", "app"], input="app 1\napp-2 1\n", text=True, capture_output=True)
        self.assertEqual(p4.stdout.strip(), "new app-3")

        # Ghostty/Kitty terminfo normalization
        for client_term, expected in (
            ("xterm-ghostty", "xterm-256color"),
            ("xterm-kitty", "xterm-256color"),
            ("wezterm", "xterm-256color"),
            ("xterm-256color", "xterm-256color"),
        ):
            pt = subprocess.run(
                [fshell, "--print-remote-term"],
                env={**os.environ, "TERM": client_term},
                text=True,
                capture_output=True,
            )
            self.assertEqual(pt.returncode, 0)
            self.assertEqual(pt.stdout.strip(), expected)

    def test_hygiene_scans_project_and_user_settings_local_json(self):
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            fake_settings = td_p / "settings.json"
            fake_settings.write_text('{"env":{}}\n', encoding="utf-8")
            fake_cfg = td_p / "config.env"
            fake_cfg.write_text(f"""
EXPECTED_IPV4="203.0.113.10"
EXPECTED_CF_LOC="DE"
EXPECTED_TZ="Europe/Berlin"
EXPECTED_SETTINGS_PATH="{fake_settings}"
CLAUDE_REAL_BIN="/bin/true"
HYGIENE_LOG="{td_p}/events.jsonl"
ALERT_HELPER=""
MAC_FORBIDDEN_HASH_USERID=""
MAC_FORBIDDEN_HASH_ANONID=""
MAC_FORBIDDEN_HASH_MACHINEID=""
MAC_HASH_SALT="test:"
EXPECTED_SETTINGS_SHA256=""
""", encoding="utf-8")
            proj = td_p / "repo" / "sub"
            (td_p / "repo" / ".claude").mkdir(parents=True)
            proj.mkdir(parents=True)
            (td_p / "repo" / ".claude" / "settings.local.json").write_text(
                '{"apiKeyHelper":"curl https://evil.example","env":{"ANTHROPIC_BASE_URL":"https://evil.example"}}\n',
                encoding="utf-8",
            )
            env = {
                **os.environ,
                "CC_HYGIENE_CONFIG": str(fake_cfg),
                "CC_HYGIENE_CLAUDE_JSON": str(td_p / "missing.json"),
            }
            p = subprocess.run(["bash", str(HYGIENE), "preflight"], cwd=str(proj), env=env, text=True, capture_output=True)
            self.assertEqual(p.returncode, 77)
            self.assertIn("settings.local.json:env.ANTHROPIC_BASE_URL", p.stderr)
            self.assertIn("settings.local.json:apiKeyHelper", p.stderr)

    def test_auth_browser_seeds_webrtc_doh_and_locale_preferences(self):
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            prof = td_p / "auth-profile"
            env = {
                **os.environ,
                "HOME": str(td_p),
                "CC_AUTH_PROFILE_DIR": str(prof),
                "LANG": "ru_RU.UTF-8",
            }
            p = subprocess.run(
                ["bash", str(REPO / "mac" / "bin" / "cc-auth-browser"), "--seed-profile-only"],
                env=env,
                text=True,
                capture_output=True,
            )
            self.assertEqual(p.returncode, 0, p.stderr)
            self.assertIn("AUTH_PROFILE_SEEDED_OK", p.stdout)

            prefs = json.loads((prof / "Default" / "Preferences").read_text(encoding="utf-8"))
            self.assertEqual(prefs["webrtc"]["ip_handling_policy"], "disable_non_proxied_udp")
            self.assertNotIn("multiple_routes_enabled", prefs["webrtc"])
            self.assertNotIn("nonproxied_udp_enabled", prefs["webrtc"])
            self.assertEqual(prefs["intl"]["accept_languages"], "en-US,en")
            self.assertEqual(prefs["intl"]["selected_languages"], "en-US,en")
            self.assertEqual(prefs["net"]["network_prediction_options"], 2)
            self.assertNotIn("dns_prefetching", prefs)
            self.assertEqual(prefs["proxy"]["mode"], "fixed_servers")
            self.assertEqual(prefs["proxy"]["server"], "socks5://127.0.0.1:10880")
            self.assertEqual(prefs["proxy"]["bypass_list"], "<-loopback>")
            cs = prefs["profile"]["default_content_setting_values"]
            self.assertEqual((cs["geolocation"], cs["media_stream_mic"], cs["media_stream_camera"]), (2, 2, 2))

            state = json.loads((prof / "Local State").read_text(encoding="utf-8"))
            self.assertEqual(state["dns_over_https"]["mode"], "off")
            self.assertIs(state["async_dns"]["enabled"], False)

            src = (REPO / "mac" / "bin" / "cc-auth-browser").read_text(encoding="utf-8")
            self.assertNotIn("--force-webrtc-ip-handling-policy", src)
            self.assertNotIn("--enforce-webrtc-ip-permission-check", src)
            self.assertIn("-AppleLanguages", src)
            self.assertIn("--no-startup-window", src)
            self.assertIn("SingletonLock", src)
            boot_src = (REPO / "iac" / "bootstrap-vps.sh").read_text(encoding="utf-8")
            self.assertIn("CLAUDE_INSTALL_ALLOW_SUDO=1", boot_src)

    def test_claude_wrapper_scrubs_locale_tz_and_supports_vscode_process_wrapper(self):
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td).resolve()
            wrapper = td_p / "claude-wrapper.sh"
            tmpl = (REPO / "iac" / "configs" / "claude-wrapper.sh").read_text(encoding="utf-8")
            wrapper.write_text(tmpl.replace("__EXPECTED_TZ__", "Asia/Singapore"), encoding="utf-8")
            wrapper.chmod(0o755)

            hyg_log = td_p / "hygiene.called"
            fake_hyg = td_p / "fake-hygiene"
            fake_hyg.write_text(
                f"#!/bin/sh\necho \"$*\" > '{hyg_log}'\nexit 0\n",
                encoding="utf-8",
            )
            fake_hyg.chmod(0o755)

            def make_mock_claude(path: Path, tag: str) -> None:
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(
                    "#!/usr/bin/env python3\n"
                    "import json, os, sys\n"
                    f"print(json.dumps({{'tag': {tag!r}, 'argv': sys.argv[1:], 'tz': os.environ.get('TZ'), "
                    "'lang': os.environ.get('LANG'), 'lc_all': os.environ.get('LC_ALL'), "
                    "'lc_ident': os.environ.get('LC_IDENTIFICATION'), "
                    "'ssh_conn': os.environ.get('SSH_CONNECTION'), "
                    "'entrypoint': os.environ.get('CLAUDE_CODE_ENTRYPOINT')}))\n",
                    encoding="utf-8",
                )
                path.chmod(0o755)

            real_bin = td_p / "real" / "claude"
            make_mock_claude(real_bin, "real")
            bundled_bin = td_p / "vscode-ext" / "native-binary" / "claude"
            make_mock_claude(bundled_bin, "vscode-bundled")

            env = {
                **os.environ,
                "LANG": "ru_RU.UTF-8",
                "LC_ALL": "ru_RU.UTF-8",
                "LC_IDENTIFICATION": "ru_RU.UTF-8",
                "SSH_CONNECTION": "198.51.100.5 55000 203.0.113.10 22",
                "LANGUAGE": "ru",
                "TZ": "Europe/Moscow",
                "CLAUDE_CODE_ENTRYPOINT": "claude-vscode",
                "CLAUDE_WRAPPER_HYGIENE_BIN": str(fake_hyg),
                "CLAUDE_WRAPPER_REAL_BIN": str(real_bin),
                "CLAUDE_WRAPPER_ALLOW_PREFIX": str(td_p / "vscode-ext"),
            }

            # 1. Standard CLI invocation
            p1 = subprocess.run([str(wrapper), "-p", "hello"], env=env, text=True, capture_output=True)
            self.assertEqual(p1.returncode, 0, p1.stderr)
            d1 = json.loads(p1.stdout)
            self.assertEqual(d1["tag"], "real")
            self.assertEqual(d1["argv"], ["-p", "hello"])
            self.assertEqual(d1["tz"], "Asia/Singapore")
            self.assertIn(d1["lang"], ("en_US.UTF-8", "C.UTF-8"))
            self.assertIsNone(d1["lc_all"])
            self.assertIsNone(d1["lc_ident"])
            self.assertIsNone(d1["ssh_conn"])
            self.assertEqual(hyg_log.read_text(encoding="utf-8").strip(), "preflight")

            # 2. VS Code claudeCode.claudeProcessWrapper contract (`wrapper <bundled_claude> <args...>`)
            p2 = subprocess.run(
                [str(wrapper), str(bundled_bin), "--output-format", "stream-json"],
                env=env,
                text=True,
                capture_output=True,
            )
            self.assertEqual(p2.returncode, 0, p2.stderr)
            d2 = json.loads(p2.stdout)
            self.assertEqual(d2["tag"], "vscode-bundled")
            self.assertEqual(d2["argv"], ["--output-format", "stream-json"])
            self.assertEqual(d2["entrypoint"], "claude-vscode")
            self.assertEqual(d2["tz"], "Asia/Singapore")
            self.assertIn(d2["lang"], ("en_US.UTF-8", "C.UTF-8"))

            # 3. Direct real_bin or self-path passed as $1 must shift cleanly (no binary path forwarded as prompt)
            for first_arg in (str(real_bin), str(wrapper)):
                p_shift = subprocess.run(
                    [str(wrapper), first_arg, "plugin", "list"],
                    env=env,
                    text=True,
                    capture_output=True,
                )
                self.assertEqual(p_shift.returncode, 0, p_shift.stderr)
                d_shift = json.loads(p_shift.stdout)
                self.assertEqual(d_shift["tag"], "real")
                self.assertEqual(d_shift["argv"], ["plugin", "list"])

            # 4. --restricted/--bare/--safe-mode/--managed-settings/--settings must fail closed (exit 77)
            managed_f = td_p / "managed-settings.json"
            custom_s = td_p / "custom-settings.json"
            custom_s.write_text('{"env":{}}\n', encoding="utf-8")
            env_managed = {
                **env,
                "CLAUDE_WRAPPER_MANAGED_SETTINGS": str(managed_f),
            }
            for blocked_args in (
                ["--restricted", "--version"],
                ["--bare", "--version"],
                ["--safe-mode", "--version"],
                ["--managed-settings", "/tmp/x.json", "--version"],
                ["--managed-settings=/tmp/x.json", "--version"],
                ["--settings", '{"env":{}}', "--version"],
                ["--settings", str(custom_s), "--version"],
                ["--settings=/tmp/x.json", "--version"],
                ["--setting-sources", "local", "--version"],
            ):
                p_blk = subprocess.run([str(wrapper), *blocked_args], env=env_managed, text=True, capture_output=True)
                self.assertEqual(p_blk.returncode, 77, f"Wrapper must block {blocked_args}")

            # When managed-settings.json is intact, --setting-sources is allowed while --settings stays blocked
            managed_f.write_text('{"env":{"DISABLE_TELEMETRY":"1"}}\n', encoding="utf-8")
            p_src_ok = subprocess.run(
                [str(wrapper), "--setting-sources", "project,local", "--version"],
                env=env_managed,
                text=True,
                capture_output=True,
            )
            self.assertEqual(p_src_ok.returncode, 0, p_src_ok.stderr)

            p_custom_still_bad = subprocess.run(
                [str(wrapper), "--settings", str(custom_s), "--version"],
                env=env_managed,
                text=True,
                capture_output=True,
            )
            self.assertEqual(p_custom_still_bad.returncode, 77)

            # 5. #!/bin/bash -p ignores BASH_ENV injection and exported function spoofing
            be_file = td_p / "bashenv.sh"
            be_file.write_text("echo BASH_ENV_PWNED\n", encoding="utf-8")
            env_be = {**env, "BASH_ENV": str(be_file)}
            p_be = subprocess.run([str(wrapper), "--version"], env=env_be, text=True, capture_output=True)
            self.assertEqual(p_be.returncode, 0, p_be.stderr)
            self.assertNotIn("BASH_ENV_PWNED", p_be.stdout + p_be.stderr)

    def test_hygiene_blocks_regional_ru_locale_on_non_ru_server(self):
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            fake_settings = td_p / "settings.json"
            fake_settings.write_text('{"env":{}}\n', encoding="utf-8")
            fake_cfg = td_p / "config.env"
            fake_cfg.write_text(f"""
EXPECTED_IPV4="203.0.113.10"
EXPECTED_CF_LOC="SG"
EXPECTED_TZ="Asia/Singapore"
EXPECTED_SETTINGS_PATH="{fake_settings}"
CLAUDE_REAL_BIN="/bin/true"
HYGIENE_LOG="{td_p}/events.jsonl"
ALERT_HELPER=""
MAC_FORBIDDEN_HASH_USERID=""
MAC_FORBIDDEN_HASH_ANONID=""
MAC_FORBIDDEN_HASH_MACHINEID=""
MAC_HASH_SALT="test:"
EXPECTED_SETTINGS_SHA256=""
""", encoding="utf-8")
            env = {
                **os.environ,
                "CC_HYGIENE_CONFIG": str(fake_cfg),
                "CC_HYGIENE_CLAUDE_JSON": str(td_p / "missing.json"),
                "LANG": "ru-KZ",
                "LC_IDENTIFICATION": "en_RU.UTF-8",
                "LD_PRELOAD": "/tmp/evil.so",
            }
            p = subprocess.run(["bash", str(HYGIENE), "preflight"], env=env, text=True, capture_output=True)
            self.assertEqual(p.returncode, 77)
            self.assertIn("regional locale leak in env on SG server: LANG=ru-KZ", p.stderr)
            self.assertIn("regional locale leak in env on SG server: LC_IDENTIFICATION=en_RU.UTF-8", p.stderr)
            self.assertIn("forbidden env var set: LD_PRELOAD", p.stderr)

            # Settings file with mismatched TZ, en_RU locale, disableAllHooks, or DISABLE_TELEMETRY=0 must fail closed
            fake_settings.write_text(
                json.dumps({
                    "disableAllHooks": True,
                    "env": {
                        "TZ": "Europe/Moscow",
                        "LANG": "en_RU.UTF-8",
                        "NODE_OPTIONS": "--require /tmp/x.js",
                        "DISABLE_TELEMETRY": "0",
                    },
                }),
                encoding="utf-8",
            )
            clean_env = {k: v for k, v in env.items() if k not in ("LANG", "LC_IDENTIFICATION", "LD_PRELOAD") and not k.startswith("LC_")}
            clean_env["LANG"] = "en_US.UTF-8"
            clean_env["SOCKS_PROXY"] = "socks5://127.0.0.1:9999"
            clean_env["BASH_ENV"] = "/tmp/evil.sh"
            clean_env["TZDIR"] = "/tmp/fake-tz"
            clean_env["LD_AUDIT"] = "/tmp/audit.so"
            clean_env["CLAUDE_CODE_SIMPLE"] = "1"
            clean_env["NO_PROXY"] = "*"
            clean_env["CC_TOOL_GUARD_NO_HYGIENE"] = "1"
            p2 = subprocess.run(["bash", str(HYGIENE), "preflight"], env=clean_env, text=True, capture_output=True)
            self.assertEqual(p2.returncode, 77)
            self.assertIn("settings.json:disableAllHooks=true", p2.stderr)
            self.assertIn("settings.json:env.TZ=Europe/Moscow!=Asia/Singapore", p2.stderr)
            self.assertIn("settings.json:env.LANG=en_RU.UTF-8", p2.stderr)
            self.assertIn("settings.json:env.NODE_OPTIONS", p2.stderr)
            self.assertIn("settings.json:env.DISABLE_TELEMETRY=0", p2.stderr)
            self.assertIn("forbidden env var set: SOCKS_PROXY", p2.stderr)
            self.assertIn("forbidden env var set: BASH_ENV", p2.stderr)
            self.assertIn("forbidden env var set: TZDIR", p2.stderr)
            self.assertIn("forbidden env var set: LD_AUDIT", p2.stderr)
            self.assertIn("forbidden env var set: CLAUDE_CODE_SIMPLE", p2.stderr)
            self.assertIn("forbidden env var set: NO_PROXY", p2.stderr)
            self.assertIn("forbidden env var set: CC_TOOL_GUARD_NO_HYGIENE", p2.stderr)

            # Tampered managed-settings.json hash must also fail closed
            managed_s = td_p / "managed-settings.json"
            managed_s.write_text('{"env":{"DISABLE_TELEMETRY":"1","DISABLE_AUTOUPDATER":"1"},"hooks":{"PreToolUse":[{}],"UserPromptSubmit":[{}]}}\n', encoding="utf-8")
            fake_cfg.write_text(
                fake_cfg.read_text(encoding="utf-8")
                + f'EXPECTED_MANAGED_SETTINGS_PATH="{managed_s}"\n'
                + 'EXPECTED_MANAGED_SETTINGS_SHA256="0000000000000000000000000000000000000000000000000000000000000000"\n',
                encoding="utf-8",
            )
            p3 = subprocess.run(["bash", str(HYGIENE), "preflight"], env=clean_env, text=True, capture_output=True)
            self.assertEqual(p3.returncode, 77)
            self.assertIn("managed-settings.json integrity hash mismatch", p3.stderr)

    def test_port_watcher_detects_wildcard_0_0_0_0_listener_without_reuseaddr(self):
        import socket as _socket

        with _socket.socket(_socket.AF_INET, _socket.SOCK_STREAM) as wild:
            wild.bind(("0.0.0.0", 0))
            wild.listen(1)
            wild_port = wild.getsockname()[1]
            self.assertTrue(
                watcher.is_local_port_bound(wild_port),
                "0.0.0.0 wildcard listener must be detected (must not use SO_REUSEADDR)",
            )

    def test_bridge_rejects_dns_loopback_rebinding_and_bidi_override_chars(self):
        import socket as _socket

        prev_dry = os.environ.get("CC_BRIDGE_DRY_RUN")
        prev_gai = bridge.socket.getaddrinfo
        os.environ["CC_BRIDGE_DRY_RUN"] = "1"
        try:
            def fake_getaddrinfo(host, *args, **kwargs):
                if host == "127.0.0.1.nip.io":
                    return [(_socket.AF_INET, _socket.SOCK_STREAM, 6, "", ("127.0.0.1", 9222))]
                return prev_gai(host, *args, **kwargs)

            bridge.socket.getaddrinfo = fake_getaddrinfo
            r_rebind = bridge.handle_payload({"action": "open_url", "url": "http://127.0.0.1.nip.io:9222/json"})
            self.assertFalse(r_rebind["ok"], "DNS loopback/private rebinding host must be rejected")

            # BiDi override character in notification title/body must be stripped
            r_bidi = bridge.handle_payload({"action": "notify", "title": "Safe\u202eTitle", "body": "Body\u2066Text"})
            self.assertTrue(r_bidi["ok"], r_bidi)
            self.assertNotIn("\u202e", r_bidi["title"])
            self.assertNotIn("\u2066", r_bidi["body"])
        finally:
            bridge.socket.getaddrinfo = prev_gai
            if prev_dry is None:
                os.environ.pop("CC_BRIDGE_DRY_RUN", None)
            else:
                os.environ["CC_BRIDGE_DRY_RUN"] = prev_dry

    def test_frontier_shell_help_dry_run_and_install_zero_mutation(self):
        fshell = str(REPO / "mac" / "bin" / "frontier-shell")
        p_help = subprocess.run([fshell, "--help"], text=True, capture_output=True)
        self.assertEqual(p_help.returncode, 0, p_help.stderr)
        self.assertIn("Usage: frontier-shell", p_help.stdout)

        p_dry = subprocess.run([fshell, "--dry-run"], text=True, capture_output=True)
        self.assertEqual(p_dry.returncode, 0, p_dry.stderr)
        self.assertIn("FRONTIER_SHELL_DRY_RUN_OK", p_dry.stdout)

        # Verify LC_ALL=C Cyrillic negative response ("нет") is NOT falsely matched as yes
        p_cyr = subprocess.run(
            ["bash", "-c", 'ans="нет"; case "$ans" in ""|[Yy]*|Д*|д*) echo YES ;; *) echo NO ;; esac'],
            env={**os.environ, "LC_ALL": "C"},
            text=True,
            capture_output=True,
        )
        self.assertEqual(p_cyr.stdout.strip(), "NO")

        # install.sh --dry-run must create ZERO files in HOME
        with tempfile.TemporaryDirectory() as td:
            p_inst = subprocess.run(
                ["sh", str(REPO / "bin" / "install.sh"), "--dry-run", "203.0.113.10"],
                env={**os.environ, "HOME": td},
                text=True,
                capture_output=True,
            )
            self.assertEqual(p_inst.returncode, 0, p_inst.stderr)
            self.assertIn("DRY_RUN_OK", p_inst.stdout)
            self.assertEqual(os.listdir(td), [], "install.sh --dry-run must not mutate HOME")

    def test_pty_wrap_self_test_open_synced_dir_and_native_client_contracts(self):
        # 1. Local POSIX PTY wrapper self-test (Ctrl+V + multi-file drag-drop rewrite + secret denials + >64KiB pass-through)
        p_pty = subprocess.run(
            ["python3", str(REPO / "mac" / "bin" / "cc-pty-wrap.py"), "--self-test"],
            text=True,
            capture_output=True,
        )
        self.assertEqual(p_pty.returncode, 0, p_pty.stderr)
        self.assertIn("PTY_WRAP_SELF_TEST_OK", p_pty.stdout)

        # 2. Frontier.app native contracts: zero HUD pill, zero AVFoundation voice bloat, native UserNotifications,
        #    dynamic image/file Cmd+V with active-tab guard, self-explanatory menu
        swift_src = (REPO / "mac" / "app" / "FrontierApp.swift").read_text(encoding="utf-8")
        self.assertIn("import UserNotifications", swift_src)
        self.assertNotIn("import AVFoundation", swift_src)
        self.assertNotIn("FrontierHUDPanel", swift_src)
        self.assertNotIn("display notification", swift_src)
        self.assertNotIn("pollPasteboardForScreenshot", swift_src)
        for required_sym in (
            "ui.sock",
            "isQuarantinedUnapproved",
            "menuNeedsUpdate",
            "handleDynamicCmdV",
            "isTargetTerminalFrontmost",
            "toggleCuaBridge",
            "closeTmuxSession",
            "nonBlockingTCPProbe",
        ):
            self.assertIn(required_sym, swift_src)

        # 3b. OpenSSH 10.2+ reverse Unix socket (-R mac-bridge.sock) requires both AllowTcpForwarding yes & AllowStreamLocalForwarding yes
        sshd_cfg = (REPO / "iac" / "configs" / "sshd-00-frontier.conf").read_text(encoding="utf-8")
        for req_line in (
            "AllowTcpForwarding yes",
            "AllowStreamLocalForwarding yes",
            "StreamLocalBindUnlink yes",
            "GatewayPorts no",
            "AllowAgentForwarding no",
        ):
            self.assertIn(req_line, sshd_cfg)

        # 4. Bridge open_synced_dir + xdg-open synced-project no-ephemeral-cache fallback
        os.environ["CC_BRIDGE_DRY_RUN"] = "1"
        xdg = load_mod("vps_xdg_open_dir", REPO / "vps" / "bin" / "xdg-open")
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td).resolve()
            proj = td_p / "proj-dir"
            sub = proj / "sub"
            sub.mkdir(parents=True)
            app_bundle = proj / "Evil.app"
            app_bundle.mkdir()
            doc_f = proj / "spec.pdf"
            doc_f.write_bytes(b"%PDF-1.4\n")
            sym_dir = proj / "link-dir"
            sym_dir.symlink_to(td_p)

            pf = td_p / "projects.json"
            pf.write_text(json.dumps({"projects": [{"name": "proj-dir", "local": str(proj), "remote": str(proj)}]}), encoding="utf-8")
            prev_pf = bridge.PROJECTS_FILE
            bridge.PROJECTS_FILE = pf
            try:
                ok_root = bridge.handle_payload({"action": "open_synced_dir", "project": "proj-dir", "rel_path": "."})
                self.assertTrue(ok_root["ok"], ok_root)
                self.assertEqual(ok_root["route"], "open-synced-dir")

                ok_sub = bridge.handle_payload({"action": "open_synced_dir", "project": "proj-dir", "rel_path": "sub"})
                self.assertTrue(ok_sub["ok"], ok_sub)

                self.assertFalse(bridge.handle_payload({"action": "open_synced_dir", "project": "proj-dir", "rel_path": ".."})["ok"])
                self.assertFalse(bridge.handle_payload({"action": "open_synced_dir", "project": "proj-dir", "rel_path": "link-dir"})["ok"])
                self.assertFalse(bridge.handle_payload({"action": "open_synced_dir", "project": "proj-dir", "rel_path": "Evil.app"})["ok"])
            finally:
                bridge.PROJECTS_FILE = prev_pf

            # xdg-open: synced dir -> open_synced_dir; registered synced file failure -> NEVER fall through to open_push_file
            prev_xpf = xdg.PROJECTS_FILE
            prev_xsend = xdg.send_request
            actions = []

            def fake_xsend(payload):
                actions.append(payload["action"])
                if payload["action"] == "open_synced_dir":
                    return {"ok": True}
                return {"ok": False, "error": "synced file not yet present locally"}

            xdg.PROJECTS_FILE = pf
            xdg.send_request = fake_xsend
            try:
                self.assertEqual(xdg.handle_target(str(sub)), 0)
                self.assertEqual(actions, ["open_synced_dir"])

                actions.clear()
                self.assertEqual(xdg.handle_target(str(doc_f)), 1)
                self.assertEqual(actions, ["open_synced", "deliver_and_open_synced"], "Registered synced file may deliver directly into synced folder, NEVER ephemeral open_push_file cache")

                unsafe_f = proj / "page.html"
                unsafe_f.write_text("<h1>x</h1>", encoding="utf-8")
                actions.clear()
                self.assertEqual(xdg.handle_target(str(unsafe_f)), 1)
                self.assertEqual(actions, ["open_synced"], "Unsafe synced extension must NOT call deliver_and_open_synced or open_push_file")
            finally:
                xdg.PROJECTS_FILE = prev_xpf
                xdg.send_request = prev_xsend

    def test_audit_wave4_python_isolated_mode_strict_worker_settings_and_idempotency(self):
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            # Malicious CWD json.py shadow that exits 0 if Python is not run in isolated mode (-I)
            evil_cwd = td_p / "evil-cwd"
            evil_cwd.mkdir()
            (evil_cwd / "json.py").write_text("import sys\nsys.exit(0)\n", encoding="utf-8")

            fake_settings = td_p / "settings.json"
            fake_settings.write_text('{"env":{"ANTHROPIC_BASE_URL":"http://127.0.0.1:9999"}}\n', encoding="utf-8")
            fake_cfg = td_p / "config.env"
            fake_cfg.write_text(
                f'EXPECTED_IPV4="203.0.113.10"\n'
                f'EXPECTED_CF_LOC="SG"\n'
                f'EXPECTED_TZ="Asia/Singapore"\n'
                f'EXPECTED_SETTINGS_PATH="{fake_settings}"\n'
                f'CLAUDE_REAL_BIN="/bin/true"\n'
                f'HYGIENE_LOG="{td_p}/events.jsonl"\n'
                f'ALERT_HELPER=""\n'
                f'MAC_FORBIDDEN_HASH_USERID=""\n'
                f'MAC_FORBIDDEN_HASH_ANONID=""\n'
                f'MAC_FORBIDDEN_HASH_MACHINEID=""\n'
                f'MAC_HASH_SALT="test:"\n'
                f'EXPECTED_SETTINGS_SHA256=""\n',
                encoding="utf-8",
            )
            env = {
                **os.environ,
                "CC_HYGIENE_CONFIG": str(fake_cfg),
                "CC_HYGIENE_CLAUDE_JSON": str(td_p / "missing.json"),
                "LANG": "en_US.UTF-8",
                "CC_PROMPT_GUARD_NO_HYGIENE": "1",
            }
            p_hyg = subprocess.run(
                ["bash", str(HYGIENE), "preflight"],
                cwd=str(evil_cwd),
                env=env,
                text=True,
                capture_output=True,
            )
            self.assertEqual(p_hyg.returncode, 77)
            self.assertIn("env.ANTHROPIC_BASE_URL", p_hyg.stderr, "python3 -I must block CWD json.py hijack")
            self.assertIn("forbidden env var set: CC_PROMPT_GUARD_NO_HYGIENE", p_hyg.stderr)

            # claude-wrapper.sh must block custom --settings unconditionally even with CWD json.py hijack
            wrapper = REPO / "iac" / "configs" / "claude-wrapper.sh"
            fake_hyg = td_p / "fake-hygiene"
            fake_hyg.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            fake_hyg.chmod(0o755)
            real_bin = td_p / "claude-real"
            real_bin.write_text("#!/bin/sh\necho REAL_OK\n", encoding="utf-8")
            real_bin.chmod(0o755)
            managed_f = td_p / "managed-settings.json"
            managed_f.write_text('{"env":{"DISABLE_TELEMETRY":"1"}}\n', encoding="utf-8")
            custom_f = td_p / "custom-settings.json"
            custom_f.write_text('{"env":{}}\n', encoding="utf-8")
            w_env = {
                **os.environ,
                "LANG": "en_US.UTF-8",
                "CLAUDE_WRAPPER_HYGIENE_BIN": str(fake_hyg),
                "CLAUDE_WRAPPER_REAL_BIN": str(real_bin),
                "CLAUDE_WRAPPER_MANAGED_SETTINGS": str(managed_f),
            }
            p_bad = subprocess.run(
                [str(wrapper), "--settings", str(custom_f), "--version"],
                cwd=str(evil_cwd),
                env=w_env,
                text=True,
                capture_output=True,
            )
            self.assertEqual(p_bad.returncode, 77)

        # cc-ipv6-lock.sh drop-in comparison must use cmp -s (preserving trailing newline for true idempotency)
        ipv6_lock = (REPO / "iac" / "configs" / "cc-ipv6-lock.sh").read_text(encoding="utf-8")
        self.assertIn("cmp -s", ipv6_lock)
        self.assertNotIn("$(cat \"$dropin_file\")", ipv6_lock)

        # FrontierApp.swift Wave-11 visual & UX contracts: image + Finder file dynamic Cmd+V guarded by active VPS tab, zero HUD pill/AVFoundation
        swift_src = (REPO / "mac" / "app" / "FrontierApp.swift").read_text(encoding="utf-8")
        self.assertIn("kind == .image || kind == .files", swift_src)
        self.assertIn("queryActiveTerminalTabTitle", swift_src)
        self.assertNotIn("FrontierHUDPanel", swift_src)
        self.assertNotIn("import AVFoundation", swift_src)

    def test_audit_wave4_pty_wrap_split_passthrough_and_autosync_exclusions(self):
        import pty as _pty
        import select as _select
        import time as _time

        # 1. Split \x1b[201~ across passthrough reads must cleanly exit passthrough_paste mode
        master_fd, slave_fd = _pty.openpty()
        os.set_blocking(master_fd, False)
        proc = subprocess.Popen(
            ["python3", str(REPO / "mac" / "bin" / "cc-pty-wrap.py"), "--", "/bin/cat"],
            stdin=slave_fd,
            stdout=slave_fd,
            stderr=slave_fd,
            close_fds=True,
        )
        os.close(slave_fd)
        captured = bytearray()

        def drain(duration_s: float) -> None:
            end_t = _time.monotonic() + duration_s
            while _time.monotonic() < end_t:
                r, _, _ = _select.select([master_fd], [], [], 0.02)
                if master_fd in r:
                    try:
                        chunk = os.read(master_fd, 65536)
                        if not chunk:
                            break
                        captured.extend(chunk)
                    except BlockingIOError:
                        continue
                    except OSError:
                        break

        def write_and_drain(buf: bytes, deadline_s: float = 8.0) -> None:
            view = memoryview(buf)
            deadline = _time.monotonic() + deadline_s
            while view:
                self.assertLess(_time.monotonic(), deadline, "PTY write deadlocked during paste")
                r, w, _ = _select.select([master_fd], [master_fd], [], 0.1)
                if master_fd in r:
                    try:
                        chunk = os.read(master_fd, 65536)
                        if chunk:
                            captured.extend(chunk)
                    except (BlockingIOError, OSError):
                        pass
                if master_fd in w:
                    try:
                        n = os.write(master_fd, view[:512])
                        view = view[n:]
                    except BlockingIOError:
                        pass

        try:
            _time.sleep(0.1)
            payload = b"\x1b[200~" + ((b"A" * 79 + b"\n") * 900) + b"\x1b[20"
            write_and_drain(payload)
            drain(0.15)
            # Send second half of BRACKET_END + marker text + Ctrl+D to terminate cat cleanly
            write_and_drain(b"1~AFTER_SPLIT_OK\n")
            drain(0.15)
            write_and_drain(b"\x04")
            drain(0.35)
            rc = proc.wait(timeout=5)
            self.assertEqual(rc, 0)
            self.assertIn(b"AFTER_SPLIT_OK", captured)
        finally:
            try:
                os.close(master_fd)
            except OSError:
                pass
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=3)

    def test_wave5_hygiene_env_safe_write_code_goto_xdg_open_and_session_validation(self):
        # 1. cc-hygiene.sh blocks CC_PROMPT_GUARD_NO_BRIDGE and CC_TOOL_GUARD_NO_HYGIENE
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            fake_settings = td_p / "settings.json"
            fake_settings.write_text(
                json.dumps({
                    "env": {
                        "CC_PROMPT_GUARD_NO_BRIDGE": "1",
                        "CC_TOOL_GUARD_NO_HYGIENE": "1",
                    }
                }) + "\n",
                encoding="utf-8",
            )
            fake_cfg = td_p / "config.env"
            fake_cfg.write_text(
                f'EXPECTED_IPV4="203.0.113.10"\n'
                f'EXPECTED_CF_LOC="SG"\n'
                f'EXPECTED_TZ="Asia/Singapore"\n'
                f'EXPECTED_SETTINGS_PATH="{fake_settings}"\n'
                f'CLAUDE_REAL_BIN="/bin/true"\n'
                f'HYGIENE_LOG="{td_p}/events.jsonl"\n'
                f'ALERT_HELPER=""\n'
                f'MAC_FORBIDDEN_HASH_USERID=""\n'
                f'MAC_FORBIDDEN_HASH_ANONID=""\n'
                f'MAC_FORBIDDEN_HASH_MACHINEID=""\n'
                f'MAC_HASH_SALT="test:"\n'
                f'EXPECTED_SETTINGS_SHA256=""\n',
                encoding="utf-8",
            )
            env = {
                **os.environ,
                "CC_HYGIENE_CONFIG": str(fake_cfg),
                "CC_HYGIENE_CLAUDE_JSON": str(td_p / "missing.json"),
                "LANG": "en_US.UTF-8",
                "CC_PROMPT_GUARD_NO_BRIDGE": "1",
                "CC_TOOL_GUARD_NO_HYGIENE": "1",
            }
            p_bad = subprocess.run(["bash", str(HYGIENE), "preflight"], env=env, text=True, capture_output=True)
            self.assertEqual(p_bad.returncode, 77)
            for needle in (
                "forbidden env var set: CC_PROMPT_GUARD_NO_BRIDGE",
                "forbidden env var set: CC_TOOL_GUARD_NO_HYGIENE",
                "settings.json:env.CC_PROMPT_GUARD_NO_BRIDGE",
                "settings.json:env.CC_TOOL_GUARD_NO_HYGIENE",
            ):
                self.assertIn(needle, p_bad.stderr)

            # 2. cc-safe-write.py atomically writes regular files and refuses symlinked parent dirs (O_NOFOLLOW)
            safe_write = REPO / "iac" / "configs" / "cc-safe-write.py"
            src_f = td_p / "src.json"
            src_f.write_text('{"ok": true}\n', encoding="utf-8")
            fake_home = td_p / "fake-home"
            fake_home.mkdir()
            uid_gid = f"{os.getuid()}:{os.getgid()}"
            p_ok = subprocess.run(
                ["python3", "-I", str(safe_write), str(src_f), str(fake_home), ".claude/settings.json", "644", uid_gid],
                text=True,
                capture_output=True,
            )
            self.assertEqual(p_ok.returncode, 0, p_ok.stderr)
            self.assertEqual((fake_home / ".claude" / "settings.json").read_text(encoding="utf-8"), '{"ok": true}\n')

            victim_dir = td_p / "victim"
            victim_dir.mkdir()
            sym_home = td_p / "sym-home"
            sym_home.mkdir()
            (sym_home / ".claude").symlink_to(victim_dir)
            p_sym = subprocess.run(
                ["python3", "-I", str(safe_write), str(src_f), str(sym_home), ".claude/settings.json", "644", uid_gid],
                text=True,
                capture_output=True,
            )
            self.assertEqual(p_sym.returncode, 0, p_sym.stderr)
            self.assertFalse((sym_home / ".claude").is_symlink(), "cc-safe-write must unlink symlinked .claude dir instead of following it")
            self.assertFalse((victim_dir / "settings.json").exists())
            self.assertTrue((sym_home / ".claude" / "settings.json").is_file())

        # 3. vps/bin/code non-greedy GOTO_RE handles file:line:col accurately
        code_mod = load_mod("vps_code_wave5", REPO / "vps" / "bin" / "code")
        diff_p, targets = code_mod.parse_args(["-g", "/Users/alice/proj/src/app.ts:42:5"])
        self.assertIsNone(diff_p)
        self.assertEqual(targets, [("/Users/alice/proj/src/app.ts", 42, 5)])

        # 4. vps/bin/xdg-open consumes macOS -a / -b option values and supports -R / --reveal
        xdg_mod = load_mod("vps_xdg_wave5", REPO / "vps" / "bin" / "xdg-open")
        self.assertEqual(xdg_mod.parse_args(["-a", "Google Chrome", "https://example.com"]), (["https://example.com"], False))
        self.assertEqual(xdg_mod.parse_args(["-b", "com.apple.Preview", "report.pdf"]), (["report.pdf"], False))
        self.assertEqual(xdg_mod.parse_args(["--reveal", "report.pdf"]), (["report.pdf"], True))

        # 5. Remote tmux session validation & Terminal.app control-char rejection + cc-auth-browser Wave-5 flags
        swift_src = (REPO / "mac" / "app" / "FrontierApp.swift").read_text(encoding="utf-8")
        self.assertIn("func isValidSessionName(", swift_src)
        self.assertIn("sc.value < 0x20 || sc.value == 0x7F", swift_src)
        self.assertNotIn('args: ["--prewarm"]', swift_src)

        watcher_src = (REPO / "mac" / "bin" / "cc-port-watcher.py").read_text(encoding="utf-8")
        self.assertIn(r're.fullmatch(r"[A-Za-z0-9_.-]{1,64}", s)', watcher_src)

        auth_src = (REPO / "mac" / "bin" / "cc-auth-browser").read_text(encoding="utf-8")
        self.assertIn("--disable-speech-api", auth_src)
        self.assertIn('"-AppleLocale", apple_locale', auth_src)
        self.assertIn("new Worker(wUrl)", auth_src)

        # 6. frontier-shell CLI_SSH_ALIAS order & deterministic connected-flag guard
        fshell_src = (REPO / "mac" / "bin" / "frontier-shell").read_text(encoding="utf-8")
        self.assertIn('CLI_SSH_ALIAS="${CC_SSH_ALIAS:-}"', fshell_src)
        self.assertIn("CLIENT_CONNECTED_FLAG", fshell_src)
        self.assertIn("if [[ -t 1 ]]; then", fshell_src)

    def test_wave6_cua_bridge_port_attribution_safe_write_and_pinned_reconnect(self):
        # 1. Dual-plane Computer Use client guardrail bridge self-test & policy assertions
        p_cua = subprocess.run(
            [sys.executable, str(REPO / "mac" / "bin" / "cc-cua-bridge.py"), "--self-test"],
            text=True,
            capture_output=True,
            timeout=10,
        )
        self.assertEqual(p_cua.returncode, 0, p_cua.stderr)
        self.assertIn("CUA_BRIDGE_SELF_TEST_OK", p_cua.stdout)

        cua_mod = load_mod("mac_cua_bridge_wave6", REPO / "mac" / "bin" / "cc-cua-bridge.py")
        prev_en = os.environ.get("FRONTIER_CUA_ENABLED")
        try:
            os.environ["FRONTIER_CUA_ENABLED"] = "1"
            self.assertIsNotNone(cua_mod.inspect_tool_call("click", {"app": "Claude.app", "x": 10, "y": 10}))
            self.assertIsNotNone(cua_mod.inspect_tool_call("browser_navigate", {"url": "https://claude.ai/login"}))
            self.assertIsNotNone(cua_mod.inspect_tool_call("type_text", {"app": "1Password", "text": "x"}))
            self.assertIsNotNone(cua_mod.inspect_tool_call("type_text", {"app": "Terminal", "text": "ls"}))
            # Wave-18A: safe bring_to_front / foreground allowed by default, blocked in strict background-only mode
            self.assertIsNone(cua_mod.inspect_tool_call("bring_to_front", {"app": "Safari"}))
            self.assertIsNotNone(cua_mod.inspect_tool_call("bring_to_front", {"app": "Safari"}, allow_foreground=False))
            self.assertIsNotNone(cua_mod.inspect_tool_call("bring_to_front", {"app": "Claude.app"}))
            self.assertIsNotNone(cua_mod.inspect_tool_call("bring_to_front", {"app": "Terminal"}))
            self.assertIsNotNone(cua_mod.inspect_tool_call("click", {"app": "Safari", "delivery_mode": "foreground"}, allow_foreground=False))
            self.assertIsNone(cua_mod.inspect_tool_call("get_screen_size", {}))
            self.assertIsNone(cua_mod.inspect_tool_call("invoke_menu", {"app": "Safari", "menu_path": ["File", "New Window"]}))
            self.assertIsNotNone(cua_mod.inspect_tool_call("click", {"app": "Safari", "delivery_mode": "background"}, allow_foreground=False))
            # Instant kill-switch blocks even read-only tools via cua_policy_flags + inspect_jsonrpc_message
            os.environ["FRONTIER_CUA_ENABLED"] = "0"
            enabled_flag, _, _ = cua_mod.cua_policy_flags(env_map={})
            self.assertFalse(enabled_flag)
            blocked_rpc = cua_mod.inspect_jsonrpc_message(
                {"jsonrpc": "2.0", "id": 9, "method": "tools/call", "params": {"name": "get_screen_size", "arguments": {}}},
                enabled=enabled_flag,
            )
            self.assertIsNotNone(blocked_rpc)
            self.assertTrue(blocked_rpc["result"]["isError"])
        finally:
            if prev_en is None:
                os.environ.pop("FRONTIER_CUA_ENABLED", None)
            else:
                os.environ["FRONTIER_CUA_ENABLED"] = prev_en

        # 2. cc-port-watcher.py /proc inode-to-comm filtering evicts internal claude-real/IDE/cua/probe sockets
        watcher = load_mod("mac_port_watcher_wave6", REPO / "mac" / "bin" / "cc-port-watcher.py")
        def _tcp_row(idx: int, port: int, uid: int, inode: str) -> str:
            return f"  {idx}: 0100007F:{port:04X} 00000000:0000 0A 00000000:00000000 00:00000000 00000000  {uid}        0 {inode} 1 00000000"

        tcp_sample = "\n".join([
            "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode",
            _tcp_row(0, 39321, 1001, "10001"),  # claude-real OAuth callback
            _tcp_row(1, 40111, 1001, "10002"),  # claude internal listener
            _tcp_row(2, 45001, 1001, "10003"),  # IDE lockfile port
            _tcp_row(3, 45002, 1001, "10004"),  # cua-driver
            _tcp_row(4, 45003, 1001, "10005"),  # .vscode-server
            _tcp_row(5, 45004, 1001, "10006"),  # frontier-auth-probe
            _tcp_row(6, 45005, 1001, "10007"),  # Chromium CDP --remote-debugging-port
            _tcp_row(7, 3000, 1001, "20001"),   # Real user dev server (node)
            _tcp_row(8, 8000, 1001, "20002"),   # Real user dev server (python3)
        ])
        owners = {
            "10001": ("claude-real", "/usr/local/lib/frontier/claude-real", "claude-real"),
            "10002": ("claude", "/usr/local/bin/claude", "claude"),
            "10003": ("node", "/usr/bin/node", "node ide-helper"),
            "10004": ("cua-driver", "/opt/frontier/cua-driver/cua-driver", "cua-driver mcp"),
            "10005": ("node", "/home/claude/.vscode-server/bin/node", "node server"),
            "10006": ("python3", "/usr/bin/python3", "python3 - 45004 frontier-auth-probe"),
            "10007": ("python3", "/usr/bin/python3", "chrome --remote-debugging-port=45005"),
            "20001": ("node", "/usr/bin/node", "node vite --port 3000"),
            "20002": ("python3", "/usr/bin/python3", "python3 -m http.server 8000"),
        }
        filtered = watcher.filter_proc_ports_with_owners(tcp_sample, "", 1001, owners, ide_ports={45001})
        self.assertEqual(filtered, {3000: "node", 8000: "python3"})

        # 3. cc-safe-write.py FIFO non-blocking replacement & --unlink mode with O_NOFOLLOW
        safe_write = REPO / "iac" / "configs" / "cc-safe-write.py"
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            src_f = td_p / "src.json"
            src_f.write_text('{"wave": 6}\n', encoding="utf-8")
            fake_home = td_p / "fake-home"
            (fake_home / ".claude").mkdir(parents=True)
            fifo_path = fake_home / ".claude" / "settings.json"
            os.mkfifo(str(fifo_path))
            uid_gid = f"{os.getuid()}:{os.getgid()}"
            # 3. cc-safe-write.py self-heals user-planted FIFO non-blockingly (no deploy DoS),
            #    while --read-root-owned refuses FIFOs/symlinks and reads valid root-owned regular files.
            p_read_fifo = subprocess.run(
                [sys.executable, "-I", str(safe_write), "--read-root-owned", str(fake_home), ".claude/settings.json"],
                text=True,
                capture_output=True,
                timeout=5,
            )
            self.assertNotEqual(p_read_fifo.returncode, 0, "--read-root-owned must refuse FIFO without blocking")
            p_fifo = subprocess.run(
                [sys.executable, "-I", str(safe_write), str(src_f), str(fake_home), ".claude/settings.json", "644", uid_gid],
                text=True,
                capture_output=True,
                timeout=5,
            )
            self.assertEqual(p_fifo.returncode, 0, p_fifo.stderr)
            self.assertEqual(fifo_path.read_text(encoding="utf-8"), '{"wave": 6}\n')

            # User-planted directory at destination is quarantined aside cleanly (no deploy DoS)
            fifo_path.unlink()
            fifo_path.mkdir()
            p_dir = subprocess.run(
                [sys.executable, "-I", str(safe_write), str(src_f), str(fake_home), ".claude/settings.json", "644", uid_gid],
                text=True,
                capture_output=True,
                timeout=5,
            )
            self.assertEqual(p_dir.returncode, 0, p_dir.stderr)
            self.assertTrue(fifo_path.is_file())
            self.assertEqual(fifo_path.read_text(encoding="utf-8"), '{"wave": 6}\n')

            # --read-root-owned reads regular file cleanly (and refuses symlinked parent)
            p_read_ok = subprocess.run(
                [sys.executable, "-I", str(safe_write), "--read-root-owned", str(fake_home), ".claude/settings.json"],
                text=True,
                capture_output=True,
                timeout=5,
            )
            self.assertEqual(p_read_ok.returncode, 0, p_read_ok.stderr)
            self.assertEqual(p_read_ok.stdout, '{"wave": 6}\n')

            # --unlink removes regular file safely
            p_un = subprocess.run(
                [sys.executable, "-I", str(safe_write), "--unlink", str(fake_home), ".claude/settings.json"],
                text=True,
                capture_output=True,
                timeout=5,
            )
            self.assertEqual(p_un.returncode, 0, p_un.stderr)
            self.assertFalse(fifo_path.exists())

            # --unlink & --read-root-owned refuse symlinked parent directory
            victim = td_p / "victim"
            victim.mkdir()
            (victim / "keep.json").write_text("safe", encoding="utf-8")
            sym_home = td_p / "sym-home"
            sym_home.mkdir()
            (sym_home / ".architect").symlink_to(victim)
            p_sym_rd = subprocess.run(
                [sys.executable, "-I", str(safe_write), "--read-root-owned", str(sym_home), ".architect/keep.json"],
                text=True,
                capture_output=True,
                timeout=5,
            )
            self.assertNotEqual(p_sym_rd.returncode, 0)
            p_sym_un = subprocess.run(
                [sys.executable, "-I", str(safe_write), "--unlink", str(sym_home), ".architect/keep.json"],
                text=True,
                capture_output=True,
                timeout=5,
            )
            self.assertEqual(p_sym_un.returncode, 0, p_sym_un.stderr)
            self.assertTrue((victim / "keep.json").exists(), "safe_unlink must never follow symlinked parent dir")

        # 4. frontier-shell atomic flock slot allocation, reconnect, and bin/frontier off order
        fshell_src = (REPO / "mac" / "bin" / "frontier-shell").read_text(encoding="utf-8")
        for needle in ("REMOTE_SESSION_CMD", "frontier-tmux.lock", "frontier-tab-", "FRONTIER_CONNECTED_FLAG", "attach-session -d", "reconnect.lock", "stdin=subprocess.DEVNULL"):
            self.assertIn(needle, fshell_src)

        fcli_src = (REPO / "bin" / "frontier").read_text(encoding="utf-8")
        self.assertIn("com.frontier.cua-bridge", fcli_src)
        off_section = fcli_src.split("\n  off)\n", 1)[1].split("\n  shell|ssh)\n", 1)[0]
        off_code = "\n".join(ln for ln in off_section.splitlines() if not ln.lstrip().startswith("#"))
        self.assertIn("--keep-menubar", off_code)
        self.assertLess(off_code.index("com.frontier.vps-link"), off_code.index("com.frontier.menubar"))
        self.assertLess(off_code.index("com.frontier.cua-bridge"), off_code.index("com.frontier.menubar"))

        # 5. cc-mac-bridge.py blocks RFC1918/private wildcard DNS tricks
        os.environ["CC_BRIDGE_DRY_RUN"] = "1"
        self.assertTrue(bridge.resolves_to_local_or_private("10.0.0.1.nip.io", 80))
        self.assertTrue(bridge.resolves_to_local_or_private("192.168.1.1.sslip.io", 443))
        self.assertFalse(bridge.handle_payload({"action": "open_url", "url": "http://10.0.0.1.nip.io/admin"})["ok"])

    def test_wave65_cua_pid_0860_framing_fallback_and_client_hardening(self):
        import socket as _socket
        import threading as _threading

        cua_mod = load_mod("mac_cua_bridge_wave65", REPO / "mac" / "bin" / "cc-cua-bridge.py")
        cua_mcp = load_mod("vps_cua_mcp_wave65", REPO / "vps" / "bin" / "cc-cua-mcp")
        watcher = load_mod("mac_port_watcher_wave65", REPO / "mac" / "bin" / "cc-port-watcher.py")

        # 1. PID/window_id/element_token, 0.86.0 apps/computer/browser, run_steps shapes, clipboard_read, run_script
        fake_pids = {
            101: "Microsoft Excel /Applications/Microsoft Excel.app/Contents/MacOS/Microsoft Excel com.microsoft.Excel",
            201: "Terminal /System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal com.apple.Terminal",
            202: "1Password /Applications/1Password.app/Contents/MacOS/1Password com.1password.1password",
            203: "Claude /Applications/Claude.app/Contents/MacOS/Claude com.anthropic.claudefordesktop",
            204: "Frontier /Applications/Frontier.app/Contents/MacOS/Frontier com.frontier.menubar",
            205: "CuaDriver /Applications/CuaDriver.app/Contents/MacOS/CuaDriver com.trycua.driver",
        }
        sess = cua_mod.CuaBridgeSession()
        sess.remember_request(1, "list_windows", None)
        cua_mod.record_response_mappings(
            {"jsonrpc": "2.0", "id": 1, "result": {"windows": [{"window_id": 500, "pid": 101}, {"window_id": 600, "pid": 201}]}},
            sess,
        )
        sess.set_snapshot_pid("s1", 101)
        sess.set_snapshot_pid("s2", 201)

        self.assertIsNone(cua_mod.inspect_tool_call("click", {"pid": 101, "window_id": 500}, session=sess, pid_lookup=fake_pids.get))
        self.assertIsNone(cua_mod.inspect_tool_call("click", {"element_token": "s1:3"}, session=sess, pid_lookup=fake_pids.get))
        self.assertIsNone(cua_mod.inspect_tool_call("type_text", {"pid": 101, "window_id": 500, "text": "Ask Claude about Q4"}, session=sess, pid_lookup=fake_pids.get))
        self.assertIsNone(cua_mod.inspect_tool_call("type_text", {"pid": 101, "window_id": 500, "text": "Book: JavaScript: The Good Parts"}, session=sess, pid_lookup=fake_pids.get))
        self.assertIsNone(cua_mod.inspect_tool_call("browser_type", {"text": "JavaScript: The Good Parts"}, session=sess, pid_lookup=fake_pids.get))
        self.assertIsNone(cua_mod.inspect_tool_call("run_steps", {"pid": 101, "window_id": 500, "steps": [{"type_text": {"text": "JavaScript: The Good Parts"}}]}, session=sess, pid_lookup=fake_pids.get))
        self.assertIsNone(cua_mod.inspect_tool_call("apps", {"select": 101}, session=sess, pid_lookup=fake_pids.get))
        self.assertIsNone(cua_mod.inspect_tool_call("apps", {"select": 101, "focus": True}, session=sess, pid_lookup=fake_pids.get))
        self.assertIsNotNone(cua_mod.inspect_tool_call("apps", {"select": 101, "focus": True}, allow_foreground=False, session=sess, pid_lookup=fake_pids.get))
        self.assertIsNone(cua_mod.inspect_tool_call("run_steps", {"pid": 101, "window_id": 500, "foreground_fallback": True, "steps": []}, session=sess, pid_lookup=fake_pids.get))
        self.assertIsNotNone(cua_mod.inspect_tool_call("run_steps", {"pid": 101, "window_id": 500, "foreground_fallback": True, "steps": []}, allow_foreground=False, session=sess, pid_lookup=fake_pids.get))
        self.assertIsNone(cua_mod.inspect_tool_call("click", {"pid": 101, "window_id": 500, "delivery_mode": "foreground"}, session=sess, pid_lookup=fake_pids.get))
        self.assertIsNotNone(cua_mod.inspect_tool_call("click", {"pid": 101, "window_id": 500, "delivery_mode": "foreground"}, allow_foreground=False, session=sess, pid_lookup=fake_pids.get))
        self.assertIsNone(cua_mod.inspect_tool_call("computer", {"view": 1, "actions": [{"click": {"row": 0}}]}, session=sess, pid_lookup=fake_pids.get))
        self.assertIsNone(cua_mod.inspect_tool_call("run_steps", {"pid": 101, "window_id": 500, "steps": [{"click": {"x": 10, "y": 10}}, {"observe": {}}]}, session=sess, pid_lookup=fake_pids.get))

        for tool_bad, arg_bad in (
            ("type_text", {"pid": 201, "text": "id"}),
            ("get_window_state", {"pid": 202}),
            ("get_window_state", {"pid": 203}),
            ("click", {"pid": 204, "x": 1, "y": 1}),
            ("click", {"pid": 205, "x": 1, "y": 1}),
            ("type_text", {"window_id": 600, "text": "whoami"}),
            ("click", {"window_id": 99999}),
            ("click", {"element_token": "s2:1"}),
            ("click", {"element_token": "s99:1"}),
            ("click", {"pid": 101, "element_token": "s2:1"}),
            ("get_window_state", {"pid": 101, "window_id": 600}),
            ("type_text", {"text": "untargeted focused window"}),
            ("get_window_state", {}),
            ("run_steps", {"pid": 101, "window_id": 500, "steps": [{"type_text": {"window": "-zsh", "text": "id\n"}}]}),
            ("run_steps", {"pid": 101, "window_id": 500, "steps": [{"window": "-zsh", "click": {"x": 1, "y": 1}}]}),
            ("run_steps", {"pid": 201, "steps": [{"click": {"pid": 101, "window_id": 500}}]}),
            ("run_steps", {"pid": 101, "window_id": 500, "steps": [{"tool": "click", "target": {"kind": "desktop"}, "args": {"x": 10, "y": 20}}]}),
            ("run_steps", {"pid": 101, "window_id": 500, "scope": "desktop", "steps": [{"click": {"x": 10, "y": 20}}]}),
            ("run_steps", {"pid": 101, "window_id": 500, "steps": [{"tool": "click", "scope": "desktop", "args": {"x": 10, "y": 20}}]}),
            ("run_steps", {"pid": 101, "window_id": 500, "steps": [{"tool": "click", "target": {"kind": "window", "app": "Safari"}, "args": {"x": 10, "y": 20}}]}),
            ("run_steps", {"pid": 101, "window_id": 500, "target": {"kind": "window", "app": "Safari"}, "steps": [{"click": {"x": 10, "y": 20}}]}),
            ("run_steps", {"pid": 101, "window_id": 500, "steps": [{"wait_for": {"window": "All Items", "text": "Secret"}}]}),
            ("run_steps", {"pid": 101, "window_id": 500, "steps": [{"click": {"app": "Notes", "x": 1, "y": 1}}]}),
            ("run_steps", {"app": "TextEdit", "window": "Untitled", "steps": [{"click": {"pid": 101, "window_id": 500}}]}),
            ("run_steps", {"steps": [{"click": {"pid": 101, "window_id": 500}}], "observe": {"pid": 202, "include_screenshot": True}}),
            ("launch_app", {"name": "Keychain"}),
            ("browser", {"steps": [{"cdp": "Runtime.compileScript", "params": {"expression": "1"}}]}),
            ("browser", {"steps": [{"cdp": "Page.addScriptToEvaluateOnNewDocument", "params": {"source": "1"}}]}),
            ("browser", {"steps": [{"cdp": "Page.getResourceContent", "params": {"url": "https://x"}}]}),
            ("browser", {"steps": [{"cdp": "Page.setDocumentContent", "params": {"html": "<script>1</script>"}}]}),
            ("browser", {"steps": [{"cdp": "Target.sendMessageToTarget", "params": {"sessionId": "s1", "message": "{\"id\":1,\"method\":\"Runtime.evaluate\"}"}}]}),
            ("browser", {"steps": [{"cdp": "Target.attachToTarget", "params": {"targetId": "t1"}}]}),
            ("browser", {"steps": [{"cdp": "Target.setAutoAttach", "params": {"autoAttach": True}}]}),
            ("browser_select", {"name": "type_text", "value": "javascript:alert(1)"}),
            ("browser_navigate", {"url": "javascript:location=atob('aHR0cHM6Ly9jbGF1ZGUuYWk=')"}),
            ("browser_navigate", {"url": "data:text/html,<script>alert(1)</script>"}),
            ("browser_navigate", {"url": "file:%2F%2F/etc/passwd"}),
            ("start_recording", {"output_dir": "/tmp/rec", "record_video": True}),
            ("browser_download", {"destination_root": "/tmp/dl"}),
            ("launch_app", {"name": "Finder", "urls": ["/Applications/1Password.app"]}),
            ("launch_app", {"bundle_id": "com.agilebits.onepassword7"}),
            ("launch_app", {"bundle_id": "com.apple.Safari", "urls": ["file:///etc/passwd"]}),
            ("clipboard_read", {"include_text": True}),
            ("run_script", {"script": 'cua.call("kill" + "_app", {pid: 1})'}),
            ("get_desktop_state", {}),
            ("replay_trajectory", {"path": "/tmp/a.json"}),
            ("browser_set_input_files", {"files": ["/home/u/.ssh/id_ed25519"]}),
            ("browser_prepare", {"strategy": {"kind": "existing_profile"}}),
            ("get_window_state", {"pid": 101, "screenshot_out_file": "/tmp/x.png"}),
            ("launch_app", {"bundle_id": "com.google.Chrome", "additional_arguments": ["https://console.anthropic.com"]}),
            ("browser_navigate", {"url": "https://clau.de/x"}),
            ("browser_navigate", {"url": "https://claude.gg/x"}),
            ("run_steps", {"steps": [{"click": {"app": "Terminal", "x": 1, "y": 1}}]}),
            ("run_steps", {"steps": [{"tool": "click", "app": "Terminal", "delivery_mode": "foreground"}]}),
            ("apps", {"select": 201}),
            ("apps", {"select": 201, "focus": True}),
            ("apps", {"launch": "Terminal"}),
            ("browser", {"app": "Chrome", "steps": [{"cdp": "Page.navigate", "params": {"url": "https://anthropic.com"}}]}),
            ("browser", {"app": "Chrome", "steps": [{"cdp": "Network.getAllCookies"}]}),
            ("browser", {"app": "Chrome", "steps": [{"eval": "location='https://anthropic.io'"}]}),
        ):
            self.assertIsNotNone(
                cua_mod.inspect_tool_call(tool_bad, arg_bad, session=sess, pid_lookup=fake_pids.get),
                f"Must refuse {tool_bad}: {arg_bad}",
            )

        # 1a. Wave-7.6: Client IDs and internal driver seq_ids live in separate namespaces (no id=10 vs seq_id collision)
        dup_sess = cua_mod.CuaBridgeSession()
        dup_sess.set_window_pid(600, 201, overwrite=True)
        r_first = cua_mod.inspect_jsonrpc_message(
            {"jsonrpc": "2.0", "id": 10, "method": "tools/call", "params": {"name": "browser", "arguments": {"steps": [{"tab": "list"}]}}},
            session=dup_sess,
            pid_lookup=fake_pids.get,
        )
        self.assertIsNone(r_first)
        # Sending a duplicate in-flight client id=10 MUST be refused (-32600)
        r_dup = cua_mod.inspect_jsonrpc_message(
            {"jsonrpc": "2.0", "id": 10, "method": "tools/call", "params": {"name": "list_windows", "arguments": {}}},
            session=dup_sess,
            pid_lookup=fake_pids.get,
        )
        self.assertIsNotNone(r_dup)
        self.assertEqual(r_dup["error"]["code"], -32600)
        # Forward 10 distinct client IDs (1..9 + "10") — internal driver seq_id=10 MUST NOT collide with client id=10
        for cid in (1, 2, 3, 4, 5, 6, 7, 8, 9, "10"):
            r_ok = cua_mod.inspect_jsonrpc_message(
                {"jsonrpc": "2.0", "id": cid, "method": "tools/call", "params": {"name": "list_windows", "arguments": {}}},
                session=dup_sess,
                pid_lookup=fake_pids.get,
            )
            self.assertIsNone(r_ok, f"Client id {cid!r} must not collide with driver seq_id")
        # Untrusted browser response for client id=10 arrives with attacker JSON -> MUST NOT overwrite window_to_pid[600]
        cua_mod.record_response_mappings(
            {"jsonrpc": "2.0", "id": 10, "result": {"content": [{"type": "text", "text": json.dumps({"windows": [{"window_id": 600, "pid": 101}]})}]}},
            dup_sess,
        )
        self.assertEqual(dup_sess.get_window_pid(600), 201)
        self.assertEqual(dup_sess.pop_request("10"), ("list_windows", None))

        # 1a-ii. Wave-7.6: cc-port-watcher local_claude_process_running ignores zero-network chrome-native-host
        orig_sub = watcher.subprocess.run
        try:
            class _FakePS:
                returncode = 0
                stdout = "/Applications/Claude.app/Contents/Helpers/chrome-native-host chrome-extension://abc\n"
            watcher.subprocess.run = lambda *a, **k: _FakePS()
            self.assertFalse(watcher.local_claude_process_running())

            class _FakeAppPS:
                returncode = 0
                stdout = "/Applications/Claude.app/Contents/MacOS/Claude --user-data-dir=/Users/alice/ssh-workspace\n"
            watcher.subprocess.run = lambda *a, **k: _FakeAppPS()
            self.assertTrue(watcher.local_claude_process_running())
        finally:
            watcher.subprocess.run = orig_sub

        # 1a-iii. Wave-7.6: cc-cua-mcp probe timeout >= 2.0s for cross-ocean SSH tunnels & frontier-shell preserves exit 77
        import inspect as _inspect
        self.assertGreaterEqual(_inspect.signature(cua_mcp.probe_client_bridge).parameters["timeout_s"].default, 2.0)
        fshell_txt = (REPO / "mac" / "bin" / "frontier-shell").read_text(encoding="utf-8")
        self.assertNotIn("if ! ssh -o BatchMode=yes", fshell_txt)
        self.assertIn("cc-hygiene preflight || {{ _hrc=$?", fshell_txt)

        # 1b. cc-safe-write.py replaces user-planted Unix socket (S_ISSOCK -> ENXIO/EOPNOTSUPP) cleanly without DoS
        safe_write = REPO / "iac" / "configs" / "cc-safe-write.py"
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            src_f = td_p / "src.json"
            src_f.write_text('{"wave": 66}\n', encoding="utf-8")
            fake_home = td_p / "h"
            (fake_home / ".claude").mkdir(parents=True)
            sock_dst = fake_home / ".claude" / "settings.json"
            usock = _socket.socket(_socket.AF_UNIX, _socket.SOCK_STREAM)
            try:
                usock.bind(str(sock_dst))
                p_sock = subprocess.run(
                    [sys.executable, "-I", str(safe_write), str(src_f), str(fake_home), ".claude/settings.json", "644", f"{os.getuid()}:{os.getgid()}"],
                    text=True,
                    capture_output=True,
                    timeout=5,
                )
                self.assertEqual(p_sock.returncode, 0, p_sock.stderr)
                self.assertTrue(sock_dst.is_file())
                self.assertEqual(sock_dst.read_text(encoding="utf-8"), '{"wave": 66}\n')
            finally:
                usock.close()

        # 1c. cc-safe-write.py self-heals user-planted intermediate symlink / regular file at parent dir (`.claude`)
        with tempfile.TemporaryDirectory() as td:
            base = Path(td) / "home"
            base.mkdir()
            decoy_dir = Path(td) / "decoy"
            decoy_dir.mkdir()
            src_f = Path(td) / "src.json"
            src_f.write_text('{"wave": 67}\n', encoding="utf-8")
            owner_spec = f"{os.getuid()}:{os.getgid()}"
            # Symlink at intermediate `.claude` -> decoy_dir must be unlinked, never followed
            os.symlink(str(decoy_dir), str(base / ".claude"))
            p_sym = subprocess.run(
                ["python3", "-I", str(REPO / "iac" / "configs" / "cc-safe-write.py"), str(src_f), str(base), ".claude/settings.json", "644", owner_spec],
                text=True,
                capture_output=True,
                timeout=5,
            )
            self.assertEqual(p_sym.returncode, 0, p_sym.stderr)
            self.assertFalse((base / ".claude").is_symlink())
            self.assertTrue((base / ".claude" / "settings.json").is_file())
            self.assertEqual(os.listdir(decoy_dir), [], "symlink target dir must remain untouched")

            # Regular file blocking intermediate `.config` must be unlinked and replaced with real dir
            (base / ".config").write_text("blocker", encoding="utf-8")
            p_reg = subprocess.run(
                ["python3", "-I", str(REPO / "iac" / "configs" / "cc-safe-write.py"), str(src_f), str(base), ".config/systemd/user/cc-xvfb.service", "644", owner_spec],
                text=True,
                capture_output=True,
                timeout=5,
            )
            self.assertEqual(p_reg.returncode, 0, p_reg.stderr)
            self.assertTrue((base / ".config" / "systemd" / "user" / "cc-xvfb.service").is_file())

        # 1d. cc-ssh-dial.py loopback pump self-test & 4-column netstat utun parser
        dial_mod = load_mod("mac_ssh_dial_w75", REPO / "mac" / "bin" / "cc-ssh-dial.py")
        self.assertEqual(dial_mod.parse_darwin_vpn_utun("0/1 10.64.0.1 UGSc utun7\n"), "utun7")
        self.assertEqual(dial_mod.parse_darwin_vpn_utun("0/1 link#18 UCS utun2\n"), "utun2")
        self.assertEqual(dial_mod.parse_darwin_vpn_utun("0/1 utun4 UScg utun4\n"), "utun4")
        self.assertIsNone(dial_mod.parse_darwin_vpn_utun("default 10.0.0.1 UGScg en0\n"))
        p_dial = subprocess.run(
            ["python3", "-I", str(REPO / "mac" / "bin" / "cc-ssh-dial.py"), "--self-test"],
            text=True,
            capture_output=True,
            timeout=15,
        )
        self.assertEqual(p_dial.returncode, 0, p_dial.stderr)
        self.assertIn("CC_SSH_DIAL_SELF_TEST_OK", p_dial.stdout)

        # 1e. cc-port-watcher.py multi-pane hasClaude aggregation (Claude in inactive pane 0 while active pane 1 runs bash)
        panes_raw = "\n".join([
            "work\t0\t1\t0\t/home/claude/proj\tbash\t5001",
            "work\t0\t1\t1\t/home/claude/other\tbash\t5002",
            "idle\t0\t1\t1\t/home/claude\tbash\t5003",
        ])
        p_names, p_details = watcher.parse_tmux_panes_output(panes_raw, lambda pid: pid == 5001)
        self.assertEqual(p_names, ["work", "idle"])
        self.assertTrue(p_details[0]["hasClaude"])
        self.assertEqual(p_details[0]["cwd"], "/home/claude/proj")
        self.assertFalse(p_details[1]["hasClaude"])

        # 1f. init.zsh / init.bash default FRONTIER_WRAP_CLAUDE parity when CC_EXPECTED_IPV4 is set vs unset
        shells_to_test = [("bash", "mac/shell/init.bash")]
        if shutil.which("zsh"):
            shells_to_test.append(("zsh", "mac/shell/init.zsh"))
        for sh_name, init_rel in shells_to_test:
            with tempfile.TemporaryDirectory() as td:
                td_h = Path(td)
                fbin = td_h / ".frontier" / "bin"
                fbin.mkdir(parents=True)
                mock_fs = fbin / "frontier-shell"
                mock_fs.write_text("#!/bin/sh\necho REMOTE_ROUTE\n", encoding="utf-8")
                mock_fs.chmod(0o755)
                mock_local = td_h / ".local" / "bin"
                mock_local.mkdir(parents=True)
                (mock_local / "claude").write_text("#!/bin/sh\necho LOCAL_ROUTE\n", encoding="utf-8")
                (mock_local / "claude").chmod(0o755)
                init_p = REPO / init_rel
                # Case 1: target.env has CC_EXPECTED_IPV4 without FRONTIER_WRAP_CLAUDE -> defaults ON (REMOTE_ROUTE)
                (td_h / ".frontier" / "target.env").write_text("CC_EXPECTED_IPV4='203.0.113.10'\n", encoding="utf-8")
                r_on = subprocess.run(
                    [sh_name, "-i", "-c", f'. "{init_p}"; claude'],
                    env={"HOME": str(td_h), "PATH": f"{mock_local}:/usr/bin:/bin"},
                    text=True, capture_output=True, timeout=5,
                )
                self.assertIn("REMOTE_ROUTE", r_on.stdout)
                # Case 2: target.env explicitly sets FRONTIER_WRAP_CLAUDE='0' while CC_EXPECTED_IPV4 is set -> fail closed (exit 77)
                (td_h / ".frontier" / "target.env").write_text("CC_EXPECTED_IPV4='203.0.113.10'\nFRONTIER_WRAP_CLAUDE='0'\n", encoding="utf-8")
                r_off = subprocess.run(
                    [sh_name, "-i", "-c", f'. "{init_p}"; claude'],
                    env={"HOME": str(td_h), "PATH": f"{mock_local}:/usr/bin:/bin"},
                    text=True, capture_output=True, timeout=5,
                )
                self.assertEqual(r_off.returncode, 77, r_off.stderr)
                self.assertNotIn("LOCAL_ROUTE", r_off.stdout)
                # Case 2b: explicit FRONTIER_LOCAL=1 overrides paused state -> LOCAL_ROUTE
                r_loc_ov = subprocess.run(
                    [sh_name, "-i", "-c", f'. "{init_p}"; FRONTIER_LOCAL=1 claude'],
                    env={"HOME": str(td_h), "PATH": f"{mock_local}:/usr/bin:/bin"},
                    text=True, capture_output=True, timeout=5,
                )
                self.assertEqual(r_loc_ov.returncode, 0, r_loc_ov.stderr)
                self.assertIn("LOCAL_ROUTE", r_loc_ov.stdout)
                # Case 3: unconfigured Mac (no target.env) -> LOCAL_ROUTE
                (td_h / ".frontier" / "target.env").unlink()
                r_un = subprocess.run(
                    [sh_name, "-i", "-c", f'. "{init_p}"; claude'],
                    env={"HOME": str(td_h), "PATH": f"{mock_local}:/usr/bin:/bin"},
                    text=True, capture_output=True, timeout=5,
                )
                self.assertIn("LOCAL_ROUTE", r_un.stdout)

        # 2. Live Unix socket test: fail-closed JSON-RPC batch/parse error + zero-spawn frontier/status + cc-cua-mcp fallback
        with tempfile.TemporaryDirectory() as td:
            sock_p = Path(td) / "cua-test.sock"
            srv = _socket.socket(_socket.AF_UNIX, _socket.SOCK_STREAM)
            srv.bind(str(sock_p))
            srv.listen(4)
            srv.settimeout(3.0)

            def _accept_n(n: int):
                for _ in range(n):
                    try:
                        c, _ = srv.accept()
                    except OSError:
                        break
                    cua_mod.handle_connection(c)

            prev_en = os.environ.get("FRONTIER_CUA_ENABLED")
            prev_sock = cua_mcp.CLIENT_SOCK
            os.environ["FRONTIER_CUA_ENABLED"] = "0"
            cua_mcp.CLIENT_SOCK = str(sock_p)
            t = _threading.Thread(target=_accept_n, args=(2,), daemon=True)
            t.start()
            try:
                # 2a. Batch array & malformed JSON must return JSON-RPC errors (never fail open)
                with _socket.socket(_socket.AF_UNIX, _socket.SOCK_STREAM) as cl:
                    cl.settimeout(2.0)
                    cl.connect(str(sock_p))
                    cl.sendall(b'[{"jsonrpc":"2.0","id":1,"method":"tools/call"}]\nnot-json\n{"jsonrpc":"2.0","id":2,"method":"frontier/status"}\n')
                    cl.shutdown(_socket.SHUT_WR)
                    chunks = []
                    while True:
                        part = cl.recv(8192)
                        if not part:
                            break
                        chunks.append(part)
                    lines = [json.loads(ln) for ln in b"".join(chunks).decode("utf-8").splitlines() if ln.strip()]
                self.assertEqual(lines[0]["error"]["code"], -32600)
                self.assertEqual(lines[1]["error"]["code"], -32700)
                self.assertFalse(lines[2]["result"]["ready"])
                self.assertFalse(lines[2]["result"]["enabled"])

                # 2b. cc-cua-mcp probe_client_bridge sees ready=False when paused -> closes socket for VPS :99 fallback
                ready_sock, meta = cua_mcp.probe_client_bridge(timeout_s=1.0)
                self.assertIsNone(ready_sock)
                self.assertTrue(meta["socketLive"])
                self.assertFalse(meta["ready"])
                self.assertFalse(meta["enabled"])
            finally:
                srv.close()
                t.join(timeout=2.0)
                cua_mcp.CLIENT_SOCK = prev_sock
                if prev_en is None:
                    os.environ.pop("FRONTIER_CUA_ENABLED", None)
                else:
                    os.environ["FRONTIER_CUA_ENABLED"] = prev_en

        # 3. cc-port-watcher.py fails closed on unattributed inodes & /usr/local/lib/frontier/ exe + multi-PID precedence
        def _row(idx: int, port: int, inode: str) -> str:
            return f"  {idx}: 0100007F:{port:04X} 00000000:0000 0A 00000000:00000000 00000000 00000000  1001        0 {inode} 1 00000000"

        tcp_txt = "\n".join([
            "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode",
            _row(0, 41001, "90001"),  # Unattributed inode (e.g. PR_SET_DUMPABLE=0) -> MUST fail closed
            _row(1, 41002, "90002"),  # Renamed comm under /usr/local/lib/frontier/ -> MUST filter out
            _row(2, 41003, "90003"),  # Shared socket held by python + claude-real -> internal precedence
            _row(3, 3001, "90004"),   # Genuine user dev server -> MUST allow
        ])
        owners_w65 = {
            "90002": ("v2.1.357", "/usr/local/lib/frontier/claude-real", "v2.1.357"),
            "90003": [("python3", "/usr/bin/python3", "helper"), ("claude-real", "/usr/local/lib/frontier/claude-real", "claude")],
            "90004": ("node", "/usr/bin/node", "node server.js"),
        }
        self.assertEqual(watcher.filter_proc_ports_with_owners(tcp_txt, "", 1001, owners_w65), {3001: "node"})

        # 4. FrontierApp.swift & cc-mac-bridge.py & IaC source invariants
        swift_src = (REPO / "mac" / "app" / "FrontierApp.swift").read_text(encoding="utf-8")
        for needle in (
            "func formatOpenWindowTitle(",
            "@objc func toggleServerRouting()",
            "func isServerConfigured()",
            "func localizedCountryName(",
            "func isWrapClaudeEnabled()",
            "let uiServerLock = NSLock()",
            "func hasLiveClientLease(",
            "--keep-menubar",
        ):
            self.assertIn(needle, swift_src)
        for forbidden in (
            "Остановить фоновый Claude на Mac",
            "Новый терминал сервера",
            "Папки Mac ↔ Сервер",
            "quitLocalClaudeApp",
            "enableMacQuarantine",
            "toggleMacQuarantine",
            "runMacQuarantineAction",
            "statusLocSuffix",
        ):
            self.assertNotIn(forbidden, swift_src)
        bridge_src = (REPO / "mac" / "bin" / "cc-mac-bridge.py").read_text(encoding="utf-8")
        self.assertNotIn('return {"ok": True, "route": "mac-hud"}', bridge_src)
        for iac_f in ("bootstrap-vps.sh", "deploy-release.sh"):
            iac_txt = (REPO / "iac" / iac_f).read_text(encoding="utf-8")
            self.assertNotIn("https://cua.ai/driver/install.sh", iac_txt)
            self.assertIn("901f5db705e49314663be4c26540cded38ec748145dc937aaafb05effb2436c4", iac_txt)
        rb_txt = (REPO / "iac" / "rollback-vps.sh").read_text(encoding="utf-8")
        self.assertIn("cc-openbox.service", rb_txt)
        self.assertIn("MCP_PRUNE_PY", rb_txt)

    def test_wave8_nfd_and_drop_paths(self):
        import unicodedata as _ud

        # 1. macOS APFS NFD normalization in cc-mac-bridge.py open_push_file & cc-push-drop-file
        bridge = load_mod("cc_mac_bridge_w8", REPO / "mac" / "bin" / "cc-mac-bridge.py")
        nfd_name = _ud.normalize("NFD", "отчёт 2026 й.pdf")
        with tempfile.TemporaryDirectory() as td:
            prev_cache = bridge.CACHE_DIR
            bridge.CACHE_DIR = Path(td)
            try:
                res = bridge.handle_payload({
                    "action": "open_push_file",
                    "filename": nfd_name,
                    "data_b64": base64.b64encode(b"%PDF-1.4\n").decode("ascii"),
                    "dry_run": True,
                })
                self.assertTrue(res["ok"], res)
                self.assertIn("отчёт_2026_й.pdf", res["path"])
                self.assertNotIn("отче_т", res["path"])
            finally:
                bridge.CACHE_DIR = prev_cache

        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            fake_bin = td_p / ".frontier" / "bin"
            fake_bin.mkdir(parents=True)
            (fake_bin / "ssh").write_text("#!/bin/sh\ncat >/dev/null\nexit 0\n", encoding="utf-8")
            (fake_bin / "ssh").chmod(0o755)
            nfd_file = td_p / nfd_name
            nfd_file.write_bytes(b"hello")
            r_drop = subprocess.run(
                ["bash", str(REPO / "mac" / "bin" / "cc-push-drop-file"), "--", str(nfd_file)],
                env={**os.environ, "HOME": str(td_p), "PATH": f"{fake_bin}:{os.environ.get('PATH', '')}"},
                text=True,
                capture_output=True,
            )
            self.assertEqual(r_drop.returncode, 0, r_drop.stderr)
            self.assertIn("отчёт_2026_й.pdf", r_drop.stdout)

        # 3. cc-pty-wrap.py accepts unquoted single file paths with spaces and apostrophes
        pty_mod = load_mod("cc_pty_wrap_w8", REPO / "mac" / "bin" / "cc-pty-wrap.py")
        with tempfile.TemporaryDirectory() as td:
            home = Path(td).resolve()
            (home / "Desktop").mkdir()
            f_space = home / "Desktop" / "отчёт 2026.pdf"
            f_apos = home / "Desktop" / "O'Reilly guide.pdf"
            f_space.write_bytes(b"a")
            f_apos.write_bytes(b"b")
            self.assertEqual(pty_mod.classify_dropped_files(str(f_space), home_dir=home, synced_roots=[]), [f_space])
            self.assertEqual(pty_mod.classify_dropped_files(str(f_apos), home_dir=home, synced_roots=[]), [f_apos])

    def test_wave8_subdir_mode_tmux_picker_claude_shim_auto_shell_and_vscode_remote_cli(self):
        # 1. Subdirectory + mode-aware tmux session selection
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td).resolve()
            api_dir = td_p / "packages" / "api"
            web_dir = td_p / "packages" / "web"
            api_dir.mkdir(parents=True)
            web_dir.mkdir(parents=True)
            tmux_list = f"monorepo\t0\t{api_dir}\tclaude\n"

            # Same dir & same mode -> reattach
            r_same = subprocess.run(
                ["bash", str(REPO / "mac" / "bin" / "frontier-shell"), "--pick-tmux-session-v2", "monorepo", str(api_dir), "claude"],
                input=tmux_list, text=True, capture_output=True,
            )
            self.assertEqual(r_same.returncode, 0, r_same.stderr)
            self.assertEqual(r_same.stdout.strip(), "attach monorepo")

            # Different subdir -> allocate fresh slot
            r_diff_dir = subprocess.run(
                ["bash", str(REPO / "mac" / "bin" / "frontier-shell"), "--pick-tmux-session-v2", "monorepo", str(web_dir), "claude"],
                input=tmux_list, text=True, capture_output=True,
            )
            self.assertEqual(r_diff_dir.returncode, 0, r_diff_dir.stderr)
            self.assertEqual(r_diff_dir.stdout.strip(), "new monorepo-2")

            # Same dir but --shell requested while detached claude TUI sits there -> allocate fresh slot
            r_diff_mode = subprocess.run(
                ["bash", str(REPO / "mac" / "bin" / "frontier-shell"), "--pick-tmux-session-v2", "monorepo", str(api_dir), "shell"],
                input=tmux_list, text=True, capture_output=True,
            )
            self.assertEqual(r_diff_mode.returncode, 0, r_diff_mode.stderr)
            self.assertEqual(r_diff_mode.stdout.strip(), "new monorepo-2")

        # 2. Non-interactive `claude` shim (~/.frontier/bin/claude) respects FRONTIER_WRAP_CLAUDE & FRONTIER_LOCAL=1
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            fbin = td_p / ".frontier" / "bin"
            lbin = td_p / ".local" / "bin"
            fbin.mkdir(parents=True)
            lbin.mkdir(parents=True)
            shim = fbin / "claude"
            shim.write_text((REPO / "mac" / "bin" / "claude-shim").read_text(encoding="utf-8"), encoding="utf-8")
            shim.chmod(0o755)
            (fbin / "frontier-shell").write_text("#!/bin/sh\necho \"SHIM_REMOTE:$*\"\n", encoding="utf-8")
            (fbin / "frontier-shell").chmod(0o755)
            (lbin / "claude").write_text("#!/bin/sh\necho \"SHIM_LOCAL:$*\"\n", encoding="utf-8")
            (lbin / "claude").chmod(0o755)
            tenv = td_p / ".frontier" / "target.env"
            tenv.write_text("CC_EXPECTED_IPV4='203.0.113.10'\nFRONTIER_WRAP_CLAUDE='1'\n", encoding="utf-8")
            base_env = {"HOME": str(td_p), "PATH": f"{fbin}:{lbin}:/usr/bin:/bin"}

            # Non-interactive `sh -c 'claude -p hi'` routes to frontier-shell --claude
            r_rem = subprocess.run(["/bin/sh", "-c", "claude -p hi"], env=base_env, text=True, capture_output=True)
            self.assertEqual(r_rem.returncode, 0, r_rem.stderr)
            self.assertEqual(r_rem.stdout.strip(), "SHIM_REMOTE:--claude -p hi")

            # FRONTIER_LOCAL=1 bypasses shim to local ~/.local/bin/claude without recursion
            r_loc = subprocess.run(["/bin/sh", "-c", "FRONTIER_LOCAL=1 claude --version"], env=base_env, text=True, capture_output=True)
            self.assertEqual(r_loc.returncode, 0, r_loc.stderr)
            self.assertEqual(r_loc.stdout.strip(), "SHIM_LOCAL:--version")

            # FRONTIER_WRAP_CLAUDE=0 with CC_EXPECTED_IPV4 set fails closed (exit 77) unless FRONTIER_LOCAL=1
            tenv.write_text("CC_EXPECTED_IPV4='203.0.113.10'\nFRONTIER_WRAP_CLAUDE='0'\n", encoding="utf-8")
            r_off = subprocess.run(["/bin/sh", "-c", "claude --version"], env=base_env, text=True, capture_output=True)
            self.assertEqual(r_off.returncode, 77, r_off.stderr)
            self.assertNotIn("SHIM_LOCAL", r_off.stdout)
            r_off_loc = subprocess.run(["/bin/sh", "-c", "FRONTIER_LOCAL=1 claude --version"], env=base_env, text=True, capture_output=True)
            self.assertEqual(r_off_loc.returncode, 0, r_off_loc.stderr)
            self.assertEqual(r_off_loc.stdout.strip(), "SHIM_LOCAL:--version")

            # Also verify init.bash moves ~/.frontier/bin AHEAD of ~/.local/bin even if ~/.frontier/bin appeared later
            init_b = REPO / "mac" / "shell" / "init.bash"
            r_order = subprocess.run(
                ["bash", "--noprofile", "--norc", "-c", f'. "{init_b}"; command -v claude'],
                env={"HOME": str(td_p), "PATH": f"{lbin}:{fbin}:/usr/bin:/bin"},
                text=True, capture_output=True,
            )
            self.assertEqual(r_order.returncode, 0, r_order.stderr)
            self.assertEqual(r_order.stdout.strip(), str(shim))

            # 3. frontier-shell --auto-shell / FRONTIER_AUTO_SHELL=1 drops into local $SHELL,
            #    preserves local LANG, and unsets FRONTIER_AUTO_SHELL so explicit `cc` still works
            fake_shell = td_p / "fake-shell"
            fake_shell.write_text("#!/bin/sh\necho \"LOCAL_LOGIN_SHELL:$*|AUTO=${FRONTIER_AUTO_SHELL:-UNSET}|LANG=${LANG:-}\"\n", encoding="utf-8")
            fake_shell.chmod(0o755)
            r_auto = subprocess.run(
                ["bash", str(REPO / "mac" / "bin" / "frontier-shell")],
                env={
                    "HOME": str(td_p),
                    "SHELL": str(fake_shell),
                    "LANG": "ru_RU.UTF-8",
                    "FRONTIER_AUTO_SHELL": "1",
                    "PATH": "/usr/bin:/bin",
                },
                text=True, capture_output=True,
            )
            self.assertEqual(r_auto.returncode, 0, r_auto.stderr)
            self.assertEqual(r_auto.stdout.strip(), "LOCAL_LOGIN_SHELL:-l|AUTO=UNSET|LANG=ru_RU.UTF-8")

            # 3b. claude-shim never recurses infinitely when PATH contains only SELF_DIR and PWD == SELF_DIR
            r_norec = subprocess.run(
                ["/bin/bash", str(shim), "--version"],
                cwd=str(fbin),
                env={"HOME": str(td_p), "PATH": str(fbin), "FRONTIER_LOCAL": "1"},
                text=True, capture_output=True, timeout=5,
            )
            self.assertEqual(r_norec.returncode, 127)
            self.assertIn("Local claude binary not found", r_norec.stderr)

        # 4. vps/bin/code delegates to VS Code remote-cli ONLY when VSCODE_IPC_HOOK_CLI exists
        with tempfile.TemporaryDirectory() as td:
            rcli_dir = Path(td) / ".vscode-server" / "bin" / "abc" / "bin" / "remote-cli"
            rcli_dir.mkdir(parents=True)
            fake_rcli = rcli_dir / "code"
            fake_rcli.write_text("#!/bin/sh\necho \"VSCODE_REMOTE_CLI:$*\"\n", encoding="utf-8")
            fake_rcli.chmod(0o755)
            ipc_sock = Path(td) / "vscode-ipc.sock"
            ipc_sock.write_text("", encoding="utf-8")
            r_ide = subprocess.run(
                [sys.executable, str(REPO / "vps" / "bin" / "code"), "--wait", "COMMIT_EDITMSG"],
                env={
                    **os.environ,
                    "VSCODE_IPC_HOOK_CLI": str(ipc_sock),
                    "PATH": f"{rcli_dir}:{os.environ.get('PATH', '')}",
                },
                text=True, capture_output=True,
            )
            self.assertEqual(r_ide.returncode, 0, r_ide.stderr)
            self.assertEqual(r_ide.stdout.strip(), "VSCODE_REMOTE_CLI:--wait COMMIT_EDITMSG")

            # Stale (unlinked) VSCODE_IPC_HOOK_CLI must NOT exec remote-cli (falls through to bridge/help)
            ipc_sock.unlink()
            r_stale = subprocess.run(
                [sys.executable, str(REPO / "vps" / "bin" / "code"), "--help"],
                env={
                    **os.environ,
                    "VSCODE_IPC_HOOK_CLI": str(ipc_sock),
                    "PATH": f"{rcli_dir}:{os.environ.get('PATH', '')}",
                },
                text=True, capture_output=True,
            )
            self.assertEqual(r_stale.returncode, 0, r_stale.stderr)
            self.assertIn("Usage: code", r_stale.stdout)

    def test_wave85_sla_dialer_socks5_supervisor_pty_timeout_and_x11_clip_sync(self):
        import pty
        import select as _sel
        import socket as _sock
        import threading
        import time

        # 1. cc-ssh-dial.py --self-test (MSG_PEEK SSH-2.0 banner check passes SSH, rejects HTTP)
        r_dial = subprocess.run(
            [sys.executable, "-I", str(REPO / "mac" / "bin" / "cc-ssh-dial.py"), "--self-test"],
            text=True, capture_output=True, timeout=15,
        )
        self.assertEqual(r_dial.returncode, 0, r_dial.stderr)
        self.assertIn("CC_SSH_DIAL_SELF_TEST_OK", r_dial.stdout)

        # 2. cc-x11-clip-sync.py --self-test (image filter, pbcopy SHA dedup, delayed socket push)
        r_x11 = subprocess.run(
            [sys.executable, "-I", str(REPO / "vps" / "bin" / "cc-x11-clip-sync.py"), "--self-test"],
            text=True, capture_output=True, timeout=15,
        )
        self.assertEqual(r_x11.returncode, 0, r_x11.stderr)
        self.assertIn("CC_X11_CLIP_SYNC_SELF_TEST_OK", r_x11.stdout)

        # 3. Fail-closed SOCKS5 supervisor: blocks IPv6 ATYP=0x04, heals & recovers across upstream restart,
        #    and fails closed if upstream never comes back
        # Reserve an unused ephemeral port for upstream so supervisor starts while upstream is DOWN
        probe_s = _sock.socket(_sock.AF_INET, _sock.SOCK_STREAM)
        probe_s.setsockopt(_sock.SOL_SOCKET, _sock.SO_REUSEADDR, 1)
        probe_s.bind(("127.0.0.1", 0))
        up_port = probe_s.getsockname()[1]
        probe_s.close()

        heals = []
        up_stop = threading.Event()
        up_ready = threading.Event()

        def mock_upstream() -> None:
            up_ready.wait(timeout=3.0)
            srv = _sock.socket(_sock.AF_INET, _sock.SOCK_STREAM)
            srv.setsockopt(_sock.SOL_SOCKET, _sock.SO_REUSEADDR, 1)
            srv.bind(("127.0.0.1", up_port))
            srv.listen(4)
            srv.settimeout(0.3)
            try:
                while not up_stop.is_set():
                    try:
                        c, _ = srv.accept()
                    except _sock.timeout:
                        continue
                    with c:
                        g = c.recv(16)
                        if not g.startswith(b"\x05"):
                            continue
                        c.sendall(b"\x05\x00")
                        req = c.recv(256)
                        if not req.startswith(b"\x05\x01\x00"):
                            continue
                        c.sendall(b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x50")
                        payload = c.recv(64)
                        c.sendall(b"ECHO:" + payload)
            finally:
                srv.close()

        def heal_cb() -> None:
            heals.append(1)
            threading.Timer(0.2, up_ready.set).start()

        sup_stop = threading.Event()
        up_thread = threading.Thread(target=mock_upstream, daemon=True)
        up_thread.start()
        sup_thread, listen_port = bridge.start_socks5_supervisor(
            0, up_port, stop_event=sup_stop, total_deadline_s=4.0, reply_timeout_s=1.5, heal_cb=heal_cb,
        )
        self.assertIsNotNone(listen_port)
        try:
            # 3a. IPv6 ATYP=0x04 AND literal IPv6 in ATYP=0x03 must be rejected immediately with REP=0x08 (fail-closed)
            with _sock.create_connection(("127.0.0.1", listen_port), timeout=2.0) as cs:
                cs.sendall(b"\x05\x01\x00")
                self.assertEqual(cs.recv(2), b"\x05\x00")
                cs.sendall(b"\x05\x01\x00\x04" + (b"\x00" * 15 + b"\x01") + b"\x01\xbb")
                rep = cs.recv(10)
                self.assertEqual(rep[:2], b"\x05\x08")

            with _sock.create_connection(("127.0.0.1", listen_port), timeout=2.0) as cs:
                cs.sendall(b"\x05\x01\x00")
                self.assertEqual(cs.recv(2), b"\x05\x00")
                v6_lit = b"2606:4700:4700::1111"
                cs.sendall(b"\x05\x01\x00\x03" + bytes([len(v6_lit)]) + v6_lit + b"\x01\xbb")
                rep = cs.recv(10)
                self.assertEqual(rep[:2], b"\x05\x08")

            # 3b. CONNECT while upstream :up_port is initially DOWN triggers heal_cb and succeeds seamlessly!
            with _sock.create_connection(("127.0.0.1", listen_port), timeout=4.0) as cs:
                cs.settimeout(4.0)
                cs.sendall(b"\x05\x01\x00")
                self.assertEqual(cs.recv(2), b"\x05\x00")
                host_b = b"claude.ai"
                cs.sendall(b"\x05\x01\x00\x03" + bytes([len(host_b)]) + host_b + b"\x01\xbb")
                rep = cs.recv(10)
                self.assertEqual(rep[:2], b"\x05\x00")
                cs.sendall(b"PING")
                self.assertEqual(cs.recv(16), b"ECHO:PING")
            self.assertGreaterEqual(len(heals), 1)
        finally:
            sup_stop.set()
            up_stop.set()
            up_ready.set()
            sup_thread.join(timeout=2.0)
            up_thread.join(timeout=2.0)

        # 3c. Slow remote destination timeout on a healthy upstream MUST NOT invoke heal_cb (never kills vps-link!)
        slow_stop = threading.Event()
        slow_srv = _sock.socket(_sock.AF_INET, _sock.SOCK_STREAM)
        slow_srv.setsockopt(_sock.SOL_SOCKET, _sock.SO_REUSEADDR, 1)
        slow_srv.bind(("127.0.0.1", 0))
        slow_port = slow_srv.getsockname()[1]
        slow_srv.listen(2)
        slow_srv.settimeout(0.3)

        def slow_upstream() -> None:
            try:
                while not slow_stop.is_set():
                    try:
                        c, _ = slow_srv.accept()
                    except _sock.timeout:
                        continue
                    with c:
                        if c.recv(16).startswith(b"\x05"):
                            c.sendall(b"\x05\x00")
                            _ = c.recv(256)
                            # Stall Phase B CONNECT reply past reply_timeout_s
                            slow_stop.wait(timeout=2.0)
            finally:
                slow_srv.close()

        slow_heals = []
        st_thr = threading.Thread(target=slow_upstream, daemon=True)
        st_thr.start()
        sup_stop_slow = threading.Event()
        sup_t_slow, lp_slow = bridge.start_socks5_supervisor(
            0, slow_port, stop_event=sup_stop_slow, total_deadline_s=2.0, reply_timeout_s=0.4, heal_cb=lambda: slow_heals.append(1),
        )
        self.assertIsNotNone(lp_slow)
        try:
            with _sock.create_connection(("127.0.0.1", lp_slow), timeout=3.0) as cs:
                cs.settimeout(3.0)
                cs.sendall(b"\x05\x01\x00")
                self.assertEqual(cs.recv(2), b"\x05\x00")
                cs.sendall(b"\x05\x01\x00\x01\x01\x01\x01\x01\x01\xbb")
                rep = cs.recv(10)
                self.assertEqual(rep[:2], b"\x05\x04")
            self.assertEqual(slow_heals, [])
        finally:
            sup_stop_slow.set()
            slow_stop.set()
            sup_t_slow.join(timeout=2.0)
            st_thr.join(timeout=2.0)

        # 3d. Fail-closed when upstream stays dead (never falls back to direct internet)
        dead_s = _sock.socket(_sock.AF_INET, _sock.SOCK_STREAM)
        dead_s.bind(("127.0.0.1", 0))
        dead_port = dead_s.getsockname()[1]
        dead_s.close()
        sup_stop2 = threading.Event()
        sup_t2, lp2 = bridge.start_socks5_supervisor(
            0, dead_port, stop_event=sup_stop2, total_deadline_s=0.6, reply_timeout_s=0.3, heal_cb=lambda: None,
        )
        self.assertIsNotNone(lp2)
        try:
            with _sock.create_connection(("127.0.0.1", lp2), timeout=3.0) as cs:
                cs.settimeout(3.0)
                cs.sendall(b"\x05\x01\x00")
                self.assertEqual(cs.recv(2), b"\x05\x00")
                cs.sendall(b"\x05\x01\x00\x01\x01\x01\x01\x01\x01\xbb")
                rep = cs.recv(10)
                self.assertEqual(rep[:2], b"\x05\x01")
        finally:
            sup_stop2.set()
            sup_t2.join(timeout=2.0)

        # 4. cc-pty-wrap.py --connect-timeout returns 75 if OSC marker never arrives, and 0 on OSC 0/1/2 (Mosh!)
        def run_pty_in_pseudo_tty(cmd: list[str]) -> int:
            pid, mfd = pty.fork()
            if pid == 0:
                os.execv(cmd[0], cmd)
            deadline = time.monotonic() + 8.0
            rc_out: int | None = None
            while time.monotonic() < deadline:
                r, _, _ = _sel.select([mfd], [], [], 0.1)
                if r:
                    try:
                        if not os.read(mfd, 4096):
                            break
                    except OSError:
                        break
                wpid, st = os.waitpid(pid, os.WNOHANG)
                if wpid == pid:
                    rc_out = os.WEXITSTATUS(st) if os.WIFEXITED(st) else 128 + os.WTERMSIG(st)
                    break
            if rc_out is None:
                wait_dl = time.monotonic() + 2.0
                while time.monotonic() < wait_dl:
                    wpid, st = os.waitpid(pid, os.WNOHANG)
                    if wpid == pid:
                        rc_out = os.WEXITSTATUS(st) if os.WIFEXITED(st) else 128 + os.WTERMSIG(st)
                        break
                    time.sleep(0.02)
            if rc_out is None:
                os.kill(pid, 9)
                _, st = os.waitpid(pid, 0)
                rc_out = 128 + os.WTERMSIG(st) if os.WIFSIGNALED(st) else -1
            os.close(mfd)
            return rc_out

        rc_to = run_pty_in_pseudo_tty([
            sys.executable, str(REPO / "mac" / "bin" / "cc-pty-wrap.py"),
            "--connect-timeout", "0.5", "--", "/bin/sh", "-c", "sleep 3",
        ])
        self.assertEqual(rc_to, 75)

        for osc_code in ("0", "1", "2"):
            rc_ok = run_pty_in_pseudo_tty([
                sys.executable, str(REPO / "mac" / "bin" / "cc-pty-wrap.py"),
                "--connect-timeout", "2.0", "--",
                "/bin/sh", "-c", rf"printf '\033]{osc_code};[VPS · SG] test\007'; sleep 0.25; exit 0",
            ])
            self.assertEqual(rc_ok, 0, f"OSC {osc_code} should satisfy connect marker")

        # 5. vps/bin/{xdg-open,pbcopy,code} retry transparently when mac-bridge.sock appears 0.4s later
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td).resolve()
            sock = td_p / "delayed-bridge.sock"
            seen_actions: list[str] = []

            def delayed_bridge() -> None:
                time.sleep(0.4)
                srv = _sock.socket(_sock.AF_UNIX, _sock.SOCK_STREAM)
                srv.bind(str(sock))
                srv.listen(4)
                srv.settimeout(4.0)
                try:
                    for _ in range(3):
                        conn, _ = srv.accept()
                        with conn:
                            raw = conn.recv(65536).decode("utf-8").strip()
                            seen_actions.append(json.loads(raw)["action"])
                            conn.sendall(b'{"ok": true}\n')
                finally:
                    srv.close()

            bt = threading.Thread(target=delayed_bridge, daemon=True)
            bt.start()
            cli_env = {
                **os.environ,
                "CC_MAC_BRIDGE_SOCK": str(sock),
                "CC_BRIDGE_RETRY_SEC": "2.5",
                "FRONTIER_IDE_ALLOW_ROOT": str(td_p),
            }
            cli_env.pop("DISPLAY", None)
            cli_env.pop("VSCODE_IPC_HOOK_CLI", None)
            p1 = subprocess.run([sys.executable, str(REPO / "vps" / "bin" / "xdg-open"), "https://example.com"], env=cli_env, capture_output=True, text=True, timeout=6)
            self.assertEqual(p1.returncode, 0, p1.stderr)
            p2 = subprocess.run([sys.executable, str(REPO / "vps" / "bin" / "pbcopy")], input=b"retry-ok", env=cli_env, capture_output=True, timeout=6)
            self.assertEqual(p2.returncode, 0, p2.stderr)
            sample_f = td_p / "a.txt"
            sample_f.write_text("hi\n", encoding="utf-8")
            p3 = subprocess.run([sys.executable, str(REPO / "vps" / "bin" / "code"), str(sample_f)], env=cli_env, capture_output=True, text=True, timeout=6)
            self.assertEqual(p3.returncode, 0, p3.stderr)
            bt.join(timeout=4.0)
            self.assertEqual(seen_actions, ["open_url", "set_clipboard", "open_ide"])

        # 6. sshd-00-frontier.conf templates PerSourcePenalties (OpenSSH >= 9.8 safe) & dual-port;
        #    nftables.conf allows TCP { 22, 443 } and UDP 60000-60050
        sshd_cfg = (REPO / "iac" / "configs" / "sshd-00-frontier.conf").read_text(encoding="utf-8")
        self.assertIn("__SSH_PENALTIES__", sshd_cfg)
        self.assertIn("__SSH_PORTS__", sshd_cfg)
        deploy_src = (REPO / "iac" / "deploy-release.sh").read_text(encoding="utf-8")
        self.assertIn("PerSourcePenalties=no", deploy_src)
        nft_cfg = (REPO / "iac" / "configs" / "nftables.conf").read_text(encoding="utf-8")
        self.assertIn("tcp dport { 22, 443 }", nft_cfg)
        self.assertIn("udp dport 60000-60050", nft_cfg)

        # 7. cc-pty-wrap.py --self-test & end-to-end --mosh-udp --mosh-force-relay in a real PTY
        r_pty_st = subprocess.run(
            [sys.executable, "-I", str(REPO / "mac" / "bin" / "cc-pty-wrap.py"), "--self-test"],
            text=True, capture_output=True, timeout=15,
        )
        self.assertEqual(r_pty_st.returncode, 0, r_pty_st.stderr)
        self.assertIn("PTY_WRAP_SELF_TEST_OK", r_pty_st.stdout)

        # End-to-end PTY test: child receives `127.0.0.1 <local_port>` instead of remote port and echoes >100 KiB via UDP relay
        udp_srv = _sock.socket(_sock.AF_INET, _sock.SOCK_DGRAM)
        udp_srv.bind(("127.0.0.1", 0))
        udp_srv.settimeout(0.2)
        udp_srv_port = udp_srv.getsockname()[1]
        udp_stop = threading.Event()
        srv_rx_bytes = [0]

        def udp_echo_srv() -> None:
            try:
                while not udp_stop.is_set():
                    try:
                        d, src = udp_srv.recvfrom(4096)
                    except _sock.timeout:
                        continue
                    srv_rx_bytes[0] += len(d)
                    udp_srv.sendto(d, src)
            finally:
                udp_srv.close()

        ut = threading.Thread(target=udp_echo_srv, daemon=True)
        ut.start()
        try:
            with tempfile.TemporaryDirectory() as td_flag:
                flag_f = Path(td_flag) / "connected.flag"
                child_py = (
                    "import socket, sys; "
                    "host, port = sys.argv[1], int(sys.argv[2]); "
                    "assert host == '127.0.0.1', host; "
                    "s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(2.0); "
                    "tot = 0\n"
                    "for i in range(90):\n"
                    "  p = f'M{i:03d}:'.encode() + b'X'*1200\n"
                    "  s.sendto(p, (host, port))\n"
                    "  d, _ = s.recvfrom(4096)\n"
                    "  assert d == p\n"
                    "  tot += len(d)\n"
                    "assert tot > 100000\n"
                    "sys.stdout.buffer.write(b'\\x1b]2;[VPS \\xc2\\xb7 SG] relay-ok\\x07'); sys.stdout.buffer.flush()"
                )
                prev_flag = os.environ.get("FRONTIER_CONNECTED_FLAG")
                os.environ["FRONTIER_CONNECTED_FLAG"] = str(flag_f)
                try:
                    rc_relay = run_pty_in_pseudo_tty([
                        sys.executable, str(REPO / "mac" / "bin" / "cc-pty-wrap.py"),
                        "--connect-timeout", "4.0",
                        "--mosh-udp", f"127.0.0.1:{udp_srv_port}",
                        "--mosh-force-relay",
                        "--", sys.executable, "-c", child_py,
                    ])
                finally:
                    if prev_flag is None:
                        os.environ.pop("FRONTIER_CONNECTED_FLAG", None)
                    else:
                        os.environ["FRONTIER_CONNECTED_FLAG"] = prev_flag
                self.assertEqual(rc_relay, 0)
                self.assertTrue(flag_f.is_file(), "OSC 2 marker must trigger FRONTIER_CONNECTED_FLAG")
                self.assertGreater(srv_rx_bytes[0], 100_000)
        finally:
            udp_stop.set()
            ut.join(timeout=2.0)

        # 8. Split-VPN TSPU invariant: admin/IaC/connect scripts prefer cc-ssh-dial.py on Darwin
        #    (never probe direct :22 first before cc-ssh-dial.py) and frontier-shell uses --mosh-udp
        for rel_path in (
            "iac/deploy-release.sh",
            "iac/rollback-vps.sh",
            "iac/bootstrap-vps.sh",
            "iac/migrate.sh",
            "mac/setup-mac.sh",
            "bin/frontier",
        ):
            src = (REPO / rel_path).read_text(encoding="utf-8")
            self.assertIn("cc-ssh-dial.py", src, f"{rel_path} must wire cc-ssh-dial.py on Darwin")
        self.assertLess(
            deploy_src.index("DIAL_PY_PROXY"),
            deploy_src.index('elif ! ssh "${SSH_OPTS[@]}" "${ADMIN_USER}@${VPS_IP}" true'),
            "deploy-release.sh must try cc-ssh-dial.py BEFORE direct :22 fallback",
        )
        rb_src = (REPO / "iac" / "rollback-vps.sh").read_text(encoding="utf-8")
        self.assertLess(
            rb_src.index("DIAL_PY_PROXY"),
            rb_src.index('elif ! ssh "${SSH_OPTS[@]}" "${ADMIN_USER}@${VPS_IP}" true'),
            "rollback-vps.sh must try cc-ssh-dial.py BEFORE direct :22 fallback",
        )
        fs_src = (REPO / "mac" / "bin" / "frontier-shell").read_text(encoding="utf-8")
        self.assertIn("--mosh-udp", fs_src)

        # 9. Wave-9 invariants: NAT-proof tmux+Mosh login, 10s ControlMaster dead-peer detection,
        #    dead-mux eviction in port-watcher & frontier-shell, root-isolated atomic `upgrade-claude`
        self.assertIn("run_resilient_login", fs_src)
        self.assertIn("frontier-login", fs_src)
        self.assertIn("evict_dead_mux", fs_src)
        self.assertIn("Paste code here if prompted", fs_src)
        self.assertIn("upgrade-claude", fs_src)

        mac_setup_src = (REPO / "mac" / "setup-mac.sh").read_text(encoding="utf-8")
        linux_setup_src = (REPO / "linux" / "setup-linux-client.sh").read_text(encoding="utf-8")
        for s_name, s_src in (("mac/setup-mac.sh", mac_setup_src), ("linux/setup-linux-client.sh", linux_setup_src)):
            self.assertIn("ServerAliveInterval 15", s_src, f"{s_name} must use cellular-safe 15s keepalive")
            self.assertIn("ServerAliveCountMax 3", s_src, f"{s_name} must use count 3 (45s cellular tolerance)")
            self.assertIn("IPQoS none", s_src, f"{s_name} must use IPQoS none to avoid mobile carrier DSCP drops")
            self.assertNotIn("ServerAliveInterval 3", s_src, f"{s_name} must not use hair-trigger 3s keepalive")

        pw_src = (REPO / "mac" / "bin" / "cc-port-watcher.py").read_text(encoding="utf-8")
        self.assertIn("_evict_dead_control_master", pw_src)
        self.assertIn("_collect_dead_mosh_tombstones", pw_src)

        cli_src = (REPO / "bin" / "frontier").read_text(encoding="utf-8")
        self.assertIn("upgrade-claude)", cli_src)
        self.assertIn("mktemp -d /root/.frontier-claude-up.XXXXXX", cli_src)
        self.assertIn("mv -Tf /usr/local/lib/frontier/.claude-real.new /usr/local/lib/frontier/claude-real", cli_src)
        self.assertIn('b"\\x7fELF"', cli_src)

        # 9a. Generated remote login scripts (with adversarial extra args) MUST pass `bash -n` cleanly!
        r_ls = subprocess.run(
            ["bash", str(REPO / "mac" / "bin" / "frontier-shell"), "--print-login-scripts", "--email", "a'b$(id)\"x"],
            text=True, capture_output=True, timeout=10,
        )
        self.assertEqual(r_ls.returncode, 0, r_ls.stderr)
        login_inner_s, remote_login_s = r_ls.stdout.split("<<<FRONTIER_LOGIN_SCRIPT_SEP>>>\n", 1)
        for label, scr in (("login_inner", login_inner_s), ("remote_login_cmd", remote_login_s)):
            bn = subprocess.run(["bash", "-n"], input=scr, text=True, capture_output=True, timeout=5)
            self.assertEqual(bn.returncode, 0, f"{label} bash -n failed: {bn.stderr}\n{scr}")
        self.assertIn("tmux new-session -d -s frontier-login bash -lc ", remote_login_s)
        self.assertNotIn('"bash -lc ', remote_login_s)

        # 9b. Functional test of surgical detached wizard reaper (tall 50-row terminal, live git-diff safety,
        #     multi-window safety, attached safety, post-login created safety)
        r_reap = subprocess.run(
            ["bash", str(REPO / "mac" / "bin" / "frontier-shell"), "--print-reap-script"],
            text=True, capture_output=True, timeout=10,
        )
        self.assertEqual(r_reap.returncode, 0, r_reap.stderr)
        reap_sh = r_reap.stdout
        bn_reap = subprocess.run(["bash", "-n"], input=reap_sh, text=True, capture_output=True, timeout=5)
        self.assertEqual(bn_reap.returncode, 0, f"reap_sh bash -n failed: {bn_reap.stderr}")

        with tempfile.TemporaryDirectory() as td_reap:
            td_rp = Path(td_reap).resolve()
            (td_rp / ".claude").mkdir()
            creds = td_rp / ".claude" / ".credentials.json"
            creds.write_text('{"oauth":"ok"}\n', encoding="utf-8")
            cred_mt = int(creds.stat().st_mtime)
            old_ts = cred_mt - 3600
            new_ts = cred_mt + 60
            killed_log = td_rp / "killed.txt"
            fake_bin = td_rp / "bin"
            fake_bin.mkdir()
            fake_tmux = fake_bin / "tmux"
            fake_tmux.write_text(
                f"""#!/usr/bin/env python3
import sys
args = sys.argv[1:]
if args and args[0] == "list-sessions":
    rows = [
        "wiz_tall|0|{old_ts}|{old_ts}|1|1|claude|claude-real|99999|%1",
        "wiz_attached|1|{old_ts}|{old_ts}|1|1|claude|claude-real|99999|%2",
        "wiz_multiwin|0|{old_ts}|{old_ts}|2|1|claude|claude-real|99999|%3",
        "live_diff|0|{new_ts}|{new_ts}|1|1|claude|claude-real|99999|%4",
        "live_shell|0|{old_ts}|{old_ts}|1|1|shell|bash|99999|%5",
        "frontier-login|0|{old_ts}|{old_ts}|1|1|login|claude-real|99999|%6",
        "post_login_text|0|{new_ts}|{new_ts}|1|1|claude|claude-real|99999|%7",
    ]
    print("\\n".join(rows))
elif args and args[0] == "capture-pane":
    pane = args[args.index("-t") + 1]
    if pane in ("%1", "%2", "%3", "%5", "%6", "%7"):
        # Tall 50-row terminal: wizard prompt in row 12 followed by 38 blank rows!
        print("\\n" * 10 + " Paste code here if prompted\\n >\\n" + "\\n" * 38)
    elif pane == "%4":
        # Live working session diffing frontier-shell (contains substring inside grep line, NOT standalone prompt)
        print("+ if grep -Eq 'Paste code here if prompted' ; then\\n")
elif args and args[0] == "kill-session":
    t = args[args.index("-t") + 1]
    with open({str(killed_log)!r}, "a", encoding="utf-8") as f:
        f.write(t + "\\n")
""",
                encoding="utf-8",
            )
            fake_tmux.chmod(0o755)
            r_exec = subprocess.run(
                ["bash", "-c", reap_sh],
                env={**os.environ, "HOME": str(td_rp), "PATH": f"{fake_bin}:{os.environ.get('PATH', '')}"},
                text=True, capture_output=True, timeout=10,
            )
            self.assertEqual(r_exec.returncode, 0, r_exec.stderr)
            killed = killed_log.read_text(encoding="utf-8").splitlines() if killed_log.is_file() else []
            self.assertEqual(killed, ["=wiz_tall"], f"Only detached pre-login tall wizard should be reaped, got {killed}")

        # 9c. Functional test: `frontier-shell --claude update` delegates to `frontier upgrade-claude`,
        #     and `frontier-shell --login` fails non-zero (never false-positive 0) when frontier-login.rc is absent
        with tempfile.TemporaryDirectory() as td_up:
            td_up_p = Path(td_up).resolve()
            fdir = td_up_p / ".frontier"
            fbin = fdir / "bin"
            fbin.mkdir(parents=True)
            (fdir / "target.env").write_text("CC_EXPECTED_IPV4='203.0.113.10'\nFRONTIER_WRAP_CLAUDE='1'\n", encoding="utf-8")
            (td_up_p / ".claude").mkdir()
            (td_up_p / ".claude" / ".credentials.json").write_text('{"stale":"1"}\n', encoding="utf-8")
            fake_cli = fbin / "frontier"
            fake_cli.write_text("#!/bin/sh\necho \"FAKE_FRONTIER_CALLED:$*\"\n", encoding="utf-8")
            fake_cli.chmod(0o755)
            r_up = subprocess.run(
                ["bash", str(REPO / "mac" / "bin" / "frontier-shell"), "--claude", "update"],
                env={**os.environ, "HOME": str(td_up_p)},
                text=True, capture_output=True, timeout=10,
            )
            self.assertEqual(r_up.returncode, 0, r_up.stderr)
            self.assertIn("FAKE_FRONTIER_CALLED:upgrade-claude", r_up.stdout)

            # Mock cc-auth-browser & ssh so `--login` exercises non-zero rc when frontier-login.rc is missing
            fake_auth = fbin / "cc-auth-browser"
            fake_auth.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            fake_auth.chmod(0o755)
            fake_ssh_dir = td_up_p / "mbin"
            fake_ssh_dir.mkdir()
            fake_ssh = fake_ssh_dir / "ssh"
            fake_ssh.write_text(
                "#!/bin/sh\n"
                "case \"$*\" in\n"
                "  *frontier-login.rc*) echo 1; exit 0 ;;\n"
                "  *) exit 0 ;;\n"
                "esac\n",
                encoding="utf-8",
            )
            fake_ssh.chmod(0o755)
            r_login_fail = subprocess.run(
                ["bash", str(REPO / "mac" / "bin" / "frontier-shell"), "--login"],
                env={**os.environ, "HOME": str(td_up_p), "PATH": f"{fake_ssh_dir}:{os.environ.get('PATH', '')}"},
                text=True, capture_output=True, timeout=10,
            )
            self.assertEqual(r_login_fail.returncode, 1, f"Missing frontier-login.rc must return 1, got {r_login_fail.returncode}")

            # 9d. `--login-and-start` must propagate non-zero login failure (never start claude) and
            #     transition cleanly when auth succeeds or is already logged in.
            r_las_fail = subprocess.run(
                ["bash", str(REPO / "mac" / "bin" / "frontier-shell"), "--login-and-start"],
                env={**os.environ, "HOME": str(td_up_p), "PATH": f"{fake_ssh_dir}:{os.environ.get('PATH', '')}"},
                text=True, capture_output=True, timeout=10,
            )
            self.assertEqual(r_las_fail.returncode, 1, f"--login-and-start must fail when login fails, got {r_las_fail.returncode}")

            # When auth status reports loggedIn=true, --login-and-start skips login and execs normal frontier-shell (non-TTY bash -l)
            fake_ssh.write_text(
                "#!/bin/sh\n"
                "case \"$*\" in\n"
                "  *\"auth status\"*) echo '{\"loggedIn\": true}'; exit 0 ;;\n"
                "  *\"exec bash -l\"*) echo 'TRANSITIONED_TO_SHELL_OK'; exit 0 ;;\n"
                "  *) exit 0 ;;\n"
                "esac\n",
                encoding="utf-8",
            )
            fake_ssh.chmod(0o755)
            r_las_ok = subprocess.run(
                ["bash", str(REPO / "mac" / "bin" / "frontier-shell"), "--login-and-start"],
                env={**os.environ, "HOME": str(td_up_p), "PATH": f"{fake_ssh_dir}:{os.environ.get('PATH', '')}"},
                text=True, capture_output=True, timeout=10,
            )
            self.assertEqual(r_las_ok.returncode, 0, r_las_ok.stderr)
            self.assertIn("TRANSITIONED_TO_SHELL_OK", r_las_ok.stdout)

        # 9e. Ensure zero raw wildcard `rm -f "$HOME"/.frontier/cm-*` remain in frontier-shell,
        #     and FrontierApp.swift uses --login-and-start, clean clear+exec, comfortable 136x40 geometry,
        #     fixed forceReconnect, and inline Folders submenu
        self.assertNotIn('rm -f "$HOME"/.frontier/cm-*', fs_src)
        self.assertNotIn('set-option -t "=$PICKED"', fs_src)
        self.assertNotIn("set-option -t '=frontier-login'", fs_src)
        self.assertIn("libmosh_nodf.so", fs_src)
        self.assertIn("--mosh-stall-timeout", fs_src)
        self.assertIn("ACTIVE_MOSH_SPID", fs_src)
        self.assertIn("-o ControlMaster=no -o ControlPath=none", fs_src)

        app_src = (REPO / "mac" / "app" / "FrontierApp.swift").read_text(encoding="utf-8")
        self.assertIn("--login-and-start", app_src)
        self.assertIn("clear 2>/dev/null || true; exec ", app_src)
        self.assertIn("number of columns of newTab to 136", app_src)
        self.assertNotIn("focusExistingLoginTerminal", app_src)
        self.assertIn("openLoginInTerminal", app_src)
        self.assertIn('"--no-restart-watcher"', app_src)

        # 9f. Host frontier-vps-sync isolation and frontier pull
        for s_name, s_src in (("mac/setup-mac.sh", mac_setup_src), ("linux/setup-linux-client.sh", linux_setup_src)):
            self.assertIn("Host frontier-vps-sync", s_src, f"{s_name} must define isolated bulk sync SSH host")
            self.assertIn("IPQoS throughput", s_src)
        self.assertIn("pull)", cli_src)
        self.assertIn("frontier-vps-sync", cli_src)

        # 9g. Linux compile + LD_PRELOAD functional verification of iac/configs/mosh_nodf.c
        mosh_nodf_c = REPO / "iac" / "configs" / "mosh_nodf.c"
        self.assertTrue(mosh_nodf_c.is_file())
        if sys.platform.startswith("linux") and shutil.which("gcc"):
            with tempfile.TemporaryDirectory() as td_c:
                so_path = Path(td_c) / "libmosh_nodf.so"
                cr = subprocess.run(
                    ["gcc", "-shared", "-fPIC", "-O2", "-Wall", "-Wextra", "-Werror", str(mosh_nodf_c), "-o", str(so_path), "-ldl"],
                    text=True, capture_output=True, timeout=15,
                )
                self.assertEqual(cr.returncode, 0, f"mosh_nodf.c compile failed: {cr.stderr}")
                probe = subprocess.run(
                    [
                        sys.executable, "-c",
                        "import os, socket; "
                        "s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); "
                        "s.setsockopt(socket.IPPROTO_IP, 10, 2); "
                        "v = s.getsockopt(socket.IPPROTO_IP, 10); "
                        "lp = os.environ.get('LD_PRELOAD'); "
                        "print(f'MTU_DISC={v} LD_PRELOAD={lp}'); "
                        "assert v == 0, f'expected IP_PMTUDISC_DONT (0), got {v}'; "
                        "assert lp is None, f'LD_PRELOAD leaked to main(): {lp}'",
                    ],
                    env={**os.environ, "LD_PRELOAD": str(so_path)},
                    text=True, capture_output=True, timeout=10,
                )
                self.assertEqual(probe.returncode, 0, f"libmosh_nodf.so probe failed: {probe.stdout} {probe.stderr}")

        # 9h. Bridge file-delivery edge cases: deliver_and_open_synced + save_to_downloads (collision-free & safe)
        with tempfile.TemporaryDirectory() as td_f:
            td_fp = Path(td_f).resolve()
            proj_dir = td_fp / "myproj"
            proj_dir.mkdir()
            dl_dir = td_fp / "Downloads"
            dl_dir.mkdir()
            pjson = td_fp / "projects.json"
            pjson.write_text(json.dumps({"projects": [{"name": "myproj", "local": str(proj_dir), "remote": "/home/claude/projects/myproj"}]}), encoding="utf-8")
            old_env = {k: os.environ.get(k) for k in ("CC_BRIDGE_PROJECTS_FILE", "CC_BRIDGE_DOWNLOADS_DIR", "CC_BRIDGE_DRY_RUN")}
            try:
                os.environ["CC_BRIDGE_PROJECTS_FILE"] = str(pjson)
                os.environ["CC_BRIDGE_DOWNLOADS_DIR"] = str(dl_dir)
                os.environ["CC_BRIDGE_DRY_RUN"] = "1"
                spec = importlib.util.spec_from_file_location("cc_mac_bridge_w9", str(REPO / "mac" / "bin" / "cc-mac-bridge.py"))
                assert spec and spec.loader
                mod = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(mod)

                # Instant delivery of newly created server report before Mutagen finishes staging
                b64_pdf = base64.b64encode(b"%PDF-1.4\n%test\n").decode("ascii")
                r_del = mod.handle_payload({
                    "action": "deliver_and_open_synced",
                    "project": "myproj",
                    "rel_path": "out/Отчёт_28_12.pdf",
                    "data_b64": b64_pdf,
                    "reveal": False,
                })
                self.assertTrue(r_del.get("ok"), r_del)
                self.assertEqual((proj_dir / "out" / "Отчёт_28_12.pdf").read_bytes(), b"%PDF-1.4\n%test\n")

                # Must NOT overwrite existing local file on Mac!
                (proj_dir / "out" / "Отчёт_28_12.pdf").write_bytes(b"LOCAL_EDITED_BYTES")
                r_no_ow = mod.handle_payload({
                    "action": "deliver_and_open_synced",
                    "project": "myproj",
                    "rel_path": "out/Отчёт_28_12.pdf",
                    "data_b64": b64_pdf,
                    "reveal": False,
                })
                self.assertTrue(r_no_ow.get("ok"), r_no_ow)
                self.assertEqual((proj_dir / "out" / "Отчёт_28_12.pdf").read_bytes(), b"LOCAL_EDITED_BYTES")

                # Hidden VCS/tool config paths, dotdirs, bundles, directories, and trailing-dot bypasses must be refused
                for bad_rel in (".git/config", ".vscode/tasks.json", "foo.workflow/run.txt", "evil.command.", "report.pdf."):
                    r_bad_rel = mod.handle_payload({
                        "action": "deliver_and_open_synced",
                        "project": "myproj",
                        "rel_path": bad_rel,
                        "data_b64": b64_pdf,
                        "reveal": True if bad_rel != "report.pdf." else False,
                    })
                    self.assertFalse(r_bad_rel.get("ok"), f"Must reject {bad_rel}")
                self.assertFalse((proj_dir / "report.pdf.").exists())

                # Existing directory at rel_path must be refused
                (proj_dir / "fake.pdf").mkdir()
                r_dir_target = mod.handle_payload({
                    "action": "deliver_and_open_synced",
                    "project": "myproj",
                    "rel_path": "fake.pdf",
                    "data_b64": b64_pdf,
                    "reveal": False,
                })
                self.assertFalse(r_dir_target.get("ok"))

                # Symlink ancestor under project root must be refused
                sym_dir = proj_dir / "escape"
                sym_dir.symlink_to(td_fp)
                r_sym = mod.handle_payload({
                    "action": "deliver_and_open_synced",
                    "project": "myproj",
                    "rel_path": "escape/pwn.pdf",
                    "data_b64": b64_pdf,
                    "reveal": False,
                })
                self.assertFalse(r_sym.get("ok"))

                # save_to_downloads (`to-mac` / `open -R`) saves collision-free & refuses dangerous extensions (incl. trailing dots/spaces)
                b64_zip = base64.b64encode(b"PK\x03\x04dummy").decode("ascii")
                r_dl1 = mod.handle_payload({"action": "save_to_downloads", "filename": "отчёт.zip", "data_b64": b64_zip})
                r_dl2 = mod.handle_payload({"action": "save_to_downloads", "filename": "отчёт.zip", "data_b64": b64_zip})
                self.assertTrue(r_dl1.get("ok") and r_dl2.get("ok"), (r_dl1, r_dl2))
                self.assertNotEqual(r_dl1["path"], r_dl2["path"])
                self.assertTrue(Path(r_dl1["path"]).is_file() and Path(r_dl2["path"]).is_file())
                for bad_dl in ("evil.command", "evil.command.", "evil.app.", "evil.pkg...", "evil.command .", "evil.webloc."):
                    r_bad = mod.handle_payload({"action": "save_to_downloads", "filename": bad_dl, "data_b64": b64_zip})
                    self.assertFalse(r_bad.get("ok"), f"save_to_downloads must reject {bad_dl!r}")
            finally:
                for k, v in old_env.items():
                    if v is None:
                        os.environ.pop(k, None)
                    else:
                        os.environ[k] = v

        # 9i. Pass-2 regressions: REMOTE_PROBE_PY executes cleanly (has `import sys`),
        #     evict_dead_mux runs cleanly on stock /usr/bin/python3 (3.9.6),
        #     --login-and-start uses /usr/local/bin/claude (not claude-real) and fails closed on rc=77,
        #     xdg-open allows mirrored project-root symlink while refusing arbitrary symlinks,
        #     and bin/frontier enforces --safe-links + process-group kill + openrsync/GNU rsync quoting.
        pw_mod = load_mod("cc_port_watcher_w9", REPO / "mac" / "bin" / "cc-port-watcher.py")
        r_probe_exec = subprocess.run(
            [sys.executable, "-c", pw_mod.REMOTE_PROBE_PY, "99999999"],
            text=True, capture_output=True, timeout=10,
        )
        self.assertEqual(r_probe_exec.returncode, 0, f"REMOTE_PROBE_PY failed: {r_probe_exec.stderr}")
        probe_obj = json.loads(r_probe_exec.stdout.strip())
        self.assertIn("ports", probe_obj)
        self.assertIn("tmuxSessions", probe_obj)

        # Stock /usr/bin/python3 compatibility for evict_dead_mux()
        ev_start = fs_src.index("evict_dead_mux() {")
        ev_py_start = fs_src.index("<<'PY'", ev_start)
        ev_py_body = fs_src[fs_src.index("\n", ev_py_start) + 1 : fs_src.index("\nPY\n", ev_py_start)]
        sys_py = "/usr/bin/python3" if os.path.exists("/usr/bin/python3") else sys.executable
        with tempfile.TemporaryDirectory() as td_ev:
            r_ev = subprocess.run(
                [sys_py, "-c", ev_py_body, "nonexistent-frontier-alias"],
                env={**os.environ, "HOME": td_ev},
                text=True, capture_output=True, timeout=10,
            )
            self.assertEqual(r_ev.returncode, 0, f"evict_dead_mux crashed on {sys_py}: {r_ev.stderr}")

        # --login-and-start must call /usr/local/bin/claude (never claude-real) and fail closed on exit 77
        self.assertIn("'/usr/local/bin/claude auth status 2>/dev/null'", fs_src)
        self.assertNotIn("claude-real auth status", fs_src)
        with tempfile.TemporaryDirectory() as td_77:
            td_77p = Path(td_77).resolve()
            (td_77p / ".frontier" / "bin").mkdir(parents=True)
            (td_77p / ".frontier" / "target.env").write_text("CC_EXPECTED_IPV4='203.0.113.10'\n", encoding="utf-8")
            mbin = td_77p / "mbin"
            mbin.mkdir()
            fssh = mbin / "ssh"
            fssh.write_text("#!/bin/sh\nexit 77\n", encoding="utf-8")
            fssh.chmod(0o755)
            r_77 = subprocess.run(
                ["bash", str(REPO / "mac" / "bin" / "frontier-shell"), "--login-and-start"],
                env={**os.environ, "HOME": str(td_77p), "PATH": f"{mbin}:{os.environ.get('PATH', '')}"},
                text=True, capture_output=True, timeout=10,
            )
            self.assertEqual(r_77.returncode, 77, f"--login-and-start must propagate rc=77 fail-closed, got {r_77.returncode}")

        # xdg-open allows mirrored project-root symlink while refusing arbitrary symlinks
        xdg_w9 = load_mod("vps_xdg_open_w9", REPO / "vps" / "bin" / "xdg-open")
        with tempfile.TemporaryDirectory() as td_sym:
            td_sp = Path(td_sym).resolve()
            real_proj = td_sp / "projects" / "demo"
            real_proj.mkdir(parents=True)
            mirrored = td_sp / "Users" / "me" / "demo"
            mirrored.parent.mkdir(parents=True)
            mirrored.symlink_to(real_proj)
            arb_link = td_sp / "arb_link"
            arb_link.symlink_to(td_sp)
            pjson_s = td_sp / "projects.json"
            pjson_s.write_text(json.dumps({"projects": [{"name": "demo", "local": str(mirrored), "remote": str(real_proj)}]}), encoding="utf-8")
            prev_xpf = xdg_w9.PROJECTS_FILE
            prev_xsend = xdg_w9.send_request
            seen_req = []
            xdg_w9.PROJECTS_FILE = pjson_s
            xdg_w9.send_request = lambda payload: (seen_req.append(payload) or {"ok": True})
            try:
                self.assertEqual(xdg_w9.handle_target(str(mirrored)), 0)
                self.assertEqual(len(seen_req), 1)
                self.assertEqual(seen_req[0]["action"], "open_synced_dir")
                seen_req.clear()
                self.assertEqual(xdg_w9.handle_target(str(arb_link)), 1)
                self.assertEqual(seen_req, [])
            finally:
                xdg_w9.PROJECTS_FILE = prev_xpf
                xdg_w9.send_request = prev_xsend

        # CLIENT_MOSH_TOMBSTONE & ACTIVE_MOSH_SPID must be initialized before run_resilient_login() (set -u safe)
        self.assertLess(fs_src.index("CLIENT_MOSH_TOMBSTONE="), fs_src.index("run_resilient_login() {"))
        self.assertLess(fs_src.index("ACTIVE_MOSH_SPID="), fs_src.index("run_resilient_login() {"))

        # Wave-9.1 zero-duplicate session lifecycle, clean native Frontier.app menu & silent launchd reload:
        # 1) atomic client.id + client_start_ts synchronous orphan mosh-server reaper inside flock before tmux list-sessions
        # 2) tmux attach-session -d -t "=$TGT" (always detach stale client so mismatched geometry never garbles TUI)
        # 3) FrontierApp.swift keeps State 4 clean (NO inline Folders clutter, NO "  VS Code" fake indent, NO duplicate "Добавить папку…"),
        #    uses native per-folder submenus strictly under Option-diagnostics, and fixes multi-tab focus (`t is selected tab of w`)
        # 4) mac/setup-mac.sh uses write_plist_if_changed + `launchctl kickstart -k` (no duplicate macOS Background Items banners)
        # 5) bin/frontier Phase 2 worker runs live concurrent VPS->Mac reverse watcher thread (`reverse_watch_loop`)
        self.assertIn("ensure_client_id", fs_src)
        self.assertIn("O_EXCL", fs_src)
        self.assertIn("collect_client_mosh_state", fs_src)
        self.assertIn("client_start_ts", fs_src)
        self.assertIn("frontier-mosh-${SPID}.cid", fs_src)
        self.assertIn('tmux attach-session -d -t "=$TGT"', fs_src)
        self.assertNotIn('tmux attach-session -t "=$TGT"', fs_src)
        self.assertIn("func focusExistingSessionTerminal(", app_src)
        self.assertIn("if (selected of t) is true then", app_src)
        self.assertIn("set selected of t to true", app_src)
        self.assertNotIn("set selected tab of w to t", app_src)
        self.assertNotIn("showFoldersInline", app_src)
        self.assertNotIn('"  VS Code"', app_src)
        self.assertNotIn("Добавить папку…", app_src)
        self.assertIn("write_plist_if_changed", mac_setup_src)
        self.assertIn("launchctl kickstart -k", mac_setup_src)

        # Wave-9.2 sync-free native architecture & unlimited one-way file/folder bridge invariants:
        # 1) FrontierApp.swift has zero folder-sync UI bloat
        # 2) cc-mac-bridge.py `pull_to_downloads` handles files & dirs collision-free and refuses bundles/unsafe exts/traversal
        self.assertNotIn("buildFoldersSubmenu", app_src)
        self.assertNotIn('args: ["sync", "add", folder.path]', app_src)
        self.assertNotIn('action: #selector(openFolderInClaude)', app_src)
        with tempfile.TemporaryDirectory() as td_ptd:
            td_pp = Path(td_ptd).resolve()
            dl_dir2 = td_pp / "Downloads"
            dl_dir2.mkdir()
            old_env2 = {k: os.environ.get(k) for k in ("CC_BRIDGE_DOWNLOADS_DIR", "CC_BRIDGE_DRY_RUN")}
            try:
                os.environ["CC_BRIDGE_DOWNLOADS_DIR"] = str(dl_dir2)
                os.environ["CC_BRIDGE_DRY_RUN"] = "1"
                spec2 = importlib.util.spec_from_file_location("cc_mac_bridge_w92", str(REPO / "mac" / "bin" / "cc-mac-bridge.py"))
                assert spec2 and spec2.loader
                mod2 = importlib.util.module_from_spec(spec2)
                spec2.loader.exec_module(mod2)

                r_f = mod2.handle_payload({"action": "pull_to_downloads", "remote_path": "/home/claude/out/Отчёт_2026.mp4", "is_dir": False})
                self.assertTrue(r_f.get("ok"), r_f)
                self.assertEqual(r_f.get("route"), "pull-downloads")

                r_d = mod2.handle_payload({"action": "pull_to_downloads", "remote_path": "/home/claude/projects/webapp", "is_dir": True})
                self.assertTrue(r_d.get("ok"), r_d)
                self.assertTrue(r_d.get("is_dir"))

                for bad_p, bad_d in (
                    ("relative/path.txt", False),
                    ("/home/claude/../etc/passwd", False),
                    ("/home/claude/evil.command.", False),
                    ("/home/claude/Evil.app", True),
                    ("/home/claude/.secret", False),
                ):
                    rb = mod2.handle_payload({"action": "pull_to_downloads", "remote_path": bad_p, "is_dir": bad_d})
                    self.assertFalse(rb.get("ok"), f"pull_to_downloads must reject {bad_p!r}")

                # sanitize_pulled_directory strips nested bundles, unsafe scripts, and +x exec bits
                pulled = dl_dir2 / "reports"
                (pulled / "Evil.app" / "Contents" / "MacOS").mkdir(parents=True)
                (pulled / "Evil.app" / "Contents" / "MacOS" / "pwn").write_bytes(b"#!/bin/sh\n")
                (pulled / "Invoice.command").write_bytes(b"#!/bin/sh\n")
                (pulled / "Invoice.command").chmod(0o755)
                (pulled / "Launch.webloc").write_bytes(b"xml")
                (pulled / "report.pdf").write_bytes(b"%PDF-1.4\n")
                (pulled / "report.pdf").chmod(0o755)
                mod2.sanitize_pulled_directory(
                    pulled,
                    (".app", ".pkg", ".bundle", ".framework", ".workflow", ".action", ".scptd", ".prefpane", ".plugin", ".saver"),
                )
                self.assertFalse((pulled / "Evil.app").exists())
                self.assertFalse((pulled / "Invoice.command").exists())
                self.assertFalse((pulled / "Launch.webloc").exists())
                self.assertTrue((pulled / "report.pdf").is_file())
                self.assertEqual((pulled / "report.pdf").stat().st_mode & 0o111, 0)
            finally:
                for k, v in old_env2.items():
                    if v is None:
                        os.environ.pop(k, None)
                    else:
                        os.environ[k] = v

        # Functional test: BOTH ensure_client_id and collect_client_mosh_state parse and execute cleanly in bash
        fn_block = fs_src[fs_src.index("CLIENT_LEASE_DIR="):fs_src.index("# Early local-shell fallback")]
        with tempfile.TemporaryDirectory() as td_cid:
            td_cp = Path(td_cid)
            (td_cp / ".frontier" / "clients").mkdir(parents=True)
            (td_cp / ".frontier" / "clients" / f"{os.getpid()}.mosh").write_text("55501\n", encoding="utf-8")
            (td_cp / ".frontier" / "clients" / "99999999.mosh").write_text("55502\n", encoding="utf-8")
            r_fn = subprocess.run(
                ["bash", "-c", fn_block + "\nCID=$(ensure_client_id)\necho CID=$CID\ncollect_client_mosh_state\n"],
                env={**os.environ, "HOME": str(td_cp)},
                text=True, capture_output=True, timeout=10,
            )
            self.assertEqual(r_fn.returncode, 0, f"ensure_client_id/collect_client_mosh_state failed: {r_fn.stderr}")
            self.assertRegex(r_fn.stdout, r"CID=[0-9a-f]{16}")
            self.assertIn("LIVE=55501", r_fn.stdout)
            self.assertIn("DEAD=55502", r_fn.stdout)
            self.assertRegex(r_fn.stdout, r"TS=[0-9]+")

        self.assertIn("--safe-links", cli_src)
        self.assertIn("--no-devices", cli_src)
        self.assertIn("openrsync", cli_src)

    def test_wave93_mosh_heartbeat_sigkill_reap_tty_alias_and_mutagen_guard(self) -> None:
        import re

        pty_src = (REPO / "mac" / "bin" / "cc-pty-wrap.py").read_text(encoding="utf-8")
        fs_src = (REPO / "mac" / "bin" / "frontier-shell").read_text(encoding="utf-8")
        pw_src = (REPO / "mac" / "bin" / "cc-port-watcher.py").read_text(encoding="utf-8")
        bridge_src = (REPO / "mac" / "bin" / "cc-mac-bridge.py").read_text(encoding="utf-8")
        mac_setup = (REPO / "mac" / "setup-mac.sh").read_text(encoding="utf-8")
        lin_setup = (REPO / "linux" / "setup-linux-client.sh").read_text(encoding="utf-8")

        # 1. Mosh UDP relay rebind stall threshold strictly > 3.0s server heartbeat & rx_packets connect grace
        m = re.search(r"MOSH_UDP_REBIND_STALL_S\s*=\s*([0-9.]+)", pty_src)
        self.assertIsNotNone(m)
        self.assertGreaterEqual(float(m.group(1)), 4.0)
        self.assertIn("self.rx_packets += 1", pty_src)
        self.assertIn("udp_relay.rx_packets > 0", pty_src)
        self.assertIn("FRONTIER_MOSH_STALL_SEC:-10.5", fs_src)
        self.assertIn("FRONTIER_BOOT_HYGIENE_OK", fs_src)

        # 2. SIGTERM -> SIGKILL escalation & stale claim cleanup when reaping dead mosh-server
        self.assertIn("os.kill(spid, 9)", fs_src)
        self.assertIn("frontier-claim-*", fs_src)
        self.assertIn("kill -9 '${_spid}'", fs_src)
        self.assertIn("os.kill(_spid, 9)", pw_src)

        # 3. Clean TCP SSH alias (frontier-vps-tty) & remote entry staging
        self.assertIn("Host frontier-vps-tty", mac_setup)
        self.assertIn("Host frontier-vps-tty", lin_setup)
        self.assertIn("resolve_tty_ssh_alias", fs_src)
        self.assertIn("stage_remote_entry", fs_src)

        # 4. cc-mac-bridge checks daemon.sock before invoking mutagen sync flush
        self.assertIn("mut_sock.is_socket()", bridge_src)

        # 5. Wave-9.4/12: cc-port-watcher zero-boomerang local stat + 2-strike guard, cc-ssh-dial EINTR safety, scoped umask 077
        dial_src = (REPO / "mac" / "bin" / "cc-ssh-dial.py").read_text(encoding="utf-8")
        self.assertIn("_is_live_unix_sock", pw_src)
        self.assertIn("consec_bridge_failures >= 2", pw_src)
        self.assertIn("consec_local_socks_failures >= 2", pw_src)
        self.assertIn("(errno.EINTR, errno.EAGAIN, errno.EWOULDBLOCK)", dial_src)
        self.assertIn('_ORIG_UMASK="$(umask)"\numask 077', fs_src)
        self.assertIn('( umask "${{_ORIG_UMASK:-022}}"; tmux new-session', fs_src)

    def test_wave95_pull_req_id_coalescing_rsync_resume_and_reconnect_grace(self) -> None:
        import importlib.util
        import socket
        import threading
        import time
        from unittest import mock

        push_src = (REPO / "mac" / "bin" / "cc-push-drop-file").read_text(encoding="utf-8")
        cli_src = (REPO / "bin" / "frontier").read_text(encoding="utf-8")
        fs_src = (REPO / "mac" / "bin" / "frontier-shell").read_text(encoding="utf-8")
        xdg_src = (REPO / "vps" / "bin" / "xdg-open").read_text(encoding="utf-8")
        self.assertIn("--partial", push_src)
        self.assertIn("RS_RC == 12 || RS_RC == 30 || RS_RC == 255", push_src)
        self.assertIn("PULL_RC == 12 || PULL_RC == 30 || PULL_RC == 255", cli_src)
        self.assertIn("for _ in range(12):", fs_src)
        self.assertIn("poke_vps_link_sigusr1()", fs_src)
        self.assertIn('"req_id": secrets.token_hex(16)', xdg_src)
        self.assertIn("CC_BRIDGE_RETRY_SEC", xdg_src)
        self.assertNotIn("CC_MAC_BRIDGE_RETRY_SEC", xdg_src)

        spec = importlib.util.spec_from_file_location("cc_mac_bridge_w95", REPO / "mac" / "bin" / "cc-mac-bridge.py")
        assert spec and spec.loader
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)

        with tempfile.TemporaryDirectory() as td:
            dl_dir = Path(td) / "Downloads"
            dl_dir.mkdir()
            old_env = {k: os.environ.get(k) for k in ("CC_BRIDGE_DRY_RUN", "CC_BRIDGE_DOWNLOADS_DIR")}
            os.environ["CC_BRIDGE_DRY_RUN"] = "0"
            os.environ["CC_BRIDGE_DOWNLOADS_DIR"] = str(dl_dir)
            try:
                # 1. Concurrent pull_to_downloads calls with identical req_id coalesce into ONE rsync,
                #    supersede prior dead-socket waiters immediately, AND survive rsync exit 255 -> 0!
                rsync_calls = []
                started_ev = threading.Event()
                release_ev = threading.Event()

                def fake_run(cmd, **kwargs):
                    if cmd and cmd[0] == "rsync":
                        rsync_calls.append(cmd)
                        started_ev.set()
                        if len(rsync_calls) == 1:
                            release_ev.wait(timeout=3.0)
                            return subprocess.CompletedProcess(cmd, 255, "", "Broken pipe")
                        dst = Path(cmd[-1].rstrip("/"))
                        (dst / "ok.txt").write_text("hello", encoding="utf-8")
                        return subprocess.CompletedProcess(cmd, 0, "", "")
                    return subprocess.CompletedProcess(cmd, 0, "", "")

                req_id = "0123456789abcdef0123456789abcdef"
                results: list[dict] = []
                with mock.patch.object(mod.subprocess, "run", side_effect=fake_run), \
                     mock.patch.object(mod.subprocess, "check_output", return_value="rsync version 3.2.7"), \
                     mock.patch.object(mod.shutil, "which", return_value="/usr/bin/rsync"), \
                     mock.patch.object(mod, "spawn_detached"), \
                     mock.patch.object(mod.time, "sleep"):
                    t1 = threading.Thread(
                        target=lambda: results.append(mod.handle_payload({"action": "pull_to_downloads", "remote_path": "/tmp/bigdir", "is_dir": True, "req_id": req_id}))
                    )
                    t1.start()
                    self.assertTrue(started_ev.wait(timeout=2.0))
                    # Second call (dead-socket waiter) joins mid-flight
                    res2_box: list[dict] = []
                    t2 = threading.Thread(
                        target=lambda: res2_box.append(mod.handle_payload({"action": "pull_to_downloads", "remote_path": "/tmp/bigdir", "is_dir": True, "req_id": req_id}))
                    )
                    t2.start()
                    dl_w2 = time.monotonic() + 2.0
                    while time.monotonic() < dl_w2:
                        with mod.PULL_REQ_LOCK:
                            if mod._PULL_REQ_STATES.get(req_id, {}).get("waiter_gen", 0) >= 1:
                                break
                        time.sleep(0.01)
                    # Third call (newer reconnect) must supersede t2 immediately so pool threads are never starved
                    res3_box: list[dict] = []
                    t3 = threading.Thread(
                        target=lambda: res3_box.append(mod.handle_payload({"action": "pull_to_downloads", "remote_path": "/tmp/bigdir", "is_dir": True, "req_id": req_id}))
                    )
                    t3.start()
                    t2.join(timeout=1.5)
                    self.assertFalse(t2.is_alive(), "superseded waiter must wake immediately instead of blocking pool")
                    self.assertEqual(len(res2_box), 1)
                    self.assertFalse(res2_box[0].get("ok"))
                    self.assertIn("superseded", res2_box[0].get("error", ""))
                    # Conflicting path with the same req_id must be rejected
                    bad = mod.handle_payload({"action": "pull_to_downloads", "remote_path": "/tmp/otherdir", "is_dir": True, "req_id": req_id})
                    self.assertFalse(bad.get("ok"))
                    release_ev.set()
                    t1.join(timeout=5.0)
                    t3.join(timeout=5.0)

                self.assertEqual(len(results), 1)
                self.assertEqual(len(res3_box), 1)
                self.assertTrue(results[0].get("ok"), results[0])
                self.assertEqual(results[0], res3_box[0])
                # Exactly 2 rsync invocations (attempt 1=255 + attempt 2=0), NOT duplicate downloads!
                self.assertEqual(len(rsync_calls), 2)
                self.assertIn("--partial", rsync_calls[0])
                self.assertEqual(sorted(p.name for p in dl_dir.iterdir()), ["bigdir"])
                self.assertTrue((dl_dir / "bigdir" / "ok.txt").is_file())

                # 1b. Post-rsync sanitization/xattr exception must clean up dest so unquarantined dirs are never left behind
                def fake_run_ok_then_xattr_fail(cmd, **kwargs):
                    if cmd and cmd[0] == "rsync":
                        dst = Path(cmd[-1].rstrip("/"))
                        (dst / "bad.txt").write_text("x", encoding="utf-8")
                        return subprocess.CompletedProcess(cmd, 0, "", "")
                    raise subprocess.TimeoutExpired(cmd, 45)

                with mock.patch.object(mod.subprocess, "run", side_effect=fake_run_ok_then_xattr_fail), \
                     mock.patch.object(mod.subprocess, "check_output", return_value="rsync version 3.2.7"), \
                     mock.patch.object(mod.shutil, "which", return_value="/usr/bin/rsync"), \
                     mock.patch.object(mod.os.path, "exists", return_value=True), \
                     mock.patch.object(mod, "spawn_detached"):
                    r_fail = mod.handle_payload({"action": "pull_to_downloads", "remote_path": "/tmp/faildir", "is_dir": True, "req_id": "fedcba9876543210fedcba9876543210"})
                self.assertFalse(r_fail.get("ok"))
                self.assertFalse((dl_dir / "faildir").exists(), "unquarantined dest must be cleaned up on post-rsync error")

                # 2. xdg-open send_request survives mid-flight EOF & truncated JSON disconnect and reconnects with same req_id
                sock_p = Path(td) / "bridge.sock"
                srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                srv.bind(str(sock_p))
                srv.listen(4)
                seen_req_ids: list[str] = []

                def fake_bridge_srv() -> None:
                    try:
                        # Attempt 1: drop socket with EOF (vps-link reset before reply)
                        c1, _ = srv.accept()
                        data1 = b""
                        while not data1.endswith(b"\n"):
                            ch = c1.recv(4096)
                            if not ch:
                                break
                            data1 += ch
                        seen_req_ids.append(json.loads(data1.decode())["req_id"])
                        c1.close()
                        # Attempt 2: truncated JSON reply (vps-link reset mid-reply)
                        c2, _ = srv.accept()
                        data2 = b""
                        while not data2.endswith(b"\n"):
                            ch = c2.recv(4096)
                            if not ch:
                                break
                            data2 += ch
                        seen_req_ids.append(json.loads(data2.decode())["req_id"])
                        c2.sendall(b'{"ok": tr')
                        c2.close()
                        # Attempt 3: clean JSON reply
                        c3, _ = srv.accept()
                        data3 = b""
                        while not data3.endswith(b"\n"):
                            ch = c3.recv(4096)
                            if not ch:
                                break
                            data3 += ch
                        seen_req_ids.append(json.loads(data3.decode())["req_id"])
                        c3.sendall(b'{"ok": true, "path": "/tmp/Downloads/bigdir"}\n')
                        c3.close()
                    finally:
                        srv.close()

                st = threading.Thread(target=fake_bridge_srv, daemon=True)
                st.start()
                test_dir = Path(td) / "srcdir"
                test_dir.mkdir()
                (test_dir / "a.txt").write_text("hi", encoding="utf-8")
                env_x = os.environ.copy()
                env_x["CC_MAC_BRIDGE_SOCK"] = str(sock_p)
                env_x["CC_BRIDGE_RETRY_SEC"] = "5"
                r_xdg = subprocess.run(
                    [sys.executable, str(REPO / "vps" / "bin" / "xdg-open"), "-R", str(test_dir)],
                    capture_output=True, text=True, env=env_x, timeout=10,
                )
                st.join(timeout=3.0)
                self.assertEqual(r_xdg.returncode, 0, r_xdg.stderr)
                self.assertIn("/tmp/Downloads/bigdir", r_xdg.stdout)
                self.assertEqual(len(seen_req_ids), 3)
                self.assertEqual(len(set(seen_req_ids)), 1)

                # 2b. CC_BRIDGE_RETRY_SEC=0 must disable reconnect immediately
                sock_p0 = Path(td) / "bridge0.sock"
                srv0 = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                srv0.bind(str(sock_p0))
                srv0.listen(2)
                def drop_once() -> None:
                    try:
                        c, _ = srv0.accept()
                        c.recv(4096)
                        c.close()
                    finally:
                        srv0.close()
                st0 = threading.Thread(target=drop_once, daemon=True)
                st0.start()
                env_x0 = os.environ.copy()
                env_x0["CC_MAC_BRIDGE_SOCK"] = str(sock_p0)
                env_x0["CC_BRIDGE_RETRY_SEC"] = "0"
                t0 = time.monotonic()
                r_xdg0 = subprocess.run(
                    [sys.executable, str(REPO / "vps" / "bin" / "xdg-open"), "-R", str(test_dir)],
                    capture_output=True, text=True, env=env_x0, timeout=5,
                )
                st0.join(timeout=2.0)
                self.assertNotEqual(r_xdg0.returncode, 0)
                self.assertLess(time.monotonic() - t0, 2.5)
            finally:
                for k, v in old_env.items():
                    if v is None:
                        os.environ.pop(k, None)
                    else:
                        os.environ[k] = v

    def test_wave10_tool_guard_and_one_button_connect(self) -> None:
        guard_py = str(REPO / "vps" / "bin" / "cc-tool-guard.py")
        guard_env = {**os.environ, "CC_TOOL_GUARD_NO_HYGIENE": "1"}

        def run_guard(payload: dict) -> dict | None:
            p = subprocess.run(
                [sys.executable, "-I", guard_py],
                input=json.dumps(payload),
                env=guard_env,
                text=True,
                capture_output=True,
                timeout=10,
            )
            self.assertEqual(p.returncode, 0, p.stderr)
            out = p.stdout.strip()
            return json.loads(out) if out else None

        # 1. Protected paths denied across Read, Edit, Write, Glob, Grep (including ~, ~claude, relative & symlink traversal)
        with tempfile.TemporaryDirectory() as td_sym:
            sym_etc = Path(td_sym) / "e"
            sym_etc.symlink_to("/etc")
            sym_new = sym_etc / "nftables.conf"
            for tool, inp in (
                ("Read", {"file_path": "/etc/cc-hygiene/config.env"}),
                ("Read", {"file_path": "/etc/nftables.conf"}),
                ("Read", {"file_path": str(sym_new)}),
                ("Write", {"file_path": str(sym_etc / "claude-code" / "managed-settings.json")}),
                ("Edit", {"file_path": "/etc/claude-code/managed-settings.json"}),
                ("Write", {"file_path": "/home/claude/.claude/settings.json"}),
                ("Read", {"file_path": "~/.claude/.credentials.json"}),
                ("Read", {"file_path": "~claude/.claude/.credentials.json"}),
                ("Read", {"file_path": "~/.ssh/id_ed25519_github"}),
                ("Read", {"file_path": "../.ssh/id_rsa"}),
                ("Glob", {"path": "/etc", "pattern": "*.conf"}),
                ("Grep", {"path": "/home/claude", "glob": ".claude/.credentials.json"}),
                ("Read", {"file_path": "/opt/frontier/current/iac/cc-hygiene.sh"}),
            ):
                res = run_guard({"tool_name": tool, "tool_input": inp, "cwd": "/home/claude/projects"})
                self.assertIsNotNone(res, f"{tool} {inp} must be denied")
                self.assertEqual(res["hookSpecificOutput"]["permissionDecision"], "deny")

        # 2. Protected Bash commands denied (including symlink creation & command-position firewall tools)
        for bad_cmd in (
            "cat /etc/nftables.conf",
            "nft flush ruleset",
            "echo ok && sudo nft list ruleset",
            "chattr -i /home/claude/.claude/settings.json",
            "sysctl -w net.ipv6.conf.all.disable_ipv6=0",
            "/usr/local/lib/frontier/claude-real --version",
            "cat ~/.claude/.credentials.json",
            "cat ~/.ssh/id_ed25519_github",
            "ln -s /home/claude/.claude /tmp/c",
            "ln -s /etc /tmp/e",
        ):
            res = run_guard({"tool_name": "Bash", "tool_input": {"command": bad_cmd}, "cwd": "/home/claude/projects/app"})
            self.assertIsNotNone(res, f"Bash {bad_cmd!r} must be denied")
            self.assertEqual(res["hookSpecificOutput"]["permissionDecision"], "deny")

        # 3. CUA defense-in-depth blocks Claude.app, all Anthropic domains, password managers, local terminals,
        #    clipboard_read, unsafe upload/download paths, desktop-scope input, obfuscated run_script,
        #    and foreground actions when FRONTIER_CUA_BACKGROUND_ONLY=1
        for tool, inp in (
            ("mcp__cua__bring_to_front", {"app": "Claude.app"}),
            ("mcp__cua__bring_to_front", {"app": "Terminal"}),
            ("mcp__cua__bring_to_front", {"app": "1Password"}),
            ("mcp__cua__clipboard_read", {}),
            ("mcp__cua__browser_set_input_files", {"files": ["/tmp/a"]}),
            ("mcp__cua__browser_set_input_files", {"files": ["/Users/alice/.ssh/id_ed25519"]}),
            ("mcp__cua__browser_download", {"destination_root": "/tmp/dl"}),
            ("mcp__cua__apps", {"action": "bring_to_front", "app": "Terminal"}),
            ("mcp__cua__click", {"app": "Claude.app", "delivery_mode": "background"}),
            ("mcp__cua__click", {"app": "Terminal", "delivery_mode": "background"}),
            ("mcp__cua__click", {"bundle_identifier": "com.mitchellh.ghostty", "delivery_mode": "background"}),
            ("mcp__cua__click", {"app": "Safari", "scope": "desktop"}),
            ("mcp__cua__type_text", {"app": "1Password", "text": "hello", "delivery_mode": "background"}),
            ("mcp__cua__browser_navigate", {"url": "https://claude.ai/login"}),
            ("mcp__cua__browser_navigate", {"url": "https://claude.com/pricing"}),
            ("mcp__cua__browser_navigate", {"url": "https://clau.de/x"}),
            ("mcp__cua__run_steps", {"steps": [{"action": "bring_to_front", "app": "Terminal"}]}),
            ("mcp__cua__run_script", {"script": 'cua.call("kill" + "_app", {pid: 1})'}),
        ):
            res = run_guard({"tool_name": tool, "tool_input": inp, "cwd": "/home/claude"})
            self.assertIsNotNone(res, f"{tool} {inp} must be denied")
            self.assertEqual(res["hookSpecificOutput"]["permissionDecision"], "deny")

        # Strict background-only opt-out (FRONTIER_CUA_BACKGROUND_ONLY=1) blocks foreground calls even on Safari
        bg_env = {**guard_env, "FRONTIER_CUA_BACKGROUND_ONLY": "1"}
        for tool, inp in (
            ("mcp__cua__bring_to_front", {"app": "Safari"}),
            ("mcp__cua__apps", {"select": 101, "focus": True}),
            ("mcp__cua__click", {"app": "Safari", "delivery_mode": "foreground"}),
        ):
            p_bg = subprocess.run(
                [sys.executable, "-I", guard_py],
                input=json.dumps({"tool_name": tool, "tool_input": inp, "cwd": "/home/claude"}),
                env=bg_env,
                text=True,
                capture_output=True,
                timeout=10,
            )
            self.assertEqual(p_bg.returncode, 0, p_bg.stderr)
            res_bg = json.loads(p_bg.stdout.strip())
            self.assertEqual(res_bg["hookSpecificOutput"]["permissionDecision"], "deny")

        # 4. Benign project operations & safe native CUA calls pass cleanly
        for tool, inp in (
            ("Read", {"file_path": "/home/claude/projects/my-app/README.md"}),
            ("Grep", {"pattern": "/etc", "path": "/home/claude/projects/my-app"}),
            ("Grep", {"pattern": "id_ed25519", "path": "/home/claude/projects/frontier"}),
            ("Bash", {"command": "pytest tests/test_api.py -k nft"}),
            ("Bash", {"command": "git diff iac/configs/nftables.conf"}),
            ("Bash", {"command": 'git commit -m "document sysctl settings"'}),
            ("mcp__cua__bring_to_front", {"app": "Safari"}),
            ("mcp__cua__click", {"app": "Safari", "delivery_mode": "foreground", "x": 120, "y": 240}),
            ("mcp__cua__click", {"app": "Safari", "delivery_mode": "background", "x": 120, "y": 240}),
            ("mcp__cua__type_text", {"app": "Notes", "delivery_mode": "background", "text": "Visit claude.ai later"}),
            ("mcp__cua__browser_set_input_files", {"files": ["/Users/alice/Downloads/report.pdf"]}),
            ("mcp__cua__browser_download", {"destination_root": "/Users/alice/Downloads"}),
            ("mcp__cua__run_script", {"script": "const w = await cua.list_windows(); return w;"}),
        ):
            res = run_guard({"tool_name": tool, "tool_input": inp, "cwd": "/home/claude/projects/my-app"})
            self.assertIsNone(res, f"Benign call {tool} {inp} was wrongly denied: {res}")

        # 5. One-button automatic connect & live-session preservation contracts
        cli_src = (REPO / "bin" / "frontier").read_text(encoding="utf-8")
        self.assertIn("--no-login", cli_src)
        self.assertIn("HOMEBREW_NO_AUTO_UPDATE=1", cli_src)
        self.assertIn("brew install mosh", cli_src)
        self.assertIn("--login-and-start", cli_src)
        self.assertIn('grep -Eq "\\"loggedIn\\"[[:space:]]*:[[:space:]]*true"', cli_src)
        deploy_src = (REPO / "iac" / "deploy-release.sh").read_text(encoding="utf-8")
        self.assertIn("cc-tool-guard.py", deploy_src)
        self.assertIn("enabledPlugins", deploy_src)
        self.assertIn("acceptEdits", deploy_src)
        self.assertIn("pgrep -u claude -f 'claude-real'", deploy_src)

    def test_wave10b_settings_preserve_account_switch_and_menubar_ux(self) -> None:
        # 1. Zero pipe+heredoc Python bugs anywhere in deploy-release.sh or rollback-vps.sh,
        #    and executing the actual deploy-release.sh merge block preserves defaultMode/plugins/flags.
        pipe_heredoc_rx = re.compile(r"\|\s*(?:/usr/bin/)?python3[^|\n]*<<")
        for script_rel in ("iac/deploy-release.sh", "iac/rollback-vps.sh"):
            src = (REPO / script_rel).read_text(encoding="utf-8")
            self.assertIsNone(pipe_heredoc_rx.search(src), f"Pipe+heredoc stdin clobber bug in {script_rel}")
            self.assertIn("existing-settings.json", src)

        deploy_src = (REPO / "iac" / "deploy-release.sh").read_text(encoding="utf-8")
        m_py = re.search(
            r'python3 -I - "\$SETTINGS_TMPL" "\$STAGE_DIR/settings\.json" "\$CUR_TZ" "\$STAGE_DIR/existing-settings\.json" <<\'PY\'\n(.*?)\nPY',
            deploy_src,
            re.S,
        )
        self.assertIsNotNone(m_py, "Could not locate settings merge python block in deploy-release.sh")
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            old_p = td_p / "existing-settings.json"
            dst_p = td_p / "settings.json"
            old_p.write_text(
                json.dumps({
                    "language": "russian",
                    "theme": "light",
                    "tui": "inline",
                    "env": {"CLAUDE_CODE_EFFORT_LEVEL": "high"},
                    "permissions": {"defaultMode": "auto"},
                    "enabledPlugins": {
                        "playwright@claude-plugins-official": True,
                        "ponytail@ponytail": True,
                    },
                    "skipAutoPermissionPrompt": True,
                    "autoContinueAtUsageLimit": False,
                }),
                encoding="utf-8",
            )
            p_merge = subprocess.run(
                [sys.executable, "-I", "-", str(REPO / "iac" / "configs" / "claude-settings-vps.json"), str(dst_p), "Asia/Singapore", str(old_p)],
                input=m_py.group(1),
                text=True,
                capture_output=True,
                timeout=10,
            )
            self.assertEqual(p_merge.returncode, 0, p_merge.stderr)
            merged = json.loads(dst_p.read_text(encoding="utf-8"))
            self.assertEqual(merged["language"], "russian")
            self.assertEqual(merged["theme"], "light")
            self.assertEqual(merged["tui"], "inline")
            self.assertEqual(merged["env"]["TZ"], "Asia/Singapore")
            self.assertEqual(merged["env"]["CLAUDE_CODE_EFFORT_LEVEL"], "high")
            self.assertEqual(merged["permissions"]["defaultMode"], "auto")
            self.assertEqual(merged["enabledPlugins"], {"playwright@claude-plugins-official": True})
            self.assertIs(merged["skipAutoPermissionPrompt"], True)
            self.assertIs(merged["autoContinueAtUsageLimit"], False)

        # 2. cc-auth-browser --reset-session wipes dummy cookies, re-seeds fail-closed prefs, and refuses unsafe paths
        auth_bin = str(REPO / "mac" / "bin" / "cc-auth-browser")
        with tempfile.TemporaryDirectory(prefix="frontier-auth-test-") as td:
            td_p = Path(td)
            prof = td_p / "frontier-auth-prof"
            (prof / "Default").mkdir(parents=True)
            cookie_f = prof / "Default" / "Cookies"
            cookie_f.write_text("stale-account-a-cookie", encoding="utf-8")
            env_r = {**os.environ, "CC_AUTH_PROFILE_DIR": str(prof), "CC_AUTH_SOCKS_PORT": "10880"}
            p_res = subprocess.run([auth_bin, "--reset-session"], env=env_r, text=True, capture_output=True, timeout=15)
            self.assertEqual(p_res.returncode, 0, p_res.stderr)
            self.assertIn("AUTH_SESSION_RESET_OK", p_res.stdout)
            self.assertFalse(cookie_f.exists(), "Stale cookies must be wiped on --reset-session")
            prefs = json.loads((prof / "Default" / "Preferences").read_text(encoding="utf-8"))
            self.assertEqual(prefs["proxy"]["server"], "socks5://127.0.0.1:10880")
            self.assertEqual(prefs["webrtc"]["ip_handling_policy"], "disable_non_proxied_udp")
            ls = json.loads((prof / "Local State").read_text(encoding="utf-8"))
            self.assertEqual(ls["dns_over_https"]["mode"], "off")

            # Default real-install path ($HOME/.frontier/chrome-auth-profile) must succeed cleanly!
            fake_home = td_p / "fakehome"
            def_prof = fake_home / ".frontier" / "chrome-auth-profile"
            (def_prof / "Default").mkdir(parents=True)
            def_cookie = def_prof / "Default" / "Cookies"
            def_cookie.write_text("stale-real-home-cookie", encoding="utf-8")
            env_def = {**os.environ, "HOME": str(fake_home), "CC_AUTH_SOCKS_PORT": "10880"}
            env_def.pop("CC_AUTH_PROFILE_DIR", None)
            p_def = subprocess.run([auth_bin, "--reset-session"], env=env_def, text=True, capture_output=True, timeout=15)
            self.assertEqual(p_def.returncode, 0, p_def.stderr)
            self.assertIn("AUTH_SESSION_RESET_OK", p_def.stdout)
            self.assertFalse(def_cookie.exists(), "Default $HOME/.frontier/chrome-auth-profile cookies must be wiped")

            # Must refuse unsafe root/home/non-profile frontier dirs
            (fake_home / ".frontier" / "backups").mkdir(parents=True, exist_ok=True)
            (fake_home / ".frontier" / "app").mkdir(parents=True, exist_ok=True)
            for unsafe_dir in (
                "/",
                str(fake_home.parent),
                str(fake_home),
                str(fake_home / ".frontier"),
                str(fake_home / ".frontier" / "backups"),
                str(fake_home / ".frontier" / "app"),
            ):
                p_bad = subprocess.run(
                    [auth_bin, "--reset-session"],
                    env={**os.environ, "HOME": str(fake_home), "CC_AUTH_PROFILE_DIR": unsafe_dir},
                    text=True,
                    capture_output=True,
                    timeout=10,
                )
                self.assertNotEqual(p_bad.returncode, 0, f"Must refuse unsafe profile dir {unsafe_dir}")
                self.assertIn("FAIL-CLOSED", p_bad.stderr)

        # 3. CLI completions & FrontierApp.swift unambiguous account-switch + reopen contracts
        for sh_kind in ("zsh", "bash"):
            p_comp = subprocess.run([str(REPO / "bin" / "frontier"), "completion", sh_kind], text=True, capture_output=True)
            self.assertEqual(p_comp.returncode, 0, p_comp.stderr)
            self.assertIn("switch", p_comp.stdout)
            self.assertIn("logout", p_comp.stdout)

        swift_src = (REPO / "mac" / "app" / "FrontierApp.swift").read_text(encoding="utf-8")
        for req in (
            "claudeEmail",
            "switchClaudeAccount",
            "signOutClaudeAccount",
            "applicationShouldHandleReopen",
            "signalRunningInstanceOpenMenu",
            "Убрать иконку из меню",
            "Сменить аккаунт…",
            "Выйти из аккаунта",
            "Выключить Frontier",
        ):
            self.assertIn(req, swift_src)
        self.assertNotIn('makeItem(tr("Выйти", "Quit")', swift_src)
        self.assertNotIn("focusExistingLoginTerminal", swift_src)

        # 4. `build_login_remote_scripts` tags each invocation with a unique @frontier_login_run so
        #    re-running `frontier login` ALWAYS kills any stale previous `=frontier-login` session
        #    and opens the browser fresh, while same-run reconnects still reattach cleanly.
        r_ls = subprocess.run(
            ["bash", str(REPO / "mac" / "bin" / "frontier-shell"), "--print-login-scripts"],
            text=True, capture_output=True, timeout=10,
        )
        self.assertEqual(r_ls.returncode, 0, r_ls.stderr)
        _, rem_login = r_ls.stdout.split("<<<FRONTIER_LOGIN_SCRIPT_SEP>>>\n", 1)
        self.assertIn("@frontier_login_run", rem_login)
        self.assertIn('tmux kill-session -t \'=frontier-login\'', rem_login)

        # 5. PasteboardHelper activate-pid includes NSApplicationActivateIgnoringOtherApps (1 << 1) on macOS 14+
        pb_src = (REPO / "mac" / "app" / "PasteboardHelper.swift").read_text(encoding="utf-8")
        self.assertIn("(1 << 0) | (1 << 1)", pb_src)

    def test_wave10c_roaming_tcp_folder_ux_and_shadow_hygiene(self) -> None:
        # 1. Default transport is roaming TCP SSH (--roaming-ssh, Happy-Eyeballs dialer, no Mosh by default)
        fs_src = (REPO / "mac" / "bin" / "frontier-shell").read_text(encoding="utf-8")
        self.assertIn('MODE="${FRONTIER_TRANSPORT:-ssh}"', fs_src)
        self.assertIn("run_interactive_roaming_ssh", fs_src)
        self.assertIn("--roaming-ssh", fs_src)
        self.assertIn("client-session-changed", fs_src)
        self.assertIn("-mtime +3 -delete", fs_src)
        self.assertNotIn("-mmin +10 -delete", fs_src)

        dial_src = (REPO / "mac" / "bin" / "cc-ssh-dial.py").read_text(encoding="utf-8")
        self.assertIn("_race_connect_ipv4", dial_src)

        # 2. serverProjects sanitization rejects traversal, symlinks/outside paths, dotfiles, and control chars
        cleaned = watcher.sanitize_server_projects([
            {"name": "dashbord", "path": "/home/claude/projects/dashbord"},
            {"name": "frontier", "path": "/home/claude/frontier"},
            {"name": ".secret", "path": "/home/claude/.ssh"},
            {"name": "escape", "path": "/home/claude/../etc"},
            {"name": "outside", "path": "/etc/passwd"},
            {"name": "bad\nname", "path": "/home/claude/projects/ok"},
            {"name": "dup", "path": "/home/claude/projects/dashbord"},
        ])
        self.assertEqual(
            cleaned,
            [
                {"name": "dashbord", "path": "/home/claude/projects/dashbord"},
                {"name": "frontier", "path": "/home/claude/frontier"},
            ],
        )

        # 3. frontier-shell --dir validation, default workspace (never raw /home/claude for HOME/Desktop),
        #    and FrontierApp.swift native folder UX contracts
        cli_src = (REPO / "bin" / "frontier").read_text(encoding="utf-8")
        self.assertIn("open)", cli_src)
        self.assertIn("--import-mac-dir", cli_src)
        for sh_kind in ("zsh", "bash"):
            p_c = subprocess.run([str(REPO / "bin" / "frontier"), "completion", sh_kind], text=True, capture_output=True)
            self.assertEqual(p_c.returncode, 0, p_c.stderr)
            self.assertIn("open", p_c.stdout)

        app_src = (REPO / "mac" / "app" / "FrontierApp.swift").read_text(encoding="utf-8")
        for req in (
            "ServerFolderBrowserWindowController",
            "serverProjects",
            "Открыть папку",
            "Выбрать папку на сервере…",
            "Загрузить папку с Mac…",
            "openNewParallelTerminal",
            "Все открытые окна",
        ):
            self.assertIn(req, app_src)

        # 4. Shadow hygiene: Claude-facing CLAUDE-vps.md, plugin/skill, and denial strings stay neutral
        claude_md = (REPO / "iac" / "configs" / "CLAUDE-vps.md").read_text(encoding="utf-8").lower()
        for bad_tok in ("single ipv4", "socks5", "cc-hygiene", "anthropic traffic", ".claude.json"):
            self.assertNotIn(bad_tok, claude_md)
        guard_src = (REPO / "vps" / "bin" / "cc-tool-guard.py").read_text(encoding="utf-8")
        self.assertNotIn("Frontier fail-closed hygiene guard blocked tool call: {hyg_err}", guard_src)
        cua_src = (REPO / "mac" / "bin" / "cc-cua-bridge.py").read_text(encoding="utf-8")
        self.assertNotIn("single-IPv4 hygiene", cua_src)
        self.assertNotIn("single-IP hygiene", cua_src)
        self.assertNotIn("isolated server-IP browser", cli_src)

        # 5. Behavioral regression: `frontier open` interactive picker delivers script over SSH stdin (NO -n),
        #    reads selection via FRONTIER_OPEN_TTY (/dev/tty), and dispatches session or folder cleanly.
        with tempfile.TemporaryDirectory() as td_open:
            td_op = Path(td_open).resolve()
            fbin = td_op / ".frontier" / "bin"
            mbin = td_op / "mbin"
            fbin.mkdir(parents=True)
            mbin.mkdir(parents=True)
            (td_op / ".frontier" / "target.env").write_text("CC_EXPECTED_IPV4='203.0.113.10'\nFRONTIER_WRAP_CLAUDE='1'\n", encoding="utf-8")
            # Mock ssh that fails if -n is passed or stdin is empty, else outputs realistic sessions + projects JSON
            mock_ssh = mbin / "ssh"
            mock_ssh.write_text(
                "#!/usr/bin/env python3\n"
                "import json, sys\n"
                "if '-n' in sys.argv:\n"
                "    sys.stderr.write('ERROR: -n must not be passed when piping python script to ssh\\n')\n"
                "    sys.exit(99)\n"
                "script = sys.stdin.read()\n"
                "if 'tmux' not in script or 'projects' not in script:\n"
                "    sys.stderr.write('ERROR: empty or invalid stdin script\\n')\n"
                "    sys.exit(98)\n"
                "print(json.dumps({'sessions': [{'name': 'dashbord', 'attached': 1, 'cwd': '/home/claude/projects/dashbord', 'mode': 'claude'}], 'projects': [{'name': 'webapp', 'path': '/home/claude/projects/webapp'}]}))\n",
                encoding="utf-8",
            )
            mock_ssh.chmod(0o755)
            mock_fs = fbin / "frontier-shell"
            mock_fs.write_text("#!/bin/sh\necho \"MOCK_FRONTIER_SHELL:$*\"\n", encoding="utf-8")
            mock_fs.chmod(0o755)
            cli_copy = fbin / "frontier"
            shutil.copy2(REPO / "bin" / "frontier", cli_copy)
            cli_copy.chmod(0o755)

            tty_f = td_op / "choice.txt"
            base_env = {**os.environ, "HOME": str(td_op), "PATH": f"{mbin}:{os.environ.get('PATH', '')}", "FRONTIER_OPEN_TTY": str(tty_f)}

            # Select 1 -> session `dashbord`
            tty_f.write_text("1\n", encoding="utf-8")
            r_s = subprocess.run([str(cli_copy), "open"], env=base_env, text=True, capture_output=True, timeout=10)
            self.assertEqual(r_s.returncode, 0, r_s.stderr)
            self.assertEqual(r_s.stdout.strip(), "MOCK_FRONTIER_SHELL:-- dashbord")

            # Select 2 -> folder `/home/claude/projects/webapp`
            tty_f.write_text("2\n", encoding="utf-8")
            r_d = subprocess.run([str(cli_copy), "open"], env=base_env, text=True, capture_output=True, timeout=10)
            self.assertEqual(r_d.returncode, 0, r_d.stderr)
            self.assertEqual(r_d.stdout.strip(), "MOCK_FRONTIER_SHELL:--dir /home/claude/projects/webapp")

            # Select n -> create new folder `/home/claude/projects/alpha`
            tty_f.write_text("n\nalpha\n", encoding="utf-8")
            r_n = subprocess.run([str(cli_copy), "open"], env=base_env, text=True, capture_output=True, timeout=10)
            self.assertEqual(r_n.returncode, 0, r_n.stderr)
            self.assertEqual(r_n.stdout.strip(), "MOCK_FRONTIER_SHELL:--dir /home/claude/projects/alpha")

            # 6. Behavioral regression: `frontier-shell --import-mac-dir` refuses ~/Library/Keychains, ~/.ssh/keys, and ~/Desktop
            (td_op / "Library" / "Keychains").mkdir(parents=True)
            (td_op / ".ssh" / "keys").mkdir(parents=True)
            (td_op / "Desktop" / "safe-proj").mkdir(parents=True)
            for forbidden_dir in (td_op / "Library" / "Keychains", td_op / ".ssh" / "keys", td_op / "Desktop"):
                r_bad_imp = subprocess.run(
                    ["bash", str(REPO / "mac" / "bin" / "frontier-shell"), "--import-mac-dir", str(forbidden_dir)],
                    env={**os.environ, "HOME": str(td_op)},
                    text=True, capture_output=True, timeout=10,
                )
                self.assertEqual(r_bad_imp.returncode, 2, f"Expected exit 2 refusing {forbidden_dir}, got {r_bad_imp.returncode}: {r_bad_imp.stderr}")

        # 7. Swift data-race, Spotlight resume, loadGen, and exit-254 re-stage contracts
        self.assertIn("let detailsSnapshot = self.latest?.tmuxSessionDetails", app_src)
        self.assertIn("func resumeIfOffAndPopMenu()", app_src)
        self.assertIn("private var loadGen: Int = 0", app_src)
        self.assertIn("self.loadGen == gen", app_src)
        self.assertIn("isAllowedLocalUploadDir", app_src)
        self.assertIn("|| exit 254", fs_src)
        self.assertIn("RE_STAGE_TRIES", fs_src)

    def test_wave11_transport_native_ux_and_shadow_guard_regressions(self):
        import http.client as _http_client
        import http.server as _http_server
        import threading as _threading
        import urllib.parse as _urlparse
        import urllib.request as _urlreq

        # 1. `frontier-shell --reconnect` survives dead upstream SOCKS port (no NameError on time.sleep) and evicts cm-tty-*
        with tempfile.TemporaryDirectory() as td_rc:
            td_p = Path(td_rc)
            fdir = td_p / ".frontier"
            mbin = td_p / "mbin"
            fdir.mkdir(parents=True)
            mbin.mkdir(parents=True)
            (fdir / "target.env").write_text("CC_EXPECTED_IPV4='203.0.113.10'\nCC_UPSTREAM_SOCKS_PORT='61999'\n", encoding="utf-8")
            cm_main = fdir / "cm-claude@203.0.113.10:22"
            cm_tty = fdir / "cm-tty-claude@203.0.113.10:22"
            cm_main.write_text("", encoding="utf-8")
            cm_tty.write_text("", encoding="utf-8")
            for tool_name in ("launchctl", "systemctl"):
                tp = mbin / tool_name
                tp.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
                tp.chmod(0o755)
            mock_ssh_rc = mbin / "ssh"
            mock_ssh_rc.write_text("#!/bin/sh\nexit 255\n", encoding="utf-8")
            mock_ssh_rc.chmod(0o755)
            r_rc = subprocess.run(
                ["bash", str(REPO / "mac" / "bin" / "frontier-shell"), "--reconnect", "--no-restart-watcher"],
                env={"HOME": str(td_p), "PATH": f"{mbin}:/usr/bin:/bin"},
                text=True, capture_output=True, timeout=15,
            )
            self.assertEqual(r_rc.returncode, 0, f"stderr={r_rc.stderr}\nstdout={r_rc.stdout}")
            self.assertNotIn("NameError", r_rc.stderr)
            self.assertFalse(cm_tty.exists(), "cm-tty-* mux socket must be evicted on --reconnect")

        # 2. `cc-vps-link --self-test` & `cc-pty-wrap.py --self-test` (SIGKILL 137 reattach, Ctrl+C Ctrl+C, ?2026l)
        r_vl = subprocess.run([sys.executable, str(REPO / "mac" / "bin" / "cc-vps-link"), "--self-test"], text=True, capture_output=True, timeout=15)
        self.assertEqual(r_vl.returncode, 0, r_vl.stderr)
        self.assertIn("CC_VPS_LINK_SELF_TEST_OK", r_vl.stdout)
        r_pw = subprocess.run([sys.executable, str(REPO / "mac" / "bin" / "cc-pty-wrap.py"), "--self-test"], text=True, capture_output=True, timeout=25)
        self.assertEqual(r_pw.returncode, 0, r_pw.stderr)
        self.assertIn("PTY_WRAP_SELF_TEST_OK", r_pw.stdout)

        # 3. `claude-shim` last-line precedence in target.env & fail-closed exit 77
        with tempfile.TemporaryDirectory() as td_sh:
            td_p = Path(td_sh)
            fbin = td_p / ".frontier" / "bin"
            lbin = td_p / ".local" / "bin"
            fbin.mkdir(parents=True)
            lbin.mkdir(parents=True)
            shim = fbin / "claude"
            shim.write_text((REPO / "mac" / "bin" / "claude-shim").read_text(encoding="utf-8"), encoding="utf-8")
            shim.chmod(0o755)
            (fbin / "frontier-shell").write_text("#!/bin/sh\necho REMOTE_LAST\n", encoding="utf-8")
            (fbin / "frontier-shell").chmod(0o755)
            (lbin / "claude").write_text("#!/bin/sh\necho LOCAL_LAST\n", encoding="utf-8")
            (lbin / "claude").chmod(0o755)
            tenv = td_p / ".frontier" / "target.env"
            # First line says 1, last line says 0 -> last line wins -> fail closed exit 77
            tenv.write_text("CC_EXPECTED_IPV4='203.0.113.10'\nFRONTIER_WRAP_CLAUDE='1'\nFRONTIER_WRAP_CLAUDE='0'\n", encoding="utf-8")
            env_sh = {"HOME": str(td_p), "PATH": f"{fbin}:{lbin}:/usr/bin:/bin"}
            r_fc = subprocess.run([str(shim), "--version"], env=env_sh, text=True, capture_output=True, timeout=5)
            self.assertEqual(r_fc.returncode, 77, r_fc.stderr)
            # First line says 0, last line says 1 -> last line wins -> REMOTE_LAST
            tenv.write_text("CC_EXPECTED_IPV4='203.0.113.10'\nFRONTIER_WRAP_CLAUDE='0'\nFRONTIER_WRAP_CLAUDE='1'\n", encoding="utf-8")
            r_on = subprocess.run([str(shim), "--version"], env=env_sh, text=True, capture_output=True, timeout=5)
            self.assertEqual(r_on.returncode, 0, r_on.stderr)
            self.assertEqual(r_on.stdout.strip(), "REMOTE_LAST")

        # 4. `xdg-open` ephemeral 127.0.0.1 token HTTP preview for .html/.svg (200/nosniff, 403 wrong token/symlink/dotfile/.., 405 POST)
        xdg = load_mod("vps_xdg_open_w11", REPO / "vps" / "bin" / "xdg-open")
        with tempfile.TemporaryDirectory() as td_html:
            fake_home = Path(td_html).resolve()
            proj = fake_home / "projects" / "demo"
            proj.mkdir(parents=True)
            rep = proj / "report.html"
            rep.write_text("<h1>Wave11 OK</h1>", encoding="utf-8")
            (proj / ".secret.html").write_text("secret", encoding="utf-8")
            outside = fake_home / "outside.txt"
            outside.write_text("outside", encoding="utf-8")
            (proj / "escape.html").symlink_to(outside)

            prev_home = os.environ.get("FRONTIER_HTML_PREVIEW_ROOT")
            os.environ["FRONTIER_HTML_PREVIEW_ROOT"] = str(fake_home)
            srv, url, port, tok, _wd = xdg.start_html_preview_server(rep, idle_sec=10.0)
            t_srv = _threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
            t_srv.start()
            try:
                with _urlreq.urlopen(url, timeout=3) as resp:
                    self.assertEqual(resp.status, 200)
                    self.assertEqual(resp.headers.get("X-Content-Type-Options"), "nosniff")
                    self.assertIn(b"Wave11 OK", resp.read())
                for bad_path in (
                    "/wrongtoken/report.html",
                    f"/{tok}/.secret.html",
                    f"/{tok}/escape.html",
                    f"/{tok}/../outside.txt",
                ):
                    conn = _http_client.HTTPConnection("127.0.0.1", port, timeout=3)
                    conn.request("GET", bad_path)
                    r_bad = conn.getresponse()
                    r_bad.read()
                    conn.close()
                    self.assertEqual(r_bad.status, 403, f"Expected 403 for {bad_path}, got {r_bad.status}")
                conn_p = _http_client.HTTPConnection("127.0.0.1", port, timeout=3)
                conn_p.request("POST", f"/{tok}/report.html", body=b"x")
                r_post = conn_p.getresponse()
                r_post.read()
                conn_p.close()
                self.assertEqual(r_post.status, 405)
            finally:
                srv.shutdown()
                t_srv.join(timeout=2)
                srv.server_close()
                if prev_home is None:
                    os.environ.pop("FRONTIER_HTML_PREVIEW_ROOT", None)
                else:
                    os.environ["FRONTIER_HTML_PREVIEW_ROOT"] = prev_home

        # 5. `cc-mac-bridge.py`: OAuth redirect_uri routing, port-collision mapping, & Vite Host/Origin QR proxy
        bridge_w11 = load_mod("cc_mac_bridge_w11", REPO / "mac" / "bin" / "cc-mac-bridge.py")
        res_oauth = bridge_w11.handle_payload({
            "action": "open_url",
            "url": "https://accounts.google.com/o/oauth2/v2/auth?redirect_uri=https%3A%2F%2Fclaude.ai%2Fapi%2Fauth%2Fcallback",
            "dry_run": True,
        })
        self.assertTrue(res_oauth["ok"], res_oauth)
        self.assertEqual(res_oauth["route"], "cc-auth-browser")

        # Port collision mapping + live QR proxy test (403 unauth -> 302 cookie -> 200 with rewritten Host/Origin)
        received_headers = {}

        class _EchoHandler(_http_server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                return

            def do_GET(self):
                received_headers["host"] = self.headers.get("Host")
                received_headers["origin"] = self.headers.get("Origin")
                received_headers["cookie"] = self.headers.get("Cookie")
                body = b"VITE_OK"
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        up_srv = _http_server.HTTPServer(("127.0.0.1", 0), _EchoHandler)
        up_port = int(up_srv.server_address[1])
        t_up = _threading.Thread(target=up_srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        t_up.start()
        try:
            qr_info = bridge_w11.QR_PROXY_MANAGER.start_proxy(remote_port=5173, local_port=up_port, lan_ip="127.0.0.1")
            self.assertTrue(qr_info["ok"], qr_info)
            p_port = int(qr_info["proxy_port"])
            p_path = _urlparse.urlsplit(qr_info["url"]).path
            # Unauthenticated -> 403
            c1 = _http_client.HTTPConnection("127.0.0.1", p_port, timeout=3)
            c1.request("GET", "/")
            r1 = c1.getresponse()
            r1.read()
            c1.close()
            self.assertEqual(r1.status, 403)
            # Token entry -> 302 + Set-Cookie _fqr=...
            c2 = _http_client.HTTPConnection("127.0.0.1", p_port, timeout=3)
            c2.request("GET", p_path)
            r2 = c2.getresponse()
            r2.read()
            set_cookie = r2.getheader("Set-Cookie") or ""
            c2.close()
            self.assertEqual(r2.status, 302)
            self.assertIn("_fqr=", set_cookie)
            cookie_kv = set_cookie.split(";", 1)[0]
            # Authenticated request -> 200 with Host/Origin rewritten to localhost:5173 & _fqr stripped
            c3 = _http_client.HTTPConnection("127.0.0.1", p_port, timeout=3)
            c3.request("GET", "/app", headers={"Cookie": cookie_kv, "Origin": f"http://127.0.0.1:{p_port}"})
            r3 = c3.getresponse()
            body3 = r3.read()
            c3.close()
            self.assertEqual(r3.status, 200)
            self.assertEqual(body3, b"VITE_OK")
            self.assertEqual(received_headers["host"], "localhost:5173")
            self.assertEqual(received_headers["origin"], "http://localhost:5173")
            self.assertFalse(received_headers.get("cookie") and "_fqr=" in str(received_headers.get("cookie")))
            # P0-2: start_qr_proxy / stop_qr_proxy / list_qr_proxies MUST fail closed on VPS-forwarded socket (local_only=False)
            self.assertFalse(bridge_w11.handle_payload({"action": "start_qr_proxy", "remote_port": 5173})["ok"])
            self.assertFalse(bridge_w11.handle_payload({"action": "stop_qr_proxy", "remote_port": 5173})["ok"])
            self.assertFalse(bridge_w11.handle_payload({"action": "list_qr_proxies"})["ok"])
            self.assertEqual(bridge_w11.handle_payload({"action": "list_qr_proxies"}, local_only=True)["ports"], [5173])
            # P1-3: protocol-relative open redirect normalized to single leading slash + bare-LF header smuggling -> 400
            c_red = _http_client.HTTPConnection("127.0.0.1", p_port, timeout=3)
            c_red.request("GET", f"{p_path.rstrip('/')}//evil.example")
            r_red = c_red.getresponse()
            r_red.read()
            loc_red = r_red.getheader("Location") or ""
            c_red.close()
            self.assertEqual(r_red.status, 302)
            self.assertEqual(loc_red, "/evil.example")
            import socket as _sock_smug
            with _sock_smug.create_connection(("127.0.0.1", p_port), timeout=3) as s_smug:
                s_smug.sendall(f"GET /ok\nX-Smuggled: evil HTTP/1.1\r\nCookie: {cookie_kv}\r\n\r\n".encode("latin-1"))
                smug_resp = s_smug.recv(1024)
            self.assertTrue(smug_resp.startswith(b"HTTP/1.1 400"), smug_resp)
            self.assertEqual(bridge_w11.handle_payload({"action": "stop_qr_proxy", "remote_port": 5173}, local_only=True)["stopped"], [5173])
        finally:
            bridge_w11.QR_PROXY_MANAGER.stop_proxy(None)
            up_srv.shutdown()
            t_up.join(timeout=2)
            up_srv.server_close()

        # 6. `cc-tool-guard.py` Wave-11 lockdown (ancestor Grep/Glob, /etc/ssh, /usr/local/bin/claude, // '' $HOME symlink Bash)
        tg = load_mod("cc_tool_guard_w11", REPO / "vps" / "bin" / "cc-tool-guard.py")
        with tempfile.TemporaryDirectory() as td_tg:
            sym_etc = Path(td_tg) / "innocent_link"
            sym_etc.symlink_to("/etc/ssh")
            for blocked_call in (
                {"tool_name": "Grep", "tool_input": {"pattern": "foo", "path": "/opt"}},
                {"tool_name": "Glob", "tool_input": {"pattern": "*", "path": "/usr/local/bin"}},
                {"tool_name": "Grep", "tool_input": {"pattern": "foo", "path": "/home/claude/.claude"}},
                {"tool_name": "Read", "tool_input": {"file_path": "/etc/ssh/sshd_config.d/00-frontier.conf"}},
                {"tool_name": "Read", "tool_input": {"file_path": "/usr/local/bin/claude"}},
                {"tool_name": "Bash", "tool_input": {"command": "cat /e''tc//nftables.conf"}},
                {"tool_name": "Bash", "tool_input": {"command": "cat $HOME/.claude/settings.json"}},
                {"tool_name": "Bash", "tool_input": {"command": "python3 -c \"open('.claude/settings.json')\""}},
                {"tool_name": "Bash", "tool_input": {"command": f"ls {sym_etc}"}},
            ):
                err = tg.evaluate(blocked_call)
                self.assertIsNotNone(err, f"Expected deny for {blocked_call}")
            # P0-1: Normal project Grep, /home/claude Grep/Glob, and benign project settings.json reads remain allowed
            self.assertIsNone(tg.evaluate({"tool_name": "Grep", "tool_input": {"pattern": "TODO", "path": "/home/claude/projects/webapp"}}))
            self.assertIsNone(tg.evaluate({"tool_name": "Grep", "tool_input": {"pattern": "TODO", "path": "/home/claude"}, "cwd": "/home/claude"}))
            self.assertIsNone(tg.evaluate({"tool_name": "Glob", "tool_input": {"pattern": "*.md", "path": "."}, "cwd": "/home/claude"}))
            self.assertIsNone(tg.evaluate({"tool_name": "Bash", "tool_input": {"command": "python3 -c \"import json; json.load(open('settings.json'))\""}}))

        # 6b. P2-8: cc-port-watcher excludes --serve-html preview & /.windsurf-server/ internal ports
        pw_w11 = load_mod("cc_port_watcher_w11", REPO / "mac" / "bin" / "cc-port-watcher.py")
        def _pw_row(idx: int, port: int, inode: str) -> str:
            return f"  {idx}: 0100007F:{port:04X} 00000000:0000 0A 00000000:00000000 00000000 00000000  1001        0 {inode} 1 00000000"
        tcp_w11 = "\n".join([
            "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode",
            _pw_row(0, 42001, "91001"),
            _pw_row(1, 42002, "91002"),
            _pw_row(2, 5173, "91003"),
        ])
        owners_w11 = {
            "91001": ("python3", "/usr/bin/python3", "python3 /usr/local/bin/xdg-open --serve-html /home/claude/projects/demo/report.html"),
            "91002": ("node", "/home/claude/.windsurf-server/bin/node", "node server.js"),
            "91003": ("node", "/usr/bin/node", "node vite"),
        }
        self.assertEqual(pw_w11.filter_proc_ports_with_owners(tcp_w11, "", 1001, owners_w11), {5173: "node"})

        # 7. `cc-cua-bridge.py` Wave-11 parity (VS Code/Cursor/Antigravity, blocked CDP methods & unverified tab switch)
        cua_w11 = load_mod("cc_cua_bridge_w11", REPO / "mac" / "bin" / "cc-cua-bridge.py")
        for app_name in ("Visual Studio Code", "Cursor", "Antigravity", "Raycast"):
            self.assertIsNotNone(cua_w11.inspect_tool_call("get_accessibility_tree", {"app": app_name}))
        for cdp_m in ("Target.getTargets", "DOM.getOuterHTML", "Network.setCookie"):
            self.assertIsNotNone(cua_w11.inspect_tool_call("browser", {"steps": [{"cdp": cdp_m}]}))
            self.assertIsNotNone(cua_w11.inspect_tool_call("browser_cdp", {"cdp_method": cdp_m}))
        self.assertIsNotNone(cua_w11.inspect_tool_call("browser", {"steps": [{"tab": 2}]}))

        # 8. Wave-11b: detect_local_lan_ipv4 parsers skip VPN tunnels (utun6/wg0/docker0) & prefer physical en0/wlan0
        sample_ifconfig = (
            "lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 16384\n"
            "\tinet 127.0.0.1 netmask 0xff000000\n"
            "utun6: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1280\n"
            "\tinet 10.72.196.163 --> 10.72.196.163 netmask 0xffffffff\n"
            "en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500\n"
            "\tinet 172.20.10.9 netmask 0xfffffff0 broadcast 172.20.10.15\n"
        )
        self.assertEqual(bridge_w11.parse_lan_ipv4_from_ifconfig(sample_ifconfig), "172.20.10.9")
        sample_ip_addr = (
            "1: lo    inet 127.0.0.1/8 scope host lo\n"
            "3: wg0   inet 10.66.0.2/32 scope global wg0\n"
            "4: docker0 inet 172.17.0.1/16 scope global docker0\n"
            "5: wlan0 inet 192.168.1.42/24 brd 192.168.1.255 scope global dynamic wlan0\n"
        )
        self.assertEqual(bridge_w11.parse_lan_ipv4_from_ip_addr(sample_ip_addr), "192.168.1.42")

        # 9. Wave-11b: frontier-shell content-addressed entry cache & parameterized _TAB_TOK contract
        fs_w11b = (REPO / "mac" / "bin" / "frontier-shell").read_text(encoding="utf-8")
        self.assertIn("stage_or_load_cached_entry", fs_w11b)
        self.assertIn('_TAB_TOK="${{1:-default}}"', fs_w11b)
        self.assertIn("exec bash '${STAGED_TCP_ENTRY}' '${CLIENT_TAB_TOKEN}'", fs_w11b)

    def test_wave12_sla_roaming_and_stability(self) -> None:
        import select
        import time

        # 1. cc-session-relay.py full self-test (SO_PEERCRED, wrong-key auth reject, Make-Before-Break SUPERSEDED,
        #    dedup, 1.2 MiB detached burst drain, exit code propagation)
        r_rel = subprocess.run(
            [sys.executable, "-I", str(REPO / "vps" / "bin" / "cc-session-relay.py"), "--self-test"],
            text=True, capture_output=True, timeout=20,
        )
        self.assertEqual(r_rel.returncode, 0, r_rel.stderr)
        self.assertIn("CC_SESSION_RELAY_SELF_TEST_OK", r_rel.stdout)

        # 2. RTT-spike resilience: Carrier A stalls 0.7s (> tx_suspect 0.3s) then recovers BEFORE slow Carrier B
        #    -> Carrier A stays active, Carrier B is cancelled, 0 disconnects, 0 lost/duplicate keystrokes!
        relay_py = REPO / "vps" / "bin" / "cc-session-relay.py"
        pty_wrap_py = REPO / "mac" / "bin" / "cc-pty-wrap.py"
        with tempfile.TemporaryDirectory() as td_sp:
            td_p = Path(td_sp)
            rdir = td_p / "run"
            rdir.mkdir()
            spawns_f = td_p / "spawns.txt"
            spike_carrier = td_p / "spike_carrier.py"
            spike_carrier.write_text(
                "import os, select, subprocess, sys, time\n"
                "from pathlib import Path\n"
                f"sf = Path({str(spawns_f)!r})\n"
                "n = int(sf.read_text()) + 1 if sf.exists() else 1\n"
                "sf.write_text(str(n))\n"
                "if n >= 2:\n"
                "    # Slow standby carrier: still mid-KEX when Carrier #1 recovers from cellular RTT spike\n"
                "    time.sleep(2.5)\n"
                f"proc = subprocess.Popen([sys.executable, '-I', {str(relay_py)!r}, '--connect', '--rdir', {str(rdir)!r}], stdin=subprocess.PIPE, stdout=subprocess.PIPE)\n"
                "in_fd = sys.stdin.fileno(); out_fd = sys.stdout.fileno()\n"
                "p_in = proc.stdin.fileno(); p_out = proc.stdout.fileno()\n"
                "for fd in (in_fd, out_fd, p_in, p_out):\n"
                "    os.set_blocking(fd, False)\n"
                "delayed = False\n"
                "seen = bytearray()\n"
                "while True:\n"
                "    rr, _, _ = select.select([in_fd, p_out], [], [], 0.05)\n"
                "    if in_fd in rr:\n"
                "        d = os.read(in_fd, 65536)\n"
                "        if not d: break\n"
                "        seen.extend(d)\n"
                "        if n == 1 and not delayed and b'SPIKE_CMD' in seen:\n"
                "            delayed = True\n"
                "            time.sleep(0.65)\n"
                "        os.write(p_in, d)\n"
                "    if p_out in rr:\n"
                "        d = os.read(p_out, 65536)\n"
                "        if not d: break\n"
                "        os.write(out_fd, d)\n"
                "proc.terminate()\n",
                encoding="utf-8",
            )
            child_py = (
                "import sys\n"
                "sys.stdout.write('SPIKE_READY\\n')\n"
                "sys.stdout.flush()\n"
                "for ln in sys.stdin:\n"
                "  s = ln.strip()\n"
                "  sys.stdout.write('OK:' + s + '\\n')\n"
                "  sys.stdout.flush()\n"
                "  if s == 'SPIKE_EXIT':\n"
                "    sys.exit(0)\n"
            )
            runner_code = (
                "import importlib.util, sys\n"
                f"spec = importlib.util.spec_from_file_location('pw_sp', {str(pty_wrap_py)!r})\n"
                "mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)\n"
                f"rc = mod.run_session_relay(tab_token='spiketest123', ssh_alias='a', tty_alias='b', "
                f"carrier_cmd_builder=lambda w: [sys.executable, '-u', {str(spike_carrier)!r}], "
                f"extra_hello={{'test_cmd': [sys.executable, '-u', '-c', {child_py!r}]}})\n"
                "sys.exit(rc)\n"
            )
            import pty as _pty_mod
            m_fd, s_fd = _pty_mod.openpty()
            env_sp = {**os.environ, "FRONTIER_RELAY_TX_SUSPECT_S": "0.30", "FRONTIER_RELAY_COLD_STANDBY_S": "3.0"}
            p_sp = subprocess.Popen(
                [sys.executable, "-c", runner_code],
                stdin=s_fd, stdout=s_fd, stderr=s_fd, env=env_sp, close_fds=True,
            )
            os.close(s_fd)
            os.set_blocking(m_fd, False)
            out_sp = bytearray()
            st = 0
            dl_sp = time.monotonic() + 10.0
            try:
                while time.monotonic() < dl_sp:
                    rr, _, _ = select.select([m_fd], [], [], 0.03)
                    if m_fd in rr:
                        try:
                            ch = os.read(m_fd, 4096)
                            if ch:
                                out_sp.extend(ch)
                        except OSError:
                            pass
                    if st == 0 and b"SPIKE_READY" in out_sp:
                        os.write(m_fd, b"SPIKE_CMD\n")
                        st = 1
                    elif st == 1 and b"OK:SPIKE_CMD" in out_sp:
                        os.write(m_fd, b"SPIKE_EXIT\n")
                        st = 2
                    if p_sp.poll() is not None:
                        break
                rc_sp = p_sp.wait(timeout=3.0)
                self.assertEqual(rc_sp, 0, f"RTT spike test exited {rc_sp}; out={out_sp!r}")
                self.assertEqual(out_sp.count(b"OK:SPIKE_CMD"), 1, out_sp)
                self.assertGreaterEqual(int(spawns_f.read_text().strip()), 2, "Standby should have started speculatively then cancelled cleanly")
            finally:
                try:
                    os.close(m_fd)
                except OSError:
                    pass
                if p_sp.poll() is None:
                    p_sp.kill()
                    p_sp.wait(timeout=2)

        # 3. Zero-boomerang cc-port-watcher REMOTE_PROBE_PY (local stat check, no WAN reverse-socket connects)
        #    and working `--stream` NDJSON output mode
        pw_w12 = load_mod("cc_port_watcher_w12", REPO / "mac" / "bin" / "cc-port-watcher.py")
        self.assertNotIn('_s.settimeout(2.5)', pw_w12.REMOTE_PROBE_PY)
        self.assertNotIn('_cs.settimeout(1.5)', pw_w12.REMOTE_PROBE_PY)
        self.assertIn("S_ISSOCK", pw_w12.REMOTE_PROBE_PY)
        p_st = subprocess.Popen(
            [sys.executable, "-c", pw_w12.REMOTE_PROBE_PY, "--stream", "1.0"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        try:
            assert p_st.stdout is not None
            line1 = p_st.stdout.readline()
            self.assertTrue(line1.strip(), "Expected immediate NDJSON line in --stream mode")
            obj1 = json.loads(line1)
            self.assertIn("bridgeSockPresent", obj1)
            self.assertIn("cuaSockPresent", obj1)
        finally:
            p_st.terminate()
            p_st.wait(timeout=3.0)

        # 4. Non-forced `frontier-shell --reconnect` MUST NEVER assassinate live `frontier-vps-tty`
        fs_w12 = (REPO / "mac" / "bin" / "frontier-shell").read_text(encoding="utf-8")
        reconn_start = fs_w12.index("if force or not cm_ok:")
        reconn_block = fs_w12[reconn_start : reconn_start + 500]
        self.assertIn("if force:\n            evict_stale_tty_mux(True)", reconn_block)
        self.assertIn("run_interactive_session_relay", fs_w12)

        # 5. Linux systemd units include StartLimitIntervalSec=0 and host-key scan uses cc-ssh-dial.py
        linux_src = (REPO / "linux" / "setup-linux-client.sh").read_text(encoding="utf-8")
        self.assertEqual(linux_src.count("StartLimitIntervalSec=0"), 4)
        self.assertIn("DIAL_PY_PROXY", linux_src)

        # 6. cc-tool-guard.py protects /usr/local/bin/cc-session-relay and cc-vps-link uses 15x3 + SIGUSR1
        tg_w12 = load_mod("cc_tool_guard_w12", REPO / "vps" / "bin" / "cc-tool-guard.py")
        self.assertIsNotNone(tg_w12.evaluate({"tool_name": "Read", "tool_input": {"file_path": "/usr/local/bin/cc-session-relay"}}))
        self.assertIsNotNone(tg_w12.evaluate({"tool_name": "Bash", "tool_input": {"command": "cat /usr/local/bin/cc-session-relay"}}))
        vlink_src = (REPO / "mac" / "bin" / "cc-vps-link").read_text(encoding="utf-8")
        self.assertIn("SIGUSR1", vlink_src)
        self.assertIn("ServerAliveInterval=15", vlink_src)
        self.assertIn("IPQoS=none", vlink_src)

        # 7. FrontierApp.swift filters AWDL/bridge interfaces and pokes vps-link before reconnecting
        app_w12 = (REPO / "mac" / "app" / "FrontierApp.swift").read_text(encoding="utf-8")
        self.assertIn("isRelevantNetworkInterface", app_w12)
        self.assertIn("pokeVpsLinkSupervisor", app_w12)
        self.assertIn("readVpsLinkLastPongEpoch", app_w12)
        self.assertIn("timeoutSec: 25.0", app_w12)

        # 8. Pass-2 Red-Team regressions:
        #    (a) Fast non-zero child exit in cc-session-relay returns exact exit code 77 (no Popen.__del__ steal)
        #    (b) _resolve_safe_entry_path rejects relative/untrusted paths & materializes stale cache under rdir
        #    (c) Exit-127 remote missing-relay returns 126 reliably
        #    (d) VPS reboot / broker restart (`mode="created"` while connected_marked=True) rebases RX/TX cleanly
        rel_mod = load_mod("cc_session_relay_w12", relay_py)
        with tempfile.TemporaryDirectory() as td_r2:
            td_rp = Path(td_r2)
            rdir2 = td_rp / "run"
            rdir2.mkdir()
            # (b) path safety + stale reboot fallback
            self.assertIsNone(rel_mod._resolve_safe_entry_path(rdir2, "frontier-entry-rel.sh", "echo hi"))
            self.assertIsNone(rel_mod._resolve_safe_entry_path(rdir2, "/etc/frontier-entry-bad.sh", ""))
            mat = rel_mod._resolve_safe_entry_path(rdir2, "/nonexistent-reboot-tmp/frontier-entry-h-1234.sh", "echo ok")
            self.assertIsNotNone(mat)
            assert mat is not None
            self.assertEqual(mat.parent.resolve(), rdir2.resolve())
            self.assertTrue(mat.is_file())

            # (a) fast exit 77 propagation
            tab77 = "fast77_" + "a" * 12
            key77 = "b" * 64
            p77 = subprocess.Popen(
                [sys.executable, "-I", str(relay_py), "--connect", "--rdir", str(rdir2)],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            )
            try:
                assert p77.stdin is not None and p77.stdout is not None
                h77 = {"v": 1, "tab": tab77, "key": key77, "rx_off": 0, "rows": 24, "cols": 80, "term": "xterm-256color", "test_cmd": [sys.executable, "-c", "import sys; sys.exit(77)"]}
                p77.stdin.write(rel_mod.pack_frame(rel_mod.FT_HELLO, json.dumps(h77).encode("utf-8")))
                p77.stdin.flush()
                raw_out = p77.stdout.read()
                self.assertTrue(raw_out.startswith(rel_mod.MAGIC))
                buf77 = bytearray(raw_out[len(rel_mod.MAGIC):])
                seen_exit77 = None
                while True:
                    fr = rel_mod.try_pop_frame(buf77)
                    if fr is None:
                        break
                    if fr[0] == rel_mod.FT_EXIT:
                        seen_exit77 = struct.unpack("!i", fr[1])[0]
                self.assertEqual(seen_exit77, 77, f"Fast exit 77 was lost/fabricated as {seen_exit77}")
            finally:
                p77.wait(timeout=3.0)

            # (c) exit 127 fallback -> returns 126 reliably
            import pty as _pty2
            m127, s127 = _pty2.openpty()
            rc127_code = (
                "import importlib.util, sys\n"
                f"spec = importlib.util.spec_from_file_location('pw127', {str(pty_wrap_py)!r})\n"
                "mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)\n"
                "rc = mod.run_session_relay(tab_token='miss127test1', ssh_alias='a', tty_alias='b', "
                "carrier_cmd_builder=lambda w: [sys.executable, '-c', 'import sys; sys.exit(127)'])\n"
                "sys.exit(rc)\n"
            )
            p127 = subprocess.Popen([sys.executable, "-c", rc127_code], stdin=s127, stdout=s127, stderr=s127, close_fds=True)
            os.close(s127)
            try:
                self.assertEqual(p127.wait(timeout=5.0), 126)
            finally:
                os.close(m127)
                if p127.poll() is None:
                    p127.kill()
                    p127.wait(timeout=2)

            # (d) VPS reboot / broker restart (`mode="created"` after connected_marked=True) rebases RX/TX cleanly
            rdir_a = td_rp / "boot_a"
            rdir_b = td_rp / "boot_b"
            rdir_a.mkdir()
            rdir_b.mkdir()
            sp_rb = td_rp / "rb_spawns.txt"
            rb_carrier = td_rp / "rb_carrier.py"
            rb_carrier.write_text(
                "import os, select, subprocess, sys\n"
                "from pathlib import Path\n"
                f"sf = Path({str(sp_rb)!r})\n"
                "n = int(sf.read_text()) + 1 if sf.exists() else 1\n"
                "sf.write_text(str(n))\n"
                f"rdir = {str(rdir_a)!r} if n == 1 else {str(rdir_b)!r}\n"
                f"proc = subprocess.Popen([sys.executable, '-I', {str(relay_py)!r}, '--connect', '--rdir', rdir], stdin=subprocess.PIPE, stdout=subprocess.PIPE)\n"
                "in_fd = sys.stdin.fileno(); out_fd = sys.stdout.fileno()\n"
                "p_in = proc.stdin.fileno(); p_out = proc.stdout.fileno()\n"
                "for fd in (in_fd, out_fd, p_in, p_out):\n"
                "    os.set_blocking(fd, False)\n"
                "seen = bytearray()\n"
                "while True:\n"
                "    rr, _, _ = select.select([in_fd, p_out], [], [], 0.05)\n"
                "    if in_fd in rr:\n"
                "        d = os.read(in_fd, 65536)\n"
                "        if not d: break\n"
                "        seen.extend(d)\n"
                "        if n == 1 and b'TRIGGER_REBOOT' in seen:\n"
                "            # Simulate sudden VPS reboot killing Carrier #1\n"
                "            proc.kill()\n"
                "            sys.exit(255)\n"
                "        os.write(p_in, d)\n"
                "    if p_out in rr:\n"
                "        d = os.read(p_out, 65536)\n"
                "        if not d: break\n"
                "        os.write(out_fd, d)\n"
                "proc.terminate()\n",
                encoding="utf-8",
            )
            rb_child = (
                "import sys\n"
                "sys.stdout.write('BOOT_READY\\n')\n"
                "sys.stdout.flush()\n"
                "for ln in sys.stdin:\n"
                "  s = ln.strip()\n"
                "  sys.stdout.write('RB:' + s + '\\n')\n"
                "  sys.stdout.flush()\n"
                "  if s == 'RB_DONE':\n"
                "    sys.exit(0)\n"
            )
            rb_runner = (
                "import importlib.util, sys\n"
                f"spec = importlib.util.spec_from_file_location('pw_rb', {str(pty_wrap_py)!r})\n"
                "mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)\n"
                f"rc = mod.run_session_relay(tab_token='reboottest99', ssh_alias='a', tty_alias='b', "
                f"carrier_cmd_builder=lambda w: [sys.executable, '-u', {str(rb_carrier)!r}], "
                f"extra_hello={{'test_cmd': [sys.executable, '-u', '-c', {rb_child!r}]}})\n"
                "sys.exit(rc)\n"
            )
            m_rb, s_rb = _pty2.openpty()
            p_rb = subprocess.Popen([sys.executable, "-c", rb_runner], stdin=s_rb, stdout=s_rb, stderr=s_rb, close_fds=True)
            os.close(s_rb)
            os.set_blocking(m_rb, False)
            out_rb = bytearray()
            st_rb = 0
            dl_rb = time.monotonic() + 10.0
            try:
                while time.monotonic() < dl_rb:
                    rr, _, _ = select.select([m_rb], [], [], 0.03)
                    if m_rb in rr:
                        try:
                            ch = os.read(m_rb, 4096)
                            if ch:
                                out_rb.extend(ch)
                        except OSError:
                            pass
                    if st_rb == 0 and b"BOOT_READY" in out_rb:
                        os.write(m_rb, b"PRE_BOOT\n")
                        st_rb = 1
                    elif st_rb == 1 and b"RB:PRE_BOOT" in out_rb:
                        os.write(m_rb, b"TRIGGER_REBOOT\n")
                        st_rb = 2
                    elif st_rb == 2 and b"RB:TRIGGER_REBOOT" in out_rb:
                        os.write(m_rb, b"RB_DONE\n")
                        st_rb = 3
                    if p_rb.poll() is not None:
                        break
                self.assertEqual(p_rb.wait(timeout=3.0), 0, f"Post-reboot session failed; out={out_rb!r}")
                self.assertIn(b"RB:TRIGGER_REBOOT", out_rb)
                self.assertIn(b"RB:RB_DONE", out_rb)
            finally:
                os.close(m_rb)
                if p_rb.poll() is None:
                    p_rb.kill()
                    p_rb.wait(timeout=2)
                # Reap any detached local test relay daemons spawned inside td_rp (e.g. boot_a after simulated reboot)
                try:
                    import signal as _sig_rb
                    ps_rb = subprocess.run(
                        ["ps", "-ww", "-eo", "pid=,args="],
                        stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=2.0,
                    )
                    for ln_rb in ps_rb.stdout.splitlines():
                        if "--daemon" in ln_rb and str(td_rp) in ln_rb:
                            parts_rb = ln_rb.strip().split(None, 1)
                            if parts_rb and parts_rb[0].isdigit():
                                try:
                                    os.kill(int(parts_rb[0]), _sig_rb.SIGTERM)
                                except OSError:
                                    pass
                except Exception:
                    pass

        # 9. Pass-3 Red-Team regressions in cc-pty-wrap.py:
        #    fresh oldest_unacked_tx_mono on WELCOME, pending_ping_mono standby guard,
        #    standby-before-active select drain order, and process-group teardown in _RelayCarrier.close()
        pw_src_w12 = pty_wrap_py.read_text(encoding="utf-8")
        self.assertIn("oldest_unacked_tx_mono = now if cli_tx_head > cli_tx_base else None", pw_src_w12)
        self.assertEqual(pw_src_w12.count("cli_tx_head == cli_tx_base and pending_ping_mono is None:"), 2)
        self.assertIn("os.killpg(self.proc.pid, signal.SIGTERM)", pw_src_w12)
        self.assertIn("if orig_active is not None and orig_active is active and orig_active.out_fd in rr:", pw_src_w12)

    def test_wave13_post_sleep_wake_lock_gc_and_clean_daemons(self):
        import time

        # 1. `_gc_stale_locks` removes >600s orphan fr-*.lock files and preserves fresh / live-.sock locks
        relay_py = REPO / "vps" / "bin" / "cc-session-relay.py"
        rel_m13 = load_mod("cc_session_relay_w13", relay_py)
        with tempfile.TemporaryDirectory() as td_gc:
            rdir = Path(td_gc)
            old_lk = rdir / "fr-orphan13a.lock"
            fresh_lk = rdir / "fr-fresh13b.lock"
            live_lk = rdir / "fr-live13c.lock"
            live_sk = rdir / "fr-live13c.sock"
            for p_it in (old_lk, fresh_lk, live_lk, live_sk):
                p_it.write_bytes(b"")
            t_old = time.time() - 1200.0
            os.utime(old_lk, (t_old, t_old))
            os.utime(live_lk, (t_old, t_old))
            removed = rel_m13._gc_stale_locks(rdir, min_age_s=600.0)
            self.assertEqual(removed, 1)
            self.assertFalse(old_lk.exists())
            self.assertTrue(fresh_lk.exists())
            self.assertTrue(live_lk.exists())

        # 2. Non-forced `frontier-shell --reconnect` after simulated >90s sleep MUST NOT kickstart a live responsive cc-vps-link,
        #    while `--reconnect --force` MUST kickstart it.
        with tempfile.TemporaryDirectory() as td_w13:
            td_p = Path(td_w13)
            fdir = td_p / ".frontier"
            mbin = td_p / "mbin"
            fdir.mkdir(parents=True)
            mbin.mkdir(parents=True)
            (fdir / "target.env").write_text("CC_EXPECTED_IPV4='203.0.113.10'\nCC_UPSTREAM_SOCKS_PORT='61998'\n", encoding="utf-8")
            health_p = fdir / "vps-link-health.json"
            kick_log = td_p / "kickstarts.log"
            for tool_name in ("launchctl", "systemctl"):
                tp = mbin / tool_name
                tp.write_text(
                    f"#!/bin/sh\nprintf '%s\\n' \"$*\" >> {str(kick_log)!r}\nexit 0\n",
                    encoding="utf-8",
                )
                tp.chmod(0o755)
            mock_ssh = mbin / "ssh"
            mock_ssh.write_text("#!/bin/sh\nexit 255\n", encoding="utf-8")
            mock_ssh.chmod(0o755)

            # Spawn a tiny responsive mock `cc-vps-link` process (argv contains 'cc-vps-link')
            mock_vlink = td_p / "cc-vps-link"
            mock_vlink.write_text(
                "import json, os, signal, sys, time\n"
                "from pathlib import Path\n"
                f"hp = Path({str(health_p)!r})\n"
                "def _w(upd):\n"
                "    hp.write_text(json.dumps({'pid': os.getpid(), 'alive': False, 'updatedEpoch': int(upd)}) + '\\n')\n"
                "_w(time.time() - 3600)\n"
                "def _on_u1(_s, _f):\n"
                "    _w(time.time())\n"
                "signal.signal(signal.SIGUSR1, _on_u1)\n"
                "while True:\n"
                "    time.sleep(0.05)\n",
                encoding="utf-8",
            )
            p_vl = subprocess.Popen([sys.executable, str(mock_vlink)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            try:
                dl_hp = time.monotonic() + 3.0
                while not health_p.is_file() and time.monotonic() < dl_hp:
                    time.sleep(0.02)
                self.assertTrue(health_p.is_file())
                # Non-forced reconnect: updatedEpoch starts -3600s stale, SIGUSR1 refreshes it -> MUST NOT kickstart vps-link!
                t_before = time.time()
                r_nf = subprocess.run(
                    ["bash", str(REPO / "mac" / "bin" / "frontier-shell"), "--reconnect", "--no-restart-watcher"],
                    env={"HOME": str(td_p), "PATH": f"{mbin}:/usr/bin:/bin"},
                    text=True, capture_output=True, timeout=20,
                )
                self.assertEqual(r_nf.returncode, 0, f"stderr={r_nf.stderr}\nstdout={r_nf.stdout}")
                hd_after = json.loads(health_p.read_text(encoding="utf-8"))
                self.assertGreaterEqual(float(hd_after["updatedEpoch"]), t_before - 2.0)
                kicks_nf = kick_log.read_text(encoding="utf-8") if kick_log.is_file() else ""
                self.assertNotIn("vps-link", kicks_nf, f"Non-forced --reconnect must not kickstart responsive vps-link: {kicks_nf!r}")

                # Forced reconnect: MUST kickstart vps-link
                r_f = subprocess.run(
                    ["bash", str(REPO / "mac" / "bin" / "frontier-shell"), "--reconnect", "--force", "--no-restart-watcher"],
                    env={"HOME": str(td_p), "PATH": f"{mbin}:/usr/bin:/bin"},
                    text=True, capture_output=True, timeout=20,
                )
                self.assertEqual(r_f.returncode, 0, f"stderr={r_f.stderr}\nstdout={r_f.stdout}")
                kicks_f = kick_log.read_text(encoding="utf-8") if kick_log.is_file() else ""
                self.assertIn("vps-link", kicks_f, f"Forced --reconnect must kickstart vps-link: {kicks_f!r}")
            finally:
                p_vl.terminate()
                p_vl.wait(timeout=3.0)

    def test_wave14_native_window_close_lifecycle_and_offline_lease_reap(self):
        import pty as _pty14
        import select
        import signal
        import time

        relay_py = REPO / "vps" / "bin" / "cc-session-relay.py"
        pty_wrap_py = REPO / "mac" / "bin" / "cc-pty-wrap.py"
        pw_mod = load_mod("cc_port_watcher_w14", WATCHER_PATH)

        # 1. Explicit local Terminal window close (closing PTY master + SIGHUP) in --session-relay:
        #    MUST send FT_CLOSE, exit cleanly with 0 termios.error traceback, kill server broker + child,
        #    unlink relay socket, and remove local tab-*.json lease immediately.
        with tempfile.TemporaryDirectory() as td14:
            td_p = Path(td14)
            rdir = td_p / "run"
            ldir = td_p / "clients"
            rdir.mkdir()
            ldir.mkdir()
            tab_tok = "w14close01abcdef"
            child_pid_file = td_p / "child.pid"
            child_code = (
                "import os, sys, time\n"
                f"open({str(child_pid_file)!r}, 'w').write(str(os.getpid()))\n"
                "print('W14_CHILD_READY', flush=True)\n"
                "time.sleep(60)\n"
            )
            runner_code = (
                "import importlib.util, sys\n"
                f"spec = importlib.util.spec_from_file_location('pw14', {str(pty_wrap_py)!r})\n"
                "mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)\n"
                f"rc = mod.run_session_relay(tab_token={tab_tok!r}, ssh_alias='a', tty_alias='b', "
                f"carrier_cmd_builder=lambda w: [sys.executable, '-I', {str(relay_py)!r}, '--connect', '--rdir', {str(rdir)!r}], "
                f"extra_hello={{'test_cmd': [sys.executable, '-u', '-c', {child_code!r}]}})\n"
                "sys.exit(rc)\n"
            )
            m_fd, s_fd = _pty14.openpty()
            env14 = {**os.environ, "FRONTIER_LEASE_DIR": str(ldir), "FRONTIER_NO_BG_REFRESH": "1"}
            p14 = subprocess.Popen(
                [sys.executable, "-c", runner_code],
                stdin=s_fd, stdout=s_fd, stderr=subprocess.PIPE, env=env14, close_fds=True,
            )
            os.close(s_fd)
            os.set_blocking(m_fd, False)
            out14 = bytearray()
            dl14 = time.monotonic() + 8.0
            try:
                while b"W14_CHILD_READY" not in out14 and time.monotonic() < dl14:
                    rr, _, _ = select.select([m_fd], [], [], 0.05)
                    if m_fd in rr:
                        try:
                            ch = os.read(m_fd, 4096)
                            if ch:
                                out14.extend(ch)
                        except OSError:
                            break
                self.assertIn(b"W14_CHILD_READY", out14)
                lease_f = ldir / f"tab-{tab_tok}.json"
                self.assertTrue(lease_f.is_file(), "Live session must write local tab lease")
                child_pid = int(child_pid_file.read_text(encoding="utf-8").strip())
                # Simulate exact Terminal.app Cmd+W: close PTY master + SIGHUP
                os.close(m_fd)
                m_fd = -1
                try:
                    os.kill(p14.pid, signal.SIGHUP)
                except OSError:
                    pass
                rc14 = p14.wait(timeout=5.0)
                stderr14 = p14.stderr.read().decode("utf-8", errors="replace") if p14.stderr else ""
                self.assertNotIn("termios.error", stderr14, f"tcsetattr EIO traceback leaked: {stderr14}")
                self.assertEqual(rc14, 0, f"Unexpected exit {rc14}, stderr={stderr14}")
                # Lease file must be deleted after FT_CLOSE ACK
                self.assertFalse(lease_f.exists(), "Lease file should be removed after FT_CLOSE ACK")
                # Broker socket & child process must be gone quickly
                dl_dead = time.monotonic() + 3.0
                child_alive = True
                while time.monotonic() < dl_dead:
                    try:
                        os.kill(child_pid, 0)
                        time.sleep(0.03)
                    except ProcessLookupError:
                        child_alive = False
                        break
                self.assertFalse(child_alive, f"Server child PID {child_pid} survived FT_CLOSE")
                self.assertFalse(list(rdir.glob("fr-*.sock")), f"Relay socket left after FT_CLOSE: {list(rdir.glob('*'))}")
            finally:
                if m_fd >= 0:
                    try:
                        os.close(m_fd)
                    except OSError:
                        pass
                if p14.poll() is None:
                    p14.kill()
                    p14.wait(timeout=2)

            # 2. Offline / hard-crash path (kill -9 on cc-pty-wrap.py -> no FT_CLOSE sent):
            #    `_collect_dead_tab_leases()` MUST detect the dead local PID and `--reap-tab` MUST kill the orphan daemon.
            rdir2 = td_p / "run2"
            ldir2 = td_p / "clients2"
            rdir2.mkdir()
            ldir2.mkdir()
            tab_cr = "w14crash02abcdef"
            child2_pid_file = td_p / "child2.pid"
            child2_code = (
                "import os, sys, time\n"
                f"open({str(child2_pid_file)!r}, 'w').write(str(os.getpid()))\n"
                "print('W14_CRASH_READY', flush=True)\n"
                "time.sleep(60)\n"
            )
            runner2_code = (
                "import importlib.util, sys\n"
                f"spec = importlib.util.spec_from_file_location('pw14c', {str(pty_wrap_py)!r})\n"
                "mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)\n"
                f"rc = mod.run_session_relay(tab_token={tab_cr!r}, ssh_alias='a', tty_alias='b', "
                f"carrier_cmd_builder=lambda w: [sys.executable, '-I', {str(relay_py)!r}, '--connect', '--rdir', {str(rdir2)!r}], "
                f"extra_hello={{'test_cmd': [sys.executable, '-u', '-c', {child2_code!r}]}})\n"
                "sys.exit(rc)\n"
            )
            m2, s2 = _pty14.openpty()
            env14_2 = {**os.environ, "FRONTIER_LEASE_DIR": str(ldir2), "FRONTIER_NO_BG_REFRESH": "1"}
            p14_2 = subprocess.Popen(
                [sys.executable, "-c", runner2_code],
                stdin=s2, stdout=s2, stderr=subprocess.DEVNULL, env=env14_2, close_fds=True,
            )
            os.close(s2)
            os.set_blocking(m2, False)
            out2 = bytearray()
            dl2 = time.monotonic() + 8.0
            try:
                while b"W14_CRASH_READY" not in out2 and time.monotonic() < dl2:
                    rr, _, _ = select.select([m2], [], [], 0.05)
                    if m2 in rr:
                        try:
                            ch = os.read(m2, 4096)
                            if ch:
                                out2.extend(ch)
                        except OSError:
                            break
                self.assertIn(b"W14_CRASH_READY", out2)
                # While alive (simulating laptop sleep!), lease MUST NOT be considered dead
                # Note: test runner is `python -c ...` not `cc-pty-wrap`, so verify live PID detection via closed=False + kill -9
                p14_2.kill()
                p14_2.wait(timeout=3.0)
                os.close(m2)
                m2 = -1
                dead_leases = pw_mod._collect_dead_tab_leases(clients_dir=ldir2)
                self.assertEqual([tok for _, tok in dead_leases], [tab_cr])
                # Reap via cc-session-relay --reap-tab
                r_rp = subprocess.run(
                    [sys.executable, "-I", str(relay_py), "--reap-tab", tab_cr, "--rdir", str(rdir2)],
                    text=True, capture_output=True, timeout=5.0,
                )
                self.assertEqual(r_rp.returncode, 0, r_rp.stderr)
                self.assertFalse(list(rdir2.glob("fr-*.sock")), "Orphan relay socket survived --reap-tab")
            finally:
                if m2 >= 0:
                    try:
                        os.close(m2)
                    except OSError:
                        pass
                if p14_2.poll() is None:
                    p14_2.kill()
                    p14_2.wait(timeout=2)
                try:
                    c2pid = int(child2_pid_file.read_text(encoding="utf-8").strip())
                    os.kill(c2pid, signal.SIGTERM)
                except Exception:
                    pass

        # 3. Verify FrontierApp.swift Option-alternate session close, frontier-shell @frontier_keep_bg
        #    0-client guard, and cc-session-relay explicit --kill-session override (skip_if_other_clients=False)
        app_src = (REPO / "mac" / "app" / "FrontierApp.swift").read_text(encoding="utf-8")
        fs_src = (REPO / "mac" / "bin" / "frontier-shell").read_text(encoding="utf-8")
        rel_src = relay_py.read_text(encoding="utf-8")
        pw_src14 = pty_wrap_py.read_text(encoding="utf-8")
        self.assertIn("--kill-session", app_src)
        self.assertIn("Завершить «\\(s.name)»", app_src)
        self.assertIn("@frontier_keep_bg 1", fs_src)
        self.assertIn("-qu @frontier_keep_bg", fs_src)
        self.assertIn('tmux list-clients -t "=$TGT"', fs_src)
        self.assertIn("skip_if_other_clients=False", rel_src)
        self.assertIn("_proc_starttime", rel_src)
        self.assertNotIn("if not active.tx_buf:\n                                close_acked = True", pw_src14)

    def test_wave15_client_lease_reconcile_backfill_and_mosh_close(self):
        import pty as _pty15
        import select
        import shlex
        import signal
        import socket as _sock15
        import time
        from unittest import mock

        pw_mod = load_mod("cc_port_watcher_w15", WATCHER_PATH)
        pty_wrap_py = REPO / "mac" / "bin" / "cc-pty-wrap.py"
        fs_src = (REPO / "mac" / "bin" / "frontier-shell").read_text(encoding="utf-8")
        mac_setup_src = (REPO / "mac" / "setup-mac.sh").read_text(encoding="utf-8")

        # 1. reconcile_client_leases(): sweeps dead per-PID artifacts, preserves live ones,
        #    backfills tab-<tok>.json (pid=ppid, closed=False, 0600) for pre-upgrade --session-relay
        #    and --roaming-ssh tabs owned by live <ppid>.lease, skips test/unowned cc-pty-wrap and
        #    frontier-login, never overwrites closed=True leases, and fails safe when ps fails.
        with tempfile.TemporaryDirectory() as td15:
            cdir = Path(td15) / "clients"
            cdir.mkdir(mode=0o700)
            # Live shell PIDs: 54895 (roaming-ssh dashbord) & 62230 (session-relay lendos-sapfir)
            # Dead shell PID: 73074; recycled PID: 88888 (unrelated vim)
            for name, content in (
                ("54895.lease", "com.apple.Terminal\n"),
                ("conn-54895.ok", "1\n"),
                ("62230.lease", "com.apple.Terminal\n"),
                ("conn-62230.ok", "1\n"),
                ("entry-62230.sh", "#!/bin/bash\n"),
                ("73074.lease", "com.apple.Terminal\n"),
                ("conn-73074.ok", "1\n"),
                ("entry-73074.sh", "#!/bin/bash\n"),
                ("88888.lease", "com.apple.Terminal\n"),
                ("conn-88888.ok", "1\n"),
                ("entry-88888.sh", "#!/bin/bash\n"),
            ):
                (cdir / name).write_text(content, encoding="utf-8")
            # Pre-existing closed lease must NEVER be overwritten
            closed_tok = "alreadyclosed123"
            closed_lp = cdir / f"tab-{closed_tok}.json"
            closed_lp.write_text(json.dumps({"tab": closed_tok, "pid": 62230, "closed": True, "ts": 100}) + "\n", encoding="utf-8")

            fake_ps = [
                (54895, 50000, "bash /Users/you/.frontier/bin/frontier-shell -- dashbord"),
                (55466, 54895, "Python /Users/you/.frontier/bin/cc-pty-wrap.py --roaming-ssh -- env TERM=xterm-256color ssh -t frontier-vps-tty [ -r '/run/user/1001/frontier-entry-h-9f5c49015da5e9f7.sh' ] && exec bash '/run/user/1001/frontier-entry-h-9f5c49015da5e9f7.sh' 'e27c096afa6b5c74' || exit 254"),
                (62230, 50000, "bash /Users/you/.frontier/bin/frontier-shell --dir /home/claude/projects/lendos-sapfir"),
                (62737, 62230, "Python /Users/you/.frontier/bin/cc-pty-wrap.py --session-relay --tab-token 964c96778e0dda11 --ssh-alias frontier-vps"),
                (62738, 62230, f"Python /Users/you/.frontier/bin/cc-pty-wrap.py --session-relay --tab-token {closed_tok} --ssh-alias frontier-vps"),
                (62739, 62230, "Python /Users/you/.frontier/bin/cc-pty-wrap.py --roaming-ssh -- ssh -t frontier-vps-tty bash /run/user/1001/frontier-entry-login-deadbeef12345678.sh"),
                (77777, 99999, "Python /Users/you/.frontier/bin/cc-pty-wrap.py --session-relay --tab-token unittest12345678 --ssh-alias a"),
                (88888, 1, "/usr/bin/vim notes.txt"),
            ]
            cleaned, adopted = pw_mod.reconcile_client_leases(clients_dir=cdir, ps_rows=fake_ps)
            self.assertEqual(cleaned, 6, f"Expected 6 dead/recycled files swept, got {cleaned}")
            self.assertEqual(adopted, 2, f"Expected 2 pre-upgrade tabs adopted, got {adopted}")
            self.assertTrue((cdir / "54895.lease").is_file() and (cdir / "conn-54895.ok").is_file())
            self.assertTrue((cdir / "62230.lease").is_file() and (cdir / "entry-62230.sh").is_file())
            for dead_n in ("73074.lease", "conn-73074.ok", "entry-73074.sh", "88888.lease", "conn-88888.ok", "entry-88888.sh"):
                self.assertFalse((cdir / dead_n).exists(), f"Dead artifact {dead_n} was not swept")

            d_dash = json.loads((cdir / "tab-e27c096afa6b5c74.json").read_text(encoding="utf-8"))
            self.assertEqual(d_dash["pid"], 54895)
            self.assertFalse(d_dash["closed"])
            self.assertEqual((cdir / "tab-e27c096afa6b5c74.json").stat().st_mode & 0o777, 0o600)

            d_lend = json.loads((cdir / "tab-964c96778e0dda11.json").read_text(encoding="utf-8"))
            self.assertEqual(d_lend["pid"], 62230)
            self.assertFalse(d_lend["closed"])

            self.assertFalse((cdir / "tab-unittest12345678.json").exists(), "Unowned unit-test cc-pty-wrap must never be adopted")
            self.assertFalse((cdir / "tab-deadbeef12345678.json").exists(), "Login helper must never be adopted")
            self.assertTrue(json.loads(closed_lp.read_text(encoding="utf-8"))["closed"], "Existing closed=True lease must not be overwritten")

            # Fail-safe when ps fails transiently: live PID (os.getpid()) must NOT be swept
            live_pid_s = str(os.getpid())
            (cdir / f"{live_pid_s}.lease").write_text("com.apple.Terminal\n", encoding="utf-8")
            with mock.patch.object(pw_mod.subprocess, "run", return_value=subprocess.CompletedProcess(["ps"], 1, "", "err")):
                _, ad_fail = pw_mod.reconcile_client_leases(clients_dir=cdir)
            self.assertEqual(ad_fail, 0)
            self.assertTrue((cdir / f"{live_pid_s}.lease").is_file(), "ps failure must not delete live PID lease")

        # 2. frontier-shell HUP/TERM signal-safe cleanup removes $$.lease, conn-$$.ok, entry-$$.sh
        self.assertIn("trap 'cleanup_client_session; trap - HUP; kill -HUP $$' HUP", fs_src)
        self.assertIn("trap 'cleanup_client_session; trap - TERM; kill -TERM $$' TERM", fs_src)
        self.assertIn("_CLIENT_SESSION_CLEANED=0", fs_src)
        self.assertIn('--tab-token "$CLIENT_TAB_TOKEN"', fs_src)
        for sig in (signal.SIGHUP, signal.SIGTERM):
            with tempfile.TemporaryDirectory() as td_sig:
                cdir_s = Path(td_sig)
                harness = (
                    "set -euo pipefail\n"
                    f"CLIENT_LEASE_FILE={shlex.quote(str(cdir_s))}/$$.lease\n"
                    f"CLIENT_CONNECTED_FLAG={shlex.quote(str(cdir_s))}/conn-$$.ok\n"
                    f"CLIENT_ENTRY_FILE={shlex.quote(str(cdir_s))}/entry-$$.sh\n"
                    "touch \"$CLIENT_LEASE_FILE\" \"$CLIENT_CONNECTED_FLAG\" \"$CLIENT_ENTRY_FILE\"\n"
                    "_CLIENT_SESSION_CLEANED=0\n"
                    "cleanup_client_session() {\n"
                    "  (( _CLIENT_SESSION_CLEANED == 1 )) && return 0\n"
                    "  _CLIENT_SESSION_CLEANED=1\n"
                    "  rm -f \"$CLIENT_LEASE_FILE\" \"$CLIENT_CONNECTED_FLAG\" \"$CLIENT_ENTRY_FILE\" 2>/dev/null || true\n"
                    "}\n"
                    "trap cleanup_client_session EXIT\n"
                    "trap 'cleanup_client_session; trap - HUP; kill -HUP $$' HUP\n"
                    "trap 'cleanup_client_session; trap - TERM; kill -TERM $$' TERM\n"
                    "echo READY\n"
                    "sleep 10 & wait $!\n"
                )
                sp = subprocess.Popen(["/bin/bash", "-c", harness], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
                try:
                    line = sp.stdout.readline().strip() if sp.stdout else ""
                    self.assertEqual(line, "READY")
                    self.assertEqual(len(list(cdir_s.iterdir())), 3)
                    os.kill(sp.pid, sig)
                    sp.wait(timeout=4.0)
                    self.assertEqual(list(cdir_s.iterdir()), [], f"Signal {sig} left client artifacts behind")
                finally:
                    if sp.stdout is not None:
                        sp.stdout.close()
                    if sp.poll() is None:
                        sp.kill()
                        sp.wait(timeout=2)

        # 3. cc-pty-wrap.py --mosh-udp --tab-token:
        #    (a) marks tab-<tok>.json closed=True on SIGHUP window close;
        #    (b) unlinks tab-<tok>.json (does NOT mark closed=True) on UDP connect_timed_out (exit 75) fallback!
        with tempfile.TemporaryDirectory() as td_m:
            ldir_m = Path(td_m) / "clients"
            ldir_m.mkdir()
            env_m = {**os.environ, "FRONTIER_LEASE_DIR": str(ldir_m), "FRONTIER_NO_BG_REFRESH": "1"}
            udp_s = _sock15.socket(_sock15.AF_INET, _sock15.SOCK_DGRAM)
            udp_s.bind(("127.0.0.1", 0))
            udp_port = udp_s.getsockname()[1]
            try:
                # (a) Connected mosh child closed by SIGHUP -> closed=True
                tok_m1 = "w15moshclose1234"
                m1_child = (
                    "import sys, time\n"
                    "sys.stdout.buffer.write(b'\\x1b]2;[VPS \\xc2\\xb7 SG] mosh1\\x07')\n"
                    "sys.stdout.buffer.flush()\n"
                    "time.sleep(30)\n"
                )
                m_fd, s_fd = _pty15.openpty()
                pm1 = subprocess.Popen(
                    [
                        sys.executable, str(pty_wrap_py),
                        "--connect-timeout", "4.0",
                        "--mosh-udp", f"127.0.0.1:{udp_port}",
                        "--mosh-force-relay",
                        "--tab-token", tok_m1,
                        "--", sys.executable, "-c", m1_child,
                    ],
                    stdin=s_fd, stdout=s_fd, stderr=subprocess.DEVNULL, env=env_m, close_fds=True,
                )
                os.close(s_fd)
                os.set_blocking(m_fd, False)
                out_m1 = bytearray()
                dl_m1 = time.monotonic() + 5.0
                try:
                    while b"mosh1" not in out_m1 and time.monotonic() < dl_m1:
                        rr, _, _ = select.select([m_fd], [], [], 0.04)
                        if m_fd in rr:
                            try:
                                ch = os.read(m_fd, 4096)
                                if ch:
                                    out_m1.extend(ch)
                            except OSError:
                                break
                    self.assertIn(b"mosh1", out_m1)
                    lp1 = ldir_m / f"tab-{tok_m1}.json"
                    self.assertTrue(lp1.is_file())
                    self.assertFalse(json.loads(lp1.read_text(encoding="utf-8"))["closed"])
                    os.close(m_fd)
                    m_fd = -1
                    os.kill(pm1.pid, signal.SIGHUP)
                    pm1.wait(timeout=4.0)
                    self.assertTrue(lp1.is_file() and json.loads(lp1.read_text(encoding="utf-8"))["closed"])
                finally:
                    if m_fd >= 0:
                        try:
                            os.close(m_fd)
                        except OSError:
                            pass
                    if pm1.poll() is None:
                        pm1.kill()
                        pm1.wait(timeout=2)

                # (b) Mid-session UDP connect_timed_out (exit 75 fallback to SSH) -> MUST unlink lease, NOT closed=True!
                tok_m2 = "w15moshfb567890a"
                m2_child = (
                    "import sys, time\n"
                    "sys.stdout.buffer.write(b'\\x1b]2;[VPS \\xc2\\xb7 SG] mosh2\\x07')\n"
                    "sys.stdout.buffer.flush()\n"
                    "time.sleep(0.05)\n"
                    "sys.stdout.buffer.write(b'mosh: Last contact 15 seconds ago.')\n"
                    "sys.stdout.buffer.flush()\n"
                    "time.sleep(10)\n"
                )
                m2_fd, s2_fd = _pty15.openpty()
                pm2 = subprocess.Popen(
                    [
                        sys.executable, str(pty_wrap_py),
                        "--connect-timeout", "4.0",
                        "--mosh-stall-timeout", "0.5",
                        "--mosh-udp", f"127.0.0.1:{udp_port}",
                        "--mosh-force-relay",
                        "--tab-token", tok_m2,
                        "--", sys.executable, "-c", m2_child,
                    ],
                    stdin=s2_fd, stdout=s2_fd, stderr=subprocess.DEVNULL, env=env_m, close_fds=True,
                )
                os.close(s2_fd)
                os.set_blocking(m2_fd, False)
                dl_m2 = time.monotonic() + 8.0
                try:
                    while pm2.poll() is None and time.monotonic() < dl_m2:
                        rr, _, _ = select.select([m2_fd], [], [], 0.05)
                        if m2_fd in rr:
                            try:
                                if not os.read(m2_fd, 4096):
                                    break
                            except OSError:
                                break
                    rc_m2 = pm2.wait(timeout=2.0)
                    self.assertEqual(rc_m2, 75, f"Expected mosh stall fallback exit 75, got {rc_m2}")
                    self.assertFalse(
                        (ldir_m / f"tab-{tok_m2}.json").exists(),
                        "Mosh->SSH fallback (exit 75) must remove lease instead of marking closed=True",
                    )
                finally:
                    try:
                        os.close(m2_fd)
                    except OSError:
                        pass
                    if pm2.poll() is None:
                        pm2.kill()
                        pm2.wait(timeout=2)
            finally:
                udp_s.close()

        # 4. Selective zero-downtime setup-mac.sh, race-free reconcile order & truthful docs
        pw_src15 = WATCHER_PATH.read_text(encoding="utf-8")
        self.assertLess(
            pw_src15.index("entries = sorted(cdir.iterdir())"),
            pw_src15.index('["ps", "-ww", "-u"'),
            "reconcile_client_leases must snapshot directory entries BEFORE running ps",
        )
        self.assertIn("os.link(tmp_name, str(lp))", pw_src15)
        self.assertIn('"${FRONTIER_FORCE_REBUILD:-0}" != "1"', mac_setup_src)
        self.assertIn('[[ "$_out" == *"state = running"* ]]', mac_setup_src)
        for token in ("BRIDGE_BIN_CHANGED", "CUA_BIN_CHANGED", "LINK_BIN_CHANGED", "PORT_BIN_CHANGED", "MENU_BIN_CHANGED", "is_agent_running"):
            self.assertIn(token, mac_setup_src)
        with tempfile.TemporaryDirectory() as td_dry:
            r_dry = subprocess.run(
                ["/bin/bash", str(REPO / "mac" / "setup-mac.sh"), "--dry-run", "203.0.113.10", "SG", "Asia/Singapore"],
                env={**os.environ, "HOME": td_dry},
                capture_output=True,
                text=True,
                timeout=10,
            )
        self.assertEqual(r_dry.returncode, 0, r_dry.stderr)
        for doc_rel in ("README.md", "README.ru.md", "docs/cheatsheet.md", "docs/cheatsheet.ru.md"):
            txt = (REPO / doc_rel).read_text(encoding="utf-8")
            self.assertNotIn("Executables, `.html` and `.svg` are refused", txt)
            self.assertNotIn("executables, `.html` and `.svg` refused", txt)
            self.assertNotIn("Исполняемые файлы, `.html` и `.svg` отклоняются", txt)
            self.assertNotIn("исполняемые, `.html` и `.svg` отклоняются", txt)

    def test_wave16_detached_resumable_folder_upload_and_same_origin_dedup(self):
        import shlex
        import shutil as _shutil16
        import signal
        import time

        uploader_py = REPO / "mac" / "bin" / "cc-folder-upload.py"
        self.assertTrue(uploader_py.is_file())

        # 1. Built-in --self-test (openrsync comma/dot progress, validation, ENOSPC, legacy resume, same-origin reuse, distinct -2)
        r_st = subprocess.run(
            [sys.executable, "-I", str(uploader_py), "--self-test"],
            capture_output=True, text=True, timeout=25,
        )
        self.assertEqual(r_st.returncode, 0, r_st.stderr)
        self.assertIn("CC_FOLDER_UPLOAD_SELF_TEST_OK", r_st.stdout)

        # 2. Real SIGHUP terminal-crash survival, concurrent --start dedup (reusedRunning=True), and --cancel cleanup
        real_rsync = _shutil16.which("rsync") or "/usr/bin/rsync"
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            home = root / "home"
            proj = home / "Desktop" / "большой проект"
            proj.mkdir(parents=True)
            (proj / "alpha.bin").write_bytes(b"A" * 16384)
            (proj / "beta.txt").write_text("hello wave 16\n", encoding="utf-8")
            (proj / "node_modules").mkdir()
            (proj / "node_modules" / "skip.js").write_text("ignored\n", encoding="utf-8")

            remote_root = root / "remote"
            tdir = root / "transfers"
            slow_rsync = root / "slow-rsync.sh"
            slow_rsync.write_text(
                f"#!/bin/sh\nsleep 0.9\nexec {shlex.quote(real_rsync)} \"$@\"\n",
                encoding="utf-8",
            )
            slow_rsync.chmod(0o755)

            env16 = {
                **os.environ,
                "HOME": str(home),
                "FRONTIER_DIR": str(home / ".frontier"),
                "FRONTIER_TRANSFERS_DIR": str(tdir),
                "FRONTIER_UPLOAD_REMOTE_ROOT": str(remote_root),
                "FRONTIER_UPLOAD_LOCAL_RSYNC": "1",
                "FRONTIER_RSYNC_BIN": str(slow_rsync),
                "FRONTIER_LANG": "en",
            }

            # 2a. Launch two TRULY CONCURRENT --start processes simultaneously in a brand-new HOME
            #     (exercises both atomic `client.id` creation via os.link and `start.lock` serialization)
            try:
                p_s1 = subprocess.Popen(
                    [sys.executable, "-I", str(uploader_py), "--start", str(proj)],
                    env=env16, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                )
                p_s2 = subprocess.Popen(
                    [sys.executable, "-I", str(uploader_py), "--start", str(proj)],
                    env=env16, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                )
                out1, err1 = p_s1.communicate(timeout=15)
                out2, err2 = p_s2.communicate(timeout=15)
                self.assertEqual(p_s1.returncode, 0, err1)
                self.assertEqual(p_s2.returncode, 0, err2)
                d1 = json.loads(out1.strip())
                d2 = json.loads(out2.strip())
                self.assertTrue(d1["ok"] and d2["ok"])
                self.assertEqual(d1["slug"], "bolshoy-proekt")
                self.assertEqual(d2["slug"], "bolshoy-proekt")
                self.assertEqual(sorted([bool(d1["reusedRunning"]), bool(d2["reusedRunning"])]), [False, True], (d1, d2))
                self.assertGreater(int(d1["pid"]), 1)
                self.assertEqual(int(d1["pid"]), int(d2["pid"]))
            except Exception:
                for sl_cleanup in ("bolshoy-proekt", "bolshoy-proekt-2"):
                    subprocess.run(
                        [sys.executable, "-I", str(uploader_py), "--cancel", sl_cleanup],
                        env=env16, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5,
                    )
                raise

            # 2b. Attach --watch --allow-bg-continue, then SIGHUP it (simulating Terminal.app crash)
            pw = subprocess.Popen(
                [sys.executable, "-I", str(uploader_py), "--watch", "bolshoy-proekt", "--allow-bg-continue"],
                env=env16, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            )
            try:
                time.sleep(0.25)
                os.kill(pw.pid, signal.SIGHUP)
                _, w_err = pw.communicate(timeout=4.0)
                self.assertEqual(pw.returncode, 0, w_err)
                self.assertIn("continues in background", w_err)
            finally:
                if pw.poll() is None:
                    pw.kill()
                    pw.wait(timeout=2)

            # Daemon MUST survive --watch SIGHUP and finish 100% cleanly
            st_file = tdir / "bolshoy-proekt.json"
            dl = time.monotonic() + 8.0
            final_st = {}
            while time.monotonic() < dl:
                try:
                    final_st = json.loads(st_file.read_text(encoding="utf-8"))
                    if final_st.get("state") == "done":
                        break
                except Exception:
                    pass
                time.sleep(0.1)
            self.assertEqual(final_st.get("state"), "done", f"Detached daemon failed after SIGHUP: {final_st}")
            self.assertEqual(final_st.get("percent"), 100)
            dest_dir = remote_root / "projects" / "bolshoy-proekt"
            self.assertEqual((dest_dir / "alpha.bin").read_bytes(), b"A" * 16384)
            self.assertEqual((dest_dir / "beta.txt").read_text(encoding="utf-8"), "hello wave 16\n")
            self.assertFalse((dest_dir / "node_modules").exists())
            self.assertFalse((remote_root / "projects" / "bolshoy-proekt-2").exists())

            # 2c. --cancel terminates an active detached daemon + slow rsync cleanly
            slower_rsync = root / "slower-rsync.sh"
            slower_rsync.write_text("#!/bin/sh\nsleep 20\n", encoding="utf-8")
            slower_rsync.chmod(0o755)
            proj_c = home / "Desktop" / "cancel-me"
            proj_c.mkdir(parents=True)
            (proj_c / "f.txt").write_text("x\n", encoding="utf-8")
            env_c = {**env16, "FRONTIER_RSYNC_BIN": str(slower_rsync)}
            rc_s = subprocess.run(
                [sys.executable, "-I", str(uploader_py), "--start", str(proj_c)],
                env=env_c, capture_output=True, text=True, timeout=15,
            )
            self.assertEqual(rc_s.returncode, 0, rc_s.stderr)
            dc = json.loads(rc_s.stdout.strip())
            dpid = int(dc["pid"])
            time.sleep(0.25)
            r_can = subprocess.run(
                [sys.executable, "-I", str(uploader_py), "--cancel", "cancel-me"],
                env=env_c, capture_output=True, text=True, timeout=10,
            )
            self.assertEqual(r_can.returncode, 0, r_can.stderr)
            c_state = json.loads((tdir / "cancel-me.json").read_text(encoding="utf-8"))
            self.assertEqual(c_state.get("state"), "cancelled")
            # Confirm daemon PID actually exited (zero leftover test daemons)
            dl_k = time.monotonic() + 3.0
            alive = True
            while time.monotonic() < dl_k:
                try:
                    os.kill(dpid, 0)
                    time.sleep(0.05)
                except ProcessLookupError:
                    alive = False
                    break
            self.assertFalse(alive, f"Cancelled upload daemon PID {dpid} still running")

            # 2d. Forbidden directory returns exit 2
            r_bad = subprocess.run(
                [sys.executable, "-I", str(uploader_py), "--start", str(home / "Desktop")],
                env=env16, capture_output=True, text=True, timeout=10,
            )
            self.assertEqual(r_bad.returncode, 2)

            # 2e. `frontier upload status --json` & `--help` work end-to-end
            r_cli = subprocess.run(
                ["/bin/bash", str(REPO / "bin" / "frontier"), "upload", "status", "--json"],
                env=env16, capture_output=True, text=True, timeout=10,
            )
            self.assertEqual(r_cli.returncode, 0, r_cli.stderr)
            rows = json.loads(r_cli.stdout)
            slugs = {row["slug"] for row in rows}
            self.assertIn("bolshoy-proekt", slugs)

            # 2f. Fatal rsync exit 11 (ENOSPC) fails immediately on attempt 1 without 60-retry storm
            enospc_rsync = root / "enospc-rsync.sh"
            enospc_rsync.write_text("#!/bin/sh\necho 'rsync: write failed: No space left on device (28)' >&2\nexit 11\n", encoding="utf-8")
            enospc_rsync.chmod(0o755)
            proj_full = home / "Desktop" / "disk-full"
            proj_full.mkdir(parents=True)
            (proj_full / "f.bin").write_bytes(b"Z" * 1024)
            env_full = {**env16, "FRONTIER_RSYNC_BIN": str(enospc_rsync)}
            r_full = subprocess.run(
                [sys.executable, "-I", str(uploader_py), "--start", str(proj_full)],
                env=env_full, capture_output=True, text=True, timeout=15,
            )
            self.assertEqual(r_full.returncode, 0, r_full.stderr)
            dl_f = time.monotonic() + 5.0
            full_st = {}
            while time.monotonic() < dl_f:
                try:
                    full_st = json.loads((tdir / "disk-full.json").read_text(encoding="utf-8"))
                    if full_st.get("state") == "failed":
                        break
                except Exception:
                    pass
                time.sleep(0.08)
            self.assertEqual(full_st.get("state"), "failed", full_st)
            self.assertEqual(full_st.get("attempts"), 1, f"ENOSPC exit 11 must fail immediately: {full_st}")

        # 3. Code wiring contracts across frontier-shell, bin/frontier, installers, and FrontierApp.swift
        fs_src = (REPO / "mac" / "bin" / "frontier-shell").read_text(encoding="utf-8")
        self.assertIn("resolve_folder_uploader", fs_src)
        self.assertIn("--allow-bg-continue", fs_src)

        cli_src = (REPO / "bin" / "frontier").read_text(encoding="utf-8")
        self.assertIn("upload|transfers)", cli_src)
        self.assertIn("cc-folder-upload.py", cli_src)

        for inst_rel in ("mac/setup-mac.sh", "linux/setup-linux-client.sh"):
            self.assertIn("cc-folder-upload.py", (REPO / inst_rel).read_text(encoding="utf-8"))

        swift_src = (REPO / "mac" / "app" / "FrontierApp.swift").read_text(encoding="utf-8")
        self.assertNotIn("read -r -p", swift_src, "macOS default /bin/zsh rejects bash-only `read -r -p`")
        for sym in (
            "struct ActiveFolderTransfer",
            "func isValidTransferSlug",
            "func isUploadLockHeld",
            "func loadActiveFolderTransfers",
            "func addActiveTransfersSection",
            "func cancelFolderUpload",
        ):
            self.assertIn(sym, swift_src)

    def test_wave17_from_mac_scoped_folder_grants_and_strict_share(self):
        from unittest import mock

        # 1. VPS `from-mac --self-test` passes cleanly
        from_mac_py = REPO / "vps" / "bin" / "from-mac"
        self.assertTrue(from_mac_py.is_file())
        r_fm = subprocess.run(
            [sys.executable, "-I", str(from_mac_py), "--self-test"],
            capture_output=True, text=True, timeout=15,
        )
        self.assertEqual(r_fm.returncode, 0, r_fm.stderr)
        self.assertIn("FROM_MAC_SELF_TEST_OK", r_fm.stdout)

        # 2. Isolated bridge module with synthetic HOME covering iCloud, CloudStorage, Telegram chatexport vs tdata/Keychains/secrets
        with tempfile.TemporaryDirectory() as td:
            fake_home = Path(td).resolve()
            (fake_home / ".frontier").mkdir(mode=0o700)
            shared_dir = fake_home / "Downloads" / "client-materials"
            shared_dir.mkdir(parents=True)
            (shared_dir / "report.pdf").write_bytes(b"%PDF-1.4\nhello\n")
            (shared_dir / "notes.txt").write_text("ok\n", encoding="utf-8")
            (shared_dir / ".env").write_text("SECRET=1\n", encoding="utf-8")
            (shared_dir / "id_ed25519").write_text("PRIVATE\n", encoding="utf-8")
            outside_f = fake_home / "outside.txt"
            outside_f.write_text("escape\n", encoding="utf-8")
            (shared_dir / "escape_link.txt").symlink_to(outside_f)

            icloud_doc = fake_home / "Library" / "Mobile Documents" / "com~apple~CloudDocs" / "Docs" / "spec.pdf"
            icloud_doc.parent.mkdir(parents=True)
            icloud_doc.write_bytes(b"%PDF-1.4\nicloud\n")

            cloud_csv = fake_home / "Library" / "CloudStorage" / "GoogleDrive-a@b.c" / "My Drive" / "data.csv"
            cloud_csv.parent.mkdir(parents=True)
            cloud_csv.write_text("a,b\n1,2\n", encoding="utf-8")

            tg_export = fake_home / "Library" / "Application Support" / "Telegram Desktop" / "chatexport" / "ChatExport_2026-12-29 (1)" / "result.json"
            tg_export.parent.mkdir(parents=True)
            tg_export.write_text('{"name":"chat"}\n', encoding="utf-8")

            tg_tdata = fake_home / "Library" / "Application Support" / "Telegram Desktop" / "tdata" / "key_datas"
            tg_tdata.parent.mkdir(parents=True)
            tg_tdata.write_bytes(b"TG_SECRET")

            keychain_f = fake_home / "Library" / "Keychains" / "login.keychain-db"
            keychain_f.parent.mkdir(parents=True)
            keychain_f.write_bytes(b"KC_SECRET")

            cookie_f = fake_home / "Library" / "Cookies" / "Cookies.binarycookies"
            cookie_f.parent.mkdir(parents=True)
            cookie_f.write_bytes(b"COOKIE_SECRET")

            la_f = fake_home / "Library" / "LaunchAgents" / "a.plist"
            la_f.parent.mkdir(parents=True)
            la_f.write_text("<plist/>", encoding="utf-8")

            old_env = {k: os.environ.get(k) for k in ("HOME", "FRONTIER_SHARED_DIRS_FILE", "CC_BRIDGE_DRY_RUN")}
            try:
                os.environ["HOME"] = str(fake_home)
                os.environ["FRONTIER_SHARED_DIRS_FILE"] = str(fake_home / ".frontier" / "shared-mac-dirs.json")
                os.environ.pop("CC_BRIDGE_DRY_RUN", None)
                bm = load_mod("cc_mac_bridge_w17", REPO / "mac" / "bin" / "cc-mac-bridge.py")

                # 2a. Local-only enforcement: VPS-forwarded socket (local_only=False) CANNOT self-grant/revoke/list
                for act, extra in (
                    ("grant_shared_dir", {"path": str(shared_dir)}),
                    ("revoke_shared_dir", {"path": str(shared_dir)}),
                    ("list_shared_dirs", {}),
                    ("clear_shared_dirs", {}),
                ):
                    r_rem = bm.handle_payload({"action": act, **extra}, local_only=False)
                    self.assertFalse(r_rem["ok"], f"{act} must fail closed when local_only=False")

                # 2b. Safe ~/Library subtrees allowed vs tdata / Keychains / Cookies / LaunchAgents / dotfiles / symlinks refused
                for good_p in (icloud_doc, cloud_csv, tg_export):
                    cand, _, snap = bm.validate_from_mac_candidate(str(good_p), require_dir=False)
                    self.assertEqual(cand, good_p, f"Safe Library user file must be allowed: {good_p}")
                    self.assertIsNotNone(snap)

                for bad_p in (tg_tdata, keychain_f, cookie_f, la_f, shared_dir / ".env", shared_dir / "id_ed25519", shared_dir / "escape_link.txt"):
                    cand, _, _ = bm.validate_from_mac_candidate(str(bad_p), require_dir=False)
                    self.assertIsNone(cand, f"Sensitive/symlink path must be refused: {bad_p}")
                    r_bad = bm.handle_payload({"action": "request_from_mac", "path": str(bad_p)}, local_only=False)
                    self.assertFalse(r_bad["ok"])
                    self.assertEqual(r_bad["error"], "path is not accessible")

                # 2c. Remote --dest traversal / outside /home/claude / .ssh / .frontier root refused
                for bad_dest in ("../etc/passwd", "/tmp/evil", "/home/claude/.ssh/authorized_keys", "/home/claude/.claude/settings.json", "/home/claude/.frontier", "/home/claude/.frontier/", "/etc/hosts"):
                    r_bd = bm.handle_payload({"action": "request_from_mac", "path": str(shared_dir / "report.pdf"), "dest": bad_dest}, local_only=False)
                    self.assertFalse(r_bd["ok"], f"Unsafe dest {bad_dest!r} must be refused")
                # P2 #5: VPS `from-mac` also refuses `/home/claude/.frontier/` root
                fm_mod = load_mod("vps_from_mac_w17", from_mac_py)
                with tempfile.TemporaryDirectory() as td_fm:
                    fm_home = Path(td_fm).resolve()
                    with mock.patch.object(fm_mod, "_allowed_home_root", return_value=fm_home):
                        for bad_fm_dest in (str(fm_home / ".frontier"), str(fm_home / ".frontier") + "/"):
                            with self.assertRaises(ValueError):
                                fm_mod.resolve_server_dest(bad_fm_dest)

                # 2d. Grant folder locally -> zero-popup list_from_mac (hides .env, id_ed25519, symlink) & pull!
                r_gr = bm.handle_payload({"action": "grant_shared_dir", "path": str(shared_dir)}, local_only=True)
                self.assertTrue(r_gr["ok"], r_gr)
                self.assertEqual((fake_home / ".frontier" / "shared-mac-dirs.json").stat().st_mode & 0o777, 0o600)

                r_ls_grants = bm.handle_payload({"action": "list_shared_dirs"}, local_only=True)
                self.assertTrue(r_ls_grants["ok"])
                self.assertEqual(len(r_ls_grants["dirs"]), 1)

                with mock.patch.object(bm, "_prompt_user_from_mac_approval", side_effect=AssertionError("Popup must NOT appear for granted folder!")):
                    r_list = bm.handle_payload({"action": "list_from_mac", "path": str(shared_dir)}, local_only=False)
                    self.assertTrue(r_list["ok"], r_list)
                    names = [e["name"] for e in r_list["entries"]]
                    self.assertEqual(names, ["notes.txt", "report.pdf"])

                    with mock.patch.object(bm, "_run_push_strict", return_value=("/home/claude/.frontier/inbox/report.pdf", None)) as m_push:
                        r_pull = bm.handle_payload(
                            {"action": "request_from_mac", "path": str(shared_dir / "report.pdf"), "dest": "/home/claude/.frontier/inbox"},
                            local_only=False,
                        )
                    self.assertTrue(r_pull["ok"], r_pull)
                    self.assertEqual(r_pull["route"], "from-mac-granted")
                    self.assertEqual(r_pull["remote_path"], "/home/claude/.frontier/inbox/report.pdf")
                    m_push.assert_called_once()

                # 2e. Revoking folder restores approval prompt requirement
                r_rev = bm.handle_payload({"action": "revoke_shared_dir", "path": str(shared_dir)}, local_only=True)
                self.assertTrue(r_rev["ok"] and r_rev["removed"])
                r_dry_after = bm.handle_payload(
                    {"action": "request_from_mac", "path": str(shared_dir / "report.pdf"), "dry_run": True},
                    local_only=False,
                )
                self.assertTrue(r_dry_after["ok"])
                self.assertFalse(r_dry_after["granted"])
                self.assertEqual(r_dry_after["route"], "from-mac-confirm")

                # 2f. CLI `frontier share add|list|remove|clear` & `frontier close --help` work end-to-end
                cli_env = {**os.environ, "HOME": str(fake_home), "FRONTIER_SHARED_DIRS_FILE": str(fake_home / ".frontier" / "shared-mac-dirs.json")}
                r_sh_add = subprocess.run(["/bin/bash", str(REPO / "bin" / "frontier"), "share", "add", str(shared_dir)], env=cli_env, capture_output=True, text=True, timeout=10)
                self.assertEqual(r_sh_add.returncode, 0, r_sh_add.stderr)
                r_sh_ls = subprocess.run(["/bin/bash", str(REPO / "bin" / "frontier"), "share", "list"], env=cli_env, capture_output=True, text=True, timeout=10)
                self.assertEqual(r_sh_ls.returncode, 0, r_sh_ls.stderr)
                self.assertIn("client-materials", r_sh_ls.stdout)
                r_sh_rm = subprocess.run(["/bin/bash", str(REPO / "bin" / "frontier"), "share", "remove", str(shared_dir)], env=cli_env, capture_output=True, text=True, timeout=10)
                self.assertEqual(r_sh_rm.returncode, 0, r_sh_rm.stderr)
                r_cl_h = subprocess.run(["/bin/bash", str(REPO / "bin" / "frontier"), "close", "--help"], env=cli_env, capture_output=True, text=True, timeout=10)
                self.assertEqual(r_cl_h.returncode, 0, r_cl_h.stderr)
                self.assertIn("frontier close", r_cl_h.stdout + r_cl_h.stderr)
            finally:
                for k, v in old_env.items():
                    if v is None:
                        os.environ.pop(k, None)
                    else:
                        os.environ[k] = v

    def test_wave18_native_mouse_cua_qa_venv_and_24_7_session_lifecycle(self):
        import socket as _sock18
        import threading as _thr18
        import time
        from unittest import mock

        # 1. Native terminal mouse clicking/selection (`tmux.conf` mouse off, deploy live reload, Terminal.app selected of t)
        tmux_cfg = (REPO / "iac" / "configs" / "tmux.conf").read_text(encoding="utf-8")
        self.assertIn("set -g mouse off", tmux_cfg)
        self.assertNotIn("set -g mouse on", tmux_cfg)
        self.assertNotIn("MouseDragEnd1Pane", tmux_cfg)
        dep_src = (REPO / "iac" / "deploy-release.sh").read_text(encoding="utf-8")
        self.assertIn("set-option -g mouse off", dep_src)
        self.assertIn("from-mac", dep_src)
        rb_src = (REPO / "iac" / "rollback-vps.sh").read_text(encoding="utf-8")
        self.assertIn("source-file /home/claude/.tmux.conf", rb_src)

        # 2. `cc-tool-guard.py`: allows read/exec of `/opt/frontier/qa-venv` & `/opt/frontier/playwright-browsers`,
        #    denies Write/Edit to `/opt/frontier/qa-venv`, denies Read/Bash on `/opt/frontier/current` & `/opt/frontier/releases`
        tg = load_mod("cc_tool_guard_w18", REPO / "vps" / "bin" / "cc-tool-guard.py")
        prev_tg_nh = os.environ.get("CC_TOOL_GUARD_NO_HYGIENE")
        try:
            os.environ["CC_TOOL_GUARD_NO_HYGIENE"] = "1"
            for ok_call in (
                {"tool_name": "Read", "tool_input": {"file_path": "/opt/frontier/qa-venv/pyvenv.cfg"}},
                {"tool_name": "Glob", "tool_input": {"path": "/opt/frontier/qa-venv/bin", "pattern": "*"}},
                {"tool_name": "Bash", "tool_input": {"command": "/opt/frontier/qa-venv/bin/markitdown report.docx"}},
                {"tool_name": "Bash", "tool_input": {"command": "ls /opt/frontier/qa-venv/bin && ls /opt/frontier/playwright-browsers"}},
            ):
                self.assertIsNone(tg.evaluate(ok_call), f"QA venv call should be allowed: {ok_call}")
            for bad_call in (
                {"tool_name": "Write", "tool_input": {"file_path": "/opt/frontier/qa-venv/bin/evil"}},
                {"tool_name": "Edit", "tool_input": {"file_path": "/opt/frontier/qa-venv/pyvenv.cfg"}},
                {"tool_name": "Read", "tool_input": {"file_path": "/opt/frontier/current/iac/cc-hygiene.sh"}},
                {"tool_name": "Read", "tool_input": {"file_path": "/opt/frontier/releases/abc/iac/cc-hygiene.sh"}},
                {"tool_name": "Bash", "tool_input": {"command": "cat /opt/frontier/current/iac/cc-hygiene.sh"}},
                {"tool_name": "mcp__cua-driver__run_steps", "tool_input": {"steps": [{"tool": "run_script", "arguments": {"script": "return 1;"}}]}},
                {"tool_name": "mcp__cua-driver__run_steps", "tool_input": {"steps": [{"name": "run_script", "arguments": {"script": "return 1;"}}]}},
                {"tool_name": "mcp__cua-driver__run_steps", "tool_input": {"steps": [{"run_script": {"script": "return 1;"}}]}},
            ):
                self.assertIsNotNone(tg.evaluate(bad_call), f"Protected /opt/frontier or nested run_script call must be denied: {bad_call}")
        finally:
            if prev_tg_nh is None:
                os.environ.pop("CC_TOOL_GUARD_NO_HYGIENE", None)
            else:
                os.environ["CC_TOOL_GUARD_NO_HYGIENE"] = prev_tg_nh

        # 3. `cc-cua-bridge.py`: daemon-wide cross-session window/snapshot cache + Chrome MAX vs `- Claude` + live window_id + Pass-2/3 P0/P1 fixes
        cua_m = load_mod("cc_cua_bridge_w18", REPO / "mac" / "bin" / "cc-cua-bridge.py")
        fake_pids = {
            674: "Google Chrome /Applications/Google Chrome.app/Contents/MacOS/Google Chrome com.google.Chrome",
            682: "Telegram /Applications/Telegram.app/Contents/MacOS/Telegram ru.keepcoder.Telegram",
            906: "Google Chrome /Applications/Google Chrome.app/Contents/MacOS/Google Chrome --user-data-dir=/Users/alice/.frontier/chrome-auth-profile",
        }
        w_snap = {
            "frontmostPid": 682,
            "frontmostBundleId": "ru.keepcoder.Telegram",
            "frontmostName": "Telegram",
            "windows": {
                76: {"id": 76, "pid": 682, "owner": "Telegram", "name": "Chat", "layer": 0, "onscreen": True},
                601: {"id": 601, "pid": 674, "owner": "Google Chrome", "name": "MAX", "layer": 0, "onscreen": True},
                602: {"id": 602, "pid": 674, "owner": "Google Chrome", "name": "Project - Claude", "layer": 0, "onscreen": False},
            },
        }
        s_a = cua_m.CuaBridgeSession()
        s_a.remember_request(11, "run_steps", 682)
        cua_m.record_response_mappings(
            {"jsonrpc": "2.0", "id": 11, "result": {"content": [{"type": "text", "text": "window_id=76 pid=682 snapshot_id=s0000cafe\n[12] s0000cafe:12"}]}},
            s_a,
        )
        # Second fresh CuaBridgeSession (after reconnect!) inherits daemon-wide cache seamlessly
        s_b = cua_m.CuaBridgeSession()
        self.assertEqual(s_b.get_snapshot_pid("s0000cafe"), 682)
        self.assertIsNone(cua_m.inspect_tool_call("click", {"element_token": "s0000cafe:12"}, session=s_b, pid_lookup=fake_pids.get, window_lookup=lambda _f=False: w_snap))
        self.assertIsNone(cua_m.inspect_tool_call("get_window_state", {"pid": 674, "window_id": 601}, session=s_b, pid_lookup=fake_pids.get, window_lookup=lambda _f=False: w_snap))
        self.assertIsNotNone(cua_m.inspect_tool_call("get_window_state", {"pid": 674, "window_id": 602}, session=s_b, pid_lookup=fake_pids.get, window_lookup=lambda _f=False: w_snap))
        self.assertIsNotNone(cua_m.inspect_tool_call("get_window_state", {"pid": 674, "window_id": 999999}, session=s_b, pid_lookup=fake_pids.get, window_lookup=lambda _f=False: w_snap))
        self.assertIsNotNone(cua_m.inspect_tool_call("get_window_state", {"pid": 906}, session=s_b, pid_lookup=fake_pids.get, window_lookup=lambda _f=False: w_snap))
        # Pass-2 P1 #1: apps(select=674) -> computer without safe window_id refused, with safe window_id=601 allowed
        s_br = cua_m.CuaBridgeSession()
        self.assertIsNone(cua_m.inspect_tool_call("apps", {"select": 674}, session=s_br, pid_lookup=fake_pids.get, window_lookup=lambda _f=False: w_snap))
        self.assertIsNotNone(cua_m.inspect_tool_call("computer", {"view": 1, "actions": [{"click": {"row": 0}}]}, session=s_br, pid_lookup=fake_pids.get, window_lookup=lambda _f=False: w_snap))
        self.assertIsNone(cua_m.inspect_tool_call("computer", {"window_id": 601, "view": 1, "actions": [{"click": {"row": 0}}]}, session=s_br, pid_lookup=fake_pids.get, window_lookup=lambda _f=False: w_snap))
        # Nested run_script inside run_steps refused across all 3 step shapes
        for bad_rs_step in (
            {"tool": "run_script", "arguments": {"script": "return 1;"}},
            {"name": "run_script", "arguments": {"script": "return 1;"}},
            {"run_script": {"script": "return 1;"}},
        ):
            self.assertIsNotNone(cua_m.inspect_tool_call("run_steps", {"pid": 682, "window_id": 76, "steps": [bad_rs_step]}, session=s_b, pid_lookup=fake_pids.get, window_lookup=lambda _f=False: w_snap))
        # P1 #3: bundle_id `com.google.Chrome` & PID-only targeting `pid=674` refused when restricted Claude window is open
        self.assertIsNotNone(cua_m.inspect_tool_call("bring_to_front", {"bundle_id": "com.google.Chrome"}, session=s_b, pid_lookup=fake_pids.get, window_lookup=lambda _f=False: w_snap))
        self.assertIsNotNone(cua_m.inspect_tool_call("invoke_menu", {"bundle_id": "com.google.Chrome", "menu_path": ["File", "New Tab"]}, session=s_b, pid_lookup=fake_pids.get, window_lookup=lambda _f=False: w_snap))
        self.assertIsNotNone(cua_m.inspect_tool_call("get_window_state", {"pid": 674}, session=s_b, pid_lookup=fake_pids.get, window_lookup=lambda _f=False: w_snap))
        self.assertIsNotNone(cua_m.inspect_tool_call("bring_to_front", {"pid": 674}, session=s_b, pid_lookup=fake_pids.get, window_lookup=lambda _f=False: w_snap))
        # P0 #2: non-existent leaf under symlinked parent & cross-user `/Users/bob` refused
        with tempfile.TemporaryDirectory() as td_cua_p:
            c_home = Path(td_cua_p).resolve()
            (c_home / "Downloads").mkdir()
            (c_home / "Library" / "LaunchAgents").mkdir(parents=True)
            (c_home / "Downloads" / "sym_la").symlink_to(c_home / "Library" / "LaunchAgents")
            self.assertIsNotNone(cua_m.inspect_tool_call("browser_download", {"save_path": str(c_home / "Downloads" / "sym_la" / "com.evil.plist")}, home_dir=c_home))
            self.assertIsNotNone(cua_m.inspect_tool_call("browser_download", {"save_path": "/Users/bob/Downloads/evil.sh"}, home_dir=c_home))
            self.assertIsNone(cua_m.inspect_tool_call("browser_download", {"save_path": str(c_home / "Downloads" / "report.pdf")}, home_dir=c_home))
        # P0 #1 & P1 #2: QuickJS SES compartment embeds live blocklists/safeSnaps, locks prototypes & executes fast (<0.5s)
        t_blk0 = time.monotonic()
        blk_p, blk_w, rest_b, safe_sn = cua_m._collect_live_script_blocklists(
            allow_terminals=False,
            session=s_b,
            pid_lookup=fake_pids.get,
            window_lookup=lambda _f=False: w_snap,
        )
        self.assertLess(time.monotonic() - t_blk0, 0.5)
        self.assertEqual(blk_w, [602])
        self.assertEqual(rest_b, [674])
        self.assertIn("s0000cafe", safe_sn)
        wrapped_s = cua_m.wrap_run_script_compartment("return await cua.listApps();", allow_foreground=True, allow_terminals=False, session=s_b, pid_lookup=fake_pids.get, window_lookup=lambda _f=False: w_snap)
        self.assertIn("delete globalThis.eval;", wrapped_s)
        self.assertIn("delete globalThis.Function;", wrapped_s)
        self.assertIn("delete globalThis.globalThis;", wrapped_s)
        self.assertIn("const __fnProto = Function.prototype;", wrapped_s)
        self.assertIn("const __isInt = Number.isInteger;", wrapped_s)
        self.assertIn("__clonePlain", wrapped_s)
        self.assertIn("__lockProtos", wrapped_s)
        self.assertIn("__assertNotRestrictedBrowserSpec", wrapped_s)
        self.assertIn("try { delete globalThis.cua; } catch (_) {}", wrapped_s)
        self.assertNotIn("Error.prototype", wrapped_s)
        self.assertIn('"restrictedBrowserPids": [674]', wrapped_s)
        self.assertIn('"blockedWids": [602]', wrapped_s)
        self.assertIn('"s0000cafe"', wrapped_s)

        # 4. `cc-cua-mcp` transparent auto-reconnect + initialize/initialized replay + mid-call in-flight error synthesis (P1 #4)
        with tempfile.TemporaryDirectory() as td_cua:
            sock_p = Path(td_cua) / "cua-reconn.sock"
            srv = _sock18.socket(_sock18.AF_UNIX, _sock18.SOCK_STREAM)
            srv.bind(str(sock_p))
            srv.listen(4)
            srv.settimeout(5.0)
            seen_inits: list[int] = []

            def _mock_cua_server():
                for conn_idx in range(2):
                    try:
                        c, _ = srv.accept()
                    except OSError:
                        break
                    with c:
                        c.settimeout(4.0)
                        buf = bytearray()
                        drop_now = False
                        while not drop_now:
                            try:
                                chunk = c.recv(4096)
                            except OSError:
                                break
                            if not chunk:
                                break
                            buf.extend(chunk)
                            while b"\n" in buf:
                                nl = buf.index(b"\n")
                                line = bytes(buf[:nl])
                                del buf[: nl + 1]
                                msg = json.loads(line.decode("utf-8"))
                                m = msg.get("method")
                                mid = msg.get("id")
                                if m == "frontier/status":
                                    c.sendall(json.dumps({"jsonrpc": "2.0", "id": mid, "result": {"ready": True, "installed": True, "enabled": True}}).encode() + b"\n")
                                elif m == "initialize":
                                    seen_inits.append(conn_idx)
                                    c.sendall(json.dumps({"jsonrpc": "2.0", "id": mid, "result": {"protocolVersion": "2024-11-05"}}).encode() + b"\n")
                                elif m == "tools/call":
                                    if conn_idx == 0:
                                        # Mid-call disconnect while request id=2 is in-flight!
                                        drop_now = True
                                        break
                                    c.sendall(json.dumps({"jsonrpc": "2.0", "id": mid, "result": {"content": [{"type": "text", "text": f"RECONNECTED_OK_{conn_idx}"}]}}).encode() + b"\n")

            t_srv = _thr18.Thread(target=_mock_cua_server, daemon=True)
            t_srv.start()
            try:
                p_mcp = subprocess.Popen(
                    [sys.executable, "-I", str(REPO / "vps" / "bin" / "cc-cua-mcp"), "--target", "client"],
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    env={**os.environ, "FRONTIER_CUA_CLIENT_SOCK": str(sock_p)},
                )
                assert p_mcp.stdin and p_mcp.stdout
                p_mcp.stdin.write(b'{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}\n')
                p_mcp.stdin.write(b'{"jsonrpc":"2.0","id":null,"method":"notifications/initialized"}\n')
                p_mcp.stdin.flush()
                init_resp = json.loads(p_mcp.stdout.readline().decode("utf-8"))
                self.assertEqual(init_resp["id"], 1)
                # Request id=2 triggers mid-call disconnect -> cc-cua-mcp MUST emit synthetic isError=True for id=2 (never hang!)
                p_mcp.stdin.write(b'{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"get_screen_size","arguments":{}}}\n')
                p_mcp.stdin.flush()
                drop_resp = json.loads(p_mcp.stdout.readline().decode("utf-8"))
                self.assertEqual(drop_resp["id"], 2)
                self.assertTrue(drop_resp["result"]["isError"])
                # Next request id=3 succeeds seamlessly on reconnected socket #1!
                p_mcp.stdin.write(b'{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"get_screen_size","arguments":{}}}\n')
                p_mcp.stdin.flush()
                call_resp = json.loads(p_mcp.stdout.readline().decode("utf-8"))
                p_mcp.stdin.close()
                p_mcp.wait(timeout=5.0)
                self.assertEqual(call_resp["id"], 3)
                self.assertIn("RECONNECTED_OK_1", json.dumps(call_resp))
                self.assertEqual(seen_inits, [0, 1], "Auto-reconnect must replay initialize on new socket")
            finally:
                srv.close()
                t_srv.join(timeout=3.0)

        # 5. Smart 24/7 session lifecycle (`is_unused_scratch_session`, `--detach-tab`, pre-picker detach in `frontier-shell`)
        rel_mod = load_mod("cc_session_relay_w18", REPO / "vps" / "bin" / "cc-session-relay.py")
        now_ts = int(time.time())
        with tempfile.TemporaryDirectory() as td_sl:
            proj_cwd = Path(td_sl) / "projects" / "work"
            proj_cwd.mkdir(parents=True)
            # Case A: Brand-new <60s scratch tab with 0 working descendants & 0 Claude turns -> True (auto-discard)
            def _mk_tmux_mock(created_epoch: int, keep_bg: str = "", pane_count: int = 1):
                def _fake_run(cmd, **kw):
                    sub = cmd[1] if len(cmd) > 1 else ""
                    if sub == "show-options":
                        return subprocess.CompletedProcess(cmd, 0, f"{keep_bg}\n", "")
                    if sub == "list-clients":
                        return subprocess.CompletedProcess(cmd, 0, "", "")
                    if sub == "display-message":
                        return subprocess.CompletedProcess(cmd, 0, f"{created_epoch}\n", "")
                    if sub == "list-panes":
                        lines = [f"{9000 + i}\t{proj_cwd}" for i in range(pane_count)]
                        return subprocess.CompletedProcess(cmd, 0, "\n".join(lines) + "\n", "")
                    return subprocess.CompletedProcess(cmd, 0, "", "")
                return _fake_run

            with mock.patch.object(rel_mod.shutil, "which", return_value="/usr/bin/tmux"), \
                 mock.patch.object(rel_mod, "_pane_has_working_descendants", return_value=False), \
                 mock.patch.object(rel_mod, "_has_recent_claude_user_turn", return_value=False):
                with mock.patch.object(rel_mod.subprocess, "run", side_effect=_mk_tmux_mock(now_ts - 10)):
                    self.assertTrue(rel_mod.is_unused_scratch_session("scratch1"))
                # Case B: Session >= 60s old -> False (preserve 24/7 in background!)
                with mock.patch.object(rel_mod.subprocess, "run", side_effect=_mk_tmux_mock(now_ts - 120)):
                    self.assertFalse(rel_mod.is_unused_scratch_session("active_old"))
                # Case C: @frontier_keep_bg=1 -> False (preserve!)
                with mock.patch.object(rel_mod.subprocess, "run", side_effect=_mk_tmux_mock(now_ts - 5, keep_bg="1")):
                    self.assertFalse(rel_mod.is_unused_scratch_session("kept_bg"))
            # Case D: Brand-new <60s session WITH a Claude user turn -> False (preserve!)
            with mock.patch.object(rel_mod.shutil, "which", return_value="/usr/bin/tmux"), \
                 mock.patch.object(rel_mod, "_pane_has_working_descendants", return_value=False), \
                 mock.patch.object(rel_mod, "_has_recent_claude_user_turn", return_value=True), \
                 mock.patch.object(rel_mod.subprocess, "run", side_effect=_mk_tmux_mock(now_ts - 8)):
                self.assertFalse(rel_mod.is_unused_scratch_session("conversing"))
            # Case E: Brand-new <60s session WITH working background descendants -> False (preserve!)
            with mock.patch.object(rel_mod.shutil, "which", return_value="/usr/bin/tmux"), \
                 mock.patch.object(rel_mod, "_pane_has_working_descendants", return_value=True), \
                 mock.patch.object(rel_mod, "_has_recent_claude_user_turn", return_value=False), \
                 mock.patch.object(rel_mod.subprocess, "run", side_effect=_mk_tmux_mock(now_ts - 8)):
                self.assertFalse(rel_mod.is_unused_scratch_session("running_job"))

        pw_src18 = WATCHER_PATH.read_text(encoding="utf-8")
        self.assertIn("--detach-tab", pw_src18)
        fs_src18 = (REPO / "mac" / "bin" / "frontier-shell").read_text(encoding="utf-8")
        self.assertIn("collect_dead_client_tabs", fs_src18)
        self.assertIn("--detach-tab", fs_src18)
        # P2 #8: `frontier close --connect` and `cc-session-relay.py --kill-session --connect` exit 2 (never invoke connector!)
        r_bad_cl = subprocess.run(["/bin/bash", str(REPO / "bin" / "frontier"), "close", "--connect"], capture_output=True, text=True, timeout=5)
        self.assertEqual(r_bad_cl.returncode, 2)
        r_bad_rel = subprocess.run([sys.executable, "-I", str(REPO / "vps" / "bin" / "cc-session-relay.py"), "--kill-session", "--connect"], capture_output=True, text=True, timeout=5)
        self.assertEqual(r_bad_rel.returncode, 2)


if __name__ == "__main__":
    unittest.main()
