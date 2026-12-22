#!/usr/bin/env python3
"""Contract & fail-closed unit tests for cc-hygiene.sh, cc-mac-bridge.py, and cc-port-watcher.py."""
import base64
import hashlib
import importlib.util
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
HYGIENE = REPO / "iac" / "cc-hygiene.sh"
BRIDGE_PATH = REPO / "mac" / "bin" / "cc-mac-bridge.py"
WATCHER_PATH = REPO / "mac" / "bin" / "cc-port-watcher.py"


def load_mod(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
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

            # Dynamic multi-browser quarantine check on macOS (Opera, Vivaldi, Brave) and Linux (~/.config, ~/.mozilla)
            self.assertTrue(watcher.local_quarantine_active(home_dir=td_p, platform_name="darwin"))
            opera_nmh = td_p / "Library/Application Support/com.operasoftware.Opera/NativeMessagingHosts"
            opera_nmh.mkdir(parents=True)
            (opera_nmh / "com.anthropic.claude_browser_extension.json").write_text("{}", encoding="utf-8")
            self.assertFalse(watcher.local_quarantine_active(home_dir=td_p, platform_name="darwin"))

            linux_home = td_p / "linux-home"
            linux_home.mkdir()
            self.assertTrue(watcher.local_quarantine_active(home_dir=linux_home, platform_name="linux"))
            ff_nmh = linux_home / ".mozilla/native-messaging-hosts"
            ff_nmh.mkdir(parents=True)
            (ff_nmh / "com.anthropic.claude_code_browser_extension.json").write_text("{}", encoding="utf-8")
            self.assertFalse(watcher.local_quarantine_active(home_dir=linux_home, platform_name="linux"))

            # Mutagen conflict detection
            mut_ok = "Name: frontier-code\nStatus: Watching for changes\n"
            self.assertEqual(watcher.parse_mutagen_status(mut_ok), "Watching for changes")
            mut_bad = "Name: frontier-code\nStatus: Watching for changes\nConflicts:\n  (alpha) README.md\n"
            self.assertIn("[CONFLICT]", watcher.parse_mutagen_status(mut_bad))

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
                "mutagenStatus": "Watching for changes",
                "quarantineActive": True,
                "mirroredPorts": [3000, 5173],
                "vpsAgentsCount": 2,
                "tmuxSessions": ["frontier", "api"],
                "architectState": "active",
                "diskFreeGb": 84.2,
                "load1": 0.14,
                "updatedAt": "12:00:00",
                "updatedEpoch": int(time.time()),
            }
            (fdir / "runtime-status.json").write_text(json.dumps(sample), encoding="utf-8")
            env = {**os.environ, "HOME": str(td_p), "FRONTIER_LANG": "en"}
            p_human = subprocess.run([str(REPO / "mac" / "bin" / "cc"), "--status"], env=env, text=True, capture_output=True)
            self.assertEqual(p_human.returncode, 0, p_human.stderr)
            self.assertIn("203.0.113.10 (DE)", p_human.stdout)
            self.assertIn(":3000, :5173", p_human.stdout)
            self.assertIn("frontier, api", p_human.stdout)

            p_json = subprocess.run([str(REPO / "mac" / "bin" / "cc"), "--status", "--json"], env=env, text=True, capture_output=True)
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
        for name in ("claude-settings-vps.json", "claude-settings-owner.json"):
            raw = (REPO / "iac" / "configs" / name).read_text(encoding="utf-8")
            raw = raw.replace("__EXPECTED_TZ__", "UTC").replace("__CLAUDE_LANGUAGE__", "english")
            data = json.loads(raw)
            self.assertIn("hooks", data)
            self.assertEqual(data["env"]["TZ"], "UTC")
            if name == "claude-settings-vps.json":
                self.assertNotIn("SessionStart", data["hooks"])
                self.assertIn("UserPromptSubmit", data["hooks"])
                cmds = [h["command"] for grp in data["hooks"]["UserPromptSubmit"] for h in grp["hooks"]]
                self.assertTrue(any("cc-prompt-guard.py" in c for c in cmds))
                self.assertFalse(any("owner_prompt.py" in c for c in cmds))
            else:
                self.assertIn("SessionStart", data["hooks"])
                self.assertIn("UserPromptSubmit", data["hooks"])
                cmds = [h["command"] for grp in data["hooks"]["UserPromptSubmit"] for h in grp["hooks"]]
                self.assertTrue(any("cc-prompt-guard.py" in c for c in cmds))
                self.assertTrue(any("owner_prompt.py" in c for c in cmds))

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
        self.assertIn("frontier push", ctx)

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
            desktop_file = td_p / ".local" / "share" / "applications" / "frontier.desktop"
            self.assertTrue(desktop_file.is_file())
            self.assertIn("Exec=", desktop_file.read_text(encoding="utf-8"))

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

    def test_quarantine_status_active_marker_matches_frontier_connect_gate(self):
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            nmh = td_p / "Library/Application Support/Google/Chrome/NativeMessagingHosts" if os.uname().sysname == "Darwin" else td_p / ".config/google-chrome/NativeMessagingHosts"
            nmh.mkdir(parents=True)
            (nmh / "com.anthropic.claude_browser_extension.json").write_text("{}", encoding="utf-8")
            env = {**os.environ, "HOME": str(td_p)}
            p = subprocess.run(["bash", str(REPO / "mac" / "bin" / "cc-mac-quarantine.sh"), "status"], env=env, text=True, capture_output=True)
            self.assertEqual(p.returncode, 0, p.stderr)
            self.assertIn("[ACTIVE]", p.stdout)
            frontier_src = (REPO / "bin" / "frontier").read_text(encoding="utf-8")
            self.assertIn(r"grep -q '\[ACTIVE\]'", frontier_src)

    def test_port_watcher_multi_project_degraded_mutagen_and_url_handler(self):
        # Reset in_frontier across Identifier / --- boundaries so non-frontier errors never bleed in
        mut_mixed = (
            "--------------------------------------------------------------------------------\n"
            "Name: frontier-app1\n"
            "Status: Watching for changes\n"
            "--------------------------------------------------------------------------------\n"
            "Identifier: sync_other\n"
            "Name: unrelated-sync\n"
            "Status: Halted on root error\n"
            "Conflicts:\n"
            "  (alpha) foo.txt\n"
        )
        self.assertEqual(watcher.parse_mutagen_status(mut_mixed), "Watching for changes")

        # Degraded 2nd frontier project must surface rather than hiding behind 1st project's Watching
        mut_degraded = (
            "Name: frontier-app1\n"
            "Status: Watching for changes\n"
            "---\n"
            "Name: frontier-app2\n"
            "Status: Disconnected\n"
        )
        self.assertEqual(watcher.parse_mutagen_status(mut_degraded), "2 projects (Disconnected)")

        # macOS URL handler must mark quarantine as inactive
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            self.assertTrue(watcher.local_quarantine_active(home_dir=td_p, platform_name="darwin"))
            (td_p / "Applications" / "Claude Code URL Handler.app").mkdir(parents=True)
            self.assertFalse(watcher.local_quarantine_active(home_dir=td_p, platform_name="darwin"))

    def test_claude_plugin_manifests_and_shell_completions(self):
        plugin = json.loads((REPO / ".claude-plugin" / "plugin.json").read_text(encoding="utf-8"))
        self.assertEqual(plugin["name"], "frontier")
        market = json.loads((REPO / ".claude-plugin" / "marketplace.json").read_text(encoding="utf-8"))
        self.assertEqual(market["plugins"][0]["name"], "frontier")
        self.assertTrue((REPO / "skills" / "connect" / "SKILL.md").is_file())
        self.assertTrue((REPO / "skills" / "off" / "SKILL.md").is_file())

        for sh_kind, marker in (("zsh", "#compdef frontier"), ("bash", "complete -F _frontier_completions frontier")):
            p = subprocess.run(
                ["bash", str(REPO / "bin" / "frontier"), "completion", sh_kind],
                text=True,
                capture_output=True,
            )
            self.assertEqual(p.returncode, 0, p.stderr)
            self.assertIn(marker, p.stdout)
            self.assertIn("connect", p.stdout)
            self.assertIn("quarantine", p.stdout)
            self.assertIn("settings", p.stdout)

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
        owner_cfg = json.loads((REPO / "iac" / "configs" / "claude-settings-owner.json").read_text(encoding="utf-8"))
        self.assertTrue(owner_cfg.get("skipAutoPermissionPrompt"))
        self.assertEqual((owner_cfg.get("permissions") or {}).get("defaultMode"), "auto")


if __name__ == "__main__":
    unittest.main()
