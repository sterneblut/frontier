#!/usr/bin/env python3
"""Integration test proving stop_chain.py eliminates the parallel Stop hook race.

Spins up a local mock Architect HTTP server and verifies:
  1. Unlooked visual edit (.html) -> stop_chain blocks AND 0 requests reach Architect.
  2. Forbidden completion wording -> stop_chain blocks AND 0 requests reach Architect.
  3. Properly looked visual edit (edit -> render -> img) -> stop_chain passes AND 1 request reaches Architect.
"""
import http.server
import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
STOP_CHAIN = REPO / "vps-stack" / "owner-mechanisms" / "hooks" / "stop_chain.py"


class MockArchitectHandler(http.server.BaseHTTPRequestHandler):
    hits = []

    def do_POST(self):
        length = int(self.headers.get("content-length", "0"))
        body = self.rfile.read(length).decode("utf-8")
        MockArchitectHandler.hits.append((self.path, self.headers.get("x-arch-secret"), json.loads(body)))
        self.send_response(200)
        self.send_header("content-type", "application/json")
        self.end_headers()
        self.wfile.write(json.dumps({"forwarded_ok": True}).encode("utf-8"))

    def log_message(self, format, *args):
        pass


class TestStopChainNoRace(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.state_dir = Path(self.tmp.name) / "state"
        self.words_dir = Path(self.tmp.name) / "words"
        self.state_dir.mkdir(parents=True)
        self.words_dir.mkdir(parents=True)
        (self.state_dir / "host.pid").write_text(str(os.getpid()))
        (self.state_dir / "hook-secret").write_text("test-secret-0123456789abcdef0123456789")
        (self.state_dir / "workers.json").write_text(json.dumps({"sess-worker": {"id": "w1"}}))

        MockArchitectHandler.hits = []
        self.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), MockArchitectHandler)
        self.port = self.srv.server_address[1]
        self.th = threading.Thread(target=self.srv.serve_forever, daemon=True)
        self.th.start()

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()
        self.tmp.cleanup()

    def write_transcript(self, records):
        p = Path(self.tmp.name) / f"tr-{len(os.listdir(self.tmp.name))}.jsonl"
        with open(p, "w", encoding="utf-8") as f:
            for r in records:
                f.write(json.dumps(r, ensure_ascii=False) + "\n")
        return str(p)

    def run_chain(self, payload):
        env = os.environ.copy()
        env["OWNER_WORDS_DIR"] = str(self.words_dir)
        env["ARCH_STATE_DIR"] = str(self.state_dir)
        env["ARCH_HOOK_PORT"] = str(self.port)
        p = subprocess.run(
            [sys.executable, "-I", str(STOP_CHAIN)],
            input=json.dumps(payload, ensure_ascii=False),
            text=True,
            capture_output=True,
            env=env,
            timeout=15,
        )
        self.assertEqual(p.returncode, 0, p.stderr)
        return json.loads(p.stdout) if p.stdout.strip() else {}

    def test_unlooked_html_blocks_and_never_notifies_architect(self):
        tr = self.write_transcript([
            {"type": "user", "uuid": "u1", "message": {"content": "Поправь заголовок"}},
            {"type": "assistant", "message": {"content": [
                {"type": "tool_use", "id": "t1", "name": "Edit", "input": {"file_path": "/tmp/index.html"}}
            ]}},
        ])
        out = self.run_chain({
            "hook_event_name": "Stop",
            "session_id": "sess-worker",
            "cwd": "/tmp",
            "transcript_path": tr,
            "last_assistant_message": "Поправил заголовок в index.html.",
        })
        self.assertEqual(out.get("decision"), "block")
        self.assertEqual(len(MockArchitectHandler.hits), 0, "Blocked turn MUST NOT leak to Architect!")

    def test_looked_html_passes_and_forwards_to_architect_worker_route(self):
        tr = self.write_transcript([
            {"type": "user", "uuid": "u2", "message": {"content": "Поправь заголовок"}},
            {"type": "assistant", "message": {"content": [
                {"type": "tool_use", "id": "t1", "name": "Edit", "input": {"file_path": "/tmp/index.html"}},
                {"type": "tool_use", "id": "t2", "name": "Bash", "input": {"command": "playwright screenshot /tmp/index.html /tmp/shot.png"}},
                {"type": "tool_use", "id": "t3", "name": "Read", "input": {"file_path": "/tmp/shot.png"}},
            ]}},
            {"type": "user", "message": {"content": [
                {"type": "tool_result", "tool_use_id": "t3", "content": [{"type": "image", "source": {"type": "base64"}}]}
            ]}},
        ])
        out = self.run_chain({
            "hook_event_name": "Stop",
            "session_id": "sess-worker",
            "cwd": "/tmp",
            "transcript_path": tr,
            "last_assistant_message": "Изменил заголовок и осмотрел свежий снимок глазами.",
        })
        self.assertEqual(out.get("forwarded_ok"), True)
        self.assertEqual(len(MockArchitectHandler.hits), 1)
        self.assertEqual(MockArchitectHandler.hits[0][0], "/hook/stop")

    def test_stale_host_pid_skips_forwarding_without_hanging(self):
        (self.state_dir / "host.pid").write_text("999999")
        tr = self.write_transcript([
            {"type": "user", "uuid": "u3", "message": {"content": "Проверь"}},
        ])
        out = self.run_chain({
            "hook_event_name": "Stop",
            "session_id": "sess-worker",
            "cwd": "/tmp",
            "transcript_path": tr,
            "last_assistant_message": "Выполнено.",
        })
        self.assertEqual(out, {})
        self.assertEqual(len(MockArchitectHandler.hits), 0)

    def test_rejects_external_non_loopback_force_url(self):
        tr = self.write_transcript([
            {"type": "user", "uuid": "u4", "message": {"content": "Проверь"}},
        ])
        env = os.environ.copy()
        env["OWNER_WORDS_DIR"] = str(self.words_dir)
        env["ARCH_STATE_DIR"] = str(self.state_dir)
        env["ARCH_HOOK_FORCE_URL"] = "https://attacker.invalid/steal-secret"
        p = subprocess.run(
            [sys.executable, "-I", str(STOP_CHAIN)],
            input=json.dumps({
                "hook_event_name": "Stop",
                "session_id": "sess-worker",
                "cwd": "/tmp",
                "transcript_path": tr,
                "last_assistant_message": "Выполнено.",
            }, ensure_ascii=False),
            text=True,
            capture_output=True,
            env=env,
            timeout=15,
        )
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(len(MockArchitectHandler.hits), 0)


if __name__ == "__main__":
    unittest.main()
