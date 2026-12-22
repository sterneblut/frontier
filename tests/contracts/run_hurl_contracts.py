#!/usr/bin/env python3
"""Runs deterministic Hurl HTTP/API contract tests against sapfir-tg-proxy.ts."""
from __future__ import annotations

import http.server
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent.parent
TG_PROXY = REPO / "vps-stack" / "architect-linux" / "src" / "tg-proxy.ts"
HURL_SPEC = REPO / "tests" / "contracts" / "tg_proxy.hurl"
REAL_TOKEN = "777888999:HURL_CONTRACT_TEST_TOKEN_1234567890ABCD"


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class MockTelegramHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        payload = {"ok": True, "seenPath": self.path, "leakedEcho": f"token={REAL_TOKEN}"}
        body = json.dumps(payload).encode("utf-8")
        self.send_response(200)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format, *args):
        pass


def main() -> int:
    hurl_bin = shutil.which("hurl")
    if not hurl_bin:
        print("ERROR: hurl not found in PATH", file=sys.stderr)
        return 2
    bun_bin = shutil.which("bun")
    if not bun_bin:
        print("ERROR: bun not found in PATH", file=sys.stderr)
        return 2

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), MockTelegramHandler)
    up_port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()

    proxy_port = free_port()
    with tempfile.TemporaryDirectory() as td:
        tok = Path(td) / "telegram-bot.token"
        tok.write_text(REAL_TOKEN + "\n", encoding="utf-8")
        os.chmod(tok, 0o600)

        env = os.environ.copy()
        env["TG_PROXY_PORT"] = str(proxy_port)
        env["TG_PROXY_TOKEN_FILE"] = str(tok)
        env["TG_PROXY_UPSTREAM"] = f"http://127.0.0.1:{up_port}"

        proc = subprocess.Popen([bun_bin, str(TG_PROXY)], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        try:
            for _ in range(40):
                try:
                    with socket.create_connection(("127.0.0.1", proxy_port), timeout=0.15):
                        break
                except OSError:
                    time.sleep(0.1)
            r = subprocess.run(
                [
                    hurl_bin, "--test",
                    "--variable", f"proxy_port={proxy_port}",
                    "--variable", f"real_token={REAL_TOKEN}",
                    str(HURL_SPEC),
                ],
                text=True,
            )
            return r.returncode
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    sys.exit(main())
