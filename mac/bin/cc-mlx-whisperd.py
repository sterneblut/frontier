#!/usr/bin/env python3
"""On-demand idle-evicting local Apple Silicon MLX Whisper daemon (`~/.frontier/whisper.sock`).

Keeps the cached offline MLX Whisper weights warm in unified memory across dictations so
voice input skips repeated Python imports and 3 GB weight reloads, then exits cleanly after
10 minutes of inactivity (0 MB idle RAM when not dictating, 0 bytes sent over the network).
"""
from __future__ import annotations

import fcntl
import glob
import json
import os
import queue
import shutil
import signal
import socket
import sys
import threading
import time
from pathlib import Path

FRONTIER_DIR = Path.home() / ".frontier"
SOCK_PATH = Path(os.environ.get("FRONTIER_MLX_SOCK") or (FRONTIER_DIR / "whisper.sock"))
LOCK_PATH = FRONTIER_DIR / "whisper.lock"
IDLE_TTL_S = max(30, int(os.environ.get("FRONTIER_MLX_IDLE_TTL") or "600"))


def find_mlx_python() -> str | None:
    cands: list[str] = []
    which_bin = shutil.which("mlx_whisper")
    if which_bin:
        cands.append(which_bin)
    for pat in (
        "/Library/Frameworks/Python.framework/Versions/*/bin/mlx_whisper",
        str(Path.home() / "Library/Python/*/bin/mlx_whisper"),
        "/opt/homebrew/bin/mlx_whisper",
    ):
        cands.extend(sorted(glob.glob(pat), reverse=True))
    for bin_path in cands:
        if not os.path.isfile(bin_path) or not os.access(bin_path, os.X_OK):
            continue
        try:
            first_line = Path(bin_path).read_text(encoding="utf-8", errors="ignore").splitlines()[0].strip()
        except (OSError, IndexError):
            continue
        if first_line.startswith("#!"):
            shebang = first_line[2:].strip().split()
            if shebang:
                py = shebang[0]
                if os.path.basename(py) == "env" and len(shebang) > 1:
                    py = shutil.which(shebang[1]) or ""
                if py and os.path.isfile(py) and os.access(py, os.X_OK):
                    return py
    return None


def discover_cached_model() -> str | None:
    explicit = (os.environ.get("FRONTIER_MLX_MODEL") or "").strip()
    if explicit:
        return explicit
    hf_hub = Path(os.environ.get("HF_HOME") or (Path.home() / ".cache" / "huggingface")) / "hub"
    if not hf_hub.is_dir():
        return None
    for preferred in (
        "models--mlx-community--whisper-large-v3-turbo",
        "models--mlx-community--whisper-large-v3-mlx",
    ):
        if (hf_hub / preferred).is_dir():
            return preferred[len("models--") :].replace("--", "/", 1)
    for d in sorted(hf_hub.glob("models--mlx-community--whisper-*")):
        if d.is_dir():
            return d.name[len("models--") :].replace("--", "/", 1)
    return None


def ensure_mlx_runtime() -> None:
    os.environ["HF_HUB_OFFLINE"] = "1"
    try:
        import mlx_whisper  # noqa: F401
        return
    except ImportError:
        pass
    if os.environ.get("FRONTIER_MLX_REEXEC") == "1":
        sys.exit(1)
    py = find_mlx_python()
    if not py or os.path.realpath(py) == os.path.realpath(sys.executable):
        sys.exit(1)
    os.environ["FRONTIER_MLX_REEXEC"] = "1"
    os.execv(py, [py, str(Path(__file__).resolve()), *sys.argv[1:]])


def run_daemon() -> int:
    ensure_mlx_runtime()
    model_repo = discover_cached_model()
    if not model_repo:
        return 1

    FRONTIER_DIR.mkdir(parents=True, exist_ok=True)
    os.chmod(FRONTIER_DIR, 0o700)
    lock_fd = os.open(str(LOCK_PATH), os.O_CREAT | os.O_RDWR, 0o600)
    try:
        fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        os.close(lock_fd)
        return 0

    import mlx.core as mx
    import mlx_whisper
    transcribe_mod = sys.modules["mlx_whisper.transcribe"]

    # MLX binds Metal streams per thread: run BOTH model prewarm AND all transcribe() calls
    # on ONE dedicated GPU worker thread so Stream(gpu, N) stays consistent.
    state = {"loaded": False, "error": ""}
    work_q: queue.Queue[tuple[str, str | None, dict, threading.Event] | None] = queue.Queue()

    def mlx_worker() -> None:
        try:
            transcribe_mod.ModelHolder.get_model(model_repo, mx.float16)
            state["loaded"] = True
        except Exception as exc:
            state["error"] = str(exc)

        while True:
            job = work_q.get()
            if job is None:
                break
            audio, lang, result_box, done_ev = job
            t0 = time.monotonic()
            try:
                if not state["loaded"]:
                    transcribe_mod.ModelHolder.get_model(model_repo, mx.float16)
                    state["loaded"] = True
                out = mlx_whisper.transcribe(
                    audio,
                    path_or_hf_repo=model_repo,
                    language=lang,
                    verbose=False,
                )
                text = str((out or {}).get("text") or "").strip()
                result_box.update({
                    "ok": True,
                    "text": text,
                    "ms": int((time.monotonic() - t0) * 1000),
                    "model": model_repo,
                })
            except Exception as exc:
                result_box.update({"ok": False, "error": str(exc)})
            finally:
                done_ev.set()

    worker = threading.Thread(target=mlx_worker, daemon=True)
    worker.start()

    try:
        SOCK_PATH.unlink()
    except FileNotFoundError:
        pass

    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    old_umask = os.umask(0o177)
    try:
        srv.bind(str(SOCK_PATH))
    finally:
        os.umask(old_umask)
    os.chmod(SOCK_PATH, 0o600)
    srv.listen(8)
    srv.settimeout(15.0)

    stop_flag = False
    last_active = time.monotonic()

    def _on_stop(_sig: int, _frame: object) -> None:
        nonlocal stop_flag
        stop_flag = True

    signal.signal(signal.SIGTERM, _on_stop)
    signal.signal(signal.SIGINT, _on_stop)

    try:
        while not stop_flag:
            try:
                conn, _ = srv.accept()
            except socket.timeout:
                if time.monotonic() - last_active >= IDLE_TTL_S:
                    break
                continue
            except OSError:
                break

            last_active = time.monotonic()
            with conn:
                conn.settimeout(5.0)
                buf = bytearray()
                while len(buf) < 16384:
                    try:
                        chunk = conn.recv(4096)
                    except OSError:
                        break
                    if not chunk:
                        break
                    buf.extend(chunk)
                    if b"\n" in chunk:
                        break
                try:
                    req = json.loads(buf.decode("utf-8").strip())
                except Exception:
                    req = {}

                action = str(req.get("action") or "")
                if action == "ping":
                    resp = {"ok": True, "model": model_repo, "loaded": state["loaded"]}
                elif action == "shutdown":
                    resp = {"ok": True}
                    stop_flag = True
                elif action == "transcribe":
                    audio = str(req.get("audio") or "").strip()
                    lang = str(req.get("language") or "").strip() or None
                    if not audio or not os.path.isfile(audio):
                        resp = {"ok": False, "error": "missing audio file"}
                    else:
                        result_box: dict = {}
                        done_ev = threading.Event()
                        work_q.put((audio, lang, result_box, done_ev))
                        if done_ev.wait(timeout=42.0):
                            resp = result_box
                        else:
                            resp = {"ok": False, "error": "transcription timed out"}
                        last_active = time.monotonic()
                else:
                    resp = {"ok": False, "error": "unknown action"}

                try:
                    conn.sendall((json.dumps(resp, ensure_ascii=False) + "\n").encode("utf-8"))
                except OSError:
                    pass
    finally:
        work_q.put(None)
        srv.close()
        try:
            SOCK_PATH.unlink()
        except OSError:
            pass
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_UN)
            os.close(lock_fd)
        except OSError:
            pass
    return 0


def query_daemon(payload: dict, timeout_s: float = 45.0) -> dict | None:
    if not SOCK_PATH.exists():
        return None
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.settimeout(timeout_s)
            s.connect(str(SOCK_PATH))
            s.sendall((json.dumps(payload, ensure_ascii=False) + "\n").encode("utf-8"))
            s.shutdown(socket.SHUT_WR)
            chunks = []
            while True:
                b = s.recv(65536)
                if not b:
                    break
                chunks.append(b)
        raw = b"".join(chunks).decode("utf-8", errors="replace").strip()
        return json.loads(raw) if raw else None
    except Exception:
        return None


def main() -> int:
    args = sys.argv[1:]
    if args and args[0] == "--ping":
        res = query_daemon({"action": "ping"}, timeout_s=1.0)
        if res and res.get("ok"):
            print(json.dumps(res, ensure_ascii=False))
            return 0
        return 1
    if args and args[0] == "--transcribe":
        if len(args) < 2:
            return 2
        audio = args[1]
        lang = args[2] if len(args) > 2 and args[2] else None
        res = query_daemon({"action": "transcribe", "audio": audio, "language": lang}, timeout_s=45.0)
        if res and res.get("ok"):
            print(res.get("text", ""))
            return 0
        if res and res.get("error"):
            print(f"cc-mlx-whisperd: {res['error']}", file=sys.stderr)
        return 1
    if args and args[0] == "--shutdown":
        query_daemon({"action": "shutdown"}, timeout_s=1.5)
        return 0
    return run_daemon()


if __name__ == "__main__":
    sys.exit(main())
