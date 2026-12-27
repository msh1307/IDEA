from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from .tools import TOOL_DEFINITIONS, call_tool

MAX_REQUEST_BYTES = 32 * 1024 * 1024


class NativeToolServer:
    def __init__(self) -> None:
        self._httpd: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self._tool_lock = threading.Lock()
        self._locks: dict[str, threading.RLock] = {}
        self._locks_guard = threading.Lock()
        self._running = False

    def start(self, host: str, port: int) -> None:
        server = self

        class Handler(BaseHTTPRequestHandler):
            def _json(self, status: int, payload: dict[str, Any]) -> None:
                body = json.dumps(payload).encode("utf-8")
                try:
                    self.send_response(status)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                except (BrokenPipeError, ConnectionAbortedError, ConnectionResetError):
                    pass

            def do_GET(self) -> None:
                if self.path == "/healthz":
                    self._json(200, {"ok": True, "service": "idea-ida", "version": "0.1.0"})
                    return
                if self.path == "/api/tools/list":
                    self._json(
                        200,
                        {
                            "ok": True,
                            "server": {"name": "idea-ida", "version": "0.1.0", "transport": "native-http"},
                            "tools": TOOL_DEFINITIONS,
                        },
                    )
                    return
                self._json(404, {"ok": False, "error": "not_found"})

            def do_POST(self) -> None:
                try:
                    content_length = int(self.headers.get("Content-Length", "0"))
                except (TypeError, ValueError):
                    self._json(400, {"ok": False, "error": "invalid_content_length"})
                    return
                if content_length < 0:
                    self._json(400, {"ok": False, "error": "invalid_content_length"})
                    return
                if content_length > MAX_REQUEST_BYTES:
                    self._json(413, {"ok": False, "error": "request_too_large"})
                    return
                try:
                    payload = json.loads(self.rfile.read(content_length).decode("utf-8")) if content_length else {}
                except (UnicodeDecodeError, json.JSONDecodeError):
                    self._json(400, {"ok": False, "error": "invalid_json"})
                    return
                if not isinstance(payload, dict):
                    self._json(400, {"ok": False, "error": "json_object_required"})
                    return

                if self.path != "/api/tools/call":
                    self._json(404, {"ok": False, "error": "not_found"})
                    return

                tool_name = str(payload.get("tool_name") or "")
                arguments = payload.get("arguments")
                lock_keys = payload.get("lock_keys") or []
                held: list[threading.RLock] = []
                if lock_keys:
                    for key in sorted(set(str(item) for item in lock_keys)):
                        with server._locks_guard:
                            lock = server._locks.get(key)
                            if lock is None:
                                lock = threading.RLock()
                                server._locks[key] = lock
                        lock.acquire()
                        held.append(lock)
                else:
                    server._tool_lock.acquire()
                    held.append(server._tool_lock)
                try:
                    result = call_tool(tool_name, arguments)
                except Exception as exc:
                    self._json(500, {"ok": False, "error": str(exc)})
                    return
                finally:
                    for lock in reversed(held):
                        lock.release()
                self._json(200, {"ok": True, "result": result})

            def log_message(self, format: str, *args) -> None:
                return

        self._httpd = ThreadingHTTPServer((host, port), Handler)
        self._thread = threading.Thread(target=self._httpd.serve_forever, name="idea-ida-http", daemon=True)
        self._thread.start()
        self._running = True

    def stop(self) -> None:
        if self._httpd is not None:
            self._httpd.shutdown()
            self._httpd.server_close()
            self._httpd = None
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None
        self._running = False
