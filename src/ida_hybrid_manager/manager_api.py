from __future__ import annotations

import errno
import ipaddress
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from .host import HOST
from .registry import SessionRegistry

MAX_REQUEST_BYTES = 32 * 1024 * 1024


def _is_loopback_address(value: str) -> bool:
    try:
        return ipaddress.ip_address(value).is_loopback
    except ValueError:
        return False


class ManagerApiServer:
    def __init__(
        self,
        registry: SessionRegistry,
        host: str = "0.0.0.0",
        port: int = 18080,
        api_version: int = 3,
        build_token: str = "",
        op_dispatcher=None,
        session_registered_callback=None,
    ) -> None:
        self.registry = registry
        self.host = host
        self.port = port
        self.api_version = api_version
        self.build_token = build_token
        self.op_dispatcher = op_dispatcher
        self.session_registered_callback = session_registered_callback
        self._httpd: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    def start(self, *, required: bool = False) -> bool:
        registry = self.registry
        op_dispatcher = self.op_dispatcher
        session_registered_callback = self.session_registered_callback

        class Handler(BaseHTTPRequestHandler):
            def _json(self, status: int, payload: dict[str, Any]) -> None:
                body = json.dumps(payload).encode("utf-8")
                try:
                    self.send_response(status)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                except (BrokenPipeError, ConnectionResetError):
                    return

            def do_GET(self) -> None:
                if self.path == "/healthz":
                    self._json(
                        200,
                        {
                            "ok": True,
                            "service": "ida-hybrid-manager",
                            "daemon_api_version": self.server.manager_api_version,
                            "build_token": self.server.manager_build_token,
                            "host_platform": HOST.platform,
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

                if self.path == "/api/sessions/register":
                    try:
                        record = registry.register_session(payload)
                    except (KeyError, TypeError, ValueError) as exc:
                        self._json(400, {"ok": False, "error": str(exc)})
                        return
                    if session_registered_callback is not None:
                        session_registered_callback(record)
                    self._json(200, {"ok": True, "session_id": record.session_id, "heartbeat_interval_sec": 10})
                    return
                if self.path == "/api/sessions/heartbeat":
                    record = registry.heartbeat(payload.get("session_id", ""), payload)
                    if record is None:
                        self._json(404, {"ok": False, "error": "unknown_session"})
                    else:
                        self._json(200, {"ok": True})
                    return
                if self.path == "/api/sessions/unregister":
                    record = registry.unregister(payload.get("session_id", ""), payload.get("reason", ""))
                    if record is None:
                        self._json(404, {"ok": False, "error": "unknown_session"})
                    else:
                        self._json(200, {"ok": True})
                    return
                if self.path.startswith("/api/ops/") and op_dispatcher is not None:
                    if not _is_loopback_address(str(self.client_address[0])):
                        self._json(403, {"ok": False, "error": "operations_require_loopback"})
                        return
                    op_name = self.path.removeprefix("/api/ops/").strip()
                    if not op_name:
                        self._json(404, {"ok": False, "error": "not_found"})
                        return
                    try:
                        result = op_dispatcher(op_name, payload)
                    except Exception as exc:
                        self._json(500, {"ok": False, "error": str(exc)})
                    else:
                        self._json(200, {"ok": True, "result": result})
                    return
                self._json(404, {"ok": False, "error": "not_found"})

            def log_message(self, format: str, *args) -> None:
                return

        try:
            self._httpd = ThreadingHTTPServer((self.host, self.port), Handler)
        except OSError as exc:
            # The manager API is only needed for optional plugin-side registration.
            # Headless manager-owned sessions still work without binding this port.
            if exc.errno == errno.EADDRINUSE:
                if required:
                    raise
                self._httpd = None
                self._thread = None
                return False
            raise
        self._httpd.manager_api_version = self.api_version
        self._httpd.manager_build_token = self.build_token
        self._thread = threading.Thread(target=self._httpd.serve_forever, name="ida-hybrid-manager-api", daemon=True)
        self._thread.start()
        return True

    def stop(self) -> None:
        if self._httpd is not None:
            self._httpd.shutdown()
            self._httpd.server_close()
            self._httpd = None
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None
