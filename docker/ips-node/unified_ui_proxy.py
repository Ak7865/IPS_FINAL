#!/usr/bin/env python3
"""Serve the IPS unified static UI and proxy only local node APIs."""

from __future__ import annotations

from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
from urllib.parse import urlsplit


HOST = "0.0.0.0"
PORT = int(os.environ.get("IPS_UNIFIED_UI_PORT", "3001"))
AUTH_GATEWAY_PORT = int(os.environ.get("IPS_AUTH_GATEWAY_PORT", "8080"))
KRAP3_UI_PORT = int(os.environ.get("UI_PORT", "3000"))
COLLECTOR_PORT = int(os.environ.get("SURICATA_COLLECTOR_PORT", "8091"))
AI_ENGINE_URL = os.environ.get("AI_ENGINE_URL", "http://ai-engine:18098").rstrip("/")
AI_ENGINE_TOKEN = os.environ.get("AI_ENGINE_TOKEN", "").strip()
INDEX = Path("/usr/local/share/ips-unified-ui/index.html")
COLLECTOR_READ_PATHS = {
    "/healthz",
    "/api/v1/alerts",
    "/api/v1/flows",
    "/api/v1/inspection",
    "/api/v1/ml-decisions",
    "/api/v1/rules/status",
    "/api/v1/rules/proposals",
    "/api/v1/ai/rules/status",
    "/api/v1/fabric/status",
    "/api/v1/fabric/records",
    "/api/v1/fabric/submissions",
    "/api/v1/role",
    "/api/v1/peer-updates",
}
COLLECTOR_WRITE_PATHS = {
    "/api/v1/role",
    "/api/v1/rules/propose",
    "/api/v1/rules/apply",
    "/api/v1/rules/rollback",
    "/api/v1/peer-updates/approve",
    "/api/v1/ai/rules/deploy",
    "/api/v1/ai/rules/revoke",
}
REQUEST_HEADERS = {
    "accept",
    "authorization",
    "content-type",
    "cookie",
    "x-rule-approval",
    "x-request-id",
    "x-csrf-token",
    "user-agent",
}
RESPONSE_HEADERS = {
    "cache-control",
    "content-disposition",
    "content-length",
    "content-type",
    "etag",
    "last-modified",
    "set-cookie",
}


class UnifiedUIHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"

    def do_HEAD(self) -> None:
        if self.path.split("?", 1)[0] in {"/", "/index.html"}:
            self._serve_index(head_only=True)
            return
        self.send_error(404)

    def do_GET(self) -> None:
        parsed = urlsplit(self.path)
        if parsed.path == "/healthz":
            self._send_json(200, {"status": "ready", "component": "ips-unified-ui"})
            return
        if parsed.path in {"/", "/index.html"}:
            self._serve_index()
            return
        if parsed.path == "/kr3" or parsed.path.startswith("/kr3/"):
            # The unified page already contains the teammate portal workflows.
            # Return through its backend-authenticated login/session boundary.
            self.send_response(302)
            self.send_header("Location", "/")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if parsed.path == "/api" or parsed.path.startswith("/api/"):
            self._proxy("127.0.0.1", AUTH_GATEWAY_PORT, parsed.path, parsed.query, "GET")
            return
        if parsed.path.startswith("/ai/"):
            upstream_path = parsed.path[len("/ai"):]
            if not (upstream_path == "/healthz" or upstream_path.startswith("/api/v1/ai/")):
                self._send_json(404, {"error": "ai_route_not_available"})
                return
            if not self._has_authenticated_session():
                self._send_json(401, {"error": "authentication_required"})
                return
            ai_parsed = urlsplit(AI_ENGINE_URL)
            self._proxy(ai_parsed.hostname or "ai-engine", ai_parsed.port or 18098, upstream_path, parsed.query, "GET")
            return
        if parsed.path.startswith("/collector/"):
            upstream_path = parsed.path[len("/collector"):]
            if upstream_path not in COLLECTOR_READ_PATHS:
                self._send_json(404, {"error": "collector_route_not_available"})
                return
            if not self._has_authenticated_session():
                self._send_json(401, {"error": "authentication_required"})
                return
            self._proxy("127.0.0.1", COLLECTOR_PORT, upstream_path, parsed.query, "GET")
            return
        self.send_error(404)

    def do_POST(self) -> None:
        self._proxy_api_write("POST")

    def do_PUT(self) -> None:
        self._proxy_api_write("PUT")

    def do_PATCH(self) -> None:
        self._proxy_api_write("PATCH")

    def do_DELETE(self) -> None:
        self._proxy_api_write("DELETE")

    def _proxy_api_write(self, method: str) -> None:
        path = urlsplit(self.path).path
        if path == "/api" or path.startswith("/api/"):
            parsed = urlsplit(self.path)
            self._proxy("127.0.0.1", AUTH_GATEWAY_PORT, parsed.path, parsed.query, method)
            return
        if method == "POST" and path.startswith("/ai/"):
            upstream_path = path[len("/ai"):]
            if not upstream_path.startswith("/api/v1/ai/"):
                self._send_json(404, {"error": "ai_route_not_available"})
                return
            if not self._has_authenticated_session(require_csrf=True):
                self._send_json(401, {"error": "authentication_required_or_csrf_invalid"})
                return
            parsed = urlsplit(self.path)
            ai_parsed = urlsplit(AI_ENGINE_URL)
            self._proxy(ai_parsed.hostname or "ai-engine", ai_parsed.port or 18098, upstream_path, parsed.query, method)
            return
        if method == "POST" and path.startswith("/collector/"):
            upstream_path = path[len("/collector"):]
            if upstream_path not in COLLECTOR_WRITE_PATHS:
                self._send_json(404, {"error": "collector_route_not_available"})
                return
            if not self._has_authenticated_session(require_csrf=True):
                self._send_json(401, {"error": "authentication_required_or_csrf_invalid"})
                return
            parsed = urlsplit(self.path)
            self._proxy("127.0.0.1", COLLECTOR_PORT, upstream_path, parsed.query, method)
            return
        self._send_json(405, {"error": "method_not_allowed"})

    def _proxy(self, host: str, port: int, path: str, query: str, method: str) -> None:
        body = b""
        if method in {"POST", "PUT", "PATCH"}:
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                self._send_json(400, {"error": "invalid_content_length"})
                return
            if length < 0 or length > 1_048_576:
                self._send_json(413, {"error": "request_too_large"})
                return
            body = self.rfile.read(length)

        upstream_path = path + (f"?{query}" if query else "")
        headers = {
            name: value
            for name, value in self.headers.items()
            if name.lower() in REQUEST_HEADERS or name.lower() == "origin"
        }
        forwarded_host = self.headers.get("Host", "")
        if forwarded_host:
            headers["X-Forwarded-Host"] = forwarded_host
            headers["X-Forwarded-Proto"] = "http"
        if AI_ENGINE_TOKEN and host == (urlsplit(AI_ENGINE_URL).hostname or "ai-engine") and port == (urlsplit(AI_ENGINE_URL).port or 18098):
            headers["Authorization"] = f"Bearer {AI_ENGINE_TOKEN}"
        if body:
            headers["Content-Length"] = str(len(body))

        connection = HTTPConnection(host, port, timeout=20)
        try:
            connection.request(method, upstream_path, body=body, headers=headers)
            response = connection.getresponse()
            is_sse = path == "/api/ledger/events" and response.status < 400
            self.send_response(response.status)
            for name, value in response.getheaders():
                if name.lower() in RESPONSE_HEADERS and name.lower() != "content-length":
                    self.send_header(name, value)
            if is_sse:
                self.send_header("Cache-Control", "no-cache")
                self.send_header("Connection", "close")
            elif response.getheader("Content-Length"):
                self.send_header("Content-Length", response.getheader("Content-Length"))
            self.end_headers()
            if method == "HEAD":
                return
            if is_sse:
                while True:
                    chunk = response.read1(4096)
                    if not chunk:
                        break
                    self.wfile.write(chunk)
                    self.wfile.flush()
            else:
                self.wfile.write(response.read())
        except (OSError, TimeoutError, ConnectionError) as exc:
            if not self.wfile.closed:
                try:
                    self._send_json(502, {"error": "upstream_unavailable", "reason": type(exc).__name__})
                except (BrokenPipeError, ConnectionError):
                    pass
        finally:
            connection.close()

    def _serve_index(self, head_only: bool = False) -> None:
        try:
            content = INDEX.read_bytes()
        except OSError:
            self._send_json(503, {"error": "ui_asset_unavailable"})
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(content)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        if not head_only:
            self.wfile.write(content)

    def _send_json(self, status: int, payload: dict) -> None:
        body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(body)

    def _has_authenticated_session(self, require_csrf: bool = False) -> bool:
        headers = {}
        cookie = self.headers.get("Cookie")
        if cookie:
            headers["Cookie"] = cookie
        csrf = self.headers.get("X-CSRF-Token")
        if csrf:
            headers["X-CSRF-Token"] = csrf
        connection = HTTPConnection("127.0.0.1", AUTH_GATEWAY_PORT, timeout=3)
        try:
            path = "/_internal/session?require_csrf=1" if require_csrf else "/_internal/session"
            connection.request("GET", path, headers=headers)
            response = connection.getresponse()
            response.read()
            return response.status == 200
        except (OSError, TimeoutError, ConnectionError):
            return False
        finally:
            connection.close()

    def log_message(self, format_string: str, *args: object) -> None:
        # Avoid logging query strings and request bodies from the lab UI.
        print(f"unified-ui {self.client_address[0]} {self.command}", flush=True)


if __name__ == "__main__":
    server = ThreadingHTTPServer((HOST, PORT), UnifiedUIHandler)
    server.daemon_threads = True
    print(f"IPS unified UI listening on {PORT}", flush=True)
    server.serve_forever()
