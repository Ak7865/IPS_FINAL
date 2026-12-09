#!/usr/bin/env python3
"""Authenticate KRAP3 API traffic before it reaches the teammate API binary."""

from __future__ import annotations

from http.client import HTTPConnection
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import secrets
import threading
from urllib.error import URLError
from urllib.parse import urlsplit
from urllib.request import Request, urlopen


HOST = "0.0.0.0"
PORT = int(os.environ.get("IPS_AUTH_GATEWAY_PORT", "8080"))
KRAP3_API_PORT = int(os.environ.get("KRAP3_API_PORT", "8081"))
KRAP3_API_URL = f"http://127.0.0.1:{KRAP3_API_PORT}"
DISCOVERY_URL = os.environ.get("DISCOVERY_URL", "http://discovery:8090").rstrip("/")
NODE_ID = os.environ.get("NODE_ID", "")
NODE_ORG = os.environ.get("ORG_NAME", "")
NODE_TOKENS_DIR = Path(os.environ.get("IPS_AUTH_NODE_TOKENS", "/run/ips-auth-internal"))
ALLOW_BOOTSTRAP = os.environ.get("IPS_ALLOW_BOOTSTRAP", "true").strip().lower() != "false"
ALLOW_CHANNEL_FIRST_REGISTER = os.environ.get("IPS_ALLOW_CHANNEL_FIRST_REGISTER", "false").strip().lower() == "true"
MAX_BODY = 1_048_576
NODE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$")
SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}


def _cookie_suffix(node_id: str) -> str:
    sanitized = re.sub(r"[^A-Za-z0-9_]", "_", node_id).strip("_")
    return f"_{sanitized}" if sanitized else ""


COOKIE_SUFFIX = _cookie_suffix(NODE_ID)
COOKIE_SESSION = f"ips_session{COOKIE_SUFFIX}"
COOKIE_CSRF = f"ips_csrf{COOKIE_SUFFIX}"
FORWARD_HEADERS = {"accept", "content-type", "range", "if-none-match", "if-modified-since"}
RESPONSE_HEADERS = {"cache-control", "content-disposition", "content-type", "etag", "last-modified"}


def _load_internal_token() -> str:
    if not NODE_ID_RE.fullmatch(NODE_ID):
        raise RuntimeError("NODE_ID is required for the auth gateway")
    token = (NODE_TOKENS_DIR / f"{NODE_ID}.token").read_text(encoding="utf-8").strip()
    if len(token) < 32:
        raise RuntimeError(f"Internal auth token for {NODE_ID} is missing or too short")
    return token


INTERNAL_TOKEN = _load_internal_token()
BOOTSTRAP_LOCK = threading.Lock()


class GatewayError(Exception):
    def __init__(self, status: int, code: str, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message


class AuthGatewayHandler(BaseHTTPRequestHandler):
    server_version = "IPSAuthGateway/1.0"
    protocol_version = "HTTP/1.0"

    def do_GET(self) -> None:
        parsed = urlsplit(self.path)
        if parsed.path == "/healthz":
            status, response, _ = self._auth_call("/internal/health", {}, method="GET", send_response=False)
            if status >= 400:
                self._send_error(503, "krap3_auth_unavailable", "The KRAP3 account backend is not ready.")
                return
            self._send(200, {"status": "ready", "component": "ips-auth-gateway"})
            return
        if parsed.path == "/_internal/session":
            if self.client_address[0] not in {"127.0.0.1", "::1"}:
                self._send_error(404, "not_found", "Route not found.")
                return
            self._internal_session()
            return
        if parsed.path == "/api/auth/me":
            status, response, _ = self._auth_call("/internal/validate", self._auth_payload(require_csrf=False), send_response=False)
            if status < 400 and isinstance(response, dict):
                response["csrfCookieName"] = COOKIE_CSRF
            self._send(status, response)
            return
        if parsed.path == "/api/auth/channels":
            self._auth_call("/internal/channels", {}, method="GET")
            return
        if parsed.path == "/api/auth/context":
            self._send(200, {
                "nodeId": NODE_ID,
                "orgName": NODE_ORG,
                "bootstrapAllowed": ALLOW_BOOTSTRAP,
                "allowChannelFirstRegister": ALLOW_CHANNEL_FIRST_REGISTER,
                "csrfCookieName": COOKIE_CSRF,
            })
            return
        if parsed.path == "/api/auth/pending":
            self._auth_call("/internal/pending", {}, method="GET", session_header=self._session_token())
            return
        self._protected_proxy("GET")

    def do_HEAD(self) -> None:
        if urlsplit(self.path).path == "/healthz":
            self._send(200, {"status": "ready", "component": "ips-auth-gateway"}, head_only=True)
            return
        self._protected_proxy("HEAD")

    def do_POST(self) -> None:
        try:
            self._dispatch_post()
        except GatewayError as exc:
            self._send_error(exc.status, exc.code, exc.message)
        except (OSError, TimeoutError, ConnectionError):
            self._send_error(503, "upstream_unavailable", "A required local service is unavailable.")

    def _dispatch_post(self) -> None:
        path = urlsplit(self.path).path
        if path == "/api/auth/register":
            if not self._check_origin():
                self._send_error(403, "origin_invalid", "Cross-site registration is not allowed.")
                return
            payload = self._read_json()
            with BOOTSTRAP_LOCK:
                if payload.get("bootstrapToken"):
                    if not ALLOW_BOOTSTRAP:
                        self._send_error(403, "bootstrap_disabled_on_peer_node", "Bootstrap tokens are only for the first node. Register using an Approval Channel.")
                        return
                    status, response, _ = self._auth_call("/internal/bootstrap-check", {"bootstrapToken": payload["bootstrapToken"]}, send_response=False)
                    if status >= 400:
                        self._send(status, response)
                        return
                    self._ensure_local_organization(allow_create=True)
                else:
                    self._ensure_local_organization(
                        allow_create=(ALLOW_CHANNEL_FIRST_REGISTER and bool(str(payload.get("channelName") or "").strip()))
                    )
                self._auth_call("/internal/register", payload)
            return
        if path == "/api/auth/login":
            if not self._check_origin():
                self._send_error(403, "origin_invalid", "Cross-site sign-in is not allowed.")
                return
            self._login()
            return
        if path == "/api/auth/logout":
            if not self._check_origin():
                self._send_error(403, "origin_invalid", "Cross-site sign-out is not allowed.")
                return
            self._logout()
            return
        if path == "/api/auth/approve":
            if not self._check_origin():
                self._send_error(403, "origin_invalid", "Cross-site approval is not allowed.")
                return
            payload = self._read_json()
            payload.update(self._auth_payload(require_csrf=True))
            self._auth_call("/internal/approve", payload)
            return
        self._protected_proxy("POST")

    def do_PUT(self) -> None:
        self._protected_proxy("PUT")

    def do_PATCH(self) -> None:
        self._protected_proxy("PATCH")

    def do_DELETE(self) -> None:
        self._protected_proxy("DELETE")

    def do_OPTIONS(self) -> None:
        self.send_response(204)
        self.send_header("Allow", "GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def _protected_proxy(self, method: str) -> None:
        parsed = urlsplit(self.path)
        if not (parsed.path == "/api" or parsed.path.startswith("/api/")):
            self._send_error(404, "not_found", "Route not found.")
            return
        if parsed.path in {"/api/register", "/api/login"}:
            self._send_error(410, "legacy_auth_disabled", "Use the email account endpoints under /api/auth.")
            return
        try:
            if method not in SAFE_METHODS and not self._check_origin():
                raise GatewayError(403, "origin_invalid", "Cross-site API updates are not allowed.")
            user = self._validate_session(require_csrf=method not in SAFE_METHODS)
            if parsed.path in {"/api/channels/create", "/api/channels/admin/requests", "/api/channels/admin/vote"}:
                if not isinstance(user, dict) or user.get("isAdmin") is not True:
                    raise GatewayError(403, "not_channel_admin", "This account is not authorized for channel administration.")
            body = self._read_body() if method in {"POST", "PUT", "PATCH"} else b""
            if parsed.path == "/api/channels/admin/vote" and not self._authorize_channel_vote(body):
                return
            self._proxy_krap3(method, parsed.path, parsed.query, body)
        except GatewayError as exc:
            self._send_error(exc.status, exc.code, exc.message)

    def _login(self) -> None:
        payload = self._read_json()
        status, response, _ = self._auth_call("/internal/login", payload, send_response=False)
        if status >= 400:
            self._send(status, response)
            return
        token = response.pop("sessionToken", None)
        csrf = response.get("csrfToken")
        if not isinstance(token, str) or not isinstance(csrf, str):
            self._send_error(502, "auth_response_invalid", "The account service returned an invalid session.")
            return
        ttl = int(os.environ.get("IPS_AUTH_SESSION_TTL_SECONDS", "28800"))
        secure = "; Secure" if os.environ.get("IPS_AUTH_COOKIE_SECURE", "false").lower() == "true" else ""
        response["csrfCookieName"] = COOKIE_CSRF
        self._send(
            status,
            response,
            extra_headers=[
                ("Set-Cookie", f"{COOKIE_SESSION}={token}; Path=/; Max-Age={ttl}; HttpOnly; SameSite=Strict{secure}"),
                ("Set-Cookie", f"{COOKIE_CSRF}={csrf}; Path=/; Max-Age={ttl}; SameSite=Strict{secure}"),
            ],
        )

    def _ensure_local_organization(self, allow_create: bool) -> None:
        try:
            with urlopen(f"http://127.0.0.1:{KRAP3_API_PORT}/api/status", timeout=3) as response:
                status = json.loads(response.read(MAX_BODY))
        except (OSError, TimeoutError, json.JSONDecodeError):
            raise GatewayError(503, "krap3_api_unavailable", "The local KRAP3 API is not ready.")
        if status.get("registered") is True:
            if str(status.get("orgName", "")).casefold() != NODE_ORG.casefold():
                raise GatewayError(409, "node_organization_mismatch", "This node is registered to a different organization.")
            return
        if not allow_create:
            raise GatewayError(409, "bootstrap_required", "This node needs its one-time operator bootstrap account first.")
        secret = secrets.token_urlsafe(48)
        body = json.dumps({"orgName": NODE_ORG, "password": secret}, separators=(",", ":")).encode("utf-8")
        request = Request(
            f"http://127.0.0.1:{KRAP3_API_PORT}/api/register",
            data=body,
            headers={"Content-Type": "application/json", "Accept": "application/json"},
            method="POST",
        )
        try:
            with urlopen(request, timeout=5) as response:
                result = json.loads(response.read(MAX_BODY))
                if response.status >= 400 or result.get("success") is not True:
                    raise GatewayError(503, "krap3_registration_failed", "KRAP3 organization setup did not complete.")
        except URLError as exc:
            if hasattr(exc, "code") and int(exc.code) < 500:
                raise GatewayError(409, "krap3_registration_rejected", "KRAP3 organization setup was rejected.")
            raise GatewayError(503, "krap3_registration_failed", "KRAP3 organization setup did not complete.")
        except (OSError, TimeoutError, json.JSONDecodeError):
            raise GatewayError(503, "krap3_registration_failed", "KRAP3 organization setup did not complete.")

    def _logout(self) -> None:
        payload = self._auth_payload(require_csrf=True)
        status, response, _ = self._auth_call("/internal/logout", payload, send_response=False)
        if status < 400:
            secure = "; Secure" if os.environ.get("IPS_AUTH_COOKIE_SECURE", "false").lower() == "true" else ""
            self._send(status, response, extra_headers=[
                ("Set-Cookie", f"{COOKIE_SESSION}=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict{secure}"),
                ("Set-Cookie", f"{COOKIE_CSRF}=; Path=/; Max-Age=0; SameSite=Strict{secure}"),
            ])
        else:
            self._send(status, response)

    def _internal_session(self) -> None:
        try:
            require_csrf = "require_csrf=1" in urlsplit(self.path).query
            status, response, _ = self._auth_call("/internal/validate", self._auth_payload(require_csrf), send_response=False)
            self._send(status, response)
        except GatewayError as exc:
            self._send_error(exc.status, exc.code, exc.message)

    def _validate_session(self, require_csrf: bool) -> dict:
        status, response, _ = self._auth_call("/internal/validate", self._auth_payload(require_csrf), send_response=False)
        if status >= 400:
            raise GatewayError(status, response.get("error", "session_invalid"), response.get("message", "Sign in to continue."))
        return response.get("user", {})

    def _authorize_channel_vote(self, body: bytes) -> bool:
        try:
            payload = json.loads(body or b"{}")
        except (json.JSONDecodeError, UnicodeDecodeError):
            self._send_error(400, "invalid_json", "Request body must be valid JSON.")
            return False
        request_id = payload.get("requestId")
        if not isinstance(request_id, str) or not request_id:
            self._send_error(400, "request_id_required", "A channel join request ID is required.")
            return False
        try:
            user = self._validate_session(require_csrf=False)
            user_org = user.get("orgName") if isinstance(user, dict) else None
            if not isinstance(user, dict) or user.get("isAdmin") is not True:
                self._send_error(403, "not_channel_admin", "This account is not authorized to vote on channel requests.")
                return False
            if not isinstance(user_org, str) or user_org.casefold() != NODE_ORG.casefold():
                self._send_error(403, "node_organization_mismatch", "This account is not linked to the node organization.")
                return False
            headers = {
                "Accept": "application/json",
                "X-IPS-Node-ID": NODE_ID,
                "X-IPS-Node-Org": NODE_ORG,
                "X-IPS-Internal-Token": INTERNAL_TOKEN,
            }
            request = Request(f"{DISCOVERY_URL}/api/channels/join-requests", headers=headers)
            with urlopen(request, timeout=3) as response:
                result = json.loads(response.read(2 * 1024 * 1024))
            requests = result.get("requests", []) if isinstance(result, dict) else []
            allowed = isinstance(requests, list) and any(
                isinstance(item, dict) and item.get("requestId") == request_id for item in requests
            )
            if not allowed:
                self._send_error(403, "not_channel_admin", "This organization is not an admin for that channel request.")
                return False
            return True
        except (OSError, URLError, TimeoutError, json.JSONDecodeError):
            self._send_error(503, "discovery_unavailable", "Channel-admin authorization could not be verified.")
            return False
        except GatewayError as exc:
            self._send_error(exc.status, exc.code, exc.message)
            return False

    def _auth_payload(self, require_csrf: bool) -> dict:
        payload = {"sessionToken": self._session_token(), "requireCsrf": require_csrf}
        csrf = self.headers.get("X-CSRF-Token", "") if require_csrf else self._cookie_value(COOKIE_CSRF)
        if csrf:
            payload["csrfToken"] = csrf
        return payload

    def _session_token(self) -> str:
        return self._cookie_value(COOKIE_SESSION)

    def _cookie_value(self, name: str) -> str:
        cookie = SimpleCookie()
        try:
            cookie.load(self.headers.get("Cookie", ""))
        except Exception:
            return ""
        morsel = cookie.get(name)
        return morsel.value if morsel else ""

    def _auth_call(self, path: str, payload: dict, method: str = "POST", send_response: bool = True,
                   session_header: str | None = None) -> tuple[int, dict, list[tuple[str, str]]]:
        body = json.dumps(payload, separators=(",", ":")).encode("utf-8") if method != "GET" else None
        headers = {
            "Accept": "application/json",
            "X-IPS-Node-ID": NODE_ID,
            "X-IPS-Node-Org": NODE_ORG,
            "X-IPS-Internal-Token": INTERNAL_TOKEN,
        }
        if body is not None:
            headers["Content-Type"] = "application/json"
        if session_header is not None:
            headers["X-IPS-Session-Token"] = session_header
        request = Request(f"{KRAP3_API_URL}{path}", data=body, headers=headers, method=method)
        try:
            with urlopen(request, timeout=5) as response:
                status = response.status
                data = json.loads(response.read(MAX_BODY))
        except URLError as exc:
            reason = getattr(exc, "reason", None)
            if hasattr(exc, "code"):
                status = int(exc.code)
                try:
                    data = json.loads(exc.read(MAX_BODY))
                except Exception:
                    data = {"error": "auth_service_error", "message": "Account service returned an invalid response."}
            else:
                status = 503
                data = {"error": "auth_service_unavailable", "message": f"Account service unavailable ({type(reason).__name__})."}
        except (OSError, TimeoutError, json.JSONDecodeError):
            status = 503
            data = {"error": "auth_service_unavailable", "message": "Account service is temporarily unavailable."}
        if not isinstance(data, dict):
            status = 502
            data = {"error": "auth_response_invalid", "message": "Account service returned an invalid response."}
        if send_response:
            self._send(status, data)
        return status, data, []

    def _check_origin(self) -> bool:
        origin = self.headers.get("Origin")
        if not origin:
            return False
        parsed_origin = urlsplit(origin)
        if parsed_origin.scheme not in {"http", "https"} or not parsed_origin.netloc or parsed_origin.path not in {"", "/"}:
            return False
        if self.client_address[0] in {"127.0.0.1", "::1"}:
            expected_host = self.headers.get("X-Forwarded-Host", "")
            expected_proto = self.headers.get("X-Forwarded-Proto", "http")
        else:
            expected_host = self.headers.get("Host", "")
            expected_proto = "https" if self.headers.get("X-Forwarded-Proto") == "https" else "http"
        return bool(expected_host) and parsed_origin.netloc.casefold() == expected_host.casefold() and parsed_origin.scheme == expected_proto

    def _read_body(self) -> bytes:
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            raise GatewayError(400, "invalid_content_length", "Invalid request length.")
        if length < 0 or length > MAX_BODY:
            raise GatewayError(413, "request_too_large", "Request body exceeds the configured limit.")
        return self.rfile.read(length) if length else b""

    def _read_json(self) -> dict:
        try:
            value = json.loads(self._read_body() or b"{}")
        except (json.JSONDecodeError, UnicodeDecodeError):
            raise GatewayError(400, "invalid_json", "Request body must be valid JSON.")
        if not isinstance(value, dict):
            raise GatewayError(400, "invalid_json", "Request body must be a JSON object.")
        return value

    def _proxy_krap3(self, method: str, path: str, query: str, body: bytes) -> None:
        upstream_path = path + (f"?{query}" if query else "")
        headers = {name: value for name, value in self.headers.items() if name.lower() in FORWARD_HEADERS}
        if body:
            headers["Content-Length"] = str(len(body))
        connection = HTTPConnection("127.0.0.1", KRAP3_API_PORT, timeout=10)
        try:
            connection.request(method, upstream_path, body=body or None, headers=headers)
            response = connection.getresponse()
            is_sse = path == "/api/ledger/events" and response.status < 400
            payload_bytes = b"" if (is_sse or method == "HEAD") else response.read()
            self.send_response(response.status)
            for name, value in response.getheaders():
                if name.lower() in RESPONSE_HEADERS and name.lower() != "content-length":
                    self.send_header(name, value)
            if is_sse:
                self.send_header("Cache-Control", "no-cache")
                self.send_header("Connection", "close")
            elif response.getheader("Content-Length") is not None:
                self.send_header("Content-Length", response.getheader("Content-Length"))
            elif method != "HEAD":
                self.send_header("Content-Length", str(len(payload_bytes)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            if method != "HEAD":
                if is_sse:
                    while True:
                        chunk = response.read1(4096)
                        if not chunk:
                            break
                        self.wfile.write(chunk)
                        self.wfile.flush()
                else:
                    self.wfile.write(payload_bytes)
        except (OSError, TimeoutError, ConnectionError):
            self._send_error(502, "krap3_api_unavailable", "KRAP3 API is temporarily unavailable.")
        finally:
            connection.close()

    def _send_error(self, status: int, code: str, message: str) -> None:
        self._send(status, {"error": code, "message": message})

    def _send(self, status: int, payload: dict, extra_headers: list[tuple[str, str]] | None = None,
              head_only: bool = False) -> None:
        body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        for name, value in extra_headers or []:
            self.send_header(name, value)
        self.end_headers()
        if not head_only:
            self.wfile.write(body)

    def log_message(self, format_string: str, *args: object) -> None:
        # Do not log query strings, cookies, request bodies, emails, or tokens.
        print(f"ips-auth-gateway {self.client_address[0]} {self.command} {urlsplit(self.path).path}", flush=True)


if __name__ == "__main__":
    server = ThreadingHTTPServer((HOST, PORT), AuthGatewayHandler)
    server.daemon_threads = True
    print(f"IPS auth gateway for {NODE_ID} listening on {PORT}", flush=True)
    server.serve_forever()
