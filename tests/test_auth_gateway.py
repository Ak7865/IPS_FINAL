from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import importlib.util
import json
import os
from pathlib import Path
import sys
import tempfile
import threading
import unittest
from urllib.error import HTTPError
from urllib.request import Request, urlopen
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]


class DiscoveryHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        if self.path.split("?", 1)[0] == "/api/networks":
            body = json.dumps([{"channelName": "alpha-channel", "admins": ["NodeA", "NodeB"]}]).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if self.path.split("?", 1)[0] == "/api/channels/join-requests":
            authorized = (
                self.headers.get("X-IPS-Node-ID") == "node-a"
                and self.headers.get("X-IPS-Node-Org") == "NodeA"
                and self.headers.get("X-IPS-Internal-Token") == "n" * 48
            )
            type(self).received_node_auth = authorized
            status = 200 if authorized else 401
            payload = {"success": True, "requests": [{"requestId": "req-1"}]} if authorized else {"error": "node_unauthorized"}
            body = json.dumps(payload).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        self.send_error(404)

    def log_message(self, *_args) -> None:
        pass


class Krap3Handler(BaseHTTPRequestHandler):
    registered = False
    session_active = False
    login_is_admin = True
    active_user_is_admin = True
    session_token = "s" * 48
    csrf_token = "c" * 48

    def do_GET(self) -> None:
        if self.path == "/api/status":
            payload = {"registered": self.registered, "orgName": "NodeA" if self.registered else ""}
        elif self.path == "/internal/health":
            payload = {"status": "ready"}
        elif self.path == "/internal/channels":
            payload = {"success": True, "channels": [{"channelName": "alpha-channel", "admins": ["NodeA"]}]}
        elif self.path == "/internal/pending":
            payload = {"success": True, "requests": []}
        else:
            payload = {"ok": True, "path": self.path}
        self._send(200, payload)

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(length) or b"{}")
        if self.path == "/api/register":
            type(self).registered = body.get("orgName") == "NodeA" and bool(body.get("password"))
            self._send(201 if self.registered else 400, {"success": self.registered})
        elif self.path == "/internal/bootstrap-check":
            self._send(200 if body.get("bootstrapToken") == "b" * 48 else 403, {"valid": body.get("bootstrapToken") == "b" * 48})
        elif self.path == "/internal/register":
            status = 201 if body.get("bootstrapToken") else 202
            self._send(status, {"success": True, "status": "APPROVED" if status == 201 else "PENDING"})
        elif self.path == "/internal/login":
            type(self).session_active = True
            type(self).active_user_is_admin = type(self).login_is_admin
            self._send(200, {
                "success": True,
                "sessionToken": self.session_token,
                "csrfToken": self.csrf_token,
                "user": {"email": body.get("email", "operator@example.test"), "orgName": "NodeA", "status": "APPROVED", "isAdmin": self.active_user_is_admin},
            })
        elif self.path == "/internal/validate":
            authorized = type(self).session_active and (
                self.headers.get("X-IPS-Session-Token") == self.session_token or body.get("sessionToken") == self.session_token
            )
            csrf_valid = not body.get("requireCsrf") or body.get("csrfToken") == self.csrf_token
            status = 401 if not authorized else (200 if csrf_valid else 403)
            self._send(status, {
                "success": authorized and csrf_valid,
                "csrfToken": body.get("csrfToken"),
                "error": "session_invalid" if not authorized else ("csrf_required" if not csrf_valid else ""),
                "user": {"email": "operator@example.test", "orgName": "NodeA", "status": "APPROVED", "isAdmin": self.active_user_is_admin},
            })
        elif self.path == "/internal/logout":
            type(self).session_active = False
            self._send(200, {"success": True})
        else:
            self._send(200, {"ok": True, "path": self.path})

    def _send(self, status: int, payload: dict) -> None:
        body = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_args) -> None:
        pass


class AuthGatewayTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.temp = tempfile.TemporaryDirectory()
        cls.root = Path(cls.temp.name)
        cls.node_tokens = cls.root / "node-tokens"
        cls.node_tokens.mkdir()
        (cls.node_tokens / "node-a.token").write_text("n" * 48, encoding="utf-8")

        cls.discovery = ThreadingHTTPServer(("127.0.0.1", 0), DiscoveryHandler)
        cls.krap3 = ThreadingHTTPServer(("127.0.0.1", 0), Krap3Handler)
        cls.discovery_thread = threading.Thread(target=cls.discovery.serve_forever, daemon=True)
        cls.krap3_thread = threading.Thread(target=cls.krap3.serve_forever, daemon=True)
        cls.discovery_thread.start()
        cls.krap3_thread.start()

        cls.saved_env = {}
        env_values = {
            "NODE_ID": "node-a",
            "ORG_NAME": "NodeA",
            "IPS_AUTH_NODE_TOKENS": str(cls.node_tokens),
            "DISCOVERY_URL": f"http://127.0.0.1:{cls.discovery.server_port}",
            "KRAP3_API_PORT": str(cls.krap3.server_port),
            "API_PORT": str(cls.krap3.server_port),
            "IPS_AUTH_GATEWAY_PORT": "0",
        }
        for name, value in env_values.items():
            cls.saved_env[name] = os.environ.get(name)
            os.environ[name] = value
        gateway_path = ROOT / "docker" / "ips-node" / "auth_gateway.py"
        gateway_spec = importlib.util.spec_from_file_location("ips_auth_gateway_under_test", gateway_path)
        cls.gateway = importlib.util.module_from_spec(gateway_spec)
        sys.modules[gateway_spec.name] = cls.gateway
        assert gateway_spec.loader is not None
        gateway_spec.loader.exec_module(cls.gateway)
        cls.gateway_server = ThreadingHTTPServer(("127.0.0.1", 0), cls.gateway.AuthGatewayHandler)
        cls.gateway_url = f"http://127.0.0.1:{cls.gateway_server.server_port}"
        cls.gateway_thread = threading.Thread(target=cls.gateway_server.serve_forever, daemon=True)
        cls.gateway_thread.start()

    @classmethod
    def tearDownClass(cls) -> None:
        for server in (cls.gateway_server, cls.discovery, cls.krap3):
            server.shutdown()
            server.server_close()
        for thread in (cls.gateway_thread, cls.discovery_thread, cls.krap3_thread):
            thread.join(timeout=2)
        for name, value in cls.saved_env.items():
            if value is None:
                os.environ.pop(name, None)
            else:
                os.environ[name] = value
        cls.temp.cleanup()

    def request(self, method: str, path: str, payload: dict | None = None, *, cookie: str = "",
                csrf: str = "", with_origin: bool = False):
        headers = {"Accept": "application/json"}
        if cookie:
            headers["Cookie"] = cookie
        if csrf:
            headers["X-CSRF-Token"] = csrf
        if with_origin:
            headers.update({"Origin": "http://ips.test", "X-Forwarded-Host": "ips.test", "X-Forwarded-Proto": "http"})
        body = None
        if payload is not None:
            body = json.dumps(payload).encode()
            headers["Content-Type"] = "application/json"
        request = Request(self.gateway_url + path, data=body, headers=headers, method=method)
        try:
            with urlopen(request, timeout=4) as response:
                return response.status, json.loads(response.read()), response.headers
        except HTTPError as exc:
            return exc.code, json.loads(exc.read()), exc.headers

    def test_gateway_enforces_session_csrf_logout_and_bootstrap(self):
        Krap3Handler.registered = False
        Krap3Handler.session_active = False
        status, body, _ = self.request("GET", "/healthz")
        self.assertEqual(status, 200, body)
        status, body, _ = self.request("GET", "/api/status")
        self.assertEqual(status, 401, body)

        status, body, _ = self.request(
            "POST", "/api/auth/register",
            {"email": "operator@example.test", "password": "test-password-1234",
             "organizationName": "NodeA", "bootstrapToken": "b" * 48},
            with_origin=True,
        )
        self.assertEqual(status, 201, body)
        self.assertTrue(Krap3Handler.registered)

        status, body, headers = self.request(
            "POST", "/api/auth/login", {"email": "operator@example.test", "password": "test-password-1234"},
            with_origin=True,
        )
        self.assertEqual(status, 200, body)
        self.assertEqual(body.get("csrfCookieName"), "ips_csrf_node_a")
        session_cookie = next(value.split(";", 1)[0] for value in headers.get_all("Set-Cookie") if value.startswith("ips_session_node_a="))
        csrf_cookie = next(value.split(";", 1)[0] for value in headers.get_all("Set-Cookie") if value.startswith("ips_csrf_node_a="))
        cookie = f"{session_cookie}; {csrf_cookie}"
        csrf = body["csrfToken"]

        status, body, _ = self.request("GET", "/api/status", cookie=cookie)
        self.assertEqual(status, 200, body)
        self.assertTrue(body["registered"])

        status, body, _ = self.request("POST", "/api/example", {"value": 1}, cookie=cookie, with_origin=True)
        self.assertEqual(status, 403, body)
        self.assertEqual(body["error"], "csrf_required")
        status, body, _ = self.request("POST", "/api/example", {"value": 1}, cookie=cookie, csrf=csrf, with_origin=True)
        self.assertEqual(status, 200, body)

        status, body, _ = self.request("POST", "/api/auth/logout", {}, cookie=cookie, csrf=csrf, with_origin=True)
        self.assertEqual(status, 200, body)
        status, body, _ = self.request("GET", "/api/status", cookie=cookie)
        self.assertEqual(status, 401, body)

    def test_legacy_localstorage_auth_routes_are_disabled(self):
        for path in ("/api/login", "/api/register"):
            status, body, _ = self.request("POST", path, {}, with_origin=True)
            self.assertEqual(status, 410, body)

    def test_admin_vote_check_uses_node_authenticated_discovery(self):
        Krap3Handler.registered = False
        Krap3Handler.session_active = False
        status, body, _ = self.request(
            "POST", "/api/auth/register",
            {"email": "admin@example.test", "password": "test-password-1234",
             "organizationName": "NodeA", "bootstrapToken": "b" * 48},
            with_origin=True,
        )
        self.assertEqual(status, 201, body)
        status, body, headers = self.request(
            "POST", "/api/auth/login", {"email": "admin@example.test", "password": "test-password-1234"},
            with_origin=True,
        )
        self.assertEqual(status, 200, body)
        csrf = body["csrfToken"]
        session_cookie = next(value.split(";", 1)[0] for value in headers.get_all("Set-Cookie") if value.startswith("ips_session_node_a="))
        csrf_cookie = next(value.split(";", 1)[0] for value in headers.get_all("Set-Cookie") if value.startswith("ips_csrf_node_a="))
        cookie = f"{session_cookie}; {csrf_cookie}"
        status, body, _ = self.request(
            "POST", "/api/channels/admin/vote", {"requestId": "req-1", "action": "APPROVE"},
            cookie=cookie, csrf=body["csrfToken"], with_origin=True,
        )
        self.assertEqual(status, 200, body)
        self.assertTrue(DiscoveryHandler.received_node_auth)

    def test_gateway_readiness_fails_when_krap3_auth_backend_is_unavailable(self):
        with patch.object(self.gateway, "KRAP3_API_URL", "http://127.0.0.1:1"):
            status, body, _ = self.request("GET", "/healthz")
        self.assertEqual(status, 503, body)
        self.assertEqual(body["error"], "krap3_auth_unavailable")

    def test_non_admin_account_cannot_read_or_vote_on_channel_requests(self):
        Krap3Handler.registered = False
        Krap3Handler.session_active = False
        Krap3Handler.login_is_admin = False
        DiscoveryHandler.received_node_auth = False
        status, body, _ = self.request(
            "POST", "/api/auth/register",
            {"email": "member@example.test", "password": "test-password-1234",
             "organizationName": "NodeA", "bootstrapToken": "b" * 48},
            with_origin=True,
        )
        self.assertEqual(status, 201, body)
        status, body, headers = self.request(
            "POST", "/api/auth/login", {"email": "member@example.test", "password": "test-password-1234"},
            with_origin=True,
        )
        self.assertEqual(status, 200, body)
        csrf = body["csrfToken"]
        session_cookie = next(value.split(";", 1)[0] for value in headers.get_all("Set-Cookie") if value.startswith("ips_session_node_a="))
        csrf_cookie = next(value.split(";", 1)[0] for value in headers.get_all("Set-Cookie") if value.startswith("ips_csrf_node_a="))
        cookie = f"{session_cookie}; {csrf_cookie}"
        status, body, _ = self.request("GET", "/api/channels/admin/requests", cookie=cookie)
        self.assertEqual(status, 403, body)
        status, body, _ = self.request(
            "POST", "/api/channels/admin/vote", {"requestId": "req-1", "action": "APPROVE"},
            cookie=cookie, csrf=csrf, with_origin=True,
        )
        self.assertEqual(status, 403, body)
        self.assertFalse(DiscoveryHandler.received_node_auth)
        Krap3Handler.login_is_admin = True

    def test_node_scoped_cookies_allow_concurrent_browser_sessions(self):
        Krap3Handler.registered = True
        Krap3Handler.session_active = True

        class NodeBKrap3Handler(Krap3Handler):
            registered = True
            session_active = True
            session_token = "b" * 48
            csrf_token = "d" * 48

        (self.node_tokens / "node-b.token").write_text("m" * 48, encoding="utf-8")
        krap3_b = ThreadingHTTPServer(("127.0.0.1", 0), NodeBKrap3Handler)
        krap3_b_thread = threading.Thread(target=krap3_b.serve_forever, daemon=True)
        krap3_b_thread.start()

        saved_b = {}
        env_b = {
            "NODE_ID": "node-b",
            "ORG_NAME": "NodeB",
            "IPS_AUTH_NODE_TOKENS": str(self.node_tokens),
            "DISCOVERY_URL": f"http://127.0.0.1:{self.discovery.server_port}",
            "KRAP3_API_PORT": str(krap3_b.server_port),
            "API_PORT": str(krap3_b.server_port),
            "IPS_AUTH_GATEWAY_PORT": "0",
        }
        gateway_b_server = None
        gateway_b_thread = None
        try:
            for key, value in env_b.items():
                saved_b[key] = os.environ.get(key)
                os.environ[key] = value
            spec_b = importlib.util.spec_from_file_location(
                "ips_auth_gateway_node_b_under_test",
                ROOT / "docker" / "ips-node" / "auth_gateway.py",
            )
            gateway_b = importlib.util.module_from_spec(spec_b)
            sys.modules[spec_b.name] = gateway_b
            assert spec_b.loader is not None
            spec_b.loader.exec_module(gateway_b)
            gateway_b_server = ThreadingHTTPServer(("127.0.0.1", 0), gateway_b.AuthGatewayHandler)
            gateway_b_url = f"http://127.0.0.1:{gateway_b_server.server_port}"
            gateway_b_thread = threading.Thread(target=gateway_b_server.serve_forever, daemon=True)
            gateway_b_thread.start()

            self.assertEqual(self.gateway.COOKIE_SESSION, "ips_session_node_a")
            self.assertEqual(gateway_b.COOKIE_SESSION, "ips_session_node_b")
            self.assertEqual(self.gateway.COOKIE_CSRF, "ips_csrf_node_a")
            self.assertEqual(gateway_b.COOKIE_CSRF, "ips_csrf_node_b")

            status_a, body_a, hdrs_a = self.request(
                "POST", "/api/auth/login",
                {"email": "a@example.test", "password": "test-password-1234"},
                with_origin=True,
            )
            self.assertEqual(status_a, 200, body_a)

            req_b = Request(
                gateway_b_url + "/api/auth/login",
                data=json.dumps({"email": "b@example.test", "password": "test-password-1234"}).encode(),
                headers={
                    "Accept": "application/json",
                    "Content-Type": "application/json",
                    "Origin": "http://ips.test",
                    "X-Forwarded-Host": "ips.test",
                    "X-Forwarded-Proto": "http",
                },
                method="POST",
            )
            with urlopen(req_b, timeout=4) as resp_b:
                body_b = json.loads(resp_b.read())
                hdrs_b = resp_b.headers

            cookie_a_s = next(v.split(";", 1)[0] for v in hdrs_a.get_all("Set-Cookie") if v.startswith("ips_session_node_a="))
            cookie_a_c = next(v.split(";", 1)[0] for v in hdrs_a.get_all("Set-Cookie") if v.startswith("ips_csrf_node_a="))
            cookie_b_s = next(v.split(";", 1)[0] for v in hdrs_b.get_all("Set-Cookie") if v.startswith("ips_session_node_b="))
            cookie_b_c = next(v.split(";", 1)[0] for v in hdrs_b.get_all("Set-Cookie") if v.startswith("ips_csrf_node_b="))
            combined_browser_cookie = f"{cookie_a_s}; {cookie_a_c}; {cookie_b_s}; {cookie_b_c}"

            me_a_status, me_a_body, _ = self.request("GET", "/api/auth/me", cookie=combined_browser_cookie)
            self.assertEqual(me_a_status, 200, me_a_body)
            self.assertEqual(me_a_body.get("csrfCookieName"), "ips_csrf_node_a")

            with urlopen(Request(gateway_b_url + "/api/auth/me", headers={"Cookie": combined_browser_cookie, "Accept": "application/json"}), timeout=4) as resp:
                me_b_body = json.loads(resp.read())
            self.assertEqual(me_b_body.get("csrfCookieName"), "ips_csrf_node_b")
            self.assertEqual(me_b_body.get("csrfToken"), body_b["csrfToken"])

            # Logging out of node-a expires only node-a's cookie; node-b stays authenticated.
            out_a_status, out_a_body, out_a_hdrs = self.request(
                "POST", "/api/auth/logout", {},
                cookie=combined_browser_cookie, csrf=body_a["csrfToken"], with_origin=True,
            )
            self.assertEqual(out_a_status, 200, out_a_body)
            self.assertTrue(any(v.startswith("ips_session_node_a=;") for v in out_a_hdrs.get_all("Set-Cookie")))
            self.assertFalse(any("ips_session_node_b" in v for v in out_a_hdrs.get_all("Set-Cookie")))

            with urlopen(Request(gateway_b_url + "/api/status", headers={"Cookie": combined_browser_cookie, "Accept": "application/json"}), timeout=4) as resp:
                self.assertEqual(resp.status, 200)
        finally:
            if gateway_b_server is not None:
                gateway_b_server.shutdown()
                gateway_b_server.server_close()
            if gateway_b_thread is not None:
                gateway_b_thread.join(timeout=2)
            krap3_b.shutdown()
            krap3_b.server_close()
            krap3_b_thread.join(timeout=2)
            for key, value in saved_b.items():
                if value is None:
                    os.environ.pop(key, None)
                else:
                    os.environ[key] = value


if __name__ == "__main__":
    unittest.main()
