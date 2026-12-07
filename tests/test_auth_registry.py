from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from contextlib import closing
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import threading
import unittest
from urllib.error import HTTPError
from urllib.request import Request, urlopen


ROOT = Path(__file__).resolve().parents[1]
MODULE_PATH = ROOT / "docker" / "ips-auth" / "auth_registry.py"
spec = importlib.util.spec_from_file_location("ips_auth_registry_under_test", MODULE_PATH)
auth = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = auth
assert spec.loader is not None
spec.loader.exec_module(auth)


CHANNELS = [
    {"channelName": "alpha-channel", "admins": ["NodeA", "NodeB"]},
    {"channelName": "single-channel", "admins": ["NodeA"]},
]


class DiscoveryHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        if self.path.split("?", 1)[0] == "/api/networks":
            payload = json.dumps(CHANNELS).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
        else:
            self.send_error(404)

    def log_message(self, *_args) -> None:
        pass


class AuthRegistryTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.db_path = self.root / "auth.sqlite3"
        self.node_tokens = self.root / "node-tokens"
        self.bootstrap_dir = self.root / "bootstrap"
        self.node_tokens.mkdir()
        self.bootstrap_dir.mkdir()
        self.node_secrets = {"node-a": "a" * 48, "node-b": "b" * 48, "node-c": "c" * 48}
        self.bootstrap_secrets = {"node-a": "A" * 48, "node-b": "B" * 48, "node-c": "C" * 48}
        for node_id, token in self.node_secrets.items():
            (self.node_tokens / f"{node_id}.token").write_text(token, encoding="utf-8")
        for node_id, token in self.bootstrap_secrets.items():
            (self.bootstrap_dir / f"{node_id}.token").write_text(token, encoding="utf-8")

        self.discovery = ThreadingHTTPServer(("127.0.0.1", 0), DiscoveryHandler)
        threading.Thread(target=self.discovery.serve_forever, daemon=True).start()
        auth.DB_PATH = self.db_path
        auth.NODE_TOKENS_DIR = self.node_tokens
        auth.BOOTSTRAP_DIR = self.bootstrap_dir
        auth.DISCOVERY_URL = f"http://127.0.0.1:{self.discovery.server_port}"
        auth.init_db(self.db_path)

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), auth.AuthHandler)
        self.url = f"http://127.0.0.1:{self.server.server_port}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.discovery.shutdown()
        self.server.server_close()
        self.discovery.server_close()
        self.temp.cleanup()

    def request(self, method: str, path: str, payload: dict | None = None, *, node: str = "node-a",
                org: str = "NodeA", token: str | None = None, session: str | None = None):
        headers = {
            "X-IPS-Node-ID": node,
            "X-IPS-Node-Org": org,
            "X-IPS-Internal-Token": token or self.node_secrets[node],
            "Accept": "application/json",
        }
        if session:
            headers["X-IPS-Session-Token"] = session
        body = None
        if payload is not None:
            body = json.dumps(payload).encode("utf-8")
            headers["Content-Type"] = "application/json"
        req = Request(self.url + path, data=body, headers=headers, method=method)
        try:
            with urlopen(req, timeout=3) as response:
                return response.status, json.loads(response.read())
        except HTTPError as exc:
            return exc.code, json.loads(exc.read())

    def bootstrap(self, node: str, org: str, email: str) -> None:
        status, body = self.request(
            "POST", "/internal/register",
            {"email": email, "password": "test-password-1234", "organizationName": org,
             "bootstrapToken": self.bootstrap_secrets[node]},
            node=node, org=org,
        )
        self.assertEqual(status, 201, body)
        self.assertEqual(body["status"], "APPROVED")

    def login(self, node: str, org: str, email: str, password: str = "test-password-1234"):
        status, body = self.request(
            "POST", "/internal/login", {"email": email, "password": password},
            node=node, org=org,
        )
        return status, body

    def test_bootstrap_is_one_time_and_internal_gateway_is_authenticated(self):
        status, body = self.request("GET", "/healthz")
        self.assertEqual(status, 200, body)
        self.assertEqual(body["status"], "ready")
        self.bootstrap("node-a", "NodeA", "admin-a@example.test")
        status, body = self.request(
            "POST", "/internal/bootstrap-check", {"bootstrapToken": self.bootstrap_secrets["node-a"]},
        )
        self.assertEqual(status, 409)
        self.assertEqual(body["error"], "bootstrap_already_used")

        status, body = self.request(
            "GET", "/internal/pending", token="wrong-internal-token" * 3, session="",
        )
        self.assertEqual(status, 401)
        self.assertEqual(body["error"], "node_gateway_unauthorized")

        status, body = self.request(
            "GET", "/internal/pending", node="node-b", org="NodeB",
            token=self.node_secrets["node-a"],
        )
        self.assertEqual(status, 401)
        self.assertEqual(body["error"], "node_gateway_unauthorized")

    def test_email_registration_waits_for_unanimous_channel_admin_consensus(self):
        self.bootstrap("node-a", "NodeA", "admin-a@example.test")
        self.bootstrap("node-b", "NodeB", "admin-b@example.test")
        status, body = self.request(
            "POST", "/internal/register",
            {"email": "member-b@example.test", "password": "test-password-5678",
             "organizationName": "NodeB", "channelName": "alpha-channel"},
            node="node-b", org="NodeB",
        )
        self.assertEqual(status, 202, body)
        self.assertEqual(body["status"], "PENDING")

        status, body = self.request(
            "POST", "/internal/login", {"email": "member-b@example.test", "password": "test-password-5678"},
            node="node-b", org="NodeB",
        )
        self.assertEqual(status, 403)
        self.assertEqual(body["error"], "approval_pending")

        status, admin_a = self.login("node-a", "NodeA", "admin-a@example.test")
        self.assertEqual(status, 200, admin_a)
        first_vote = {
            "email": "member-b@example.test", "channelName": "alpha-channel", "action": "APPROVE",
            "sessionToken": admin_a["sessionToken"], "csrfToken": admin_a["csrfToken"],
        }
        status, body = self.request("POST", "/internal/approve", first_vote, node="node-a", org="NodeA")
        self.assertEqual(status, 200, body)
        self.assertEqual(body["status"], "PENDING")
        self.assertEqual((body["approvals"], body["required"]), (1, 2))

        status, duplicate = self.request("POST", "/internal/approve", first_vote, node="node-a", org="NodeA")
        self.assertEqual(status, 409)
        self.assertEqual(duplicate["error"], "vote_already_recorded")

        status, admin_b = self.login("node-b", "NodeB", "admin-b@example.test")
        self.assertEqual(status, 200, admin_b)
        second_vote = {
            "email": "member-b@example.test", "channelName": "alpha-channel", "action": "APPROVE",
            "sessionToken": admin_b["sessionToken"], "csrfToken": admin_b["csrfToken"],
        }
        status, body = self.request("POST", "/internal/approve", second_vote, node="node-b", org="NodeB")
        self.assertEqual(status, 200, body)
        self.assertEqual(body["status"], "APPROVED")
        self.assertEqual((body["approvals"], body["required"]), (2, 2))

        status, member = self.login("node-b", "NodeB", "member-b@example.test", "test-password-5678")
        self.assertEqual(status, 200, member)
        status, validation = self.request(
            "POST", "/internal/validate", {"sessionToken": member["sessionToken"]}, node="node-b", org="NodeB",
        )
        self.assertEqual(status, 200, validation)
        self.assertEqual(validation["user"]["email"], "member-b@example.test")

        status, logged_out = self.request(
            "POST", "/internal/logout",
            {"sessionToken": member["sessionToken"], "csrfToken": member["csrfToken"]},
            node="node-b", org="NodeB",
        )
        self.assertEqual(status, 200, logged_out)
        status, body = self.request(
            "POST", "/internal/validate", {"sessionToken": member["sessionToken"]}, node="node-b", org="NodeB",
        )
        self.assertEqual(status, 401)
        self.assertIn(body["error"], {"session_required", "session_invalid"})

        with closing(auth._connect(self.db_path)) as db:
            audit_count = db.execute("SELECT COUNT(*) FROM auth_audit WHERE event_type='ACCOUNT_APPROVE'").fetchone()[0]
            approved = db.execute("SELECT status FROM users WHERE email='member-b@example.test'").fetchone()[0]
        self.assertEqual(audit_count, 2)
        self.assertEqual(approved, "APPROVED")

    def test_non_admin_cannot_approve_and_rejection_is_terminal(self):
        self.bootstrap("node-a", "NodeA", "admin-a@example.test")
        self.bootstrap("node-c", "NodeC", "admin-c@example.test")
        status, pending = self.request(
            "POST", "/internal/register",
            {"email": "member-c@example.test", "password": "test-password-5678",
             "organizationName": "NodeC", "channelName": "alpha-channel"},
            node="node-c", org="NodeC",
        )
        self.assertEqual(status, 202, pending)

        status, admin_c = self.login("node-c", "NodeC", "admin-c@example.test")
        self.assertEqual(status, 200, admin_c)
        unauthorized = {
            "email": "member-c@example.test", "channelName": "alpha-channel", "action": "APPROVE",
            "sessionToken": admin_c["sessionToken"], "csrfToken": admin_c["csrfToken"],
        }
        status, body = self.request("POST", "/internal/approve", unauthorized, node="node-c", org="NodeC")
        self.assertEqual(status, 403)
        self.assertEqual(body["error"], "not_channel_admin")

        status, admin_a = self.login("node-a", "NodeA", "admin-a@example.test")
        self.assertEqual(status, 200, admin_a)
        rejection = {
            "email": "member-c@example.test", "channelName": "alpha-channel", "action": "REJECT",
            "sessionToken": admin_a["sessionToken"], "csrfToken": admin_a["csrfToken"],
        }
        status, body = self.request("POST", "/internal/approve", rejection, node="node-a", org="NodeA")
        self.assertEqual(status, 200, body)
        self.assertEqual(body["status"], "REJECTED")
        status, body = self.login("node-c", "NodeC", "member-c@example.test", "test-password-5678")
        self.assertEqual(status, 403)
        self.assertEqual(body["error"], "approval_rejected")

    def test_account_cannot_be_used_from_a_different_node_organization(self):
        self.bootstrap("node-a", "NodeA", "admin-a@example.test")
        status, body = self.login("node-b", "NodeB", "admin-a@example.test")
        self.assertEqual(status, 403)
        self.assertEqual(body["error"], "account_node_mismatch")


if __name__ == "__main__":
    unittest.main()
