#!/usr/bin/env python3
"""Shared IPS email-account registry and channel-admin approval service.

This service is reachable only on the project Docker bridge. Node gateways
authenticate with a per-node secret before calling any /internal route.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from email.utils import parseaddr
from contextlib import closing
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import time
from typing import Any
from urllib.error import URLError
from urllib.parse import quote
from urllib.request import urlopen


HOST = "0.0.0.0"
PORT = int(os.environ.get("IPS_AUTH_PORT", "8095"))
DB_PATH = Path(os.environ.get("IPS_AUTH_DB", "/var/lib/ips-auth/auth.sqlite3"))
NODE_TOKENS_DIR = Path(os.environ.get("IPS_AUTH_NODE_TOKENS", "/run/ips-auth-internal"))
BOOTSTRAP_DIR = Path(os.environ.get("IPS_AUTH_BOOTSTRAP_DIR", "/run/ips-auth-bootstrap"))
DISCOVERY_URL = os.environ.get("DISCOVERY_URL", "http://discovery:8090").rstrip("/")
SESSION_TTL_SECONDS = max(900, int(os.environ.get("IPS_AUTH_SESSION_TTL_SECONDS", "28800")))
MAX_BODY = 64 * 1024
EMAIL_RE = re.compile(r"^[^\s@]{1,64}@[^\s@.]+(?:\.[^\s@.]+)+$")
NODE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$")
PASSWORD_SCRYPT_N = 1 << 14
PASSWORD_SCRYPT_R = 8
PASSWORD_SCRYPT_P = 1


class AuthError(Exception):
    def __init__(self, status: int, code: str, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message


@dataclass(frozen=True)
class NodeContext:
    node_id: str
    org_name: str


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def normalize_email(value: Any) -> str:
    if not isinstance(value, str):
        raise AuthError(400, "invalid_email", "A valid email address is required.")
    email = value.strip().casefold()
    parsed = parseaddr(email)[1]
    if parsed != email or not EMAIL_RE.fullmatch(email) or len(email) > 254:
        raise AuthError(400, "invalid_email", "A valid email address is required.")
    return email


def hash_password(password: str, salt: bytes | None = None) -> tuple[bytes, bytes]:
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.scrypt(
        password.encode("utf-8"), salt=salt, n=PASSWORD_SCRYPT_N,
        r=PASSWORD_SCRYPT_R, p=PASSWORD_SCRYPT_P, dklen=32,
    )
    return salt, digest


def _connect(path: Path | None = None) -> sqlite3.Connection:
    path = path or DB_PATH
    path.parent.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(path, timeout=10, isolation_level=None)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA foreign_keys=ON")
    db.execute("PRAGMA journal_mode=WAL")
    db.execute("PRAGMA busy_timeout=10000")
    return db


def init_db(path: Path | None = None) -> None:
    path = path or DB_PATH
    with closing(_connect(path)) as db:
        db.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                email TEXT PRIMARY KEY,
                password_salt BLOB NOT NULL,
                password_hash BLOB NOT NULL,
                org_name TEXT NOT NULL,
                requested_channel TEXT,
                status TEXT NOT NULL CHECK(status IN ('PENDING','APPROVED','REJECTED')),
                created_at TEXT NOT NULL,
                approved_at TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_users_pending ON users(status, requested_channel);
            CREATE TABLE IF NOT EXISTS sessions (
                token_hash TEXT PRIMARY KEY,
                csrf_hash TEXT NOT NULL,
                email TEXT NOT NULL REFERENCES users(email) ON DELETE CASCADE,
                expires_at INTEGER NOT NULL,
                created_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_sessions_expiry ON sessions(expires_at);
            CREATE TABLE IF NOT EXISTS approval_votes (
                email TEXT NOT NULL REFERENCES users(email) ON DELETE CASCADE,
                channel_name TEXT NOT NULL,
                admin_org TEXT NOT NULL,
                action TEXT NOT NULL CHECK(action IN ('APPROVE','REJECT')),
                actor_email TEXT NOT NULL,
                created_at TEXT NOT NULL,
                PRIMARY KEY(email, channel_name, admin_org)
            );
            CREATE TABLE IF NOT EXISTS bootstrap_consumptions (
                node_id TEXT PRIMARY KEY,
                email TEXT NOT NULL UNIQUE REFERENCES users(email),
                used_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS auth_audit (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                actor_email TEXT,
                event_type TEXT NOT NULL,
                target_email TEXT,
                channel_name TEXT,
                details_json TEXT NOT NULL DEFAULT '{}',
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS login_failures (
                email TEXT PRIMARY KEY,
                failure_count INTEGER NOT NULL,
                window_started INTEGER NOT NULL,
                locked_until INTEGER NOT NULL DEFAULT 0
            );
            """
        )


def _audit(db: sqlite3.Connection, actor: str | None, event: str,
           target: str | None = None, channel: str | None = None,
           details: dict[str, Any] | None = None) -> None:
    db.execute(
        "INSERT INTO auth_audit(actor_email,event_type,target_email,channel_name,details_json,created_at) VALUES(?,?,?,?,?,?)",
        (actor, event, target, channel, json.dumps(details or {}, separators=(",", ":")), utc_now()),
    )


def _valid_node_context(handler: BaseHTTPRequestHandler) -> NodeContext:
    node_id = handler.headers.get("X-IPS-Node-ID", "")
    org_name = handler.headers.get("X-IPS-Node-Org", "").strip()
    if not NODE_ID_RE.fullmatch(node_id) or not org_name:
        raise AuthError(401, "node_identity_missing", "Trusted node identity is required.")
    token_path = NODE_TOKENS_DIR / f"{node_id}.token"
    try:
        expected = token_path.read_text(encoding="utf-8").strip()
    except OSError:
        raise AuthError(503, "node_gateway_unconfigured", "Node auth gateway is not provisioned.")
    presented = handler.headers.get("X-IPS-Internal-Token", "")
    if len(expected) < 32 or not hmac.compare_digest(presented, expected):
        raise AuthError(401, "node_gateway_unauthorized", "Node auth gateway authentication failed.")
    return NodeContext(node_id, org_name)


def _read_json(handler: BaseHTTPRequestHandler) -> dict[str, Any]:
    try:
        length = int(handler.headers.get("Content-Length", "0"))
    except ValueError:
        raise AuthError(400, "invalid_content_length", "Invalid request length.")
    if length < 0 or length > MAX_BODY:
        raise AuthError(413, "request_too_large", "Request body exceeds the configured limit.")
    try:
        value = json.loads(handler.rfile.read(length) or b"{}")
    except (json.JSONDecodeError, UnicodeDecodeError):
        raise AuthError(400, "invalid_json", "Request body must be valid JSON.")
    if not isinstance(value, dict):
        raise AuthError(400, "invalid_json", "Request body must be a JSON object.")
    return value


def _networks() -> list[dict[str, Any]]:
    try:
        with urlopen(f"{DISCOVERY_URL}/api/networks", timeout=3) as response:
            payload = json.loads(response.read(2 * 1024 * 1024))
    except (OSError, URLError, TimeoutError, json.JSONDecodeError):
        raise AuthError(503, "discovery_unavailable", "Channel-admin configuration is unavailable.")
    if not isinstance(payload, list):
        raise AuthError(503, "discovery_invalid_response", "Channel-admin configuration could not be verified.")
    return [item for item in payload if isinstance(item, dict)]


def _channel_admins(channel_name: str) -> list[str]:
    for network in _networks():
        name = network.get("channelName") or network.get("channel_name")
        if isinstance(name, str) and name.casefold() == channel_name.casefold():
            admins = network.get("admins")
            if not isinstance(admins, list):
                break
            normalized = []
            seen = set()
            for value in admins:
                if isinstance(value, str) and value.strip():
                    org = value.strip()
                    key = org.casefold()
                    if key not in seen:
                        normalized.append(org)
                        seen.add(key)
            if normalized:
                return normalized
            break
    raise AuthError(400, "channel_admins_unavailable", "The selected channel has no verifiable admin organizations.")


def _user_public(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "email": row["email"],
        "orgName": row["org_name"],
        "status": row["status"],
        "requestedChannel": row["requested_channel"],
        "createdAt": row["created_at"],
    }


def _session_row(db: sqlite3.Connection, token: str, ctx: NodeContext) -> sqlite3.Row:
    if not isinstance(token, str) or len(token) < 32 or len(token) > 128:
        raise AuthError(401, "session_required", "Sign in to continue.")
    token_hash = hashlib.sha256(token.encode("ascii", errors="ignore")).hexdigest()
    row = db.execute(
        "SELECT s.token_hash,s.csrf_hash,s.email,s.expires_at,u.org_name,u.status FROM sessions s JOIN users u USING(email) WHERE s.token_hash=?",
        (token_hash,),
    ).fetchone()
    if row is None or int(row["expires_at"]) <= int(time.time()):
        if row is not None:
            db.execute("DELETE FROM sessions WHERE token_hash=?", (token_hash,))
        raise AuthError(401, "session_invalid", "Session expired or signed out.")
    if row["status"] != "APPROVED":
        db.execute("DELETE FROM sessions WHERE token_hash=?", (token_hash,))
        raise AuthError(403, "approval_required", "Account approval is required.")
    if row["org_name"].casefold() != ctx.org_name.casefold():
        raise AuthError(403, "account_node_mismatch", "This account is linked to a different organization.")
    return row


def _internal_token(row: sqlite3.Row) -> str:
    return hashlib.sha256(row["token_hash"].encode("ascii")).hexdigest()


class AuthHandler(BaseHTTPRequestHandler):
    server_version = "IPSAuth/1.0"

    def do_GET(self) -> None:
        if self.path == "/healthz":
            try:
                with closing(_connect()) as db:
                    db.execute("SELECT 1").fetchone()
                self._send(200, {"status": "ready", "service": "ips-auth-registry"})
            except sqlite3.Error as exc:
                print(f"ips-auth store error: {type(exc).__name__}", flush=True)
                self._send(503, {"status": "unavailable", "error": "auth_store_unavailable"})
            return
        try:
            ctx = _valid_node_context(self)
            if self.path == "/internal/channels":
                self._channels()
            elif self.path == "/internal/pending":
                self._pending(ctx)
            else:
                raise AuthError(404, "not_found", "Route not found.")
        except AuthError as exc:
            self._send_error(exc)
        except sqlite3.Error as exc:
            print(f"ips-auth store error: {type(exc).__name__}", flush=True)
            self._send(503, {"error": "auth_store_unavailable", "message": "The account service is temporarily unavailable."})

    def do_POST(self) -> None:
        try:
            ctx = _valid_node_context(self)
            payload = _read_json(self)
            if self.path == "/internal/register":
                self._register(ctx, payload)
            elif self.path == "/internal/bootstrap-check":
                self._bootstrap_check(ctx, payload)
            elif self.path == "/internal/login":
                self._login(ctx, payload)
            elif self.path == "/internal/validate":
                self._validate(ctx, payload)
            elif self.path == "/internal/approve":
                self._approve(ctx, payload)
            elif self.path == "/internal/logout":
                self._logout(ctx, payload)
            else:
                raise AuthError(404, "not_found", "Route not found.")
        except AuthError as exc:
            self._send_error(exc)
        except sqlite3.Error as exc:
            print(f"ips-auth store error: {type(exc).__name__}", flush=True)
            self._send(503, {"error": "auth_store_unavailable", "message": "The account service is temporarily unavailable."})

    def _register(self, ctx: NodeContext, payload: dict[str, Any]) -> None:
        email = normalize_email(payload.get("email"))
        password = payload.get("password")
        org_name = payload.get("organizationName")
        if not isinstance(password, str) or len(password) < 12 or len(password) > 1024:
            raise AuthError(400, "weak_password", "Password must be between 12 and 1024 characters.")
        if not isinstance(org_name, str) or org_name.strip().casefold() != ctx.org_name.casefold():
            raise AuthError(403, "organization_mismatch", "Account registration must use this node's organization.")

        bootstrap = payload.get("bootstrapToken")
        is_bootstrap = False
        if isinstance(bootstrap, str) and bootstrap:
            token_file = BOOTSTRAP_DIR / f"{ctx.node_id}.token"
            try:
                expected = token_file.read_text(encoding="utf-8").strip()
            except OSError:
                expected = ""
            is_bootstrap = len(expected) >= 32 and hmac.compare_digest(bootstrap, expected)
            if not is_bootstrap:
                raise AuthError(403, "bootstrap_token_invalid", "The one-time bootstrap token is invalid.")

        channel = payload.get("channelName")
        channel_name = None
        if channel is not None:
            if not isinstance(channel, str) or not channel.strip() or len(channel.strip()) > 128:
                raise AuthError(400, "invalid_channel", "A valid approval channel is required.")
            channel_name = channel.strip()
        if not is_bootstrap:
            if channel_name is None:
                raise AuthError(400, "approval_channel_required", "Select a channel whose admins will review this account.")
            _channel_admins(channel_name)

        salt, password_hash = hash_password(password)
        now = utc_now()
        status = "APPROVED" if is_bootstrap else "PENDING"
        with closing(_connect()) as db:
            if is_bootstrap and db.execute("SELECT 1 FROM bootstrap_consumptions WHERE node_id=?", (ctx.node_id,)).fetchone():
                raise AuthError(409, "bootstrap_already_used", "This node's bootstrap token has already been consumed.")
            try:
                db.execute(
                    "INSERT INTO users(email,password_salt,password_hash,org_name,requested_channel,status,created_at,approved_at) VALUES(?,?,?,?,?,?,?,?)",
                    (email, salt, password_hash, ctx.org_name, channel_name, status, now, now if is_bootstrap else None),
                )
            except sqlite3.IntegrityError:
                raise AuthError(409, "account_exists", "An account with this email already exists.")
            if is_bootstrap:
                db.execute("INSERT INTO bootstrap_consumptions(node_id,email,used_at) VALUES(?,?,?)", (ctx.node_id, email, now))
                _audit(db, email, "BOOTSTRAP_ACCOUNT_APPROVED", email, channel_name, {"nodeId": ctx.node_id, "orgName": ctx.org_name})
            else:
                _audit(db, email, "ACCOUNT_REGISTERED_PENDING", email, channel_name, {"orgName": ctx.org_name})
        if is_bootstrap:
            self._send(201, {"success": True, "status": "APPROVED", "message": "Bootstrap account created. Sign in to continue."})
        else:
            self._send(202, {"success": True, "status": "PENDING", "message": "Registration recorded; channel admins must approve the account before sign-in."})

    def _bootstrap_check(self, ctx: NodeContext, payload: dict[str, Any]) -> None:
        token = payload.get("bootstrapToken")
        if not isinstance(token, str) or not token:
            raise AuthError(400, "bootstrap_token_required", "The one-time bootstrap token is required.")
        token_file = BOOTSTRAP_DIR / f"{ctx.node_id}.token"
        try:
            expected = token_file.read_text(encoding="utf-8").strip()
        except OSError:
            expected = ""
        if len(expected) < 32 or not hmac.compare_digest(token, expected):
            raise AuthError(403, "bootstrap_token_invalid", "The one-time bootstrap token is invalid.")
        with closing(_connect()) as db:
            if db.execute("SELECT 1 FROM bootstrap_consumptions WHERE node_id=?", (ctx.node_id,)).fetchone():
                raise AuthError(409, "bootstrap_already_used", "This node's bootstrap token has already been consumed.")
        self._send(200, {"allowed": True})

    def _login(self, ctx: NodeContext, payload: dict[str, Any]) -> None:
        email = normalize_email(payload.get("email"))
        password = payload.get("password")
        if not isinstance(password, str) or len(password) > 1024:
            raise AuthError(400, "invalid_credentials", "Email or password is invalid.")
        now = int(time.time())
        with closing(_connect()) as db:
            failures = db.execute("SELECT failure_count,window_started,locked_until FROM login_failures WHERE email=?", (email,)).fetchone()
            if failures and int(failures["locked_until"]) > now:
                raise AuthError(429, "login_rate_limited", "Too many failed sign-in attempts. Try again later.")
            row = db.execute("SELECT email,password_salt,password_hash,org_name,status,requested_channel FROM users WHERE email=?", (email,)).fetchone()
            if row is None:
                # Perform a fixed-cost hash to reduce account-existence timing differences.
                hashlib.scrypt(password.encode("utf-8"), salt=b"ips-auth-dummy-salt", n=PASSWORD_SCRYPT_N, r=PASSWORD_SCRYPT_R, p=PASSWORD_SCRYPT_P, dklen=32)
                self._record_login_failure(db, email, now, failures)
                raise AuthError(401, "invalid_credentials", "Email or password is invalid.")
            actual = hashlib.scrypt(password.encode("utf-8"), salt=bytes(row["password_salt"]), n=PASSWORD_SCRYPT_N, r=PASSWORD_SCRYPT_R, p=PASSWORD_SCRYPT_P, dklen=32)
            if not hmac.compare_digest(actual, bytes(row["password_hash"])):
                self._record_login_failure(db, email, now, failures)
                raise AuthError(401, "invalid_credentials", "Email or password is invalid.")
            if row["org_name"].casefold() != ctx.org_name.casefold():
                raise AuthError(403, "account_node_mismatch", "This account is linked to a different organization.")
            if row["status"] == "PENDING":
                raise AuthError(403, "approval_pending", "Account is awaiting channel-admin approval.")
            if row["status"] != "APPROVED":
                raise AuthError(403, "approval_rejected", "This account was rejected by channel admins.")
            db.execute("DELETE FROM login_failures WHERE email=?", (email,))
            token = secrets.token_urlsafe(32)
            csrf = secrets.token_urlsafe(32)
            expires = now + SESSION_TTL_SECONDS
            token_hash = hashlib.sha256(token.encode("ascii")).hexdigest()
            csrf_hash = hashlib.sha256(csrf.encode("ascii")).hexdigest()
            db.execute("INSERT INTO sessions(token_hash,csrf_hash,email,expires_at,created_at) VALUES(?,?,?,?,?)", (token_hash, csrf_hash, email, expires, utc_now()))
            _audit(db, email, "LOGIN", email, None, {"nodeId": ctx.node_id})
            self._send(200, {"success": True, "sessionToken": token, "csrfToken": csrf, "expiresAt": expires, "user": {"email": email, "orgName": row["org_name"]}})

    def _record_login_failure(self, db: sqlite3.Connection, email: str, now: int, row: sqlite3.Row | None) -> None:
        count = int(row["failure_count"]) if row and now - int(row["window_started"]) < 900 else 0
        window_start = int(row["window_started"]) if row and count else now
        count += 1
        locked_until = now + 900 if count >= 8 else 0
        db.execute(
            "INSERT INTO login_failures(email,failure_count,window_started,locked_until) VALUES(?,?,?,?) ON CONFLICT(email) DO UPDATE SET failure_count=excluded.failure_count,window_started=excluded.window_started,locked_until=excluded.locked_until",
            (email, count, window_start, locked_until),
        )

    def _validate(self, ctx: NodeContext, payload: dict[str, Any]) -> None:
        token = payload.get("sessionToken", "")
        csrf = payload.get("csrfToken")
        require_csrf = payload.get("requireCsrf") is True
        with closing(_connect()) as db:
            row = _session_row(db, token, ctx)
            if require_csrf:
                if not isinstance(csrf, str):
                    raise AuthError(403, "csrf_required", "A valid CSRF token is required.")
                actual = hashlib.sha256(csrf.encode("ascii", errors="ignore")).hexdigest()
                if not hmac.compare_digest(actual, row["csrf_hash"]):
                    raise AuthError(403, "csrf_invalid", "The CSRF token is invalid.")
            user = db.execute("SELECT email,org_name,status,requested_channel FROM users WHERE email=?", (row["email"],)).fetchone()
        admin_channels = []
        for network in _networks():
            admins = network.get("admins")
            name = network.get("channelName") or network.get("channel_name")
            if isinstance(name, str) and isinstance(admins, list) and any(isinstance(org, str) and org.casefold() == user["org_name"].casefold() for org in admins):
                admin_channels.append(name)
        self._send(200, {"success": True, "csrfToken": csrf if isinstance(csrf, str) else None, "user": {"email": user["email"], "orgName": user["org_name"], "status": user["status"]}, "adminChannels": admin_channels})

    def _pending(self, ctx: NodeContext) -> None:
        token = self.headers.get("X-IPS-Session-Token", "")
        with closing(_connect()) as db:
            actor = _session_row(db, token, ctx)
            networks = _networks()
            channels = []
            for item in networks:
                admins = item.get("admins")
                name = item.get("channelName") or item.get("channel_name")
                if isinstance(name, str) and isinstance(admins, list) and any(isinstance(org, str) and org.casefold() == actor["org_name"].casefold() for org in admins):
                    channels.append(name)
            if not channels:
                raise AuthError(403, "not_channel_admin", "This organization's account has no configured channel-admin authority.")
            placeholders = ",".join("?" for _ in channels)
            rows = db.execute(f"SELECT email,org_name,status,requested_channel,created_at FROM users WHERE status='PENDING' AND requested_channel IN ({placeholders}) ORDER BY created_at", channels).fetchall()
            self._send(200, {"success": True, "requests": [_user_public(row) for row in rows], "adminChannels": channels})

    def _channels(self) -> None:
        channels = []
        for item in _networks():
            name = item.get("channelName") or item.get("channel_name")
            admins = item.get("admins")
            if isinstance(name, str) and name.strip() and isinstance(admins, list) and admins:
                channels.append({"channelName": name, "adminCount": len(admins)})
        self._send(200, {"success": True, "channels": channels})

    def _approve(self, ctx: NodeContext, payload: dict[str, Any]) -> None:
        email = normalize_email(payload.get("email"))
        channel = payload.get("channelName")
        action = payload.get("action")
        token = payload.get("sessionToken", "")
        csrf = payload.get("csrfToken")
        if not isinstance(channel, str) or not channel.strip() or len(channel.strip()) > 128:
            raise AuthError(400, "invalid_channel", "A valid approval channel is required.")
        channel = channel.strip()
        if action not in {"APPROVE", "REJECT"}:
            raise AuthError(400, "invalid_action", "Action must be APPROVE or REJECT.")
        admins = _channel_admins(channel)
        with closing(_connect()) as db:
            actor = _session_row(db, token, ctx)
            if not isinstance(csrf, str) or not hmac.compare_digest(hashlib.sha256(csrf.encode("ascii", errors="ignore")).hexdigest(), actor["csrf_hash"]):
                raise AuthError(403, "csrf_invalid", "The CSRF token is invalid.")
            if actor["email"] == email:
                raise AuthError(403, "self_approval_denied", "An account cannot approve its own request.")
            if not any(org.casefold() == actor["org_name"].casefold() for org in admins):
                raise AuthError(403, "not_channel_admin", "This organization is not a configured admin of the selected channel.")
            target = db.execute("SELECT email,org_name,status,requested_channel,created_at FROM users WHERE email=?", (email,)).fetchone()
            if target is None:
                raise AuthError(404, "account_not_found", "Pending account was not found.")
            if target["status"] != "PENDING" or target["requested_channel"].casefold() != channel.casefold():
                raise AuthError(409, "approval_not_pending", "The account is not pending on this channel.")
            existing = db.execute("SELECT action FROM approval_votes WHERE email=? AND channel_name=? AND admin_org=?", (email, channel, actor["org_name"])).fetchone()
            if existing:
                raise AuthError(409, "vote_already_recorded", "This admin organization has already voted.")
            db.execute("INSERT INTO approval_votes(email,channel_name,admin_org,action,actor_email,created_at) VALUES(?,?,?,?,?,?)", (email, channel, actor["org_name"], action, actor["email"], utc_now()))
            votes = db.execute("SELECT admin_org,action FROM approval_votes WHERE email=? AND channel_name=?", (email, channel)).fetchall()
            approved_orgs = {row["admin_org"].casefold() for row in votes if row["action"] == "APPROVE"}
            rejected_orgs = {row["admin_org"].casefold() for row in votes if row["action"] == "REJECT"}
            status = "PENDING"
            if action == "REJECT":
                status = "REJECTED"
                db.execute("UPDATE users SET status='REJECTED' WHERE email=?", (email,))
            elif len(approved_orgs) == len(admins) and all(org.casefold() in approved_orgs for org in admins):
                status = "APPROVED"
                db.execute("UPDATE users SET status='APPROVED',approved_at=? WHERE email=?", (utc_now(), email))
            _audit(db, actor["email"], f"ACCOUNT_{action}", email, channel, {"adminOrg": actor["org_name"], "approved": len(approved_orgs), "rejected": len(rejected_orgs), "required": len(admins), "status": status})
            self._send(200, {"success": True, "status": status, "approvals": len(approved_orgs), "required": len(admins), "rejections": len(rejected_orgs)})

    def _logout(self, ctx: NodeContext, payload: dict[str, Any]) -> None:
        token = payload.get("sessionToken", "")
        with closing(_connect()) as db:
            row = _session_row(db, token, ctx)
            csrf = payload.get("csrfToken")
            if not isinstance(csrf, str) or not hmac.compare_digest(hashlib.sha256(csrf.encode("ascii", errors="ignore")).hexdigest(), row["csrf_hash"]):
                raise AuthError(403, "csrf_invalid", "The CSRF token is invalid.")
            db.execute("DELETE FROM sessions WHERE token_hash=?", (row["token_hash"],))
            _audit(db, row["email"], "LOGOUT", row["email"], None, {"nodeId": ctx.node_id})
        self._send(200, {"success": True, "message": "Signed out."})

    def _send_error(self, error: AuthError) -> None:
        self._send(error.status, {"error": error.code, "message": error.message})

    def _send(self, status: int, payload: dict[str, Any]) -> None:
        body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format_string: str, *args: object) -> None:
        # Never log request bodies, credentials, session tokens, or query strings.
        print(f"ips-auth {self.client_address[0]} {self.command} {self.path.split('?', 1)[0]}", flush=True)


if __name__ == "__main__":
    init_db()
    server = ThreadingHTTPServer((HOST, PORT), AuthHandler)
    server.daemon_threads = True
    print(f"IPS auth registry listening on {PORT}", flush=True)
    server.serve_forever()
