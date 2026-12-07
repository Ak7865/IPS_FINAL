"""Fail-closed signed peer update intake.

This module verifies and queues peer manifests. It never installs a rule or
reports synchronization: those transitions require the local rule lifecycle
and a real Fabric commit adapter, neither of which is part of this receiver.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import stat
import subprocess
import tempfile
import time
import urllib.error
import urllib.request
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable
from urllib.parse import urlsplit

from rule_lifecycle import RuleLifecycleError, rule_sid


MAX_MANIFEST_BYTES = 16_384
MAX_RULE_BYTES = 4_096
MAX_CLOCK_SKEW_SECONDS = 300
MAX_MANIFEST_TTL_SECONDS = 86_400
TRANSPORT_WINDOW_SECONDS = 120
UPDATE_ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}\Z")
NODE_ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,62}\Z")
SHA256_RE = re.compile(r"[a-f0-9]{64}\Z")
NONCE_RE = re.compile(r"[A-Fa-f0-9]{32,128}\Z")


class PeerSyncError(Exception):
    def __init__(self, code: str, http_status: int = 400):
        super().__init__(code)
        self.code = code
        self.http_status = http_status


@dataclass(frozen=True)
class TrustedPeer:
    peer_id: str
    org_id: str
    key_id: str
    public_key_file: Path
    transport_key: bytes
    endpoint: str | None = None


def _unique_object(pairs: list[tuple[str, object]]) -> dict:
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate_json_key")
        result[key] = value
    return result


def canonical_json(value: object) -> bytes:
    try:
        return json.dumps(
            value,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError, UnicodeEncodeError) as exc:
        raise PeerSyncError("manifest_not_canonicalizable") from exc


def _safe_child(base: Path, relative: object, field: str) -> Path:
    if not isinstance(relative, str) or not relative or Path(relative).is_absolute():
        raise PeerSyncError(f"invalid_{field}", 503)
    base = base.resolve()
    resolved = (base / relative).resolve()
    if not resolved.is_relative_to(base) or not resolved.is_file():
        raise PeerSyncError(f"invalid_{field}", 503)
    return resolved


def _validate_peer_endpoint(value: object, peer_id: str) -> str:
    if not isinstance(value, str) or len(value) > 256:
        raise PeerSyncError("peer_endpoint_invalid", 503)
    try:
        parsed = urlsplit(value)
        port = parsed.port
    except ValueError as exc:
        raise PeerSyncError("peer_endpoint_invalid", 503) from exc
    if (
        parsed.scheme not in {"http", "https"}
        or parsed.hostname is None
        or parsed.hostname.lower() != peer_id.lower()
        or parsed.username is not None
        or parsed.password is not None
        or parsed.path != "/peer/v1/rule-updates"
        or parsed.query
        or parsed.fragment
        or port not in {None, 8091}
    ):
        raise PeerSyncError("peer_endpoint_invalid", 503)
    return value


def peer_response_auth_headers(
    peer: TrustedPeer, request_nonce: str, status: int, body: bytes, *, now: float | None = None
) -> dict[str, str]:
    timestamp = str(int(time.time() if now is None else now))
    body_digest = hashlib.sha256(body).hexdigest()
    signed = f"{timestamp}\n{request_nonce}\n{status}\n{body_digest}".encode("ascii")
    auth = hmac.new(peer.transport_key, signed, hashlib.sha256).hexdigest()
    return {
        "X-Peer-Response-Timestamp": timestamp,
        "X-Peer-Response-Auth": auth,
    }


def verify_peer_response(
    peer: TrustedPeer,
    request_nonce: str,
    status: int,
    body: bytes,
    timestamp: str,
    auth: str,
    *,
    now: float | None = None,
) -> bool:
    if not isinstance(timestamp, str) or not timestamp.isdigit() or not isinstance(auth, str):
        return False
    try:
        numeric_timestamp = int(timestamp)
    except ValueError:
        return False
    current = time.time() if now is None else now
    if abs(current - numeric_timestamp) > TRANSPORT_WINDOW_SECONDS:
        return False
    expected = peer_response_auth_headers(
        peer, request_nonce, status, body, now=numeric_timestamp
    )["X-Peer-Response-Auth"]
    return hmac.compare_digest(auth, expected)


def load_peer_trust(path: Path) -> dict[str, TrustedPeer]:
    """Load operator-provisioned keys. No trust file means sync stays off."""
    path = Path(path)
    try:
        document = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=_unique_object)
    except FileNotFoundError:
        return {}
    except (OSError, ValueError, UnicodeDecodeError) as exc:
        raise PeerSyncError("peer_trust_unreadable", 503) from exc
    if not isinstance(document, dict) or set(document) != {"schema_version", "peers"}:
        raise PeerSyncError("peer_trust_schema_invalid", 503)
    if document.get("schema_version") != 1 or not isinstance(document.get("peers"), list):
        raise PeerSyncError("peer_trust_schema_invalid", 503)

    peers: dict[str, TrustedPeer] = {}
    key_ids: set[str] = set()
    base = path.parent
    for record in document["peers"]:
        required_fields = {
            "peer_id", "org_id", "key_id", "ed25519_public_key", "transport_hmac_key"
        }
        if not isinstance(record, dict) or frozenset(record) not in {
            frozenset(required_fields), frozenset(required_fields | {"endpoint"})
        }:
            raise PeerSyncError("peer_trust_entry_invalid", 503)
        peer_id, org_id, key_id = record["peer_id"], record["org_id"], record["key_id"]
        if not all(isinstance(value, str) and NODE_ID_RE.fullmatch(value) for value in (peer_id, org_id)):
            raise PeerSyncError("peer_trust_identity_invalid", 503)
        if not isinstance(key_id, str) or not NODE_ID_RE.fullmatch(key_id) or key_id in key_ids:
            raise PeerSyncError("peer_trust_key_id_invalid", 503)
        if peer_id in peers:
            raise PeerSyncError("peer_trust_duplicate_peer", 503)
        public_key_file = _safe_child(base, record["ed25519_public_key"], "public_key_file")
        transport_key_file = _safe_child(base, record["transport_hmac_key"], "transport_key_file")
        try:
            transport_key = transport_key_file.read_bytes()
        except OSError as exc:
            raise PeerSyncError("transport_key_unreadable", 503) from exc
        if len(transport_key) < 32:
            raise PeerSyncError("transport_key_too_short", 503)
        if os.name != "nt" and stat.S_IMODE(transport_key_file.stat().st_mode) & 0o077:
            raise PeerSyncError("transport_key_permissions_too_open", 503)
        endpoint = (
            _validate_peer_endpoint(record["endpoint"], peer_id)
            if "endpoint" in record
            else None
        )
        peers[peer_id] = TrustedPeer(
            peer_id, org_id, key_id, public_key_file, transport_key, endpoint
        )
        key_ids.add(key_id)
    return peers


def sign_ed25519(
    private_key_file: Path,
    message: bytes,
    *,
    openssl_bin: str | None = None,
) -> str:
    """Create a raw Ed25519 signature (base64) with the image's OpenSSL 3 CLI."""
    try:
        with tempfile.TemporaryDirectory(prefix="ips-peer-sign-") as directory:
            message_path = Path(directory) / "manifest.bin"
            signature_path = Path(directory) / "signature.bin"
            message_path.write_bytes(message)
            result = subprocess.run(
                [
                    openssl_bin or os.environ.get("OPENSSL_BIN", "openssl"),
                    "pkeyutl", "-sign", "-inkey", str(private_key_file),
                    "-rawin", "-in", str(message_path), "-out", str(signature_path),
                ],
                capture_output=True,
                timeout=5,
                check=False,
            )
            if result.returncode != 0 or not signature_path.is_file():
                raise PeerSyncError("manifest_signing_failed", 503)
            signature = signature_path.read_bytes()
            if len(signature) != 64:
                raise PeerSyncError("manifest_signing_failed", 503)
            return base64.b64encode(signature).decode("ascii")
    except PeerSyncError:
        raise
    except (OSError, subprocess.SubprocessError) as exc:
        raise PeerSyncError("manifest_signing_failed", 503) from exc


def verify_ed25519(
    public_key_file: Path,
    message: bytes,
    signature_b64: str,
    *,
    openssl_bin: str | None = None,
) -> bool:
    """Verify a raw Ed25519 signature with the image's OpenSSL 3 CLI."""
    try:
        signature = base64.b64decode(signature_b64, validate=True)
    except (TypeError, ValueError):
        return False
    if len(signature) != 64:
        return False
    try:
        with tempfile.TemporaryDirectory(prefix="ips-peer-verify-") as directory:
            message_path = Path(directory) / "manifest.bin"
            signature_path = Path(directory) / "signature.bin"
            message_path.write_bytes(message)
            signature_path.write_bytes(signature)
            result = subprocess.run(
                [
                    openssl_bin or os.environ.get("OPENSSL_BIN", "openssl"),
                    "pkeyutl", "-verify", "-pubin", "-inkey", str(public_key_file),
                    "-rawin", "-in", str(message_path), "-sigfile", str(signature_path),
                ],
                capture_output=True,
                timeout=5,
                check=False,
            )
            return result.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def _parse_utc(value: object, field: str) -> float:
    if not isinstance(value, str):
        raise PeerSyncError(f"{field}_invalid")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise PeerSyncError(f"{field}_invalid") from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise PeerSyncError(f"{field}_timezone_required")
    return parsed.astimezone(timezone.utc).timestamp()


class RuleSyncReceiver:
    """Authenticate, verify, deduplicate, sequence, validate, and queue updates."""

    def __init__(
        self,
        *,
        db_path: Path,
        node_id: str,
        peers: dict[str, TrustedPeer],
        validate_rule: Callable[[str], bool],
        signature_verifier: Callable[[Path, bytes, str], bool] = verify_ed25519,
        apply_and_commit: Callable[[dict], dict] | None = None,
        clock: Callable[[], float] = time.time,
    ):
        self.db_path = Path(db_path)
        self.node_id = node_id
        self.peers = dict(peers)
        self.validate_rule = validate_rule
        self.signature_verifier = signature_verifier
        self.apply_and_commit = apply_and_commit
        self.clock = clock
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as connection:
            connection.executescript(
                """
                CREATE TABLE IF NOT EXISTS peer_transport_nonces (
                    peer_id TEXT NOT NULL,
                    nonce TEXT NOT NULL,
                    timestamp INTEGER NOT NULL,
                    PRIMARY KEY(peer_id, nonce)
                );
                CREATE TABLE IF NOT EXISTS peer_rule_updates (
                    update_id TEXT PRIMARY KEY,
                    origin_node_id TEXT NOT NULL,
                    origin_org_id TEXT NOT NULL,
                    version INTEGER NOT NULL,
                    manifest_sha256 TEXT NOT NULL,
                    content_sha256 TEXT NOT NULL,
                    update_type TEXT NOT NULL,
                    status TEXT NOT NULL,
                    manifest_json TEXT NOT NULL,
                    received_at REAL NOT NULL,
                    local_rule_status TEXT NOT NULL DEFAULT 'NOT_APPLIED',
                    fabric_status TEXT NOT NULL DEFAULT 'NOT_COMMITTED',
                    fabric_transaction_id TEXT,
                    synced_at REAL,
                    UNIQUE(origin_node_id, version)
                );
                CREATE TABLE IF NOT EXISTS peer_origin_versions (
                    origin_node_id TEXT PRIMARY KEY,
                    contiguous_version INTEGER NOT NULL DEFAULT 0
                );
                CREATE INDEX IF NOT EXISTS idx_peer_updates_origin_status
                    ON peer_rule_updates(origin_node_id, status, version);
                """
            )
            existing_cols = {
                row[1]
                for row in connection.execute("PRAGMA table_info(peer_rule_updates)").fetchall()
            }
            for col_name, col_def in (
                ("local_rule_status", "TEXT NOT NULL DEFAULT 'NOT_APPLIED'"),
                ("fabric_status", "TEXT NOT NULL DEFAULT 'NOT_COMMITTED'"),
                ("fabric_transaction_id", "TEXT"),
                ("synced_at", "REAL"),
            ):
                if col_name not in existing_cols:
                    connection.execute(f"ALTER TABLE peer_rule_updates ADD COLUMN {col_name} {col_def}")

    @contextmanager
    def _connect(self):
        connection = sqlite3.connect(self.db_path, timeout=30)
        connection.execute("PRAGMA busy_timeout=30000")
        try:
            yield connection
        except Exception:
            connection.rollback()
            raise
        else:
            connection.commit()
        finally:
            connection.close()

    def receive(
        self,
        *,
        peer_id: str,
        timestamp: str,
        nonce: str,
        auth: str,
        body: bytes,
    ) -> dict:
        if len(body) > MAX_MANIFEST_BYTES:
            raise PeerSyncError("request_too_large", 413)
        peer = self.peers.get(peer_id)
        if peer is None:
            raise PeerSyncError("peer_not_trusted", 403)
        self._authenticate_transport(peer, timestamp, nonce, auth, body)
        try:
            manifest = json.loads(body.decode("utf-8"), object_pairs_hook=_unique_object)
        except (ValueError, UnicodeDecodeError) as exc:
            raise PeerSyncError("invalid_manifest_json") from exc
        signed_payload, manifest_digest, content_digest = self._validate_manifest(peer, manifest)
        signature = manifest.get("signature")
        if not isinstance(signature, str) or not self.signature_verifier(
            peer.public_key_file, signed_payload, signature
        ):
            raise PeerSyncError("invalid_manifest_signature", 403)
        previous = self._previously_accepted(manifest, manifest_digest)
        if previous is not None:
            return previous
        if manifest["type"] == "RULE_UPDATE":
            try:
                valid = self.validate_rule(manifest["rule"])
            except Exception as exc:
                raise PeerSyncError("suricata_rule_validation_unavailable", 503) from exc
            if not valid:
                raise PeerSyncError("suricata_rule_validation_failed", 422)
        return self._persist(manifest, manifest_digest, content_digest)

    def _previously_accepted(self, manifest: dict, manifest_digest: str) -> dict | None:
        try:
            with self._connect() as connection:
                row = connection.execute(
                    "SELECT manifest_sha256, status, local_rule_status, fabric_status, fabric_transaction_id "
                    "FROM peer_rule_updates WHERE update_id=?",
                    (manifest["update_id"],),
                ).fetchone()
        except sqlite3.Error as exc:
            raise PeerSyncError("peer_update_store_unavailable", 503) from exc
        if row is None:
            return None
        if row[0] != manifest_digest:
            raise PeerSyncError("update_id_conflict", 409)
        return self._response(
            manifest["update_id"],
            row[1],
            duplicate=True,
            local_rule_status=row[2],
            fabric_status=row[3],
            fabric_transaction_id=row[4],
        )

    def _authenticate_transport(
        self, peer: TrustedPeer, timestamp: str, nonce: str, auth: str, body: bytes
    ) -> None:
        if not isinstance(timestamp, str) or not timestamp.isdigit():
            raise PeerSyncError("peer_timestamp_invalid", 401)
        if not isinstance(nonce, str) or not NONCE_RE.fullmatch(nonce):
            raise PeerSyncError("peer_nonce_invalid", 401)
        try:
            numeric_timestamp = int(timestamp)
        except ValueError as exc:
            raise PeerSyncError("peer_timestamp_invalid", 401) from exc
        if abs(self.clock() - numeric_timestamp) > TRANSPORT_WINDOW_SECONDS:
            raise PeerSyncError("peer_timestamp_expired", 401)
        body_digest = hashlib.sha256(body).hexdigest()
        signed = f"{timestamp}\n{nonce}\n{body_digest}".encode("ascii")
        expected = hmac.new(peer.transport_key, signed, hashlib.sha256).hexdigest()
        if not isinstance(auth, str) or not hmac.compare_digest(auth, expected):
            raise PeerSyncError("peer_transport_auth_failed", 403)
        try:
            with self._connect() as connection:
                connection.execute(
                    "INSERT INTO peer_transport_nonces(peer_id, nonce, timestamp) VALUES (?, ?, ?)",
                    (peer.peer_id, nonce.lower(), numeric_timestamp),
                )
        except sqlite3.IntegrityError as exc:
            raise PeerSyncError("peer_request_replayed", 409) from exc
        except sqlite3.Error as exc:
            raise PeerSyncError("peer_replay_store_unavailable", 503) from exc

    def _validate_manifest(
        self, peer: TrustedPeer, manifest: object
    ) -> tuple[bytes, str, str]:
        required = {
            "schema_version", "type", "update_id", "origin_node_id", "origin_org_id",
            "version", "created_at", "expires_at", "content_sha256", "signing_key_id",
            "policy_tags", "signature",
        }
        optional = {
            "test_id", "event_id", "sid", "rev", "rule", "event", "content_ref",
            "origin_fabric_transaction_id",
        }
        if not isinstance(manifest, dict) or required - set(manifest) or set(manifest) - required - optional:
            raise PeerSyncError("manifest_schema_invalid")
        schema_version = manifest.get("schema_version")
        if isinstance(schema_version, bool) or schema_version != 1:
            raise PeerSyncError("manifest_schema_unsupported")
        update_id = manifest.get("update_id")
        if not isinstance(update_id, str) or not UPDATE_ID_RE.fullmatch(update_id):
            raise PeerSyncError("update_id_invalid")
        if manifest.get("origin_node_id") != peer.peer_id or manifest.get("origin_org_id") != peer.org_id:
            raise PeerSyncError("manifest_origin_mismatch", 403)
        if manifest.get("signing_key_id") != peer.key_id:
            raise PeerSyncError("manifest_key_id_untrusted", 403)
        version = manifest.get("version")
        if (
            isinstance(version, bool)
            or not isinstance(version, int)
            or version < 1
            or version > 9_223_372_036_854_775_807
        ):
            raise PeerSyncError("manifest_version_invalid")
        created = _parse_utc(manifest.get("created_at"), "created_at")
        expires = _parse_utc(manifest.get("expires_at"), "expires_at")
        now = self.clock()
        if created > now + MAX_CLOCK_SKEW_SECONDS or expires <= now:
            raise PeerSyncError("manifest_expired_or_future")
        if expires <= created or expires - created > MAX_MANIFEST_TTL_SECONDS:
            raise PeerSyncError("manifest_ttl_invalid")
        content_sha = manifest.get("content_sha256")
        if not isinstance(content_sha, str) or not SHA256_RE.fullmatch(content_sha):
            raise PeerSyncError("content_hash_invalid")
        policy_tags = manifest.get("policy_tags")
        if not isinstance(policy_tags, list) or len(policy_tags) > 16 or any(
            not isinstance(item, str) or not re.fullmatch(r"[A-Za-z0-9._:-]{1,64}", item)
            for item in policy_tags
        ):
            raise PeerSyncError("policy_tags_invalid")
        for optional_id in ("test_id", "event_id"):
            if optional_id in manifest:
                value = manifest[optional_id]
                if not isinstance(value, str) or not value or len(value) > 128 or any(
                    ord(character) < 32 for character in value
                ):
                    raise PeerSyncError(f"{optional_id}_invalid")
        if "origin_fabric_transaction_id" in manifest:
            value = manifest["origin_fabric_transaction_id"]
            if not isinstance(value, str) or not value or len(value) > 256 or any(
                ord(character) < 33 for character in value
            ):
                raise PeerSyncError("origin_fabric_transaction_id_invalid")
        update_type = manifest.get("type")
        if update_type == "RULE_UPDATE":
            rule = manifest.get("rule")
            sid = manifest.get("sid")
            rev = manifest.get("rev")
            if not isinstance(rule, str) or not rule:
                raise PeerSyncError("rule_content_invalid")
            try:
                encoded_rule = rule.encode("utf-8")
            except UnicodeEncodeError as exc:
                raise PeerSyncError("rule_content_invalid") from exc
            if len(encoded_rule) > MAX_RULE_BYTES:
                raise PeerSyncError("rule_content_invalid")
            if isinstance(sid, bool) or not isinstance(sid, int) or isinstance(rev, bool) or not isinstance(rev, int):
                raise PeerSyncError("rule_metadata_invalid")
            try:
                parsed_sid = rule_sid(rule)
            except RuleLifecycleError as exc:
                raise PeerSyncError("invalid_rule") from exc
            if parsed_sid != sid or rev < 1:
                raise PeerSyncError("rule_metadata_mismatch")
            content = encoded_rule
        elif update_type == "DETECTION_EVENT":
            event = manifest.get("event")
            if not isinstance(event, dict) or "rule" in manifest or "sid" in manifest or "rev" in manifest:
                raise PeerSyncError("detection_event_schema_invalid")
            content = canonical_json(event)
        else:
            raise PeerSyncError("manifest_type_invalid")
        actual_content_sha = hashlib.sha256(content).hexdigest()
        if not hmac.compare_digest(actual_content_sha, content_sha):
            raise PeerSyncError("content_hash_mismatch")
        signed_manifest = {key: value for key, value in manifest.items() if key != "signature"}
        signed_payload = canonical_json(signed_manifest)
        manifest_digest = hashlib.sha256(canonical_json(manifest)).hexdigest()
        return signed_payload, manifest_digest, actual_content_sha

    def _persist(self, manifest: dict, manifest_digest: str, content_digest: str) -> dict:
        origin = manifest["origin_node_id"]
        update_id = manifest["update_id"]
        version = manifest["version"]
        update_type = manifest["type"]
        manifest_json = canonical_json(manifest).decode("utf-8")
        try:
            with self._connect() as connection:
                connection.execute("BEGIN IMMEDIATE")
                by_id = connection.execute(
                    "SELECT manifest_sha256, status, local_rule_status, fabric_status, fabric_transaction_id "
                    "FROM peer_rule_updates WHERE update_id=?",
                    (update_id,),
                ).fetchone()
                if by_id:
                    if by_id[0] != manifest_digest:
                        raise PeerSyncError("update_id_conflict", 409)
                    connection.rollback()
                    return self._response(
                        update_id,
                        by_id[1],
                        duplicate=True,
                        local_rule_status=by_id[2],
                        fabric_status=by_id[3],
                        fabric_transaction_id=by_id[4],
                    )
                by_version = connection.execute(
                    "SELECT update_id, manifest_sha256 FROM peer_rule_updates "
                    "WHERE origin_node_id=? AND version=?",
                    (origin, version),
                ).fetchone()
                if by_version:
                    raise PeerSyncError("origin_version_conflict", 409)
                row = connection.execute(
                    "SELECT contiguous_version FROM peer_origin_versions WHERE origin_node_id=?",
                    (origin,),
                ).fetchone()
                contiguous = int(row[0]) if row else 0
                if version <= contiguous:
                    raise PeerSyncError("manifest_version_replay", 409)
                status = self._pending_status(update_type) if version == contiguous + 1 else "QUEUED_GAP"
                connection.execute(
                    "INSERT INTO peer_rule_updates ("
                    "update_id, origin_node_id, origin_org_id, version, manifest_sha256, "
                    "content_sha256, update_type, status, manifest_json, received_at"
                    ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        update_id, origin, manifest["origin_org_id"], version,
                        manifest_digest, content_digest, update_type, status,
                        manifest_json, self.clock(),
                    ),
                )
                if version == contiguous + 1:
                    contiguous += 1
                    while True:
                        queued = connection.execute(
                            "SELECT update_id, update_type, version FROM peer_rule_updates "
                            "WHERE origin_node_id=? AND version=? AND status='QUEUED_GAP'",
                            (origin, contiguous + 1),
                        ).fetchone()
                        if not queued:
                            break
                        connection.execute(
                            "UPDATE peer_rule_updates SET status=? WHERE update_id=?",
                            (self._pending_status(queued[1]), queued[0]),
                        )
                        contiguous = int(queued[2])
                    connection.execute(
                        "INSERT INTO peer_origin_versions(origin_node_id, contiguous_version) VALUES (?, ?) "
                        "ON CONFLICT(origin_node_id) DO UPDATE SET contiguous_version=excluded.contiguous_version",
                        (origin, contiguous),
                    )
                connection.commit()
        except PeerSyncError:
            raise
        except sqlite3.IntegrityError as exc:
            raise PeerSyncError("manifest_replay_conflict", 409) from exc
        except sqlite3.Error as exc:
            raise PeerSyncError("peer_update_store_unavailable", 503) from exc
        if status != "QUEUED_GAP" and self.apply_and_commit is not None:
            self._finalize_contiguous_updates(origin)
            try:
                with self._connect() as connection:
                    latest = connection.execute(
                        "SELECT status, local_rule_status, fabric_status, fabric_transaction_id "
                        "FROM peer_rule_updates WHERE update_id=?",
                        (update_id,),
                    ).fetchone()
                if latest is not None:
                    return self._response(
                        update_id,
                        latest[0],
                        duplicate=False,
                        local_rule_status=latest[1],
                        fabric_status=latest[2],
                        fabric_transaction_id=latest[3],
                    )
            except sqlite3.Error:
                pass
        return self._response(update_id, status, duplicate=False)

    def _finalize_contiguous_updates(self, origin_node_id: str) -> None:
        if self.apply_and_commit is None:
            return
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT update_id, update_type, manifest_json "
                "FROM peer_rule_updates "
                "WHERE origin_node_id=? AND status IN ('PENDING_APPROVAL', 'PENDING_LEDGER') "
                "ORDER BY version ASC",
                (origin_node_id,),
            ).fetchall()
        for pending_id, pending_type, encoded_manifest in rows:
            try:
                self._apply_single_pending(pending_id, pending_type, json.loads(encoded_manifest))
            except Exception:
                break

    def approve_pending(self, update_id: str, apply_fn: Callable[[dict], dict] | None = None) -> dict:
        fn = apply_fn or self.apply_and_commit
        if fn is None:
            raise PeerSyncError("peer_apply_handler_unavailable", 503)
        with self._connect() as connection:
            row = connection.execute(
                "SELECT update_type, status, manifest_json, local_rule_status, fabric_status, fabric_transaction_id "
                "FROM peer_rule_updates WHERE update_id=?",
                (update_id,),
            ).fetchone()
        if row is None:
            raise PeerSyncError("peer_update_not_found", 404)
        update_type, status, encoded_manifest, local_rule_status, fabric_status, fabric_tx = row
        if status == "SYNCED":
            return self._response(
                update_id,
                status,
                duplicate=True,
                local_rule_status=local_rule_status,
                fabric_status=fabric_status,
                fabric_transaction_id=fabric_tx,
            )
        if status == "QUEUED_GAP":
            raise PeerSyncError("peer_update_waiting_for_prior_version", 409)
        return self._apply_single_pending(update_id, update_type, json.loads(encoded_manifest), fn)

    def _apply_single_pending(
        self,
        update_id: str,
        update_type: str,
        manifest: dict,
        apply_fn: Callable[[dict], dict] | None = None,
    ) -> dict:
        fn = apply_fn or self.apply_and_commit
        if fn is None:
            raise PeerSyncError("peer_apply_handler_unavailable", 503)
        outcome = fn(manifest)
        if not isinstance(outcome, dict):
            raise PeerSyncError("peer_apply_invalid_outcome", 503)
        local_rule_status = outcome.get("local_rule_status")
        fabric_status = outcome.get("fabric_status")
        fabric_tx = outcome.get("fabric_transaction_id")
        expected_rule_status = "ACTIVE_VERIFIED" if update_type == "RULE_UPDATE" else "NOT_APPLICABLE"
        if (
            local_rule_status != expected_rule_status
            or fabric_status != "COMMITTED"
            or not isinstance(fabric_tx, str)
            or not fabric_tx
        ):
            raise PeerSyncError("peer_apply_or_commit_incomplete", 503)
        now = self.clock()
        with self._connect() as connection:
            connection.execute(
                "UPDATE peer_rule_updates SET status='SYNCED', local_rule_status=?, "
                "fabric_status='COMMITTED', fabric_transaction_id=?, synced_at=? "
                "WHERE update_id=?",
                (local_rule_status, fabric_tx, now, update_id),
            )
        return self._response(
            update_id,
            "SYNCED",
            duplicate=False,
            local_rule_status=local_rule_status,
            fabric_status="COMMITTED",
            fabric_transaction_id=fabric_tx,
        )

    def list_received(self, limit: int = 50) -> list[dict]:
        limit = min(max(int(limit), 1), 500)
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT update_id, origin_node_id, origin_org_id, version, update_type, "
                "status, local_rule_status, fabric_status, fabric_transaction_id, received_at, synced_at "
                "FROM peer_rule_updates ORDER BY received_at DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [
            {
                "update_id": row[0],
                "origin_node_id": row[1],
                "origin_org_id": row[2],
                "version": row[3],
                "update_type": row[4],
                "status": row[5],
                "local_rule_status": row[6],
                "fabric_status": row[7],
                "fabric_transaction_id": row[8],
                "received_at": row[9],
                "synced_at": row[10],
            }
            for row in rows
        ]

    @staticmethod
    def _pending_status(update_type: str) -> str:
        return "PENDING_APPROVAL" if update_type == "RULE_UPDATE" else "PENDING_LEDGER"

    def _response(
        self,
        update_id: str,
        status: str,
        *,
        duplicate: bool,
        local_rule_status: str = "NOT_APPLIED",
        fabric_status: str = "NOT_COMMITTED",
        fabric_transaction_id: str | None = None,
    ) -> dict:
        synced = (
            status == "SYNCED"
            and fabric_status == "COMMITTED"
            and bool(fabric_transaction_id)
        )
        return {
            "node_id": self.node_id,
            "update_id": update_id,
            "status": status,
            "duplicate": duplicate,
            "synced": synced,
            "local_rule_status": local_rule_status,
            "fabric_status": fabric_status,
            "fabric_transaction_id": fabric_transaction_id,
        }


class RuleSyncOutbox:
    """Durably retry signed updates until a peer proves apply plus ledger commit.

    The caller must provide the actual receipt returned by its local Fabric
    adapter. This class never creates a transaction ID or equates delivery with
    synchronization. Peer ACKs are accepted only when they are HMAC-authenticated
    and report an active local rule plus a committed receiver transaction.
    """

    def __init__(
        self,
        *,
        db_path: Path,
        node_id: str,
        org_id: str,
        signing_key_id: str,
        public_key_file: Path,
        peers: dict[str, TrustedPeer],
        transport: Callable[[TrustedPeer, dict[str, str], bytes], tuple[int, dict[str, str], bytes]] | None = None,
        clock: Callable[[], float] = time.time,
    ):
        if not NODE_ID_RE.fullmatch(node_id) or not NODE_ID_RE.fullmatch(org_id):
            raise PeerSyncError("outbox_identity_invalid", 503)
        if not NODE_ID_RE.fullmatch(signing_key_id):
            raise PeerSyncError("outbox_key_id_invalid", 503)
        self.db_path = Path(db_path)
        self.node_id = node_id
        self.org_id = org_id
        self.signing_key_id = signing_key_id
        self.public_key_file = Path(public_key_file)
        if not self.public_key_file.is_file():
            raise PeerSyncError("outbox_signing_public_key_missing", 503)
        self.peers = dict(peers)
        for peer_id, peer in self.peers.items():
            if peer_id != peer.peer_id or peer_id == node_id:
                raise PeerSyncError("outbox_peer_identity_invalid", 503)
            if peer.endpoint is None:
                raise PeerSyncError("outbox_peer_endpoint_missing", 503)
            _validate_peer_endpoint(peer.endpoint, peer_id)
        self.transport = transport or self._http_post
        self.clock = clock
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as connection:
            connection.executescript(
                """
                CREATE TABLE IF NOT EXISTS peer_sync_outbox (
                    update_id TEXT NOT NULL,
                    peer_id TEXT NOT NULL,
                    version INTEGER NOT NULL,
                    manifest_sha256 TEXT NOT NULL,
                    manifest_json TEXT NOT NULL,
                    origin_fabric_transaction_id TEXT NOT NULL,
                    status TEXT NOT NULL,
                    attempts INTEGER NOT NULL DEFAULT 0,
                    next_attempt_at REAL NOT NULL,
                    last_http_status INTEGER,
                    last_error TEXT,
                    receiver_fabric_transaction_id TEXT,
                    created_at REAL NOT NULL,
                    updated_at REAL NOT NULL,
                    PRIMARY KEY(update_id, peer_id),
                    UNIQUE(peer_id, version)
                );
                CREATE INDEX IF NOT EXISTS idx_peer_sync_due
                    ON peer_sync_outbox(status, next_attempt_at);
                """
            )

    @contextmanager
    def _connect(self):
        connection = sqlite3.connect(self.db_path, timeout=30)
        connection.execute("PRAGMA busy_timeout=30000")
        try:
            yield connection
        except Exception:
            connection.rollback()
            raise
        else:
            connection.commit()
        finally:
            connection.close()

    def enqueue_committed(self, manifest: dict, fabric_receipt: dict) -> dict:
        """Queue one immutable signed manifest after an actual local commit.

        `fabric_receipt` must be the direct result returned by the node's
        reviewed Fabric adapter. A test fixture or fabricated value is not
        evidence of a real ledger transaction.
        """
        if not self.peers:
            raise PeerSyncError("outbox_no_registered_peers", 503)
        if not isinstance(fabric_receipt, dict) or fabric_receipt.get("status") != "COMMITTED":
            raise PeerSyncError("origin_fabric_commit_required", 409)
        transaction_id = fabric_receipt.get("transaction_id")
        if not isinstance(transaction_id, str) or not transaction_id or len(transaction_id) > 256 or any(
            ord(character) < 33 for character in transaction_id
        ):
            raise PeerSyncError("origin_fabric_transaction_id_invalid", 409)
        required = {
            "update_id", "origin_node_id", "origin_org_id", "version",
            "signing_key_id", "signature", "created_at", "expires_at",
            "origin_fabric_transaction_id", "type",
        }
        if not isinstance(manifest, dict) or required - set(manifest):
            raise PeerSyncError("outbox_manifest_invalid")
        update_id = manifest.get("update_id")
        version = manifest.get("version")
        if not isinstance(update_id, str) or not UPDATE_ID_RE.fullmatch(update_id):
            raise PeerSyncError("update_id_invalid")
        if isinstance(version, bool) or not isinstance(version, int) or version < 1:
            raise PeerSyncError("manifest_version_invalid")
        if (
            manifest.get("origin_node_id") != self.node_id
            or manifest.get("origin_org_id") != self.org_id
            or manifest.get("signing_key_id") != self.signing_key_id
        ):
            raise PeerSyncError("outbox_manifest_origin_mismatch", 403)
        if manifest.get("origin_fabric_transaction_id") != transaction_id:
            raise PeerSyncError("origin_fabric_receipt_mismatch", 409)
        if manifest.get("type") not in {"RULE_UPDATE", "DETECTION_EVENT"}:
            raise PeerSyncError("manifest_type_invalid")
        created = _parse_utc(manifest.get("created_at"), "created_at")
        expires = _parse_utc(manifest.get("expires_at"), "expires_at")
        now = self.clock()
        if created > now + MAX_CLOCK_SKEW_SECONDS or expires <= now:
            raise PeerSyncError("manifest_expired_or_future")
        if expires <= created or expires - created > MAX_MANIFEST_TTL_SECONDS:
            raise PeerSyncError("manifest_ttl_invalid")
        unsigned = {key: value for key, value in manifest.items() if key != "signature"}
        signature = manifest.get("signature")
        if not isinstance(signature, str) or not verify_ed25519(
            self.public_key_file, canonical_json(unsigned), signature
        ):
            raise PeerSyncError("outbox_manifest_signature_invalid", 403)
        body = canonical_json(manifest)
        if len(body) > MAX_MANIFEST_BYTES:
            raise PeerSyncError("request_too_large", 413)
        digest = hashlib.sha256(body).hexdigest()
        manifest_json = body.decode("utf-8")
        try:
            with self._connect() as connection:
                connection.execute("BEGIN IMMEDIATE")
                for peer_id in self.peers:
                    previous = connection.execute(
                        "SELECT manifest_sha256, origin_fabric_transaction_id FROM peer_sync_outbox "
                        "WHERE update_id=? AND peer_id=?",
                        (update_id, peer_id),
                    ).fetchone()
                    if previous:
                        if previous != (digest, transaction_id):
                            raise PeerSyncError("outbox_update_id_conflict", 409)
                        continue
                    connection.execute(
                        "INSERT INTO peer_sync_outbox (update_id, peer_id, version, manifest_sha256, "
                        "manifest_json, origin_fabric_transaction_id, status, next_attempt_at, created_at, updated_at) "
                        "VALUES (?, ?, ?, ?, ?, ?, 'PENDING', ?, ?, ?)",
                        (update_id, peer_id, version, digest, manifest_json, transaction_id, now, now, now),
                    )
        except PeerSyncError:
            raise
        except sqlite3.IntegrityError as exc:
            raise PeerSyncError("outbox_version_conflict", 409) from exc
        except sqlite3.Error as exc:
            raise PeerSyncError("outbox_store_unavailable", 503) from exc
        peer_statuses = self.status(update_id)
        peer_states = [record["status"] for record in peer_statuses]
        all_synced = len(peer_states) == len(self.peers) and all(
            state == "SYNCED" for state in peer_states
        )
        return {
            "update_id": update_id,
            "status": (
                "SYNCED" if all_synced else
                "PARTIAL" if any(state == "SYNCED" for state in peer_states) else
                "QUEUED"
            ),
            "synced": all_synced,
            "peer_count": len(peer_statuses),
        }

    def dispatch_due(self, *, now: float | None = None, limit: int = 32) -> dict:
        current = self.clock() if now is None else now
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 100:
            raise PeerSyncError("outbox_batch_limit_invalid")
        try:
            with self._connect() as connection:
                rows = connection.execute(
                    "SELECT update_id, peer_id, manifest_json, attempts FROM peer_sync_outbox "
                    "WHERE status='PENDING' AND next_attempt_at<=? ORDER BY next_attempt_at, update_id LIMIT ?",
                    (current, limit),
                ).fetchall()
        except sqlite3.Error as exc:
            raise PeerSyncError("outbox_store_unavailable", 503) from exc
        attempted = synced = expired = 0
        for update_id, peer_id, manifest_json, previous_attempts in rows:
            manifest = json.loads(manifest_json)
            if _parse_utc(manifest.get("expires_at"), "expires_at") <= current:
                self._set_expired(update_id, peer_id, current)
                expired += 1
                continue
            peer = self.peers.get(peer_id)
            if peer is None:
                self._schedule_retry(update_id, peer_id, previous_attempts, current, None, "peer_not_configured")
                attempted += 1
                continue
            body = manifest_json.encode("utf-8")
            timestamp = str(int(current))
            nonce = secrets.token_hex(32)
            body_digest = hashlib.sha256(body).hexdigest()
            signed = f"{timestamp}\n{nonce}\n{body_digest}".encode("ascii")
            auth = hmac.new(peer.transport_key, signed, hashlib.sha256).hexdigest()
            headers = {
                "Content-Type": "application/json",
                "X-Peer-Id": self.node_id,
                "X-Peer-Timestamp": timestamp,
                "X-Peer-Nonce": nonce,
                "X-Peer-Auth": auth,
            }
            attempted += 1
            try:
                status, response_headers, response_body = self.transport(peer, headers, body)
                response_headers = {str(key).lower(): str(value) for key, value in response_headers.items()}
                response_auth_valid = verify_peer_response(
                    peer,
                    nonce,
                    status,
                    response_body,
                    response_headers.get("x-peer-response-timestamp", ""),
                    response_headers.get("x-peer-response-auth", ""),
                    now=current,
                )
                response = json.loads(response_body.decode("utf-8")) if response_auth_valid else None
                if self._is_committed_ack(peer, manifest, status, response):
                    receiver_tx = response["fabric_transaction_id"]
                    self._mark_synced(update_id, peer_id, previous_attempts + 1, status, receiver_tx, current)
                    synced += 1
                    continue
                error = "receiver_ack_unverified" if not response_auth_valid else "receiver_not_committed"
            except Exception:
                status = None
                error = "peer_transport_failed"
            self._schedule_retry(update_id, peer_id, previous_attempts, current, status, error)
        return {
            "attempted": attempted,
            "synced": synced,
            "expired": expired,
            "remaining": self.pending_count(),
        }

    @staticmethod
    def _is_committed_ack(peer: TrustedPeer, manifest: dict, status: int, response: object) -> bool:
        if not isinstance(response, dict) or status != 200:
            return False
        if (
            response.get("node_id") != peer.peer_id
            or response.get("update_id") != manifest.get("update_id")
            or response.get("status") != "SYNCED"
            or response.get("synced") is not True
            or response.get("fabric_status") != "COMMITTED"
        ):
            return False
        if manifest.get("type") == "RULE_UPDATE" and response.get("local_rule_status") != "ACTIVE_VERIFIED":
            return False
        if manifest.get("type") == "DETECTION_EVENT" and response.get("local_rule_status") != "NOT_APPLICABLE":
            return False
        transaction_id = response.get("fabric_transaction_id")
        return isinstance(transaction_id, str) and bool(transaction_id) and len(transaction_id) <= 256 and not any(
            ord(character) < 33 for character in transaction_id
        )

    @staticmethod
    def _http_post(peer: TrustedPeer, headers: dict[str, str], body: bytes):
        class NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, req, fp, code, msg, hdrs, newurl):
                return None

        request = urllib.request.Request(peer.endpoint, data=body, headers=headers, method="POST")
        opener = urllib.request.build_opener(NoRedirect())
        try:
            response = opener.open(request, timeout=3)
        except urllib.error.HTTPError as exc:
            response = exc
        with response:
            response_body = response.read(MAX_MANIFEST_BYTES + 1)
            if len(response_body) > MAX_MANIFEST_BYTES:
                raise PeerSyncError("peer_response_too_large", 502)
            return response.status, {key.lower(): value for key, value in response.headers.items()}, response_body

    def _mark_synced(
        self, update_id: str, peer_id: str, attempts: int, http_status: int,
        receiver_tx: str, now: float
    ) -> None:
        with self._connect() as connection:
            connection.execute(
                "UPDATE peer_sync_outbox SET status='SYNCED', attempts=?, last_http_status=?, "
                "last_error=NULL, receiver_fabric_transaction_id=?, updated_at=? "
                "WHERE update_id=? AND peer_id=? AND status='PENDING'",
                (attempts, http_status, receiver_tx, now, update_id, peer_id),
            )

    def _schedule_retry(
        self, update_id: str, peer_id: str, previous_attempts: int, now: float,
        http_status: int | None, error: str
    ) -> None:
        attempts = previous_attempts + 1
        delay = min(300, 5 * (2 ** min(previous_attempts, 6)))
        with self._connect() as connection:
            connection.execute(
                "UPDATE peer_sync_outbox SET attempts=?, next_attempt_at=?, last_http_status=?, "
                "last_error=?, updated_at=? WHERE update_id=? AND peer_id=? AND status='PENDING'",
                (attempts, now + delay, http_status, error, now, update_id, peer_id),
            )

    def _set_expired(self, update_id: str, peer_id: str, now: float) -> None:
        with self._connect() as connection:
            connection.execute(
                "UPDATE peer_sync_outbox SET status='EXPIRED_NEEDS_REISSUE', last_error='manifest_expired', "
                "updated_at=? WHERE update_id=? AND peer_id=? AND status='PENDING'",
                (now, update_id, peer_id),
            )

    def pending_count(self) -> int:
        with self._connect() as connection:
            return int(connection.execute(
                "SELECT COUNT(*) FROM peer_sync_outbox WHERE status='PENDING'"
            ).fetchone()[0])

    def list_outbox(self, limit: int = 50) -> list[dict]:
        limit = min(max(int(limit), 1), 500)
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT update_id, peer_id, version, status, attempts, last_http_status, "
                "last_error, origin_fabric_transaction_id, receiver_fabric_transaction_id, updated_at "
                "FROM peer_sync_outbox ORDER BY updated_at DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [
            {
                "update_id": row[0],
                "peer_id": row[1],
                "version": row[2],
                "status": row[3],
                "attempts": row[4],
                "last_http_status": row[5],
                "last_error": row[6],
                "origin_fabric_transaction_id": row[7],
                "receiver_fabric_transaction_id": row[8],
                "updated_at": row[9],
            }
            for row in rows
        ]

    def status(self, update_id: str) -> list[dict]:
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT peer_id, status, attempts, next_attempt_at, last_http_status, last_error, "
                "origin_fabric_transaction_id, receiver_fabric_transaction_id "
                "FROM peer_sync_outbox WHERE update_id=? ORDER BY peer_id",
                (update_id,),
            ).fetchall()
        return [
            {
                "peer_id": row[0], "status": row[1], "attempts": row[2],
                "next_attempt_at": row[3], "last_http_status": row[4], "last_error": row[5],
                "origin_fabric_transaction_id": row[6], "receiver_fabric_transaction_id": row[7],
            }
            for row in rows
        ]
