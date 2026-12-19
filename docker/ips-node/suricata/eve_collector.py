#!/usr/bin/env python3
"""Persist actual Suricata EVE alerts into this node's SQLite store."""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import math
import os
import re
import sqlite3
import socket
import sys
import threading
import time
from datetime import datetime, timedelta, timezone
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

FABRIC_MODULE_DIR = Path(__file__).resolve().parents[1] / "fabric"
if str(FABRIC_MODULE_DIR) not in sys.path:
    sys.path.insert(0, str(FABRIC_MODULE_DIR))
from fabric_client import (  # noqa: E402
    FabricClient,
    FabricClientError,
    FabricConfig,
    make_ledger_record,
)

from flow_gate import evaluate_and_score, normalized_tuple
from ai_rule_deployer import AiRuleDeployer, create_system_ai_rule_deployer
from rule_lifecycle import (
    RuleLifecycle,
    RuleLifecycleError,
    create_system_rule_lifecycle,
    rule_sid,
    stable_sid,
)
from rule_sync import (
    PeerSyncError,
    RuleSyncOutbox,
    RuleSyncReceiver,
    canonical_json,
    load_peer_trust,
    peer_response_auth_headers,
    sign_ed25519,
)


NODE_ID = os.environ.get("NODE_ID", "").strip()
EVE_FILE = Path(os.environ.get("SURICATA_EVE_FILE", "/var/log/suricata/eve.json"))
DB_PATH = Path(os.environ.get("SURICATA_DB_PATH", "/app/database/suricata_alerts.sqlite3"))
COLLECTOR_PORT = int(os.environ.get("SURICATA_COLLECTOR_PORT", "8091"))
LAB_VICTIM_PORT = int(os.environ.get("IPS_LAB_VICTIM_PORT", "8095"))
DEFAULT_NODE_ROLE = os.environ.get("IPS_NODE_ROLE", "ips").strip().lower() or "ips"
SUPPORTED_NODE_ROLES = ("ips", "victim", "attacker", "observer")
SURICATA_PID_FILE = Path(os.environ.get("SURICATA_PID_FILE", "/run/suricata/suricata.pid"))
SURICATA_INTERFACE = os.environ.get("SURICATA_INTERFACE", "eth0")
ML_SCORER_URL = os.environ.get("ML_SCORER_URL", "http://127.0.0.1:8092")
FLOW_GATE_MAX_WAIT_SECONDS = float(os.environ.get("FLOW_GATE_MAX_WAIT_SECONDS", "120"))
FLOW_GATE_TOLERANCE_SECONDS = float(os.environ.get("FLOW_GATE_TOLERANCE_SECONDS", "3"))
FLOW_GATE_POLL_SECONDS = float(os.environ.get("FLOW_GATE_POLL_SECONDS", "0.5"))
STOP = threading.Event()
SCORER_LOAD_ERROR: str | None = None
RULE_MANAGER: RuleLifecycle | None = None
AI_RULE_DEPLOYER: AiRuleDeployer | None = None
SYNC_RECEIVER: RuleSyncReceiver | None = None
SYNC_OUTBOX: RuleSyncOutbox | None = None
FABRIC_CLIENT: FabricClient | None = None
AI_ENGINE_URL = os.environ.get("AI_ENGINE_URL", "").strip().rstrip("/")
AI_ENGINE_TOKEN = os.environ.get("AI_ENGINE_TOKEN", "").strip()
AI_AUTO_GENERATE_RULES = os.environ.get("AI_AUTO_GENERATE_RULES", "false").strip().lower() in {
    "1", "true", "yes"
}
SURICATA_IPS_MODE = os.environ.get("SURICATA_IPS_MODE", "ids").strip().lower() or "ids"
SURICATA_ALLOW_DROP_RULES = os.environ.get("SURICATA_ALLOW_DROP_RULES", "false").strip().lower() in {
    "1", "true", "yes"
}
PEER_SIGNING_PRIVATE_KEY_FILE = os.environ.get("IPS_PEER_SIGNING_PRIVATE_KEY_FILE", "").strip()
PEER_AUTO_APPLY_TRUSTED = os.environ.get("IPS_PEER_AUTO_APPLY_TRUSTED", "false").strip().lower() in {
    "1", "true", "yes"
}

CFM_REQUIRED_FIELDS = (
    "src_ip", "dst_ip", "src_port", "dst_port", "protocol", "timestamp",
    "flow_duration", "tot_fwd_pkts", "tot_bwd_pkts", "totlen_fwd_pkts",
    "totlen_bwd_pkts", "flow_byts_s", "flow_pkts_s", "fwd_pkts_s",
    "bwd_pkts_s", "down_up_ratio",
)


def score_with_existing_model(flow: dict) -> dict:
    payload = json.dumps(flow, separators=(",", ":"), allow_nan=False).encode("utf-8")
    request = Request(
        f"{ML_SCORER_URL}/api/v1/score-flow",
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urlopen(request, timeout=15) as response:
            decoded = json.loads(response.read(2_000_001).decode("utf-8"))
    except HTTPError as exc:
        raise RuntimeError(f"scorer_http_{exc.code}") from exc
    except (URLError, TimeoutError, OSError) as exc:
        raise RuntimeError("scorer_unreachable") from exc
    if not isinstance(decoded, dict):
        raise RuntimeError("scorer_invalid_response")
    return decoded


def ml_component_state() -> str:
    global SCORER_LOAD_ERROR
    request = Request(f"{ML_SCORER_URL}/healthz", method="GET")
    try:
        with urlopen(request, timeout=1) as response:
            decoded = json.loads(response.read(16_385).decode("utf-8"))
    except (HTTPError, URLError, TimeoutError, OSError, json.JSONDecodeError):
        SCORER_LOAD_ERROR = "scorer_unavailable"
        return "unavailable"
    if isinstance(decoded, dict) and decoded.get("status") == "ready":
        SCORER_LOAD_ERROR = None
        return "ready"
    SCORER_LOAD_ERROR = decoded.get("error", "scorer_not_ready") if isinstance(decoded, dict) else "scorer_invalid_response"
    return "unavailable"


@contextmanager
def db_connection(timeout: int = 30):
    connection = sqlite3.connect(DB_PATH, timeout=timeout)
    try:
        connection.execute("PRAGMA busy_timeout=30000")
        yield connection
        connection.commit()
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()


def initialize_database() -> None:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    with db_connection(timeout=30) as connection:
        connection.execute("PRAGMA journal_mode=WAL")
        connection.execute("PRAGMA busy_timeout=30000")
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS suricata_alerts (
                alert_record_id TEXT PRIMARY KEY,
                node_id TEXT NOT NULL,
                test_id TEXT,
                timestamp TEXT,
                flow_id TEXT,
                signature_id INTEGER,
                signature TEXT,
                category TEXT,
                severity INTEGER,
                action TEXT,
                source_ip TEXT,
                source_port INTEGER,
                destination_ip TEXT,
                destination_port INTEGER,
                protocol TEXT,
                interface TEXT,
                raw_json TEXT NOT NULL,
                collected_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            )
            """
        )
        connection.execute(
            "CREATE INDEX IF NOT EXISTS idx_suricata_alerts_test_id "
            "ON suricata_alerts(test_id)"
        )
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS suricata_flows (
                flow_record_id TEXT PRIMARY KEY,
                node_id TEXT NOT NULL,
                flow_id TEXT NOT NULL,
                timestamp TEXT,
                source_ip TEXT,
                source_port INTEGER,
                destination_ip TEXT,
                destination_port INTEGER,
                protocol TEXT,
                interface TEXT,
                flow_end TEXT,
                flow_state TEXT,
                flow_reason TEXT,
                raw_json TEXT NOT NULL,
                collected_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            )
            """
        )
        connection.execute(
            "CREATE INDEX IF NOT EXISTS idx_suricata_flows_flow_id "
            "ON suricata_flows(flow_id)"
        )
        connection.execute(
            "CREATE INDEX IF NOT EXISTS idx_suricata_flows_ports "
            "ON suricata_flows(node_id, source_port, destination_port)"
        )
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS eve_ingest_cursor (
                cursor_key TEXT PRIMARY KEY,
                inode INTEGER NOT NULL,
                offset INTEGER NOT NULL,
                updated_at REAL NOT NULL
            )
            """
        )
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS fabric_submissions (
                record_id TEXT PRIMARY KEY,
                record_type TEXT NOT NULL,
                record_json TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'PENDING',
                attempts INTEGER NOT NULL DEFAULT 0,
                next_attempt_at REAL NOT NULL DEFAULT 0,
                last_error TEXT,
                transaction_id TEXT,
                created_at REAL NOT NULL,
                updated_at REAL NOT NULL
            )
            """
        )
        connection.execute(
            "CREATE INDEX IF NOT EXISTS idx_fabric_submissions_due "
            "ON fabric_submissions(status, next_attempt_at)"
        )
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS observed_flow_decisions (
                feature_record_id TEXT PRIMARY KEY,
                node_id TEXT NOT NULL,
                received_at REAL NOT NULL,
                status TEXT NOT NULL,
                outcome TEXT,
                ml_status TEXT,
                suricata_flow_id TEXT,
                alert_record_id TEXT,
                test_id TEXT,
                raw_flow_json TEXT NOT NULL,
                decision_json TEXT,
                processed_at REAL
            )
            """
        )
        connection.execute(
            "CREATE INDEX IF NOT EXISTS idx_observed_flow_decisions_status "
            "ON observed_flow_decisions(node_id, status, received_at)"
        )
        connection.execute(
            "CREATE INDEX IF NOT EXISTS idx_observed_flow_decisions_test_id "
            "ON observed_flow_decisions(test_id)"
        )
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS rule_update_audit (
                update_id TEXT PRIMARY KEY,
                sid INTEGER NOT NULL,
                rule_sha256 TEXT NOT NULL,
                approved_by TEXT NOT NULL,
                approval_ref TEXT NOT NULL,
                status TEXT NOT NULL,
                verified INTEGER NOT NULL,
                loaded_before INTEGER,
                loaded_after INTEGER,
                updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            )
            """
        )
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS node_runtime_state (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL,
                updated_at REAL NOT NULL
            )
            """
        )
        initial_role = DEFAULT_NODE_ROLE if DEFAULT_NODE_ROLE in SUPPORTED_NODE_ROLES else "ips"
        connection.execute(
            "INSERT OR IGNORE INTO node_runtime_state(key, value, updated_at) VALUES ('role', ?, ?)",
            (initial_role, time.time()),
        )
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS rule_proposals (
                proposal_id TEXT PRIMARY KEY,
                node_id TEXT NOT NULL,
                evidence_type TEXT NOT NULL,
                evidence_id TEXT NOT NULL,
                sid INTEGER NOT NULL,
                rule_content TEXT NOT NULL,
                rule_sha256 TEXT NOT NULL,
                status TEXT NOT NULL,
                reason TEXT,
                created_at REAL NOT NULL,
                updated_at REAL NOT NULL
            )
            """
        )
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS ai_received_proposals (
                rule_id TEXT NOT NULL,
                version INTEGER NOT NULL,
                sid INTEGER NOT NULL,
                rule_hash TEXT NOT NULL,
                rule_content TEXT NOT NULL,
                origin_node_id TEXT NOT NULL,
                status TEXT NOT NULL,
                proposal_json TEXT NOT NULL,
                received_at REAL NOT NULL,
                PRIMARY KEY (rule_id, version)
            )
            """
        )


def get_node_role() -> str:
    default_role = DEFAULT_NODE_ROLE if DEFAULT_NODE_ROLE in SUPPORTED_NODE_ROLES else "ips"
    try:
        with sqlite3.connect(DB_PATH, timeout=5) as connection:
            row = connection.execute(
                "SELECT value FROM node_runtime_state WHERE key='role'"
            ).fetchone()
        if row and row[0] in SUPPORTED_NODE_ROLES:
            return str(row[0])
    except sqlite3.Error:
        pass
    return default_role


def set_node_role(role: str) -> str:
    normalized = str(role or "").strip().lower()
    if normalized not in SUPPORTED_NODE_ROLES:
        raise ValueError("invalid_node_role")
    with db_connection(timeout=15) as connection:
        connection.execute(
            "INSERT INTO node_runtime_state(key, value, updated_at) VALUES ('role', ?, ?) "
            "ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at",
            (normalized, time.time()),
        )
    return normalized


def _is_safe_rule_target_ip(ip_text: object) -> bool:
    if not isinstance(ip_text, str) or not ip_text.strip():
        return False
    try:
        addr = ipaddress.ip_address(ip_text.strip())
    except ValueError:
        return False
    return not addr.is_loopback and not addr.is_unspecified and not addr.is_multicast


def propose_candidate_rule(
    *,
    evidence_type: str,
    evidence_id: str,
    proto: str | None = None,
    src_ip: str | None = None,
    dst_port: int | None = None,
    msg: str | None = None,
) -> dict:
    if evidence_type not in {"SURICATA_ALERT", "ML_DETECTION"}:
        raise ValueError("invalid_evidence_type")
    if not isinstance(evidence_id, str) or not evidence_id.strip():
        raise ValueError("evidence_id_required")
    evidence_id = evidence_id.strip()[:128]
    with sqlite3.connect(DB_PATH, timeout=10) as connection:
        connection.row_factory = sqlite3.Row
        if evidence_type == "SURICATA_ALERT":
            row = connection.execute(
                "SELECT alert_record_id, source_ip, destination_port, protocol, signature "
                "FROM suricata_alerts WHERE alert_record_id=?",
                (evidence_id,),
            ).fetchone()
            if row is None:
                raise ValueError("evidence_not_found")
            src_ip = src_ip or row["source_ip"]
            dst_port = dst_port if dst_port is not None else row["destination_port"]
            proto = (proto or row["protocol"] or "tcp").lower()
            default_msg = f"IPS Candidate from Alert {row['signature'] or evidence_id[:12]}"
        else:
            row = connection.execute(
                "SELECT feature_record_id, outcome, raw_flow_json, decision_json "
                "FROM observed_flow_decisions WHERE feature_record_id=?",
                (evidence_id,),
            ).fetchone()
            if row is None:
                raise ValueError("evidence_not_found")
            flow = json.loads(row["raw_flow_json"])
            decision = json.loads(row["decision_json"]) if row["decision_json"] else {}
            if row["outcome"] != "INSPECTED_NO_ALERT" or not isinstance(decision, dict):
                raise ValueError("ml_evidence_not_scored")
            src_ip = src_ip or flow.get("src_ip")
            dst_port = dst_port if dst_port is not None else flow.get("dst_port")
            raw_proto = flow.get("protocol")
            proto = (proto or ("udp" if str(raw_proto) == "17" else "tcp")).lower()
            default_msg = f"IPS Candidate from ML {evidence_id[:12]}"

    if proto not in {"tcp", "udp", "http"}:
        proto = "tcp"
    if not _is_safe_rule_target_ip(src_ip):
        raise ValueError("candidate_target_ip_too_broad_or_loopback")
    if not isinstance(dst_port, int) or isinstance(dst_port, bool) or not 1 <= dst_port <= 65535:
        raise ValueError("candidate_destination_port_invalid")
    safe_msg = re.sub(r'[^A-Za-z0-9 ._-]', '', (msg or default_msg))[:64].strip() or "IPS Candidate Rule"
    sid = stable_sid(f"{NODE_ID}:{evidence_type}:{evidence_id}")
    rule_text = (
        f'alert {proto} {src_ip.strip()} any -> $HOME_NET {dst_port} '
        f'(msg:"{safe_msg}"; flow:to_server; sid:{sid}; rev:1;)'
    )
    rule_sid(rule_text)
    manager = RULE_MANAGER
    if manager is not None:
        if not manager.validate_candidate(rule_text):
            raise ValueError("suricata_candidate_validation_failed")
    rule_hash = hashlib.sha256(rule_text.encode("utf-8")).hexdigest()
    proposal_id = hashlib.sha256(f"{NODE_ID}:{evidence_type}:{evidence_id}:{rule_hash}".encode("utf-8")).hexdigest()
    now = time.time()
    with db_connection(timeout=15) as connection:
        connection.execute(
            """
            INSERT OR IGNORE INTO rule_proposals (
                proposal_id, node_id, evidence_type, evidence_id, sid,
                rule_content, rule_sha256, status, reason, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, 'PROPOSED', 'validated_candidate', ?, ?)
            """,
            (proposal_id, NODE_ID, evidence_type, evidence_id, sid, rule_text, rule_hash, now, now),
        )
    return {
        "proposal_id": proposal_id,
        "node_id": NODE_ID,
        "evidence_type": evidence_type,
        "evidence_id": evidence_id,
        "sid": sid,
        "rule": rule_text,
        "rule_sha256": rule_hash,
        "status": "PROPOSED",
    }


def list_rule_proposals(limit: int = 50) -> list[dict]:
    limit = min(max(int(limit), 1), 200)
    with sqlite3.connect(DB_PATH, timeout=10) as connection:
        connection.row_factory = sqlite3.Row
        rows = connection.execute(
            "SELECT proposal_id, node_id, evidence_type, evidence_id, sid, rule_content, "
            "rule_sha256, status, reason, created_at, updated_at "
            "FROM rule_proposals ORDER BY created_at DESC LIMIT ?",
            (limit,),
        ).fetchall()
    return [dict(row) for row in rows]


def _created_at(timestamp: object) -> str:
    if isinstance(timestamp, str) and timestamp.strip():
        try:
            parsed = datetime.fromisoformat(timestamp.strip().replace("Z", "+00:00"))
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=timezone.utc)
            return parsed.astimezone(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")
        except ValueError:
            pass
    return datetime.now(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


def _queue_fabric_record(connection: sqlite3.Connection, record: dict) -> None:
    now = time.time()
    connection.execute(
        """
        INSERT OR IGNORE INTO fabric_submissions (
            record_id, record_type, record_json, status, attempts,
            next_attempt_at, created_at, updated_at
        ) VALUES (?, ?, ?, 'PENDING', 0, 0, ?, ?)
        """,
        (
            record["record_id"],
            record["record_type"],
            json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=False),
            now,
            now,
        ),
    )


def _queue_rule_fabric_record(action: str, result: dict, rule: str | None = None) -> dict:
    if action not in {"applied", "rolled-back"}:
        raise ValueError("fabric_rule_action_invalid")
    update_id = result.get("update_id")
    if not isinstance(update_id, str) or not re.fullmatch(r"[a-f0-9]{64}", update_id):
        raise ValueError("fabric_rule_update_id_invalid")
    if action == "applied":
        if not isinstance(rule, str):
            raise ValueError("fabric_rule_content_required")
        sid_match = re.search(r"(?:^|;)\s*sid\s*:\s*(\d+)\s*(?=;|$)", rule)
        revision_match = re.search(r"(?:^|;)\s*rev\s*:\s*(\d+)\s*(?=;|$)", rule)
        if not sid_match or not revision_match:
            raise ValueError("fabric_rule_metadata_invalid")
        sid = int(sid_match.group(1))
        revision = int(revision_match.group(1))
        rule_hash = str(result.get("rule_sha256", ""))
        if not rule_hash:
            # The manager returns an update ID derived from the approved rule.
            rule_hash = hashlib.sha256(rule.encode("utf-8")).hexdigest()
        payload = {
            "status": result.get("status"),
            "verified": result.get("verified") is True,
            "loaded_rules": result.get("loaded_rules"),
        }
        record_update_id = update_id
    else:
        rollback_id = result.get("rollback_id")
        if not isinstance(rollback_id, str) or not re.fullmatch(r"[a-f0-9]{64}", rollback_id):
            raise ValueError("fabric_rule_rollback_id_invalid")
        with db_connection(timeout=30) as connection:
            row = connection.execute(
                "SELECT record_json FROM fabric_submissions WHERE record_id=?",
                (f"rule-applied:{update_id}",),
            ).fetchone()
        if row is None:
            raise ValueError("fabric_rule_apply_record_missing")
        applied = json.loads(row[0])
        sid = int(applied["sid"])
        revision = int(applied["revision"])
        rule_hash = str(applied["rule_hash"])
        payload = {
            "status": result.get("status"),
            "verified": result.get("verified") is True,
            "loaded_rules": result.get("loaded_rules"),
            "target_update_id": update_id,
            "rollback_id": rollback_id,
        }
        record_update_id = rollback_id
        update_id = rollback_id

    org_name = os.environ.get("ORG_NAME", "").strip()
    version_key = f"rule-version:{NODE_ID}"
    with db_connection(timeout=30) as connection:
        connection.execute("PRAGMA busy_timeout=30000")
        connection.execute(
            "CREATE TABLE IF NOT EXISTS fabric_rule_versions (node_id TEXT PRIMARY KEY, version INTEGER NOT NULL)"
        )
        connection.execute("BEGIN IMMEDIATE")
        row = connection.execute(
            "SELECT version FROM fabric_rule_versions WHERE node_id=?", (NODE_ID,)
        ).fetchone()
        version = (int(row[0]) if row else 0) + 1
        connection.execute(
            "INSERT INTO fabric_rule_versions(node_id, version) VALUES (?, ?) "
            "ON CONFLICT(node_id) DO UPDATE SET version=excluded.version",
            (NODE_ID, version),
        )
        record = make_ledger_record(
            record_id=f"rule-{action}:{record_update_id}",
            record_type="RULE_APPLIED" if action == "applied" else "RULE_ROLLED_BACK",
            node_id=NODE_ID,
            org_name=org_name,
            payload=payload,
            created_at=datetime.now(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z"),
            update_id=update_id,
            sid=sid,
            revision=revision,
            rule_hash=rule_hash,
            origin_node_id=NODE_ID,
            version=version,
        )
        _queue_fabric_record(connection, record)
    return {"status": "PENDING", "record_id": record["record_id"], "update_id": update_id}


def process_fabric_submissions() -> None:
    while not STOP.wait(1):
        client = FABRIC_CLIENT
        if client is None or not client.status().get("ready"):
            continue
        try:
            with sqlite3.connect(DB_PATH, timeout=10) as connection:
                rows = connection.execute(
                    "SELECT record_id, record_json, attempts FROM fabric_submissions "
                    "WHERE status='PENDING' AND next_attempt_at <= ? ORDER BY created_at LIMIT 10",
                    (time.time(),),
                ).fetchall()
            for record_id, encoded_record, attempts in rows:
                try:
                    record = json.loads(encoded_record)
                    receipt = client.record(record)
                    with sqlite3.connect(DB_PATH, timeout=30) as connection:
                        connection.execute(
                            "UPDATE fabric_submissions SET status='COMMITTED', transaction_id=?, "
                            "last_error=NULL, updated_at=? WHERE record_id=? AND status='PENDING'",
                            (receipt["transaction_id"], time.time(), record_id),
                        )
                    _maybe_enqueue_peer_sync(record, receipt)
                    _broadcast_committed_detection_to_mesh(record, receipt)
                    _maybe_trigger_ai_rule_generation(record)
                except FabricClientError as exc:
                    attempt = int(attempts) + 1
                    delay = min(300, 2 ** min(attempt, 8))
                    with sqlite3.connect(DB_PATH, timeout=30) as connection:
                        connection.execute(
                            "UPDATE fabric_submissions SET attempts=?, next_attempt_at=?, "
                            "last_error=?, updated_at=? WHERE record_id=? AND status='PENDING'",
                            (attempt, time.time() + delay, str(exc)[:96], time.time(), record_id),
                        )
                except Exception as exc:
                    attempt = int(attempts) + 1
                    delay = min(300, 2 ** min(attempt, 8))
                    with sqlite3.connect(DB_PATH, timeout=30) as connection:
                        connection.execute(
                            "UPDATE fabric_submissions SET attempts=?, next_attempt_at=?, "
                            "last_error=?, updated_at=? WHERE record_id=? AND status='PENDING'",
                            (attempt, time.time() + delay, type(exc).__name__, time.time(), record_id),
                        )
        except sqlite3.Error as exc:
            print(f"Fabric submission queue unavailable: {type(exc).__name__}", flush=True)


def persist_rule_update(record: dict) -> None:
    with sqlite3.connect(DB_PATH, timeout=30) as connection:
        connection.execute("PRAGMA busy_timeout=30000")
        connection.execute(
            """
            INSERT INTO rule_update_audit (
                update_id, sid, rule_sha256, approved_by, approval_ref,
                status, verified, loaded_before, loaded_after, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
            ON CONFLICT(update_id) DO UPDATE SET
                status = CASE
                    WHEN rule_update_audit.status = 'ACTIVE_VERIFIED'
                         AND excluded.status = 'ALREADY_PRESENT'
                    THEN rule_update_audit.status
                    ELSE excluded.status
                END,
                verified = MAX(rule_update_audit.verified, excluded.verified),
                loaded_before = COALESCE(excluded.loaded_before, rule_update_audit.loaded_before),
                loaded_after = COALESCE(excluded.loaded_after, rule_update_audit.loaded_after),
                updated_at = CURRENT_TIMESTAMP
            """,
            (
                record["update_id"], record["sid"], record["rule_sha256"],
                record["approved_by"], record["approval_ref"], record["status"],
                int(bool(record.get("verified"))), record.get("loaded_before"),
                record.get("loaded_after"),
            ),
        )


def _maybe_enqueue_peer_sync(record: dict, receipt: dict) -> dict | None:
    """Sign and enqueue a committed local Fabric record to trusted peers when enabled."""
    outbox = SYNC_OUTBOX
    private_key_path = PEER_SIGNING_PRIVATE_KEY_FILE
    if outbox is None or not private_key_path:
        return None
    key_file = Path(private_key_path)
    if not key_file.is_file():
        return None
    record_type = record.get("record_type")
    if record_type not in {"RULE_APPLIED", "DETECTION_EVENT"}:
        return None
    now_dt = datetime.now(timezone.utc)
    created_at = now_dt.isoformat(timespec="seconds").replace("+00:00", "Z")
    expires_at = (now_dt + timedelta(hours=6)).isoformat(timespec="seconds").replace("+00:00", "Z")
    org_id = os.environ.get("ORG_ID", outbox.org_id).strip() or outbox.org_id
    with db_connection(timeout=15) as connection:
        connection.execute(
            "CREATE TABLE IF NOT EXISTS peer_outbox_versions (node_id TEXT PRIMARY KEY, version INTEGER NOT NULL)"
        )
        connection.execute("BEGIN IMMEDIATE")
        row = connection.execute(
            "SELECT version FROM peer_outbox_versions WHERE node_id=?", (NODE_ID,)
        ).fetchone()
        version = (int(row[0]) if row else 0) + 1
        connection.execute(
            "INSERT INTO peer_outbox_versions(node_id, version) VALUES (?, ?) "
            "ON CONFLICT(node_id) DO UPDATE SET version=excluded.version",
            (NODE_ID, version),
        )
    if record_type == "RULE_APPLIED":
        rule_text = None
        with sqlite3.connect(DB_PATH, timeout=10) as connection:
            prop = connection.execute(
                "SELECT rule_content FROM rule_proposals WHERE sid=? ORDER BY created_at DESC LIMIT 1",
                (record.get("sid"),),
            ).fetchone()
            if prop:
                rule_text = prop[0]
        if not rule_text and RULE_MANAGER is not None and RULE_MANAGER.rule_file.is_file():
            target_sid = record.get("sid")
            for line in RULE_MANAGER.rule_file.read_text(encoding="utf-8", errors="ignore").splitlines():
                stripped = line.strip()
                if stripped and not stripped.startswith("#") and f"sid:{target_sid}" in stripped:
                    rule_text = stripped
                    break
        if not rule_text:
            return None
        content_sha = hashlib.sha256(rule_text.encode("utf-8")).hexdigest()
        manifest = {
            "schema_version": 1,
            "type": "RULE_UPDATE",
            "update_id": f"{NODE_ID}-rule-{record.get('update_id', record['record_id'])}",
            "origin_node_id": NODE_ID,
            "origin_org_id": org_id,
            "version": version,
            "created_at": created_at,
            "expires_at": expires_at,
            "content_sha256": content_sha,
            "signing_key_id": outbox.signing_key_id,
            "policy_tags": ["suricata", "alert-only"],
            "sid": int(record["sid"]),
            "rev": int(record.get("revision", 1)),
            "rule": rule_text,
            "origin_fabric_transaction_id": receipt["transaction_id"],
        }
    else:
        event_payload = {
            "record_id": record["record_id"],
            "event_id": record.get("event_id", ""),
            "sid": record.get("sid"),
            "payload": record.get("payload", {}),
        }
        content_sha = hashlib.sha256(canonical_json(event_payload)).hexdigest()
        manifest = {
            "schema_version": 1,
            "type": "DETECTION_EVENT",
            "update_id": f"{NODE_ID}-event-{record['record_id']}",
            "origin_node_id": NODE_ID,
            "origin_org_id": org_id,
            "version": version,
            "created_at": created_at,
            "expires_at": expires_at,
            "content_sha256": content_sha,
            "signing_key_id": outbox.signing_key_id,
            "policy_tags": ["detection", "suricata"],
            "event_id": str(record.get("event_id") or record["record_id"])[:128],
            "event": event_payload,
            "origin_fabric_transaction_id": receipt["transaction_id"],
        }
    manifest["signature"] = sign_ed25519(key_file, canonical_json(manifest))
    return outbox.enqueue_committed(manifest, receipt)


_SEEN_CHANNEL_ALERT_IDS: set[str] = set()


def _internal_discovery_headers() -> dict[str, str] | None:
    discovery_url = os.environ.get("DISCOVERY_URL", "").strip()
    org_name = os.environ.get("ORG_NAME", "").strip()
    token_dir = Path(os.environ.get("IPS_AUTH_NODE_TOKENS", "/run/ips-auth-internal"))
    token_file = token_dir / f"{NODE_ID}.token"
    if not discovery_url or not org_name or not token_file.is_file():
        return None
    try:
        token = token_file.read_text(encoding="utf-8").strip()
    except OSError:
        return None
    if len(token) < 32:
        return None
    return {
        "X-IPS-Node-ID": NODE_ID,
        "X-IPS-Node-Org": org_name,
        "X-IPS-Internal-Token": token,
        "Content-Type": "application/json",
        "Accept": "application/json",
    }


def _post_to_local_krap3(mesh_event: dict) -> None:
    krap3_port = os.environ.get("KRAP3_API_PORT", "8081").strip() or "8081"
    body = json.dumps(mesh_event, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    req = Request(
        f"http://127.0.0.1:{krap3_port}/api/events",
        data=body,
        headers={"Content-Type": "application/json", "Accept": "application/json"},
        method="POST",
    )
    try:
        with urlopen(req, timeout=3):
            pass
    except HTTPError as exc:
        if exc.code != 409:
            print(f"KRAP3 local event forward returned HTTP {exc.code}", flush=True)
    except (OSError, URLError, TimeoutError):
        pass


def _build_krap3_mesh_event(
    *,
    event_id: str,
    timestamp: str,
    origin_node_id: str,
    origin_org: str,
    source_kind: str,
    sid: int,
    attack_label: str,
    severity: int,
    alert_action: str,
    flow_id: str,
    src_ip: str,
    src_port: int,
    dst_ip: str,
    dst_port: int,
    protocol: str,
    fabric_tx_id: str,
) -> dict:
    return {
        "schema_version": "1.0",
        "event_id": event_id,
        "event_type": "INTRUSION_DETECTION",
        "timestamp": timestamp,
        "organisation": {
            "organisation_id": f"org-{origin_node_id}",
            "organisation_name": origin_org,
            "node_id": origin_node_id,
        },
        "detection": {
            "detection_source": source_kind,
            "attack_detected": True,
            "attack_type": attack_label,
            "suricata": {
                "engine": "Suricata 8.0.8" if source_kind == "SURICATA" else "CICFlowMeter+ML",
                "signature_id": sid,
                "signature": attack_label,
                "rule_creator": origin_node_id,
                "severity": severity,
                "alert_action": alert_action,
                "flow_id": flow_id,
            },
            "rule_update": {
                "rule_generated": False,
                "rule_status": "NONE",
            },
        },
        "network": {
            "source_ip": src_ip,
            "source_port": src_port,
            "destination_ip": dst_ip,
            "destination_port": dst_port,
            "protocol": protocol,
        },
        "response": {
            "recommended_action": "REVIEW_AND_CONSIDER_RULE",
            "block_ip_addresses": [],
            "actual_block_status": "NOT_BLOCKED",
        },
        "evidence": {
            "sensor": origin_node_id,
            "detection_timestamp": timestamp,
            "evidence_reference": f"fabric:{fabric_tx_id}" if fabric_tx_id else "",
        },
    }


def _maybe_trigger_ai_rule_generation(record: dict) -> None:
    if not AI_AUTO_GENERATE_RULES or not AI_ENGINE_URL:
        return
    if record.get("record_type") != "DETECTION_EVENT":
        return

    def _submit() -> None:
        try:
            payload = dict(record.get("payload") or {})
            alert = {
                "event_id": record.get("event_id") or record.get("record_id"),
                "attack_category": record.get("attack_category") or payload.get("attack_type"),
                "detection_source": payload.get("detection_source") or payload.get("detected_by"),
                "src_ip": payload.get("src_ip") or payload.get("source_ip"),
                "dst_ip": payload.get("dst_ip") or payload.get("destination_ip"),
                "dst_port": payload.get("dst_port") or payload.get("destination_port"),
                "proto": payload.get("proto") or payload.get("protocol") or "tcp",
                "uri_path": payload.get("uri_path") or payload.get("http_uri"),
                "signature": payload.get("signature") or payload.get("alert_signature") or payload.get("attack_type"),
                "confidence": payload.get("ensemble_probability") or payload.get("confidence"),
                "timestamp": record.get("created_at"),
                "flow_id": payload.get("flow_id"),
            }
            headers = {"Content-Type": "application/json"}
            if AI_ENGINE_TOKEN:
                headers["Authorization"] = f"Bearer {AI_ENGINE_TOKEN}"
            body = json.dumps({"alert": alert, "recurring_count": 1}).encode("utf-8")
            req = Request(
                f"{AI_ENGINE_URL}/api/v1/ai/rules/generate",
                data=body,
                headers=headers,
                method="POST",
            )
            with urlopen(req, timeout=15):
                pass
        except Exception as exc:
            print(f"[ai-trigger] non-fatal error for {record.get('record_id')}: {type(exc).__name__}", flush=True)

    threading.Thread(target=_submit, name="ai-rule-trigger", daemon=True).start()


def _broadcast_committed_detection_to_mesh(record: dict, receipt: dict) -> None:
    """Forward a Fabric-committed detection to local KRAP3 and authenticated channel relay."""
    if record.get("record_type") != "DETECTION_EVENT":
        return
    payload = record.get("payload") if isinstance(record.get("payload"), dict) else {}
    net = payload.get("network") if isinstance(payload.get("network"), dict) else {}
    suricata_info = payload.get("suricata") if isinstance(payload.get("suricata"), dict) else {}
    ml_info = payload.get("machine_learning") if isinstance(payload.get("machine_learning"), dict) else {}
    origin_node_id = str(record.get("node_id") or NODE_ID)
    org_name = os.environ.get("ORG_NAME", "").strip() or str(record.get("msp_id", "")).removesuffix("MSP")
    source_kind = str(payload.get("detection_source") or ("ML_MODEL" if ml_info and not suricata_info else "SURICATA"))
    attack_label = str(
        payload.get("signature")
        or suricata_info.get("signature")
        or payload.get("attack_type")
        or record.get("attack_category")
        or "Security Detection"
    )
    event_id = str(record.get("event_id") or record.get("record_id") or "")
    if not event_id:
        return
    timestamp = str(record.get("created_at") or datetime.now(timezone.utc).isoformat())
    sid = int(payload.get("signature_id") or suricata_info.get("signature_id") or record.get("sid") or 0)
    severity = int(payload.get("severity") or suricata_info.get("severity") or 2)
    alert_action = str(payload.get("action") or suricata_info.get("action") or "allowed")
    flow_id = str(payload.get("flow_id") or suricata_info.get("flow_id") or "")
    src_ip = str(net.get("source_ip") or payload.get("source_ip") or "")
    src_port = int(net.get("source_port") or payload.get("source_port") or 0)
    dst_ip = str(net.get("destination_ip") or payload.get("destination_ip") or "")
    dst_port = int(net.get("destination_port") or payload.get("destination_port") or 0)
    protocol = str(net.get("protocol") or payload.get("protocol") or "TCP")
    fabric_tx_id = str(receipt.get("transaction_id") or "")

    mesh_event = _build_krap3_mesh_event(
        event_id=event_id,
        timestamp=timestamp,
        origin_node_id=origin_node_id,
        origin_org=org_name,
        source_kind=source_kind,
        sid=sid,
        attack_label=attack_label,
        severity=severity,
        alert_action=alert_action,
        flow_id=flow_id,
        src_ip=src_ip,
        src_port=src_port,
        dst_ip=dst_ip,
        dst_port=dst_port,
        protocol=protocol,
        fabric_tx_id=fabric_tx_id,
    )
    _post_to_local_krap3(mesh_event)

    headers = _internal_discovery_headers()
    discovery_url = os.environ.get("DISCOVERY_URL", "").strip().rstrip("/")
    if headers is not None and discovery_url:
        relay_body = json.dumps({
            "eventId": event_id,
            "detectionSource": source_kind,
            "signatureId": sid,
            "attackType": attack_label,
            "sourceIp": src_ip,
            "sourcePort": src_port,
            "destinationIp": dst_ip,
            "destinationPort": dst_port,
            "protocol": protocol,
            "fabricTxId": fabric_tx_id,
            "timestamp": timestamp,
        }, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        try:
            with urlopen(Request(f"{discovery_url}/api/channels/events", data=relay_body, headers=headers, method="POST"), timeout=3):
                pass
        except (HTTPError, OSError, URLError, TimeoutError):
            pass


def sync_channel_alerts() -> None:
    """Poll authenticated channel alerts from discovery and inject peer alerts into local KRAP3."""
    while not STOP.wait(3):
        headers = _internal_discovery_headers()
        discovery_url = os.environ.get("DISCOVERY_URL", "").strip().rstrip("/")
        if headers is None or not discovery_url:
            continue
        try:
            req = Request(f"{discovery_url}/api/channels/events", headers=headers, method="GET")
            with urlopen(req, timeout=3) as resp:
                data = json.loads(resp.read(256 * 1024).decode("utf-8"))
        except (HTTPError, OSError, URLError, TimeoutError, json.JSONDecodeError):
            continue
        events = data.get("events")
        if not isinstance(events, list):
            continue
        for item in reversed(events):
            if not isinstance(item, dict):
                continue
            eid = str(item.get("eventId") or "")
            origin_node = str(item.get("originNodeId") or "")
            if not eid or origin_node == NODE_ID or eid in _SEEN_CHANNEL_ALERT_IDS:
                continue
            mesh_event = _build_krap3_mesh_event(
                event_id=eid,
                timestamp=str(item.get("timestamp") or datetime.now(timezone.utc).isoformat()),
                origin_node_id=origin_node or "peer",
                origin_org=str(item.get("originOrg") or origin_node or "Peer"),
                source_kind=str(item.get("detectionSource") or "SURICATA"),
                sid=int(item.get("signatureId") or 0),
                attack_label=str(item.get("attackType") or "Security Detection"),
                severity=2,
                alert_action="allowed",
                flow_id="",
                src_ip=str(item.get("sourceIp") or ""),
                src_port=int(item.get("sourcePort") or 0),
                dst_ip=str(item.get("destinationIp") or ""),
                dst_port=int(item.get("destinationPort") or 0),
                protocol=str(item.get("protocol") or "TCP"),
                fabric_tx_id=str(item.get("fabricTxId") or ""),
            )
            _post_to_local_krap3(mesh_event)
            if len(_SEEN_CHANNEL_ALERT_IDS) > 1000:
                _SEEN_CHANNEL_ALERT_IDS.clear()
            _SEEN_CHANNEL_ALERT_IDS.add(eid)


def _apply_and_commit_peer_update(manifest: dict) -> dict:
    """Apply a validated peer update locally (when rule) and commit to local Fabric."""
    fabric_client = FABRIC_CLIENT
    if fabric_client is None or not fabric_client.status().get("ready"):
        raise PeerSyncError("fabric_not_ready", 503)
    update_type = manifest.get("type")
    org_name = os.environ.get("ORG_NAME", "").strip()
    created_at = datetime.now(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")
    if update_type == "RULE_UPDATE":
        manager = RULE_MANAGER
        if manager is None or not manager.enabled:
            raise PeerSyncError("rule_lifecycle_disabled", 503)
        if not capture_is_ready():
            raise PeerSyncError("suricata_unavailable", 503)
        apply_result = manager.apply(
            rule=manifest["rule"],
            presented_token=manager.approval_token,
            approved_by=manager.approval_identity,
            approval_ref=f"peer-sync:{manifest['update_id'][:64]}",
        )
        if apply_result.get("status") not in {"ACTIVE_VERIFIED", "ALREADY_PRESENT"}:
            raise PeerSyncError("peer_rule_apply_not_verified", 503)
        record = make_ledger_record(
            record_id=f"peer-import:{manifest['update_id'][:96]}",
            record_type="RULE_IMPORTED",
            node_id=NODE_ID,
            org_name=org_name,
            payload={
                "origin_node_id": manifest["origin_node_id"],
                "origin_fabric_transaction_id": manifest.get("origin_fabric_transaction_id"),
                "update_id": manifest["update_id"],
                "local_rule_status": "ACTIVE_VERIFIED",
            },
            created_at=created_at,
            update_id=manifest["update_id"],
            sid=int(manifest["sid"]),
            revision=int(manifest["rev"]),
            rule_hash=manifest["content_sha256"],
            origin_node_id=manifest["origin_node_id"],
            version=int(manifest["version"]),
        )
        receipt = fabric_client.record(record)
        return {
            "local_rule_status": "ACTIVE_VERIFIED",
            "fabric_status": receipt["status"],
            "fabric_transaction_id": receipt["transaction_id"],
        }
    record = make_ledger_record(
        record_id=f"peer-event:{manifest['update_id'][:96]}",
        record_type="DETECTION_EVENT",
        node_id=NODE_ID,
        org_name=org_name,
        payload={
            "origin_node_id": manifest["origin_node_id"],
            "origin_fabric_transaction_id": manifest.get("origin_fabric_transaction_id"),
            "update_id": manifest["update_id"],
            "event": manifest.get("event", {}),
        },
        created_at=created_at,
        event_id=str(manifest.get("event_id") or manifest["update_id"])[:128],
        origin_node_id=manifest["origin_node_id"],
        version=int(manifest["version"]),
    )
    receipt = fabric_client.record(record)
    return {
        "local_rule_status": "NOT_APPLICABLE",
        "fabric_status": receipt["status"],
        "fabric_transaction_id": receipt["transaction_id"],
    }


def enqueue_committed_peer_update(manifest: dict, fabric_receipt: dict) -> dict:
    """Integration hook for a reviewed local Fabric adapter after commit."""
    if SYNC_OUTBOX is None:
        raise PeerSyncError("peer_outbox_disabled", 503)
    return SYNC_OUTBOX.enqueue_committed(manifest, fabric_receipt)


def process_peer_sync_outbox() -> None:
    while not STOP.wait(2):
        outbox = SYNC_OUTBOX
        if outbox is None:
            continue
        try:
            result = outbox.dispatch_due()
            if result["attempted"]:
                print(
                    f"Peer outbox attempted={result['attempted']} synced={result['synced']} "
                    f"expired={result['expired']} pending={result['remaining']}",
                    flush=True,
                )
        except Exception as exc:
            print(f"Peer outbox unavailable: {type(exc).__name__}", flush=True)


def capture_is_ready() -> bool:
    try:
        pid = int(SURICATA_PID_FILE.read_text(encoding="ascii").strip())
        process_name = Path(f"/proc/{pid}/comm").read_text(encoding="ascii").strip()
        socket.if_nametoindex(SURICATA_INTERFACE)
        return process_name == "Suricata-Main" and EVE_FILE.is_file()
    except (OSError, ValueError):
        return False


def extract_test_id(event: dict) -> str | None:
    metadata = event.get("metadata")
    if isinstance(metadata, dict):
        direct = metadata.get("ips_test_id") or metadata.get("test_id")
        if isinstance(direct, str) and direct.strip():
            return direct.strip()[:128]

    http = event.get("http")
    if not isinstance(http, dict):
        return None
    url = http.get("url") or http.get("uri")
    if not isinstance(url, str):
        return None
    query = parse_qs(urlsplit(url).query)
    for key in ("ips_test_id", "test_id"):
        values = query.get(key)
        if values and values[0].strip():
            return values[0].strip()[:128]
    return None


def persist_alert(raw_line: str) -> None:
    raw_json = raw_line.rstrip("\r\n")
    event = json.loads(raw_json)
    if not isinstance(event, dict) or event.get("event_type") != "alert":
        return
    alert = event.get("alert")
    if not isinstance(alert, dict) or not isinstance(alert.get("signature_id"), int):
        return

    identity = json.dumps(event, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    alert_record_id = hashlib.sha256(identity.encode("utf-8")).hexdigest()
    flow_id = event.get("flow_id")
    source_port = event.get("src_port")
    destination_port = event.get("dest_port")
    severity = alert.get("severity")
    test_id = extract_test_id(event)
    raw_digest = hashlib.sha256(identity.encode("utf-8")).hexdigest()
    category = alert.get("category")
    if not isinstance(category, str):
        metadata = event.get("metadata")
        category = metadata.get("attack_category", "") if isinstance(metadata, dict) else ""
    payload = {
        "eve_event_sha256": raw_digest,
        "timestamp": event.get("timestamp"),
        "test_id": test_id,
        "flow_id": str(flow_id) if flow_id is not None else None,
        "signature_id": alert["signature_id"],
        "signature": alert.get("signature"),
        "category": category if isinstance(category, str) else "",
        "severity": severity if isinstance(severity, int) else None,
        "action": alert.get("action"),
        "source_ip": event.get("src_ip"),
        "source_port": source_port if isinstance(source_port, int) else None,
        "destination_ip": event.get("dest_ip"),
        "destination_port": destination_port if isinstance(destination_port, int) else None,
        "protocol": event.get("proto"),
        "interface": event.get("in_iface"),
    }
    with sqlite3.connect(DB_PATH, timeout=30) as connection:
        connection.execute("PRAGMA busy_timeout=30000")
        connection.execute(
            """
            INSERT OR IGNORE INTO suricata_alerts (
                alert_record_id, node_id, test_id, timestamp, flow_id,
                signature_id, signature, category, severity, action,
                source_ip, source_port, destination_ip, destination_port,
                protocol, interface, raw_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                alert_record_id,
                NODE_ID,
                test_id,
                event.get("timestamp"),
                str(flow_id) if flow_id is not None else None,
                alert["signature_id"],
                alert.get("signature"),
                alert.get("category"),
                severity if isinstance(severity, int) else None,
                alert.get("action"),
                event.get("src_ip"),
                source_port if isinstance(source_port, int) else None,
                event.get("dest_ip"),
                destination_port if isinstance(destination_port, int) else None,
                event.get("proto"),
                event.get("in_iface"),
                raw_json,
            ),
        )
        record = make_ledger_record(
            record_id=f"detection-{alert_record_id}",
            record_type="DETECTION_EVENT",
            node_id=NODE_ID,
            org_name=os.environ.get("ORG_NAME", "").strip(),
            payload=payload,
            created_at=_created_at(event.get("timestamp")),
            event_id=alert_record_id,
            test_id=test_id or "",
            attack_category=category if isinstance(category, str) else "",
            sid=alert["signature_id"],
        )
        _queue_fabric_record(connection, record)
        connection.commit()


def persist_flow(raw_line: str) -> None:
    raw_json = raw_line.rstrip("\r\n")
    event = json.loads(raw_json)
    if not isinstance(event, dict) or event.get("event_type") != "flow":
        return
    flow = event.get("flow")
    flow_id = event.get("flow_id")
    if not isinstance(flow, dict) or flow_id is None:
        return

    identity = json.dumps(event, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    flow_record_id = hashlib.sha256(identity.encode("utf-8")).hexdigest()
    source_port = event.get("src_port")
    destination_port = event.get("dest_port")
    with sqlite3.connect(DB_PATH, timeout=30) as connection:
        connection.execute("PRAGMA busy_timeout=30000")
        connection.execute(
            """
            INSERT OR IGNORE INTO suricata_flows (
                flow_record_id, node_id, flow_id, timestamp, source_ip, source_port,
                destination_ip, destination_port, protocol, interface, flow_end,
                flow_state, flow_reason, raw_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                flow_record_id,
                NODE_ID,
                str(flow_id),
                event.get("timestamp"),
                event.get("src_ip"),
                source_port if isinstance(source_port, int) else None,
                event.get("dest_ip"),
                destination_port if isinstance(destination_port, int) else None,
                event.get("proto"),
                event.get("in_iface"),
                flow.get("end"),
                flow.get("state"),
                flow.get("reason"),
                raw_json,
            ),
        )
        connection.commit()


def persist_cicflowmeter_flow(event: dict) -> str:
    if not isinstance(event, dict):
        raise ValueError("flow_record_must_be_object")
    missing = [name for name in CFM_REQUIRED_FIELDS if name not in event]
    if missing:
        raise ValueError("missing_cicflowmeter_fields:" + ",".join(missing))
    if normalized_tuple(event) is None:
        raise ValueError("invalid_flow_tuple")
    if not isinstance(event.get("timestamp"), str) or not event["timestamp"].strip():
        raise ValueError("invalid_flow_timestamp")
    for name in CFM_REQUIRED_FIELDS:
        if name in {"src_ip", "dst_ip", "timestamp"}:
            continue
        try:
            value = float(event[name])
        except (TypeError, ValueError) as exc:
            raise ValueError(f"invalid_flow_field:{name}") from exc
        if not math.isfinite(value):
            raise ValueError(f"non_finite_flow_field:{name}")

    raw_identity = json.dumps(event, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    record_id = hashlib.sha256(raw_identity.encode("utf-8")).hexdigest()
    stored_flow = dict(event)
    stored_flow["feature_record_id"] = record_id
    encoded_flow = json.dumps(stored_flow, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    with sqlite3.connect(DB_PATH, timeout=30) as connection:
        connection.execute("PRAGMA busy_timeout=30000")
        connection.execute(
            """
            INSERT OR IGNORE INTO observed_flow_decisions (
                feature_record_id, node_id, received_at, status, raw_flow_json
            ) VALUES (?, ?, ?, 'PENDING', ?)
            """,
            (record_id, NODE_ID, time.time(), encoded_flow),
        )
        connection.commit()
    return record_id


def sensor_evidence_for_flow(feature_flow: dict) -> tuple[list[dict], list[dict]]:
    feature_tuple = normalized_tuple(feature_flow)
    if feature_tuple is None:
        return [], []
    (_, left_port), (_, right_port), _ = feature_tuple
    with sqlite3.connect(DB_PATH, timeout=10) as connection:
        rows = connection.execute(
            "SELECT flow_id, raw_json FROM suricata_flows "
            "WHERE node_id = ? AND flow_end IS NOT NULL "
            "AND ((source_port = ? AND destination_port = ?) OR (source_port = ? AND destination_port = ?)) "
            "ORDER BY rowid DESC LIMIT 100",
            (NODE_ID, left_port, right_port, right_port, left_port),
        ).fetchall()
    candidates = []
    for flow_id, raw_json in rows:
        try:
            event = json.loads(raw_json)
        except json.JSONDecodeError:
            continue
        if normalized_tuple(event) == feature_tuple:
            candidates.append(event)

    flow_ids = list({str(event.get("flow_id")) for event in candidates})
    alerts = []
    if flow_ids:
        placeholders = ",".join("?" for _ in flow_ids)
        with sqlite3.connect(DB_PATH, timeout=10) as connection:
            alert_rows = connection.execute(
                "SELECT raw_json FROM suricata_alerts WHERE node_id = ? "
                f"AND flow_id IN ({placeholders}) ORDER BY rowid DESC LIMIT 500",
                [NODE_ID, *flow_ids],
            ).fetchall()
        for (raw_json,) in alert_rows:
            try:
                alerts.append(json.loads(raw_json))
            except json.JSONDecodeError:
                continue
    return candidates, alerts


def process_pending_flows() -> None:
    while not STOP.is_set():
        try:
            with sqlite3.connect(DB_PATH, timeout=10) as connection:
                rows = connection.execute(
                    "SELECT feature_record_id, received_at, raw_flow_json "
                    "FROM observed_flow_decisions WHERE node_id = ? AND status = 'PENDING' "
                    "ORDER BY received_at LIMIT 100",
                    (NODE_ID,),
                ).fetchall()
            scorer_ready = ml_component_state() == "ready"
            for record_id, received_at, raw_flow_json in rows:
                try:
                    feature_flow = json.loads(raw_flow_json)
                    sensor_flows, sensor_alerts = sensor_evidence_for_flow(feature_flow)
                    expired = time.time() - float(received_at) >= FLOW_GATE_MAX_WAIT_SECONDS
                    ready = capture_is_ready()
                    if not ready and not expired:
                        continue
                    decision = evaluate_and_score(
                        feature_flow,
                        sensor_flows,
                        sensor_alerts,
                        ready,
                        score_with_existing_model if scorer_ready else None,
                        FLOW_GATE_TOLERANCE_SECONDS,
                    )
                    if decision.get("ml_status") == "SCORER_UNAVAILABLE" and not expired:
                        continue
                    if (
                        decision["outcome"] == "INSPECTION_INCOMPLETE"
                        and decision.get("reason") == "no_suricata_flow_match"
                        and not expired
                    ):
                        continue

                    alert = decision.get("suricata_alert")
                    alert_record_id = None
                    test_id = None
                    if isinstance(alert, dict):
                        identity = json.dumps(alert, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
                        alert_record_id = hashlib.sha256(identity.encode("utf-8")).hexdigest()
                        test_id = extract_test_id(alert)
                    now = time.time()
                    with sqlite3.connect(DB_PATH, timeout=30) as connection:
                        connection.execute("PRAGMA busy_timeout=30000")
                        connection.execute(
                            """
                            UPDATE observed_flow_decisions SET status = 'PROCESSED',
                                outcome = ?, ml_status = ?, suricata_flow_id = ?,
                                alert_record_id = ?, test_id = ?, decision_json = ?, processed_at = ?
                            WHERE feature_record_id = ? AND node_id = ? AND status = 'PENDING'
                            """,
                            (
                                decision.get("outcome"),
                                decision.get("ml_status"),
                                decision.get("suricata_flow_id"),
                                alert_record_id,
                                test_id,
                                json.dumps(decision, sort_keys=True, separators=(",", ":"), ensure_ascii=False),
                                now,
                                record_id,
                                NODE_ID,
                            ),
                        )
                        scores = ((decision.get("prediction") or {}).get("scores") or {})
                        if (
                            decision.get("outcome") == "INSPECTED_NO_ALERT"
                            and scores.get("binary_prediction") == "Attack"
                        ):
                            ml_cls = next(
                                (
                                    str(scores.get(k) or "").strip()
                                    for k in ("random_forest_prediction", "xgboost_prediction")
                                    if str(scores.get(k) or "").strip().lower() not in {"", "normal"}
                                ),
                                "Binary Ensemble Attack",
                            )
                            ml_rec = make_ledger_record(
                                record_id=f"ml-detection-{record_id[:48]}",
                                record_type="DETECTION_EVENT",
                                node_id=NODE_ID,
                                org_name=os.environ.get("ORG_NAME", "").strip() or NODE_ID,
                                payload={
                                    "detection_source": "ML_MODEL",
                                    "attack_type": f"ML Experimental Anomaly ({ml_cls})",
                                    "feature_compatibility": decision.get("feature_compatibility", "NOT_VERIFIED"),
                                    "machine_learning": scores,
                                    "network": {
                                        "source_ip": feature_flow.get("src_ip", ""),
                                        "source_port": int(feature_flow.get("src_port") or 0),
                                        "destination_ip": feature_flow.get("dst_ip", ""),
                                        "destination_port": int(feature_flow.get("dst_port") or 0),
                                        "protocol": str(feature_flow.get("protocol") or "TCP"),
                                    },
                                },
                                created_at=datetime.now(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z"),
                                event_id=f"ml-{record_id[:48]}",
                                attack_category="ML_EXPERIMENTAL_ANOMALY",
                            )
                            _queue_fabric_record(connection, ml_rec)
                        connection.commit()
                except Exception as exc:
                    print(f"Flow-gate processing failed for {record_id[:12]}: {type(exc).__name__}", flush=True)
        except sqlite3.Error as exc:
            print(f"Flow-gate database query failed: {type(exc).__name__}", flush=True)
        STOP.wait(FLOW_GATE_POLL_SECONDS)


def _load_eve_start_offset(inode: int, file_size: int) -> int:
    cursor_key = f"{NODE_ID}:{EVE_FILE}"
    try:
        with sqlite3.connect(DB_PATH, timeout=5) as connection:
            row = connection.execute(
                "SELECT inode, offset FROM eve_ingest_cursor WHERE cursor_key = ?",
                (cursor_key,),
            ).fetchone()
            if row is not None:
                saved_inode, saved_offset = int(row[0]), int(row[1])
                if saved_inode == inode and 0 <= saved_offset <= file_size:
                    return saved_offset
                return 0
            if file_size > 1_048_576:
                has_flows = connection.execute(
                    "SELECT 1 FROM suricata_flows WHERE node_id = ? LIMIT 1",
                    (NODE_ID,),
                ).fetchone()
                if has_flows is not None:
                    return max(0, file_size - 262_144)
    except sqlite3.Error:
        return 0
    return 0


def _save_eve_offset(inode: int, offset: int) -> None:
    cursor_key = f"{NODE_ID}:{EVE_FILE}"
    try:
        with sqlite3.connect(DB_PATH, timeout=10) as connection:
            connection.execute("PRAGMA busy_timeout=10000")
            connection.execute(
                """
                INSERT INTO eve_ingest_cursor (cursor_key, inode, offset, updated_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(cursor_key) DO UPDATE SET
                    inode = excluded.inode,
                    offset = excluded.offset,
                    updated_at = excluded.updated_at
                """,
                (cursor_key, int(inode), int(offset), time.time()),
            )
            connection.commit()
    except sqlite3.Error:
        pass


def tail_eve() -> None:
    while not STOP.is_set():
        try:
            with EVE_FILE.open("rb") as stream:
                stat = EVE_FILE.stat()
                start_offset = _load_eve_start_offset(stat.st_ino, stat.st_size)
                if start_offset > 0:
                    stream.seek(start_offset)
                    if start_offset < stat.st_size:
                        # Align cleanly to next newline if seeking into middle of large existing log.
                        with sqlite3.connect(DB_PATH, timeout=5) as connection:
                            row = connection.execute(
                                "SELECT 1 FROM eve_ingest_cursor WHERE cursor_key = ?",
                                (f"{NODE_ID}:{EVE_FILE}",),
                            ).fetchone()
                        if row is None:
                            stream.readline()
                since_save = 0
                while not STOP.is_set():
                    raw_line = stream.readline()
                    if not raw_line:
                        if since_save > 0:
                            _save_eve_offset(stat.st_ino, stream.tell())
                            since_save = 0
                        time.sleep(0.2)
                        continue
                    line = raw_line.decode("utf-8", errors="replace")
                    try:
                        persist_alert(line)
                        persist_flow(line)
                        since_save += 1
                        if since_save >= 200:
                            _save_eve_offset(stat.st_ino, stream.tell())
                            since_save = 0
                    except json.JSONDecodeError:
                        since_save += 1
                        # Ignore a malformed line; Suricata's next line remains readable.
                        continue
                    except Exception as exc:
                        print(f"EVE persistence failed; retrying current line: {exc}", flush=True)
                        while not STOP.wait(1):
                            try:
                                persist_alert(line)
                                persist_flow(line)
                                since_save += 1
                                break
                            except json.JSONDecodeError:
                                break
                            except Exception as retry_exc:
                                print(f"EVE persistence retry failed: {retry_exc}", flush=True)
        except FileNotFoundError:
            STOP.wait(0.2)
        except OSError as exc:
            print(f"EVE read failed; retrying: {exc}", flush=True)
            STOP.wait(1)


class CollectorHandler(BaseHTTPRequestHandler):
    def reply(self, status: int, payload: dict, extra_headers: dict[str, str] | None = None) -> None:
        body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        for name, value in (extra_headers or {}).items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        parsed = urlsplit(self.path)
        if parsed.path == "/healthz":
            try:
                with sqlite3.connect(DB_PATH, timeout=2) as connection:
                    connection.execute("SELECT 1").fetchone()
                ready = capture_is_ready()
            except sqlite3.Error:
                ready = False
            self.reply(200 if ready else 503, {
                "status": "ready" if ready else "starting",
                "node_id": NODE_ID,
                "eve_file": str(EVE_FILE),
                "database": str(DB_PATH),
                "ml_scorer": ml_component_state(),
                "ml_load_error": SCORER_LOAD_ERROR,
            })
            return
        internal_fabric_health = (
            parsed.path == "/api/v1/fabric/status"
            and self.client_address[0] in {"127.0.0.1", "::1"}
        )
        internal_service_ingest = (
            parsed.path == "/api/v1/captured-flows"
            and self.client_address[0] in {"127.0.0.1", "::1"}
        )
        if not internal_fabric_health and not internal_service_ingest and not self._has_authenticated_session():
            self.reply(401, {"error": "authentication_required"})
            return
        if parsed.path == "/api/v1/fabric/status":
            client = FABRIC_CLIENT
            status = client.status() if client is not None else {
                "enabled": True, "ready": False, "error": "fabric_client_unavailable",
            }
            try:
                with sqlite3.connect(DB_PATH, timeout=3) as connection:
                    counts = dict(connection.execute(
                        "SELECT status, COUNT(*) FROM fabric_submissions GROUP BY status"
                    ).fetchall())
                status["submissions"] = counts
                status["pending_records"] = counts.get("PENDING", 0)
            except sqlite3.Error:
                status["ready"] = False
                status["error"] = "fabric_submission_store_unavailable"
            self.reply(200 if status.get("ready") else 503, {"node_id": NODE_ID, **status})
            return
        if parsed.path == "/api/v1/fabric/records":
            params = parse_qs(parsed.query)
            record_id = params.get("record_id", [None])[0]
            verify = params.get("verify", ["0"])[0] in {"1", "true", "yes"}
            if not record_id:
                self.reply(400, {"error": "record_id_required"})
                return
            try:
                with sqlite3.connect(DB_PATH, timeout=3) as connection:
                    row = connection.execute(
                        "SELECT record_id, record_type, status, attempts, last_error, "
                        "transaction_id, created_at, updated_at "
                        "FROM fabric_submissions WHERE record_id=?",
                        (record_id[:128],),
                    ).fetchone()
            except sqlite3.Error:
                self.reply(503, {"error": "fabric_submission_store_unavailable"})
                return
            if row is None:
                self.reply(404, {"error": "fabric_record_not_found"})
                return
            payload = {
                "record_id": row[0], "record_type": row[1], "status": row[2],
                "attempts": row[3], "last_error": row[4], "transaction_id": row[5],
                "created_at": row[6], "updated_at": row[7],
            }
            if verify and FABRIC_CLIENT is not None:
                try:
                    ledger_record = FABRIC_CLIENT.get_record(row[0])
                    payload["ledger_verified"] = bool(
                        isinstance(ledger_record, dict)
                        and ledger_record.get("transaction_id")
                        and ledger_record.get("transaction_id") == row[5]
                    )
                    payload["ledger_record"] = ledger_record
                except Exception as exc:
                    payload["ledger_verified"] = False
                    payload["ledger_error"] = str(exc)
            self.reply(200, payload)
            return
        if parsed.path == "/api/v1/fabric/submissions":
            params = parse_qs(parsed.query)
            try:
                limit = int(params.get("limit", ["50"])[0])
            except ValueError:
                limit = 50
            limit = min(max(limit, 1), 200)
            try:
                with sqlite3.connect(DB_PATH, timeout=5) as connection:
                    connection.row_factory = sqlite3.Row
                    rows = connection.execute(
                        "SELECT record_id, record_type, status, attempts, last_error, "
                        "transaction_id, created_at, updated_at "
                        "FROM fabric_submissions ORDER BY created_at DESC LIMIT ?",
                        (limit,),
                    ).fetchall()
                self.reply(200, {"node_id": NODE_ID, "count": len(rows), "submissions": [dict(r) for r in rows]})
            except sqlite3.Error as exc:
                self.reply(500, {"error": f"fabric_submissions_query_failed: {type(exc).__name__}"})
            return
        if parsed.path == "/api/v1/role":
            self.reply(200, {
                "node_id": NODE_ID,
                "role": get_node_role(),
                "victim_port": LAB_VICTIM_PORT,
                "supported_roles": list(SUPPORTED_NODE_ROLES),
            })
            return
        if parsed.path == "/api/v1/rules/proposals":
            try:
                proposals = list_rule_proposals()
                self.reply(200, {"node_id": NODE_ID, "count": len(proposals), "proposals": proposals})
            except sqlite3.Error as exc:
                self.reply(500, {"error": f"rule_proposals_query_failed: {type(exc).__name__}"})
            return
        if parsed.path == "/api/v1/peer-updates":
            received = SYNC_RECEIVER.list_received() if SYNC_RECEIVER is not None else []
            outbox = SYNC_OUTBOX.list_outbox() if SYNC_OUTBOX is not None else []
            self.reply(200, {
                "node_id": NODE_ID,
                "receiver_enabled": SYNC_RECEIVER is not None,
                "outbox_enabled": SYNC_OUTBOX is not None,
                "received": received,
                "outbox": outbox,
            })
            return
        if parsed.path == "/api/v1/ai/rules/status":
            deployer = AI_RULE_DEPLOYER
            if deployer is None:
                self.reply(200, {
                    "node_id": NODE_ID,
                    "ips_mode": SURICATA_IPS_MODE,
                    "allow_drop_rules": SURICATA_ALLOW_DROP_RULES,
                    "status": "unavailable",
                    "ai_rule_count": 0,
                    "active_ai_sids": [],
                    "active_ai_rules": [],
                })
                return
            try:
                self.reply(200, {"node_id": NODE_ID, "ips_mode": SURICATA_IPS_MODE, **deployer.status()})
            except Exception as exc:
                self.reply(503, {"node_id": NODE_ID, "ips_mode": SURICATA_IPS_MODE, "status": "unavailable", "error": type(exc).__name__})
            return
        if parsed.path == "/api/v1/rules/status":
            manager = RULE_MANAGER
            if manager is None or not manager.enabled:
                self.reply(200, {"node_id": NODE_ID, "enabled": False, "status": "disabled"})
                return
            try:
                self.reply(200, {"node_id": NODE_ID, **manager.status()})
            except Exception:
                self.reply(503, {"node_id": NODE_ID, "enabled": True, "status": "unavailable"})
            return
        if parsed.path != "/api/v1/alerts":
            if parsed.path == "/api/v1/ml-decisions":
                params = parse_qs(parsed.query)
                try:
                    limit = int(params.get("limit", ["50"])[0])
                except ValueError:
                    limit = 50
                limit = min(max(limit, 1), 500)
                outcome = params.get("outcome", [None])[0]
                query = (
                    "SELECT feature_record_id, received_at, status, outcome, ml_status, "
                    "suricata_flow_id, alert_record_id, test_id, raw_flow_json, decision_json "
                    "FROM observed_flow_decisions WHERE node_id = ?"
                )
                args: list[object] = [NODE_ID]
                if outcome:
                    query += " AND outcome = ?"
                    args.append(outcome[:64])
                query += " ORDER BY received_at DESC LIMIT ?"
                args.append(limit)
                try:
                    with sqlite3.connect(DB_PATH, timeout=10) as connection:
                        connection.row_factory = sqlite3.Row
                        rows = connection.execute(query, args).fetchall()
                    decisions = []
                    for row in rows:
                        decision = dict(row)
                        decision["feature_flow"] = json.loads(decision.pop("raw_flow_json"))
                        encoded_result = decision.pop("decision_json")
                        decision["decision"] = json.loads(encoded_result) if encoded_result else None
                        decisions.append(decision)
                    self.reply(200, {"node_id": NODE_ID, "count": len(decisions), "decisions": decisions})
                except (sqlite3.Error, json.JSONDecodeError) as exc:
                    self.reply(500, {"error": f"ml_decision_query_failed: {exc}"})
                return

            if parsed.path == "/api/v1/flows":
                params = parse_qs(parsed.query)
                try:
                    limit = int(params.get("limit", ["50"])[0])
                except ValueError:
                    limit = 50
                limit = min(max(limit, 1), 500)
                query = (
                    "SELECT flow_record_id, node_id, flow_id, timestamp, source_ip, "
                    "source_port, destination_ip, destination_port, protocol, interface, "
                    "flow_end, flow_state, flow_reason, raw_json FROM suricata_flows"
                )
                args: list[object] = []
                flow_id = params.get("flow_id", [None])[0]
                if flow_id:
                    query += " WHERE flow_id = ?"
                    args.append(flow_id[:128])
                query += " ORDER BY rowid DESC LIMIT ?"
                args.append(limit)
                try:
                    with sqlite3.connect(DB_PATH, timeout=10) as connection:
                        connection.row_factory = sqlite3.Row
                        rows = connection.execute(query, args).fetchall()
                    flows = []
                    for row in rows:
                        flow = dict(row)
                        flow["eve_event"] = json.loads(flow.pop("raw_json"))
                        flows.append(flow)
                    self.reply(200, {"node_id": NODE_ID, "count": len(flows), "flows": flows})
                except (sqlite3.Error, json.JSONDecodeError) as exc:
                    self.reply(500, {"error": f"flow_query_failed: {exc}"})
                return

            if parsed.path == "/api/v1/inspection":
                params = parse_qs(parsed.query)
                flow_id = params.get("flow_id", [None])[0]
                if not flow_id:
                    self.reply(400, {"error": "flow_id_required"})
                    return
                if not capture_is_ready():
                    self.reply(503, {
                        "node_id": NODE_ID,
                        "flow_id": flow_id[:128],
                        "outcome": "INSPECTION_INCOMPLETE",
                        "reason": "capture_unhealthy",
                    })
                    return
                try:
                    with sqlite3.connect(DB_PATH, timeout=10) as connection:
                        connection.row_factory = sqlite3.Row
                        alert = connection.execute(
                            "SELECT alert_record_id, test_id, raw_json FROM suricata_alerts "
                            "WHERE node_id = ? AND flow_id = ? ORDER BY rowid DESC LIMIT 1",
                            (NODE_ID, flow_id[:128]),
                        ).fetchone()
                        flow = connection.execute(
                            "SELECT flow_record_id, flow_end, raw_json FROM suricata_flows "
                            "WHERE node_id = ? AND flow_id = ? ORDER BY rowid DESC LIMIT 1",
                            (NODE_ID, flow_id[:128]),
                        ).fetchone()
                    if alert is not None:
                        self.reply(200, {
                            "node_id": NODE_ID,
                            "flow_id": flow_id[:128],
                            "outcome": "ALERT_MATCHED",
                            "alert_record_id": alert["alert_record_id"],
                            "test_id": alert["test_id"],
                            "alert": json.loads(alert["raw_json"]),
                        })
                    elif flow is None or not flow["flow_end"]:
                        self.reply(202, {
                            "node_id": NODE_ID,
                            "flow_id": flow_id[:128],
                            "outcome": "INSPECTION_INCOMPLETE",
                            "reason": "flow_not_closed_or_not_processed",
                        })
                    else:
                        self.reply(200, {
                            "node_id": NODE_ID,
                            "flow_id": flow_id[:128],
                            "outcome": "INSPECTED_NO_ALERT",
                            "flow_record_id": flow["flow_record_id"],
                            "flow": json.loads(flow["raw_json"]),
                        })
                except (sqlite3.Error, json.JSONDecodeError) as exc:
                    self.reply(500, {"error": f"inspection_query_failed: {exc}"})
                return

            self.reply(404, {"error": "not_found"})
            return

        params = parse_qs(parsed.query)
        try:
            limit = int(params.get("limit", ["50"])[0])
        except ValueError:
            limit = 50
        limit = min(max(limit, 1), 500)
        test_id = params.get("test_id", [None])[0]
        query = (
            "SELECT alert_record_id, node_id, test_id, timestamp, flow_id, "
            "signature_id, signature, category, severity, action, source_ip, "
            "source_port, destination_ip, destination_port, protocol, interface, raw_json "
            "FROM suricata_alerts"
        )
        args: list[object] = []
        if test_id:
            query += " WHERE test_id = ?"
            args.append(test_id[:128])
        query += " ORDER BY rowid DESC LIMIT ?"
        args.append(limit)
        try:
            with sqlite3.connect(DB_PATH, timeout=10) as connection:
                connection.row_factory = sqlite3.Row
                rows = connection.execute(query, args).fetchall()
                ml_query = (
                    "SELECT feature_record_id, test_id, received_at, processed_at, "
                    "suricata_flow_id, raw_flow_json, decision_json "
                    "FROM observed_flow_decisions "
                    "WHERE node_id = ? AND status = 'PROCESSED' AND outcome = 'INSPECTED_NO_ALERT'"
                )
                ml_args: list[object] = [NODE_ID]
                if test_id:
                    ml_query += " AND test_id = ?"
                    ml_args.append(test_id[:128])
                ml_query += " ORDER BY processed_at DESC LIMIT ?"
                ml_args.append(max(limit * 4, 200))
                ml_rows = connection.execute(ml_query, ml_args).fetchall()
            alerts = []
            for row in rows:
                alert = dict(row)
                alert["eve_event"] = json.loads(alert.pop("raw_json"))
                alert["detection_source"] = "SURICATA"
                alert["detected_by"] = "Suricata"
                alert["evidence_type"] = "SURICATA_ALERT"
                alert["evidence_id"] = alert["alert_record_id"]
                alerts.append(alert)
            for row in ml_rows:
                encoded_decision = row["decision_json"]
                if not encoded_decision:
                    continue
                decision_obj = json.loads(encoded_decision)
                scores = ((decision_obj.get("prediction") or {}).get("scores") or {})
                if scores.get("binary_prediction") != "Attack":
                    continue
                flow_obj = json.loads(row["raw_flow_json"])
                ts_epoch = row["processed_at"] or row["received_at"] or time.time()
                raw_ts = str(flow_obj.get("timestamp") or "").strip()
                if raw_ts and " " in raw_ts and "T" not in raw_ts:
                    ts_iso = raw_ts.replace(" ", "T", 1) + "Z"
                elif raw_ts:
                    ts_iso = raw_ts
                else:
                    ts_iso = (
                        datetime.fromtimestamp(float(ts_epoch), tz=timezone.utc)
                        .isoformat(timespec="microseconds")
                        .replace("+00:00", "Z")
                    )
                rf_label = next(
                    (
                        str(scores.get(k) or "").strip()
                        for k in ("random_forest_prediction", "xgboost_prediction")
                        if str(scores.get(k) or "").strip().lower() not in {"", "normal"}
                    ),
                    "Binary Ensemble Attack",
                )
                ens_p = scores.get("ensemble_probability")
                prob_text = f" (p={float(ens_p):.3f})" if isinstance(ens_p, (int, float)) else ""
                alerts.append({
                    "alert_record_id": row["feature_record_id"],
                    "node_id": NODE_ID,
                    "test_id": row["test_id"],
                    "timestamp": ts_iso,
                    "flow_id": row["suricata_flow_id"],
                    "signature_id": None,
                    "signature": f"ML Experimental Anomaly: {rf_label}{prob_text}",
                    "category": "ML_EXPERIMENTAL_ANOMALY",
                    "severity": 2,
                    "action": "allowed",
                    "source_ip": flow_obj.get("src_ip"),
                    "source_port": flow_obj.get("src_port"),
                    "destination_ip": flow_obj.get("dst_ip"),
                    "destination_port": flow_obj.get("dst_port"),
                    "protocol": str(flow_obj.get("protocol") or "TCP"),
                    "interface": SURICATA_INTERFACE,
                    "detection_source": "ML_MODEL",
                    "detected_by": "ML",
                    "evidence_type": "ML_DETECTION",
                    "evidence_id": row["feature_record_id"],
                    "ml_scores": scores,
                })
            def _alert_sort_key(item: dict) -> float:
                raw = str(item.get("timestamp") or "").strip()
                if raw:
                    norm = raw[:-1] + "+00:00" if raw.endswith("Z") else raw
                    if " " in norm and "T" not in norm:
                        norm = norm.replace(" ", "T", 1) + "+00:00"
                    if len(norm) >= 5 and norm[-5] in "+-" and norm[-4:].isdigit():
                        norm = norm[:-2] + ":" + norm[-2:]
                    try:
                        parsed_dt = datetime.fromisoformat(norm)
                        if parsed_dt.tzinfo is None:
                            parsed_dt = parsed_dt.replace(tzinfo=timezone.utc)
                        return parsed_dt.timestamp()
                    except ValueError:
                        pass
                return 0.0

            alerts.sort(key=_alert_sort_key, reverse=True)
            alerts = alerts[:limit]
            self.reply(200, {"node_id": NODE_ID, "count": len(alerts), "alerts": alerts})
        except (sqlite3.Error, json.JSONDecodeError) as exc:
            self.reply(500, {"error": f"alert_query_failed: {exc}"})

    def do_POST(self) -> None:
        parsed = urlsplit(self.path)
        if parsed.path == "/api/v1/captured-flows":
            if self.client_address[0] not in {"127.0.0.1", "::1"}:
                self.reply(403, {"error": "flow_ingest_localhost_only"})
                return
            try:
                content_length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                content_length = 0
            if content_length < 1:
                self.reply(411, {"error": "content_length_required"})
                return
            if content_length > 2_000_000:
                self.reply(413, {"error": "request_too_large"})
                return
            try:
                event = json.loads(self.rfile.read(content_length))
                record_id = persist_cicflowmeter_flow(event)
            except (json.JSONDecodeError, UnicodeDecodeError):
                self.reply(400, {"error": "invalid_json"})
                return
            except ValueError as exc:
                self.reply(400, {"error": str(exc)})
                return
            except sqlite3.Error as exc:
                self.reply(503, {"error": f"flow_persistence_failed: {type(exc).__name__}"})
                return
            self.reply(202, {
                "status": "queued_for_suricata_correlation",
                "node_id": NODE_ID,
                "feature_record_id": record_id,
            })
            return
        ai_internal_paths = {
            "/api/v1/ai/proposals/receive",
            "/api/v1/ai/rules/deploy",
            "/api/v1/ai/rules/revoke",
        }
        if (
            parsed.path != "/peer/v1/rule-updates"
            and not self._has_authenticated_session()
            and not (parsed.path in ai_internal_paths and self._has_internal_node_token())
        ):
            self.reply(401, {"error": "authentication_required"})
            return
        if parsed.path == "/peer/v1/rule-updates":
            receiver = SYNC_RECEIVER
            if receiver is None:
                self.reply(503, {"error": "peer_sync_disabled"})
                return
            try:
                content_length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                content_length = 0
            if content_length < 1:
                self.reply(411, {"error": "content_length_required"})
                return
            if content_length > 16_384:
                self.reply(413, {"error": "request_too_large"})
                return
            body = self.rfile.read(content_length)
            try:
                result = receiver.receive(
                    peer_id=self.headers.get("X-Peer-Id", ""),
                    timestamp=self.headers.get("X-Peer-Timestamp", ""),
                    nonce=self.headers.get("X-Peer-Nonce", ""),
                    auth=self.headers.get("X-Peer-Auth", ""),
                    body=body,
                )
                status = 200 if (result.get("duplicate") or result.get("synced")) else 202
                payload = {"node_id": NODE_ID, **result}
                peer = receiver.peers[self.headers.get("X-Peer-Id", "")]
                response_body = json.dumps(
                    payload, ensure_ascii=False, separators=(",", ":")
                ).encode("utf-8")
                response_headers = peer_response_auth_headers(
                    peer,
                    self.headers.get("X-Peer-Nonce", ""),
                    status,
                    response_body,
                )
                self.reply(status, payload, response_headers)
            except PeerSyncError as exc:
                self.reply(exc.http_status, {"error": exc.code, "synced": False})
            except Exception:
                self.reply(503, {"error": "peer_update_unavailable", "synced": False})
            return
        if parsed.path == "/api/v1/role":
            body = self._read_json_body(4096)
            if body is None:
                return
            try:
                updated_role = set_node_role(body.get("role", ""))
                self.reply(200, {"node_id": NODE_ID, "role": updated_role, "victim_port": LAB_VICTIM_PORT})
            except ValueError as exc:
                self.reply(400, {"error": str(exc)})
            except sqlite3.Error as exc:
                self.reply(503, {"error": f"role_update_failed: {type(exc).__name__}"})
            return
        if parsed.path == "/api/v1/ai/proposals/receive":
            body = self._read_json_body(32768)
            if body is None:
                return
            proposal = body.get("proposal")
            if not isinstance(proposal, dict):
                self.reply(400, {"error": "proposal_object_required"})
                return
            rule_id = str(proposal.get("rule_id") or "").strip()
            version = int(proposal.get("version") or 1)
            sid = int(proposal.get("sid") or 0)
            rule_hash = str(proposal.get("rule_hash") or "").strip()
            rule_content = str(proposal.get("rule_content") or "").strip()
            origin_node = str(proposal.get("generated_by") or "").strip()
            if not rule_id or not rule_hash or not rule_content or sid <= 0:
                self.reply(400, {"error": "invalid_ai_proposal_fields"})
                return
            computed = hashlib.sha256(" ".join(rule_content.split()).encode("utf-8")).hexdigest()
            if computed != rule_hash:
                self.reply(409, {"error": "rule_hash_mismatch"})
                return
            try:
                with db_connection(timeout=10) as connection:
                    existing = connection.execute(
                        "SELECT rule_hash FROM ai_received_proposals WHERE rule_id=? AND version=?",
                        (rule_id, version),
                    ).fetchone()
                    if existing is not None:
                        if str(existing[0]) != rule_hash:
                            self.reply(409, {"error": "rule_version_hash_conflict"})
                            return
                        self.reply(200, {"status": "ALREADY_RECEIVED", "node_id": NODE_ID, "rule_id": rule_id, "version": version})
                        return
                    connection.execute(
                        "INSERT INTO ai_received_proposals(rule_id, version, sid, rule_hash, rule_content, origin_node_id, status, proposal_json, received_at) "
                        "VALUES (?, ?, ?, ?, ?, ?, 'RECEIVED', ?, ?)",
                        (rule_id, version, sid, rule_hash, rule_content, origin_node, json.dumps(proposal, ensure_ascii=False), time.time()),
                    )
                self.reply(200, {"status": "RECEIVED", "node_id": NODE_ID, "rule_id": rule_id, "version": version})
            except sqlite3.Error as exc:
                self.reply(503, {"error": f"proposal_receive_failed: {type(exc).__name__}"})
            return
        if parsed.path == "/api/v1/ai/rules/deploy":
            deployer = AI_RULE_DEPLOYER
            if deployer is None:
                self.reply(503, {"error": "ai_rule_deployer_unavailable"})
                return
            body = self._read_json_body(16384)
            if body is None:
                return
            try:
                result = deployer.deploy_approved_rule(
                    rule_id=str(body.get("rule_id") or ""),
                    rule_content=str(body.get("rule_content") or ""),
                    rule_hash=str(body.get("rule_hash") or ""),
                    consensus_status=str(body.get("consensus_status") or ""),
                    approved_nodes=list(body.get("approved_nodes") or []),
                    participating_nodes=list(body.get("participating_nodes") or []),
                    version=int(body.get("version") or 1),
                    revision=int(body.get("revision") or 1),
                )
                if FABRIC_CLIENT is not None and FABRIC_CLIENT.status().get("ready"):
                    try:
                        org_name = os.environ.get("ORG_NAME", "").strip()
                        rec = make_ledger_record(
                            record_id=f"ai-rule-applied:{result['rule_id']}:v{result['version']}:{NODE_ID}",
                            record_type="RULE_APPLIED",
                            node_id=NODE_ID,
                            org_name=org_name,
                            payload={
                                "status": result.get("status"),
                                "sid": result.get("sid"),
                                "consensus_verified": True,
                                "approved_nodes": list(body.get("approved_nodes") or []),
                                "ips_mode": SURICATA_IPS_MODE,
                            },
                            created_at=datetime.now(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z"),
                            update_id=f"{result['rule_id']}-v{result['version']}",
                            sid=int(result["sid"]),
                            revision=int(result["revision"]),
                            rule_hash=str(result["rule_hash"]),
                            origin_node_id=str(body.get("origin_node_id") or NODE_ID),
                            version=int(result["version"]),
                        )
                        with db_connection(timeout=10) as connection:
                            _queue_fabric_record(connection, rec)
                    except Exception:
                        pass
                self.reply(200, {"node_id": NODE_ID, **result})
            except RuleLifecycleError as exc:
                self.reply(exc.http_status, {"error": exc.code})
            except Exception as exc:
                self.reply(503, {"error": f"ai_rule_deploy_failed: {type(exc).__name__}"})
            return
        if parsed.path == "/api/v1/ai/rules/revoke":
            deployer = AI_RULE_DEPLOYER
            if deployer is None:
                self.reply(503, {"error": "ai_rule_deployer_unavailable"})
                return
            body = self._read_json_body(4096)
            if body is None:
                return
            try:
                sid = int(body.get("sid") or 0)
                result = deployer.revoke_sid(sid)
                self.reply(200, {"node_id": NODE_ID, **result})
            except RuleLifecycleError as exc:
                self.reply(exc.http_status, {"error": exc.code})
            except Exception as exc:
                self.reply(503, {"error": f"ai_rule_revoke_failed: {type(exc).__name__}"})
            return
        if parsed.path == "/api/v1/rules/propose":
            body = self._read_json_body(8192)
            if body is None:
                return
            try:
                proposal = propose_candidate_rule(
                    evidence_type=str(body.get("evidence_type", "")),
                    evidence_id=str(body.get("evidence_id", "")),
                    proto=body.get("proto"),
                    src_ip=body.get("src_ip"),
                    dst_port=body.get("dst_port"),
                    msg=body.get("msg"),
                )
                self.reply(200, proposal)
            except RuleLifecycleError as exc:
                self.reply(exc.http_status, {"error": exc.code})
            except ValueError as exc:
                self.reply(400, {"error": str(exc)})
            except sqlite3.Error as exc:
                self.reply(503, {"error": f"rule_proposal_failed: {type(exc).__name__}"})
            return
        if parsed.path == "/api/v1/peer-updates/approve":
            receiver = SYNC_RECEIVER
            if receiver is None:
                self.reply(503, {"error": "peer_sync_disabled"})
                return
            body = self._read_json_body(4096)
            if body is None:
                return
            update_id = body.get("update_id")
            if not isinstance(update_id, str) or not update_id.strip():
                self.reply(400, {"error": "update_id_required"})
                return
            try:
                result = receiver.approve_pending(update_id.strip(), _apply_and_commit_peer_update)
                self.reply(200, result)
            except PeerSyncError as exc:
                self.reply(exc.http_status, {"error": exc.code})
            except Exception:
                self.reply(503, {"error": "peer_update_approval_failed"})
            return
        if parsed.path in {"/api/v1/rules/apply", "/api/v1/rules/rollback"}:
            action = parsed.path.rsplit("/", 1)[-1]
            manager = RULE_MANAGER
            if manager is None or not manager.enabled:
                self.reply(503, {"error": "rule_lifecycle_disabled"})
                return
            if not capture_is_ready():
                self.reply(503, {"error": "suricata_unavailable"})
                return
            fabric_client = FABRIC_CLIENT
            if fabric_client is None or not fabric_client.status().get("ready"):
                self.reply(503, {"error": "fabric_not_ready"})
                return
            try:
                content_length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                content_length = 0
            if content_length < 1:
                self.reply(411, {"error": "content_length_required"})
                return
            if content_length > 16_384:
                self.reply(413, {"error": "request_too_large"})
                return
            try:
                body = json.loads(self.rfile.read(content_length).decode("utf-8"))
            except (json.JSONDecodeError, UnicodeDecodeError):
                self.reply(400, {"error": "invalid_json"})
                return
            if not isinstance(body, dict):
                self.reply(400, {"error": "json_object_required"})
                return
            try:
                if action == "apply":
                    result = manager.apply(
                        rule=body.get("rule"),
                        presented_token=self.headers.get("X-Rule-Approval", ""),
                        approved_by=body.get("approved_by"),
                        approval_ref=body.get("approval_ref"),
                    )
                    ledger_record = None
                    if result.get("status") == "ACTIVE_VERIFIED":
                        try:
                            ledger_record = _queue_rule_fabric_record(
                                "applied", result, body.get("rule"),
                            )
                        except Exception:
                            # Do not leave an unqueued active rule when the durable
                            # ledger submission cannot be recorded locally.
                            rollback_result = manager.rollback(
                                update_id=result["update_id"],
                                presented_token=self.headers.get("X-Rule-Approval", ""),
                                approved_by=body.get("approved_by"),
                                approval_ref=body.get("approval_ref"),
                            )
                            self.reply(503, {
                                "error": "fabric_submission_queue_failed",
                                "rollback_status": rollback_result.get("status"),
                                "rollback_verified": rollback_result.get("verified") is True,
                            })
                            return
                else:
                    result = manager.rollback(
                        update_id=body.get("update_id"),
                        presented_token=self.headers.get("X-Rule-Approval", ""),
                        approved_by=body.get("approved_by"),
                        approval_ref=body.get("approval_ref"),
                    )
                    ledger_record = _queue_rule_fabric_record("rolled-back", result)
                self.reply(200, {"node_id": NODE_ID, **result, **({"fabric_record": ledger_record} if ledger_record else {})})
            except RuleLifecycleError as exc:
                self.reply(exc.http_status, {"error": exc.code})
            except Exception:
                self.reply(503, {"error": f"rule_{action}_unavailable"})
            return
        self.reply(404, {"error": "not_found"})

    def _read_json_body(self, max_bytes: int) -> dict | None:
        try:
            content_length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            content_length = 0
        if content_length < 1:
            self.reply(411, {"error": "content_length_required"})
            return None
        if content_length > max_bytes:
            self.reply(413, {"error": "request_too_large"})
            return None
        try:
            body = json.loads(self.rfile.read(content_length).decode("utf-8"))
        except (json.JSONDecodeError, UnicodeDecodeError):
            self.reply(400, {"error": "invalid_json"})
            return None
        if not isinstance(body, dict):
            self.reply(400, {"error": "json_object_required"})
            return None
        return body

    def _has_internal_node_token(self) -> bool:
        auth = (self.headers.get("Authorization") or "").strip()
        if not auth.startswith("Bearer "):
            return False
        presented = auth[len("Bearer "):].strip()
        if not presented:
            return False
        token_path = Path(os.environ.get("IPS_AUTH_NODE_TOKENS", "/run/ips-auth-internal")) / f"{NODE_ID}.token"
        if not token_path.is_file():
            return False
        try:
            expected = token_path.read_text(encoding="utf-8").strip()
        except OSError:
            return False
        return bool(expected) and hmac.compare_digest(presented, expected)

    def _has_authenticated_session(self) -> bool:
        headers = {}
        cookie = self.headers.get("Cookie")
        if cookie:
            headers["Cookie"] = cookie
        try:
            request = Request("http://127.0.0.1:8080/_internal/session", headers=headers, method="GET")
            with urlopen(request, timeout=3) as response:
                response.read(16_384)
                return response.status == 200
        except (OSError, TimeoutError, URLError):
            return False

    def log_message(self, fmt: str, *args: Any) -> None:
        print(f"[suricata-alert-api] {self.address_string()} {fmt % args}", flush=True)


class LabVictimHandler(BaseHTTPRequestHandler):
    """Lightweight HTTP target endpoint on eth0 for controlled lab traffic tests."""

    def _reply(self, status: int, payload: dict) -> None:
        body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _handle(self) -> None:
        role = get_node_role()
        if role == "observer":
            self._reply(503, {"status": "observer_mode_target_disabled", "node_id": NODE_ID, "role": role})
            return
        parsed = urlsplit(self.path)
        if parsed.path == "/rest/user/login":
            length = int(self.headers.get("Content-Length", "0") or "0")
            if length > 0:
                self.rfile.read(min(length, 65536))
            self._reply(401, {"error": "Invalid email or password.", "node_id": NODE_ID, "role": role})
            return
        if parsed.path in {"/", "/healthz", "/api/Challenges", "/api/Products", "/api/Users", "/phase3-probe"}:
            self._reply(200, {"status": "ok", "node_id": NODE_ID, "role": role, "path": parsed.path})
            return
        if parsed.path == "/api/BulkExport":
            length = int(self.headers.get("Content-Length", "0") or "0")
            if length > 0:
                self.rfile.read(min(length, 131072))
            self._reply(200, {
                "status": "ok",
                "node_id": NODE_ID,
                "role": role,
                "path": parsed.path,
                "received_bytes": length,
            })
            return
        self._reply(404, {"error": "not_found", "node_id": NODE_ID, "role": role})

    def do_GET(self) -> None:
        self._handle()

    def do_POST(self) -> None:
        self._handle()

    def log_message(self, fmt: str, *args: Any) -> None:
        return


def main() -> None:
    global RULE_MANAGER, AI_RULE_DEPLOYER, SYNC_RECEIVER, SYNC_OUTBOX, FABRIC_CLIENT
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,62}", NODE_ID):
        raise SystemExit("NODE_ID must be set before starting the EVE collector")
    if not 1 <= COLLECTOR_PORT <= 65535:
        raise SystemExit("SURICATA_COLLECTOR_PORT must be between 1 and 65535")
    initialize_database()
    try:
        FABRIC_CLIENT = FabricClient(FabricConfig.from_env())
    except FabricClientError as exc:
        raise SystemExit(str(exc)) from exc
    RULE_MANAGER = create_system_rule_lifecycle(
        rule_file=Path(os.environ.get("SURICATA_RULE", "/var/lib/ips-node/suricata/rules/phase3-probe.rules")),
        config_file=Path(os.environ.get("SURICATA_CONFIG", "/var/lib/ips-node/suricata/config/suricata.yaml")),
        interface=SURICATA_INTERFACE,
        log_dir=Path(os.environ.get("SURICATA_LOG_DIR", "/var/log/suricata")),
        socket_path=Path(os.environ.get("SURICATA_SOCKET_PATH", "/run/suricata/suricata-command.socket")),
        enabled=os.environ.get("SURICATA_RULE_LIFECYCLE_ENABLED", "false").strip().lower() in {"1", "true", "yes"},
        approval_token=os.environ.get("SURICATA_RULE_APPROVAL_TOKEN", ""),
        approval_identity=os.environ.get("SURICATA_RULE_APPROVER", ""),
        audit=persist_rule_update,
    )
    AI_RULE_DEPLOYER = create_system_ai_rule_deployer(
        ai_rule_file=Path(os.environ.get("SURICATA_AI_RULE", "/var/lib/ips-node/suricata/rules/ips-ai-generated.rules")),
        config_file=Path(os.environ.get("SURICATA_CONFIG", "/var/lib/ips-node/suricata/config/suricata.yaml")),
        interface=SURICATA_INTERFACE,
        log_dir=Path(os.environ.get("SURICATA_LOG_DIR", "/var/log/suricata")),
        socket_path=Path(os.environ.get("SURICATA_SOCKET_PATH", "/run/suricata/suricata-command.socket")),
        allow_drop_rules=SURICATA_ALLOW_DROP_RULES,
        ips_mode=SURICATA_IPS_MODE,
    )
    trust_file = Path(os.environ.get("IPS_PEER_TRUST_FILE", "/etc/ips-node/peers/trust.json"))
    trusted_peers = load_peer_trust(trust_file)
    if trusted_peers:
        SYNC_RECEIVER = RuleSyncReceiver(
            db_path=DB_PATH,
            node_id=NODE_ID,
            peers=trusted_peers,
            validate_rule=RULE_MANAGER.validate_candidate,
            apply_and_commit=_apply_and_commit_peer_update if PEER_AUTO_APPLY_TRUSTED else None,
        )
    else:
        SYNC_RECEIVER = None
    outbox_enabled = os.environ.get("IPS_PEER_OUTBOX_ENABLED", "false").strip().lower() in {
        "1", "true", "yes"
    }
    if outbox_enabled:
        public_key_file = os.environ.get("IPS_PEER_SIGNING_PUBLIC_KEY_FILE", "").strip()
        signing_key_id = os.environ.get("IPS_PEER_SIGNING_KEY_ID", "").strip()
        if not public_key_file or not signing_key_id or not trusted_peers:
            raise SystemExit(
                "peer outbox requires IPS_PEER_SIGNING_PUBLIC_KEY_FILE, "
                "IPS_PEER_SIGNING_KEY_ID, and trusted peers"
            )
        SYNC_OUTBOX = RuleSyncOutbox(
            db_path=DB_PATH,
            node_id=NODE_ID,
            org_id=os.environ.get("ORG_ID", ""),
            signing_key_id=signing_key_id,
            public_key_file=Path(public_key_file),
            peers=trusted_peers,
        )
        threading.Thread(target=process_peer_sync_outbox, name="peer-sync-outbox", daemon=True).start()
    else:
        SYNC_OUTBOX = None
    threading.Thread(target=tail_eve, name="eve-tail", daemon=True).start()
    threading.Thread(target=process_pending_flows, name="inspection-gate", daemon=True).start()
    threading.Thread(target=process_fabric_submissions, name="fabric-submissions", daemon=True).start()
    threading.Thread(target=sync_channel_alerts, name="channel-alerts-sync", daemon=True).start()
    victim_server = None
    if 1 <= LAB_VICTIM_PORT <= 65535:
        victim_server = ThreadingHTTPServer(("0.0.0.0", LAB_VICTIM_PORT), LabVictimHandler)
        victim_server.daemon_threads = True
        threading.Thread(target=victim_server.serve_forever, kwargs={"poll_interval": 0.5}, name="lab-victim-http", daemon=True).start()
    server = ThreadingHTTPServer(("0.0.0.0", COLLECTOR_PORT), CollectorHandler)
    server.daemon_threads = True
    print(f"EVE collector ready for {NODE_ID}; watching {EVE_FILE}", flush=True)
    try:
        server.serve_forever(poll_interval=0.5)
    finally:
        STOP.set()
        server.server_close()
        if victim_server is not None:
            victim_server.server_close()


if __name__ == "__main__":
    main()
