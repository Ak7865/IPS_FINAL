"""SQLite-backed unanimous distributed rule consensus & lifecycle store.

Guarantees:
- No rule can transition to APPROVED unless ALL configured participating nodes
  submit an authenticated APPROVE vote matching the exact (rule_id, version, rule_hash).
- A single REJECT transitions the proposal permanently to REJECTED.
- Offline / missing nodes stay PENDING (or expire to EXPIRED_TIMEOUT), never APPROVE.
- Duplicate votes, unauthorized voters, and mismatched rule hashes are rejected.
- Membership changes never happen silently; every change is audited.
"""

from __future__ import annotations

import json
import sqlite3
import threading
import time
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

from ai.rule_validation.validator import compute_rule_hash, compute_semantic_fingerprint


TERMINAL_STATES = frozenset({"APPROVED", "REJECTED", "EXPIRED_TIMEOUT", "DEPLOYED", "DEPLOYMENT_FAILED", "REVOKED"})


class ConsensusError(Exception):
    def __init__(self, code: str, http_status: int = 400, detail: str = ""):
        super().__init__(detail or code)
        self.code = code
        self.http_status = http_status
        self.detail = detail or code


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


class RuleConsensusManager:
    """Manages AI rule proposals, unanimous votes, membership, deployments & audit trail."""

    def __init__(
        self,
        db_path: Path,
        *,
        initial_nodes: tuple[str, ...] | list[str] = ("node-a", "node-b", "node-c"),
        ttl_seconds: int = 600,
    ) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.ttl_seconds = max(30, int(ttl_seconds))
        self._lock = threading.Lock()
        self._init_schema(tuple(dict.fromkeys(str(n).strip() for n in initial_nodes if str(n).strip())))

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(str(self.db_path), timeout=15.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        conn.execute("PRAGMA journal_mode = WAL")
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _init_schema(self, initial_nodes: tuple[str, ...]) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS ai_channel_members (
                    node_id TEXT PRIMARY KEY,
                    active INTEGER NOT NULL DEFAULT 1,
                    status TEXT NOT NULL DEFAULT 'ONLINE',
                    last_seen_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS ai_membership_audit (
                    audit_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    actor TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    previous_members_json TEXT NOT NULL,
                    new_members_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS ai_rule_proposals (
                    rule_id TEXT NOT NULL,
                    version INTEGER NOT NULL,
                    revision INTEGER NOT NULL,
                    sid INTEGER NOT NULL,
                    rule_name TEXT NOT NULL,
                    attack_type TEXT NOT NULL,
                    generated_by TEXT NOT NULL,
                    confidence REAL NOT NULL,
                    risk_level TEXT NOT NULL,
                    rule_content TEXT NOT NULL,
                    rule_hash TEXT NOT NULL,
                    semantic_fingerprint TEXT NOT NULL,
                    source_alert_id TEXT,
                    source_evidence_json TEXT NOT NULL,
                    system1_json TEXT NOT NULL,
                    system2_json TEXT NOT NULL,
                    validation_json TEXT NOT NULL,
                    explanation TEXT NOT NULL,
                    participating_nodes_json TEXT NOT NULL,
                    received_nodes_json TEXT NOT NULL,
                    status TEXT NOT NULL,
                    deployment_status TEXT NOT NULL DEFAULT 'NOT_DEPLOYED',
                    fabric_proposal_tx_id TEXT,
                    fabric_consensus_tx_id TEXT,
                    fabric_deploy_tx_id TEXT,
                    created_at TEXT NOT NULL,
                    expires_at_epoch REAL NOT NULL,
                    updated_at TEXT NOT NULL,
                    PRIMARY KEY (rule_id, version)
                );
                CREATE TABLE IF NOT EXISTS ai_rule_votes (
                    rule_id TEXT NOT NULL,
                    version INTEGER NOT NULL,
                    node_id TEXT NOT NULL,
                    rule_hash TEXT NOT NULL,
                    decision TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    fabric_tx_id TEXT,
                    signature_ref TEXT,
                    voted_at TEXT NOT NULL,
                    PRIMARY KEY (rule_id, version, node_id),
                    FOREIGN KEY (rule_id, version) REFERENCES ai_rule_proposals(rule_id, version)
                );
                CREATE TABLE IF NOT EXISTS ai_rule_deployments (
                    deployment_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    rule_id TEXT NOT NULL,
                    version INTEGER NOT NULL,
                    node_id TEXT NOT NULL,
                    status TEXT NOT NULL,
                    detail TEXT NOT NULL,
                    fabric_tx_id TEXT,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS ai_workflow_runs (
                    run_id TEXT PRIMARY KEY,
                    source_alert_id TEXT,
                    rule_id TEXT,
                    status TEXT NOT NULL,
                    steps_json TEXT NOT NULL,
                    error TEXT,
                    created_at TEXT NOT NULL,
                    finished_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS ai_errors (
                    error_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    component TEXT NOT NULL,
                    code TEXT NOT NULL,
                    message TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                """
            )
            now = _utc_now()
            existing_count = conn.execute("SELECT COUNT(*) FROM ai_channel_members").fetchone()[0]
            if existing_count == 0 and initial_nodes:
                for node_id in initial_nodes:
                    conn.execute(
                        "INSERT INTO ai_channel_members(node_id, active, status, last_seen_at, updated_at) "
                        "VALUES (?, 1, 'ONLINE', ?, ?)",
                        (node_id, now, now),
                    )
                conn.execute(
                    "INSERT INTO ai_membership_audit(actor, reason, previous_members_json, new_members_json, created_at) "
                    "VALUES ('system-init', 'initial_configured_membership', '[]', ?, ?)",
                    (json.dumps(list(initial_nodes)), now),
                )
            conn.commit()

    # ── Membership ─────────────────────────────────────────────────────────────

    def list_members(self) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT node_id, active, status, last_seen_at, updated_at FROM ai_channel_members ORDER BY node_id"
            ).fetchall()
        return [
            {
                "node_id": r["node_id"],
                "active": bool(r["active"]),
                "status": r["status"],
                "last_seen_at": r["last_seen_at"],
                "updated_at": r["updated_at"],
            }
            for r in rows
        ]

    def configured_members(self) -> list[str]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT node_id FROM ai_channel_members WHERE active = 1 ORDER BY node_id"
            ).fetchall()
        return [str(r["node_id"]) for r in rows]

    def set_node_health(self, node_id: str, status: str) -> None:
        norm = status.strip().upper()
        if norm not in {"ONLINE", "OFFLINE"}:
            raise ConsensusError("invalid_node_status", 400)
        now = _utc_now()
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                "UPDATE ai_channel_members SET status = ?, last_seen_at = ?, updated_at = ? WHERE node_id = ?",
                (norm, now, now, node_id),
            )
            if cur.rowcount == 0:
                raise ConsensusError("unknown_node", 404)
            conn.commit()

    def update_membership(self, new_members: list[str], *, actor: str, reason: str) -> dict[str, Any]:
        cleaned = list(dict.fromkeys(str(n).strip() for n in new_members if str(n).strip()))
        if not cleaned:
            raise ConsensusError("membership_cannot_be_empty", 400)
        if not actor.strip() or not reason.strip():
            raise ConsensusError("membership_audit_actor_and_reason_required", 400)
        now = _utc_now()
        with self._lock, self._connect() as conn:
            prev = [
                str(r["node_id"])
                for r in conn.execute("SELECT node_id FROM ai_channel_members WHERE active = 1 ORDER BY node_id").fetchall()
            ]
            conn.execute("UPDATE ai_channel_members SET active = 0, updated_at = ?", (now,))
            for node_id in cleaned:
                conn.execute(
                    "INSERT INTO ai_channel_members(node_id, active, status, last_seen_at, updated_at) "
                    "VALUES (?, 1, 'ONLINE', ?, ?) "
                    "ON CONFLICT(node_id) DO UPDATE SET active = 1, updated_at = excluded.updated_at",
                    (node_id, now, now),
                )
            conn.execute(
                "INSERT INTO ai_membership_audit(actor, reason, previous_members_json, new_members_json, created_at) "
                "VALUES (?, ?, ?, ?, ?)",
                (actor.strip(), reason.strip(), json.dumps(prev), json.dumps(cleaned), now),
            )
            conn.commit()
        return {"previous_members": prev, "new_members": cleaned, "actor": actor.strip(), "reason": reason.strip(), "updated_at": now}

    def list_membership_audit(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT audit_id, actor, reason, previous_members_json, new_members_json, created_at "
                "FROM ai_membership_audit ORDER BY audit_id DESC LIMIT ?",
                (max(1, min(limit, 200)),),
            ).fetchall()
        return [
            {
                "audit_id": r["audit_id"],
                "actor": r["actor"],
                "reason": r["reason"],
                "previous_members": json.loads(r["previous_members_json"]),
                "new_members": json.loads(r["new_members_json"]),
                "created_at": r["created_at"],
            }
            for r in rows
        ]

    # ── Deduplication lookups ──────────────────────────────────────────────────

    def existing_rule_sets(self) -> tuple[set[int], set[str], set[str]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT sid, rule_hash, semantic_fingerprint FROM ai_rule_proposals "
                "WHERE status NOT IN ('REJECTED', 'EXPIRED_TIMEOUT', 'REVOKED')"
            ).fetchall()
        return (
            {int(r["sid"]) for r in rows},
            {str(r["rule_hash"]) for r in rows},
            {str(r["semantic_fingerprint"]) for r in rows},
        )

    # ── Proposals ──────────────────────────────────────────────────────────────

    def submit_proposal(
        self,
        *,
        rule_id: str,
        version: int = 1,
        revision: int = 1,
        sid: int,
        rule_name: str,
        attack_type: str,
        generated_by: str,
        confidence: float,
        risk_level: str,
        rule_content: str,
        source_alert_id: str | None,
        source_evidence: dict[str, Any],
        system1: dict[str, Any],
        system2: dict[str, Any],
        validation: dict[str, Any],
        explanation: str,
        initial_status: str = "PENDING_CONSENSUS",
        fabric_proposal_tx_id: str | None = None,
        ttl_seconds: int | None = None,
        now_epoch: float | None = None,
    ) -> dict[str, Any]:
        rule_hash = compute_rule_hash(rule_content)
        semantic_fp = compute_semantic_fingerprint(rule_content)
        now_ts = time.time() if now_epoch is None else now_epoch
        now_iso = _utc_now()
        expires_at = now_ts + float(ttl_seconds if ttl_seconds is not None else self.ttl_seconds)

        with self._lock, self._connect() as conn:
            existing = conn.execute(
                "SELECT rule_hash, status FROM ai_rule_proposals WHERE rule_id = ? AND version = ?",
                (rule_id, version),
            ).fetchone()
            if existing is not None:
                if str(existing["rule_hash"]) != rule_hash:
                    raise ConsensusError("rule_version_hash_conflict", 409)
                return self._build_proposal_dict(conn, rule_id, version)

            members = [
                str(r["node_id"])
                for r in conn.execute("SELECT node_id FROM ai_channel_members WHERE active = 1 ORDER BY node_id").fetchall()
            ]
            if not members:
                raise ConsensusError("no_configured_consensus_members", 503)

            received = [generated_by] if generated_by in members else []
            conn.execute(
                """
                INSERT INTO ai_rule_proposals(
                    rule_id, version, revision, sid, rule_name, attack_type, generated_by,
                    confidence, risk_level, rule_content, rule_hash, semantic_fingerprint,
                    source_alert_id, source_evidence_json, system1_json, system2_json,
                    validation_json, explanation, participating_nodes_json, received_nodes_json,
                    status, deployment_status, fabric_proposal_tx_id, created_at, expires_at_epoch, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'NOT_DEPLOYED', ?, ?, ?, ?)
                """,
                (
                    rule_id,
                    int(version),
                    int(revision),
                    int(sid),
                    str(rule_name),
                    str(attack_type),
                    str(generated_by),
                    float(confidence),
                    str(risk_level),
                    rule_content,
                    rule_hash,
                    semantic_fp,
                    source_alert_id,
                    json.dumps(source_evidence, ensure_ascii=False),
                    json.dumps(system1, ensure_ascii=False),
                    json.dumps(system2, ensure_ascii=False),
                    json.dumps(validation, ensure_ascii=False),
                    str(explanation),
                    json.dumps(members),
                    json.dumps(received),
                    initial_status,
                    fabric_proposal_tx_id,
                    now_iso,
                    expires_at,
                    now_iso,
                ),
            )
            conn.commit()
            return self._build_proposal_dict(conn, rule_id, version)

    def mark_proposal_received(self, rule_id: str, version: int, node_id: str, rule_hash: str) -> dict[str, Any]:
        """Idempotently record that a participating node received this exact proposal."""
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT rule_hash, participating_nodes_json, received_nodes_json FROM ai_rule_proposals "
                "WHERE rule_id = ? AND version = ?",
                (rule_id, version),
            ).fetchone()
            if row is None:
                raise ConsensusError("proposal_not_found", 404)
            if str(row["rule_hash"]) != rule_hash:
                raise ConsensusError("rule_hash_mismatch", 409)
            participants = json.loads(row["participating_nodes_json"])
            if node_id not in participants:
                raise ConsensusError("unauthorized_node", 403)
            received = json.loads(row["received_nodes_json"])
            if node_id not in received:
                received.append(node_id)
                conn.execute(
                    "UPDATE ai_rule_proposals SET received_nodes_json = ?, updated_at = ? WHERE rule_id = ? AND version = ?",
                    (json.dumps(received), _utc_now(), rule_id, version),
                )
                conn.commit()
            return self._build_proposal_dict(conn, rule_id, version)

    # ── Voting & Unanimous Consensus ───────────────────────────────────────────

    def cast_vote(
        self,
        *,
        rule_id: str,
        version: int,
        node_id: str,
        rule_hash: str,
        decision: str,
        reason: str = "",
        fabric_tx_id: str | None = None,
        signature_ref: str | None = None,
        now_epoch: float | None = None,
    ) -> dict[str, Any]:
        norm_decision = str(decision or "").strip().upper()
        if norm_decision not in {"APPROVE", "REJECT"}:
            raise ConsensusError("invalid_vote_decision", 400)
        now_ts = time.time() if now_epoch is None else now_epoch
        now_iso = _utc_now()

        with self._lock, self._connect() as conn:
            prop = conn.execute(
                "SELECT * FROM ai_rule_proposals WHERE rule_id = ? AND version = ?",
                (rule_id, version),
            ).fetchone()
            if prop is None:
                raise ConsensusError("proposal_not_found", 404)

            if str(prop["rule_hash"]) != str(rule_hash):
                raise ConsensusError("rule_hash_mismatch", 409, "Vote does not match exact rule version hash")

            participants = list(json.loads(prop["participating_nodes_json"]))
            if node_id not in participants:
                raise ConsensusError("unauthorized_voter", 403, f"Node '{node_id}' is not a participating member")

            current_status = str(prop["status"])
            if current_status == "PENDING_CONSENSUS" and now_ts > float(prop["expires_at_epoch"]):
                conn.execute(
                    "UPDATE ai_rule_proposals SET status = 'EXPIRED_TIMEOUT', updated_at = ? WHERE rule_id = ? AND version = ?",
                    (now_iso, rule_id, version),
                )
                conn.commit()
                raise ConsensusError("proposal_expired", 409)

            if current_status != "PENDING_CONSENSUS":
                raise ConsensusError("proposal_closed", 409, f"Proposal already in terminal status {current_status}")

            dup = conn.execute(
                "SELECT 1 FROM ai_rule_votes WHERE rule_id = ? AND version = ? AND node_id = ?",
                (rule_id, version, node_id),
            ).fetchone()
            if dup is not None:
                raise ConsensusError("duplicate_vote", 409, f"Node '{node_id}' already voted on {rule_id} v{version}")

            # Ensure receiver membership list tracks voters as received too.
            received = list(json.loads(prop["received_nodes_json"]))
            if node_id not in received:
                received.append(node_id)

            conn.execute(
                "INSERT INTO ai_rule_votes(rule_id, version, node_id, rule_hash, decision, reason, fabric_tx_id, signature_ref, voted_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (rule_id, version, node_id, rule_hash, norm_decision, str(reason)[:500], fabric_tx_id, signature_ref, now_iso),
            )

            votes = conn.execute(
                "SELECT node_id, decision FROM ai_rule_votes WHERE rule_id = ? AND version = ?",
                (rule_id, version),
            ).fetchall()
            approved = {str(v["node_id"]) for v in votes if str(v["decision"]) == "APPROVE"}
            rejected = {str(v["node_id"]) for v in votes if str(v["decision"]) == "REJECT"}

            new_status = "PENDING_CONSENSUS"
            if rejected:
                new_status = "REJECTED"
            elif set(participants).issubset(approved) and len(participants) > 0:
                new_status = "APPROVED"

            conn.execute(
                "UPDATE ai_rule_proposals SET status = ?, received_nodes_json = ?, updated_at = ? "
                "WHERE rule_id = ? AND version = ?",
                (new_status, json.dumps(received), now_iso, rule_id, version),
            )
            conn.commit()
            return self._build_proposal_dict(conn, rule_id, version)

    def sweep_expired(self, now_epoch: float | None = None) -> int:
        now_ts = time.time() if now_epoch is None else now_epoch
        now_iso = _utc_now()
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                "UPDATE ai_rule_proposals SET status = 'EXPIRED_TIMEOUT', updated_at = ? "
                "WHERE status = 'PENDING_CONSENSUS' AND expires_at_epoch < ?",
                (now_iso, now_ts),
            )
            conn.commit()
            return int(cur.rowcount)

    def is_unanimously_approved(self, rule_id: str, version: int, rule_hash: str) -> bool:
        with self._connect() as conn:
            prop = conn.execute(
                "SELECT status, rule_hash, participating_nodes_json FROM ai_rule_proposals "
                "WHERE rule_id = ? AND version = ?",
                (rule_id, version),
            ).fetchone()
            if prop is None or str(prop["rule_hash"]) != rule_hash:
                return False
            if str(prop["status"]) not in {"APPROVED", "DEPLOYED"}:
                return False
            participants = set(json.loads(prop["participating_nodes_json"]))
            if not participants:
                return False
            votes = conn.execute(
                "SELECT node_id, decision, rule_hash FROM ai_rule_votes WHERE rule_id = ? AND version = ?",
                (rule_id, version),
            ).fetchall()
            if any(str(v["decision"]) == "REJECT" or str(v["rule_hash"]) != rule_hash for v in votes):
                return False
            approved = {str(v["node_id"]) for v in votes if str(v["decision"]) == "APPROVE"}
            return participants.issubset(approved)

    # ── Fabric refs, deployments, revocation ───────────────────────────────────

    def set_fabric_tx(self, rule_id: str, version: int, field: str, tx_id: str) -> None:
        if field not in {"fabric_proposal_tx_id", "fabric_consensus_tx_id", "fabric_deploy_tx_id"}:
            raise ValueError("invalid_fabric_tx_field")
        with self._lock, self._connect() as conn:
            conn.execute(
                f"UPDATE ai_rule_proposals SET {field} = ?, updated_at = ? WHERE rule_id = ? AND version = ?",
                (tx_id, _utc_now(), rule_id, version),
            )
            conn.commit()

    def record_deployment(
        self,
        *,
        rule_id: str,
        version: int,
        node_id: str,
        status: str,
        detail: str = "",
        fabric_tx_id: str | None = None,
    ) -> dict[str, Any]:
        now_iso = _utc_now()
        norm = status.strip().upper()
        with self._lock, self._connect() as conn:
            prop = conn.execute(
                "SELECT rule_hash, status FROM ai_rule_proposals WHERE rule_id = ? AND version = ?",
                (rule_id, version),
            ).fetchone()
            if prop is None:
                raise ConsensusError("proposal_not_found", 404)
            conn.execute(
                "INSERT INTO ai_rule_deployments(rule_id, version, node_id, status, detail, fabric_tx_id, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                (rule_id, version, node_id, norm, detail[:500], fabric_tx_id, now_iso),
            )
            if norm == "DEPLOYED":
                conn.execute(
                    "UPDATE ai_rule_proposals SET status = 'DEPLOYED', deployment_status = 'DEPLOYED', "
                    "fabric_deploy_tx_id = COALESCE(?, fabric_deploy_tx_id), updated_at = ? "
                    "WHERE rule_id = ? AND version = ?",
                    (fabric_tx_id, now_iso, rule_id, version),
                )
            elif norm == "FAILED":
                conn.execute(
                    "UPDATE ai_rule_proposals SET deployment_status = 'FAILED', updated_at = ? "
                    "WHERE rule_id = ? AND version = ?",
                    (now_iso, rule_id, version),
                )
            elif norm == "ROLLED_BACK":
                conn.execute(
                    "UPDATE ai_rule_proposals SET deployment_status = 'ROLLED_BACK', updated_at = ? "
                    "WHERE rule_id = ? AND version = ?",
                    (now_iso, rule_id, version),
                )
            conn.commit()
            return self._build_proposal_dict(conn, rule_id, version)

    def revoke_rule(self, rule_id: str, version: int, *, actor: str, reason: str) -> dict[str, Any]:
        now_iso = _utc_now()
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                "UPDATE ai_rule_proposals SET status = 'REVOKED', deployment_status = 'REVOKED', updated_at = ? "
                "WHERE rule_id = ? AND version = ?",
                (now_iso, rule_id, version),
            )
            if cur.rowcount == 0:
                raise ConsensusError("proposal_not_found", 404)
            conn.execute(
                "INSERT INTO ai_rule_deployments(rule_id, version, node_id, status, detail, fabric_tx_id, created_at) "
                "VALUES (?, ?, ?, 'REVOKED', ?, NULL, ?)",
                (rule_id, version, actor, reason[:500], now_iso),
            )
            conn.commit()
            return self._build_proposal_dict(conn, rule_id, version)

    # ── Workflow & Error logging ───────────────────────────────────────────────

    def record_workflow_run(
        self,
        *,
        run_id: str,
        source_alert_id: str | None,
        rule_id: str | None,
        status: str,
        steps: list[dict[str, Any]],
        error: str | None = None,
        created_at: str | None = None,
    ) -> None:
        now = _utc_now()
        with self._lock, self._connect() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO ai_workflow_runs(run_id, source_alert_id, rule_id, status, steps_json, error, created_at, finished_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (run_id, source_alert_id, rule_id, status, json.dumps(steps, ensure_ascii=False), error, created_at or now, now),
            )
            conn.commit()

    def record_error(self, component: str, code: str, message: str) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                "INSERT INTO ai_errors(component, code, message, created_at) VALUES (?, ?, ?, ?)",
                (component[:64], code[:64], message[:500], _utc_now()),
            )
            conn.commit()

    def list_errors(self, limit: int = 20) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT error_id, component, code, message, created_at FROM ai_errors ORDER BY error_id DESC LIMIT ?",
                (max(1, min(limit, 100)),),
            ).fetchall()
        return [dict(r) for r in rows]

    def list_workflow_runs(self, limit: int = 20) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT run_id, source_alert_id, rule_id, status, steps_json, error, created_at, finished_at "
                "FROM ai_workflow_runs ORDER BY finished_at DESC LIMIT ?",
                (max(1, min(limit, 100)),),
            ).fetchall()
        out = []
        for r in rows:
            item = dict(r)
            item["steps"] = json.loads(item.pop("steps_json"))
            out.append(item)
        return out

    # ── Read helpers ───────────────────────────────────────────────────────────

    def get_proposal(self, rule_id: str, version: int | None = None) -> dict[str, Any]:
        with self._connect() as conn:
            if version is None:
                row = conn.execute(
                    "SELECT version FROM ai_rule_proposals WHERE rule_id = ? ORDER BY version DESC LIMIT 1",
                    (rule_id,),
                ).fetchone()
                if row is None:
                    raise ConsensusError("proposal_not_found", 404)
                version = int(row["version"])
            return self._build_proposal_dict(conn, rule_id, version)

    def list_proposals(self, limit: int = 100) -> list[dict[str, Any]]:
        self.sweep_expired()
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT rule_id, version FROM ai_rule_proposals ORDER BY created_at DESC LIMIT ?",
                (max(1, min(limit, 500)),),
            ).fetchall()
            return [self._build_proposal_dict(conn, str(r["rule_id"]), int(r["version"])) for r in rows]

    def _build_proposal_dict(self, conn: sqlite3.Connection, rule_id: str, version: int) -> dict[str, Any]:
        prop = conn.execute(
            "SELECT * FROM ai_rule_proposals WHERE rule_id = ? AND version = ?",
            (rule_id, version),
        ).fetchone()
        if prop is None:
            raise ConsensusError("proposal_not_found", 404)
        votes_rows = conn.execute(
            "SELECT node_id, rule_hash, decision, reason, fabric_tx_id, signature_ref, voted_at "
            "FROM ai_rule_votes WHERE rule_id = ? AND version = ? ORDER BY voted_at",
            (rule_id, version),
        ).fetchall()
        deploy_rows = conn.execute(
            "SELECT deployment_id, node_id, status, detail, fabric_tx_id, created_at "
            "FROM ai_rule_deployments WHERE rule_id = ? AND version = ? ORDER BY deployment_id DESC",
            (rule_id, version),
        ).fetchall()
        member_rows = conn.execute(
            "SELECT node_id, status FROM ai_channel_members WHERE active = 1"
        ).fetchall()
        member_status = {str(r["node_id"]): str(r["status"]) for r in member_rows}

        participants = list(json.loads(prop["participating_nodes_json"]))
        received = list(json.loads(prop["received_nodes_json"]))
        votes = [dict(v) for v in votes_rows]
        approved = [v["node_id"] for v in votes if v["decision"] == "APPROVE"]
        rejected = [v["node_id"] for v in votes if v["decision"] == "REJECT"]
        voted_set = set(approved) | set(rejected)
        pending = [n for n in participants if n not in voted_set]
        offline = [n for n in participants if member_status.get(n, "OFFLINE") == "OFFLINE"]

        return {
            "rule_id": prop["rule_id"],
            "version": int(prop["version"]),
            "revision": int(prop["revision"]),
            "sid": int(prop["sid"]),
            "rule_name": prop["rule_name"],
            "attack_type": prop["attack_type"],
            "generated_by": prop["generated_by"],
            "confidence": round(float(prop["confidence"]), 4),
            "risk_level": prop["risk_level"],
            "rule_content": prop["rule_content"],
            "rule_hash": prop["rule_hash"],
            "source_alert_id": prop["source_alert_id"],
            "source_evidence": json.loads(prop["source_evidence_json"]),
            "system1": json.loads(prop["system1_json"]),
            "system2": json.loads(prop["system2_json"]),
            "validation": json.loads(prop["validation_json"]),
            "explanation": prop["explanation"],
            "participating_nodes": participants,
            "received_nodes": received,
            "approved_nodes": approved,
            "rejected_nodes": rejected,
            "pending_nodes": pending,
            "offline_nodes": offline,
            "active_nodes": [n for n in participants if n not in offline],
            "votes": votes,
            "status": prop["status"],
            "deployment_status": prop["deployment_status"],
            "deployments": [dict(d) for d in deploy_rows],
            "fabric_proposal_tx_id": prop["fabric_proposal_tx_id"],
            "fabric_consensus_tx_id": prop["fabric_consensus_tx_id"],
            "fabric_deploy_tx_id": prop["fabric_deploy_tx_id"],
            "created_at": prop["created_at"],
            "expires_at": datetime.fromtimestamp(float(prop["expires_at_epoch"]), tz=timezone.utc).isoformat().replace("+00:00", "Z"),
            "updated_at": prop["updated_at"],
        }
