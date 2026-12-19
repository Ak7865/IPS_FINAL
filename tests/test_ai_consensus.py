"""Distributed unanimous consensus tests covering all 8 required Phase 2 cases."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from ai.consensus.manager import ConsensusError, RuleConsensusManager
from ai.rule_validation.validator import compute_rule_hash


SAMPLE_RULE = (
    'alert tcp 172.18.0.1 any -> 172.18.0.5 8095 '
    '(msg:"AI SQLi Consensus Test"; flow:to_server,established; sid:9500101; rev:1;)'
)


class TestAiConsensus(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.db = Path(self._tmp.name) / "consensus.sqlite3"
        self.mgr = RuleConsensusManager(
            self.db,
            initial_nodes=("node-a", "node-b", "node-c"),
            ttl_seconds=60,
        )
        self.rule_hash = compute_rule_hash(SAMPLE_RULE)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _propose(self, rule_id: str = "ai-test-1", now_epoch: float | None = None) -> dict:
        return self.mgr.submit_proposal(
            rule_id=rule_id,
            version=1,
            revision=1,
            sid=9500101,
            rule_name="SQLi Test",
            attack_type="SQL_INJECTION",
            generated_by="node-a",
            confidence=0.92,
            risk_level="LOW",
            rule_content=SAMPLE_RULE,
            source_alert_id="evt-1",
            source_evidence={"src_ip": "172.18.0.1", "dst_port": 8095},
            system1={"attack_category": "SQL_INJECTION"},
            system2={"recommendation": "APPROVE"},
            validation={"valid": True},
            explanation="Test rule",
            now_epoch=now_epoch,
        )

    def test_1_all_nodes_approve_enables_unanimous_consensus(self) -> None:
        prop = self._propose()
        self.assertEqual(prop["status"], "PENDING_CONSENSUS")
        self.assertFalse(self.mgr.is_unanimously_approved("ai-test-1", 1, self.rule_hash))

        self.mgr.cast_vote(rule_id="ai-test-1", version=1, node_id="node-a", rule_hash=self.rule_hash, decision="APPROVE")
        self.mgr.cast_vote(rule_id="ai-test-1", version=1, node_id="node-b", rule_hash=self.rule_hash, decision="APPROVE")
        self.assertFalse(self.mgr.is_unanimously_approved("ai-test-1", 1, self.rule_hash))

        final = self.mgr.cast_vote(rule_id="ai-test-1", version=1, node_id="node-c", rule_hash=self.rule_hash, decision="APPROVE")
        self.assertEqual(final["status"], "APPROVED")
        self.assertTrue(self.mgr.is_unanimously_approved("ai-test-1", 1, self.rule_hash))

    def test_2_one_node_rejects_blocks_deployment(self) -> None:
        self._propose()
        self.mgr.cast_vote(rule_id="ai-test-1", version=1, node_id="node-a", rule_hash=self.rule_hash, decision="APPROVE")
        rej = self.mgr.cast_vote(rule_id="ai-test-1", version=1, node_id="node-b", rule_hash=self.rule_hash, decision="REJECT", reason="false positive risk")
        self.assertEqual(rej["status"], "REJECTED")
        self.assertFalse(self.mgr.is_unanimously_approved("ai-test-1", 1, self.rule_hash))
        with self.assertRaises(ConsensusError):
            self.mgr.cast_vote(rule_id="ai-test-1", version=1, node_id="node-c", rule_hash=self.rule_hash, decision="APPROVE")

    def test_3_offline_node_never_shrinks_threshold(self) -> None:
        self._propose()
        self.mgr.set_node_health("node-c", "OFFLINE")
        self.mgr.cast_vote(rule_id="ai-test-1", version=1, node_id="node-a", rule_hash=self.rule_hash, decision="APPROVE")
        after_b = self.mgr.cast_vote(rule_id="ai-test-1", version=1, node_id="node-b", rule_hash=self.rule_hash, decision="APPROVE")
        self.assertEqual(after_b["status"], "PENDING_CONSENSUS")
        self.assertEqual(after_b["offline_nodes"], ["node-c"])
        self.assertEqual(after_b["pending_nodes"], ["node-c"])
        self.assertFalse(self.mgr.is_unanimously_approved("ai-test-1", 1, self.rule_hash))

    def test_4_no_response_expires_to_timeout(self) -> None:
        self._propose(now_epoch=1000.0)
        self.mgr.cast_vote(rule_id="ai-test-1", version=1, node_id="node-a", rule_hash=self.rule_hash, decision="APPROVE", now_epoch=1005.0)
        with self.assertRaises(ConsensusError) as ctx:
            self.mgr.cast_vote(rule_id="ai-test-1", version=1, node_id="node-b", rule_hash=self.rule_hash, decision="APPROVE", now_epoch=1100.0)
        self.assertEqual(ctx.exception.code, "proposal_expired")
        prop = self.mgr.get_proposal("ai-test-1", 1)
        self.assertEqual(prop["status"], "EXPIRED_TIMEOUT")
        self.assertFalse(self.mgr.is_unanimously_approved("ai-test-1", 1, self.rule_hash))

    def test_5_duplicate_vote_rejected(self) -> None:
        self._propose()
        self.mgr.cast_vote(rule_id="ai-test-1", version=1, node_id="node-a", rule_hash=self.rule_hash, decision="APPROVE")
        with self.assertRaises(ConsensusError) as ctx:
            self.mgr.cast_vote(rule_id="ai-test-1", version=1, node_id="node-a", rule_hash=self.rule_hash, decision="APPROVE")
        self.assertEqual(ctx.exception.code, "duplicate_vote")

    def test_6_unauthorized_node_rejected(self) -> None:
        self._propose()
        with self.assertRaises(ConsensusError) as ctx:
            self.mgr.cast_vote(rule_id="ai-test-1", version=1, node_id="rogue-node", rule_hash=self.rule_hash, decision="APPROVE")
        self.assertEqual(ctx.exception.code, "unauthorized_voter")

    def test_7_modified_rule_rejects_old_hash_vote(self) -> None:
        self._propose()
        tampered_hash = compute_rule_hash(SAMPLE_RULE.replace("8095", "9999"))
        with self.assertRaises(ConsensusError) as ctx:
            self.mgr.cast_vote(rule_id="ai-test-1", version=1, node_id="node-a", rule_hash=tampered_hash, decision="APPROVE")
        self.assertEqual(ctx.exception.code, "rule_hash_mismatch")

    def test_8_duplicate_proposal_is_idempotent_and_conflict_fails(self) -> None:
        first = self._propose()
        second = self._propose()
        self.assertEqual(first["rule_hash"], second["rule_hash"])

        rec1 = self.mgr.mark_proposal_received("ai-test-1", 1, "node-b", self.rule_hash)
        rec2 = self.mgr.mark_proposal_received("ai-test-1", 1, "node-b", self.rule_hash)
        self.assertEqual(rec1["received_nodes"].count("node-b"), 1)
        self.assertEqual(rec2["received_nodes"].count("node-b"), 1)

        with self.assertRaises(ConsensusError) as ctx:
            self.mgr.submit_proposal(
                rule_id="ai-test-1",
                version=1,
                revision=1,
                sid=9500101,
                rule_name="Tampered",
                attack_type="SQL_INJECTION",
                generated_by="node-a",
                confidence=0.9,
                risk_level="LOW",
                rule_content=SAMPLE_RULE.replace("8095", "8080"),
                source_alert_id="evt-1",
                source_evidence={},
                system1={},
                system2={},
                validation={"valid": True},
                explanation="Conflict",
            )
        self.assertEqual(ctx.exception.code, "rule_version_hash_conflict")

    def test_auditable_membership_update(self) -> None:
        out = self.mgr.update_membership(["node-a", "node-b"], actor="admin@lab", reason="node-c decommissioned")
        self.assertEqual(out["previous_members"], ["node-a", "node-b", "node-c"])
        self.assertEqual(out["new_members"], ["node-a", "node-b"])
        audit = self.mgr.list_membership_audit()
        self.assertGreaterEqual(len(audit), 2)
        self.assertEqual(audit[0]["actor"], "admin@lab")


if __name__ == "__main__":
    unittest.main()
