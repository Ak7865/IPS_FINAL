"""LangGraph orchestration tests for Phase 2 System 1 + System 2 + Consensus workflow."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock

from ai.agents.system1 import System1Agent
from ai.agents.system2 import System2Agent
from ai.consensus.manager import RuleConsensusManager
from ai.langgraph.workflow import IpsRuleWorkflow
from ai.ollama_client import OllamaError


class TestAiLangGraphWorkflow(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.db = Path(self._tmp.name) / "wf.sqlite3"
        self.consensus = RuleConsensusManager(
            self.db,
            initial_nodes=("node-a", "node-b", "node-c"),
            ttl_seconds=300,
        )
        self.alert = {
            "event_id": "evt-sqli-101",
            "src_ip": "172.18.0.1",
            "dst_ip": "172.18.0.5",
            "dst_port": 8095,
            "proto": "tcp",
            "uri_path": "/rest/products/search",
            "signature": "IPS Lab SQLi UNION SELECT probe",
            "detection_source": "suricata",
            "confidence": 0.94,
            "timestamp": "2026-12-19T12:00:00Z",
        }

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _mock_ollama(self, s1_resp: dict, s2_resp: dict) -> MagicMock:
        mock = MagicMock()
        mock.model = "lfm3:1.7b"
        mock.chat_json.side_effect = [(s1_resp, 12.5), (s2_resp, 18.2)]
        return mock

    def test_full_proposal_to_unanimous_deployment_flow(self) -> None:
        s1_out = {
            "attack_category": "SQLI",
            "severity": "HIGH",
            "rule_name": "SQLi UNION SELECT Guard",
            "recommended_action": "alert",
            "recurring_pattern": True,
            "summary": "Observed SQLi UNION SELECT probe targeting port 8095.",
        }
        s2_out = {
            "decision": "APPROVE",
            "confidence": 0.91,
            "risk_level": "LOW",
            "false_positive_risk": "LOW",
            "blocks_legitimate_traffic": False,
            "rationale": "Scoped to observed attacker IP and victim port; alert-only.",
        }
        mock_ollama = self._mock_ollama(s1_out, s2_out)
        broadcasts: list[str] = []
        fabric_records: list[str] = []
        deployed: list[str] = []
        notified: list[str] = []

        wf = IpsRuleWorkflow(
            system1=System1Agent(mock_ollama, allow_drop_rules=False),
            system2=System2Agent(mock_ollama, min_confidence=0.65),
            consensus=self.consensus,
            node_id="node-a",
            allow_drop_rules=False,
            broadcast_proposal_fn=lambda p: broadcasts.append(p["rule_id"]) or {"delivered": ["node-a", "node-b", "node-c"]},
            fabric_record_fn=lambda kind, p: fabric_records.append(kind) or f"tx-{kind}-123",
            deploy_suricata_fn=lambda p: deployed.append(p["rule_id"]) or {"status": "DEPLOYED", "detail": "ok"},
            notify_dashboard_fn=lambda p: notified.append(p["rule_id"]),
        )

        res = wf.run_proposal(self.alert, recurring_count=3)
        self.assertEqual(res["status"], "PENDING_CONSENSUS", res)
        prop = res["proposal"]
        self.assertEqual(broadcasts, [prop["rule_id"]])

        # Deployment MUST be blocked before unanimous approval.
        blocked = wf.run_deployment(prop["rule_id"], prop["version"], prop["rule_hash"])
        self.assertEqual(blocked["status"], "BLOCKED_NO_CONSENSUS")
        self.assertEqual(deployed, [])

        # Duplicate alert must short-circuit.
        dup = wf.run_proposal(self.alert)
        self.assertEqual(dup["status"], "SKIPPED_DUPLICATE")

        # Cast unanimous approvals across all 3 nodes.
        for nid in ("node-a", "node-b", "node-c"):
            self.consensus.cast_vote(
                rule_id=prop["rule_id"],
                version=prop["version"],
                node_id=nid,
                rule_hash=prop["rule_hash"],
                decision="APPROVE",
                reason="validated",
            )

        dep = wf.run_deployment(prop["rule_id"], prop["version"], prop["rule_hash"])
        self.assertEqual(dep["status"], "DEPLOYED", dep)
        self.assertEqual(deployed, [prop["rule_id"]])
        self.assertEqual(notified, [prop["rule_id"]])
        self.assertIn("RULE_CONSENSUS", fabric_records)

    def test_system2_high_fp_risk_rejects_rule(self) -> None:
        s1_out = {
            "attack_category": "DOS",
            "severity": "HIGH",
            "rule_name": "High Rate Guard",
            "recommended_action": "alert",
            "recurring_pattern": True,
            "summary": "Burst traffic detected.",
        }
        s2_out = {
            "decision": "APPROVE",  # Even if LLM says APPROVE, hard safety overrides!
            "confidence": 0.90,
            "risk_level": "LOW",
            "false_positive_risk": "HIGH",
            "blocks_legitimate_traffic": True,
            "rationale": "May match legitimate traffic spikes.",
        }
        mock_ollama = self._mock_ollama(s1_out, s2_out)
        wf = IpsRuleWorkflow(
            system1=System1Agent(mock_ollama, allow_drop_rules=False),
            system2=System2Agent(mock_ollama, min_confidence=0.65),
            consensus=self.consensus,
            node_id="node-a",
        )
        res = wf.run_proposal({**self.alert, "event_id": "evt-dos-202"})
        self.assertEqual(res["status"], "REJECTED", res)
        self.assertEqual(res["system2"]["decision"], "REJECT")

    def test_ollama_failure_fails_closed_and_logs_error(self) -> None:
        mock_ollama = MagicMock()
        mock_ollama.model = "lfm3:1.7b"
        mock_ollama.chat_json.side_effect = OllamaError("ollama_model_missing", "lfm3:1.7b missing")
        wf = IpsRuleWorkflow(
            system1=System1Agent(mock_ollama, allow_drop_rules=False),
            system2=System2Agent(mock_ollama, min_confidence=0.65),
            consensus=self.consensus,
            node_id="node-a",
        )
        res = wf.run_proposal({**self.alert, "event_id": "evt-err-303"}, allow_deterministic_fallback=False)
        self.assertEqual(res["status"], "FAILED")
        errors = self.consensus.list_errors()
        self.assertTrue(any(e["component"] == "system1" for e in errors))


if __name__ == "__main__":
    unittest.main()
