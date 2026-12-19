"""Unit tests for AiRuleDeployer (consensus gate, validation, reload, rollback, revoke)."""

from __future__ import annotations

import hashlib
import sys
import tempfile
import unittest
from pathlib import Path

SURICATA_DIR = Path(__file__).resolve().parents[1] / "docker" / "ips-node" / "suricata"
if str(SURICATA_DIR) not in sys.path:
    sys.path.insert(0, str(SURICATA_DIR))

from ai_rule_deployer import AiRuleDeployer  # noqa: E402
from rule_lifecycle import RuleLifecycleError, RuleSetState  # noqa: E402


def _rule_hash(rule: str) -> str:
    return hashlib.sha256(" ".join(rule.strip().split()).encode("utf-8")).hexdigest()


class TestAiRuleDeployer(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.rule_file = Path(self._tmp.name) / "ips-ai-generated.rules"
        self.rule = (
            'alert tcp 172.18.0.1 any -> 172.18.0.5 8095 '
            '(msg:"AI Deploy Test"; flow:to_server,established; sid:9500201; rev:1;)'
        )
        self.hash = _rule_hash(self.rule)
        self.loaded = 10
        self.failed = 0
        self.validate_ok = True
        self.reload_ok = True

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _deployer(self, allow_drop: bool = False) -> AiRuleDeployer:
        def _reload() -> bool:
            if not self.reload_ok:
                return False
            active = [
                ln for ln in self.rule_file.read_text(encoding="utf-8").splitlines()
                if ln.strip() and not ln.strip().startswith("#")
            ]
            self.loaded = 10 + len(active)
            return True

        return AiRuleDeployer(
            ai_rule_file=self.rule_file,
            validate_ruleset=lambda _p: self.validate_ok,
            reload_rules=_reload,
            active_state=lambda: RuleSetState(loaded=self.loaded, failed=self.failed),
            allow_drop_rules=allow_drop,
        )

    def test_valid_deploy_and_idempotency_and_revoke(self) -> None:
        d = self._deployer()
        res = d.deploy_approved_rule(
            rule_id="ai-d1",
            rule_content=self.rule,
            rule_hash=self.hash,
            consensus_status="APPROVED",
            approved_nodes=["node-a", "node-b", "node-c"],
            participating_nodes=["node-a", "node-b", "node-c"],
        )
        self.assertEqual(res["status"], "DEPLOYED")
        self.assertEqual(res["loaded_after"], 11)
        self.assertIn("sid:9500201", self.rule_file.read_text(encoding="utf-8"))

        idem = d.deploy_approved_rule(
            rule_id="ai-d1",
            rule_content=self.rule,
            rule_hash=self.hash,
            consensus_status="APPROVED",
            approved_nodes=["node-a", "node-b", "node-c"],
            participating_nodes=["node-a", "node-b", "node-c"],
        )
        self.assertTrue(idem.get("idempotent"))

        rev = d.revoke_sid(9500201)
        self.assertEqual(rev["status"], "REVOKED")
        self.assertNotIn("sid:9500201", self.rule_file.read_text(encoding="utf-8"))

    def test_unapproved_or_partial_consensus_blocked(self) -> None:
        d = self._deployer()
        with self.assertRaises(RuleLifecycleError) as ctx:
            d.deploy_approved_rule(
                rule_id="ai-d2",
                rule_content=self.rule,
                rule_hash=self.hash,
                consensus_status="PENDING_CONSENSUS",
                approved_nodes=["node-a", "node-b"],
                participating_nodes=["node-a", "node-b", "node-c"],
            )
        self.assertEqual(ctx.exception.code, "consensus_not_approved")

        with self.assertRaises(RuleLifecycleError) as ctx2:
            d.deploy_approved_rule(
                rule_id="ai-d2",
                rule_content=self.rule,
                rule_hash=self.hash,
                consensus_status="APPROVED",
                approved_nodes=["node-a", "node-b"],
                participating_nodes=["node-a", "node-b", "node-c"],
            )
        self.assertEqual(ctx2.exception.code, "unanimous_approval_required")

    def test_invalid_rule_rejected_without_touching_file(self) -> None:
        d = self._deployer()
        self.validate_ok = False
        before = self.rule_file.read_text(encoding="utf-8")
        with self.assertRaises(RuleLifecycleError) as ctx:
            d.deploy_approved_rule(
                rule_id="ai-d3",
                rule_content=self.rule,
                rule_hash=self.hash,
                consensus_status="APPROVED",
                approved_nodes=["node-a"],
                participating_nodes=["node-a"],
            )
        self.assertEqual(ctx.exception.code, "suricata_validation_failed")
        self.assertEqual(self.rule_file.read_text(encoding="utf-8"), before)
        self.assertEqual(d.validation_failures, 1)

    def test_duplicate_sid_conflict_rejected(self) -> None:
        d = self._deployer()
        d.deploy_approved_rule(
            rule_id="ai-d4",
            rule_content=self.rule,
            rule_hash=self.hash,
            consensus_status="APPROVED",
            approved_nodes=["node-a"],
            participating_nodes=["node-a"],
        )
        other = self.rule.replace("8095", "8080")
        with self.assertRaises(RuleLifecycleError) as ctx:
            d.deploy_approved_rule(
                rule_id="ai-d5",
                rule_content=other,
                rule_hash=_rule_hash(other),
                consensus_status="APPROVED",
                approved_nodes=["node-a"],
                participating_nodes=["node-a"],
            )
        self.assertEqual(ctx.exception.code, "duplicate_sid_conflict")

    def test_reload_failure_rolls_back_file(self) -> None:
        d = self._deployer()
        before = self.rule_file.read_text(encoding="utf-8")
        self.reload_ok = False
        with self.assertRaises(RuleLifecycleError) as ctx:
            d.deploy_approved_rule(
                rule_id="ai-d6",
                rule_content=self.rule,
                rule_hash=self.hash,
                consensus_status="APPROVED",
                approved_nodes=["node-a"],
                participating_nodes=["node-a"],
            )
        self.assertEqual(ctx.exception.code, "reload_failed_rolled_back")
        self.assertEqual(self.rule_file.read_text(encoding="utf-8"), before)

    def test_broad_drop_rule_rejected_even_when_drop_enabled(self) -> None:
        d = self._deployer(allow_drop=True)
        broad = 'drop tcp $EXTERNAL_NET any -> $HOME_NET any (msg:"Broad"; sid:9500202; rev:1;)'
        with self.assertRaises(RuleLifecycleError) as ctx:
            d.deploy_approved_rule(
                rule_id="ai-d7",
                rule_content=broad,
                rule_hash=_rule_hash(broad),
                consensus_status="APPROVED",
                approved_nodes=["node-a"],
                participating_nodes=["node-a"],
            )
        self.assertEqual(ctx.exception.code, "drop_rule_too_broad")


if __name__ == "__main__":
    unittest.main()
