import sys
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch


RULE_DIR = Path(__file__).resolve().parents[1] / "docker" / "ips-node" / "suricata"
sys.path.insert(0, str(RULE_DIR))

from rule_lifecycle import (  # noqa: E402
    RuleLifecycle,
    RuleLifecycleError,
    RuleSetState,
    _suricatasc_json,
    create_system_rule_lifecycle,
    rule_sid,
    stable_sid,
)


APPROVAL_TOKEN = "operator-approval-token-" + ("x" * 40)
BASE_RULE = (
    'alert http any any -> any any '
    '(msg:"lab probe"; flow:established,to_server; '
    'content:"/phase3-probe"; sid:99000001; rev:1;)'
)
CANDIDATE = (
    'alert tcp 192.0.2.10 any -> 198.51.100.20 443 '
    '(msg:"approved lab alert"; flow:to_server; sid:9000001; rev:1;)'
)


class RuleLifecycleTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.directory = Path(self.temp_dir.name)
        self.rule_file = self.directory / "local.rules"
        self.rule_file.write_text(BASE_RULE + "\n", encoding="utf-8")
        self.state = RuleSetState(loaded=1, failed=0)
        self.validation_result = True
        self.reload_result = True
        self.reload_calls = 0
        self.audit_records = []
        self.manager = self.make_manager()

    def tearDown(self):
        self.temp_dir.cleanup()

    def make_manager(self, **overrides):
        options = {
            "rule_file": self.rule_file,
            "enabled": True,
            "approval_token": APPROVAL_TOKEN,
            "approval_identity": "operator-1",
            "validate_ruleset": lambda _path: self.validation_result,
            "reload_rules": self.reload,
            "active_state": lambda: self.state,
            "audit": self.audit_records.append,
        }
        options.update(overrides)
        return RuleLifecycle(**options)

    def reload(self):
        self.reload_calls += 1
        if not self.reload_result:
            return False
        rule_lines = [
            line for line in self.rule_file.read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.lstrip().startswith("#")
        ]
        self.state = RuleSetState(loaded=len(rule_lines), failed=0)
        return True

    def apply(self, rule=CANDIDATE, **overrides):
        args = {
            "rule": rule,
            "presented_token": APPROVAL_TOKEN,
            "approved_by": "operator-1",
            "approval_ref": "change-123",
        }
        args.update(overrides)
        return self.manager.apply(**args)

    def test_stable_sid_is_reproducible_and_in_reserved_range(self):
        first = stable_sid("candidate-abc")
        self.assertEqual(first, stable_sid("candidate-abc"))
        self.assertTrue(9_000_000 <= first <= 9_999_999)

    def test_only_alert_rules_with_reserved_sid_are_accepted(self):
        self.assertEqual(rule_sid(CANDIDATE), 9_000_001)
        with self.assertRaisesRegex(RuleLifecycleError, "alert_only_rule_required"):
            rule_sid(CANDIDATE.replace("alert tcp", "drop tcp"))
        with self.assertRaisesRegex(RuleLifecycleError, "sid_out_of_reserved_range"):
            rule_sid(CANDIDATE.replace("9000001", "100"))
        with self.assertRaisesRegex(RuleLifecycleError, "one_rule_per_request"):
            rule_sid(CANDIDATE + "\n" + CANDIDATE)

    def test_disabled_or_unauthorized_updates_fail_closed(self):
        disabled = self.make_manager(enabled=False, approval_token="")
        with self.assertRaisesRegex(RuleLifecycleError, "rule_lifecycle_disabled"):
            disabled.apply(
                rule=CANDIDATE, presented_token="", approved_by="op",
                approval_ref="change",
            )
        with self.assertRaisesRegex(RuleLifecycleError, "approval_unauthorized"):
            self.apply(presented_token="wrong-token")
        with self.assertRaisesRegex(RuleLifecycleError, "approval_identity_mismatch"):
            self.apply(approved_by="operator-2")
        with self.assertRaisesRegex(RuleLifecycleError, "approval_ref_required"):
            self.apply(approval_ref="")
        self.assertEqual(self.reload_calls, 0)

    def test_candidate_syntax_validation_does_not_install_or_reload(self):
        before = self.rule_file.read_bytes()
        self.assertTrue(self.manager.validate_candidate(CANDIDATE))
        self.assertEqual(self.rule_file.read_bytes(), before)
        self.assertEqual(self.reload_calls, 0)
        self.assertEqual(list(self.directory.glob(".ips-rule-stage-*")), [])

    def test_candidate_validation_rejects_sid_conflict_and_invalid_syntax(self):
        existing_sid = CANDIDATE.replace("approved lab alert", "conflicting rule")
        self.rule_file.write_text(BASE_RULE + "\n" + CANDIDATE + "\n", encoding="utf-8")
        self.assertFalse(self.manager.validate_candidate(existing_sid))
        self.rule_file.write_text(BASE_RULE + "\n", encoding="utf-8")
        invalid_syntax = CANDIDATE.replace("approved lab alert", "invalid")
        self.validation_result = False
        self.assertFalse(self.manager.validate_candidate(invalid_syntax))
        self.assertEqual(self.reload_calls, 0)
        self.assertEqual(list(self.directory.glob(".ips-rule-stage-*")), [])

    def test_success_validates_atomically_reloads_and_records_approval(self):
        result = self.apply()
        self.assertEqual(result["status"], "ACTIVE_VERIFIED")
        self.assertTrue(result["verified"])
        self.assertEqual(self.state, RuleSetState(loaded=2, failed=0))
        self.assertEqual(self.reload_calls, 1)
        self.assertIn(CANDIDATE, self.rule_file.read_text(encoding="utf-8"))
        self.assertEqual([record["status"] for record in self.audit_records], [
            "PREPARED", "ACTIVE_VERIFIED"
        ])

    def test_duplicate_application_is_idempotent_and_does_not_reload(self):
        self.apply()
        calls_before = self.reload_calls
        result = self.apply()
        self.assertEqual(result["status"], "ALREADY_PRESENT")
        self.assertFalse(result["verified"])
        self.assertEqual(self.reload_calls, calls_before)
        text = self.rule_file.read_text(encoding="utf-8")
        self.assertEqual(text.count("sid:9000001"), 1)

    def test_sid_conflict_is_rejected_without_mutation(self):
        self.apply()
        updated = CANDIDATE.replace("approved lab alert", "different alert")
        before = self.rule_file.read_bytes()
        with self.assertRaisesRegex(RuleLifecycleError, "sid_conflict"):
            self.apply(rule=updated)
        self.assertEqual(self.rule_file.read_bytes(), before)

    def test_invalid_rule_fails_validation_without_reload_or_mutation(self):
        self.validation_result = False
        before = self.rule_file.read_bytes()
        with self.assertRaisesRegex(RuleLifecycleError, "suricata_validation_failed"):
            self.apply()
        self.assertEqual(self.rule_file.read_bytes(), before)
        self.assertEqual(self.reload_calls, 0)
        self.assertEqual(self.audit_records[-1]["status"], "VALIDATION_FAILED")
        self.assertEqual(list(self.directory.glob(".ips-rule-stage-*")), [])

    def test_failed_reload_rolls_back_and_verifies_previous_ruleset(self):
        attempts = {"count": 0}

        def reload_once_fails():
            attempts["count"] += 1
            if attempts["count"] == 1:
                return False
            return self.reload()

        self.manager = self.make_manager(reload_rules=reload_once_fails)
        before = self.rule_file.read_bytes()
        with self.assertRaisesRegex(RuleLifecycleError, "suricata_reload_failed"):
            self.apply()
        self.assertEqual(self.rule_file.read_bytes(), before)
        self.assertEqual(self.state, RuleSetState(loaded=1, failed=0))
        self.assertEqual(attempts["count"], 2)
        self.assertEqual(self.audit_records[-1]["status"], "ROLLED_BACK")

    def test_active_verification_failure_rolls_back(self):
        calls = {"count": 0}

        def reload_without_activating_first_time():
            calls["count"] += 1
            if calls["count"] == 1:
                return True
            return self.reload()

        self.manager = self.make_manager(reload_rules=reload_without_activating_first_time)
        before = self.rule_file.read_bytes()
        with self.assertRaisesRegex(RuleLifecycleError, "active_ruleset_verification_failed"):
            self.apply()
        self.assertEqual(self.rule_file.read_bytes(), before)
        self.assertEqual(self.state, RuleSetState(loaded=1, failed=0))
        self.assertEqual(calls["count"], 2)

    def test_unverified_rollback_reports_failure(self):
        self.reload_result = False
        before = self.rule_file.read_bytes()
        with self.assertRaisesRegex(RuleLifecycleError, "rollback_failed"):
            self.apply()
        self.assertEqual(self.rule_file.read_bytes(), before)
        self.assertEqual(self.audit_records[-1]["status"], "ROLLBACK_FAILED")

    def test_operator_rollback_restores_last_verified_ruleset(self):
        applied = self.apply()
        result = self.manager.rollback(
            update_id=applied["update_id"],
            presented_token=APPROVAL_TOKEN,
            approved_by="operator-1",
            approval_ref="rollback-456",
        )
        self.assertEqual(result["status"], "ROLLED_BACK")
        self.assertTrue(result["verified"])
        self.assertEqual(result["update_id"], applied["update_id"])
        self.assertEqual(self.rule_file.read_text(encoding="utf-8"), BASE_RULE + "\n")
        self.assertEqual(self.state, RuleSetState(loaded=1, failed=0))
        self.assertEqual(self.reload_calls, 2)
        self.assertEqual(self.audit_records[-2]["status"], "ROLLBACK_PREPARED")
        self.assertEqual(self.audit_records[-1]["status"], "ROLLED_BACK")

    def test_operator_rollback_retry_is_idempotent(self):
        applied = self.apply()
        args = {
            "update_id": applied["update_id"],
            "presented_token": APPROVAL_TOKEN,
            "approved_by": "operator-1",
            "approval_ref": "rollback-456",
        }
        first = self.manager.rollback(**args)
        reload_calls = self.reload_calls
        audit_count = len(self.audit_records)
        second = self.manager.rollback(**args)
        self.assertEqual(first["status"], "ROLLED_BACK")
        self.assertEqual(second["status"], "ALREADY_ROLLED_BACK")
        self.assertEqual(self.reload_calls, reload_calls)
        self.assertEqual(len(self.audit_records), audit_count)

    def test_operator_rollback_rejects_unauthorized_or_changed_state(self):
        applied = self.apply()
        args = {
            "update_id": applied["update_id"],
            "presented_token": "wrong-token",
            "approved_by": "operator-1",
            "approval_ref": "rollback-456",
        }
        before = self.rule_file.read_bytes()
        with self.assertRaisesRegex(RuleLifecycleError, "approval_unauthorized"):
            self.manager.rollback(**args)
        self.assertEqual(self.rule_file.read_bytes(), before)

        self.rule_file.write_bytes(before + b"# external edit\n")
        args["presented_token"] = APPROVAL_TOKEN
        with self.assertRaisesRegex(RuleLifecycleError, "rollback_state_changed"):
            self.manager.rollback(**args)
        self.assertEqual(self.reload_calls, 1)

    def test_operator_rollback_failure_rolls_forward_and_can_retry(self):
        applied = self.apply()
        installed = self.rule_file.read_bytes()
        self.reload_result = False
        args = {
            "update_id": applied["update_id"],
            "presented_token": APPROVAL_TOKEN,
            "approved_by": "operator-1",
            "approval_ref": "rollback-456",
        }
        with self.assertRaisesRegex(RuleLifecycleError, "rollback_failed"):
            self.manager.rollback(**args)
        self.assertEqual(self.rule_file.read_bytes(), installed)
        self.assertEqual(self.audit_records[-1]["status"], "ROLLBACK_PREPARED")

        self.reload_result = True
        result = self.manager.rollback(**args)
        self.assertEqual(result["status"], "ROLLED_BACK")
        self.assertEqual(self.rule_file.read_text(encoding="utf-8"), BASE_RULE + "\n")

    def test_operator_rollback_rejects_unverified_install_journal(self):
        applied = self.apply()
        journal = self.manager.rollback_state_file
        journal.write_text(
            journal.read_text(encoding="utf-8").replace(
                '"status":"ACTIVE_VERIFIED"', '"status":"PREPARED"'
            ),
            encoding="utf-8",
        )
        with self.assertRaisesRegex(
            RuleLifecycleError, "rollback_update_not_active_verified"
        ):
            self.manager.rollback(
                update_id=applied["update_id"],
                presented_token=APPROVAL_TOKEN,
                approved_by="operator-1",
                approval_ref="rollback-456",
            )
        self.assertIn(CANDIDATE, self.rule_file.read_text(encoding="utf-8"))

    def test_existing_ruleset_failures_prevent_updates(self):
        self.state = RuleSetState(loaded=1, failed=1)
        before = self.rule_file.read_bytes()
        with self.assertRaisesRegex(RuleLifecycleError, "active_ruleset_has_failures"):
            self.apply()
        self.assertEqual(self.rule_file.read_bytes(), before)
        self.assertEqual(self.reload_calls, 0)

    def test_suricatasc_json_parser_accepts_json_and_success_prefix(self):
        direct = _suricatasc_json('{"message":[],"return":"OK"}')
        prefixed = _suricatasc_json('Success:\n{"message":[],"return":"OK"}')
        self.assertEqual(direct, {"message": [], "return": "OK"})
        self.assertEqual(prefixed, direct)

    def test_system_hooks_use_blocking_reload_and_stats_failure_commands(self):
        responses = [
            '{"message":[{"id":0,"rules_loaded":5,"rules_failed":0}],"return":"OK"}',
            '{"message":[],"return":"OK"}',
            '{"message":"reload complete","return":"OK"}',
        ]
        with patch("rule_lifecycle.subprocess.run") as run:
            run.side_effect = [
                subprocess.CompletedProcess([], 0, response, "")
                for response in responses
            ]
            manager = create_system_rule_lifecycle(
                rule_file=self.rule_file,
                config_file=self.directory / "suricata.yaml",
                interface="eth0",
                log_dir=self.directory,
                socket_path=Path("/run/suricata/suricata-command.socket"),
                enabled=False,
                approval_token="",
                approval_identity="",
                audit=self.audit_records.append,
            )
            self.assertEqual(manager.active_state(), RuleSetState(loaded=5, failed=0))
            self.assertTrue(manager.reload_rules())
        commands = [call.args[0] for call in run.call_args_list]
        self.assertEqual(commands[0][2], "ruleset-stats")
        self.assertEqual(commands[1][2], "ruleset-failed-rules")
        self.assertEqual(commands[2][2], "ruleset-reload-rules")
        self.assertTrue(all(
            str(command[-1]).replace("\\", "/") == "/run/suricata/suricata-command.socket"
            for command in commands
        ))


if __name__ == "__main__":
    unittest.main()
