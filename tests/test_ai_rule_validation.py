"""Unit tests for Phase 2 AI Suricata rule validation."""

from __future__ import annotations

import unittest

from ai.rule_validation.validator import (
    compute_rule_hash,
    compute_semantic_fingerprint,
    validate_ai_rule,
)


class TestAiRuleValidation(unittest.TestCase):
    def setUp(self) -> None:
        self.evidence = {
            "src_ip": "172.18.0.1",
            "dst_ip": "172.18.0.5",
            "dst_port": 8095,
            "proto": "tcp",
        }
        self.valid_alert = (
            'alert tcp 172.18.0.1 any -> 172.18.0.5 8095 '
            '(msg:"AI SQLi Probe"; flow:to_server,established; sid:9500001; rev:1;)'
        )

    def test_valid_alert_rule_passes(self) -> None:
        res = validate_ai_rule(self.valid_alert, evidence=self.evidence)
        self.assertTrue(res.valid, res.errors)
        self.assertEqual(res.sid, 9500001)
        self.assertEqual(res.action, "alert")
        self.assertEqual(res.rule_hash, compute_rule_hash(self.valid_alert))

    def test_drop_rule_blocked_by_default(self) -> None:
        rule = self.valid_alert.replace("alert ", "drop ", 1)
        res = validate_ai_rule(rule, evidence=self.evidence, allow_drop_rules=False)
        self.assertFalse(res.valid)
        self.assertTrue(any("action" in e or "drop" in e for e in res.errors), res.errors)

    def test_scoped_drop_rule_allowed_when_inline_enabled(self) -> None:
        rule = self.valid_alert.replace("alert ", "drop ", 1)
        res = validate_ai_rule(rule, evidence=self.evidence, allow_drop_rules=True)
        self.assertTrue(res.valid, res.errors)

    def test_broad_wildcard_drop_rule_rejected(self) -> None:
        rule = 'drop tcp $EXTERNAL_NET any -> $HOME_NET any (msg:"Broad"; sid:9500002; rev:1;)'
        res = validate_ai_rule(rule, evidence=self.evidence, allow_drop_rules=True)
        self.assertFalse(res.valid)

    def test_sid_out_of_ai_range_rejected(self) -> None:
        rule = self.valid_alert.replace("9500001", "9100001")
        res = validate_ai_rule(rule, evidence=self.evidence)
        self.assertFalse(res.valid)

    def test_dangerous_options_rejected(self) -> None:
        for opt in ("lua:evil.lua;", "luajit:x.lua;", "replace:\"abc\";", "msg:\"bad;id\";"):
            rule = (
                f'alert tcp 172.18.0.1 any -> 172.18.0.5 8095 '
                f'(msg:"AI Test"; {opt} sid:9500003; rev:1;)'
            )
            res = validate_ai_rule(rule, evidence=self.evidence)
            self.assertFalse(res.valid, f"Expected reject for option {opt}")

    def test_multiline_injection_rejected(self) -> None:
        rule = self.valid_alert + "\n" + self.valid_alert.replace("9500001", "9500002")
        res = validate_ai_rule(rule, evidence=self.evidence)
        self.assertFalse(res.valid)

    def test_ungrounded_ip_rejected(self) -> None:
        rule = self.valid_alert.replace("172.18.0.1", "203.0.113.99")
        res = validate_ai_rule(rule, evidence=self.evidence)
        self.assertFalse(res.valid)

    def test_duplicate_sid_hash_and_semantic_fingerprint_caught(self) -> None:
        dup_sid = validate_ai_rule(self.valid_alert, evidence=self.evidence, existing_sids={9500001})
        self.assertFalse(dup_sid.valid)
        self.assertTrue(dup_sid.duplicate)

        h = compute_rule_hash(self.valid_alert)
        dup_hash = validate_ai_rule(
            self.valid_alert,
            evidence=self.evidence,
            existing_hashes={h},
        )
        self.assertFalse(dup_hash.valid)
        self.assertTrue(dup_hash.duplicate)

        fp = compute_semantic_fingerprint(self.valid_alert)
        renamed = self.valid_alert.replace("9500001", "9500010").replace("rev:1", "rev:2")
        dup_fp = validate_ai_rule(renamed, evidence=self.evidence, existing_fingerprints={fp})
        self.assertFalse(dup_fp.valid)
        self.assertTrue(dup_fp.duplicate)

    def test_suricata_test_callback_fail_closed(self) -> None:
        res = validate_ai_rule(
            self.valid_alert,
            evidence=self.evidence,
            suricata_test_fn=lambda _r: (False, "syntax_error"),
        )
        self.assertFalse(res.valid)
        self.assertFalse(res.suricata_test_passed)


if __name__ == "__main__":
    unittest.main()
