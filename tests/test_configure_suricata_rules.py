import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SURICATA_DIR = ROOT / "docker" / "ips-node" / "suricata"
sys.path.insert(0, str(SURICATA_DIR))

from configure_rules import configure_rule_path  # noqa: E402


class ConfigureSuricataRulesTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.directory = Path(self.temp_dir.name)
        self.config = self.directory / "suricata.yaml"
        self.rule_file = self.directory / "rules" / "phase3-probe.rules"
        self.rule_file.parent.mkdir()
        self.rule_file.write_text("alert ip any any -> any any (sid:99000001;)\n", encoding="utf-8")
        self.config.write_text(
            "default-rule-path: /etc/suricata/rules\n\n"
            "rule-files:\n  - suricata.rules\n\n"
            "af-packet:\n  - interface: eth0\n",
            encoding="utf-8",
        )

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_aligns_yaml_path_and_rule_file(self):
        self.assertTrue(configure_rule_path(self.config, self.rule_file))
        configured = self.config.read_text(encoding="utf-8")
        self.assertIn(f'default-rule-path: "{self.rule_file.parent.as_posix()}"', configured)
        self.assertIn('rule-files:\n  - "phase3-probe.rules"', configured)
        self.assertIn("af-packet:\n  - interface: eth0", configured)

    def test_reconfiguration_is_idempotent(self):
        self.assertTrue(configure_rule_path(self.config, self.rule_file))
        before = self.config.read_bytes()
        self.assertFalse(configure_rule_path(self.config, self.rule_file))
        self.assertEqual(self.config.read_bytes(), before)

    def test_unrecognized_rule_layout_fails_without_mutation(self):
        self.config.write_text("default-rule-path: /etc/suricata/rules\n", encoding="utf-8")
        before = self.config.read_bytes()
        with self.assertRaisesRegex(ValueError, "suricata_rule_config_layout_unrecognized"):
            configure_rule_path(self.config, self.rule_file)
        self.assertEqual(self.config.read_bytes(), before)

    def test_missing_or_relative_managed_rule_file_fails_closed(self):
        with self.assertRaisesRegex(ValueError, "managed_rule_file_unavailable"):
            configure_rule_path(self.config, self.directory / "missing.rules")
        with self.assertRaisesRegex(ValueError, "managed_rule_file_unavailable"):
            configure_rule_path(self.config, Path("relative.rules"))
        self.assertIn("/etc/suricata/rules", self.config.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
