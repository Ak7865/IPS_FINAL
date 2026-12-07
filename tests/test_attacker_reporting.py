import sys
import unittest
from pathlib import Path
from unittest.mock import patch


SIMULATOR_DIR = Path(__file__).resolve().parents[1] / "attack_simulator"
sys.path.insert(0, str(SIMULATOR_DIR))

from modules import simulators  # noqa: E402


class AttackerReportingTests(unittest.TestCase):
    def test_legacy_ml_report_is_skipped_when_secret_is_unset(self):
        with patch.object(simulators, "NODE_TOKEN", ""), patch.object(
            simulators.requests, "post"
        ) as post:
            result = simulators.report_flow_to_ml(
                "192.0.2.10", "198.51.100.20", 8080, "dos"
            )
        self.assertFalse(result)
        post.assert_not_called()


if __name__ == "__main__":
    unittest.main()
