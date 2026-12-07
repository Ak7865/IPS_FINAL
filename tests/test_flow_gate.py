import sys
import unittest
from pathlib import Path
from unittest.mock import Mock


GATE_DIR = Path(__file__).resolve().parents[1] / "docker" / "ips-node" / "suricata"
sys.path.insert(0, str(GATE_DIR))

from flow_gate import correlates, evaluate_and_score  # noqa: E402


class FlowGateTests(unittest.TestCase):
    def setUp(self):
        self.feature_flow = {
            "feature_record_id": "feature-1",
            "src_ip": "172.20.0.1",
            "dst_ip": "172.20.0.3",
            "src_port": 49152,
            "dst_port": 3000,
            "protocol": 6,
            "timestamp": "2026-12-01 10:00:00",
            "flow_duration": 0.5,
            "flow_byts_s": 1000,
            "flow_pkts_s": 4,
            "fwd_pkts_s": 2,
            "bwd_pkts_s": 2,
            "tot_fwd_pkts": 1,
            "tot_bwd_pkts": 1,
            "totlen_fwd_pkts": 200,
            "totlen_bwd_pkts": 300,
            "down_up_ratio": 1,
        }
        self.sensor_flow = {
            "event_type": "flow",
            "flow_id": "sensor-flow-1",
            "src_ip": "172.20.0.3",
            "dest_ip": "172.20.0.1",
            "src_port": 3000,
            "dest_port": 49152,
            "proto": "TCP",
            "flow": {
                "start": "2026-12-01T10:00:00.100000+00:00",
                "end": "2026-12-01T10:00:00.500000+00:00",
            },
        }

    def test_tuple_and_time_correlation_is_direction_independent(self):
        self.assertTrue(correlates(self.feature_flow, self.sensor_flow))

    def test_non_overlapping_flow_is_not_correlated(self):
        self.sensor_flow["flow"]["start"] = "2026-12-01T10:01:00+00:00"
        self.sensor_flow["flow"]["end"] = "2026-12-01T10:01:01+00:00"
        self.assertFalse(correlates(self.feature_flow, self.sensor_flow))

    def test_suricata_compact_timezone_offset_is_correlated(self):
        self.sensor_flow["flow"]["start"] = "2026-12-01T10:00:00.100000+0000"
        self.sensor_flow["flow"]["end"] = "2026-12-01T10:00:00.500000+0000"
        self.assertTrue(correlates(self.feature_flow, self.sensor_flow))

    def test_alert_match_suppresses_scorer(self):
        scorer = Mock()
        alert = {"event_type": "alert", "flow_id": "sensor-flow-1"}
        result = evaluate_and_score(
            self.feature_flow, [self.sensor_flow], [alert], True, scorer
        )
        self.assertEqual(result["outcome"], "ALERT_MATCHED")
        self.assertEqual(result["ml_status"], "SUPPRESSED")
        scorer.assert_not_called()

    def test_incomplete_capture_suppresses_scorer(self):
        scorer = Mock()
        result = evaluate_and_score(self.feature_flow, [self.sensor_flow], [], False, scorer)
        self.assertEqual(result["outcome"], "INSPECTION_INCOMPLETE")
        scorer.assert_not_called()

    def test_no_alert_inspected_flow_calls_scorer(self):
        scorer = Mock(return_value={"binary_prediction": "Normal"})
        result = evaluate_and_score(self.feature_flow, [self.sensor_flow], [], True, scorer)
        self.assertEqual(result["outcome"], "INSPECTED_NO_ALERT")
        self.assertEqual(result["ml_status"], "SCORED_EXPERIMENTAL")
        self.assertEqual(result["feature_compatibility"], "NOT_VERIFIED")
        scorer.assert_called_once_with(self.feature_flow)

    def test_ambiguous_sensor_match_fails_closed(self):
        scorer = Mock()
        second = dict(self.sensor_flow, flow_id="sensor-flow-2")
        result = evaluate_and_score(
            self.feature_flow, [self.sensor_flow, second], [], True, scorer
        )
        self.assertEqual(result["outcome"], "INSPECTION_INCOMPLETE")
        self.assertEqual(result["reason"], "ambiguous_suricata_flow_match")
        scorer.assert_not_called()


if __name__ == "__main__":
    unittest.main()
