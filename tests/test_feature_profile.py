import sys
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
CFM_SOURCE = ROOT / "cicflowmeter-python" / "src"
sys.path.insert(0, str(CFM_SOURCE))

from cicflowmeter.features.context import PacketDirection  # noqa: E402
from cicflowmeter.flow import Flow  # noqa: E402
from integration.windows_ml_service.feature_adapter import (  # noqa: E402
    FEATURE_COLUMNS,
    build_model_features,
)
from scapy.layers.inet import IP, TCP  # noqa: E402
from scapy.packet import Raw  # noqa: E402


class FeatureProfileTests(unittest.TestCase):
    def test_cicflowmeter_exposes_directional_transport_payload_totals(self):
        forward = IP(src="192.0.2.10", dst="198.51.100.20") / TCP(
            sport=49152, dport=3000, flags="PA"
        ) / Raw(load=b"12345")
        reverse = IP(src="198.51.100.20", dst="192.0.2.10") / TCP(
            sport=3000, dport=49152, flags="PA"
        ) / Raw(load=b"abc")
        forward.time = 10.0
        reverse.time = 11.0

        flow = Flow(forward, PacketDirection.FORWARD)
        flow.add_packet(reverse, PacketDirection.REVERSE)
        measured = flow.get_data()

        self.assertEqual(measured["totlen_fwd_payload_bytes"], 5)
        self.assertEqual(measured["totlen_bwd_payload_bytes"], 3)

    def test_model_features_match_training_units_and_integer_ratio(self):
        features = build_model_features({
            "dst_port": 3000,
            "flow_duration": 2.0,
            "tot_fwd_pkts": 3,
            "tot_bwd_pkts": 2,
            "totlen_fwd_payload_bytes": 15,
            "totlen_bwd_payload_bytes": 5,
        })

        self.assertEqual(tuple(features), FEATURE_COLUMNS)
        self.assertEqual(features["Destination Port"], 3000)
        self.assertEqual(features["Flow Duration"], 2_000_000)
        self.assertEqual(features["Total Length of Fwd Packets"], 15)
        self.assertEqual(features["Total Length of Bwd Packets"], 5)
        self.assertEqual(features["Flow Bytes/s"], 10)
        self.assertEqual(features["Flow Packets/s"], 2.5)
        self.assertEqual(features["Down/Up Ratio"], 0)

    def test_integer_down_up_ratio_truncates_like_training_output(self):
        features = build_model_features({
            "dst_port": 80,
            "flow_duration": 1.0,
            "tot_fwd_pkts": 2,
            "tot_bwd_pkts": 5,
            "totlen_fwd_payload_bytes": 10,
            "totlen_bwd_payload_bytes": 20,
        })

        self.assertEqual(features["Down/Up Ratio"], 2)

    def test_zero_duration_fails_closed(self):
        with self.assertRaisesRegex(ValueError, "nonpositive_flow_duration"):
            build_model_features({
                "dst_port": 80,
                "flow_duration": 0,
                "tot_fwd_pkts": 1,
                "tot_bwd_pkts": 1,
                "totlen_fwd_payload_bytes": 1,
                "totlen_bwd_payload_bytes": 1,
            })


if __name__ == "__main__":
    unittest.main()
