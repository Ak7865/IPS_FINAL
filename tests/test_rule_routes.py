import json
import gc
import os
import sys
import tempfile
import threading
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
SURICATA_DIR = ROOT / "docker" / "ips-node" / "suricata"
sys.path.insert(0, str(SURICATA_DIR))

import eve_collector  # noqa: E402
from rule_lifecycle import RuleLifecycle, RuleSetState  # noqa: E402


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


class RuleRouteTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.directory = Path(self.temp_dir.name)
        self.rule_file = self.directory / "local.rules"
        self.database = self.directory / "suricata.sqlite3"
        self.rule_file.write_text(BASE_RULE + "\n", encoding="utf-8")
        with patch.object(eve_collector, "DB_PATH", self.database):
            eve_collector.initialize_database()
        self.state = RuleSetState(loaded=1, failed=0)
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), eve_collector.CollectorHandler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)
        gc.collect()
        self.temp_dir.cleanup()

    def make_manager(self):
        def reload_rules():
            rule_lines = [
                line for line in self.rule_file.read_text(encoding="utf-8").splitlines()
                if line.strip() and not line.lstrip().startswith("#")
            ]
            self.state = RuleSetState(loaded=len(rule_lines), failed=0)
            return True

        return RuleLifecycle(
            rule_file=self.rule_file,
            enabled=True,
            approval_token=APPROVAL_TOKEN,
            approval_identity="operator-1",
            validate_ruleset=lambda _path: True,
            reload_rules=reload_rules,
            active_state=lambda: self.state,
        )

    def post(self, path, body, token=APPROVAL_TOKEN):
        request = Request(
            f"http://127.0.0.1:{self.server.server_port}{path}",
            data=json.dumps(body).encode("utf-8"),
            headers={"Content-Type": "application/json", "X-Rule-Approval": token},
            method="POST",
        )
        try:
            response = urlopen(request, timeout=3)
        except HTTPError as exc:
            return exc.code, json.loads(exc.read().decode("utf-8"))
        with response:
            return response.status, json.loads(response.read().decode("utf-8"))

    def get(self, path):
        request = Request(f"http://127.0.0.1:{self.server.server_port}{path}", method="GET")
        try:
            response = urlopen(request, timeout=3)
        except HTTPError as exc:
            return exc.code, json.loads(exc.read().decode("utf-8"))
        with response:
            return response.status, json.loads(response.read().decode("utf-8"))

    def test_collector_reads_require_an_authenticated_session(self):
        with patch.object(eve_collector.CollectorHandler, "_has_authenticated_session", return_value=False):
            status, response = self.get("/api/v1/alerts")
        self.assertEqual(status, 401)
        self.assertEqual(response["error"], "authentication_required")

    def test_apply_and_rollback_routes_return_verified_states(self):
        manager = self.make_manager()
        with (
            patch.object(eve_collector, "RULE_MANAGER", manager),
            patch.object(eve_collector, "DB_PATH", self.database),
            patch.object(eve_collector, "FABRIC_CLIENT", type("ReadyFabric", (), {"status": lambda self: {"ready": True}})()),
            patch.object(eve_collector, "NODE_ID", "route-node"),
            patch.dict(os.environ, {"ORG_NAME": "RouteOrg"}),
            patch.object(eve_collector, "capture_is_ready", return_value=True),
            patch.object(eve_collector.CollectorHandler, "_has_authenticated_session", return_value=True),
        ):
            status, applied = self.post("/api/v1/rules/apply", {
                "rule": CANDIDATE,
                "approved_by": "operator-1",
                "approval_ref": "change-123",
            })
            self.assertEqual(status, 200)
            self.assertEqual(applied["status"], "ACTIVE_VERIFIED")
            self.assertEqual(applied["node_id"], "route-node")
            self.assertEqual(applied["fabric_record"]["status"], "PENDING")

            status, rolled_back = self.post("/api/v1/rules/rollback", {
                "update_id": applied["update_id"],
                "approved_by": "operator-1",
                "approval_ref": "rollback-456",
            })
        self.assertEqual(status, 200)
        self.assertEqual(rolled_back["status"], "ROLLED_BACK")
        self.assertEqual(rolled_back["fabric_record"]["status"], "PENDING")
        self.assertTrue(rolled_back["verified"])
        self.assertEqual(self.rule_file.read_text(encoding="utf-8"), BASE_RULE + "\n")

    def test_rollback_route_is_disabled_when_manager_is_absent(self):
        with (
            patch.object(eve_collector, "RULE_MANAGER", None),
            patch.object(eve_collector, "capture_is_ready", return_value=True),
            patch.object(eve_collector.CollectorHandler, "_has_authenticated_session", return_value=True),
        ):
            status, response = self.post("/api/v1/rules/rollback", {
                "update_id": "a" * 64,
                "approved_by": "operator-1",
                "approval_ref": "rollback-456",
            })
        self.assertEqual(status, 503)
        self.assertEqual(response["error"], "rule_lifecycle_disabled")

    def test_alerts_route_labels_suricata_and_ml_detection_sources(self):
        import sqlite3
        import time as time_mod

        with (
            patch.object(eve_collector, "DB_PATH", self.database),
            patch.object(eve_collector, "NODE_ID", "route-node"),
            patch.object(eve_collector.CollectorHandler, "_has_authenticated_session", return_value=True),
        ):
            with sqlite3.connect(self.database) as connection:
                connection.execute(
                    """
                    INSERT INTO suricata_alerts (
                        alert_record_id, node_id, test_id, timestamp, flow_id,
                        signature_id, signature, category, severity, action,
                        source_ip, source_port, destination_ip, destination_port,
                        protocol, interface, raw_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        "s-alert-1", "route-node", None, "2026-12-02T14:00:01Z", "flow-s-1",
                        99000010, "IPS Lab SQLi probe", "Web Application Attack", 1, "allowed",
                        "127.0.0.1", 50001, "172.18.0.5", 8095, "TCP", "eth0",
                        json.dumps({"event_type": "alert", "flow_id": "flow-s-1"}),
                    ),
                )
                connection.execute(
                    """
                    INSERT INTO observed_flow_decisions (
                        feature_record_id, node_id, test_id, received_at, status,
                        outcome, ml_status, suricata_flow_id, raw_flow_json, decision_json, processed_at
                    ) VALUES (?, ?, ?, ?, 'PROCESSED', 'INSPECTED_NO_ALERT', 'SCORED_EXPERIMENTAL', ?, ?, ?, ?)
                    """,
                    (
                        "ml-flow-attack", "route-node", None, time_mod.time(), "flow-ml-1",
                        json.dumps({
                            "src_ip": "172.18.0.1", "src_port": 50002,
                            "dst_ip": "172.18.0.5", "dst_port": 8095,
                            "protocol": "TCP", "timestamp": "2026-12-02T14:00:02Z",
                        }),
                        json.dumps({
                            "outcome": "INSPECTED_NO_ALERT",
                            "ml_status": "SCORED_EXPERIMENTAL",
                            "prediction": {"scores": {
                                "binary_prediction": "Attack",
                                "ensemble_probability": 0.875,
                                "random_forest_prediction": "DDoS",
                            }},
                        }),
                        time_mod.time(),
                    ),
                )
                connection.execute(
                    """
                    INSERT INTO observed_flow_decisions (
                        feature_record_id, node_id, test_id, received_at, status,
                        outcome, ml_status, suricata_flow_id, raw_flow_json, decision_json, processed_at
                    ) VALUES (?, ?, ?, ?, 'PROCESSED', 'INSPECTED_NO_ALERT', 'SCORED_EXPERIMENTAL', ?, ?, ?, ?)
                    """,
                    (
                        "ml-flow-normal", "route-node", None, time_mod.time(), "flow-ml-2",
                        json.dumps({
                            "src_ip": "172.18.0.1", "src_port": 50003,
                            "dst_ip": "172.18.0.5", "dst_port": 8095,
                            "protocol": "TCP", "timestamp": "2026-12-02T14:00:03Z",
                        }),
                        json.dumps({
                            "outcome": "INSPECTED_NO_ALERT",
                            "ml_status": "SCORED_EXPERIMENTAL",
                            "prediction": {"scores": {
                                "binary_prediction": "Normal",
                                "ensemble_probability": 0.12,
                                "random_forest_prediction": "Normal",
                            }},
                        }),
                        time_mod.time(),
                    ),
                )
                connection.commit()

            status, response = self.get("/api/v1/alerts?limit=20")

        self.assertEqual(status, 200, response)
        by_id = {item["alert_record_id"]: item for item in response["alerts"]}
        self.assertIn("s-alert-1", by_id)
        self.assertIn("ml-flow-attack", by_id)
        self.assertNotIn("ml-flow-normal", by_id)
        self.assertEqual(by_id["s-alert-1"]["detection_source"], "SURICATA")
        self.assertEqual(by_id["s-alert-1"]["detected_by"], "Suricata")
        self.assertEqual(by_id["ml-flow-attack"]["detection_source"], "ML_MODEL")
        self.assertEqual(by_id["ml-flow-attack"]["detected_by"], "ML")
        self.assertEqual(by_id["ml-flow-attack"]["evidence_type"], "ML_DETECTION")

        # Verify ML alert using CICFlowMeter space-separated timestamp still sorts newest-first over Suricata T timestamp.
        with (
            patch.object(eve_collector, "DB_PATH", self.database),
            patch.object(eve_collector, "NODE_ID", "route-node"),
            patch.object(eve_collector.CollectorHandler, "_has_authenticated_session", return_value=True),
        ):
            with sqlite3.connect(self.database) as connection:
                connection.execute(
                    """
                    INSERT INTO observed_flow_decisions (
                        feature_record_id, node_id, test_id, received_at, status,
                        outcome, ml_status, suricata_flow_id, raw_flow_json, decision_json, processed_at
                    ) VALUES (?, ?, ?, ?, 'PROCESSED', 'INSPECTED_NO_ALERT', 'SCORED_EXPERIMENTAL', ?, ?, ?, ?)
                    """,
                    (
                        "ml-flow-newest", "route-node", None, time_mod.time() + 10, "flow-ml-newest",
                        json.dumps({
                            "src_ip": "172.18.0.1", "src_port": 50004,
                            "dst_ip": "172.18.0.5", "dst_port": 8095,
                            "protocol": "TCP", "timestamp": "2026-12-02 15:47:58",
                        }),
                        json.dumps({
                            "outcome": "INSPECTED_NO_ALERT",
                            "ml_status": "SCORED_EXPERIMENTAL",
                            "prediction": {"scores": {
                                "binary_prediction": "Attack",
                                "ensemble_probability": 0.91,
                                "random_forest_prediction": "Botnet",
                            }},
                        }),
                        time_mod.time() + 10,
                    ),
                )
                connection.commit()
            top_status, top_resp = self.get("/api/v1/alerts?limit=1")
        self.assertEqual(top_status, 200)
        self.assertEqual(top_resp["alerts"][0]["alert_record_id"], "ml-flow-newest")
        self.assertEqual(top_resp["alerts"][0]["timestamp"], "2026-12-02T15:47:58Z")


if __name__ == "__main__":
    unittest.main()
