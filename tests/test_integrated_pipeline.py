import gc
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.request import Request, urlopen


ROOT = Path(__file__).resolve().parents[1]
SURICATA_DIR = ROOT / "docker" / "ips-node" / "suricata"
sys.path.insert(0, str(SURICATA_DIR))

import eve_collector  # noqa: E402
from rule_lifecycle import RuleLifecycle, RuleSetState  # noqa: E402
from rule_sync import (  # noqa: E402
    RuleSyncOutbox,
    RuleSyncReceiver,
    TrustedPeer,
    canonical_json,
    sign_ed25519,
)


APPROVAL_TOKEN = "operator-approval-token-" + ("x" * 40)
BASE_RULE = (
    'alert http any any -> any any '
    '(msg:"lab probe"; flow:established,to_server; content:"/phase3-probe"; sid:99000001; rev:1;)'
)
RULE_CANDIDATE = (
    'alert tcp 198.51.100.10 any -> $HOME_NET 8095 '
    '(msg:"IPS Candidate from Alert"; flow:to_server; sid:9000123; rev:1;)'
)


class IntegratedPipelineTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.directory = Path(self.temp_dir.name)
        self.database = self.directory / "collector.sqlite3"
        self.rule_file = self.directory / "phase3-probe.rules"
        self.rule_file.write_text(BASE_RULE + "\n", encoding="utf-8")
        with patch.object(eve_collector, "DB_PATH", self.database):
            eve_collector.initialize_database()
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), eve_collector.CollectorHandler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.victim_server = ThreadingHTTPServer(("127.0.0.1", 0), eve_collector.LabVictimHandler)
        threading.Thread(target=self.victim_server.serve_forever, daemon=True).start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.victim_server.shutdown()
        self.victim_server.server_close()
        gc.collect()
        self.temp_dir.cleanup()

    def _request(self, port, method, path, body=None):
        data = json.dumps(body).encode("utf-8") if body is not None else None
        headers = {"Content-Type": "application/json"} if body is not None else {}
        req = Request(f"http://127.0.0.1:{port}{path}", data=data, headers=headers, method=method)
        try:
            with urlopen(req, timeout=3) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except HTTPError as exc:
            return exc.code, json.loads(exc.read().decode("utf-8"))

    def test_captured_flows_ingest_accepts_loopback_without_session_cookie(self):
        flow_payload = {
            "src_ip": "172.20.0.10",
            "dst_ip": "172.20.0.20",
            "src_port": 51234,
            "dst_port": 8095,
            "protocol": 6,
            "timestamp": "2026-12-01 12:00:00",
            "flow_duration": 0.5,
            "tot_fwd_pkts": 2,
            "tot_bwd_pkts": 2,
            "totlen_fwd_pkts": 100,
            "totlen_bwd_pkts": 200,
            "flow_byts_s": 600.0,
            "flow_pkts_s": 8.0,
            "fwd_pkts_s": 4.0,
            "bwd_pkts_s": 4.0,
            "down_up_ratio": 1,
        }
        with (
            patch.object(eve_collector, "DB_PATH", self.database),
            patch.object(eve_collector, "NODE_ID", "node-a"),
            patch.object(eve_collector.CollectorHandler, "_has_authenticated_session", return_value=False),
        ):
            status, payload = self._request(self.server.server_port, "POST", "/api/v1/captured-flows", flow_payload)
        self.assertEqual(status, 202)
        self.assertEqual(payload["status"], "queued_for_suricata_correlation")
        self.assertEqual(payload["node_id"], "node-a")

    def test_dynamic_role_persists_and_controls_lab_victim_endpoint(self):
        with (
            patch.object(eve_collector, "DB_PATH", self.database),
            patch.object(eve_collector, "NODE_ID", "node-a"),
            patch.object(eve_collector.CollectorHandler, "_has_authenticated_session", return_value=True),
        ):
            status, body = self._request(self.server.server_port, "POST", "/api/v1/role", {"role": "victim"})
            self.assertEqual(status, 200)
            self.assertEqual(body["role"], "victim")

            v_status, v_body = self._request(self.victim_server.server_port, "GET", "/api/Challenges")
            self.assertEqual(v_status, 200)
            self.assertEqual(v_body["role"], "victim")

            status, body = self._request(self.server.server_port, "POST", "/api/v1/role", {"role": "observer"})
            self.assertEqual(status, 200)
            self.assertEqual(body["role"], "observer")

            v_status, v_body = self._request(self.victim_server.server_port, "GET", "/api/Challenges")
            self.assertEqual(v_status, 503)
            self.assertEqual(v_body["status"], "observer_mode_target_disabled")

    def test_candidate_rule_proposal_validates_evidence_and_rejects_loopback(self):
        with sqlite3.connect(self.database) as conn:
            conn.execute(
                "INSERT INTO suricata_alerts (alert_record_id, node_id, signature_id, signature, source_ip, destination_port, protocol, raw_json) "
                "VALUES (?, 'node-a', 99000010, 'SQLi probe', '198.51.100.25', 8095, 'TCP', '{}')",
                ("alert-ext-1",),
            )
            conn.execute(
                "INSERT INTO suricata_alerts (alert_record_id, node_id, signature_id, signature, source_ip, destination_port, protocol, raw_json) "
                "VALUES (?, 'node-a', 99000010, 'Loopback', '127.0.0.1', 8095, 'TCP', '{}')",
                ("alert-lo-1",),
            )
            conn.commit()
        conn.close()
        state = RuleSetState(loaded=1, failed=0)
        manager = RuleLifecycle(
            rule_file=self.rule_file,
            enabled=True,
            approval_token=APPROVAL_TOKEN,
            approval_identity="operator-1",
            validate_ruleset=lambda _p: True,
            reload_rules=lambda: True,
            active_state=lambda: state,
        )
        with (
            patch.object(eve_collector, "DB_PATH", self.database),
            patch.object(eve_collector, "NODE_ID", "node-a"),
            patch.object(eve_collector, "RULE_MANAGER", manager),
            patch.object(eve_collector.CollectorHandler, "_has_authenticated_session", return_value=True),
        ):
            status, proposed = self._request(self.server.server_port, "POST", "/api/v1/rules/propose", {
                "evidence_type": "SURICATA_ALERT",
                "evidence_id": "alert-ext-1",
            })
            self.assertEqual(status, 200)
            self.assertEqual(proposed["status"], "PROPOSED")
            self.assertIn("198.51.100.25", proposed["rule"])

            status, rejected = self._request(self.server.server_port, "POST", "/api/v1/rules/propose", {
                "evidence_type": "SURICATA_ALERT",
                "evidence_id": "alert-lo-1",
            })
            self.assertEqual(status, 400)
            self.assertEqual(rejected["error"], "candidate_target_ip_too_broad_or_loopback")

    @unittest.skipUnless(shutil.which("openssl"), "OpenSSL required for Ed25519 signing test")
    def test_outbox_to_receiver_apply_and_fabric_commit_ack_roundtrip(self):
        priv = self.directory / "node-a.key"
        pub = self.directory / "node-a.pub"
        subprocess.run(["openssl", "genpkey", "-algorithm", "Ed25519", "-out", str(priv)], check=True, capture_output=True)
        subprocess.run(["openssl", "pkey", "-in", str(priv), "-pubout", "-out", str(pub)], check=True, capture_output=True)

        hmac_key = b"k" * 48
        peer_a = TrustedPeer("node-a", "org-node-a", "key-a", pub, hmac_key, "http://node-a:8091/peer/v1/rule-updates")
        peer_b = TrustedPeer("node-b", "org-node-b", "key-b", pub, hmac_key, "http://node-b:8091/peer/v1/rule-updates")

        receiver_db = self.directory / "receiver.sqlite3"
        receiver = RuleSyncReceiver(
            db_path=receiver_db,
            node_id="node-b",
            peers={"node-a": peer_a},
            validate_rule=lambda _r: True,
            apply_and_commit=lambda _m: {
                "local_rule_status": "ACTIVE_VERIFIED",
                "fabric_status": "COMMITTED",
                "fabric_transaction_id": "b" * 64,
            },
        )
        outbox_db = self.directory / "outbox.sqlite3"

        def transport(peer, headers, body):
            res = receiver.receive(
                peer_id=headers["X-Peer-Id"],
                timestamp=headers["X-Peer-Timestamp"],
                nonce=headers["X-Peer-Nonce"],
                auth=headers["X-Peer-Auth"],
                body=body,
            )
            status = 200 if res.get("synced") else 202
            resp_bytes = json.dumps(res, separators=(",", ":")).encode("utf-8")
            from rule_sync import peer_response_auth_headers
            resp_headers = peer_response_auth_headers(peer_a, headers["X-Peer-Nonce"], status, resp_bytes)
            return status, resp_headers, resp_bytes

        outbox = RuleSyncOutbox(
            db_path=outbox_db,
            node_id="node-a",
            org_id="org-node-a",
            signing_key_id="key-a",
            public_key_file=pub,
            peers={"node-b": peer_b},
            transport=transport,
        )
        import datetime
        now_dt = datetime.datetime.now(datetime.timezone.utc)
        manifest = {
            "schema_version": 1,
            "type": "RULE_UPDATE",
            "update_id": "node-a-rule-1",
            "origin_node_id": "node-a",
            "origin_org_id": "org-node-a",
            "version": 1,
            "created_at": now_dt.isoformat(timespec="seconds").replace("+00:00", "Z"),
            "expires_at": (now_dt + datetime.timedelta(hours=1)).isoformat(timespec="seconds").replace("+00:00", "Z"),
            "content_sha256": __import__("hashlib").sha256(RULE_CANDIDATE.encode("utf-8")).hexdigest(),
            "signing_key_id": "key-a",
            "policy_tags": ["suricata", "alert-only"],
            "sid": 9000123,
            "rev": 1,
            "rule": RULE_CANDIDATE,
            "origin_fabric_transaction_id": "a" * 64,
        }
        manifest["signature"] = sign_ed25519(priv, canonical_json(manifest))
        outbox.enqueue_committed(manifest, {"status": "COMMITTED", "transaction_id": "a" * 64})
        dispatch = outbox.dispatch_due()
        self.assertEqual(dispatch["synced"], 1)
        self.assertEqual(outbox.pending_count(), 0)
        statuses = outbox.status("node-a-rule-1")
        self.assertEqual(statuses[0]["status"], "SYNCED")
        self.assertEqual(statuses[0]["receiver_fabric_transaction_id"], "b" * 64)


if __name__ == "__main__":
    unittest.main()
