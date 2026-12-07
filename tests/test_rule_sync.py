import base64
import hashlib
import hmac
import json
import shutil
import subprocess
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
import sys


SYNC_DIR = Path(__file__).resolve().parents[1] / "docker" / "ips-node" / "suricata"
sys.path.insert(0, str(SYNC_DIR))

from rule_sync import (  # noqa: E402
    PeerSyncError,
    RuleSyncOutbox,
    RuleSyncReceiver,
    TrustedPeer,
    canonical_json,
    load_peer_trust,
    peer_response_auth_headers,
    verify_ed25519,
)


RULE = (
    'alert tcp 192.0.2.10 any -> 198.51.100.20 443 '
    '(msg:"signed lab rule"; flow:to_server; sid:9000011; rev:1;)'
)
NOW = 1_800_000_000
TRANSPORT_KEY = b"transport-test-key-" + (b"k" * 40)


def utc_string(timestamp):
    return datetime.fromtimestamp(timestamp, timezone.utc).isoformat().replace("+00:00", "Z")


@unittest.skipUnless(shutil.which("openssl"), "OpenSSL is required for Ed25519 verification tests")
class RuleSyncTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.key_dir = tempfile.TemporaryDirectory()
        directory = Path(cls.key_dir.name)
        cls.private_key = directory / "private.pem"
        cls.public_key = directory / "public.pem"
        subprocess.run(
            ["openssl", "genpkey", "-algorithm", "Ed25519", "-out", str(cls.private_key)],
            check=True, capture_output=True,
        )
        subprocess.run(
            ["openssl", "pkey", "-in", str(cls.private_key), "-pubout", "-out", str(cls.public_key)],
            check=True, capture_output=True,
        )

    @classmethod
    def tearDownClass(cls):
        cls.key_dir.cleanup()

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.directory = Path(self.temp_dir.name)
        self.db_path = self.directory / "sync.sqlite3"
        self.peer = TrustedPeer(
            peer_id="node-a", org_id="org-node-a", key_id="node-a-key-1",
            public_key_file=self.public_key, transport_key=TRANSPORT_KEY,
        )
        self.validate_calls = []
        self.receiver = self.make_receiver()
        self.nonce_number = 0
        self.clock_now = [NOW]

    def tearDown(self):
        self.temp_dir.cleanup()

    def make_receiver(self, **overrides):
        values = {
            "db_path": self.db_path,
            "node_id": "node-b",
            "peers": {self.peer.peer_id: self.peer},
            "validate_rule": lambda rule: self.validate_calls.append(rule) or True,
            "clock": lambda: NOW,
        }
        values.update(overrides)
        return RuleSyncReceiver(**values)

    def make_outbox(self, transport, *, peers=None):
        target = TrustedPeer(
            peer_id="node-b", org_id="org-node-b", key_id="node-b-key-1",
            public_key_file=self.public_key, transport_key=TRANSPORT_KEY,
            endpoint="http://node-b:8091/peer/v1/rule-updates",
        )
        return RuleSyncOutbox(
            db_path=self.db_path,
            node_id="node-a",
            org_id="org-node-a",
            signing_key_id="node-a-key-1",
            public_key_file=self.public_key,
            peers=peers if peers is not None else {target.peer_id: target},
            transport=transport,
            clock=lambda: self.clock_now[0],
        )

    def make_committed_manifest(self, **kwargs):
        manifest = self.make_manifest(**kwargs)
        manifest["origin_fabric_transaction_id"] = "origin-fabric-tx-test"
        return self.sign(manifest)

    def signed_peer_reply(self, peer, request_headers, payload, *, status=200, valid_auth=True):
        body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        headers = peer_response_auth_headers(
            peer, request_headers["X-Peer-Nonce"], status, body, now=self.clock_now[0]
        )
        if not valid_auth:
            headers["X-Peer-Response-Auth"] = "0" * 64
        return status, headers, body

    def sign(self, manifest):
        unsigned = {key: value for key, value in manifest.items() if key != "signature"}
        with tempfile.TemporaryDirectory() as directory:
            message = Path(directory) / "manifest.bin"
            signature = Path(directory) / "signature.bin"
            message.write_bytes(canonical_json(unsigned))
            subprocess.run(
                ["openssl", "pkeyutl", "-sign", "-inkey", str(self.private_key),
                 "-rawin", "-in", str(message), "-out", str(signature)],
                check=True, capture_output=True,
            )
            manifest["signature"] = base64.b64encode(signature.read_bytes()).decode("ascii")
        return manifest

    def make_manifest(self, *, version=1, update_id=None, update_type="RULE_UPDATE", **overrides):
        created_at = utc_string(NOW - 10)
        manifest = {
            "schema_version": 1,
            "type": update_type,
            "update_id": update_id or f"update-{version}",
            "origin_node_id": "node-a",
            "origin_org_id": "org-node-a",
            "version": version,
            "created_at": created_at,
            "expires_at": utc_string(NOW + 3600),
            "content_sha256": hashlib.sha256(RULE.encode()).hexdigest(),
            "signing_key_id": "node-a-key-1",
            "policy_tags": ["lab-only"],
            "sid": 9000011,
            "rev": 1,
            "rule": RULE,
            "signature": "",
        }
        if update_type == "DETECTION_EVENT":
            event = {"event_id": update_id or f"update-{version}", "category": "SURICATA_ALERT"}
            manifest.pop("sid")
            manifest.pop("rev")
            manifest.pop("rule")
            manifest["event"] = event
            manifest["content_sha256"] = hashlib.sha256(canonical_json(event)).hexdigest()
        manifest.update(overrides)
        return self.sign(manifest)

    def request(self, manifest, *, nonce=None, auth_override=None, body_override=None):
        body = body_override if body_override is not None else canonical_json(manifest)
        self.nonce_number += 1
        nonce = nonce or f"{self.nonce_number:064x}"
        timestamp = str(NOW)
        signed = f"{timestamp}\n{nonce}\n{hashlib.sha256(body).hexdigest()}".encode("ascii")
        auth = hmac.new(TRANSPORT_KEY, signed, hashlib.sha256).hexdigest()
        return self.receiver.receive(
            peer_id="node-a", timestamp=timestamp, nonce=nonce,
            auth=auth_override if auth_override is not None else auth, body=body,
        )

    def test_valid_signed_update_is_queued_and_never_claims_sync(self):
        result = self.request(self.make_manifest())
        self.assertEqual(result["status"], "PENDING_APPROVAL")
        self.assertFalse(result["synced"])
        self.assertEqual(result["local_rule_status"], "NOT_APPLIED")
        self.assertEqual(result["fabric_status"], "NOT_COMMITTED")
        self.assertIsNone(result["fabric_transaction_id"])
        self.assertEqual(self.validate_calls, [RULE])

    def test_invalid_signature_is_rejected_before_rule_validation(self):
        manifest = self.make_manifest()
        manifest["signature"] = base64.b64encode(b"x" * 64).decode("ascii")
        with self.assertRaisesRegex(PeerSyncError, "invalid_manifest_signature"):
            self.request(manifest)
        self.assertEqual(self.validate_calls, [])

    def test_transport_auth_failure_is_rejected(self):
        with self.assertRaisesRegex(PeerSyncError, "peer_transport_auth_failed"):
            self.request(self.make_manifest(), auth_override="0" * 64)

    def test_transport_nonce_replay_is_rejected(self):
        manifest = self.make_manifest()
        nonce = "a" * 64
        self.request(manifest, nonce=nonce)
        with self.assertRaisesRegex(PeerSyncError, "peer_request_replayed"):
            self.request(manifest, nonce=nonce)

    def test_duplicate_manifest_is_idempotent_with_fresh_transport_nonce(self):
        manifest = self.make_manifest()
        first = self.request(manifest)
        self.receiver = self.make_receiver()
        second = self.request(manifest)
        self.assertEqual(first["update_id"], second["update_id"])
        self.assertFalse(first["duplicate"])
        self.assertTrue(second["duplicate"])
        self.assertEqual(second["status"], "PENDING_APPROVAL")

    def test_content_hash_mismatch_rejects_even_when_manifest_is_signed(self):
        manifest = self.make_manifest(content_sha256="0" * 64)
        with self.assertRaisesRegex(PeerSyncError, "content_hash_mismatch"):
            self.request(manifest)
        self.assertEqual(self.validate_calls, [])

    def test_duplicate_json_keys_are_rejected_before_signature_processing(self):
        manifest = self.make_manifest()
        body = canonical_json(manifest).decode("utf-8").replace(
            '"version":1', '"version":1,"version":1', 1
        ).encode("utf-8")
        with self.assertRaisesRegex(PeerSyncError, "invalid_manifest_json"):
            self.request(manifest, body_override=body)
        self.assertEqual(self.validate_calls, [])

    def test_invalid_rule_is_rejected_without_ledger_or_apply_claim(self):
        bad_rule = RULE.replace("sid:9000011", "sid:22")
        manifest = self.make_manifest(
            rule=bad_rule,
            sid=22,
            content_sha256=hashlib.sha256(bad_rule.encode()).hexdigest(),
        )
        with self.assertRaisesRegex(PeerSyncError, "invalid_rule"):
            self.request(manifest)
        self.assertEqual(self.validate_calls, [])

    def test_suricata_validation_failure_fails_closed(self):
        self.receiver = self.make_receiver(validate_rule=lambda _rule: False)
        with self.assertRaisesRegex(PeerSyncError, "suricata_rule_validation_failed"):
            self.request(self.make_manifest())

    def test_replayed_origin_version_with_new_update_id_is_rejected(self):
        self.request(self.make_manifest(version=1, update_id="first"))
        with self.assertRaisesRegex(PeerSyncError, "origin_version_conflict"):
            self.request(self.make_manifest(version=1, update_id="second"))

    def test_gap_is_queued_and_reconnect_promotes_contiguous_updates(self):
        gap = self.request(self.make_manifest(version=2, update_id="second"))
        self.assertEqual(gap["status"], "QUEUED_GAP")
        self.receiver = self.make_receiver()
        first = self.request(self.make_manifest(version=1, update_id="first"))
        self.assertEqual(first["status"], "PENDING_APPROVAL")
        connection = sqlite3_connect(self.db_path)
        try:
            second_status = connection.execute(
                "SELECT status FROM peer_rule_updates WHERE update_id='second'"
            ).fetchone()[0]
            contiguous = connection.execute(
                "SELECT contiguous_version FROM peer_origin_versions WHERE origin_node_id='node-a'"
            ).fetchone()[0]
        finally:
            connection.close()
        self.assertEqual(second_status, "PENDING_APPROVAL")
        self.assertEqual(contiguous, 2)

    def test_expired_manifest_is_rejected(self):
        manifest = self.make_manifest(expires_at=utc_string(NOW - 1))
        with self.assertRaisesRegex(PeerSyncError, "manifest_expired_or_future"):
            self.request(manifest)

    def test_detection_event_is_persisted_pending_ledger(self):
        result = self.request(self.make_manifest(update_type="DETECTION_EVENT"))
        self.assertEqual(result["status"], "PENDING_LEDGER")
        self.assertFalse(result["synced"])
        self.assertEqual(self.validate_calls, [])

    def test_trust_loader_rejects_paths_outside_trust_directory(self):
        trust_dir = self.directory / "trust"
        trust_dir.mkdir()
        trust_file = trust_dir / "trust.json"
        trust_file.write_text(json.dumps({
            "schema_version": 1,
            "peers": [{
                "peer_id": "node-a", "org_id": "org-node-a", "key_id": "node-a-key-1",
                "ed25519_public_key": "../outside.pem", "transport_hmac_key": "secret.key",
            }],
        }), encoding="utf-8")
        with self.assertRaisesRegex(PeerSyncError, "invalid_public_key_file"):
            load_peer_trust(trust_file)

    def test_openssl_verifier_rejects_bad_signature(self):
        self.assertFalse(verify_ed25519(self.public_key, b"message", "not-base64"))

    def test_outbox_requires_committed_receipt_and_matching_manifest_reference(self):
        outbox = self.make_outbox(lambda *_args: self.fail("must not send"))
        manifest = self.make_committed_manifest()
        with self.assertRaisesRegex(PeerSyncError, "origin_fabric_commit_required"):
            outbox.enqueue_committed(manifest, {"status": "PENDING", "transaction_id": "fake"})
        with self.assertRaisesRegex(PeerSyncError, "origin_fabric_receipt_mismatch"):
            outbox.enqueue_committed(
                manifest, {"status": "COMMITTED", "transaction_id": "different-tx"}
            )
        self.assertEqual(outbox.pending_count(), 0)

    def test_outbox_retries_pending_peer_then_reconnects_and_requires_committed_ack(self):
        peer = TrustedPeer(
            peer_id="node-b", org_id="org-node-b", key_id="node-b-key-1",
            public_key_file=self.public_key, transport_key=TRANSPORT_KEY,
            endpoint="http://node-b:8091/peer/v1/rule-updates",
        )
        calls = []

        def transport(target, headers, _body):
            calls.append(headers)
            if len(calls) == 1:
                return self.signed_peer_reply(
                    target,
                    headers,
                    {"node_id": "node-b", "update_id": "update-1", "status": "PENDING_APPROVAL",
                     "synced": False, "local_rule_status": "NOT_APPLIED", "fabric_status": "NOT_COMMITTED",
                     "fabric_transaction_id": None},
                    status=202,
                )
            return self.signed_peer_reply(
                target,
                headers,
                {"node_id": "node-b", "update_id": "update-1", "status": "SYNCED",
                 "synced": True, "local_rule_status": "ACTIVE_VERIFIED", "fabric_status": "COMMITTED",
                 "fabric_transaction_id": "receiver-fabric-tx-test"},
            )

        outbox = self.make_outbox(transport, peers={peer.peer_id: peer})
        manifest = self.make_committed_manifest()
        queued = outbox.enqueue_committed(
            manifest, {"status": "COMMITTED", "transaction_id": "origin-fabric-tx-test"}
        )
        self.assertFalse(queued["synced"])
        first = outbox.dispatch_due(now=NOW)
        self.assertEqual(first["synced"], 0)
        self.assertEqual(outbox.status("update-1")[0]["status"], "PENDING")
        self.clock_now[0] = NOW + 6
        second = outbox.dispatch_due(now=self.clock_now[0])
        self.assertEqual(second["synced"], 1)
        row = outbox.status("update-1")[0]
        self.assertEqual(row["status"], "SYNCED")
        self.assertEqual(row["attempts"], 2)
        self.assertEqual(row["origin_fabric_transaction_id"], "origin-fabric-tx-test")
        self.assertEqual(row["receiver_fabric_transaction_id"], "receiver-fabric-tx-test")
        self.assertNotEqual(calls[0]["X-Peer-Nonce"], calls[1]["X-Peer-Nonce"])
        repeated = outbox.enqueue_committed(
            manifest, {"status": "COMMITTED", "transaction_id": "origin-fabric-tx-test"}
        )
        self.assertEqual(repeated["status"], "SYNCED")
        self.assertTrue(repeated["synced"])

    def test_outbox_reconnect_state_survives_reopen_and_rejects_forged_ack(self):
        def offline(*_args):
            raise OSError("offline")

        outbox = self.make_outbox(offline)
        outbox.enqueue_committed(
            self.make_committed_manifest(),
            {"status": "COMMITTED", "transaction_id": "origin-fabric-tx-test"},
        )
        first = outbox.dispatch_due(now=NOW)
        self.assertEqual(first["attempted"], 1)
        reopened = self.make_outbox(
            lambda peer, headers, _body: self.signed_peer_reply(
                peer,
                headers,
                {"node_id": "node-b", "update_id": "update-1", "status": "SYNCED",
                 "synced": True, "local_rule_status": "ACTIVE_VERIFIED", "fabric_status": "COMMITTED",
                 "fabric_transaction_id": "forged"},
                valid_auth=False,
            )
        )
        self.clock_now[0] = NOW + 6
        result = reopened.dispatch_due(now=self.clock_now[0])
        self.assertEqual(result["synced"], 0)
        self.assertEqual(reopened.status("update-1")[0]["status"], "PENDING")
        self.assertEqual(reopened.status("update-1")[0]["last_error"], "receiver_ack_unverified")

    def test_outbox_does_not_send_expired_manifest(self):
        calls = []
        outbox = self.make_outbox(lambda *args: calls.append(args))
        manifest = self.make_committed_manifest(expires_at=utc_string(NOW + 10))
        outbox.enqueue_committed(
            manifest,
            {"status": "COMMITTED", "transaction_id": "origin-fabric-tx-test"},
        )
        result = outbox.dispatch_due(now=NOW + 11)
        self.assertEqual(result["expired"], 1)
        self.assertEqual(calls, [])
        self.assertEqual(outbox.status("update-1")[0]["status"], "EXPIRED_NEEDS_REISSUE")

    def test_trust_loader_rejects_peer_endpoint_host_mismatch(self):
        trust_dir = self.directory / "endpoint-trust"
        trust_dir.mkdir()
        (trust_dir / "public.pem").write_bytes(self.public_key.read_bytes())
        (trust_dir / "transport.key").write_bytes(TRANSPORT_KEY)
        (trust_dir / "transport.key").chmod(0o600)
        trust_file = trust_dir / "trust.json"
        trust_file.write_text(json.dumps({
            "schema_version": 1,
            "peers": [{
                "peer_id": "node-a", "org_id": "org-node-a", "key_id": "node-a-key-1",
                "endpoint": "http://example.com:8091/peer/v1/rule-updates",
                "ed25519_public_key": "public.pem", "transport_hmac_key": "transport.key",
            }],
        }), encoding="utf-8")
        with self.assertRaisesRegex(PeerSyncError, "peer_endpoint_invalid"):
            load_peer_trust(trust_file)


def sqlite3_connect(path):
    import sqlite3
    return sqlite3.connect(path)


if __name__ == "__main__":
    unittest.main()
