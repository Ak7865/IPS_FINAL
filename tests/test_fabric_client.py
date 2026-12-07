import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FABRIC_DIR = ROOT / "docker" / "ips-node" / "fabric"
if str(FABRIC_DIR) not in sys.path:
    sys.path.insert(0, str(FABRIC_DIR))

from fabric_client import (  # noqa: E402
    FabricClient,
    FabricClientError,
    FabricConfig,
    committed_transaction_id,
    decode_query_payload,
    make_ledger_record,
)


class FabricClientTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.root = Path(self.temp_dir.name)
        status_file = self.root / "ips-fabric" / "status.json"
        status_file.parent.mkdir(parents=True)
        status_file.write_text(json.dumps({
            "ready": True,
            "node_id": "node-a",
            "channel_id": "ipsnodechannel",
            "chaincode_name": "ipsledger",
            "fabric_version": "v2.5.16",
            "ledger_height": 3,
        }), encoding="utf-8")
        self.config = FabricConfig("node-a", "NodeA", self.root)
        self.record = make_ledger_record(
            record_id="detection-test-1",
            record_type="DETECTION_EVENT",
            node_id="node-a",
            org_name="NodeA",
            payload={"signature_id": 99000001, "test_id": "test-1"},
            created_at="2026-12-01T12:00:00Z",
            event_id="event-test-1",
            test_id="test-1",
        )

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_commit_parser_requires_one_valid_commit_receipt(self):
        transaction_id = "a" * 64
        self.assertEqual(
            committed_transaction_id(
                f"txid [{transaction_id}] committed with status (VALID)", 0,
            ),
            transaction_id,
        )
        for output, returncode in (
            ("", 0),
            (f"txid [{transaction_id}] committed with status (INVALID)", 0),
            (f"txid [{transaction_id}] committed with status (VALID)", 1),
            ("\n".join([
                f"txid [{transaction_id}] committed with status (VALID)",
                f"txid [{'b' * 64}] committed with status (VALID)",
            ]), 0),
        ):
            with self.subTest(output=output, returncode=returncode):
                with self.assertRaises(FabricClientError):
                    committed_transaction_id(output, returncode)

    def test_query_payload_decodes_fabric_cli_byte_slice(self):
        output = "[123 34 102 111 117 110 100 34 58 102 97 108 115 101 125]"
        self.assertEqual(decode_query_payload(output), {"found": False})

    def test_query_payload_rejects_invalid_byte_slice(self):
        with self.assertRaisesRegex(FabricClientError, "response_invalid"):
            decode_query_payload("[999 1]")

    def test_record_returns_only_chaincode_stored_transaction_id(self):
        transaction_id = "c" * 64
        calls = []

        def runner(command, **kwargs):
            calls.append(command)
            if "invoke" in command:
                return subprocess.CompletedProcess(
                    command, 0,
                    stdout=f"txid [{transaction_id}] committed with status (VALID)",
                    stderr="",
                )
            ctor = json.loads(command[command.index("-c") + 1])
            if ctor["Args"][0] == "GetRecord":
                if len([item for item in calls if "query" in item]) == 1:
                    data = {"found": False}
                else:
                    data = {**self.record, "transaction_id": transaction_id}
                return subprocess.CompletedProcess(command, 0, json.dumps(data), "")
            raise AssertionError(command)

        client = FabricClient(self.config, runner=runner)
        receipt = client.record(self.record)
        self.assertEqual(receipt["status"], "COMMITTED")
        self.assertEqual(receipt["transaction_id"], transaction_id)
        self.assertFalse(receipt["duplicate"])
        invoke = next(command for command in calls if "invoke" in command)
        self.assertIn("--waitForEvent", invoke)

    def test_existing_identical_record_is_idempotent(self):
        transaction_id = "d" * 64
        calls = []

        def runner(command, **kwargs):
            calls.append(command)
            data = {**self.record, "transaction_id": transaction_id}
            return subprocess.CompletedProcess(command, 0, json.dumps(data), "")

        client = FabricClient(self.config, runner=runner)
        receipt = client.record(self.record)
        self.assertTrue(receipt["duplicate"])
        self.assertEqual(receipt["transaction_id"], transaction_id)
        self.assertFalse(any("invoke" in command for command in calls))

    def test_record_fails_closed_when_commit_receipt_is_missing(self):
        calls = []

        def runner(command, **kwargs):
            calls.append(command)
            if "invoke" in command:
                return subprocess.CompletedProcess(command, 0, "proposal accepted", "")
            return subprocess.CompletedProcess(command, 0, '{"found":false}', "")

        client = FabricClient(self.config, runner=runner)
        with self.assertRaisesRegex(FabricClientError, "valid_commit_receipt"):
            client.record(self.record)


if __name__ == "__main__":
    unittest.main()
