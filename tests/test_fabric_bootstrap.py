import subprocess
import sys
import tempfile
import unittest
from contextlib import nullcontext
from pathlib import Path
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
FABRIC_DIR = ROOT / "docker" / "ips-node" / "fabric"
sys.path.insert(0, str(FABRIC_DIR))

import bootstrap  # noqa: E402


class FabricBootstrapTests(unittest.TestCase):
    def test_expected_unapproved_chaincode_response_is_classified(self):
        result = subprocess.CompletedProcess(
            [],
            1,
            "",
            "could not fetch approved chaincode definition (name: ipsledger)",
        )
        self.assertTrue(bootstrap._approved_definition_missing(result))

    def test_unrelated_approval_query_failure_is_not_missing_definition(self):
        result = subprocess.CompletedProcess([], 1, "", "transport: connection refused")
        self.assertFalse(bootstrap._approved_definition_missing(result))

    def test_approved_package_id_reads_fabric_nested_source(self):
        approved = {
            "source": {
                "Type": {
                    "LocalPackage": {"package_id": "ipsledger_1.0:" + "a" * 64}
                }
            }
        }
        self.assertEqual(
            bootstrap._approved_package_id(approved),
            "ipsledger_1.0:" + "a" * 64,
        )

    def test_uncommitted_chaincode_namespace_is_classified_as_missing(self):
        result = subprocess.CompletedProcess([], 1, "", "namespace ipsledger is not defined")
        self.assertTrue(bootstrap._committed_definition_missing(result, "ipsledger"))

    def test_unrelated_committed_query_error_is_not_missing_definition(self):
        result = subprocess.CompletedProcess([], 1, "", "transport: connection refused")
        self.assertFalse(bootstrap._committed_definition_missing(result, "ipsledger"))

    def test_committed_definition_parses_fabric_name_scoped_json(self):
        decoded = {"sequence": 1, "version": "1.0", "approvals": {"NodeAMSP": True}}
        self.assertTrue(bootstrap._committed_definition_matches(decoded, "ipsledger"))

    def test_committed_definition_rejects_wrong_sequence(self):
        decoded = {"sequence": 2, "version": "1.0"}
        with self.assertRaisesRegex(RuntimeError, "definition_conflict"):
            bootstrap._committed_definition_matches(decoded, "ipsledger")

    def test_query_payload_parses_fabric_cli_envelope(self):
        self.assertEqual(
            bootstrap._decode_query_payload('Query Result: {"status":"ready"}'),
            {"status": "ready"},
        )

    def test_query_payload_decodes_fabric_decimal_byte_output(self):
        output = "[123 34 115 116 97 116 117 115 34 58 34 114 101 97 100 121 34 125]"
        self.assertEqual(bootstrap._decode_query_payload(output), {"status": "ready"})

    def test_ledger_height_parses_fabric_json_output(self):
        output = 'Blockchain info: {"height": 2, "currentBlockHash": "abc"}'
        self.assertEqual(bootstrap._ledger_height(output), 2)

    def test_ledger_height_rejects_unknown_or_empty_ledger(self):
        with self.assertRaisesRegex(RuntimeError, "height_invalid"):
            bootstrap._ledger_height("Blockchain info: {\"height\": 0}")
        with self.assertRaisesRegex(RuntimeError, "height_invalid"):
            bootstrap._ledger_height("no ledger details")

    def test_wait_for_tcp_returns_when_service_accepts_connections(self):
        with patch.object(bootstrap.socket, "create_connection", return_value=nullcontext()) as connect:
            bootstrap.wait_for_tcp("127.0.0.1", 7053, "unreachable")
        connect.assert_called_once_with(("127.0.0.1", 7053), timeout=2.0)

    def test_peer_channel_list_parses_fabric_cli_output(self):
        output = subprocess.CompletedProcess(
            [],
            0,
            "Channels peers has joined: \nipsnodechannel\n",
            "",
        )
        with patch.object(bootstrap, "peer", return_value=output):
            self.assertEqual(bootstrap.peer_channels(), {"ipsnodechannel"})

    def test_orderer_transaction_retries_only_no_leader_response(self):
        transient = subprocess.CompletedProcess([], 1, "", "SERVICE_UNAVAILABLE -- no Raft leader")
        success = subprocess.CompletedProcess([], 0, "submitted", "")
        with (
            patch.object(bootstrap, "peer", side_effect=[transient, success]) as peer,
            patch.object(bootstrap.time, "sleep"),
        ):
            self.assertIs(bootstrap.peer_orderer_transaction(["lifecycle", "approve"]), success)
        self.assertEqual(peer.call_count, 2)

    def test_orderer_transaction_does_not_retry_other_errors(self):
        failed = subprocess.CompletedProcess([], 1, "", "permission denied")
        with patch.object(bootstrap, "peer", return_value=failed) as peer:
            with self.assertRaisesRegex(RuntimeError, "permission denied"):
                bootstrap.peer_orderer_transaction(["lifecycle", "approve"])
        peer.assert_called_once()

    def test_empty_orderer_channel_list_accepts_null_channels(self):
        with patch.object(
            bootstrap,
            "run",
            return_value=subprocess.CompletedProcess([], 0, '{"systemChannel": null, "channels": null}', ""),
        ), patch.object(bootstrap, "osnadmin_tls", return_value=[]):
            self.assertEqual(bootstrap.orderer_channels("orderer.nodea.krap.com", {}), set())

    def test_orderer_channel_list_reads_existing_channels(self):
        response = '{"systemChannel": null, "channels": [{"name": "ips-ledger"}]}'
        with patch.object(
            bootstrap,
            "run",
            return_value=subprocess.CompletedProcess([], 0, response, ""),
        ), patch.object(bootstrap, "osnadmin_tls", return_value=[]):
            self.assertEqual(
                bootstrap.orderer_channels("orderer.nodea.krap.com", {}),
                {"ips-ledger"},
            )

    def test_configtx_profile_is_single_org_channel_participation(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            paths = {
                "peer_msp": root / "peer-org" / "msp",
                "orderer_msp": root / "orderer-org" / "msp",
                "orderer_tls": root / "orderer" / "tls",
            }
            text = bootstrap.configtx_text("NodeA", "nodea.krap.com", paths)
        self.assertIn("OrdererType: etcdraft", text)
        self.assertIn("IPSApplicationChannel:", text)
        self.assertIn("Name: NodeAMSP", text)
        self.assertIn("Name: NodeAOrdererMSP", text)
        self.assertIn("V2_5: true", text)
        self.assertNotIn("Consortium:", text)

    def test_core_config_is_copied_and_external_builder_is_verified(self):
        source = ROOT / "teammate" / "krap3-docker" / "krap3" / "blockchain" / "data" / "core.yaml"
        with tempfile.TemporaryDirectory() as temporary:
            data_dir = Path(temporary)
            with (
                patch.object(bootstrap, "DATA_DIR", data_dir),
                patch.object(bootstrap, "CORE_CONFIG_SOURCE", source),
            ):
                bootstrap.ensure_core_config()
            self.assertEqual((data_dir / "core.yaml").read_bytes(), source.read_bytes())

    def test_chaincode_package_is_preserved_and_must_match_connection(self):
        package_id = "ipsledger_1.0:" + "a" * 64
        with tempfile.TemporaryDirectory() as temporary:
            with (
                patch.object(bootstrap, "FABRIC_DIR", Path(temporary)),
                patch.object(bootstrap, "run", return_value=subprocess.CompletedProcess([], 0, package_id, "")),
            ):
                package, calculated = bootstrap.ensure_chaincode_package()
                initial_bytes = package.read_bytes()
                self.assertEqual(calculated, package_id)
                package, _ = bootstrap.ensure_chaincode_package()
                self.assertEqual(package.read_bytes(), initial_bytes)
                package.write_bytes(b"not a chaincode package")
                with self.assertRaisesRegex(RuntimeError, "package_invalid"):
                    bootstrap.ensure_chaincode_package()


if __name__ == "__main__":
    unittest.main()
