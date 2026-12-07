"""Fail-closed client for this IPS node's private Hyperledger Fabric ledger."""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Callable


_COMMIT_LINE = re.compile(
    r"\btxid\s+\[([0-9a-f]{64})\]\s+committed with status \(VALID\)",
    re.IGNORECASE,
)
_TX_ID = re.compile(r"^[0-9a-f]{64}$", re.IGNORECASE)
_NODE_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$")
_RECORD_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
_MAX_RECORD_BYTES = 256 * 1024


class FabricClientError(RuntimeError):
    """The local Fabric node is unavailable or did not confirm a valid commit."""


def canonical_json(value: object) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
    ).encode("utf-8")


def committed_transaction_id(output: str, returncode: int) -> str:
    if returncode != 0:
        raise FabricClientError("fabric_submission_failed")
    matches = {match.group(1).lower() for match in _COMMIT_LINE.finditer(output)}
    if len(matches) != 1:
        raise FabricClientError("fabric_valid_commit_receipt_missing")
    return matches.pop()


def decode_query_payload(output: str) -> object:
    payload = output.strip()
    try:
        return json.loads(payload)
    except json.JSONDecodeError as json_error:
        if payload.startswith("[") and payload.endswith("]"):
            values = payload[1:-1].split()
            if values and all(re.fullmatch(r"[0-9]+", value) for value in values):
                octets = [int(value) for value in values]
                if all(0 <= value <= 255 for value in octets):
                    try:
                        return json.loads(bytes(octets).decode("utf-8"))
                    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                        raise FabricClientError("fabric_ledger_response_invalid") from exc
        raise FabricClientError("fabric_ledger_response_invalid") from json_error


@dataclass(frozen=True)
class FabricConfig:
    node_id: str
    org_name: str
    data_dir: Path
    channel_id: str = "ipsnodechannel"
    chaincode_name: str = "ipsledger"
    timeout_seconds: int = 45

    @classmethod
    def from_env(cls) -> "FabricConfig":
        node_id = os.environ.get("NODE_ID", "").strip()
        org_name = os.environ.get("ORG_NAME", "").strip()
        if not _NODE_ID.fullmatch(node_id) or not _NODE_ID.fullmatch(org_name):
            raise FabricClientError("fabric_node_identity_invalid")
        data_dir = Path(os.environ.get("IPS_FABRIC_DATA_DIR", "/app/blockchain/data"))
        channel_id = os.environ.get("IPS_FABRIC_CHANNEL", "ipsnodechannel").strip()
        chaincode_name = os.environ.get("IPS_FABRIC_CHAINCODE", "ipsledger").strip()
        if not re.fullmatch(r"[a-z][a-z0-9.-]{0,249}", channel_id):
            raise FabricClientError("fabric_channel_id_invalid")
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", chaincode_name):
            raise FabricClientError("fabric_chaincode_name_invalid")
        return cls(node_id, org_name, data_dir, channel_id, chaincode_name)

    @property
    def domain(self) -> str:
        return f"{self.org_name.lower()}.krap.com"

    @property
    def peer_name(self) -> str:
        return f"peer0.{self.domain}"

    @property
    def orderer_name(self) -> str:
        return f"orderer.{self.domain}"

    @property
    def peer_tls_dir(self) -> Path:
        return self.data_dir / "organizations" / "peerOrganizations" / self.domain / "peers" / self.peer_name / "tls"

    @property
    def orderer_tls_dir(self) -> Path:
        return self.data_dir / "organizations" / "ordererOrganizations" / self.domain / "orderers" / self.orderer_name / "tls"

    @property
    def admin_msp_dir(self) -> Path:
        return self.data_dir / "organizations" / "peerOrganizations" / self.domain / "users" / f"Admin@{self.domain}" / "msp"

    @property
    def status_file(self) -> Path:
        return self.data_dir / "ips-fabric" / "status.json"


class FabricClient:
    def __init__(
        self,
        config: FabricConfig,
        *,
        runner: Callable[..., subprocess.CompletedProcess[str]] | None = None,
    ) -> None:
        self.config = config
        self.runner = runner or subprocess.run

    def status(self) -> dict:
        try:
            status = json.loads(self.config.status_file.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            return {"enabled": True, "ready": False, "error": "fabric_bootstrap_incomplete"}
        if not isinstance(status, dict):
            return {"enabled": True, "ready": False, "error": "fabric_status_invalid"}
        valid = (
            status.get("ready") is True
            and status.get("node_id") == self.config.node_id
            and status.get("channel_id") == self.config.channel_id
            and status.get("chaincode_name") == self.config.chaincode_name
        )
        return {
            "enabled": True,
            "ready": valid,
            "node_id": self.config.node_id,
            "channel_id": self.config.channel_id,
            "chaincode_name": self.config.chaincode_name,
            "fabric_version": status.get("fabric_version"),
            "ledger_height": status.get("ledger_height"),
        }

    def record(self, record: dict) -> dict:
        self._validate_record(record)
        if not self.status().get("ready"):
            raise FabricClientError("fabric_not_ready")

        existing = self._get_record(record["record_id"])
        if existing is not None:
            self._check_same_record(existing, record)
            return self._receipt(existing, duplicate=True)

        ctor = json.dumps(
            {"Args": ["Record", canonical_json(record).decode("utf-8")]},
            separators=(",", ":"), ensure_ascii=False,
        )
        cfg = self.config
        orderer_ca = cfg.orderer_tls_dir / "ca.crt"
        peer_ca = cfg.peer_tls_dir / "ca.crt"
        command = [
            "peer", "chaincode", "invoke",
            "-o", f"{cfg.orderer_name}:7050",
            "--ordererTLSHostnameOverride", cfg.orderer_name,
            "--tls", "--cafile", str(orderer_ca),
            "-C", cfg.channel_id,
            "-n", cfg.chaincode_name,
            "--peerAddresses", f"{cfg.peer_name}:7051",
            "--tlsRootCertFiles", str(peer_ca),
            "--waitForEvent",
            "--waitForEventTimeout", "30s",
            "-c", ctor,
        ]
        result = self._run(command)
        transaction_id = committed_transaction_id(
            result.stdout + "\n" + result.stderr, result.returncode,
        )

        stored = self._get_record(record["record_id"])
        if stored is None:
            raise FabricClientError("fabric_committed_record_not_readable")
        self._check_same_record(stored, record)
        stored_id = stored.get("transaction_id")
        if not isinstance(stored_id, str) or not _TX_ID.fullmatch(stored_id):
            raise FabricClientError("fabric_ledger_transaction_id_invalid")
        if stored_id.lower() != transaction_id:
            # A concurrent identical invocation can commit after the initial query.
            # In that case the chaincode returns the prior, ledger-stored receipt.
            return self._receipt(stored, duplicate=True, submitting_transaction_id=transaction_id)
        return self._receipt(stored, duplicate=False)

    def get_record(self, record_id: str) -> dict | None:
        if not isinstance(record_id, str) or not _RECORD_ID.fullmatch(record_id):
            raise FabricClientError("fabric_record_id_invalid")
        if not self.status().get("ready"):
            raise FabricClientError("fabric_not_ready")
        return self._get_record(record_id)

    def _get_record(self, record_id: str) -> dict | None:
        ctor = json.dumps(
            {"Args": ["GetRecord", record_id]}, separators=(",", ":"),
        )
        result = self._run([
            "peer", "chaincode", "query",
            "-C", self.config.channel_id,
            "-n", self.config.chaincode_name,
            "-c", ctor,
            "--raw",
        ])
        if result.returncode != 0:
            raise FabricClientError("fabric_ledger_query_failed")
        value = decode_query_payload(result.stdout)
        if value == {"found": False}:
            return None
        if not isinstance(value, dict) or value.get("record_id") != record_id:
            raise FabricClientError("fabric_ledger_record_invalid")
        return value

    def _run(self, command: list[str]) -> subprocess.CompletedProcess[str]:
        env = os.environ.copy()
        cfg = self.config
        env.update({
            "FABRIC_CFG_PATH": str(cfg.data_dir),
            "CORE_PEER_LOCALMSPID": f"{cfg.org_name}MSP",
            "CORE_PEER_MSPCONFIGPATH": str(cfg.admin_msp_dir),
            "CORE_PEER_ADDRESS": f"{cfg.peer_name}:7051",
            "CORE_PEER_TLS_ENABLED": "true",
            "CORE_PEER_TLS_ROOTCERT_FILE": str(cfg.peer_tls_dir / "ca.crt"),
            "ORDERER_GENERAL_TLS_ROOTCAS": f"[{cfg.orderer_tls_dir / 'ca.crt'}]",
        })
        try:
            result = self.runner(
                command,
                capture_output=True,
                text=True,
                timeout=cfg.timeout_seconds,
                check=False,
                env=env,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise FabricClientError("fabric_command_unavailable_or_timed_out") from exc
        return result

    @staticmethod
    def _validate_record(record: dict) -> None:
        if not isinstance(record, dict) or not _RECORD_ID.fullmatch(str(record.get("record_id", ""))):
            raise FabricClientError("fabric_record_id_invalid")
        if record.get("transaction_id", "") not in (None, ""):
            raise FabricClientError("fabric_transaction_id_must_be_chaincode_assigned")
        payload = record.get("payload")
        if not isinstance(payload, dict):
            raise FabricClientError("fabric_payload_object_required")
        payload_bytes = canonical_json(payload)
        if len(payload_bytes) > _MAX_RECORD_BYTES:
            raise FabricClientError("fabric_payload_too_large")
        expected_hash = hashlib.sha256(payload_bytes).hexdigest()
        if record.get("payload_sha256") != expected_hash:
            raise FabricClientError("fabric_payload_hash_mismatch")

    @staticmethod
    def _check_same_record(stored: dict, requested: dict) -> None:
        optional_defaults = {
            "event_id": "", "update_id": "", "test_id": "", "attack_category": "",
            "sid": 0, "revision": 0, "rule_hash": "", "origin_node_id": "", "version": 0,
        }
        for key, value in requested.items():
            if key == "transaction_id":
                continue
            default = optional_defaults.get(key, object())
            if stored.get(key, default) != value:
                raise FabricClientError("fabric_record_id_conflict")

    def _receipt(self, record: dict, *, duplicate: bool, submitting_transaction_id: str | None = None) -> dict:
        transaction_id = record.get("transaction_id")
        if not isinstance(transaction_id, str) or not _TX_ID.fullmatch(transaction_id):
            raise FabricClientError("fabric_ledger_transaction_id_invalid")
        return {
            "status": "COMMITTED",
            "transaction_id": transaction_id.lower(),
            "record_id": record["record_id"],
            "node_id": self.config.node_id,
            "channel_id": self.config.channel_id,
            "chaincode_name": self.config.chaincode_name,
            "duplicate": duplicate,
            **({"submitting_transaction_id": submitting_transaction_id} if submitting_transaction_id else {}),
        }


def make_ledger_record(
    *,
    record_id: str,
    record_type: str,
    node_id: str,
    org_name: str,
    payload: dict,
    created_at: str,
    event_id: str = "",
    update_id: str = "",
    test_id: str = "",
    attack_category: str = "",
    sid: int = 0,
    revision: int = 0,
    rule_hash: str = "",
    origin_node_id: str = "",
    version: int = 0,
) -> dict:
    payload_hash = hashlib.sha256(canonical_json(payload)).hexdigest()
    return {
        "record_id": record_id,
        "record_type": record_type,
        "node_id": node_id,
        "msp_id": f"{org_name}MSP",
        "event_id": event_id,
        "update_id": update_id,
        "test_id": test_id,
        "attack_category": attack_category,
        "sid": sid,
        "revision": revision,
        "rule_hash": rule_hash,
        "origin_node_id": origin_node_id,
        "version": version,
        "created_at": created_at,
        "payload": payload,
        "payload_sha256": payload_hash,
        "transaction_id": "",
    }
