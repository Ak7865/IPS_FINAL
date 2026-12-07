#!/usr/bin/env python3
"""Create and verify this node's private Fabric channel and IPS chaincode."""

from __future__ import annotations

import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tarfile
import tempfile
import time
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.request import urlopen


DATA_DIR = Path(os.environ.get("IPS_FABRIC_DATA_DIR", "/app/blockchain/data"))
FABRIC_DIR = DATA_DIR / "ips-fabric"
CHANNEL_ID = os.environ.get("IPS_FABRIC_CHANNEL", "ipsnodechannel").strip()
CHAINCODE_NAME = os.environ.get("IPS_FABRIC_CHAINCODE", "ipsledger").strip()
CHAINCODE_VERSION = "1.0"
CHAINCODE_SEQUENCE = 1
PROFILE = "IPSApplicationChannel"
MAX_WAIT_SECONDS = int(os.environ.get("IPS_FABRIC_BOOTSTRAP_TIMEOUT", "180"))
CORE_CONFIG_SOURCE = Path("/usr/local/share/ips-node/fabric/core.yaml")
IDENTITY_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$")


def identity() -> tuple[str, str, str]:
    node_id = os.environ.get("NODE_ID", "").strip()
    org_name = os.environ.get("ORG_NAME", "").strip()
    if not IDENTITY_RE.fullmatch(node_id) or not IDENTITY_RE.fullmatch(org_name):
        raise RuntimeError("fabric_identity_invalid")
    if not re.fullmatch(r"[a-z][a-z0-9.-]{0,249}", CHANNEL_ID):
        raise RuntimeError("fabric_channel_invalid")
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", CHAINCODE_NAME):
        raise RuntimeError("fabric_chaincode_name_invalid")
    domain = f"{org_name.lower()}.krap.com"
    return node_id, org_name, domain


def run(command: list[str], *, check: bool = True, timeout: int = 90) -> subprocess.CompletedProcess[str]:
    result = subprocess.run(
        command,
        text=True,
        capture_output=True,
        check=False,
        timeout=timeout,
        env=os.environ.copy(),
    )
    if check and result.returncode != 0:
        detail = (result.stderr or result.stdout).strip()[-1200:]
        raise RuntimeError(f"{Path(command[0]).name}_failed_{result.returncode}: {detail}")
    return result


def atomic_write(path: Path, data: bytes, mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    temp_path = Path(temp_name)
    try:
        with os.fdopen(fd, "wb") as target:
            target.write(data)
            target.flush()
            os.fsync(target.fileno())
        os.chmod(temp_path, mode)
        os.replace(temp_path, path)
        if os.name != "nt":
            directory_fd = os.open(path.parent, os.O_RDONLY)
            try:
                os.fsync(directory_fd)
            finally:
                os.close(directory_fd)
    finally:
        temp_path.unlink(missing_ok=True)


def ensure_host_aliases(domain: str) -> None:
    hosts_file = Path("/etc/hosts")
    original = hosts_file.read_text(encoding="utf-8")
    names = (f"peer0.{domain}", f"orderer.{domain}")
    found: set[str] = set()
    for line in original.splitlines():
        entry = line.partition("#")[0].split()
        if len(entry) >= 2:
            for name in names:
                if name in entry[1:]:
                    if entry[0] != "127.0.0.1":
                        raise RuntimeError("fabric_hostname_alias_conflict")
                    found.add(name)
    missing = [name for name in names if name not in found]
    if missing:
        updated = original.rstrip("\n") + "\n127.0.0.1 " + " ".join(missing) + "\n"
        with hosts_file.open("a", encoding="utf-8") as target:
            target.write(updated[len(original):])
            target.flush()
            os.fsync(target.fileno())


def ensure_core_config() -> None:
    core_file = DATA_DIR / "core.yaml"
    if not core_file.exists():
        source = CORE_CONFIG_SOURCE
        if not source.is_file():
            raise RuntimeError("fabric_core_config_source_missing")
        shutil.copyfile(source, core_file)
    content = core_file.read_text(encoding="utf-8")
    required = re.search(
        r"(?ms)^\s*externalBuilders:\s*\n(?:\s*#.*\n)*\s*-\s*name:\s*ccaas_builder\s*\n\s*path:\s*/opt/hyperledger/ccaas_builder\s*(?:\n|$)",
        content,
    )
    if not required:
        raise RuntimeError("fabric_core_config_missing_ccaas_builder")


def _tar_add_bytes(archive: tarfile.TarFile, name: str, data: bytes, mode: int) -> None:
    info = tarfile.TarInfo(name)
    info.size = len(data)
    info.mode = mode
    info.uid = info.gid = 0
    info.uname = info.gname = "root"
    info.mtime = 0
    import io
    archive.addfile(info, io.BytesIO(data))


def _package_expected() -> tuple[bytes, bytes]:
    metadata = json.dumps(
        {"type": "ccaas", "label": f"{CHAINCODE_NAME}_{CHAINCODE_VERSION}"},
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    connection = json.dumps(
        {"address": "127.0.0.1:7054", "dial_timeout": "10s", "tls_required": False},
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    with tempfile.SpooledTemporaryFile() as code_buffer:
        with tarfile.open(fileobj=code_buffer, mode="w:gz", format=tarfile.PAX_FORMAT) as code_tar:
            _tar_add_bytes(code_tar, "connection.json", connection, 0o644)
        code_buffer.seek(0)
        code_archive = code_buffer.read()
    with tempfile.SpooledTemporaryFile() as package_buffer:
        with tarfile.open(fileobj=package_buffer, mode="w:gz", format=tarfile.PAX_FORMAT) as package_tar:
            _tar_add_bytes(package_tar, "metadata.json", metadata, 0o644)
            _tar_add_bytes(package_tar, "code.tar.gz", code_archive, 0o644)
        package_buffer.seek(0)
        package_archive = package_buffer.read()
    return package_archive, connection


def ensure_chaincode_package() -> tuple[Path, str]:
    package = FABRIC_DIR / "chaincode" / f"{CHAINCODE_NAME}.tar.gz"
    package.parent.mkdir(parents=True, exist_ok=True)
    expected_archive, expected_connection = _package_expected()
    if not package.exists():
        atomic_write(package, expected_archive)
    else:
        try:
            with tarfile.open(package, "r:gz") as outer:
                metadata = json.load(outer.extractfile("metadata.json"))
                code_bytes = outer.extractfile("code.tar.gz").read()
            import io
            with tarfile.open(fileobj=io.BytesIO(code_bytes), mode="r:gz") as inner:
                connection = inner.extractfile("connection.json").read()
        except (OSError, tarfile.TarError, KeyError, AttributeError, json.JSONDecodeError) as exc:
            raise RuntimeError("fabric_chaincode_package_invalid") from exc
        expected_metadata = {"type": "ccaas", "label": f"{CHAINCODE_NAME}_{CHAINCODE_VERSION}"}
        if metadata != expected_metadata or connection != expected_connection:
            raise RuntimeError("fabric_chaincode_package_changed")
    result = run(["peer", "lifecycle", "chaincode", "calculatepackageid", str(package)])
    package_ids = set(re.findall(r"[A-Za-z0-9._-]{1,64}:[0-9a-f]{64}", result.stdout))
    if len(package_ids) != 1:
        raise RuntimeError("fabric_chaincode_package_id_invalid")
    package_id = package_ids.pop()
    return package, package_id


def prepare() -> str:
    _, _, domain = identity()
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    FABRIC_DIR.mkdir(parents=True, exist_ok=True)
    ensure_host_aliases(domain)
    ensure_core_config()
    _, package_id = ensure_chaincode_package()
    return package_id


def org_paths(org_name: str, domain: str) -> dict[str, Path]:
    root = DATA_DIR / "organizations"
    peer_org = root / "peerOrganizations" / domain
    orderer_org = root / "ordererOrganizations" / domain
    peer = f"peer0.{domain}"
    orderer = f"orderer.{domain}"
    return {
        "peer": peer_org / "peers" / peer,
        "peer_tls": peer_org / "peers" / peer / "tls",
        "peer_msp": peer_org / "msp",
        "peer_admin_msp": peer_org / "users" / f"Admin@{domain}" / "msp",
        "peer_admin_tls": peer_org / "users" / f"Admin@{domain}" / "tls",
        "orderer": orderer_org / "orderers" / orderer,
        "orderer_tls": orderer_org / "orderers" / orderer / "tls",
        "orderer_msp": orderer_org / "msp",
        "orderer_node_msp": orderer_org / "orderers" / orderer / "msp",
        "orderer_admin_tls": orderer_org / "users" / f"Admin@{domain}" / "tls",
    }


def validate_certificates(paths: dict[str, Path]) -> None:
    required = (
        paths["peer_tls"] / "ca.crt",
        paths["peer_tls"] / "server.crt",
        paths["peer_tls"] / "server.key",
        paths["orderer_tls"] / "ca.crt",
        paths["orderer_tls"] / "server.crt",
        paths["orderer_tls"] / "server.key",
        paths["orderer_admin_tls"] / "ca.crt",
        paths["orderer_admin_tls"] / "client.crt",
        paths["orderer_admin_tls"] / "client.key",
    )
    missing = [str(path) for path in required if not path.is_file()]
    peer_signcerts = list((paths["peer_admin_msp"] / "signcerts").glob("*.pem"))
    orderer_signcerts = list((paths["orderer_node_msp"] / "signcerts").glob("*.pem"))
    if missing or not peer_signcerts or not orderer_signcerts:
        raise RuntimeError("fabric_certificates_missing")


def configtx_text(org_name: str, domain: str, paths: dict[str, Path]) -> str:
    peer_msp = f"{org_name}MSP"
    orderer_msp = f"{org_name}OrdererMSP"
    orderer_name = f"orderer.{domain}"
    peer_name = f"peer0.{domain}"
    return f'''Organizations:
  - &OrdererOrg
    Name: {orderer_msp}
    ID: {orderer_msp}
    MSPDir: {paths["orderer_msp"]}
    Policies:
      Readers:
        Type: Signature
        Rule: "OR('{orderer_msp}.member')"
      Writers:
        Type: Signature
        Rule: "OR('{orderer_msp}.member')"
      Admins:
        Type: Signature
        Rule: "OR('{orderer_msp}.admin')"
      Endorsement:
        Type: Signature
        Rule: "OR('{orderer_msp}.member')"
    OrdererEndpoints:
      - {orderer_name}:7050
  - &ApplicationOrg
    Name: {peer_msp}
    ID: {peer_msp}
    MSPDir: {paths["peer_msp"]}
    Policies:
      Readers:
        Type: Signature
        Rule: "OR('{peer_msp}.member')"
      Writers:
        Type: Signature
        Rule: "OR('{peer_msp}.member')"
      Admins:
        Type: Signature
        Rule: "OR('{peer_msp}.admin')"
      Endorsement:
        Type: Signature
        Rule: "OR('{peer_msp}.peer')"
    AnchorPeers:
      - Host: {peer_name}
        Port: 7051

Orderer: &OrdererDefaults
  OrdererType: etcdraft
  Addresses:
    - {orderer_name}:7050
  EtcdRaft:
    Consenters:
      - Host: {orderer_name}
        Port: 7050
        ClientTLSCert: {paths["orderer_tls"] / "server.crt"}
        ServerTLSCert: {paths["orderer_tls"] / "server.crt"}
    Options:
      TickInterval: 500ms
      ElectionTick: 10
      HeartbeatTick: 1
      MaxInflightBlocks: 5
      SnapshotIntervalSize: 16777216
  BatchTimeout: 2s
  BatchSize:
    MaxMessageCount: 10
    AbsoluteMaxBytes: 99 MB
    PreferredMaxBytes: 512 KB
  Organizations:
  Capabilities:
    V2_0: true
  Policies:
    Readers:
      Type: ImplicitMeta
      Rule: "ANY Readers"
    Writers:
      Type: ImplicitMeta
      Rule: "ANY Writers"
    Admins:
      Type: ImplicitMeta
      Rule: "MAJORITY Admins"
    BlockValidation:
      Type: ImplicitMeta
      Rule: "ANY Writers"

Application: &ApplicationDefaults
  Organizations:
  Capabilities:
    V2_5: true
  Policies:
    Readers:
      Type: ImplicitMeta
      Rule: "ANY Readers"
    Writers:
      Type: ImplicitMeta
      Rule: "ANY Writers"
    Admins:
      Type: ImplicitMeta
      Rule: "MAJORITY Admins"
    LifecycleEndorsement:
      Type: ImplicitMeta
      Rule: "MAJORITY Endorsement"
    Endorsement:
      Type: ImplicitMeta
      Rule: "MAJORITY Endorsement"

Channel: &ChannelDefaults
  Policies:
    Readers:
      Type: ImplicitMeta
      Rule: "ANY Readers"
    Writers:
      Type: ImplicitMeta
      Rule: "ANY Writers"
    Admins:
      Type: ImplicitMeta
      Rule: "MAJORITY Admins"
  Capabilities:
    V2_0: true

Profiles:
  {PROFILE}:
    <<: *ChannelDefaults
    Orderer:
      <<: *OrdererDefaults
      Organizations:
        - *OrdererOrg
    Application:
      <<: *ApplicationDefaults
      Organizations:
        - *ApplicationOrg
'''


def peer_env(org_name: str, domain: str, paths: dict[str, Path]) -> None:
    os.environ.update({
        "FABRIC_CFG_PATH": str(DATA_DIR),
        "CORE_PEER_LOCALMSPID": f"{org_name}MSP",
        "CORE_PEER_MSPCONFIGPATH": str(paths["peer_admin_msp"]),
        "CORE_PEER_ADDRESS": f"peer0.{domain}:7051",
        "CORE_PEER_TLS_ENABLED": "true",
        "CORE_PEER_TLS_ROOTCERT_FILE": str(paths["peer_tls"] / "ca.crt"),
    })


def peer(command: list[str], *, check: bool = True, timeout: int = 120) -> subprocess.CompletedProcess[str]:
    return run(["peer", *command], check=check, timeout=timeout)


def peer_orderer_transaction(command: list[str], timeout: int = 180) -> subprocess.CompletedProcess[str]:
    deadline = time.monotonic() + MAX_WAIT_SECONDS
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise RuntimeError("fabric_orderer_no_raft_leader")
        result = peer(command, check=False, timeout=min(timeout, max(1, int(remaining))))
        if result.returncode == 0:
            return result
        detail = (result.stderr or result.stdout).strip()
        if "no raft leader" not in detail.lower():
            raise RuntimeError(f"fabric_orderer_transaction_failed_{result.returncode}: {detail[-700:]}")
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise RuntimeError("fabric_orderer_no_raft_leader")
        time.sleep(min(1.0, remaining))


def osnadmin_tls(paths: dict[str, Path]) -> list[str]:
    admin = paths["orderer_admin_tls"]
    return [
        "--ca-file", str(paths["orderer_tls"] / "ca.crt"),
        "--client-cert", str(admin / "client.crt"),
        "--client-key", str(admin / "client.key"),
        "--no-status",
    ]


def orderer_channels(orderer_name: str, paths: dict[str, Path]) -> set[str]:
    result = run([
        "osnadmin", "channel", "list", "-o", f"{orderer_name}:7053",
        *osnadmin_tls(paths),
    ])
    try:
        output = result.stdout.strip()
        if output.startswith("Status:"):
            _, separator, output = output.partition("\n")
            if not separator:
                raise json.JSONDecodeError("missing JSON response", output, 0)
            output = output.strip()
        decoded = json.loads(output)
        if not isinstance(decoded, dict):
            raise ValueError("expected a channel-list object")
        channels = decoded.get("channels")
        if channels is None:
            channels = []
        if not isinstance(channels, list):
            raise ValueError("expected channels to be a list or null")
        return {
            item["name"]
            for item in channels
            if isinstance(item, dict) and isinstance(item.get("name"), str)
        }
    except (json.JSONDecodeError, AttributeError, TypeError, ValueError) as exc:
        raise RuntimeError(f"fabric_orderer_channel_list_invalid: {result.stdout[:300]!r}") from exc


def peer_channels() -> set[str]:
    output = peer(["channel", "list"]).stdout
    names = set(re.findall(r"(?m)^\s*Channel name:\s*(\S+)\s*$", output))
    if names:
        return names
    header = re.search(r"(?m)^Channels peers has joined:\s*$", output)
    if not header:
        return set()
    return {
        line.strip()
        for line in output[header.end():].splitlines()
        if re.fullmatch(r"[a-z][a-z0-9.-]{0,249}", line.strip())
    }


def status_ready(node_id: str) -> bool:
    try:
        with urlopen("http://127.0.0.1:8081/api/status", timeout=2) as response:
            decoded = json.loads(response.read(65_537).decode("utf-8"))
    except (HTTPError, URLError, TimeoutError, OSError, json.JSONDecodeError, UnicodeDecodeError):
        return False
    return (
        isinstance(decoded, dict)
        and decoded.get("registered") is True
        and decoded.get("peerRunning") is True
        and decoded.get("ordererRunning") is True
    )


def wait_for_node(node_id: str) -> None:
    deadline = time.monotonic() + MAX_WAIT_SECONDS
    while time.monotonic() < deadline:
        if status_ready(node_id):
            return
        time.sleep(2)
    raise RuntimeError("krap3_fabric_processes_not_ready")


def wait_for_tcp(host: str, port: int, error_code: str) -> None:
    deadline = time.monotonic() + MAX_WAIT_SECONDS
    while time.monotonic() < deadline:
        try:
            remaining = max(0.1, deadline - time.monotonic())
            with socket.create_connection((host, port), timeout=min(2.0, remaining)):
                return
        except OSError:
            time.sleep(min(1.0, max(0.0, deadline - time.monotonic())))
    raise RuntimeError(error_code)


def _decode_json(result: subprocess.CompletedProcess[str], code: str) -> dict:
    try:
        value = json.loads(result.stdout.strip())
    except json.JSONDecodeError as exc:
        raise RuntimeError(code) from exc
    if not isinstance(value, dict):
        raise RuntimeError(code)
    return value


def _approved_definition_missing(result: subprocess.CompletedProcess[str]) -> bool:
    output = (result.stderr + result.stdout).lower()
    return (
        "not found" in output
        or "could not fetch approved chaincode definition" in output
    )


def _approved_package_id(approved: dict) -> str | None:
    package_id = approved.get("package_id")
    if isinstance(package_id, str):
        return package_id
    source = approved.get("source")
    if not isinstance(source, dict):
        return None
    source_type = source.get("Type")
    if not isinstance(source_type, dict):
        return None
    local_package = source_type.get("LocalPackage")
    if not isinstance(local_package, dict):
        return None
    package_id = local_package.get("package_id")
    return package_id if isinstance(package_id, str) else None


def _committed_definition_missing(
    result: subprocess.CompletedProcess[str], chaincode_name: str
) -> bool:
    output = (result.stderr + result.stdout).lower()
    return (
        "not found" in output
        or f"namespace {chaincode_name.lower()} is not defined" in output
    )


def _committed_definition_matches(decoded: dict, chaincode_name: str) -> bool:
    definitions = decoded.get("chaincode_definitions")
    if isinstance(definitions, list):
        matching = [
            item for item in definitions
            if isinstance(item, dict) and item.get("name") == chaincode_name
        ]
        if not matching:
            return False
        definition = matching[0]
    elif decoded.get("name") == chaincode_name or (
        "version" in decoded and "sequence" in decoded
    ):
        # Fabric's querycommitted --name <name> JSON output returns the
        # requested definition fields directly without repeating its name.
        definition = decoded
    else:
        raise RuntimeError("fabric_committed_query_invalid")

    try:
        sequence = int(definition.get("sequence", 0))
    except (TypeError, ValueError) as exc:
        raise RuntimeError("fabric_committed_definition_conflict") from exc
    if definition.get("version") != CHAINCODE_VERSION or sequence != CHAINCODE_SEQUENCE:
        raise RuntimeError("fabric_committed_definition_conflict")
    return True


def _decode_query_payload(output: str):
    payload = output.strip()
    prefix = "Query Result:"
    if payload.startswith(prefix):
        payload = payload[len(prefix):].strip()
    try:
        return json.loads(payload)
    except json.JSONDecodeError:
        if payload.startswith("[") and payload.endswith("]"):
            values = payload[1:-1].split()
            if values and all(value.isdecimal() for value in values):
                octets = [int(value) for value in values]
                if all(0 <= value <= 255 for value in octets):
                    return json.loads(bytes(octets).decode("utf-8"))
        raise


def _ledger_height(output: str) -> int:
    info = re.search(r"Blockchain info:\s*(\{.*?\})", output, re.DOTALL)
    height = None
    if info:
        try:
            decoded = json.loads(info.group(1))
        except json.JSONDecodeError as exc:
            raise RuntimeError("fabric_ledger_info_invalid") from exc
        if isinstance(decoded, dict):
            height = decoded.get("height")
    else:
        match = re.search(r"height:\s*(\d+)", output)
        if match:
            height = match.group(1)
    try:
        value = int(height)
    except (TypeError, ValueError) as exc:
        raise RuntimeError("fabric_ledger_height_invalid") from exc
    if value < 1:
        raise RuntimeError("fabric_ledger_height_invalid")
    return value


def lifecycle_setup(package: Path, package_id: str, org_name: str, domain: str, paths: dict[str, Path]) -> None:
    installed_result = peer(["lifecycle", "chaincode", "queryinstalled", "--output", "json"])
    installed = _decode_json(installed_result, "fabric_installed_query_invalid")
    package_ids = {
        item.get("package_id")
        for item in installed.get("installed_chaincodes", [])
        if isinstance(item, dict)
    }
    if package_id not in package_ids:
        peer(["lifecycle", "chaincode", "install", str(package)], timeout=300)

    orderer_name = f"orderer.{domain}"
    orderer_tls = str(paths["orderer_tls"] / "ca.crt")
    peer_tls = str(paths["peer_tls"] / "ca.crt")
    orderer_common = [
        "--orderer", f"{orderer_name}:7050",
        "--ordererTLSHostnameOverride", orderer_name,
        "--tls", "--cafile", orderer_tls,
    ]
    approved_result = peer([
        "lifecycle", "chaincode", "queryapproved",
        "--channelID", CHANNEL_ID,
        "--name", CHAINCODE_NAME,
        "--sequence", str(CHAINCODE_SEQUENCE),
        "--output", "json",
    ], check=False)
    if approved_result.returncode != 0:
        approved_error = (approved_result.stderr + approved_result.stdout).strip()
        if not _approved_definition_missing(approved_result):
            detail = re.sub(r"\s+", " ", approved_error)[-500:]
            raise RuntimeError(f"fabric_approved_query_failed: {detail}")
        peer_orderer_transaction([
            "lifecycle", "chaincode", "approveformyorg",
            *orderer_common,
            "--channelID", CHANNEL_ID,
            "--name", CHAINCODE_NAME,
            "--version", CHAINCODE_VERSION,
            "--package-id", package_id,
            "--sequence", str(CHAINCODE_SEQUENCE),
            "--signature-policy", f"OR('{org_name}MSP.member')",
        ])
    else:
        approved = _decode_json(approved_result, "fabric_approved_query_invalid")
        if _approved_package_id(approved) != package_id or approved.get("version") != CHAINCODE_VERSION:
            raise RuntimeError("fabric_approved_definition_conflict")

    committed_result = peer([
        "lifecycle", "chaincode", "querycommitted",
        "--channelID", CHANNEL_ID,
        "--name", CHAINCODE_NAME,
        "--output", "json",
    ], check=False)
    committed = False
    if committed_result.returncode == 0:
        decoded = _decode_json(committed_result, "fabric_committed_query_invalid")
        committed = _committed_definition_matches(decoded, CHAINCODE_NAME)
    elif not _committed_definition_missing(committed_result, CHAINCODE_NAME):
        detail = (committed_result.stderr or committed_result.stdout).strip()
        detail = re.sub(r"\s+", " ", detail)[-500:]
        raise RuntimeError(f"fabric_committed_query_failed: {detail}")

    if not committed:
        peer_orderer_transaction([
            "lifecycle", "chaincode", "commit",
            *orderer_common,
            "--channelID", CHANNEL_ID,
            "--name", CHAINCODE_NAME,
            "--version", CHAINCODE_VERSION,
            "--sequence", str(CHAINCODE_SEQUENCE),
            "--signature-policy", f"OR('{org_name}MSP.member')",
            "--peerAddresses", f"peer0.{domain}:7051",
            "--tlsRootCertFiles", peer_tls,
        ], timeout=180)

    pong = peer([
        "chaincode", "query",
        "--channelID", CHANNEL_ID,
        "--name", CHAINCODE_NAME,
        "-c", '{"Args":["Ping"]}',
    ])
    try:
        ping_response = _decode_query_payload(pong.stdout)
    except (json.JSONDecodeError, TypeError, ValueError) as exc:
        detail = re.sub(r"\s+", " ", pong.stdout.strip())[-300:]
        raise RuntimeError(f"fabric_chaincode_ping_invalid: {detail!r}") from exc
    if ping_response != {"status": "ready"}:
        raise RuntimeError(f"fabric_chaincode_not_ready: {ping_response!r}")


def generate_channel_block(org_name: str, domain: str, paths: dict[str, Path]) -> Path:
    config_dir = FABRIC_DIR / "config"
    config_dir.mkdir(parents=True, exist_ok=True)
    config_file = config_dir / "configtx.yaml"
    expected_config = configtx_text(org_name, domain, paths).encode("utf-8")
    if config_file.exists():
        if config_file.read_bytes() != expected_config:
            raise RuntimeError("fabric_configtx_changed")
    else:
        atomic_write(config_file, expected_config, 0o600)
    block = FABRIC_DIR / "channel" / f"{CHANNEL_ID}.block"
    if not block.exists():
        if CHANNEL_ID in orderer_channels(f"orderer.{domain}", paths):
            raise RuntimeError("fabric_channel_block_missing_for_existing_channel")
        block.parent.mkdir(parents=True, exist_ok=True)
        run([
            "configtxgen",
            "--configPath", str(config_dir),
            "-profile", PROFILE,
            "-channelID", CHANNEL_ID,
            "-outputBlock", str(block),
        ], timeout=120)
    if not block.is_file() or block.stat().st_size < 256:
        raise RuntimeError("fabric_channel_block_invalid")
    return block


def join_channel(block: Path, domain: str, paths: dict[str, Path]) -> None:
    orderer_name = f"orderer.{domain}"
    channels = orderer_channels(orderer_name, paths)
    if CHANNEL_ID not in channels:
        run([
            "osnadmin", "channel", "join",
            "--channelID", CHANNEL_ID,
            "--config-block", str(block),
            "-o", f"{orderer_name}:7053",
            *osnadmin_tls(paths),
        ], timeout=120)
    if CHANNEL_ID not in orderer_channels(orderer_name, paths):
        raise RuntimeError("fabric_orderer_channel_join_unverified")
    if CHANNEL_ID not in peer_channels():
        peer(["channel", "join", "-b", str(block)], timeout=180)
    if CHANNEL_ID not in peer_channels():
        raise RuntimeError("fabric_peer_channel_join_unverified")


def write_status(node_id: str, org_name: str) -> None:
    version_result = run(["peer", "version"])
    version_match = re.search(r"Version:\s*(\S+)", version_result.stdout)
    if not version_match:
        raise RuntimeError("fabric_peer_version_invalid")
    info = peer(["channel", "getinfo", "-c", CHANNEL_ID])
    ledger_height = _ledger_height(info.stdout)
    status = {
        "ready": True,
        "node_id": node_id,
        "org_name": org_name,
        "channel_id": CHANNEL_ID,
        "chaincode_name": CHAINCODE_NAME,
        "chaincode_version": CHAINCODE_VERSION,
        "fabric_version": version_match.group(1),
        "ledger_height": ledger_height,
        "checked_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }
    atomic_write(FABRIC_DIR / "status.json", json.dumps(status, sort_keys=True).encode("utf-8") + b"\n")


def bootstrap() -> None:
    node_id, org_name, domain = identity()
    status_file = FABRIC_DIR / "status.json"
    status_file.unlink(missing_ok=True)
    paths = org_paths(org_name, domain)
    wait_for_node(node_id)
    validate_certificates(paths)
    wait_for_tcp(f"orderer.{domain}", 7053, "fabric_orderer_admin_not_listening")
    wait_for_tcp(f"orderer.{domain}", 7050, "fabric_orderer_not_listening")
    wait_for_tcp(f"peer0.{domain}", 7051, "fabric_peer_not_listening")
    peer_env(org_name, domain, paths)
    package, package_id = ensure_chaincode_package()
    block = generate_channel_block(org_name, domain, paths)
    join_channel(block, domain, paths)
    lifecycle_setup(package, package_id, org_name, domain, paths)
    write_status(node_id, org_name)
    print(f"Fabric ledger ready: node={node_id} channel={CHANNEL_ID} chaincode={CHAINCODE_NAME}", flush=True)


def main() -> None:
    mode = sys.argv[1] if len(sys.argv) > 1 else ""
    if mode == "prepare":
        print(prepare())
    elif mode == "bootstrap":
        bootstrap()
    else:
        raise SystemExit("usage: bootstrap.py prepare|bootstrap")


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print(f"Fabric bootstrap failed: {type(exc).__name__}: {exc}", file=sys.stderr, flush=True)
        raise SystemExit(1) from exc
