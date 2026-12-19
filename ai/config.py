"""Environment-driven configuration for Phase 2 AI rule generation & consensus."""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parents[1]

DEFAULT_OLLAMA_BASE_URL = "http://127.0.0.1:11434"
DEFAULT_OLLAMA_MODEL = "lfm3:1.7b"
DEFAULT_OLLAMA_MODEL_REF = "b36a103fe2f8"

# Dedicated AI rule SID range (does not overlap Phase 1 manual 9100000-9499999
# or Phase 1 probe rules 99000001-99000021).
AI_SID_MIN = 9_500_000
AI_SID_MAX = 9_899_999


def _parse_bool(value: str | None, default: bool = False) -> bool:
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def load_configured_nodes(nodes_json_path: Path | None = None) -> list[str]:
    """Load configured participating node IDs from config/nodes.json."""
    env_nodes = os.environ.get("AI_CONSENSUS_NODES", "").strip()
    if env_nodes:
        nodes = [n.strip() for n in env_nodes.split(",") if n.strip()]
        if nodes:
            return list(dict.fromkeys(nodes))

    path = nodes_json_path or (REPO_ROOT / "config" / "nodes.json")
    if path.is_file():
        data = json.loads(path.read_text(encoding="utf-8"))
        configured = data.get("configured_nodes")
        if isinstance(configured, list) and configured:
            return [str(n).strip() for n in configured if str(n).strip()]
        defaults = data.get("default_nodes", [])
        if isinstance(defaults, list) and defaults:
            return [str(n["node_id"]).strip() for n in defaults if isinstance(n, dict) and n.get("node_id")]
    return ["node-a", "node-b", "node-c"]


@dataclass(frozen=True)
class AiConfig:
    ollama_base_url: str
    ollama_model: str
    ollama_model_ref: str
    ollama_timeout_seconds: float
    ollama_max_retries: int
    db_path: Path
    node_id: str
    participating_nodes: tuple[str, ...]
    sid_min: int
    sid_max: int
    min_confidence: float
    min_ml_confidence: float
    allow_drop_rules: bool
    consensus_ttl_seconds: int
    service_host: str
    service_port: int
    internal_token: str

    @classmethod
    def from_env(cls) -> "AiConfig":
        nodes = tuple(load_configured_nodes())
        return cls(
            ollama_base_url=os.environ.get("OLLAMA_BASE_URL", DEFAULT_OLLAMA_BASE_URL).rstrip("/"),
            ollama_model=os.environ.get("OLLAMA_MODEL", DEFAULT_OLLAMA_MODEL).strip() or DEFAULT_OLLAMA_MODEL,
            ollama_model_ref=os.environ.get("OLLAMA_MODEL_REF", DEFAULT_OLLAMA_MODEL_REF).strip(),
            ollama_timeout_seconds=max(2.0, float(os.environ.get("OLLAMA_TIMEOUT_SECONDS", "45"))),
            ollama_max_retries=max(0, int(os.environ.get("OLLAMA_MAX_RETRIES", "2"))),
            db_path=Path(os.environ.get("AI_DB_PATH", str(REPO_ROOT / "runtime" / "ai_engine.sqlite3"))),
            node_id=os.environ.get("AI_NODE_ID", os.environ.get("NODE_ID", "node-a")).strip(),
            participating_nodes=nodes,
            sid_min=int(os.environ.get("AI_SID_MIN", str(AI_SID_MIN))),
            sid_max=int(os.environ.get("AI_SID_MAX", str(AI_SID_MAX))),
            min_confidence=min(1.0, max(0.0, float(os.environ.get("AI_MIN_CONFIDENCE", "0.65")))),
            min_ml_confidence=min(1.0, max(0.0, float(os.environ.get("AI_MIN_ML_CONFIDENCE", "0.60")))),
            allow_drop_rules=_parse_bool(os.environ.get("SURICATA_ALLOW_DROP_RULES"), default=False),
            consensus_ttl_seconds=max(30, int(os.environ.get("AI_CONSENSUS_TTL_SECONDS", "600"))),
            service_host=os.environ.get("AI_ENGINE_HOST", "127.0.0.1"),
            service_port=int(os.environ.get("AI_ENGINE_PORT", "18098")),
            internal_token=os.environ.get("AI_ENGINE_TOKEN", "").strip(),
        )
