"""FastAPI service for Phase 2 distributed AI rule generation, consensus & monitoring."""

from __future__ import annotations

import hmac
import json
import os
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, Header, HTTPException, Query
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field

from ai.agents.system1 import System1Agent
from ai.agents.system2 import System2Agent
from ai.config import REPO_ROOT, AiConfig
from ai.consensus.manager import ConsensusError, RuleConsensusManager
from ai.langgraph.workflow import IpsRuleWorkflow
from ai.ollama_client import OllamaClient


class GenerateRuleRequest(BaseModel):
    alert: dict[str, Any]
    recurring_count: int = Field(default=1, ge=1, le=10000)
    allow_deterministic_fallback: bool = False


class VoteRequest(BaseModel):
    node_id: str
    rule_hash: str
    decision: str
    version: int = Field(default=1, ge=1)
    reason: str = ""
    signature_ref: str | None = None
    fabric_tx_id: str | None = None


class DeployRequest(BaseModel):
    version: int = Field(default=1, ge=1)
    rule_hash: str


class MembershipUpdateRequest(BaseModel):
    members: list[str]
    actor: str
    reason: str


class RevokeRequest(BaseModel):
    version: int = Field(default=1, ge=1)
    actor: str
    reason: str


class NodeHealthRequest(BaseModel):
    status: str


def _parse_node_endpoints() -> dict[str, str]:
    raw = os.environ.get("AI_NODE_COLLECTOR_URLS", "").strip()
    if raw:
        try:
            parsed = json.loads(raw)
            if isinstance(parsed, dict):
                return {str(k): str(v).rstrip("/") for k, v in parsed.items()}
        except json.JSONDecodeError:
            pass
    nodes_cfg = REPO_ROOT / "config" / "nodes.json"
    out: dict[str, str] = {}
    if nodes_cfg.is_file():
        data = json.loads(nodes_cfg.read_text(encoding="utf-8"))
        for group in ("default_nodes", "additional_nodes"):
            for item in data.get(group, []):
                if isinstance(item, dict) and item.get("node_id") and item.get("collector_host_port"):
                    nid = str(item["node_id"])
                    if nid in data.get("configured_nodes", []):
                        out[nid] = f"http://127.0.0.1:{int(item['collector_host_port'])}"
    return out


def _http_post_json(url: str, payload: dict[str, Any], headers: dict[str, str] | None = None, timeout: float = 10.0) -> dict[str, Any]:
    req_headers = {"Content-Type": "application/json"}
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers=req_headers,
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def _http_get_json(url: str, timeout: float = 5.0) -> dict[str, Any]:
    req = urllib.request.Request(url, method="GET")
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def _load_ml_monitoring_payload() -> dict[str, Any]:
    eval_latest = REPO_ROOT / "ml" / "evaluation" / "latest"
    metrics_file = eval_latest / "metrics.json"
    if metrics_file.is_file():
        metrics = json.loads(metrics_file.read_text(encoding="utf-8"))
        images = sorted(p.name for p in eval_latest.glob("*.png"))
        return {
            "source": "phase2_retrained",
            "model_version": metrics.get("model_version", "2.0"),
            "training_status": "COMPLETED",
            "metrics": metrics,
            "images": [f"/api/v1/ai/ml/images/{name}" for name in images],
        }

    # Honest fallback to verified Phase 1 reports if Phase 2 retraining has not yet been run.
    p1_ensemble = REPO_ROOT / "ml" / "reports" / "binary" / "ensemble" / "binary_soft_voting_ensemble_metrics.json"
    p1_multi_xgb = REPO_ROOT / "ml" / "reports" / "multiclass" / "multiclass_xgboost_metrics.json"
    p1_metrics: dict[str, Any] = {}
    if p1_ensemble.is_file():
        p1_metrics["binary_ensemble"] = json.loads(p1_ensemble.read_text(encoding="utf-8"))
    if p1_multi_xgb.is_file():
        p1_metrics["multiclass_xgboost"] = json.loads(p1_multi_xgb.read_text(encoding="utf-8"))
    return {
        "source": "phase1_baseline",
        "model_version": "1.0",
        "training_status": "PENDING_DATASET",
        "metrics": p1_metrics,
        "images": [],
        "note": "CIC-IDS2017 CSV dataset is not present locally; run src/training/train_phase2_improved.py once mounted.",
    }


def create_app(config: AiConfig | None = None) -> FastAPI:
    cfg = config or AiConfig.from_env()
    ollama = OllamaClient(
        base_url=cfg.ollama_base_url,
        model=cfg.ollama_model,
        expected_digest_prefix=cfg.ollama_model_ref,
        timeout_seconds=cfg.ollama_timeout_seconds,
        max_retries=cfg.ollama_max_retries,
    )
    consensus = RuleConsensusManager(
        cfg.db_path,
        initial_nodes=cfg.participating_nodes,
        ttl_seconds=cfg.consensus_ttl_seconds,
    )
    system1 = System1Agent(ollama, allow_drop_rules=cfg.allow_drop_rules)
    system2 = System2Agent(ollama, min_confidence=cfg.min_confidence)
    node_endpoints = _parse_node_endpoints()
    node_token_dir = Path(os.environ.get("AI_INTERNAL_TOKEN_DIR", str(REPO_ROOT / "secrets" / "ips-auth-internal")))

    def _node_auth_headers(node_id: str) -> dict[str, str]:
        token_file = node_token_dir / f"{node_id}.token"
        if token_file.is_file():
            return {"Authorization": f"Bearer {token_file.read_text(encoding='utf-8').strip()}"}
        return {}

    def _broadcast_proposal(proposal: dict[str, Any]) -> dict[str, Any]:
        delivered: list[str] = []
        failed: dict[str, str] = {}
        for node_id in proposal.get("participating_nodes", []):
            base = node_endpoints.get(node_id)
            if not base:
                continue
            try:
                _http_post_json(
                    f"{base}/api/v1/ai/proposals/receive",
                    {"proposal": proposal},
                    headers=_node_auth_headers(node_id),
                    timeout=5.0,
                )
                consensus.mark_proposal_received(proposal["rule_id"], proposal["version"], node_id, proposal["rule_hash"])
                consensus.set_node_health(node_id, "ONLINE")
                delivered.append(node_id)
            except Exception as exc:
                consensus.set_node_health(node_id, "OFFLINE")
                failed[node_id] = str(exc)
        return {"delivered": delivered, "failed": failed}

    def _deploy_to_nodes(proposal: dict[str, Any]) -> dict[str, Any]:
        results: dict[str, Any] = {}
        any_failed = False
        for node_id in proposal.get("participating_nodes", []):
            base = node_endpoints.get(node_id)
            if not base:
                results[node_id] = {"status": "SKIPPED_NO_ENDPOINT"}
                any_failed = True
                continue
            try:
                resp = _http_post_json(
                    f"{base}/api/v1/ai/rules/deploy",
                    {
                        "rule_id": proposal["rule_id"],
                        "version": proposal["version"],
                        "revision": proposal["revision"],
                        "sid": proposal["sid"],
                        "rule_content": proposal["rule_content"],
                        "rule_hash": proposal["rule_hash"],
                        "approved_nodes": proposal["approved_nodes"],
                        "participating_nodes": proposal["participating_nodes"],
                        "consensus_status": proposal["status"],
                        "attack_type": proposal["attack_type"],
                        "origin_node_id": proposal["generated_by"],
                    },
                    headers=_node_auth_headers(node_id),
                    timeout=15.0,
                )
                results[node_id] = resp
                if resp.get("status") not in {"DEPLOYED", "ACTIVE_VERIFIED"}:
                    any_failed = True
            except Exception as exc:
                results[node_id] = {"status": "FAILED", "error": str(exc)}
                any_failed = True
        return {
            "status": "FAILED" if any_failed else "DEPLOYED",
            "detail": json.dumps(results),
            "nodes": results,
        }

    workflow = IpsRuleWorkflow(
        system1=system1,
        system2=system2,
        consensus=consensus,
        node_id=cfg.node_id,
        allow_drop_rules=cfg.allow_drop_rules,
        min_confidence=cfg.min_confidence,
        sid_min=cfg.sid_min,
        sid_max=cfg.sid_max,
        broadcast_proposal_fn=_broadcast_proposal if node_endpoints else None,
        deploy_suricata_fn=_deploy_to_nodes if node_endpoints else None,
    )

    def require_token(authorization: str | None = Header(default=None)) -> None:
        if not cfg.internal_token:
            return
        expected = f"Bearer {cfg.internal_token}"
        if not authorization or not hmac.compare_digest(authorization.strip(), expected):
            raise HTTPException(status_code=401, detail="invalid_ai_engine_token")

    app = FastAPI(title="IPS-Final Phase 2 AI Engine", version="2.0.0")

    @app.get("/healthz")
    def healthz() -> dict[str, Any]:
        return {
            "status": "ready",
            "component": "ips-ai-engine",
            "node_id": cfg.node_id,
            "configured_model": cfg.ollama_model,
            "allow_drop_rules": cfg.allow_drop_rules,
        }

    @app.get("/api/v1/ai/status")
    def ai_status() -> dict[str, Any]:
        ollama_stat = ollama.status().to_dict()
        members = consensus.list_members()
        runs = consensus.list_workflow_runs(limit=10)
        errors = consensus.list_errors(limit=10)
        proposals = consensus.list_proposals(limit=200)
        return {
            "ollama": ollama_stat,
            "system1": {
                "status": "ready" if ollama_stat["model_available"] else "model_unavailable",
                "model": cfg.ollama_model,
            },
            "system2": {
                "status": "ready" if ollama_stat["model_available"] else "model_unavailable",
                "model": cfg.ollama_model,
                "min_confidence": cfg.min_confidence,
            },
            "langgraph": {
                "status": "ready",
                "recent_runs": runs,
                "total_proposals": len(proposals),
                "pending_consensus": sum(1 for p in proposals if p["status"] == "PENDING_CONSENSUS"),
                "approved": sum(1 for p in proposals if p["status"] in {"APPROVED", "DEPLOYED"}),
                "rejected": sum(1 for p in proposals if p["status"] == "REJECTED"),
                "deployed": sum(1 for p in proposals if p["deployment_status"] == "DEPLOYED"),
            },
            "members": members,
            "errors": errors,
            "allow_drop_rules": cfg.allow_drop_rules,
            "sid_range": [cfg.sid_min, cfg.sid_max],
        }

    @app.get("/api/v1/ai/rules")
    def list_rules(limit: int = Query(default=100, ge=1, le=500)) -> dict[str, Any]:
        rules = consensus.list_proposals(limit=limit)
        return {
            "count": len(rules),
            "configured_nodes": consensus.configured_members(),
            "rules": rules,
        }

    @app.get("/api/v1/ai/rules/{rule_id}")
    def get_rule(rule_id: str, version: int | None = Query(default=None, ge=1)) -> dict[str, Any]:
        try:
            return consensus.get_proposal(rule_id, version=version)
        except ConsensusError as exc:
            raise HTTPException(status_code=exc.http_status, detail=exc.code) from exc

    @app.post("/api/v1/ai/rules/generate", dependencies=[Depends(require_token)])
    def generate_rule(req: GenerateRuleRequest) -> dict[str, Any]:
        return workflow.run_proposal(
            req.alert,
            recurring_count=req.recurring_count,
            allow_deterministic_fallback=req.allow_deterministic_fallback,
        )

    @app.post("/api/v1/ai/rules/{rule_id}/vote", dependencies=[Depends(require_token)])
    def vote_rule(rule_id: str, req: VoteRequest) -> dict[str, Any]:
        try:
            updated = consensus.cast_vote(
                rule_id=rule_id,
                version=req.version,
                node_id=req.node_id,
                rule_hash=req.rule_hash,
                decision=req.decision,
                reason=req.reason,
                fabric_tx_id=req.fabric_tx_id,
                signature_ref=req.signature_ref,
            )
            return updated
        except ConsensusError as exc:
            raise HTTPException(status_code=exc.http_status, detail=exc.code) from exc

    @app.post("/api/v1/ai/rules/{rule_id}/deploy", dependencies=[Depends(require_token)])
    def deploy_rule(rule_id: str, req: DeployRequest) -> dict[str, Any]:
        result = workflow.run_deployment(rule_id, req.version, req.rule_hash)
        if result.get("status") == "BLOCKED_NO_CONSENSUS":
            raise HTTPException(status_code=409, detail=result.get("error", "unanimous_approval_required"))
        return result

    @app.post("/api/v1/ai/rules/{rule_id}/revoke", dependencies=[Depends(require_token)])
    def revoke_rule(rule_id: str, req: RevokeRequest) -> dict[str, Any]:
        try:
            return consensus.revoke_rule(rule_id, req.version, actor=req.actor, reason=req.reason)
        except ConsensusError as exc:
            raise HTTPException(status_code=exc.http_status, detail=exc.code) from exc

    @app.get("/api/v1/ai/members")
    def get_members() -> dict[str, Any]:
        return {
            "members": consensus.list_members(),
            "audit": consensus.list_membership_audit(),
        }

    @app.post("/api/v1/ai/members", dependencies=[Depends(require_token)])
    def set_members(req: MembershipUpdateRequest) -> dict[str, Any]:
        try:
            return consensus.update_membership(req.members, actor=req.actor, reason=req.reason)
        except ConsensusError as exc:
            raise HTTPException(status_code=exc.http_status, detail=exc.code) from exc

    @app.post("/api/v1/ai/members/{node_id}/health", dependencies=[Depends(require_token)])
    def set_member_health(node_id: str, req: NodeHealthRequest) -> dict[str, Any]:
        try:
            consensus.set_node_health(node_id, req.status)
            return {"node_id": node_id, "status": req.status.upper()}
        except ConsensusError as exc:
            raise HTTPException(status_code=exc.http_status, detail=exc.code) from exc

    @app.get("/api/v1/ai/ml/status")
    def ml_status() -> dict[str, Any]:
        return _load_ml_monitoring_payload()

    @app.get("/api/v1/ai/ml/images/{filename}")
    def ml_image(filename: str):
        safe = Path(filename).name
        if safe != filename or not safe.endswith(".png"):
            raise HTTPException(status_code=400, detail="invalid_image_name")
        target = (REPO_ROOT / "ml" / "evaluation" / "latest" / safe).resolve()
        root = (REPO_ROOT / "ml" / "evaluation" / "latest").resolve()
        if not target.is_relative_to(root) or not target.is_file():
            raise HTTPException(status_code=404, detail="evaluation_image_not_found")
        return FileResponse(str(target), media_type="image/png")

    @app.get("/api/v1/ai/suricata/status")
    def suricata_fleet_status() -> dict[str, Any]:
        statuses: dict[str, Any] = {}
        for node_id, base in node_endpoints.items():
            try:
                statuses[node_id] = _http_get_json(f"{base}/api/v1/ai/rules/status", timeout=3.0)
            except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError) as exc:
                statuses[node_id] = {"node_id": node_id, "status": "offline", "error": str(exc)}
        return {"nodes": statuses}

    return app


app = create_app()


if __name__ == "__main__":
    import uvicorn

    cfg = AiConfig.from_env()
    uvicorn.run(app, host=cfg.service_host, port=cfg.service_port)
