"""LangGraph StateGraph orchestrating the Phase 2 distributed IPS rule workflow.

Graph 1 (Proposal Pipeline):
  collect_alert -> deduplicate_check -> system1_analyze -> generate_rule
  -> validate_rule -> system2_verify -> risk_assessment -> submit_consensus | record_rejected

Graph 2 (Consensus-Gated Deployment Pipeline):
  verify_consensus -> record_fabric -> deploy_suricata -> notify_dashboard
  (Refuses to proceed unless ALL participating nodes approved the exact rule version hash.)
"""

from __future__ import annotations

import hashlib
import time
import uuid
from datetime import datetime, timezone
from typing import Any, Callable, TypedDict

from ai.agents.system1 import System1Agent
from ai.agents.system2 import System2Agent
from ai.consensus.manager import RuleConsensusManager
from ai.rule_generation.generator import build_candidate_rule
from ai.rule_validation.validator import compute_rule_hash, validate_ai_rule


class RuleWorkflowState(TypedDict, total=False):
    run_id: str
    started_at: str
    alert: dict[str, Any]
    source_alert_id: str
    node_id: str
    allow_deterministic_fallback: bool
    recurring_count: int
    existing_sids: set[int]
    existing_hashes: set[str]
    existing_fingerprints: set[str]
    duplicate: bool
    duplicate_reason: str
    system1: dict[str, Any]
    candidate: dict[str, Any]
    validation: dict[str, Any]
    system2: dict[str, Any]
    risk_verdict: str
    rule_id: str
    version: int
    proposal: dict[str, Any]
    status: str
    error: str
    steps: list[dict[str, Any]]


class DeploymentWorkflowState(TypedDict, total=False):
    run_id: str
    rule_id: str
    version: int
    rule_hash: str
    proposal: dict[str, Any]
    consensus_verified: bool
    fabric_tx_id: str | None
    deploy_result: dict[str, Any]
    dashboard_notified: bool
    status: str
    error: str
    steps: list[dict[str, Any]]


def _append_step(state: dict[str, Any], name: str, status: str, detail: str = "") -> list[dict[str, Any]]:
    steps = list(state.get("steps") or [])
    steps.append(
        {
            "step": name,
            "status": status,
            "detail": detail[:240],
            "timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        }
    )
    return steps


def _deterministic_rule_id(alert_id: str, attack_category: str, src_ip: str | None, dst_port: str) -> str:
    seed = f"{alert_id}|{attack_category}|{src_ip or 'any'}|{dst_port}"
    return f"ai-{hashlib.sha256(seed.encode('utf-8')).hexdigest()[:12]}"


class IpsRuleWorkflow:
    """Real LangGraph StateGraph coordinating System 1, generation, validation, System 2, and consensus."""

    def __init__(
        self,
        *,
        system1: System1Agent,
        system2: System2Agent,
        consensus: RuleConsensusManager,
        node_id: str,
        allow_drop_rules: bool = False,
        min_confidence: float = 0.65,
        sid_min: int = 9_500_000,
        sid_max: int = 9_899_999,
        suricata_test_fn: Callable[[str], tuple[bool, str]] | None = None,
        broadcast_proposal_fn: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
        fabric_record_fn: Callable[[str, dict[str, Any]], str | None] | None = None,
        deploy_suricata_fn: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
        notify_dashboard_fn: Callable[[dict[str, Any]], None] | None = None,
    ) -> None:
        self.system1 = system1
        self.system2 = system2
        self.consensus = consensus
        self.node_id = node_id
        self.allow_drop_rules = allow_drop_rules
        self.min_confidence = min_confidence
        self.sid_min = sid_min
        self.sid_max = sid_max
        self.suricata_test_fn = suricata_test_fn
        self.broadcast_proposal_fn = broadcast_proposal_fn
        self.fabric_record_fn = fabric_record_fn
        self.deploy_suricata_fn = deploy_suricata_fn
        self.notify_dashboard_fn = notify_dashboard_fn

        from langgraph.graph import END, StateGraph

        self._end = END
        self.proposal_graph = self._compile_proposal_graph(StateGraph, END)
        self.deployment_graph = self._compile_deployment_graph(StateGraph, END)

    def _compile_proposal_graph(self, StateGraph, END):
        graph = StateGraph(RuleWorkflowState)

        graph.add_node("collect_alert", self._collect_alert)
        graph.add_node("deduplicate_check", self._deduplicate_check)
        graph.add_node("system1_analyze", self._system1_analyze)
        graph.add_node("generate_rule", self._generate_rule)
        graph.add_node("validate_rule", self._validate_rule)
        graph.add_node("system2_verify", self._system2_verify)
        graph.add_node("risk_assessment", self._risk_assessment)
        graph.add_node("submit_consensus", self._submit_consensus)
        graph.add_node("record_rejected", self._record_rejected)

        graph.set_entry_point("collect_alert")
        graph.add_edge("collect_alert", "deduplicate_check")
        graph.add_conditional_edges(
            "deduplicate_check",
            lambda s: "duplicate" if s.get("duplicate") else "proceed",
            {"duplicate": END, "proceed": "system1_analyze"},
        )
        graph.add_conditional_edges(
            "system1_analyze",
            lambda s: "error" if s.get("error") else "ok",
            {"error": END, "ok": "generate_rule"},
        )
        graph.add_conditional_edges(
            "generate_rule",
            lambda s: "error" if s.get("error") else "ok",
            {"error": END, "ok": "validate_rule"},
        )
        graph.add_conditional_edges(
            "validate_rule",
            lambda s: "valid" if (s.get("validation") or {}).get("valid") else "invalid",
            {"valid": "system2_verify", "invalid": "record_rejected"},
        )
        graph.add_conditional_edges(
            "system2_verify",
            lambda s: "error" if s.get("error") else "ok",
            {"error": END, "ok": "risk_assessment"},
        )
        graph.add_conditional_edges(
            "risk_assessment",
            lambda s: "pass" if s.get("risk_verdict") == "PASS" else "reject",
            {"pass": "submit_consensus", "reject": "record_rejected"},
        )
        graph.add_edge("submit_consensus", END)
        graph.add_edge("record_rejected", END)
        return graph.compile()

    def _compile_deployment_graph(self, StateGraph, END):
        graph = StateGraph(DeploymentWorkflowState)
        graph.add_node("verify_consensus", self._verify_consensus)
        graph.add_node("record_fabric", self._record_fabric)
        graph.add_node("deploy_suricata", self._deploy_suricata)
        graph.add_node("notify_dashboard", self._notify_dashboard)

        graph.set_entry_point("verify_consensus")
        graph.add_conditional_edges(
            "verify_consensus",
            lambda s: "approved" if s.get("consensus_verified") else "blocked",
            {"approved": "record_fabric", "blocked": END},
        )
        graph.add_edge("record_fabric", "deploy_suricata")
        graph.add_edge("deploy_suricata", "notify_dashboard")
        graph.add_edge("notify_dashboard", END)
        return graph.compile()

    # ── Proposal graph nodes ───────────────────────────────────────────────────

    def _collect_alert(self, state: RuleWorkflowState) -> dict[str, Any]:
        alert = state.get("alert") or {}
        alert_id = str(alert.get("event_id") or alert.get("id") or alert.get("feature_record_id") or uuid.uuid4().hex[:12])
        sids, hashes, fps = self.consensus.existing_rule_sets()
        return {
            "source_alert_id": alert_id,
            "existing_sids": sids,
            "existing_hashes": hashes,
            "existing_fingerprints": fps,
            "status": "COLLECTED",
            "steps": _append_step(state, "collect_alert", "ok", f"alert_id={alert_id}"),
        }

    def _deduplicate_check(self, state: RuleWorkflowState) -> dict[str, Any]:
        alert_id = state.get("source_alert_id", "")
        existing = [p for p in self.consensus.list_proposals(limit=200) if p.get("source_alert_id") == alert_id and p["status"] not in {"REJECTED", "EXPIRED_TIMEOUT", "REVOKED"}]
        if existing:
            return {
                "duplicate": True,
                "duplicate_reason": f"active_proposal_exists:{existing[0]['rule_id']}",
                "rule_id": existing[0]["rule_id"],
                "proposal": existing[0],
                "status": "SKIPPED_DUPLICATE",
                "steps": _append_step(state, "deduplicate_check", "skipped", f"duplicate of {existing[0]['rule_id']}"),
            }
        return {
            "duplicate": False,
            "steps": _append_step(state, "deduplicate_check", "ok", "no active rule for alert"),
        }

    def _system1_analyze(self, state: RuleWorkflowState) -> dict[str, Any]:
        try:
            s1 = self.system1.analyze(
                state["alert"],
                recurring_count=int(state.get("recurring_count", 1)),
                allow_deterministic_fallback=bool(state.get("allow_deterministic_fallback", False)),
            )
            detail = f"cat={s1['attack_category']} action={s1['recommended_action']} llm={s1['llm_used']}"
            return {
                "system1": s1,
                "status": "SYSTEM1_DONE",
                "steps": _append_step(state, "system1_analyze", "ok", detail),
            }
        except Exception as exc:
            self.consensus.record_error("system1", type(exc).__name__, str(exc))
            return {
                "error": f"system1_failed:{exc}",
                "status": "FAILED",
                "steps": _append_step(state, "system1_analyze", "error", str(exc)),
            }

    def _generate_rule(self, state: RuleWorkflowState) -> dict[str, Any]:
        s1 = state["system1"]
        ind = s1.get("indicators", {})
        rule_id = _deterministic_rule_id(
            state.get("source_alert_id", ""),
            s1.get("attack_category", "OTHER"),
            ind.get("src_ip"),
            ind.get("dst_port", "any"),
        )
        try:
            candidate = build_candidate_rule(
                system1=s1,
                evidence=state["alert"],
                rule_id=rule_id,
                revision=1,
                existing_sids=state.get("existing_sids"),
                allow_drop_rules=self.allow_drop_rules,
                sid_min=self.sid_min,
                sid_max=self.sid_max,
            )
            return {
                "rule_id": rule_id,
                "version": 1,
                "candidate": candidate,
                "status": "RULE_GENERATED",
                "steps": _append_step(state, "generate_rule", "ok", f"sid={candidate['sid']} action={candidate['action']}"),
            }
        except Exception as exc:
            self.consensus.record_error("rule_generator", type(exc).__name__, str(exc))
            return {
                "error": f"rule_generation_failed:{exc}",
                "status": "FAILED",
                "steps": _append_step(state, "generate_rule", "error", str(exc)),
            }

    def _validate_rule(self, state: RuleWorkflowState) -> dict[str, Any]:
        candidate = state["candidate"]
        val = validate_ai_rule(
            candidate["rule_content"],
            evidence=state["alert"],
            existing_sids=state.get("existing_sids"),
            existing_hashes=state.get("existing_hashes"),
            existing_fingerprints=state.get("existing_fingerprints"),
            allow_drop_rules=self.allow_drop_rules,
            sid_min=self.sid_min,
            sid_max=self.sid_max,
            suricata_test_fn=self.suricata_test_fn,
        )
        val_dict = val.to_dict()
        return {
            "validation": val_dict,
            "status": "VALIDATED" if val.valid else "VALIDATION_FAILED",
            "steps": _append_step(
                state,
                "validate_rule",
                "ok" if val.valid else "rejected",
                "valid" if val.valid else ", ".join(val.errors),
            ),
        }

    def _system2_verify(self, state: RuleWorkflowState) -> dict[str, Any]:
        try:
            s2 = self.system2.verify(
                candidate=state["candidate"],
                validation=state["validation"],
                system1=state["system1"],
                evidence=state["alert"],
                allow_deterministic_fallback=bool(state.get("allow_deterministic_fallback", False)),
            )
            detail = f"decision={s2['decision']} conf={s2['confidence']} risk={s2['risk_level']} llm={s2['llm_used']}"
            return {
                "system2": s2,
                "status": "SYSTEM2_DONE",
                "steps": _append_step(state, "system2_verify", "ok", detail),
            }
        except Exception as exc:
            self.consensus.record_error("system2", type(exc).__name__, str(exc))
            return {
                "error": f"system2_failed:{exc}",
                "status": "FAILED",
                "steps": _append_step(state, "system2_verify", "error", str(exc)),
            }

    def _risk_assessment(self, state: RuleWorkflowState) -> dict[str, Any]:
        s2 = state["system2"]
        if (
            s2["decision"] == "APPROVE"
            and float(s2["confidence"]) >= self.min_confidence
            and not s2.get("blocks_legitimate_traffic")
            and s2.get("false_positive_risk") != "HIGH"
        ):
            verdict = "PASS"
        else:
            verdict = "REJECT"
        return {
            "risk_verdict": verdict,
            "steps": _append_step(state, "risk_assessment", "ok" if verdict == "PASS" else "rejected", f"verdict={verdict}"),
        }

    def _submit_consensus(self, state: RuleWorkflowState) -> dict[str, Any]:
        candidate = state["candidate"]
        s1 = state["system1"]
        s2 = state["system2"]
        val = state["validation"]
        explanation = f"System 1: {s1['summary']} | System 2: {s2['rationale']}"
        prop_tx = None
        if self.fabric_record_fn is not None:
            try:
                prop_tx = self.fabric_record_fn(
                    "RULE_PROPOSED",
                    {
                        "rule_id": candidate["rule_id"],
                        "version": 1,
                        "revision": candidate["revision"],
                        "sid": candidate["sid"],
                        "rule_hash": val["rule_hash"],
                        "attack_type": candidate["attack_type"],
                        "origin_node_id": state["node_id"],
                    },
                )
            except Exception as exc:
                self.consensus.record_error("fabric_proposal", type(exc).__name__, str(exc))

        proposal = self.consensus.submit_proposal(
            rule_id=candidate["rule_id"],
            version=1,
            revision=candidate["revision"],
            sid=candidate["sid"],
            rule_name=candidate["rule_name"],
            attack_type=candidate["attack_type"],
            generated_by=state["node_id"],
            confidence=float(s2["confidence"]),
            risk_level=str(s2["risk_level"]),
            rule_content=candidate["rule_content"],
            source_alert_id=state.get("source_alert_id"),
            source_evidence=state["alert"],
            system1=s1,
            system2=s2,
            validation=val,
            explanation=explanation,
            initial_status="PENDING_CONSENSUS",
            fabric_proposal_tx_id=prop_tx,
        )
        broadcast_detail = "local_only"
        if self.broadcast_proposal_fn is not None:
            try:
                b_res = self.broadcast_proposal_fn(proposal)
                broadcast_detail = f"sent={len(b_res.get('delivered', []))}"
            except Exception as exc:
                self.consensus.record_error("broadcast", type(exc).__name__, str(exc))
                broadcast_detail = f"broadcast_error:{exc}"
        return {
            "proposal": proposal,
            "status": "PENDING_CONSENSUS",
            "steps": _append_step(state, "submit_consensus", "ok", f"rule_id={proposal['rule_id']} {broadcast_detail}"),
        }

    def _record_rejected(self, state: RuleWorkflowState) -> dict[str, Any]:
        candidate = state.get("candidate") or {}
        s1 = state.get("system1") or {}
        s2 = state.get("system2") or {"decision": "REJECT", "confidence": 0.0, "risk_level": "HIGH", "rationale": "Failed static validation"}
        val = state.get("validation") or {"valid": False, "errors": ["validation_not_run"]}
        if candidate.get("rule_content") and candidate.get("rule_id"):
            proposal = self.consensus.submit_proposal(
                rule_id=candidate["rule_id"],
                version=1,
                revision=int(candidate.get("revision", 1)),
                sid=int(candidate.get("sid", self.sid_min)),
                rule_name=candidate.get("rule_name", "Rejected Candidate"),
                attack_type=candidate.get("attack_type", "OTHER"),
                generated_by=state["node_id"],
                confidence=float(s2.get("confidence", 0.0)),
                risk_level=str(s2.get("risk_level", "HIGH")),
                rule_content=candidate["rule_content"],
                source_alert_id=state.get("source_alert_id"),
                source_evidence=state.get("alert", {}),
                system1=s1,
                system2=s2,
                validation=val,
                explanation=f"Rejected: {s2.get('rationale') or val.get('errors')}",
                initial_status="REJECTED",
            )
        else:
            proposal = None
        return {
            "proposal": proposal,
            "status": "REJECTED",
            "steps": _append_step(state, "record_rejected", "rejected", str(s2.get("rationale") or val.get("errors"))),
        }

    # ── Deployment graph nodes ─────────────────────────────────────────────────

    def _verify_consensus(self, state: DeploymentWorkflowState) -> dict[str, Any]:
        ok = self.consensus.is_unanimously_approved(state["rule_id"], state["version"], state["rule_hash"])
        if not ok:
            return {
                "consensus_verified": False,
                "status": "BLOCKED_NO_CONSENSUS",
                "error": "unanimous_approval_required_for_exact_rule_version",
                "steps": _append_step(state, "verify_consensus", "blocked", "unanimous approval missing"),
            }
        proposal = self.consensus.get_proposal(state["rule_id"], state["version"])
        return {
            "consensus_verified": True,
            "proposal": proposal,
            "steps": _append_step(state, "verify_consensus", "ok", f"approved={proposal['approved_nodes']}"),
        }

    def _record_fabric(self, state: DeploymentWorkflowState) -> dict[str, Any]:
        prop = state["proposal"]
        tx_id = None
        if self.fabric_record_fn is not None:
            try:
                tx_id = self.fabric_record_fn(
                    "RULE_CONSENSUS",
                    {
                        "rule_id": prop["rule_id"],
                        "version": prop["version"],
                        "revision": prop["revision"],
                        "sid": prop["sid"],
                        "rule_hash": prop["rule_hash"],
                        "origin_node_id": prop["generated_by"],
                        "status": "APPROVED",
                        "participating_nodes": prop["participating_nodes"],
                        "approved_nodes": prop["approved_nodes"],
                    },
                )
                if tx_id:
                    self.consensus.set_fabric_tx(prop["rule_id"], prop["version"], "fabric_consensus_tx_id", tx_id)
            except Exception as exc:
                self.consensus.record_error("fabric_consensus", type(exc).__name__, str(exc))
                return {
                    "fabric_tx_id": None,
                    "steps": _append_step(state, "record_fabric", "error", str(exc)),
                }
        return {
            "fabric_tx_id": tx_id,
            "steps": _append_step(state, "record_fabric", "ok", f"tx={tx_id or 'none'}"),
        }

    def _deploy_suricata(self, state: DeploymentWorkflowState) -> dict[str, Any]:
        prop = state["proposal"]
        if self.deploy_suricata_fn is None:
            return {
                "deploy_result": {"status": "NO_DEPLOYER_ATTACHED"},
                "status": "APPROVED_AWAITING_DEPLOYER",
                "steps": _append_step(state, "deploy_suricata", "skipped", "no Suricata deployer configured"),
            }
        try:
            result = self.deploy_suricata_fn(prop)
            deployed = result.get("status") == "DEPLOYED"
            self.consensus.record_deployment(
                rule_id=prop["rule_id"],
                version=prop["version"],
                node_id=self.node_id,
                status="DEPLOYED" if deployed else "FAILED",
                detail=str(result.get("detail", "")),
                fabric_tx_id=result.get("fabric_tx_id"),
            )
            return {
                "deploy_result": result,
                "status": "DEPLOYED" if deployed else "DEPLOYMENT_FAILED",
                "steps": _append_step(state, "deploy_suricata", "ok" if deployed else "error", str(result.get("detail", result.get("status")))),
            }
        except Exception as exc:
            self.consensus.record_error("suricata_deploy", type(exc).__name__, str(exc))
            self.consensus.record_deployment(
                rule_id=prop["rule_id"],
                version=prop["version"],
                node_id=self.node_id,
                status="FAILED",
                detail=str(exc),
            )
            return {
                "deploy_result": {"status": "FAILED", "detail": str(exc)},
                "status": "DEPLOYMENT_FAILED",
                "error": str(exc),
                "steps": _append_step(state, "deploy_suricata", "error", str(exc)),
            }

    def _notify_dashboard(self, state: DeploymentWorkflowState) -> dict[str, Any]:
        notified = False
        if self.notify_dashboard_fn is not None and state.get("proposal"):
            try:
                self.notify_dashboard_fn(self.consensus.get_proposal(state["rule_id"], state["version"]))
                notified = True
            except Exception as exc:
                self.consensus.record_error("dashboard_notify", type(exc).__name__, str(exc))
        return {
            "dashboard_notified": notified,
            "steps": _append_step(state, "notify_dashboard", "ok" if notified else "skipped", f"notified={notified}"),
        }

    # ── Public API ─────────────────────────────────────────────────────────────

    def run_proposal(
        self,
        alert: dict[str, Any],
        *,
        recurring_count: int = 1,
        allow_deterministic_fallback: bool = False,
    ) -> dict[str, Any]:
        run_id = f"wf-{uuid.uuid4().hex[:12]}"
        started_at = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
        result = self.proposal_graph.invoke(
            {
                "run_id": run_id,
                "started_at": started_at,
                "alert": alert,
                "node_id": self.node_id,
                "recurring_count": recurring_count,
                "allow_deterministic_fallback": allow_deterministic_fallback,
                "steps": [],
            }
        )
        self.consensus.record_workflow_run(
            run_id=run_id,
            source_alert_id=result.get("source_alert_id"),
            rule_id=result.get("rule_id"),
            status=str(result.get("status", "UNKNOWN")),
            steps=list(result.get("steps") or []),
            error=result.get("error"),
            created_at=started_at,
        )
        return result

    def run_deployment(self, rule_id: str, version: int, rule_hash: str) -> dict[str, Any]:
        run_id = f"dep-{uuid.uuid4().hex[:12]}"
        started_at = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
        result = self.deployment_graph.invoke(
            {
                "run_id": run_id,
                "rule_id": rule_id,
                "version": version,
                "rule_hash": rule_hash,
                "steps": [],
            }
        )
        self.consensus.record_workflow_run(
            run_id=run_id,
            source_alert_id=None,
            rule_id=rule_id,
            status=str(result.get("status", "UNKNOWN")),
            steps=list(result.get("steps") or []),
            error=result.get("error"),
            created_at=started_at,
        )
        return result
