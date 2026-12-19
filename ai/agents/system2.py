"""System 2 Agent — deep verification, false-positive analysis, and risk gating."""

from __future__ import annotations

import json
import time
from typing import Any

from ai.ollama_client import OllamaClient, OllamaError


SYSTEM2_PROMPT = (
    "You are System 2, an independent security reviewer in a distributed IPS pipeline. "
    "Do NOT blindly trust System 1. Critically examine the candidate Suricata rule, its validation "
    "results, and the original alert evidence. Check for false positives, overly broad blocking "
    "risk to legitimate traffic, rule accuracy, and confidence. "
    "Respond strictly with ONE JSON object containing keys: "
    "decision (APPROVE|REJECT|NEEDS_REVIEW), "
    "confidence (number between 0.0 and 1.0), "
    "risk_level (LOW|MEDIUM|HIGH), "
    "false_positive_risk (LOW|MEDIUM|HIGH), "
    "blocks_legitimate_traffic (boolean), "
    "rationale (2-3 concise sentences explaining your verdict)."
)

ALLOWED_DECISIONS = frozenset({"APPROVE", "REJECT", "NEEDS_REVIEW"})
ALLOWED_RISK = frozenset({"LOW", "MEDIUM", "HIGH"})


class System2Agent:
    """Deep security analyzer & skeptical reviewer for candidate IPS rules."""

    def __init__(self, ollama: OllamaClient, *, min_confidence: float = 0.65) -> None:
        self.ollama = ollama
        self.min_confidence = min_confidence

    def verify(
        self,
        *,
        candidate: dict[str, Any],
        validation: dict[str, Any],
        system1: dict[str, Any],
        evidence: dict[str, Any],
        allow_deterministic_fallback: bool = False,
    ) -> dict[str, Any]:
        # Hard deterministic pre-checks that LLM can NEVER override.
        hard_reject_reasons: list[str] = []
        if not validation.get("valid"):
            hard_reject_reasons.append("static_validation_failed")
        if validation.get("duplicate"):
            hard_reject_reasons.append("duplicate_rule")
        if candidate.get("action") == "drop" and candidate.get("src_ip") in {"any", "$EXTERNAL_NET", "$HOME_NET"}:
            hard_reject_reasons.append("broad_drop_rule_unsafe")
        if candidate.get("src_ip") == "any" and candidate.get("dst_ip") == "any" and candidate.get("dst_port") == "any":
            hard_reject_reasons.append("wildcard_rule_rejected")

        payload = {
            "rule_content": candidate.get("rule_content"),
            "rule_metadata": {
                "sid": candidate.get("sid"),
                "action": candidate.get("action"),
                "attack_type": candidate.get("attack_type"),
                "src_ip": candidate.get("src_ip"),
                "dst_ip": candidate.get("dst_ip"),
                "dst_port": candidate.get("dst_port"),
            },
            "validation": validation,
            "system1_summary": system1.get("summary"),
            "evidence": evidence,
        }

        started = time.perf_counter()
        llm_used = False
        llm_error: str | None = None
        parsed: dict[str, Any] = {}
        latency_ms = 0.0
        try:
            parsed, latency_ms = self.ollama.chat_json(
                system_prompt=SYSTEM2_PROMPT,
                user_prompt=json.dumps(payload, ensure_ascii=False),
                temperature=0.05,
                num_predict=384,
            )
            llm_used = True
        except OllamaError as exc:
            llm_error = f"{exc.code}: {exc.message}"
            if not allow_deterministic_fallback:
                raise
            latency_ms = round((time.perf_counter() - started) * 1000.0, 2)

        raw_conf = parsed.get("confidence")
        try:
            confidence = float(raw_conf) if raw_conf is not None else self._baseline_confidence(candidate, validation, evidence)
        except (TypeError, ValueError):
            confidence = self._baseline_confidence(candidate, validation, evidence)
        confidence = round(min(1.0, max(0.0, confidence)), 4)

        raw_decision = str(parsed.get("decision") or ("APPROVE" if confidence >= self.min_confidence else "NEEDS_REVIEW")).strip().upper()
        decision = raw_decision if raw_decision in ALLOWED_DECISIONS else "NEEDS_REVIEW"

        risk_level = str(parsed.get("risk_level") or ("HIGH" if candidate.get("action") == "drop" else "LOW")).strip().upper()
        if risk_level not in ALLOWED_RISK:
            risk_level = "MEDIUM"
        fp_risk = str(parsed.get("false_positive_risk") or "LOW").strip().upper()
        if fp_risk not in ALLOWED_RISK:
            fp_risk = "MEDIUM"
        blocks_legit = bool(parsed.get("blocks_legitimate_traffic", False))

        # Enforce hard safety overrides regardless of LLM response.
        if hard_reject_reasons:
            decision = "REJECT"
            risk_level = "HIGH"
            confidence = min(confidence, 0.30)
        elif blocks_legit or fp_risk == "HIGH":
            decision = "REJECT"
            risk_level = "HIGH"
        elif confidence < self.min_confidence and decision == "APPROVE":
            decision = "NEEDS_REVIEW"

        rationale = str(
            parsed.get("rationale")
            or (
                f"Rejected by deterministic safety checks: {', '.join(hard_reject_reasons)}."
                if hard_reject_reasons
                else f"Rule syntax valid and grounded (confidence={confidence:.2f}, risk={risk_level})."
            )
        ).strip()[:450]

        return {
            "agent": "system2",
            "model": self.ollama.model if llm_used else None,
            "llm_used": llm_used,
            "llm_error": llm_error,
            "latency_ms": latency_ms,
            "decision": decision,
            "confidence": confidence,
            "risk_level": risk_level,
            "false_positive_risk": fp_risk,
            "blocks_legitimate_traffic": blocks_legit,
            "hard_reject_reasons": hard_reject_reasons,
            "rationale": rationale,
        }

    @staticmethod
    def _baseline_confidence(
        candidate: dict[str, Any], validation: dict[str, Any], evidence: dict[str, Any]
    ) -> float:
        if not validation.get("valid"):
            return 0.1
        score = 0.60
        if candidate.get("src_ip") not in {None, "any"}:
            score += 0.15
        if candidate.get("dst_port") not in {None, "any"}:
            score += 0.10
        src_conf = evidence.get("confidence") or evidence.get("ensemble_probability")
        if src_conf is not None:
            try:
                score = min(0.95, (score + float(src_conf)) / 2.0)
            except (TypeError, ValueError):
                pass
        return round(min(0.95, max(0.0, score)), 4)
