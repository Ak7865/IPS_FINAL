"""System 1 Agent — fast structured indicator extraction & preliminary rule framing."""

from __future__ import annotations

import ipaddress
import time
from typing import Any

from ai.ollama_client import OllamaClient, OllamaError


SYSTEM1_PROMPT = (
    "You are System 1 of a distributed IPS security pipeline. "
    "Analyze the provided real security alert / ML detection JSON quickly and accurately. "
    "Never invent IP addresses, ports, URIs, or evidence not present in the input. "
    "Respond strictly with ONE JSON object containing keys: "
    "attack_category (string: SQLI|BRUTE_FORCE|DOS|DDOS|PORTSCAN|BOTNET|WEB_ATTACK|INFILTRATION|ML_ANOMALY|OTHER), "
    "severity (LOW|MEDIUM|HIGH|CRITICAL), "
    "rule_name (short 3-8 word label), "
    "recommended_action (alert|drop), "
    "recurring_pattern (boolean), "
    "summary (1-2 concise sentences grounded in input evidence)."
)

ALLOWED_CATEGORIES = frozenset(
    {"SQLI", "BRUTE_FORCE", "DOS", "DDOS", "PORTSCAN", "BOTNET", "WEB_ATTACK", "INFILTRATION", "ML_ANOMALY", "OTHER"}
)
ALLOWED_SEVERITIES = frozenset({"LOW", "MEDIUM", "HIGH", "CRITICAL"})


def _valid_ip(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError:
        return None


def extract_grounded_indicators(alert: dict[str, Any]) -> dict[str, Any]:
    """Deterministically extract verified indicators from Suricata EVE or ML alerts."""
    net = alert.get("network") if isinstance(alert.get("network"), dict) else {}
    src_ip = _valid_ip(alert.get("src_ip") or alert.get("source_ip") or net.get("src_ip") or net.get("source_ip"))
    dst_ip = _valid_ip(alert.get("dst_ip") or alert.get("destination_ip") or net.get("dst_ip") or net.get("destination_ip"))
    raw_port = alert.get("dst_port") or alert.get("destination_port") or net.get("dst_port") or net.get("destination_port")
    dst_port = str(int(raw_port)) if raw_port is not None and str(raw_port).isdigit() and 1 <= int(raw_port) <= 65535 else "any"
    raw_proto = str(alert.get("proto") or alert.get("protocol") or net.get("proto") or net.get("protocol") or "tcp").lower()
    proto = raw_proto if raw_proto in {"tcp", "udp", "icmp", "ip", "http", "tls", "dns"} else "tcp"
    uri_path = alert.get("uri_path") or alert.get("http_uri") or net.get("uri_path")
    signature = str(alert.get("signature") or alert.get("attack_type") or alert.get("label") or "").strip()
    detection_source = str(alert.get("detection_source") or alert.get("detected_by") or "UNKNOWN").upper()
    raw_conf = alert.get("confidence") or alert.get("ensemble_probability") or alert.get("ml_score")
    try:
        confidence = float(raw_conf) if raw_conf is not None else None
    except (TypeError, ValueError):
        confidence = None

    return {
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "dst_port": dst_port,
        "proto": proto,
        "uri_path": str(uri_path).strip()[:128] if isinstance(uri_path, str) and uri_path.strip() else None,
        "signature": signature[:180],
        "detection_source": detection_source,
        "source_confidence": confidence,
        "timestamp": alert.get("timestamp") or alert.get("event_time"),
        "flow_id": alert.get("flow_id"),
    }


def _classify_deterministic(indicators: dict[str, Any]) -> str:
    sig = str(indicators.get("signature") or "").lower()
    if "sql" in sig or "union select" in sig or "tautology" in sig:
        return "SQLI"
    if "brute" in sig or "login" in sig or "patator" in sig:
        return "BRUTE_FORCE"
    if "ddos" in sig:
        return "DDOS"
    if "dos" in sig or "flood" in sig or "high-rate" in sig:
        return "DOS"
    if "scan" in sig or "portscan" in sig:
        return "PORTSCAN"
    if "bot" in sig:
        return "BOTNET"
    if "web" in sig or "xss" in sig:
        return "WEB_ATTACK"
    if "infilt" in sig:
        return "INFILTRATION"
    if "ML" in str(indicators.get("detection_source", "")) or "anomaly" in sig or "bulkexport" in sig:
        return "ML_ANOMALY"
    return "OTHER"


class System1Agent:
    """Fast alert triage & indicator extractor powered by Ollama (lfm3:1.7b)."""

    def __init__(self, ollama: OllamaClient, *, allow_drop_rules: bool = False) -> None:
        self.ollama = ollama
        self.allow_drop_rules = allow_drop_rules

    def analyze(
        self,
        alert: dict[str, Any],
        *,
        recurring_count: int = 1,
        allow_deterministic_fallback: bool = False,
    ) -> dict[str, Any]:
        indicators = extract_grounded_indicators(alert)
        det_cat = _classify_deterministic(indicators)
        user_payload = {
            "indicators": indicators,
            "recurring_count": recurring_count,
            "allow_drop_rules": self.allow_drop_rules,
        }
        import json

        started = time.perf_counter()
        llm_used = False
        llm_error: str | None = None
        parsed: dict[str, Any] = {}
        latency_ms = 0.0
        try:
            parsed, latency_ms = self.ollama.chat_json(
                system_prompt=SYSTEM1_PROMPT,
                user_prompt=json.dumps(user_payload, ensure_ascii=False),
                temperature=0.1,
                num_predict=320,
            )
            llm_used = True
        except OllamaError as exc:
            llm_error = f"{exc.code}: {exc.message}"
            if not allow_deterministic_fallback:
                raise
            latency_ms = round((time.perf_counter() - started) * 1000.0, 2)

        raw_cat = str(parsed.get("attack_category") or det_cat).strip().upper()
        attack_category = raw_cat if raw_cat in ALLOWED_CATEGORIES else det_cat
        raw_sev = str(parsed.get("severity") or ("HIGH" if recurring_count >= 3 else "MEDIUM")).strip().upper()
        severity = raw_sev if raw_sev in ALLOWED_SEVERITIES else "MEDIUM"
        rec_action = str(parsed.get("recommended_action") or ("drop" if self.allow_drop_rules else "alert")).strip().lower()
        if rec_action not in {"alert", "drop"}:
            rec_action = "alert"
        if rec_action == "drop" and not self.allow_drop_rules:
            rec_action = "alert"

        rule_name = str(parsed.get("rule_name") or f"{attack_category} Response").strip()[:80]
        summary = str(
            parsed.get("summary")
            or f"Observed {attack_category} indicator from {indicators['src_ip'] or 'unknown'} targeting port {indicators['dst_port']}."
        ).strip()[:360]

        return {
            "agent": "system1",
            "model": self.ollama.model if llm_used else None,
            "llm_used": llm_used,
            "llm_error": llm_error,
            "latency_ms": latency_ms,
            "attack_category": attack_category,
            "severity": severity,
            "rule_name": rule_name,
            "recommended_action": rec_action,
            "recurring_pattern": bool(parsed.get("recurring_pattern", recurring_count >= 2)),
            "summary": summary,
            "indicators": indicators,
        }
