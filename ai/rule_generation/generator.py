"""Evidence-grounded Suricata rule candidate generator (dedicated AI SID range)."""

from __future__ import annotations

import hashlib
import ipaddress
import re
from typing import Any

from ai.config import AI_SID_MAX, AI_SID_MIN


def _sanitize_msg(text: str, max_len: int = 120) -> str:
    cleaned = re.sub(r'[^A-Za-z0-9 ._:/()\-]+', " ", str(text or "")).strip()
    cleaned = re.sub(r"\s+", " ", cleaned)
    if len(cleaned) < 4:
        cleaned = "AI Generated Suspicious Activity"
    return cleaned[:max_len]


def _normalize_ip(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    raw = value.strip()
    if not raw:
        return None
    try:
        return str(ipaddress.ip_address(raw))
    except ValueError:
        return None


def _normalize_port(value: Any) -> str:
    if value is None:
        return "any"
    raw = str(value).strip()
    if raw.isdigit() and 1 <= int(raw) <= 65535:
        return str(int(raw))
    return "any"


def _normalize_proto(value: Any) -> str:
    raw = str(value or "tcp").strip().lower()
    if raw in {"tcp", "udp", "icmp", "ip", "http", "tls", "dns"}:
        return raw
    return "tcp"


def _sanitize_uri_content(uri: Any) -> str | None:
    if not isinstance(uri, str):
        return None
    raw = uri.strip()
    if not raw.startswith("/") or len(raw) < 2:
        return None
    path_only = raw.split("?", 1)[0][:64]
    if not re.fullmatch(r"[A-Za-z0-9._/\-]+", path_only):
        return None
    return path_only


def allocate_sid(
    seed: str,
    existing_sids: set[int] | None = None,
    *,
    sid_min: int = AI_SID_MIN,
    sid_max: int = AI_SID_MAX,
) -> int:
    """Allocate a deterministic collision-free SID inside [sid_min, sid_max]."""
    used = existing_sids or set()
    span = sid_max - sid_min + 1
    if span <= 0:
        raise ValueError("invalid_sid_range")
    base = int.from_bytes(hashlib.sha256(seed.encode("utf-8")).digest()[:8], "big") % span
    for offset in range(min(span, 1000)):
        candidate = sid_min + ((base + offset) % span)
        if candidate not in used:
            return candidate
    raise RuntimeError("ai_sid_space_exhausted")


def build_candidate_rule(
    *,
    system1: dict[str, Any],
    evidence: dict[str, Any],
    rule_id: str,
    revision: int = 1,
    existing_sids: set[int] | None = None,
    allow_drop_rules: bool = False,
    sid_min: int = AI_SID_MIN,
    sid_max: int = AI_SID_MAX,
) -> dict[str, Any]:
    """Generate a real Suricata-compatible rule grounded ONLY in observed indicators."""
    indicators = system1.get("indicators") if isinstance(system1.get("indicators"), dict) else {}
    src_ip = _normalize_ip(indicators.get("src_ip") or evidence.get("src_ip") or evidence.get("source_ip"))
    dst_ip = _normalize_ip(indicators.get("dst_ip") or evidence.get("dst_ip") or evidence.get("destination_ip"))
    dst_port = _normalize_port(indicators.get("dst_port") or evidence.get("dst_port") or evidence.get("destination_port"))
    proto = _normalize_proto(indicators.get("proto") or evidence.get("proto") or evidence.get("protocol"))
    uri_path = _sanitize_uri_content(indicators.get("uri_path") or evidence.get("uri_path"))
    attack_category = str(system1.get("attack_category") or evidence.get("attack_category") or "anomaly").upper()

    if not src_ip and not dst_ip and not uri_path:
        raise ValueError("insufficient_grounded_indicators_for_rule")

    # Never invent a target host when only source is known; keep direction safe.
    header_src = src_ip or "any"
    header_dst = dst_ip or "any"

    requested_action = str(system1.get("recommended_action") or "alert").strip().lower()
    action = "drop" if (requested_action == "drop" and allow_drop_rules and src_ip is not None) else "alert"

    if uri_path and proto in {"tcp", "http"}:
        proto = "http"

    sid = allocate_sid(f"{rule_id}:{revision}:{attack_category}:{header_src}:{header_dst}:{dst_port}", existing_sids, sid_min=sid_min, sid_max=sid_max)

    msg = _sanitize_msg(f"IPS AI [{attack_category}] {system1.get('rule_name') or 'Detected Threat'}")
    options = [f'msg:"{msg}"']
    if proto in {"tcp", "http"}:
        options.append("flow:to_server,established")

    classtype = "misc-attack"
    if "SQL" in attack_category:
        classtype = "web-application-attack"
        if uri_path:
            options.append(f'http.uri; content:"{uri_path}"; startswith;')
        options.append("threshold:type limit,track by_src,count 1,seconds 10")
    elif "BRUTE" in attack_category:
        classtype = "attempted-admin"
        if uri_path:
            options.append(f'http.uri; content:"{uri_path}"; startswith;')
        options.append("threshold:type threshold,track by_src,count 5,seconds 30")
    elif "DOS" in attack_category or "DDOS" in attack_category:
        classtype = "denial-of-service"
        if uri_path:
            options.append(f'http.uri; content:"{uri_path}"; startswith;')
        options.append("threshold:type threshold,track by_dst,count 20,seconds 10")
    elif "SCAN" in attack_category:
        classtype = "attempted-recon"
        options.append("threshold:type threshold,track by_src,count 10,seconds 10")
    elif "BOTNET" in attack_category:
        classtype = "trojan-activity"
        options.append("threshold:type limit,track by_src,count 1,seconds 30")
    elif "WEB" in attack_category:
        classtype = "web-application-attack"
        if uri_path:
            options.append(f'http.uri; content:"{uri_path}"; startswith;')
        options.append("threshold:type limit,track by_src,count 1,seconds 10")
    else:
        if uri_path:
            options.append(f'http.uri; content:"{uri_path}"; startswith;')
        options.append("threshold:type limit,track by_src,count 1,seconds 30")

    options.append(f"classtype:{classtype}")
    options.append(f"sid:{sid}")
    options.append(f"rev:{max(1, int(revision))}")

    rule_text = f"{action} {proto} {header_src} any -> {header_dst} {dst_port} ({'; '.join(options)};)"
    return {
        "rule_id": rule_id,
        "rule_name": msg,
        "sid": sid,
        "revision": max(1, int(revision)),
        "action": action,
        "proto": proto,
        "src_ip": header_src,
        "dst_ip": header_dst,
        "dst_port": dst_port,
        "classtype": classtype,
        "attack_type": attack_category,
        "rule_content": rule_text,
        "grounded_indicators": {
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "dst_port": dst_port,
            "proto": proto,
            "uri_path": uri_path,
        },
    }
