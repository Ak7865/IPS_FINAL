"""Fail-closed static, safety, grounding, and duplicate validation for AI Suricata rules."""

from __future__ import annotations

import hashlib
import ipaddress
import re
from dataclasses import dataclass, field
from typing import Any, Callable

from ai.config import AI_SID_MAX, AI_SID_MIN


MAX_RULE_BYTES = 4096
ALLOWED_PROTOS = frozenset({"tcp", "udp", "icmp", "ip", "http", "tls", "dns"})
ALLOWED_ACTIONS_BASE = frozenset({"alert"})
DANGEROUS_OPTION_PATTERNS = (
    re.compile(r"\blua(?:jit)?\s*:", re.IGNORECASE),
    re.compile(r"\breplace\s*:", re.IGNORECASE),
    re.compile(r"\bxbits\s*:\s*unset", re.IGNORECASE),
    re.compile(r"[`$|;&]"),
)
HEADER_RE = re.compile(
    r"^\s*(?P<action>alert|drop|reject|pass)\s+"
    r"(?P<proto>[A-Za-z0-9_-]+)\s+"
    r"(?P<src_ip>\S+)\s+(?P<src_port>\S+)\s*->\s*"
    r"(?P<dst_ip>\S+)\s+(?P<dst_port>\S+)\s*"
    r"\((?P<options>.*)\)\s*$"
)
ANY_ADDR_TOKENS = frozenset({"any", "$EXTERNAL_NET", "$HOME_NET"})


@dataclass
class ValidationResult:
    valid: bool
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    action: str | None = None
    proto: str | None = None
    sid: int | None = None
    revision: int | None = None
    src_ip: str | None = None
    dst_ip: str | None = None
    dst_port: str | None = None
    msg: str | None = None
    rule_hash: str | None = None
    duplicate: bool = False
    suricata_test_passed: bool | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "valid": self.valid,
            "errors": list(self.errors),
            "warnings": list(self.warnings),
            "action": self.action,
            "proto": self.proto,
            "sid": self.sid,
            "revision": self.revision,
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "dst_port": self.dst_port,
            "msg": self.msg,
            "rule_hash": self.rule_hash,
            "duplicate": self.duplicate,
            "suricata_test_passed": self.suricata_test_passed,
        }


def normalize_rule_text(rule: str) -> str:
    return " ".join(rule.strip().split())


def compute_rule_hash(rule: str) -> str:
    return hashlib.sha256(normalize_rule_text(rule).encode("utf-8")).hexdigest()


def compute_semantic_fingerprint(rule: str) -> str:
    """Hash rule logic ignoring sid/rev so identical duplicate rules are caught."""
    norm = normalize_rule_text(rule)
    stripped = re.sub(r"\bsid\s*:\s*\d+\s*;", "", norm, flags=re.IGNORECASE)
    stripped = re.sub(r"\brev\s*:\s*\d+\s*;", "", stripped, flags=re.IGNORECASE)
    stripped = re.sub(r"\s+", " ", stripped).strip().lower()
    return hashlib.sha256(stripped.encode("utf-8")).hexdigest()


def _is_valid_ip_or_token(token: str) -> bool:
    if token in ANY_ADDR_TOKENS:
        return True
    try:
        ipaddress.ip_network(token, strict=False)
        return True
    except ValueError:
        return False


def _is_valid_port_or_token(token: str) -> bool:
    if token == "any":
        return True
    if token.isdigit():
        return 1 <= int(token) <= 65535
    if re.fullmatch(r"\[[0-9,]+\]", token):
        return all(p.isdigit() and 1 <= int(p) <= 65535 for p in token[1:-1].split(","))
    return False


def _extract_allowed_evidence_ips(evidence: dict[str, Any] | None) -> set[str]:
    allowed: set[str] = set()
    if not evidence:
        return allowed
    for key in ("src_ip", "dst_ip", "source_ip", "destination_ip"):
        val = evidence.get(key)
        if isinstance(val, str) and val.strip():
            allowed.add(val.strip())
    net = evidence.get("network")
    if isinstance(net, dict):
        for key in ("source_ip", "destination_ip", "src_ip", "dst_ip"):
            val = net.get(key)
            if isinstance(val, str) and val.strip():
                allowed.add(val.strip())
    return allowed


def _extract_allowed_evidence_ports(evidence: dict[str, Any] | None) -> set[str]:
    allowed: set[str] = set()
    if not evidence:
        return allowed
    for key in ("src_port", "dst_port", "source_port", "destination_port"):
        val = evidence.get(key)
        if val is not None and str(val).strip().isdigit():
            allowed.add(str(int(str(val).strip())))
    net = evidence.get("network")
    if isinstance(net, dict):
        for key in ("source_port", "destination_port", "src_port", "dst_port"):
            val = net.get(key)
            if val is not None and str(val).strip().isdigit():
                allowed.add(str(int(str(val).strip())))
    return allowed


def validate_ai_rule(
    rule: str,
    *,
    evidence: dict[str, Any] | None = None,
    existing_sids: set[int] | None = None,
    existing_hashes: set[str] | None = None,
    existing_fingerprints: set[str] | None = None,
    allow_drop_rules: bool = False,
    sid_min: int = AI_SID_MIN,
    sid_max: int = AI_SID_MAX,
    suricata_test_fn: Callable[[str], tuple[bool, str]] | None = None,
) -> ValidationResult:
    """Validate a candidate Suricata rule with fail-closed security checks."""
    res = ValidationResult(valid=False)
    if not isinstance(rule, str) or not rule.strip():
        res.errors.append("empty_rule")
        return res
    if len(rule.encode("utf-8")) > MAX_RULE_BYTES:
        res.errors.append("rule_exceeds_max_bytes")
        return res
    if any(ch in rule for ch in ("\r", "\n", "\x00")):
        res.errors.append("multiline_or_null_in_rule")
        return res

    match = HEADER_RE.fullmatch(rule)
    if not match:
        res.errors.append("invalid_suricata_rule_header")
        return res

    action = match.group("action").lower()
    proto = match.group("proto").lower()
    src_ip = match.group("src_ip")
    src_port = match.group("src_port")
    dst_ip = match.group("dst_ip")
    dst_port = match.group("dst_port")
    options = match.group("options").strip()

    res.action = action
    res.proto = proto
    res.src_ip = src_ip
    res.dst_ip = dst_ip
    res.dst_port = dst_port

    allowed_actions = set(ALLOWED_ACTIONS_BASE)
    if allow_drop_rules:
        allowed_actions.add("drop")
    if action not in allowed_actions:
        res.errors.append(f"action_not_permitted:{action}")

    if proto not in ALLOWED_PROTOS:
        res.errors.append(f"unsupported_protocol:{proto}")
    if not _is_valid_ip_or_token(src_ip):
        res.errors.append(f"invalid_src_ip:{src_ip}")
    if not _is_valid_ip_or_token(dst_ip):
        res.errors.append(f"invalid_dst_ip:{dst_ip}")
    if not _is_valid_port_or_token(src_port):
        res.errors.append(f"invalid_src_port:{src_port}")
    if not _is_valid_port_or_token(dst_port):
        res.errors.append(f"invalid_dst_port:{dst_port}")

    # Prevent shell/Lua/packet-tampering keywords inside options.
    options_without_quoted_msg = re.sub(r'msg\s*:\s*"[^"]*"', "", options, flags=re.IGNORECASE)
    for pattern in DANGEROUS_OPTION_PATTERNS:
        if pattern.search(options_without_quoted_msg.replace(";", "")):
            res.errors.append("dangerous_option_token")
            break
    if re.search(r"\blua(?:jit)?\s*:", options, flags=re.IGNORECASE):
        res.errors.append("lua_option_forbidden")
    if re.search(r"\breplace\s*:", options, flags=re.IGNORECASE):
        res.errors.append("replace_option_forbidden")

    # Balanced parentheses check inside rule options (ignoring quoted msg).
    if options_without_quoted_msg.count("(") != options_without_quoted_msg.count(")"):
        res.errors.append("unbalanced_parentheses")

    sid_matches = re.findall(r"(?:^|;)\s*sid\s*:\s*(\d+)\s*(?=;|$)", options)
    rev_matches = re.findall(r"(?:^|;)\s*rev\s*:\s*(\d+)\s*(?=;|$)", options)
    msg_matches = re.findall(r'(?:^|;)\s*msg\s*:\s*"([^"\r\n]{3,180})"\s*(?=;|$)', options)

    if len(sid_matches) != 1:
        res.errors.append("exactly_one_sid_required")
    else:
        sid = int(sid_matches[0])
        res.sid = sid
        if not (sid_min <= sid <= sid_max):
            res.errors.append(f"sid_out_of_ai_range:{sid_min}-{sid_max}")
        elif existing_sids and sid in existing_sids:
            res.errors.append(f"duplicate_sid:{sid}")
            res.duplicate = True

    if len(rev_matches) != 1:
        res.errors.append("exactly_one_rev_required")
    else:
        rev = int(rev_matches[0])
        res.revision = rev
        if rev < 1:
            res.errors.append("invalid_revision")

    if len(msg_matches) != 1:
        res.errors.append("valid_msg_required")
    else:
        res.msg = msg_matches[0]

    # Broad rule protection: forbid wildcard any->any rules without tight matching clauses.
    has_content = bool(re.search(r"\b(?:content|pcre|http\.uri|http\.host)\s*:", options, re.IGNORECASE))
    has_threshold = bool(re.search(r"\bthreshold\s*:", options, re.IGNORECASE))
    is_wildcard_src = src_ip in ANY_ADDR_TOKENS
    is_wildcard_dst = dst_ip in ANY_ADDR_TOKENS
    is_wildcard_port = dst_port == "any"
    if is_wildcard_src and is_wildcard_dst and is_wildcard_port and not has_content:
        res.errors.append("rule_too_broad_wildcard")
    if action == "drop" and is_wildcard_src and is_wildcard_dst and not (has_content or has_threshold):
        res.errors.append("drop_rule_too_broad")
    if action == "drop" and is_wildcard_src and is_wildcard_dst and is_wildcard_port:
        res.errors.append("drop_rule_wildcard_all_ports_forbidden")

    # Evidence grounding: never allow invented concrete IPs or destination ports.
    if evidence:
        allowed_ips = _extract_allowed_evidence_ips(evidence)
        allowed_ports = _extract_allowed_evidence_ports(evidence)
        if src_ip not in ANY_ADDR_TOKENS and allowed_ips:
            src_base = src_ip.split("/", 1)[0]
            if src_base not in allowed_ips:
                res.errors.append(f"ungrounded_src_ip:{src_ip}")
        if dst_ip not in ANY_ADDR_TOKENS and allowed_ips:
            dst_base = dst_ip.split("/", 1)[0]
            if dst_base not in allowed_ips:
                res.errors.append(f"ungrounded_dst_ip:{dst_ip}")
        if dst_port != "any" and allowed_ports and dst_port not in allowed_ports:
            res.errors.append(f"ungrounded_dst_port:{dst_port}")

    if not has_content and not has_threshold:
        res.warnings.append("no_content_or_threshold_clause")

    rule_hash = compute_rule_hash(rule)
    semantic_fp = compute_semantic_fingerprint(rule)
    res.rule_hash = rule_hash
    if existing_hashes and rule_hash in existing_hashes:
        res.errors.append("duplicate_rule_hash")
        res.duplicate = True
    elif existing_fingerprints and semantic_fp in existing_fingerprints:
        res.errors.append("duplicate_rule_semantic")
        res.duplicate = True

    if not res.errors and suricata_test_fn is not None:
        ok, detail = suricata_test_fn(rule)
        res.suricata_test_passed = bool(ok)
        if not ok:
            res.errors.append(f"suricata_syntax_test_failed:{detail[:200]}")

    res.valid = len(res.errors) == 0
    return res
