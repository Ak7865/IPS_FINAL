"""Correlate packet-derived CICFlowMeter records with Suricata evidence."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any, Callable


def _protocol_number(value: Any) -> str | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return str(value)
    if not isinstance(value, str):
        return None
    normalized = value.strip().lower()
    return {"tcp": "6", "udp": "17", "icmp": "1", "icmpv6": "58"}.get(
        normalized, normalized if normalized.isdigit() else None
    )


def normalized_tuple(event: dict[str, Any]) -> tuple[tuple[str, int], tuple[str, int], str] | None:
    """Return a direction-independent transport tuple when fields are valid."""
    source_ip = event.get("src_ip")
    destination_ip = event.get("dst_ip", event.get("dest_ip"))
    source_port = event.get("src_port")
    destination_port = event.get("dst_port", event.get("dest_port"))
    protocol = _protocol_number(event.get("proto", event.get("protocol")))
    if not isinstance(source_ip, str) or not isinstance(destination_ip, str):
        return None
    if isinstance(source_port, bool) or isinstance(destination_port, bool):
        return None
    try:
        source = (source_ip.strip(), int(source_port))
        destination = (destination_ip.strip(), int(destination_port))
    except (TypeError, ValueError):
        return None
    if not source[0] or not destination[0] or not (0 <= source[1] <= 65535):
        return None
    if not (0 <= destination[1] <= 65535) or protocol is None:
        return None
    left, right = sorted((source, destination))
    return left, right, protocol


def _timestamp(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value.strip():
        return None
    normalized = value.strip()
    if normalized.endswith("Z"):
        normalized = normalized[:-1] + "+00:00"
    elif (
        len(normalized) >= 5
        and normalized[-5] in "+-"
        and normalized[-4:].isdigit()
    ):
        # Suricata commonly writes RFC3339 offsets as +0000. Normalize this
        # before fromisoformat so the gate also works on Python 3.10.
        normalized = normalized[:-2] + ":" + normalized[-2:]
    try:
        parsed = datetime.fromisoformat(normalized)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        # The node flow-meter container runs with TZ=UTC.
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _flow_interval(event: dict[str, Any]) -> tuple[datetime, datetime] | None:
    start = _timestamp(event.get("timestamp"))
    duration = event.get("flow_duration")
    if start is None or isinstance(duration, bool):
        return None
    try:
        seconds = float(duration)
    except (TypeError, ValueError):
        return None
    if seconds < 0 or seconds != seconds or seconds == float("inf"):
        return None
    return start, start + timedelta(seconds=seconds)


def _suricata_interval(event: dict[str, Any]) -> tuple[datetime, datetime] | None:
    flow = event.get("flow")
    if not isinstance(flow, dict) or not flow.get("end"):
        return None
    start = _timestamp(flow.get("start"))
    end = _timestamp(flow.get("end"))
    if start is None or end is None or end < start:
        return None
    return start, end


def correlates(
    feature_flow: dict[str, Any],
    suricata_flow: dict[str, Any],
    tolerance_seconds: float = 3.0,
) -> bool:
    """Require a complete EVE flow with matching tuple and overlapping time."""
    if suricata_flow.get("event_type") != "flow":
        return False
    if suricata_flow.get("flow_id") is None:
        return False
    if normalized_tuple(feature_flow) is None:
        return False
    if normalized_tuple(feature_flow) != normalized_tuple(suricata_flow):
        return False
    feature_interval = _flow_interval(feature_flow)
    sensor_interval = _suricata_interval(suricata_flow)
    if feature_interval is None or sensor_interval is None:
        return False
    try:
        tolerance = timedelta(seconds=max(0.0, float(tolerance_seconds)))
    except (TypeError, ValueError):
        return False
    feature_start, feature_end = feature_interval
    sensor_start, sensor_end = sensor_interval
    return feature_start <= sensor_end + tolerance and feature_end + tolerance >= sensor_start


def evaluate_and_score(
    feature_flow: dict[str, Any],
    suricata_flows: list[dict[str, Any]],
    suricata_alerts: list[dict[str, Any]],
    capture_ready: bool,
    scorer: Callable[[dict[str, Any]], dict[str, Any]] | None,
    tolerance_seconds: float = 3.0,
) -> dict[str, Any]:
    """Fail closed on missing/ambiguous inspection; invoke scorer only on no-alert."""
    feature_id = str(feature_flow.get("feature_record_id", ""))[:128] or None
    if not capture_ready:
        return {
            "outcome": "INSPECTION_INCOMPLETE",
            "ml_status": "SKIPPED",
            "reason": "capture_unhealthy",
            "feature_record_id": feature_id,
        }

    matches: dict[str, dict[str, Any]] = {}
    for event in suricata_flows:
        if correlates(feature_flow, event, tolerance_seconds):
            matches[str(event["flow_id"])] = event
    if len(matches) != 1:
        return {
            "outcome": "INSPECTION_INCOMPLETE",
            "ml_status": "SKIPPED",
            "reason": "no_suricata_flow_match" if not matches else "ambiguous_suricata_flow_match",
            "feature_record_id": feature_id,
        }

    suricata_flow_id, matched_flow = next(iter(matches.items()))
    matching_alert = next(
        (
            alert
            for alert in suricata_alerts
            if alert.get("event_type") == "alert"
            and str(alert.get("flow_id")) == suricata_flow_id
        ),
        None,
    )
    if matching_alert is not None:
        return {
            "outcome": "ALERT_MATCHED",
            "ml_status": "SUPPRESSED",
            "reason": "matching_suricata_alert",
            "suricata_flow_id": suricata_flow_id,
            "suricata_alert": matching_alert,
            "feature_record_id": feature_id,
        }

    result = {
        "outcome": "INSPECTED_NO_ALERT",
        "suricata_flow_id": suricata_flow_id,
        "feature_record_id": feature_id,
    }
    if scorer is None:
        result.update({"ml_status": "SCORER_UNAVAILABLE"})
        return result

    try:
        prediction = scorer(feature_flow)
    except Exception as exc:
        result.update({"ml_status": "SCORER_ERROR", "reason": type(exc).__name__})
        return result

    result.update(
        {
            "ml_status": "SCORED_EXPERIMENTAL",
            "feature_compatibility": "NOT_VERIFIED",
            "prediction": prediction,
        }
    )
    return result
