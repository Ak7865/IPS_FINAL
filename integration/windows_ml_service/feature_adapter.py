"""Map measured CICFlowMeter fields to the CIC-IDS2017 training contract."""

from __future__ import annotations

import math
from typing import Any


FEATURE_COLUMNS = (
    "Destination Port",
    "Flow Duration",
    "Total Fwd Packets",
    "Total Backward Packets",
    "Total Length of Fwd Packets",
    "Total Length of Bwd Packets",
    "Flow Bytes/s",
    "Flow Packets/s",
    "Fwd Packets/s",
    "Bwd Packets/s",
    "Down/Up Ratio",
)


def _finite_number(name: str, value: Any) -> float:
    try:
        result = float(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"invalid_{name}") from exc
    if not math.isfinite(result):
        raise ValueError(f"non_finite_{name}")
    return result


def _nonnegative_integer(name: str, value: Any) -> int:
    result = _finite_number(name, value)
    if result < 0 or not result.is_integer():
        raise ValueError(f"invalid_{name}")
    return int(result)


def build_model_features(flow: dict[str, Any]) -> dict[str, float | int]:
    """Build the 11 model columns using the CIC-IDS2017 CSV conventions."""

    destination_port = _nonnegative_integer("destination_port", flow["dst_port"])
    if destination_port > 65535:
        raise ValueError("invalid_destination_port")

    duration_seconds = _finite_number("flow_duration", flow["flow_duration"])
    if duration_seconds <= 0:
        raise ValueError("nonpositive_flow_duration")

    forward_packets = _nonnegative_integer("forward_packets", flow["tot_fwd_pkts"])
    backward_packets = _nonnegative_integer("backward_packets", flow["tot_bwd_pkts"])
    forward_payload_bytes = _nonnegative_integer(
        "forward_payload_bytes", flow["totlen_fwd_payload_bytes"]
    )
    backward_payload_bytes = _nonnegative_integer(
        "backward_payload_bytes", flow["totlen_bwd_payload_bytes"]
    )

    ratio = backward_packets // forward_packets if forward_packets else 0
    result: dict[str, float | int] = {
        "Destination Port": destination_port,
        "Flow Duration": duration_seconds * 1_000_000.0,
        "Total Fwd Packets": forward_packets,
        "Total Backward Packets": backward_packets,
        "Total Length of Fwd Packets": forward_payload_bytes,
        "Total Length of Bwd Packets": backward_payload_bytes,
        "Flow Bytes/s": (forward_payload_bytes + backward_payload_bytes)
        / duration_seconds,
        "Flow Packets/s": (forward_packets + backward_packets) / duration_seconds,
        "Fwd Packets/s": forward_packets / duration_seconds,
        "Bwd Packets/s": backward_packets / duration_seconds,
        # CICFlowMeter V4's training output uses integer division here.
        "Down/Up Ratio": ratio,
    }

    if any(not math.isfinite(float(value)) or float(value) < 0 for value in result.values()):
        raise ValueError("invalid_model_feature")
    return result
