"""Risk Assessment Engine distinguishing anomaly scores, heuristics, and verified attack labels."""
from typing import Optional, Tuple


def assess_flow_risk(
    anomaly_score: float,
    is_anomaly: bool,
    pps: float,
    bps: float,
    duration: float,
    fwd_packets: int,
    bwd_packets: int,
    pps_mean: float,
    pps_std: float,
    bps_mean: float,
    bps_std: float,
    has_verified_attack_labels: bool = False,
    known_is_attack: Optional[int] = None,
) -> Tuple[float, str, Optional[float]]:
    pps_z = max(0.0, (pps - pps_mean) / max(1.0, pps_std))
    bps_z = max(0.0, (bps - bps_mean) / max(1.0, bps_std))
    asym = abs(fwd_packets - bwd_packets) / max(1, fwd_packets + bwd_packets)
    dur_penalty = min(1.0, duration / 120.0) if duration > 45.0 else 0.0
    stat = min(1.0, 0.35 * min(3.0, pps_z) / 3.0 + 0.35 * min(3.0, bps_z) / 3.0 + 0.2 * asym + 0.1 * dur_penalty)

    risk_score = round(max(0.0, min(100.0, (0.62 * anomaly_score + 0.38 * stat) * 100.0)), 1)
    if risk_score >= 66.0 or (is_anomaly and anomaly_score >= 0.65):
        level = "High Risk"
    elif risk_score >= 44.0 or is_anomaly:
        level = "Medium Risk"
    else:
        level = "Low Risk"

    attack_prob = None
    if has_verified_attack_labels and known_is_attack is not None:
        attack_prob = round(min(0.99, max(0.01, 0.72 * known_is_attack + 0.28 * anomaly_score)), 3)
    return risk_score, level, attack_prob
