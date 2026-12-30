"""Intelligent Network Management recommendation engine (recommendation-only)."""
from typing import Any, Dict


def recommend_flow_policy(
    traffic_category: str,
    risk_level: str,
    congestion_level: str,
    link_capacity_mbps: float,
    anomaly_score: float,
) -> Dict[str, Any]:
    if risk_level == "High Risk":
        return {
            "priority": "Background",
            "scheduling": "Inspection / Scavenger Queue (LE)",
            "bandwidth_suggestion": "Advisory cap at 1.0 Mbps pending manual review",
            "explanation": f"High behavioral risk with anomaly score {anomaly_score:.3f}. Note: anomaly does not confirm a cyberattack.",
            "mode": "Recommendation Only",
        }
    if traffic_category == "Interactive Traffic":
        return {
            "priority": "High Priority",
            "scheduling": "Strict Priority Queue (PQ) / Expedited Forwarding",
            "bandwidth_suggestion": f"Reserve {round(link_capacity_mbps * 0.30, 1)} Mbps low-latency floor",
            "explanation": "Delay-sensitive interactive communication requires jitter protection during congestion.",
            "mode": "Recommendation Only",
        }
    if traffic_category == "Streaming Traffic":
        cap = round(link_capacity_mbps * (0.35 if congestion_level in ("High", "Critical") else 0.45), 1)
        return {
            "priority": "Normal Priority",
            "scheduling": "Weighted Fair Queuing (WFQ)",
            "bandwidth_suggestion": f"Target {cap} Mbps adaptive bitrate share",
            "explanation": "Smooth pacing balances playback continuity with competing interactive flows.",
            "mode": "Recommendation Only",
        }
    return {
        "priority": "Background",
        "scheduling": "Best-Effort / Off-Peak Scavenger Queue",
        "bandwidth_suggestion": f"Soft cap {round(link_capacity_mbps * 0.25, 1)} Mbps during {congestion_level} load",
        "explanation": "Bulk file transfers tolerate queuing delay and can yield bandwidth when congestion rises.",
        "mode": "Recommendation Only",
    }
