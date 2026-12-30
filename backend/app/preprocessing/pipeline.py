"""Reusable Pandas preprocessing pipeline for ISCX VPN-nonVPN 2016, CIC-IDS2017, and NETRA CSVs.

Enforces strict separation between:
1. Application traffic classification labels (Interactive / Streaming / File Transfer / Unknown)
2. Security / intrusion labels (BENIGN / DDoS / PortScan / etc. -> is_known_attack 0 / 1 / None)

Never silently maps unknown or attack labels to Interactive Traffic.
"""
from collections import Counter
from typing import Any, Dict, List, Optional, Tuple
import numpy as np
import pandas as pd
from app.core.config import FLOW_FEATURES

PROTO_MAP = {
    "TCP": 0, "UDP": 1, "ICMP": 2, "TLS": 3, "HTTPS": 3,
    "QUIC": 4, "DNS": 5, "HTTP": 6, "SSH": 7, "FTP": 8,
}

# Explicit application traffic category mappings ONLY (NO security labels like BENIGN or DDoS!)
TRAFFIC_LABEL_MAP: Dict[str, str] = {
    "interactive": "Interactive Traffic",
    "interactive traffic": "Interactive Traffic",
    "voip": "Interactive Traffic",
    "chat": "Interactive Traffic",
    "browsing": "Interactive Traffic",
    "web": "Interactive Traffic",
    "ssh": "Interactive Traffic",
    "rdp": "Interactive Traffic",
    "dns": "Interactive Traffic",
    "gaming": "Interactive Traffic",
    "vpn voip": "Interactive Traffic",
    "vpn chat": "Interactive Traffic",
    "vpn browsing": "Interactive Traffic",
    "streaming": "Streaming Traffic",
    "streaming traffic": "Streaming Traffic",
    "video": "Streaming Traffic",
    "audio": "Streaming Traffic",
    "youtube": "Streaming Traffic",
    "netflix": "Streaming Traffic",
    "vimeo": "Streaming Traffic",
    "spotify": "Streaming Traffic",
    "vpn streaming": "Streaming Traffic",
    "file transfer": "File Transfer Traffic",
    "file transfer traffic": "File Transfer Traffic",
    "file": "File Transfer Traffic",
    "ft": "File Transfer Traffic",
    "ftp": "File Transfer Traffic",
    "sftp": "File Transfer Traffic",
    "p2p": "File Transfer Traffic",
    "torrent": "File Transfer Traffic",
    "download": "File Transfer Traffic",
    "upload": "File Transfer Traffic",
    "vpn ft": "File Transfer Traffic",
    "vpn p2p": "File Transfer Traffic",
    "mail": "File Transfer Traffic",
    "email": "File Transfer Traffic",
    "vpn email": "File Transfer Traffic",
}

SECURITY_BENIGN_LABELS = {"benign", "normal", "legitimate", "clean"}
ATTACK_KEYWORDS = (
    "ddos", "dos", "scan", "portscan", "brute", "bot", "infiltration",
    "web attack", "xss", "sql", "heartbleed", "patator", "exploit", "attack",
    "malware", "flood",
)

# Canonical column aliases for CIC-IDS2017, ISCX VPN-nonVPN 2016, and NETRA CSV exports
CSV_COLUMN_ALIASES: Dict[str, List[str]] = {
    "src_ip": ["src_ip", "source ip", "source_ip", "srcip", "src addr"],
    "dst_ip": ["dst_ip", "destination ip", "destination_ip", "dstip", "dst addr"],
    "src_port": ["src_port", "source port", "source_port", "srcport"],
    "dst_port": ["dst_port", "destination port", "destination_port", "dstport"],
    "protocol": ["protocol", "proto"],
    "timestamp": ["timestamp", "time", "flow_start", "start_time"],
    "flow_duration": ["flow_duration", "flow duration", "duration"],
    "fwd_packets": ["fwd_packets", "total fwd packets", "tot fwd pkts", "fwd_pkts", "packet_count_fwd"],
    "bwd_packets": ["bwd_packets", "total backward packets", "tot bwd pkts", "bwd_pkts", "packet_count_bwd"],
    "bytes_in": ["bytes_in", "total length of bwd packets", "bwd_bytes", "in_bytes"],
    "bytes_out": ["bytes_out", "total length of fwd packets", "fwd_bytes", "out_bytes"],
    "total_bytes": ["total_bytes", "bytes_transferred", "bytes"],
    "avg_packet_size": ["avg_packet_size", "average packet size", "pkt_len_mean", "mean_pkt_len"],
    "bytes_per_sec": ["bytes_per_sec", "flow bytes/s", "bytes_s", "throughput"],
    "packets_per_sec": ["packets_per_sec", "flow packets/s", "packets_s", "pps"],
    "iat_mean": ["iat_mean", "flow iat mean", "mean_iat", "inter_arrival_time"],
    "label": ["label", "traffic_category", "category", "class", "true_category"],
}

CORE_NUMERIC_FEATURES = {
    "flow_duration", "fwd_packets", "bwd_packets", "total_bytes",
    "bytes_in", "bytes_out", "avg_packet_size", "bytes_per_sec",
    "packets_per_sec", "iat_mean",
}


def map_label_to_category(raw_label: str) -> str:
    """Map an explicit application traffic label; return 'Unknown' for unsupported or security-only labels."""
    if raw_label is None:
        return "Unknown"
    key = str(raw_label).strip().lower().replace("_", " ").replace("-", " ")
    if not key:
        return "Unknown"
    # Security-only labels (BENIGN / DDoS / PortScan / etc.) are NOT application categories
    if key in SECURITY_BENIGN_LABELS or any(kw in key for kw in ATTACK_KEYWORDS):
        return "Unknown"
    if key in TRAFFIC_LABEL_MAP:
        return TRAFFIC_LABEL_MAP[key]
    for rule, cat in TRAFFIC_LABEL_MAP.items():
        # Match whole token / phrase boundary rather than arbitrary substring collisions
        if f" {rule} " in f" {key} ":
            return cat
    return "Unknown"


def map_security_label(raw_label: str) -> Optional[int]:
    """Return 1 for known attack labels, 0 for explicit benign/normal labels, None if unlabeled/ambiguous."""
    if raw_label is None:
        return None
    key = str(raw_label).strip().lower().replace("_", " ").replace("-", " ")
    if not key:
        return None
    if any(kw in key for kw in ATTACK_KEYWORDS):
        return 1
    if key in SECURITY_BENIGN_LABELS or key in ("normal interactive", "normal streaming", "normal filetransfer"):
        return 0
    return None


def resolve_column_aliases(columns: List[str]) -> Dict[str, str]:
    """Resolve incoming CSV headers to canonical NETRA feature names."""
    lower_map = {c.strip().lower(): c for c in columns}
    lower_underscore = {c.strip().lower().replace("_", " "): c for c in columns}
    resolved: Dict[str, str] = {}
    for canonical, aliases in CSV_COLUMN_ALIASES.items():
        for alias in aliases:
            if alias in lower_map:
                resolved[canonical] = lower_map[alias]
                break
            norm = alias.replace("_", " ")
            if norm in lower_underscore:
                resolved[canonical] = lower_underscore[norm]
                break
    return resolved


def clean_flow_dataframe(df: pd.DataFrame) -> Tuple[pd.DataFrame, Dict[str, Any]]:
    """Validate schema, map CIC-IDS2017/ISCX aliases, separate labels, clean missing/infinite values, deduplicate."""
    if df is None or len(df.columns) == 0:
        raise ValueError("Dataset has no columns.")
    raw_rows = len(df)
    if raw_rows == 0:
        raise ValueError("Dataset contains headers but zero data rows.")

    col_map = resolve_column_aliases(list(df.columns))
    matched_numeric = sorted([k for k in col_map.keys() if k in CORE_NUMERIC_FEATURES])
    if len(matched_numeric) < 3:
        raise ValueError(
            f"Incompatible dataset schema: matched only {len(matched_numeric)} flow feature(s) "
            f"({', '.join(matched_numeric) or 'none'}). At least 3 core numeric flow columns are required "
            f"(e.g. flow_duration, fwd_packets, bwd_packets, total_bytes, avg_packet_size, bytes_per_sec, packets_per_sec, iat_mean). "
            f"Detected columns: {', '.join(list(df.columns)[:12])}"
        )

    out = pd.DataFrame(index=df.index)
    for canonical, src_col in col_map.items():
        out[canonical] = df[src_col]

    out.replace([np.inf, -np.inf], np.nan, inplace=True)
    before_dedup = len(out)
    out.drop_duplicates(inplace=True)
    duplicates_removed = before_dedup - len(out)

    # Convert numeric features strictly; derive totals cleanly when possible
    missing_count = 0
    for col in ("flow_duration", "fwd_packets", "bwd_packets", "bytes_in", "bytes_out", "total_bytes",
                "avg_packet_size", "bytes_per_sec", "packets_per_sec", "iat_mean"):
        if col in out.columns:
            out[col] = pd.to_numeric(out[col], errors="coerce")
            missing_count += int(out[col].isna().sum())

    # Convert CIC-IDS2017 microsecond duration if median clearly exceeds 10,000
    if "flow_duration" in out.columns and out["flow_duration"].notna().any():
        if float(out["flow_duration"].median()) > 10000:
            out["flow_duration"] = out["flow_duration"] / 1_000_000.0
    if "iat_mean" in out.columns and out["iat_mean"].notna().any():
        if float(out["iat_mean"].median()) > 50000:
            out["iat_mean"] = out["iat_mean"] / 1000.0

    # Drop rows where every matched core numeric feature is missing/invalid
    invalid_mask = out[matched_numeric].isna().all(axis=1)
    invalid_rows = int(invalid_mask.sum())
    if invalid_rows > 0:
        out = out.loc[~invalid_mask].copy()
    if len(out) == 0:
        raise ValueError("Dataset contains zero valid flow rows after rejecting invalid records.")

    # Derive missing secondary columns honestly from present flow counts/bytes
    if "fwd_packets" not in out.columns:
        out["fwd_packets"] = 1.0
    if "bwd_packets" not in out.columns:
        out["bwd_packets"] = 0.0
    pkts = (out["fwd_packets"].fillna(0) + out["bwd_packets"].fillna(0)).clip(lower=1.0)
    if "total_bytes" not in out.columns:
        if "bytes_in" in out.columns or "bytes_out" in out.columns:
            out["total_bytes"] = out.get("bytes_in", 0.0).fillna(0) + out.get("bytes_out", 0.0).fillna(0)
        elif "avg_packet_size" in out.columns:
            out["total_bytes"] = out["avg_packet_size"].fillna(0) * pkts
        else:
            out["total_bytes"] = 0.0
    if "flow_duration" not in out.columns:
        out["flow_duration"] = 1.0
    dur = out["flow_duration"].fillna(out["flow_duration"].median() if out["flow_duration"].notna().any() else 1.0).clip(lower=0.001)
    if "avg_packet_size" not in out.columns:
        out["avg_packet_size"] = out["total_bytes"].fillna(0) / pkts
    if "bytes_per_sec" not in out.columns:
        out["bytes_per_sec"] = out["total_bytes"].fillna(0) / dur
    if "packets_per_sec" not in out.columns:
        out["packets_per_sec"] = pkts / dur
    if "iat_mean" not in out.columns:
        out["iat_mean"] = (dur * 1000.0) / pkts

    if "protocol" in out.columns:
        proto_str = out["protocol"].fillna("TCP").astype(str).str.strip().str.upper()
        proto_str = proto_str.replace({"6": "TCP", "17": "UDP", "1": "ICMP"})
        out["protocol"] = proto_str
        out["protocol_code"] = proto_str.map(PROTO_MAP).fillna(9).astype(int)
    else:
        out["protocol"] = "TCP"
        out["protocol_code"] = 0

    # Fill residual NaNs per numeric column with column median (never negative)
    for col in FLOW_FEATURES:
        out[col] = pd.to_numeric(out[col], errors="coerce")
        median_val = float(out[col].median()) if out[col].notna().any() else 0.0
        out[col] = out[col].fillna(median_val).clip(lower=0.0)

    # Separate application traffic labels from security labels (NO silent fallback to Interactive Traffic!)
    unmapped_counts: Counter = Counter()
    mapped_count = 0
    security_count = 0
    if "label" in out.columns:
        raw_labels = out["label"].fillna("").astype(str).str.strip()
        out["known_label"] = raw_labels.replace({"": None})
        true_cats = []
        is_atks = []
        for rl in raw_labels:
            cat = map_label_to_category(rl)
            sec = map_security_label(rl)
            if cat != "Unknown":
                mapped_count += 1
            elif rl:
                unmapped_counts[rl] += 1
            if sec is not None:
                security_count += 1
            true_cats.append(cat)
            is_atks.append(sec)
        out["true_category"] = true_cats
        out["is_known_attack"] = is_atks
    else:
        out["known_label"] = None
        out["true_category"] = "Unknown"
        out["is_known_attack"] = None

    stats: Dict[str, Any] = {
        "raw_rows": raw_rows,
        "cleaned_rows": len(out),
        "valid_rows": len(out),
        "invalid_rows": invalid_rows,
        "missing_values_imputed": missing_count,
        "duplicate_rows_removed": duplicates_removed,
        "mapped_features": col_map,
        "mapped_category_count": mapped_count,
        "unmapped_label_count": int(sum(unmapped_counts.values())),
        "unmapped_labels": dict(unmapped_counts.most_common(12)),
        "security_label_count": security_count,
        "has_attack_labels": any(v == 1 for v in out["is_known_attack"].tolist() if v is not None),
    }
    return out, stats
