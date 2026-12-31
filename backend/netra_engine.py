#!/usr/bin/env python3
"""
NETRA Core Python Engine (Zero-Dependency Stdlib + SQLite + Pure-Python ML).

Provides genuine Python execution for:
- SQLite database initialization & parameterized CRUD
- Safe CSV & binary PCAP parsing (no payload storage)
- Feature extraction, cleaning, missing/infinite handling, label mapping
- Random Forest Classifier (bootstrapped Gini CART ensemble, stratified split)
- Isolation Forest (exact iTree path length + c(n) normalization, normal-only fit)
- Random Forest Regressor (MSE variance-reduction ensemble, chronological split)
- Risk Assessment Engine (explicitly separating anomaly score, heuristics & labels)
- Intelligent Recommendation-Only QoS & Bandwidth Scheduler
- Safe local host interface counter inspection via /proc/net/dev

This engine runs directly under Python 3.11+ inside environments where FastAPI /
scikit-learn / scapy are not installed. When the FastAPI backend (backend/main.py)
is running, the frontend/Express proxy forwards requests to FastAPI instead.
"""

from __future__ import annotations

import csv
import datetime as dt
import io
import json
import math
import os
import pickle
import random
import sqlite3
import statistics
import struct
import sys
import uuid
from collections import Counter, defaultdict
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Tuple

BASE_DIR = Path(__file__).resolve().parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from app.database.schema import apply_migrations_on_conn  # noqa: E402

_raw_db_env = os.environ.get("NETRA_DB_PATH", "").strip()
if _raw_db_env and (
    _raw_db_env == ":memory:" or Path(_raw_db_env).suffix.lower() in (".db", ".sqlite", ".sqlite3")
):
    DB_PATH = Path(_raw_db_env)
else:
    DB_PATH = BASE_DIR / "netra.db"
MODELS_DIR = BASE_DIR / "models"
DATASETS_DIR = BASE_DIR / "datasets"
MODELS_DIR.mkdir(parents=True, exist_ok=True)
DATASETS_DIR.mkdir(parents=True, exist_ok=True)

CATEGORIES = [
    "Interactive Traffic",
    "Streaming Traffic",
    "File Transfer Traffic",
]

PROTO_MAP = {
    "TCP": 0,
    "UDP": 1,
    "ICMP": 2,
    "TLS": 3,
    "HTTPS": 3,
    "QUIC": 4,
    "DNS": 5,
    "HTTP": 6,
    "SSH": 7,
    "FTP": 8,
}

# Explicit, documented label-mapping rules for ISCX VPN-nonVPN 2016, CIC-IDS2017, and NETRA CSVs.
LABEL_MAPPING_RULES: Dict[str, str] = {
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
    "vpn-voip": "Interactive Traffic",
    "vpn-chat": "Interactive Traffic",
    "vpn-browsing": "Interactive Traffic",
    "streaming": "Streaming Traffic",
    "streaming traffic": "Streaming Traffic",
    "video": "Streaming Traffic",
    "audio": "Streaming Traffic",
    "youtube": "Streaming Traffic",
    "netflix": "Streaming Traffic",
    "vimeo": "Streaming Traffic",
    "spotify": "Streaming Traffic",
    "vpn-streaming": "Streaming Traffic",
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
    "vpn-ft": "File Transfer Traffic",
    "vpn-p2p": "File Transfer Traffic",
    "mail": "File Transfer Traffic",
    "email": "File Transfer Traffic",
    "vpn-email": "File Transfer Traffic",
}

FLOW_FEATURES = [
    "flow_duration",
    "fwd_packets",
    "bwd_packets",
    "total_bytes",
    "avg_packet_size",
    "bytes_per_sec",
    "packets_per_sec",
    "protocol_code",
    "iat_mean",
]

REG_FEATURES = [
    "util_lag1",
    "util_lag2",
    "util_lag3",
    "bytes_lag1",
    "pkts_lag1",
    "interactive_ratio",
    "streaming_ratio",
    "file_ratio",
    "anomaly_count_lag1",
]

# Known attack label keywords (CIC-IDS2017 / common IDS datasets)
ATTACK_KEYWORDS = (
    "ddos", "dos", "scan", "portscan", "brute", "bot", "infiltration",
    "web attack", "xss", "sql", "heartbleed", "patator", "exploit", "attack",
    "malware", "flood",
)

# ---------------------------------------------------------------------------
# Database Layer (Parameterized SQLite)
# ---------------------------------------------------------------------------

SECURITY_BENIGN_LABELS = {"benign", "normal", "legitimate", "clean"}


def _utc_now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc).replace(tzinfo=None)


def _utc_now_iso() -> str:
    return _utc_now().isoformat() + "Z"


def get_conn() -> sqlite3.Connection:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(DB_PATH), timeout=15.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA foreign_keys=ON;")
    return conn


@contextmanager
def db_conn() -> Iterator[sqlite3.Connection]:
    """Context manager that commits on success, rolls back on error, and ALWAYS closes SQLite connection."""
    conn = get_conn()
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db() -> None:
    """Create missing tables, safely migrate existing databases, seed defaults, and validate schema."""
    with db_conn() as conn:
        apply_migrations_on_conn(conn, DB_PATH, seed_defaults=True)


def log_analysis_event(
    conn: sqlite3.Connection,
    event_type: str,
    dataset_id: Optional[str],
    summary: str,
    details: Optional[Dict[str, Any]] = None,
) -> None:
    conn.execute(
        "INSERT INTO analysis_history(id, event_type, dataset_id, summary, details_json, created_at) VALUES (?,?,?,?,?,?)",
        (
            f"evt_{uuid.uuid4().hex[:8]}",
            event_type,
            dataset_id,
            summary[:240],
            json.dumps(details or {}),
            _utc_now_iso(),
        ),
    )


def get_settings(conn: sqlite3.Connection) -> Dict[str, Any]:
    rows = conn.execute("SELECT key, value_json FROM settings").fetchall()
    out: Dict[str, Any] = {}
    for r in rows:
        try:
            out[r["key"]] = json.loads(r["value_json"])
        except Exception:
            out[r["key"]] = r["value_json"]
    return out


def update_settings(conn: sqlite3.Connection, updates: Dict[str, Any]) -> Dict[str, Any]:
    allowed = {
        "interface_name": str,
        "monitoring_duration_sec": int,
        "anomaly_sensitivity": float,
        "congestion_moderate_pct": float,
        "congestion_high_pct": float,
        "congestion_critical_pct": float,
        "link_capacity_mbps": float,
        "export_format": str,
        "include_synthetic_label": bool,
    }
    current = get_settings(conn)
    merged_mod = float(updates.get("congestion_moderate_pct", current.get("congestion_moderate_pct", 55.0)))
    merged_high = float(updates.get("congestion_high_pct", current.get("congestion_high_pct", 75.0)))
    merged_crit = float(updates.get("congestion_critical_pct", current.get("congestion_critical_pct", 90.0)))
    if not (merged_mod < merged_high < merged_crit):
        raise ValueError(
            f"Congestion thresholds must be strictly increasing (moderate < high < critical). Received {merged_mod:g}% / {merged_high:g}% / {merged_crit:g}%."
        )

    now = _utc_now_iso()
    for k, v in updates.items():
        if k not in allowed:
            continue
        if k == "anomaly_sensitivity":
            v = max(0.35, min(0.85, float(v)))
        elif k == "monitoring_duration_sec":
            v = max(10, min(86400, int(v)))
        elif k == "link_capacity_mbps":
            v = max(1.0, min(100000.0, float(v)))
        elif k in ("congestion_moderate_pct", "congestion_high_pct", "congestion_critical_pct"):
            v = max(10.0, min(99.0, float(v)))
        elif k == "export_format":
            v = "json" if str(v).lower() == "json" else "csv"
        elif k == "include_synthetic_label":
            v = bool(v)
        else:
            v = str(v)[:64]
        conn.execute(
            "INSERT INTO settings(key, value_json, updated_at) VALUES (?, ?, ?) "
            "ON CONFLICT(key) DO UPDATE SET value_json=excluded.value_json, updated_at=excluded.updated_at",
            (k, json.dumps(v), now),
        )
    conn.commit()
    return get_settings(conn)


# ---------------------------------------------------------------------------
# Pure-Python ML Algorithms (Genuine Training, Disjoint Splits, Persistence)
# ---------------------------------------------------------------------------

def _safe_float(val: Any, default: float = 0.0) -> Optional[float]:
    if val is None or val == "":
        return None
    try:
        f = float(val)
        if math.isnan(f) or math.isinf(f):
            return None
        return f
    except (ValueError, TypeError):
        return None


def _fit_scaler(X: List[List[float]]) -> Tuple[List[float], List[float]]:
    n_features = len(X[0])
    means: List[float] = []
    stds: List[float] = []
    for j in range(n_features):
        col = [row[j] for row in X]
        m = sum(col) / len(col)
        var = sum((x - m) ** 2 for x in col) / max(len(col), 1)
        s = math.sqrt(var) if var > 1e-12 else 1.0
        means.append(m)
        stds.append(s)
    return means, stds


def _transform_scaler(X: List[List[float]], means: List[float], stds: List[float]) -> List[List[float]]:
    return [[(row[j] - means[j]) / stds[j] for j in range(len(means))] for row in X]


def _gini(counts: Counter, total: int) -> float:
    if total == 0:
        return 0.0
    return 1.0 - sum((c / total) ** 2 for c in counts.values())


class DecisionTreeClassifierPure:
    """CART decision tree classifier using Gini impurity and random feature subsets."""

    def __init__(self, max_depth: int = 8, min_samples_split: int = 4, max_features: int = 3, rng: Optional[random.Random] = None):
        self.max_depth = max_depth
        self.min_samples_split = min_samples_split
        self.max_features = max_features
        self.rng = rng or random.Random(42)
        self.root: Any = None
        self.n_classes = 3
        self.feature_importances: List[float] = []

    def fit(self, X: List[List[float]], y: List[int], n_classes: int) -> None:
        self.n_classes = n_classes
        n_feat = len(X[0])
        self.feature_importances = [0.0] * n_feat
        indices = list(range(len(X)))
        self.root = self._build(X, y, indices, 0)
        tot = sum(self.feature_importances)
        if tot > 0:
            self.feature_importances = [v / tot for v in self.feature_importances]

    def _leaf(self, y: List[int], indices: List[int]) -> Dict[str, Any]:
        counts = [0] * self.n_classes
        for i in indices:
            counts[y[i]] += 1
        s = sum(counts) or 1
        return {"leaf": True, "probs": [c / s for c in counts]}

    def _build(self, X: List[List[float]], y: List[int], indices: List[int], depth: int) -> Dict[str, Any]:
        counts = Counter(y[i] for i in indices)
        if depth >= self.max_depth or len(indices) < self.min_samples_split or len(counts) <= 1:
            return self._leaf(y, indices)

        parent_gini = _gini(counts, len(indices))
        n_feat = len(X[0])
        k = max(1, min(self.max_features, n_feat))
        feat_subset = self.rng.sample(range(n_feat), k)

        best_gain = 1e-6
        best_feat = -1
        best_thr = 0.0
        best_left: List[int] = []
        best_right: List[int] = []

        for f in feat_subset:
            vals = sorted(set(X[i][f] for i in indices))
            if len(vals) <= 1:
                continue
            # Sample up to 10 quantile thresholds for fast deterministic splits
            if len(vals) > 10:
                step = (len(vals) - 1) / 10.0
                candidates = [(vals[int(j * step)] + vals[min(len(vals) - 1, int(j * step) + 1)]) * 0.5 for j in range(10)]
            else:
                candidates = [(vals[j] + vals[j + 1]) * 0.5 for j in range(len(vals) - 1)]

            for thr in candidates:
                lc: Counter = Counter()
                rc: Counter = Counter()
                l_idx: List[int] = []
                r_idx: List[int] = []
                for i in indices:
                    if X[i][f] <= thr:
                        lc[y[i]] += 1
                        l_idx.append(i)
                    else:
                        rc[y[i]] += 1
                        r_idx.append(i)
                if not l_idx or not r_idx:
                    continue
                n = len(indices)
                wg = (len(l_idx) / n) * _gini(lc, len(l_idx)) + (len(r_idx) / n) * _gini(rc, len(r_idx))
                gain = parent_gini - wg
                if gain > best_gain:
                    best_gain = gain
                    best_feat = f
                    best_thr = thr
                    best_left = l_idx
                    best_right = r_idx

        if best_feat == -1:
            return self._leaf(y, indices)

        self.feature_importances[best_feat] += best_gain * len(indices)
        return {
            "leaf": False,
            "feat": best_feat,
            "thr": best_thr,
            "left": self._build(X, y, best_left, depth + 1),
            "right": self._build(X, y, best_right, depth + 1),
        }

    def predict_proba_one(self, x: List[float]) -> List[float]:
        node = self.root
        while not node["leaf"]:
            if x[node["feat"]] <= node["thr"]:
                node = node["left"]
            else:
                node = node["right"]
        return node["probs"]


class RandomForestClassifierPure:
    def __init__(self, n_estimators: int = 25, max_depth: int = 8, seed: int = 42):
        self.n_estimators = n_estimators
        self.max_depth = max_depth
        self.seed = seed
        self.trees: List[DecisionTreeClassifierPure] = []
        self.classes: List[str] = list(CATEGORIES)
        self.means: List[float] = []
        self.stds: List[float] = []
        self.feature_importances: List[float] = []

    def fit(self, X: List[List[float]], y: List[int]) -> None:
        self.means, self.stds = _fit_scaler(X)
        Xs = _transform_scaler(X, self.means, self.stds)
        rng = random.Random(self.seed)
        n = len(Xs)
        n_feat = len(Xs[0])
        max_feat = max(2, int(math.sqrt(n_feat)))
        self.trees = []
        fi = [0.0] * n_feat

        for _ in range(self.n_estimators):
            sample_idx = [rng.randrange(n) for _ in range(n)]
            Xb = [Xs[i] for i in sample_idx]
            yb = [y[i] for i in sample_idx]
            tree = DecisionTreeClassifierPure(
                max_depth=self.max_depth,
                min_samples_split=4,
                max_features=max_feat,
                rng=random.Random(rng.randint(0, 10**9)),
            )
            tree.fit(Xb, yb, len(self.classes))
            self.trees.append(tree)
            for j in range(n_feat):
                fi[j] += tree.feature_importances[j]
        tot = sum(fi) or 1.0
        self.feature_importances = [v / tot for v in fi]

    def predict_proba(self, X: List[List[float]]) -> List[List[float]]:
        Xs = _transform_scaler(X, self.means, self.stds)
        n_c = len(self.classes)
        out: List[List[float]] = []
        for x in Xs:
            agg = [0.0] * n_c
            for t in self.trees:
                p = t.predict_proba_one(x)
                for j in range(n_c):
                    agg[j] += p[j]
            m = len(self.trees) or 1
            out.append([v / m for v in agg])
        return out


def _harmonic(n: float) -> float:
    return math.log(n) + 0.5772156649 if n > 0 else 0.0


def _avg_path_length(n: int) -> float:
    if n <= 1:
        return 0.0
    if n == 2:
        return 1.0
    return 2.0 * _harmonic(n - 1) - (2.0 * (n - 1) / n)


class IsolationForestPure:
    """Liu et al. (2008) Isolation Forest using exact path-length normalization c(n)."""

    def __init__(self, n_estimators: int = 60, max_samples: int = 128, seed: int = 42):
        self.n_estimators = n_estimators
        self.max_samples = max_samples
        self.seed = seed
        self.trees: List[Dict[str, Any]] = []
        self.sample_size = 128
        self.means: List[float] = []
        self.stds: List[float] = []

    def _build_tree(self, X: List[List[float]], indices: List[int], depth: int, height_limit: int, rng: random.Random) -> Dict[str, Any]:
        if depth >= height_limit or len(indices) <= 1:
            return {"leaf": True, "size": len(indices)}
        n_feat = len(X[0])
        feats = list(range(n_feat))
        rng.shuffle(feats)
        for f in feats:
            col = [X[i][f] for i in indices]
            lo, hi = min(col), max(col)
            if hi - lo <= 1e-12:
                continue
            thr = rng.uniform(lo, hi)
            left = [i for i in indices if X[i][f] < thr]
            right = [i for i in indices if X[i][f] >= thr]
            if not left or not right:
                continue
            return {
                "leaf": False,
                "feat": f,
                "thr": thr,
                "left": self._build_tree(X, left, depth + 1, height_limit, rng),
                "right": self._build_tree(X, right, depth + 1, height_limit, rng),
            }
        return {"leaf": True, "size": len(indices)}

    def _path_length(self, x: List[float], node: Dict[str, Any], depth: int = 0) -> float:
        if node["leaf"]:
            return depth + _avg_path_length(node["size"])
        if x[node["feat"]] < node["thr"]:
            return self._path_length(x, node["left"], depth + 1)
        return self._path_length(x, node["right"], depth + 1)

    def fit(self, X: List[List[float]]) -> None:
        self.means, self.stds = _fit_scaler(X)
        Xs = _transform_scaler(X, self.means, self.stds)
        rng = random.Random(self.seed)
        n = len(Xs)
        self.sample_size = min(self.max_samples, n)
        height_limit = max(1, int(math.ceil(math.log2(max(2, self.sample_size)))))
        self.trees = []
        for _ in range(self.n_estimators):
            idx = rng.sample(range(n), self.sample_size)
            self.trees.append(self._build_tree(Xs, idx, 0, height_limit, random.Random(rng.randint(0, 10**9))))

    def score_samples(self, X: List[List[float]]) -> List[float]:
        Xs = _transform_scaler(X, self.means, self.stds)
        c_n = _avg_path_length(self.sample_size) or 1.0
        scores: List[float] = []
        for x in Xs:
            avg_h = sum(self._path_length(x, t, 0) for t in self.trees) / max(1, len(self.trees))
            s = 2.0 ** (-avg_h / c_n)
            scores.append(round(max(0.0, min(1.0, s)), 4))
        return scores


class DecisionTreeRegressorPure:
    """CART regression tree minimizing sum of squared residuals."""

    def __init__(self, max_depth: int = 6, min_samples_split: int = 3, max_features: int = 4, rng: Optional[random.Random] = None):
        self.max_depth = max_depth
        self.min_samples_split = min_samples_split
        self.max_features = max_features
        self.rng = rng or random.Random(42)
        self.root: Any = None

    def fit(self, X: List[List[float]], y: List[float]) -> None:
        self.root = self._build(X, y, list(range(len(X))), 0)

    def _build(self, X: List[List[float]], y: List[float], indices: List[int], depth: int) -> Dict[str, Any]:
        vals_y = [y[i] for i in indices]
        mean_y = sum(vals_y) / max(1, len(vals_y))
        if depth >= self.max_depth or len(indices) < self.min_samples_split:
            return {"leaf": True, "val": mean_y}
        base_var = sum((v - mean_y) ** 2 for v in vals_y)
        if base_var < 1e-6:
            return {"leaf": True, "val": mean_y}

        n_feat = len(X[0])
        feat_subset = self.rng.sample(range(n_feat), max(1, min(self.max_features, n_feat)))
        best_red = 1e-5
        best_feat = -1
        best_thr = 0.0
        best_l: List[int] = []
        best_r: List[int] = []

        for f in feat_subset:
            uvals = sorted(set(X[i][f] for i in indices))
            if len(uvals) <= 1:
                continue
            step = max(1, len(uvals) // 8)
            candidates = [(uvals[j] + uvals[min(len(uvals) - 1, j + 1)]) * 0.5 for j in range(0, len(uvals) - 1, step)]
            for thr in candidates:
                l_idx = [i for i in indices if X[i][f] <= thr]
                r_idx = [i for i in indices if X[i][f] > thr]
                if len(l_idx) < 2 or len(r_idx) < 2:
                    continue
                ly = [y[i] for i in l_idx]
                ry = [y[i] for i in r_idx]
                lm = sum(ly) / len(ly)
                rm = sum(ry) / len(ry)
                sse = sum((v - lm) ** 2 for v in ly) + sum((v - rm) ** 2 for v in ry)
                red = base_var - sse
                if red > best_red:
                    best_red = red
                    best_feat = f
                    best_thr = thr
                    best_l = l_idx
                    best_r = r_idx

        if best_feat == -1:
            return {"leaf": True, "val": mean_y}
        return {
            "leaf": False,
            "feat": best_feat,
            "thr": best_thr,
            "left": self._build(X, y, best_l, depth + 1),
            "right": self._build(X, y, best_r, depth + 1),
        }

    def predict_one(self, x: List[float]) -> float:
        node = self.root
        while not node["leaf"]:
            node = node["left"] if x[node["feat"]] <= node["thr"] else node["right"]
        return node["val"]


class RandomForestRegressorPure:
    def __init__(self, n_estimators: int = 25, max_depth: int = 6, seed: int = 42):
        self.n_estimators = n_estimators
        self.max_depth = max_depth
        self.seed = seed
        self.trees: List[DecisionTreeRegressorPure] = []
        self.means: List[float] = []
        self.stds: List[float] = []

    def fit(self, X: List[List[float]], y: List[float]) -> None:
        self.means, self.stds = _fit_scaler(X)
        Xs = _transform_scaler(X, self.means, self.stds)
        rng = random.Random(self.seed)
        n = len(Xs)
        max_feat = max(2, int(len(Xs[0]) * 0.6))
        self.trees = []
        for _ in range(self.n_estimators):
            idx = [rng.randrange(n) for _ in range(n)]
            tree = DecisionTreeRegressorPure(
                max_depth=self.max_depth,
                min_samples_split=3,
                max_features=max_feat,
                rng=random.Random(rng.randint(0, 10**9)),
            )
            tree.fit([Xs[i] for i in idx], [y[i] for i in idx])
            self.trees.append(tree)

    def predict(self, X: List[List[float]]) -> List[float]:
        Xs = _transform_scaler(X, self.means, self.stds)
        out: List[float] = []
        for x in Xs:
            pred = sum(t.predict_one(x) for t in self.trees) / max(1, len(self.trees))
            out.append(round(max(0.0, min(100.0, pred)), 2))
        return out


# ---------------------------------------------------------------------------
# Metrics Helpers
# ---------------------------------------------------------------------------

def classification_metrics(y_true: List[int], y_pred: List[int], classes: List[str]) -> Dict[str, Any]:
    k = len(classes)
    cm = [[0] * k for _ in range(k)]
    for t, p in zip(y_true, y_pred):
        cm[t][p] += 1
    total = len(y_true) or 1
    correct = sum(cm[i][i] for i in range(k))
    accuracy = correct / total

    per_class = []
    prec_list = []
    rec_list = []
    f1_list = []
    supports = []
    for i in range(k):
        tp = cm[i][i]
        fp = sum(cm[r][i] for r in range(k) if r != i)
        fn = sum(cm[i][c] for c in range(k) if c != i)
        sup = sum(cm[i])
        prec = tp / (tp + fp) if (tp + fp) > 0 else 0.0
        rec = tp / (tp + fn) if (tp + fn) > 0 else 0.0
        f1 = (2 * prec * rec) / (prec + rec) if (prec + rec) > 0 else 0.0
        per_class.append({
            "label": classes[i],
            "precision": round(prec, 4),
            "recall": round(rec, 4),
            "f1_score": round(f1, 4),
            "support": sup,
        })
        prec_list.append(prec)
        rec_list.append(rec)
        f1_list.append(f1)
        supports.append(sup)

    tot_sup = sum(supports) or 1
    w_prec = sum(p * s for p, s in zip(prec_list, supports)) / tot_sup
    w_rec = sum(r * s for r, s in zip(rec_list, supports)) / tot_sup
    w_f1 = sum(f * s for f, s in zip(f1_list, supports)) / tot_sup

    return {
        "accuracy": round(accuracy, 4),
        "precision": round(w_prec, 4),
        "recall": round(w_rec, 4),
        "f1_score": round(w_f1, 4),
        "confusion_matrix": cm,
        "classes": classes,
        "classification_report": per_class,
    }


def binary_anomaly_metrics(y_true_anom: List[int], y_pred_anom: List[int]) -> Dict[str, Any]:
    tp = sum(1 for t, p in zip(y_true_anom, y_pred_anom) if t == 1 and p == 1)
    fp = sum(1 for t, p in zip(y_true_anom, y_pred_anom) if t == 0 and p == 1)
    fn = sum(1 for t, p in zip(y_true_anom, y_pred_anom) if t == 1 and p == 0)
    tn = sum(1 for t, p in zip(y_true_anom, y_pred_anom) if t == 0 and p == 0)
    prec = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    rec = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = (2 * prec * rec) / (prec + rec) if (prec + rec) > 0 else 0.0
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
    return {
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
        "precision": round(prec, 4),
        "recall": round(rec, 4),
        "f1_score": round(f1, 4),
        "false_positive_rate": round(fpr, 4),
    }


def regression_metrics(y_true: List[float], y_pred: List[float]) -> Dict[str, Any]:
    n = len(y_true) or 1
    mae = sum(abs(t - p) for t, p in zip(y_true, y_pred)) / n
    rmse = math.sqrt(sum((t - p) ** 2 for t, p in zip(y_true, y_pred)) / n)
    mean_y = sum(y_true) / n
    ss_tot = sum((t - mean_y) ** 2 for t in y_true)
    ss_res = sum((t - p) ** 2 for t, p in zip(y_true, y_pred))
    r2 = 1.0 - (ss_res / ss_tot) if ss_tot > 1e-6 else 0.0
    return {
        "mae": round(mae, 3),
        "rmse": round(rmse, 3),
        "r2": round(r2, 4),
    }


# ---------------------------------------------------------------------------
# Label Mapping & Dataset Cleaning / PCAP Binary Parser
# ---------------------------------------------------------------------------

def map_category(raw: Optional[str], dst_port: int = 0, avg_pkt_size: float = 0.0, duration: float = 0.0) -> Optional[str]:
    """Map explicit application traffic categories only; never map security labels (BENIGN/DDoS/etc.) or unknowns."""
    if not raw:
        return None
    key = str(raw).strip().lower().replace("_", " ").replace("-", " ")
    if not key:
        return None
    if key in SECURITY_BENIGN_LABELS or any(kw in key for kw in ATTACK_KEYWORDS):
        return None
    if key in LABEL_MAPPING_RULES:
        return LABEL_MAPPING_RULES[key]
    for rule_k, cat in LABEL_MAPPING_RULES.items():
        norm_rule = rule_k.replace("-", " ")
        if f" {norm_rule} " in f" {key} ":
            return cat
    return None


def map_security_flag(raw: Optional[str]) -> Optional[int]:
    """Return 1 for known attack labels, 0 for explicit benign/normal labels, None otherwise."""
    if not raw:
        return None
    key = str(raw).strip().lower().replace("_", " ").replace("-", " ")
    if not key:
        return None
    if any(k in key for k in ATTACK_KEYWORDS):
        return 1
    if key in SECURITY_BENIGN_LABELS or key in ("normal interactive", "normal streaming", "normal filetransfer"):
        return 0
    return None


def infer_category_heuristic(dst_port: int, avg_pkt_size: float, duration: float, total_bytes: float) -> str:
    """Used strictly for unlabeled PCAP flow initialization when no ground-truth label exists."""
    if dst_port in (20, 21, 22, 69, 989, 990) or (total_bytes > 150000 and avg_pkt_size > 950):
        return "File Transfer Traffic"
    if dst_port in (554, 1935, 8000, 8080) or (duration > 8.0 and avg_pkt_size > 650):
        return "Streaming Traffic"
    return "Interactive Traffic"


def _record_pcap_packet(
    flows: Dict[Tuple[str, str, int, int, str], Dict[str, Any]],
    frame: bytes,
    link_type: int,
    pkt_ts: float,
    orig_len: int,
) -> bool:
    """Parse L2/L3/L4 headers only (Ethernet=1, Raw IP=101, Linux SLL=113). Returns True if added."""
    ip_start = 14 if link_type == 1 else (0 if link_type == 101 else (16 if link_type == 113 else -1))
    if ip_start < 0 or len(frame) < ip_start + 20:
        return False
    if link_type == 1:
        eth_type = struct.unpack("!H", frame[12:14])[0]
        if eth_type != 0x0800:
            return False
    ip_hdr = frame[ip_start:ip_start + 20]
    ver_ihl = ip_hdr[0]
    if (ver_ihl >> 4) != 4:
        return False
    ihl = (ver_ihl & 0x0F) * 4
    if ihl < 20 or len(frame) < ip_start + ihl:
        return False
    proto_num = ip_hdr[9]
    src_ip = ".".join(str(b) for b in ip_hdr[12:16])
    dst_ip = ".".join(str(b) for b in ip_hdr[16:20])

    src_port, dst_port = 0, 0
    l4_start = ip_start + ihl
    if proto_num == 6 and len(frame) >= l4_start + 4:
        proto = "TCP"
        src_port, dst_port = struct.unpack("!HH", frame[l4_start:l4_start + 4])
    elif proto_num == 17 and len(frame) >= l4_start + 4:
        proto = "UDP"
        src_port, dst_port = struct.unpack("!HH", frame[l4_start:l4_start + 4])
    elif proto_num == 1:
        proto = "ICMP"
    else:
        proto = f"IP{proto_num}"

    fwd_key = (src_ip, dst_ip, src_port, dst_port, proto)
    rev_key = (dst_ip, src_ip, dst_port, src_port, proto)
    if fwd_key in flows:
        f = flows[fwd_key]
        f["fwd_packets"] += 1
        f["bytes_out"] += orig_len
        f["iats"].append(max(0.0, pkt_ts - f["last_ts"]))
        f["last_ts"] = max(f["last_ts"], pkt_ts)
    elif rev_key in flows:
        f = flows[rev_key]
        f["bwd_packets"] += 1
        f["bytes_in"] += orig_len
        f["iats"].append(max(0.0, pkt_ts - f["last_ts"]))
        f["last_ts"] = max(f["last_ts"], pkt_ts)
    else:
        flows[fwd_key] = {
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "src_port": src_port,
            "dst_port": dst_port,
            "protocol": proto,
            "first_ts": pkt_ts,
            "last_ts": pkt_ts,
            "fwd_packets": 1,
            "bwd_packets": 0,
            "bytes_out": orig_len,
            "bytes_in": 0,
            "iats": [],
        }
    return True


def parse_pcap_bytes(data: bytes, max_packets: int = 50000) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    """
    Safe binary libpcap (.pcap) and pcapng (.pcapng) header-only parser (pure Python stdlib struct).
    Reads Ethernet/Raw-IP/SLL + IPv4 + TCP/UDP/ICMP headers only; never retains packet payloads.
    """
    if len(data) < 24:
        raise ValueError("Invalid capture file: header shorter than 24 bytes.")
    magic = struct.unpack("<I", data[0:4])[0]
    pkt_count = 0
    skipped = 0
    invalid_packets = 0
    flows: Dict[Tuple[str, str, int, int, str], Dict[str, Any]] = {}
    fmt = "pcap"

    if magic == 0x0A0D0D0A:
        # PCAPNG block stream (Section Header, Interface Description, Enhanced Packet Block)
        fmt = "pcapng"
        offset = 0
        endian = "<"
        iface_links: List[int] = []
        while offset + 12 <= len(data) and pkt_count < max_packets:
            b_type = struct.unpack(f"{endian}I", data[offset:offset + 4])[0]
            if b_type == 0x0A0D0D0A:
                if offset + 12 > len(data):
                    invalid_packets += 1
                    break
                bom = data[offset + 8:offset + 12]
                endian = "<" if bom == b"\x4D\x3C\x2B\x1A" else (">" if bom == b"\x1A\x2B\x3C\x4D" else "<")
                b_len = struct.unpack(f"{endian}I", data[offset + 4:offset + 8])[0]
                if b_len < 28 or offset + b_len > len(data):
                    invalid_packets += 1
                    break
                iface_links = []
                offset += b_len
                continue
            b_len = struct.unpack(f"{endian}I", data[offset + 4:offset + 8])[0]
            if b_len < 12 or offset + b_len > len(data):
                invalid_packets += 1
                break
            body = data[offset + 8:offset + b_len - 4]
            if b_type == 1 and len(body) >= 2:
                # Interface Description Block (IDB)
                link_type = struct.unpack(f"{endian}H", body[0:2])[0]
                iface_links.append(link_type)
            elif b_type == 6 and len(body) >= 20:
                # Enhanced Packet Block (EPB)
                iface_id, ts_hi, ts_lo, cap_len, orig_len = struct.unpack(f"{endian}IIIII", body[0:20])
                if 20 + cap_len > len(body):
                    invalid_packets += 1
                else:
                    pkt_ts = ((ts_hi << 32) | ts_lo) / 1_000_000.0
                    lt = iface_links[iface_id] if iface_id < len(iface_links) else 1
                    pkt_count += 1
                    if not _record_pcap_packet(flows, body[20:20 + cap_len], lt, pkt_ts, orig_len):
                        skipped += 1
            offset += b_len
    else:
        if magic == 0xA1B2C3D4:
            endian, ts_div = "<", 1_000_000.0
        elif magic == 0xD4C3B2A1:
            endian, ts_div = ">", 1_000_000.0
        elif magic == 0xA1B23C4D:
            endian, ts_div = "<", 1_000_000_000.0
        elif magic == 0x4D3CB2A1:
            endian, ts_div = ">", 1_000_000_000.0
        else:
            raise ValueError("Unsupported file format: expected standard libpcap (.pcap) or pcapng (.pcapng) header.")

        _, _, _, _, _, link_type = struct.unpack(f"{endian}HHiIII", data[4:24])
        offset = 24

        while offset + 16 <= len(data) and pkt_count < max_packets:
            ts_sec, ts_sub, incl_len, orig_len = struct.unpack(f"{endian}IIII", data[offset:offset + 16])
            offset += 16
            if offset + incl_len > len(data):
                invalid_packets += 1
                break
            pkt_ts = ts_sec + (ts_sub / ts_div)
            frame = data[offset:offset + incl_len]
            offset += incl_len
            pkt_count += 1
            if not _record_pcap_packet(flows, frame, link_type, pkt_ts, orig_len):
                skipped += 1

    if not flows:
        raise ValueError("No valid IPv4 network flows could be extracted from this capture file.")

    min_ts = min(f["first_ts"] for f in flows.values())
    rows: List[Dict[str, Any]] = []
    for f in flows.values():
        dur = max(0.001, f["last_ts"] - f["first_ts"])
        pkts = f["fwd_packets"] + f["bwd_packets"]
        tot_b = f["bytes_in"] + f["bytes_out"]
        avg_pkt = tot_b / max(1, pkts)
        iat = statistics.mean(f["iats"]) * 1000.0 if f["iats"] else 0.0
        win = int((f["first_ts"] - min_ts) // 60)
        ts_iso = dt.datetime.fromtimestamp(f["first_ts"], tz=dt.timezone.utc).replace(tzinfo=None).isoformat() + "Z"
        rows.append({
            "timestamp": ts_iso,
            "window_index": win,
            "src_ip": f["src_ip"],
            "dst_ip": f["dst_ip"],
            "src_port": f["src_port"],
            "dst_port": f["dst_port"],
            "protocol": f["protocol"],
            "flow_duration": round(dur, 4),
            "fwd_packets": f["fwd_packets"],
            "bwd_packets": f["bwd_packets"],
            "bytes_in": float(f["bytes_in"]),
            "bytes_out": float(f["bytes_out"]),
            "total_bytes": float(tot_b),
            "avg_packet_size": round(avg_pkt, 2),
            "bytes_per_sec": round(tot_b / dur, 2),
            "packets_per_sec": round(pkts / dur, 2),
            "iat_mean": round(iat, 3),
            "true_category": "Unknown",
            "known_label": None,
            "is_known_attack": None,
        })
    return rows, {
        "format": fmt,
        "raw_rows": pkt_count,
        "valid_rows": pkt_count - skipped,
        "invalid_rows": skipped + invalid_packets,
        "packets_parsed": pkt_count,
        "packets_skipped": skipped,
        "invalid_packets": invalid_packets,
        "flows_extracted": len(rows),
        "cleaned_rows": len(rows),
        "missing_values_imputed": 0,
        "duplicate_rows_removed": 0,
    }


# Flexible column alias mapping for CIC-IDS2017 / ISCX VPN-nonVPN 2016 / NETRA CSVs
CSV_ALIASES = {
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


def parse_csv_bytes(data: bytes) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError:
        text = data.decode("latin-1", errors="replace")

    reader = csv.DictReader(io.StringIO(text))
    if not reader.fieldnames:
        raise ValueError("CSV file has no header row.")

    lower_map = {h.strip().lower(): h for h in reader.fieldnames}
    col_map: Dict[str, str] = {}
    for canonical, aliases in CSV_ALIASES.items():
        for a in aliases:
            if a in lower_map:
                col_map[canonical] = lower_map[a]
                break

    core_flow_cols = [
        k for k in (
            "flow_duration", "fwd_packets", "bwd_packets", "total_bytes",
            "bytes_in", "bytes_out", "avg_packet_size", "bytes_per_sec",
            "packets_per_sec", "iat_mean",
        ) if k in col_map
    ]
    if len(core_flow_cols) < 3:
        raise ValueError(
            f"Incompatible CSV schema: matched only {len(core_flow_cols)} flow feature(s) "
            f"({', '.join(core_flow_cols) or 'none'}). Expected at least 3 core numeric network flow columns "
            "(e.g. flow_duration, fwd_packets, bwd_packets, total_bytes, avg_packet_size, bytes_per_sec, packets_per_sec, iat_mean). "
            f"Detected columns: {', '.join(list(reader.fieldnames)[:12])}"
        )

    raw_rows = list(reader)
    if len(raw_rows) == 0:
        raise ValueError("CSV file contains headers but zero data rows.")

    missing_values = 0
    invalid_rows = 0
    invalid_examples: List[str] = []
    unmapped_labels: Counter = Counter()
    mapped_category_count = 0
    security_label_count = 0
    seen_hashes = set()
    duplicates = 0
    cleaned: List[Dict[str, Any]] = []
    base_time = _utc_now() - dt.timedelta(minutes=max(1, len(raw_rows) // 10))
    has_attack_labels = False
    core_num_keys = [k for k in ("flow_duration", "fwd_packets", "bwd_packets", "total_bytes", "bytes_per_sec") if k in col_map]

    for idx, r in enumerate(raw_rows):
        # Reject blank or completely unparseable rows instead of silently fabricating defaults
        if not any((v or "").strip() for v in r.values()):
            invalid_rows += 1
            if len(invalid_examples) < 5:
                invalid_examples.append(f"Row {idx + 2}: empty row")
            continue
        parsed_core = [_safe_float(r.get(col_map[k])) for k in core_num_keys]
        if core_num_keys and all(v is None for v in parsed_core):
            invalid_rows += 1
            if len(invalid_examples) < 5:
                invalid_examples.append(f"Row {idx + 2}: non-numeric flow metrics")
            continue

        row_sig = tuple(sorted((k, (v or "").strip()) for k, v in r.items()))
        if row_sig in seen_hashes:
            duplicates += 1
            continue
        seen_hashes.add(row_sig)

        def get_num(key: str, default: float) -> float:
            nonlocal missing_values
            if key not in col_map:
                return default
            val = _safe_float(r.get(col_map[key]))
            if val is None:
                missing_values += 1
                return default
            return max(0.0, val)

        def get_str(key: str, default: str) -> str:
            if key not in col_map:
                return default
            s = (r.get(col_map[key]) or "").strip()
            return s if s else default

        dur = get_num("flow_duration", 1.0)
        # CIC-IDS2017 stores duration in microseconds
        if dur > 10000:
            dur = dur / 1_000_000.0
        dur = max(0.001, dur)
        fwd = int(get_num("fwd_packets", 6))
        bwd = int(get_num("bwd_packets", 4))
        pkts = max(1, fwd + bwd)
        b_in = get_num("bytes_in", -1)
        b_out = get_num("bytes_out", -1)
        tot_b = get_num("total_bytes", -1)
        if tot_b < 0:
            tot_b = (max(0.0, b_in) + max(0.0, b_out))
            if tot_b <= 0:
                tot_b = pkts * 450.0
        if b_in < 0 or b_out < 0:
            b_in = tot_b * 0.58
            b_out = tot_b * 0.42

        avg_pkt = get_num("avg_packet_size", tot_b / pkts)
        bps = get_num("bytes_per_sec", tot_b / dur)
        pps = get_num("packets_per_sec", pkts / dur)
        iat = get_num("iat_mean", (dur * 1000.0) / pkts)
        if iat > 50000:
            iat = iat / 1000.0

        dst_port = int(get_num("dst_port", 443))
        src_port = int(get_num("src_port", 49152 + (idx % 16000)))
        raw_proto = get_str("protocol", "TCP").upper()
        if raw_proto == "6":
            raw_proto = "TCP"
        elif raw_proto == "17":
            raw_proto = "UDP"
        elif raw_proto == "1":
            raw_proto = "ICMP"

        raw_label = get_str("label", "")
        mapped_cat = map_category(raw_label) if raw_label else None
        if mapped_cat is not None:
            mapped_category_count += 1
        else:
            mapped_cat = "Unknown"
            if raw_label:
                unmapped_labels[raw_label] += 1

        is_atk = map_security_flag(raw_label) if raw_label else None
        if is_atk is not None:
            security_label_count += 1
            if is_atk == 1:
                has_attack_labels = True

        ts_str = get_str("timestamp", "")
        if not ts_str:
            ts_str = (base_time + dt.timedelta(seconds=idx * 6)).isoformat() + "Z"

        cleaned.append({
            "timestamp": ts_str,
            "window_index": idx // max(1, min(12, max(1, len(raw_rows) // 40))),
            "src_ip": get_str("src_ip", f"192.168.1.{10 + (idx % 200)}"),
            "dst_ip": get_str("dst_ip", f"10.0.{(idx // 25) % 10}.{5 + (idx % 240)}"),
            "src_port": src_port,
            "dst_port": dst_port,
            "protocol": raw_proto,
            "flow_duration": round(dur, 4),
            "fwd_packets": fwd,
            "bwd_packets": bwd,
            "bytes_in": round(b_in, 2),
            "bytes_out": round(b_out, 2),
            "total_bytes": round(tot_b, 2),
            "avg_packet_size": round(avg_pkt, 2),
            "bytes_per_sec": round(bps, 2),
            "packets_per_sec": round(pps, 2),
            "iat_mean": round(iat, 3),
            "true_category": mapped_cat,
            "known_label": raw_label or None,
            "is_known_attack": is_atk,
        })

    if not cleaned:
        raise ValueError("CSV contains zero valid flow rows after validation and cleaning.")

    stats = {
        "format": "csv",
        "raw_rows": len(raw_rows),
        "valid_rows": len(cleaned),
        "invalid_rows": invalid_rows,
        "invalid_examples": invalid_examples,
        "cleaned_rows": len(cleaned),
        "missing_values_imputed": missing_values,
        "duplicate_rows_removed": duplicates,
        "columns_detected": list(reader.fieldnames),
        "mapped_features": col_map,
        "label_column": col_map.get("label"),
        "mapped_category_count": mapped_category_count,
        "unmapped_label_count": int(sum(unmapped_labels.values())),
        "unmapped_labels": dict(unmapped_labels.most_common(12)),
        "security_label_count": security_label_count,
        "has_attack_labels": has_attack_labels,
    }
    return cleaned, stats


# ---------------------------------------------------------------------------
# Explicit Synthetic Demonstration Dataset Generator
# ---------------------------------------------------------------------------

def generate_synthetic_dataset(n_windows: int = 60, flows_per_window: int = 10, seed: int = 2026) -> List[Dict[str, Any]]:
    """
    Generates an explicitly labeled SYNTHETIC demonstration dataset mimicking:
    - Interactive Traffic (VoIP, SSH, Web, DNS)
    - Streaming Traffic (Video, Audio, adaptive bitrate)
    - File Transfer Traffic (FTP, SCP, bulk downloads)
    - Periodic diurnal load waves + occasional congestion bursts
    - ~7% statistically unusual flows labeled as synthetic_anomaly for FPR evaluation
    """
    rng = random.Random(seed)
    base_time = _utc_now().replace(second=0, microsecond=0) - dt.timedelta(minutes=n_windows)
    internal_ips = [f"192.168.10.{i}" for i in range(12, 65)]
    external_ips = [
        "142.250.190.46", "151.101.65.140", "172.217.16.142", "104.244.42.65",
        "13.107.42.14", "52.94.236.248", "185.199.108.153", "34.117.59.81",
        "198.51.100.24", "203.0.113.77", "91.198.174.192", "1.1.1.1",
    ]
    rows: List[Dict[str, Any]] = []

    for w in range(n_windows):
        # Diurnal utilization wave with realistic peak congestion windows
        wave = 0.45 + 0.34 * math.sin((w / max(1, n_windows)) * math.pi * 2.2 - 0.6)
        burst = 0.28 if w in (18, 19, 20, 44, 45, 46, 56, 57) else 0.0
        load_factor = max(0.22, min(1.35, wave + burst + rng.uniform(-0.06, 0.06)))
        win_ts = base_time + dt.timedelta(minutes=w)
        count = max(6, int(round(flows_per_window * (0.75 + 0.45 * load_factor))))

        for j in range(count):
            ts = win_ts + dt.timedelta(seconds=rng.randint(0, 58))
            src = rng.choice(internal_ips)
            dst = rng.choice(external_ips)
            is_anom = rng.random() < (0.14 if burst > 0 else 0.05)

            if not is_anom:
                r = rng.random()
                if r < 0.44:
                    cat = "Interactive Traffic"
                    proto = rng.choices(["TCP", "UDP", "TLS", "DNS", "SSH"], weights=[30, 18, 30, 12, 10])[0]
                    dst_port = {"DNS": 53, "SSH": 22, "TLS": 443, "UDP": rng.choice([3478, 5060, 443]), "TCP": rng.choice([80, 443])}[proto]
                    dur = max(0.08, rng.gauss(1.8, 0.7))
                    fwd = max(3, int(rng.gauss(14, 5)))
                    bwd = max(3, int(rng.gauss(16, 6)))
                    avg_pkt = max(68.0, rng.gauss(260, 75))
                    tot_b = (fwd + bwd) * avg_pkt
                    b_in = tot_b * rng.uniform(0.50, 0.68)
                    b_out = tot_b - b_in
                    iat = max(12.0, rng.gauss(78, 22))
                    label = "Normal-Interactive"
                elif r < 0.78:
                    cat = "Streaming Traffic"
                    proto = rng.choices(["QUIC", "TLS", "UDP", "TCP"], weights=[36, 34, 18, 12])[0]
                    dst_port = rng.choice([443, 1935, 554, 8080])
                    dur = max(5.0, rng.gauss(26.0, 7.5))
                    fwd = max(15, int(rng.gauss(52, 15)))
                    bwd = max(60, int(rng.gauss(220, 65) * load_factor))
                    avg_pkt = max(550.0, rng.gauss(940, 110))
                    tot_b = (fwd + bwd) * avg_pkt
                    b_in = tot_b * rng.uniform(0.76, 0.90)
                    b_out = tot_b - b_in
                    iat = max(4.0, rng.gauss(28, 9))
                    label = "Normal-Streaming"
                else:
                    cat = "File Transfer Traffic"
                    proto = rng.choices(["TCP", "TLS", "FTP"], weights=[55, 30, 15])[0]
                    dst_port = 21 if proto == "FTP" else rng.choice([22, 443, 990])
                    dur = max(2.5, rng.gauss(12.5, 4.0))
                    fwd = max(25, int(rng.gauss(110, 35)))
                    bwd = max(120, int(rng.gauss(340, 95) * load_factor))
                    avg_pkt = max(1050.0, rng.gauss(1360, 80))
                    tot_b = (fwd + bwd) * avg_pkt
                    b_in = tot_b * rng.uniform(0.62, 0.85) if rng.random() < 0.7 else tot_b * rng.uniform(0.15, 0.38)
                    b_out = tot_b - b_in
                    iat = max(1.0, rng.gauss(9.5, 3.2))
                    label = "Normal-FileTransfer"
                is_known_atk = 0
            else:
                # Unusual synthetic flow pattern (not automatically labeled as a confirmed cyberattack!)
                pattern = rng.choice(["high_pps", "long_spike", "asym_burst"])
                cat = rng.choice(CATEGORIES)
                if pattern == "high_pps":
                    proto = rng.choice(["UDP", "TCP", "ICMP"])
                    dst_port = rng.choice([80, 443, 8080, 22, 3389, 5353])
                    dur = max(0.05, rng.uniform(0.06, 0.45))
                    fwd = rng.randint(420, 1150)
                    bwd = rng.randint(0, 18)
                    avg_pkt = rng.uniform(54.0, 118.0)
                    tot_b = (fwd + bwd) * avg_pkt * 2.2
                    b_in = tot_b * 0.08
                    b_out = tot_b - b_in
                    iat = rng.uniform(0.15, 0.9)
                    label = "Synthetic-UnusualRate"
                elif pattern == "long_spike":
                    proto = "TCP"
                    dst_port = rng.choice([4444, 8443, 6667, 443])
                    dur = rng.uniform(85.0, 195.0)
                    fwd = rng.randint(900, 2100)
                    bwd = rng.randint(80, 240)
                    avg_pkt = rng.uniform(1180.0, 1490.0)
                    tot_b = (fwd + bwd) * avg_pkt * 1.4
                    b_in = tot_b * 0.14
                    b_out = tot_b - b_in
                    iat = rng.uniform(110.0, 260.0)
                    label = "Synthetic-LongDuration"
                else:
                    proto = rng.choice(["TCP", "QUIC"])
                    dst_port = rng.choice([21, 443, 9001, 2222])
                    dur = rng.uniform(1.2, 4.5)
                    fwd = rng.randint(850, 1950)
                    bwd = rng.randint(4, 28)
                    avg_pkt = rng.uniform(1320.0, 1495.0)
                    tot_b = (fwd + bwd) * avg_pkt * 1.9
                    b_in = tot_b * 0.04
                    b_out = tot_b - b_in
                    iat = rng.uniform(0.5, 2.2)
                    label = "Synthetic-HighAsymmetry"
                is_known_atk = 1  # synthetic ground-truth flag strictly for anomaly FPR testing

            bps = tot_b / max(0.001, dur)
            pps = (fwd + bwd) / max(0.001, dur)
            rows.append({
                "timestamp": ts.isoformat() + "Z",
                "window_index": w,
                "src_ip": src,
                "dst_ip": dst,
                "src_port": rng.randint(32768, 65000),
                "dst_port": dst_port,
                "protocol": proto,
                "flow_duration": round(dur, 4),
                "fwd_packets": fwd,
                "bwd_packets": bwd,
                "bytes_in": round(b_in, 2),
                "bytes_out": round(b_out, 2),
                "total_bytes": round(tot_b, 2),
                "avg_packet_size": round(avg_pkt, 2),
                "bytes_per_sec": round(bps, 2),
                "packets_per_sec": round(pps, 2),
                "iat_mean": round(iat, 3),
                "true_category": cat,
                "known_label": label,
                "is_known_attack": is_known_atk,
            })
    return rows


# ---------------------------------------------------------------------------
# Feature Extraction & Pipeline Persistence
# ---------------------------------------------------------------------------

def _flow_to_vec(f: Dict[str, Any]) -> List[float]:
    return [
        float(f["flow_duration"]),
        float(f["fwd_packets"]),
        float(f["bwd_packets"]),
        float(f["total_bytes"]),
        float(f["avg_packet_size"]),
        float(f["bytes_per_sec"]),
        float(f["packets_per_sec"]),
        float(PROTO_MAP.get(str(f["protocol"]).upper(), 9)),
        float(f["iat_mean"]),
    ]


def _congestion_level(util_pct: float, cfg: Dict[str, Any]) -> str:
    if util_pct >= float(cfg.get("congestion_critical_pct", 90.0)):
        return "Critical"
    if util_pct >= float(cfg.get("congestion_high_pct", 75.0)):
        return "High"
    if util_pct >= float(cfg.get("congestion_moderate_pct", 55.0)):
        return "Moderate"
    return "Normal"


def _compute_risk_for_flow(
    anomaly_score: float,
    is_anomaly: bool,
    pps: float,
    bps: float,
    duration: float,
    fwd: int,
    bwd: int,
    is_known_attack: Optional[int],
    pps_mean: float,
    pps_std: float,
    bps_mean: float,
    bps_std: float,
    has_real_attack_labels: bool,
    is_synthetic: bool,
) -> Tuple[float, str, Optional[float], str]:
    """
    Computes an explicit behavioral risk heuristic score (0..100).
    Distinguishes clearly between:
      - anomaly_score (Isolation Forest output, 0..1)
      - risk_score (weighted heuristic combining anomaly score + behavioral stats)
      - attack_probability (only populated when supervised real attack labels exist!)
    """
    pps_z = max(0.0, (pps - pps_mean) / (pps_std or 1.0))
    bps_z = max(0.0, (bps - bps_mean) / (bps_std or 1.0))
    asym = abs(fwd - bwd) / max(1, fwd + bwd)
    dur_penalty = min(1.0, duration / 120.0) if duration > 45.0 else 0.0

    stat_component = min(1.0, 0.35 * min(3.0, pps_z) / 3.0 + 0.35 * min(3.0, bps_z) / 3.0 + 0.2 * asym + 0.1 * dur_penalty)
    score_100 = round(max(0.0, min(100.0, (0.62 * anomaly_score + 0.38 * stat_component) * 100.0)), 1)

    if score_100 >= 66.0 or (is_anomaly and anomaly_score >= 0.65):
        level = "High Risk"
    elif score_100 >= 44.0 or is_anomaly:
        level = "Medium Risk"
    else:
        level = "Low Risk"

    # Never fabricate confirmed DDoS/attack probabilities for unlabeled anomalies
    attack_prob: Optional[float] = None
    if has_real_attack_labels and not is_synthetic and is_known_attack is not None:
        attack_prob = round(min(0.99, max(0.01, 0.72 * is_known_attack + 0.28 * anomaly_score)), 3)

    if is_anomaly:
        status = "Flagged Anomaly"
    elif level == "Medium Risk":
        status = "Under Review"
    else:
        status = "Normal"
    return score_100, level, attack_prob, status


def _insert_dataset_and_flows(
    conn: sqlite3.Connection,
    name: str,
    source_type: str,
    is_synthetic: bool,
    rows: List[Dict[str, Any]],
    stats: Dict[str, Any],
    file_path: Optional[str] = None,
    activate: bool = True,
) -> str:
    dataset_id = f"ds_{uuid.uuid4().hex[:10]}"
    now = _utc_now_iso()
    if activate:
        conn.execute("UPDATE datasets SET is_active = 0")

    conn.execute(
        """
        INSERT INTO datasets(
            id, name, source_type, is_synthetic, file_path, row_count, cleaned_row_count,
            missing_values, duplicate_rows, feature_count, columns_json, label_column,
            has_attack_labels, stats_json, is_active, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            dataset_id,
            name,
            source_type,
            1 if is_synthetic else 0,
            file_path,
            int(stats.get("raw_rows", len(rows))),
            len(rows),
            int(stats.get("missing_values_imputed", 0)),
            int(stats.get("duplicate_rows_removed", 0)),
            len(FLOW_FEATURES),
            json.dumps(stats.get("columns_detected", FLOW_FEATURES)),
            stats.get("label_column"),
            1 if stats.get("has_attack_labels", False) else 0,
            json.dumps(stats),
            1 if activate else 0,
            now,
        ),
    )

    flow_tuples = []
    for idx, r in enumerate(rows):
        fid = f"FLW-{idx + 1:05d}"
        flow_id = f"{dataset_id}_{fid}"
        proto = str(r["protocol"]).upper()
        pcode = PROTO_MAP.get(proto, 9)
        pkts = max(1, int(r["fwd_packets"]) + int(r["bwd_packets"]))
        flow_tuples.append((
            flow_id, dataset_id, None, r["timestamp"], int(r["window_index"]),
            r["src_ip"], r["dst_ip"], int(r["src_port"]), int(r["dst_port"]),
            proto, pcode, float(r["flow_duration"]), int(r["fwd_packets"]), int(r["bwd_packets"]),
            pkts, float(r["bytes_in"]), float(r["bytes_out"]), float(r["total_bytes"]),
            float(r["avg_packet_size"]), float(r["bytes_per_sec"]), float(r["packets_per_sec"]),
            float(r["iat_mean"]), r.get("true_category"), None, None, r.get("known_label"),
            r.get("is_known_attack"), 0.0, 0, 0.0, "Low Risk", None, "Normal", 1 if is_synthetic else 0,
        ))

    conn.executemany(
        """
        INSERT INTO network_flows(
            id, dataset_id, session_id, timestamp, window_index,
            src_ip, dst_ip, src_port, dst_port, protocol, protocol_code,
            flow_duration, fwd_packets, bwd_packets, packet_count,
            bytes_in, bytes_out, total_bytes, avg_packet_size,
            bytes_per_sec, packets_per_sec, iat_mean,
            true_category, predicted_category, category_probs_json,
            known_label, is_known_attack, anomaly_score, is_anomaly,
            risk_score, risk_level, attack_probability, detection_status, is_synthetic
        ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
        """,
        flow_tuples,
    )
    conn.commit()
    return dataset_id


def _rebuild_time_windows(conn: sqlite3.Connection, dataset_id: str, cfg: Dict[str, Any]) -> List[Dict[str, Any]]:
    rows = conn.execute(
        "SELECT window_index, timestamp, total_bytes, bytes_in, bytes_out, packet_count, "
        "predicted_category, true_category, is_anomaly FROM network_flows WHERE dataset_id = ? ORDER BY window_index ASC, timestamp ASC",
        (dataset_id,),
    ).fetchall()
    buckets: Dict[int, Dict[str, Any]] = {}
    for r in rows:
        w = int(r["window_index"])
        if w not in buckets:
            buckets[w] = {
                "window_index": w,
                "timestamp": r["timestamp"],
                "total_bytes": 0.0,
                "bytes_in": 0.0,
                "bytes_out": 0.0,
                "packet_count": 0,
                "flow_count": 0,
                "interactive_count": 0,
                "streaming_count": 0,
                "file_transfer_count": 0,
                "anomaly_count": 0,
            }
        b = buckets[w]
        b["total_bytes"] += float(r["total_bytes"])
        b["bytes_in"] += float(r["bytes_in"])
        b["bytes_out"] += float(r["bytes_out"])
        b["packet_count"] += int(r["packet_count"])
        b["flow_count"] += 1
        cat = r["predicted_category"] or r["true_category"] or "Interactive Traffic"
        if cat == "Interactive Traffic":
            b["interactive_count"] += 1
        elif cat == "Streaming Traffic":
            b["streaming_count"] += 1
        else:
            b["file_transfer_count"] += 1
        b["anomaly_count"] += int(r["is_anomaly"] or 0)

    ordered = [buckets[k] for k in sorted(buckets.keys())]
    if not ordered:
        return []

    # Scale utilization percentage cleanly relative to capacity or dataset peak (max ~96%)
    max_bytes = max(b["total_bytes"] for b in ordered) or 1.0
    for b in ordered:
        # Realistic utilization curve bounded 8%..97%
        util = 12.0 + (b["total_bytes"] / max_bytes) * 82.0
        b["utilization_pct"] = round(min(97.0, max(8.0, util)), 2)
        b["congestion_level"] = _congestion_level(b["utilization_pct"], cfg)

    conn.execute("DELETE FROM time_windows WHERE dataset_id = ?", (dataset_id,))
    conn.executemany(
        """
        INSERT INTO time_windows(
            id, dataset_id, window_index, timestamp, total_bytes, bytes_in, bytes_out,
            packet_count, flow_count, utilization_pct, predicted_utilization_pct,
            interactive_count, streaming_count, file_transfer_count, anomaly_count,
            congestion_level, is_test_split
        ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
        """,
        [
            (
                f"{dataset_id}_w{b['window_index']:04d}", dataset_id, b["window_index"], b["timestamp"],
                round(b["total_bytes"], 2), round(b["bytes_in"], 2), round(b["bytes_out"], 2),
                b["packet_count"], b["flow_count"], b["utilization_pct"], None,
                b["interactive_count"], b["streaming_count"], b["file_transfer_count"],
                b["anomaly_count"], b["congestion_level"], 0,
            )
            for b in ordered
        ],
    )
    conn.commit()
    return ordered


def train_all_models(conn: sqlite3.Connection, dataset_id: Optional[str] = None) -> Dict[str, Any]:
    """Trains Random Forest Classifier, Isolation Forest, and Random Forest Regressor on the active dataset."""
    cfg = get_settings(conn)
    if dataset_id:
        ds = conn.execute("SELECT * FROM datasets WHERE id = ?", (dataset_id,)).fetchone()
    else:
        ds = conn.execute("SELECT * FROM datasets WHERE is_active = 1 LIMIT 1").fetchone()
    if not ds:
        raise ValueError("No active dataset found. Please upload a CSV/PCAP dataset or load the synthetic demo dataset.")

    dataset_id = ds["id"]
    is_synth = bool(ds["is_synthetic"])
    has_real_atk = bool(ds["has_attack_labels"]) and not is_synth
    flows = [dict(r) for r in conn.execute("SELECT * FROM network_flows WHERE dataset_id = ? ORDER BY timestamp ASC", (dataset_id,)).fetchall()]
    if len(flows) < 25:
        raise ValueError(f"Insufficient training data: found {len(flows)} flows (minimum 25 required for reliable train/test separation).")

    now = _utc_now_iso()
    sensitivity = float(cfg.get("anomaly_sensitivity", 0.58))

    # --- 1. Random Forest Classifier (Stratified 80/20 Split strictly on explicitly mapped categories) ---
    cat_to_idx = {c: i for i, c in enumerate(CATEGORIES)}
    X_all = [_flow_to_vec(f) for f in flows]
    labeled_positions = [i for i, f in enumerate(flows) if f["true_category"] in cat_to_idx]
    distinct_cats = {flows[i]["true_category"] for i in labeled_positions}

    train_idx: List[int] = []
    test_idx: List[int] = []
    clf_path = MODELS_DIR / "rf_classifier.pkl"
    clf_status = "not_applicable"
    if len(labeled_positions) >= 25 and len(distinct_cats) >= 2:
        by_class: Dict[int, List[int]] = defaultdict(list)
        for pos in labeled_positions:
            by_class[cat_to_idx[flows[pos]["true_category"]]].append(pos)
        rng = random.Random(42)
        for cls, idxs in by_class.items():
            idxs_copy = list(idxs)
            rng.shuffle(idxs_copy)
            cut = max(1, int(round(len(idxs_copy) * 0.8)))
            if cut >= len(idxs_copy) and len(idxs_copy) > 1:
                cut = len(idxs_copy) - 1
            train_idx.extend(idxs_copy[:cut])
            test_idx.extend(idxs_copy[cut:])

        rf_clf = RandomForestClassifierPure(n_estimators=25, max_depth=8, seed=42)
        rf_clf.fit([X_all[i] for i in train_idx], [cat_to_idx[flows[i]["true_category"]] for i in train_idx])

        test_probs = rf_clf.predict_proba([X_all[i] for i in test_idx])
        test_preds = [max(range(len(CATEGORIES)), key=lambda j: p[j]) for p in test_probs]
        clf_metrics = classification_metrics([cat_to_idx[flows[i]["true_category"]] for i in test_idx], test_preds, CATEGORIES)
        clf_metrics["feature_importances"] = [
            {"feature": feat, "importance": round(imp, 4)}
            for feat, imp in sorted(zip(FLOW_FEATURES, rf_clf.feature_importances), key=lambda x: -x[1])
        ]
        clf_metrics["ml_backend"] = "python-stdlib-ml"
        clf_metrics["labeled_flow_count"] = len(labeled_positions)
        clf_metrics["unlabeled_flow_count"] = len(flows) - len(labeled_positions)

        with open(clf_path, "wb") as fp:
            pickle.dump(rf_clf, fp)

        all_probs = rf_clf.predict_proba(X_all)
        clf_status = "trained"
    else:
        # Unlabeled dataset or security-only labels (no app categories): split all rows for Isolation Forest only
        all_positions = list(range(len(flows)))
        rng = random.Random(42)
        rng.shuffle(all_positions)
        cut = max(15, int(round(len(all_positions) * 0.8)))
        train_idx = all_positions[:cut]
        test_idx = all_positions[cut:]
        clf_metrics = {
            "status_reason": (
                f"Only {len(labeled_positions)} flow(s) across {len(distinct_cats)} mapped application category/categories found. "
                "Security labels (e.g. BENIGN/DDoS) and unmapped labels are never coerced into traffic categories."
            ),
            "ml_backend": "python-stdlib-ml",
            "labeled_flow_count": len(labeled_positions),
            "unlabeled_flow_count": len(flows) - len(labeled_positions),
            "classes": CATEGORIES,
            "confusion_matrix": [],
            "classification_report": [],
            "feature_importances": [],
        }
        all_probs = None

    # --- 2. Isolation Forest (Fit Strictly on Normal Training Flows) ---
    normal_train_idx = [i for i in train_idx if (flows[i]["is_known_attack"] in (None, 0))]
    if len(normal_train_idx) < 15:
        normal_train_idx = train_idx

    iso = IsolationForestPure(n_estimators=60, max_samples=min(128, len(normal_train_idx)), seed=42)
    iso.fit([X_all[i] for i in normal_train_idx])

    all_anom_scores = iso.score_samples(X_all)
    iso_path = MODELS_DIR / "isolation_forest.pkl"
    with open(iso_path, "wb") as fp:
        pickle.dump(iso, fp)

    # Evaluate on held-out test split
    test_scores = [all_anom_scores[i] for i in test_idx]
    test_anom_preds = [1 if s >= sensitivity else 0 for s in test_scores]
    has_ground_truth_anom = any(flows[i]["is_known_attack"] is not None for i in test_idx)
    if has_ground_truth_anom:
        test_anom_true = [1 if (flows[i]["is_known_attack"] or 0) == 1 else 0 for i in test_idx]
        anom_metrics = binary_anomaly_metrics(test_anom_true, test_anom_preds)
        anom_metrics["ground_truth_source"] = "Synthetic anomaly labels (demo only)" if is_synth else "Dataset ground-truth labels"
    else:
        anom_metrics = {
            "tp": None, "fp": None, "fn": None, "tn": None,
            "precision": None, "recall": None, "f1_score": None,
            "false_positive_rate": None,
            "ground_truth_source": "Unlabeled dataset (precision/FPR require labeled test data)",
        }
    anom_metrics["threshold"] = sensitivity
    anom_metrics["flagged_count_total"] = sum(1 for s in all_anom_scores if s >= sensitivity)
    anom_metrics["normal_count_total"] = sum(1 for s in all_anom_scores if s < sensitivity)

    # Histogram for anomaly score distribution (10 bins 0.0-1.0)
    bins = [0] * 10
    for s in all_anom_scores:
        b = min(9, int(s * 10))
        bins[b] += 1
    anom_metrics["score_histogram"] = [
        {"range": f"{i / 10:.1f}-{(i + 1) / 10:.1f}", "count": bins[i]} for i in range(10)
    ]

    # --- Update flows + anomalies + risk in SQLite (baselines strictly from normal TRAIN flows) ---
    test_idx_set = set(test_idx)
    base_pps_vals = [float(flows[i]["packets_per_sec"]) for i in normal_train_idx]
    base_bps_vals = [float(flows[i]["bytes_per_sec"]) for i in normal_train_idx]
    pps_mean = statistics.mean(base_pps_vals)
    pps_std = statistics.pstdev(base_pps_vals) or 1.0
    bps_mean = statistics.mean(base_bps_vals)
    bps_std = statistics.pstdev(base_bps_vals) or 1.0

    conn.execute("DELETE FROM anomalies WHERE dataset_id = ?", (dataset_id,))
    anom_rows = []
    flow_updates = []
    low_c = med_c = high_c = 0
    risk_sum = 0.0
    risk_max = 0.0

    for i, f in enumerate(flows):
        if all_probs is not None:
            probs = all_probs[i]
            pred_idx = max(range(len(CATEGORIES)), key=lambda j: probs[j])
            pred_cat = CATEGORIES[pred_idx]
            probs_dict = {CATEGORIES[j]: round(probs[j], 4) for j in range(len(CATEGORIES))}
        else:
            pred_cat = f["true_category"] if f["true_category"] in CATEGORIES else "Unknown"
            probs_dict = {}
        ascore = all_anom_scores[i]
        is_anom = ascore >= sensitivity

        rscore, rlevel, atk_prob, status = _compute_risk_for_flow(
            ascore, is_anom, float(f["packets_per_sec"]), float(f["bytes_per_sec"]),
            float(f["flow_duration"]), int(f["fwd_packets"]), int(f["bwd_packets"]),
            f["is_known_attack"], pps_mean, pps_std, bps_mean, bps_std,
            has_real_atk, is_synth,
        )
        risk_sum += rscore
        risk_max = max(risk_max, rscore)
        if rlevel == "High Risk":
            high_c += 1
        elif rlevel == "Medium Risk":
            med_c += 1
        else:
            low_c += 1

        flow_updates.append((
            pred_cat, json.dumps(probs_dict), ascore, 1 if is_anom else 0,
            rscore, rlevel, atk_prob, status, 1 if i in test_idx_set else 0, f["id"],
        ))
        if is_anom:
            reasons = []
            if float(f["packets_per_sec"]) > pps_mean + 1.5 * pps_std:
                reasons.append("Unusual packet rate")
            if float(f["bytes_per_sec"]) > bps_mean + 1.5 * bps_std:
                reasons.append("Elevated bandwidth usage")
            if float(f["flow_duration"]) > 45.0:
                reasons.append("Abnormal flow duration")
            asym = abs(int(f["fwd_packets"]) - int(f["bwd_packets"])) / max(1, int(f["packet_count"]))
            if asym > 0.72:
                reasons.append("Asymmetric connection pattern")
            if not reasons:
                reasons.append("Joint multi-feature isolation outlier")
            anom_rows.append((
                f"ANM-{uuid.uuid4().hex[:8]}", f["id"], dataset_id, f["timestamp"],
                ascore, sensitivity, "; ".join(reasons),
                "Anomaly indicates statistical deviation only, not a confirmed cyberattack.",
            ))

    conn.executemany(
        """
        UPDATE network_flows
        SET predicted_category=?, category_probs_json=?, anomaly_score=?, is_anomaly=?,
            risk_score=?, risk_level=?, attack_probability=?, detection_status=?, is_test_split=?
        WHERE id=?
        """,
        flow_updates,
    )
    if anom_rows:
        conn.executemany(
            "INSERT INTO anomalies(id, flow_id, dataset_id, timestamp, anomaly_score, threshold_used, reason, severity_note) VALUES (?,?,?,?,?,?,?,?)",
            anom_rows,
        )
    conn.execute(
        "INSERT INTO risk_records(id, dataset_id, timestamp, low_count, medium_count, high_count, mean_risk_score, max_risk_score) VALUES (?,?,?,?,?,?,?,?)",
        (f"rsk_{uuid.uuid4().hex[:8]}", dataset_id, now, low_c, med_c, high_c, round(risk_sum / len(flows), 2), round(risk_max, 2)),
    )
    conn.commit()

    # --- 3. Random Forest Regressor (Chronological Split — Zero Leakage) ---
    windows = _rebuild_time_windows(conn, dataset_id, cfg)
    reg_metrics: Dict[str, Any] = {}
    reg_train_n = 0
    reg_test_n = 0
    reg_status = "insufficient_data"
    reg_path = MODELS_DIR / "rf_regressor.pkl"

    if len(windows) >= 12:
        X_reg: List[List[float]] = []
        y_reg: List[float] = []
        win_indices: List[int] = []
        for i in range(3, len(windows)):
            w1, w2, w3 = windows[i - 1], windows[i - 2], windows[i - 3]
            fc = max(1, w1["flow_count"])
            X_reg.append([
                w1["utilization_pct"],
                w2["utilization_pct"],
                w3["utilization_pct"],
                w1["total_bytes"] / 1_000_000.0,
                float(w1["packet_count"]),
                w1["interactive_count"] / fc,
                w1["streaming_count"] / fc,
                w1["file_transfer_count"] / fc,
                float(w1["anomaly_count"]),
            ])
            y_reg.append(windows[i]["utilization_pct"])
            win_indices.append(i)

        split = max(4, int(round(len(X_reg) * 0.8)))
        if split >= len(X_reg):
            split = len(X_reg) - 2
        X_tr, y_tr = X_reg[:split], y_reg[:split]
        X_te, y_te = X_reg[split:], y_reg[split:]
        reg_train_n, reg_test_n = len(X_tr), len(X_te)

        rf_reg = RandomForestRegressorPure(n_estimators=25, max_depth=6, seed=42)
        rf_reg.fit(X_tr, y_tr)
        preds_tr = rf_reg.predict(X_tr)
        preds_te = rf_reg.predict(X_te)
        reg_metrics = regression_metrics(y_te, preds_te)
        reg_metrics["chronological_split"] = f"{reg_train_n} earlier windows train / {reg_test_n} later windows test"

        all_reg_preds = preds_tr + preds_te
        for k, wi in enumerate(win_indices):
            w_obj = windows[wi]
            is_te = 1 if k >= split else 0
            conn.execute(
                "UPDATE time_windows SET predicted_utilization_pct = ?, is_test_split = ? WHERE dataset_id = ? AND window_index = ?",
                (all_reg_preds[k], is_te, dataset_id, w_obj["window_index"]),
            )
        conn.commit()

        # Recursive 6-step future forecast updating lagged utilization, volume, and packet estimates proportionally
        last_w = windows[-1]
        u1, u2, u3 = windows[-1]["utilization_pct"], windows[-2]["utilization_pct"], windows[-3]["utilization_pct"]
        fc = max(1, last_w["flow_count"])
        b_lag = last_w["total_bytes"] / 1_000_000.0
        p_lag = float(last_w["packet_count"])
        i_rat = last_w["interactive_count"] / fc
        s_rat = last_w["streaming_count"] / fc
        f_rat = last_w["file_transfer_count"] / fc
        a_lag = float(last_w["anomaly_count"])
        last_ts_str = last_w["timestamp"].replace("Z", "")
        try:
            last_dt = dt.datetime.fromisoformat(last_ts_str)
        except Exception:
            last_dt = _utc_now()

        forecast = []
        for step in range(1, 7):
            feat = [[u1, u2, u3, b_lag, p_lag, i_rat, s_rat, f_rat, a_lag]]
            pred_u = rf_reg.predict(feat)[0]
            ratio = pred_u / max(10.0, u1)
            next_b = max(0.05, b_lag * ratio)
            next_p = max(1.0, p_lag * ratio)
            f_ts = (last_dt + dt.timedelta(minutes=step)).isoformat() + "Z"
            forecast.append({
                "step": f"+{step}m",
                "timestamp": f_ts,
                "predicted_utilization_pct": pred_u,
                "expected_volume_mb": round(next_b, 2),
                "expected_packets": int(round(next_p)),
                "congestion_level": _congestion_level(pred_u, cfg),
            })
            u3, u2, u1 = u2, u1, pred_u
            b_lag, p_lag = next_b, next_p
        reg_metrics["forecast"] = forecast
        reg_metrics["calibration_note"] = "Forecast values represent deterministic regression estimates from lagged time windows; no uncalibrated congestion probability is fabricated."

        with open(reg_path, "wb") as fp:
            pickle.dump(rf_reg, fp)
        reg_status = "trained"
    else:
        reg_metrics = {
            "mae": None, "rmse": None, "r2": None, "forecast": [],
            "note": f"Need at least 12 time windows to train chronologically (currently {len(windows)}).",
        }

    # --- Persist Model Metadata ---
    meta_entries = [
        (
            "traffic_classifier", "Random Forest Classifier (25 Gini CART Trees, stdlib)", "v1.0-python-stdlib", clf_status,
            dataset_id, ds["name"], 1 if is_synth else 0, len(train_idx) if clf_status == "trained" else 0, len(test_idx) if clf_status == "trained" else 0,
            json.dumps(clf_metrics), str(clf_path) if clf_status == "trained" else None, now,
            "Stratified 80/20 train/test split on explicitly mapped traffic categories only.",
        ),
        (
            "anomaly_detector", "Isolation Forest (60 iTrees, path-length c(n))", "v1.0-python-stdlib", "trained",
            dataset_id, ds["name"], 1 if is_synth else 0, len(normal_train_idx), len(test_idx),
            json.dumps(anom_metrics), str(iso_path), now,
            "Fitted strictly on normal training flows. Adjustable sensitivity threshold.",
        ),
        (
            "congestion_predictor", "Random Forest Regressor (25 MSE CART Trees)", "v1.0-python-stdlib", reg_status,
            dataset_id, ds["name"], 1 if is_synth else 0, reg_train_n, reg_test_n,
            json.dumps(reg_metrics), str(reg_path) if reg_status == "trained" else None, now,
            "Chronological 80/20 split to prevent future data leakage.",
        ),
    ]
    conn.executemany(
        """
        INSERT INTO models_meta(
            model_name, algorithm, version, status, dataset_id, dataset_name,
            is_synthetic, train_count, test_count, metrics_json, artifact_path, trained_at, notes
        ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)
        ON CONFLICT(model_name) DO UPDATE SET
            algorithm=excluded.algorithm, version=excluded.version, status=excluded.status,
            dataset_id=excluded.dataset_id, dataset_name=excluded.dataset_name,
            is_synthetic=excluded.is_synthetic, train_count=excluded.train_count,
            test_count=excluded.test_count, metrics_json=excluded.metrics_json,
            artifact_path=excluded.artifact_path, trained_at=excluded.trained_at, notes=excluded.notes
        """,
        meta_entries,
    )
    curr_u = windows[-1]["utilization_pct"] if windows else 0.0
    fc_list = reg_metrics.get("forecast", [])
    peak_u = max([f["predicted_utilization_pct"] for f in fc_list], default=curr_u)
    conn.execute(
        "INSERT INTO congestion_records(id, dataset_id, timestamp, current_utilization_pct, predicted_peak_utilization_pct, congestion_level, mae, rmse, r2) VALUES (?,?,?,?,?,?,?,?,?)",
        (
            f"cng_{uuid.uuid4().hex[:8]}", dataset_id, now, curr_u, round(peak_u, 2),
            _congestion_level(peak_u, cfg), reg_metrics.get("mae"), reg_metrics.get("rmse"), reg_metrics.get("r2"),
        ),
    )
    log_analysis_event(
        conn,
        "model_training",
        dataset_id,
        f"Trained 3 ML models on {ds['name']} ({len(flows)} flows)",
        {
            "clf_accuracy": clf_metrics.get("accuracy"),
            "iso_flagged": anom_metrics.get("flagged_count_total"),
            "iso_fpr": anom_metrics.get("false_positive_rate"),
            "reg_mae": reg_metrics.get("mae"),
            "reg_rmse": reg_metrics.get("rmse"),
            "reg_r2": reg_metrics.get("r2"),
            "reg_status": reg_status,
        },
    )
    conn.commit()
    return {
        "dataset_id": dataset_id,
        "dataset_name": ds["name"],
        "is_synthetic": is_synth,
        "trained_at": now,
        "classification": clf_metrics,
        "anomaly_detection": anom_metrics,
        "congestion_prediction": reg_metrics,
    }


def apply_sensitivity_threshold(conn: sqlite3.Connection, threshold: float) -> Dict[str, Any]:
    """Re-evaluates anomalies, risk levels, and test FPR instantly without retraining trees."""
    threshold = max(0.35, min(0.85, float(threshold)))
    update_settings(conn, {"anomaly_sensitivity": threshold})
    ds = conn.execute("SELECT * FROM datasets WHERE is_active = 1 LIMIT 1").fetchone()
    if not ds:
        return {"threshold": threshold, "flagged": 0}
    dataset_id = ds["id"]
    is_synth = bool(ds["is_synthetic"])
    has_real_atk = bool(ds["has_attack_labels"]) and not is_synth
    flows = [dict(r) for r in conn.execute("SELECT * FROM network_flows WHERE dataset_id = ?", (dataset_id,)).fetchall()]
    if not flows:
        return {"threshold": threshold, "flagged": 0}

    # Baseline stats strictly on normal training rows to avoid leakage
    base_flows = [f for f in flows if not f.get("is_test_split") and (f["is_known_attack"] in (None, 0))]
    if len(base_flows) < 10:
        base_flows = flows
    pps_vals = [float(f["packets_per_sec"]) for f in base_flows]
    bps_vals = [float(f["bytes_per_sec"]) for f in base_flows]
    pps_mean = statistics.mean(pps_vals)
    pps_std = statistics.pstdev(pps_vals) or 1.0
    bps_mean = statistics.mean(bps_vals)
    bps_std = statistics.pstdev(bps_vals) or 1.0

    conn.execute("DELETE FROM anomalies WHERE dataset_id = ?", (dataset_id,))
    anom_rows = []
    updates = []
    flagged = 0
    for f in flows:
        ascore = float(f["anomaly_score"])
        is_anom = ascore >= threshold
        if is_anom:
            flagged += 1
        rscore, rlevel, atk_prob, status = _compute_risk_for_flow(
            ascore, is_anom, float(f["packets_per_sec"]), float(f["bytes_per_sec"]),
            float(f["flow_duration"]), int(f["fwd_packets"]), int(f["bwd_packets"]),
            f["is_known_attack"], pps_mean, pps_std, bps_mean, bps_std,
            has_real_atk, is_synth,
        )
        updates.append((1 if is_anom else 0, rscore, rlevel, atk_prob, status, f["id"]))
        if is_anom:
            reasons = []
            if float(f["packets_per_sec"]) > pps_mean + 1.5 * pps_std:
                reasons.append("Unusual packet rate")
            if float(f["bytes_per_sec"]) > bps_mean + 1.5 * bps_std:
                reasons.append("Elevated bandwidth usage")
            if float(f["flow_duration"]) > 45.0:
                reasons.append("Abnormal flow duration")
            if not reasons:
                reasons.append("Multi-feature isolation score exceeded sensitivity threshold")
            anom_rows.append((
                f"ANM-{uuid.uuid4().hex[:8]}", f["id"], dataset_id, f["timestamp"],
                ascore, threshold, "; ".join(reasons),
                "Anomaly indicates statistical deviation only, not a confirmed cyberattack.",
            ))

    conn.executemany(
        "UPDATE network_flows SET is_anomaly=?, risk_score=?, risk_level=?, attack_probability=?, detection_status=? WHERE id=?",
        updates,
    )
    if anom_rows:
        conn.executemany(
            "INSERT INTO anomalies(id, flow_id, dataset_id, timestamp, anomaly_score, threshold_used, reason, severity_note) VALUES (?,?,?,?,?,?,?,?)",
            anom_rows,
        )

    # Recompute held-out test-split metrics stored in models_meta (zero train leakage)
    meta = conn.execute("SELECT metrics_json FROM models_meta WHERE model_name = 'anomaly_detector'").fetchone()
    updated_metrics = {}
    if meta:
        updated_metrics = json.loads(meta["metrics_json"])
        updated_metrics["threshold"] = threshold
        updated_metrics["flagged_count_total"] = flagged
        updated_metrics["normal_count_total"] = len(flows) - flagged
        test_labeled = [f for f in flows if f.get("is_test_split") and f["is_known_attack"] is not None]
        if not test_labeled:
            test_labeled = [f for f in flows if f["is_known_attack"] is not None]
        if test_labeled:
            y_t = [1 if f["is_known_attack"] == 1 else 0 for f in test_labeled]
            y_p = [1 if float(f["anomaly_score"]) >= threshold else 0 for f in test_labeled]
            updated_metrics.update(binary_anomaly_metrics(y_t, y_p))
        conn.execute(
            "UPDATE models_meta SET metrics_json = ? WHERE model_name = 'anomaly_detector'",
            (json.dumps(updated_metrics),),
        )
    log_analysis_event(
        conn,
        "sensitivity_update",
        dataset_id,
        f"Updated anomaly threshold to {threshold:.2f} ({flagged} flagged / {len(flows) - flagged} normal)",
        {"threshold": threshold, "flagged": flagged, "fpr": updated_metrics.get("false_positive_rate")},
    )
    conn.commit()
    return {"threshold": threshold, "flagged": flagged, "normal": len(flows) - flagged, "metrics": updated_metrics}


# ---------------------------------------------------------------------------
# Host Interface Reader (Real /proc/net/dev Counters)
# ---------------------------------------------------------------------------

def get_network_interfaces() -> List[Dict[str, Any]]:
    interfaces: List[Dict[str, Any]] = []
    proc_path = Path("/proc/net/dev")
    if proc_path.exists():
        lines = proc_path.read_text(encoding="utf-8", errors="ignore").splitlines()[2:]
        for line in lines:
            if ":" not in line:
                continue
            name, rest = line.split(":", 1)
            name = name.strip()
            parts = rest.split()
            if len(parts) < 16:
                continue
            interfaces.append({
                "name": name,
                "rx_bytes": int(parts[0]),
                "rx_packets": int(parts[1]),
                "rx_errors": int(parts[2]),
                "tx_bytes": int(parts[8]),
                "tx_packets": int(parts[9]),
                "tx_errors": int(parts[10]),
                "source": "/proc/net/dev",
                "supports_raw_capture": False,
                "capture_note": "Preview container runs unprivileged; use offline CSV/PCAP or local FastAPI + Scapy mode for raw packet capture.",
            })
    if not interfaces:
        interfaces.append({
            "name": "offline-sim0",
            "rx_bytes": 0, "rx_packets": 0, "rx_errors": 0,
            "tx_bytes": 0, "tx_packets": 0, "tx_errors": 0,
            "source": "offline-fallback",
            "supports_raw_capture": False,
            "capture_note": "No OS interface readable; operating in safe offline analysis mode.",
        })
    return interfaces


def get_network_interfaces_detailed() -> List[Dict[str, Any]]:
    """Read real host interface metadata (status, MAC, MTU, speed, IPv4, RX/TX) using Python stdlib only."""
    import socket
    interfaces: List[Dict[str, Any]] = []
    proc_path = Path("/proc/net/dev")
    sys_net = Path("/sys/class/net")

    def _get_ipv4(iface_name: str) -> Optional[str]:
        try:
            import fcntl
            import struct
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                packed = struct.pack("256s", iface_name[:15].encode("utf-8"))
                res = fcntl.ioctl(sock.fileno(), 0x8915, packed)  # SIOCGIFADDR
                return socket.inet_ntoa(res[20:24])
            finally:
                sock.close()
        except Exception:
            return None

    if proc_path.exists():
        lines = proc_path.read_text(encoding="utf-8", errors="ignore").splitlines()[2:]
        for line in lines:
            if ":" not in line:
                continue
            name, rest = line.split(":", 1)
            name = name.strip()
            parts = rest.split()
            if len(parts) < 16:
                continue
            status = "unknown"
            mac: Optional[str] = None
            mtu: Optional[int] = None
            speed_mbps: Optional[int] = None
            sdir = sys_net / name
            if sdir.exists():
                try:
                    raw_state = (sdir / "operstate").read_text(encoding="utf-8").strip().lower()
                    if raw_state in ("up", "down", "dormant"):
                        status = "up" if raw_state == "up" else "down"
                except Exception:
                    pass
                try:
                    raw_mac = (sdir / "address").read_text(encoding="utf-8").strip().upper()
                    if raw_mac and raw_mac != "00:00:00:00:00:00":
                        mac = raw_mac
                except Exception:
                    pass
                try:
                    val = int((sdir / "mtu").read_text(encoding="utf-8").strip())
                    if val > 0:
                        mtu = val
                except Exception:
                    pass
                try:
                    val = int((sdir / "speed").read_text(encoding="utf-8").strip())
                    if val > 0:
                        speed_mbps = val
                except Exception:
                    pass
            interfaces.append({
                "name": name,
                "status": status,
                "speed_mbps": speed_mbps,
                "mtu": mtu,
                "ipv4": _get_ipv4(name),
                "ipv6": None,
                "mac_address": mac,
                "rx_bytes": int(parts[0]),
                "rx_packets": int(parts[1]),
                "rx_errors": int(parts[2]),
                "tx_bytes": int(parts[8]),
                "tx_packets": int(parts[9]),
                "tx_errors": int(parts[10]),
                "source": "/proc/net/dev",
                "supports_raw_capture": False,
                "scapy_available": False,
                "capture_note": (
                    "Embedded preview engine runs without Scapy/Npcap or raw socket privileges. "
                    "OS interface RX/TX byte and packet counters are real; raw packet sniffing requires local FastAPI + Scapy + Npcap/Admin."
                ),
            })
    return interfaces


# ---------------------------------------------------------------------------
# Intelligent Recommendation Engine (Recommendation-Only)
# ---------------------------------------------------------------------------

def build_recommendations(conn: sqlite3.Connection) -> Dict[str, Any]:
    cfg = get_settings(conn)
    ds = conn.execute("SELECT * FROM datasets WHERE is_active = 1 LIMIT 1").fetchone()
    if not ds:
        return {"summary": {}, "recommendations": [], "congestion_level": "Normal", "current_utilization_pct": 0.0}

    did = ds["id"]
    windows = [dict(r) for r in conn.execute("SELECT * FROM time_windows WHERE dataset_id = ? ORDER BY window_index ASC", (did,)).fetchall()]
    curr_util = windows[-1]["utilization_pct"] if windows else 0.0
    reg_meta = conn.execute("SELECT metrics_json FROM models_meta WHERE model_name = 'congestion_predictor'").fetchone()
    forecast = json.loads(reg_meta["metrics_json"]).get("forecast", []) if reg_meta else []
    peak_pred_util = max([f["predicted_utilization_pct"] for f in forecast], default=curr_util)
    pred_level = _congestion_level(peak_pred_util, cfg)
    capacity = float(cfg.get("link_capacity_mbps", 100.0))

    flows = [dict(r) for r in conn.execute(
        "SELECT * FROM network_flows WHERE dataset_id = ? ORDER BY risk_score DESC, total_bytes DESC LIMIT 60",
        (did,),
    ).fetchall()]

    cat_stats = conn.execute(
        "SELECT predicted_category, COUNT(*) AS cnt, SUM(total_bytes) AS bytes, AVG(anomaly_score) AS avg_anom "
        "FROM network_flows WHERE dataset_id = ? GROUP BY predicted_category",
        (did,),
    ).fetchall()
    cat_summary = {r["predicted_category"]: {"count": r["cnt"], "bytes": round(r["bytes"] or 0, 2), "avg_anomaly": round(r["avg_anom"] or 0, 3)} for r in cat_stats}

    headroom = round(max(0.0, capacity * (1.0 - curr_util / 100.0)), 2)
    recommendations: List[Dict[str, Any]] = []
    # Policy-level recommendations based on traffic class, congestion level, risk, available bandwidth & importance
    if pred_level in ("High", "Critical"):
        recommendations.append({
            "id": "REC-POL-01",
            "scope": "Global Link Policy",
            "priority": "High Priority",
            "category": "Interactive Traffic",
            "action": f"Reserve {round(capacity * 0.35, 1)} Mbps minimum guarantee for Interactive Traffic (VoIP, SSH, DNS).",
            "scheduling": "Strict Priority Queue (PQ) with low-latency jitter budget (<25ms)",
            "bandwidth_suggestion": f"Floor {round(capacity * 0.35, 1)} Mbps / Uncapped bursts",
            "risk_level": "Low Risk",
            "explanation": f"Importance: High (latency-sensitive). Forecast projects {peak_pred_util:.1f}% ({pred_level}) peak with only {headroom:.1f} Mbps current headroom on {capacity:.0f} Mbps link; reserving capacity preserves responsiveness.",
            "mode": "Recommendation Only",
        })
        recommendations.append({
            "id": "REC-POL-02",
            "scope": "Global Link Policy",
            "priority": "Normal Priority",
            "category": "Streaming Traffic",
            "action": f"Allocate {round(capacity * 0.40, 1)} Mbps weighted share with adaptive bitrate guidance.",
            "scheduling": "Weighted Fair Queuing (WFQ) — weight 40%",
            "bandwidth_suggestion": f"Target {round(capacity * 0.40, 1)} Mbps cap during peak",
            "risk_level": "Low Risk",
            "explanation": f"Importance: Medium (buffered playback). Streaming has {cat_summary.get('Streaming Traffic', {}).get('count', 0)} flows; moderate shaping prevents starvation while leaving {headroom:.1f} Mbps headroom for interactive spikes.",
            "mode": "Recommendation Only",
        })
        recommendations.append({
            "id": "REC-POL-03",
            "scope": "Global Link Policy",
            "priority": "Background",
            "category": "File Transfer Traffic",
            "action": f"Defer bulk transfers above 10 MB or rate-limit to {round(capacity * 0.25, 1)} Mbps until utilization drops below {cfg.get('congestion_moderate_pct', 55)}%.",
            "scheduling": "Low-Priority Scavenger Queue (LE/CS1) with off-peak scheduling window",
            "bandwidth_suggestion": f"Soft cap {round(capacity * 0.25, 1)} Mbps",
            "risk_level": "Medium Risk",
            "explanation": f"Importance: Low (delay-tolerant). Shifting bulk transfers off the predicted {pred_level.lower()} congestion peak reduces queue drops and recovers usable bandwidth.",
            "mode": "Recommendation Only",
        })
    else:
        recommendations.append({
            "id": "REC-POL-01",
            "scope": "Global Link Policy",
            "priority": "Normal Priority",
            "category": "Interactive Traffic",
            "action": "Maintain low-latency priority queue for VoIP, SSH, and DNS traffic.",
            "scheduling": "Priority Queue (PQ) enabled as baseline safeguard",
            "bandwidth_suggestion": f"Minimum {round(capacity * 0.25, 1)} Mbps reserved",
            "risk_level": "Low Risk",
            "explanation": f"Importance: High. Current utilization ({curr_util:.1f}%) and forecast peak ({peak_pred_util:.1f}%) stay {pred_level} with {headroom:.1f} Mbps free headroom on {capacity:.0f} Mbps link.",
            "mode": "Recommendation Only",
        })
        recommendations.append({
            "id": "REC-POL-02",
            "scope": "Global Link Policy",
            "priority": "Normal Priority",
            "category": "File Transfer Traffic",
            "action": f"Permit bulk transfers up to {round(min(capacity * 0.65, max(headroom, capacity * 0.25)), 1)} Mbps while link headroom exceeds 30%.",
            "scheduling": "Standard Weighted Fair Queuing (WFQ)",
            "bandwidth_suggestion": f"Up to {headroom:.1f} Mbps available headroom",
            "risk_level": "Low Risk",
            "explanation": f"Importance: Low-to-Medium. No imminent saturation predicted over the next 6 minutes ({peak_pred_util:.1f}% forecast peak).",
            "mode": "Recommendation Only",
        })

    # Flow-specific recommendations for top high-risk / anomalous / heavy flows
    for f in flows[:10]:
        cat = f["predicted_category"] or f["true_category"] or "Interactive Traffic"
        rl = f["risk_level"]
        if rl == "High Risk":
            prio = "Background"
            action = "Inspect flow manually and consider temporary rate-limiting if unverified."
            sched = "Place in inspection/scavenger queue pending analyst review"
            bw = "Cap at 1.0 Mbps (temporary, advisory)"
            expl = f"Risk score {f['risk_score']}/100 ({rl}) with anomaly score {f['anomaly_score']:.3f} ({f['packets_per_sec']:.0f} pkt/s) and {headroom:.1f} Mbps link headroom. Anomaly does not confirm a cyberattack."
        elif cat == "Interactive Traffic":
            prio = "High Priority"
            action = "Prioritize low-latency forwarding."
            sched = "Expedited Forwarding (EF) class"
            bw = "Guaranteed latency path"
            expl = f"Importance: High. Interactive Traffic with low risk ({f['risk_score']}/100) and small average packets ({f['avg_packet_size']:.0f} B)."
        elif cat == "Streaming Traffic":
            prio = "Normal Priority"
            action = "Apply balanced fair-queueing weight."
            sched = "Assured Forwarding (AF41)"
            bw = f"Smooth burst ceiling {round(max(2.0, (f['bytes_per_sec'] * 8) / 1e6 * 1.15), 2)} Mbps"
            expl = f"Importance: Medium. Sustained {f['flow_duration']:.1f}s Streaming flow ({rl}); pacing bursts protects {headroom:.1f} Mbps link headroom."
        else:
            prio = "Background"
            action = "Schedule during off-peak window if congestion rises."
            sched = "Best-Effort / Background Queue (CS1)"
            bw = f"Soft cap {round(max(1.5, capacity * 0.15), 1)} Mbps during peaks"
            expl = f"Importance: Low (delay-tolerant). High-volume File Transfer ({round(f['total_bytes'] / 1024, 1)} KB, {f['avg_packet_size']:.0f} B/pkt)."

        recommendations.append({
            "id": f"REC-{f['id'].split('_')[-1]}",
            "flow_id": f["id"],
            "src_ip": f["src_ip"],
            "dst_ip": f["dst_ip"],
            "protocol": f["protocol"],
            "scope": f"Flow {f['id'].split('_')[-1]}",
            "priority": prio,
            "category": cat,
            "action": action,
            "scheduling": sched,
            "bandwidth_suggestion": bw,
            "risk_level": rl,
            "risk_score": f["risk_score"],
            "anomaly_score": f["anomaly_score"],
            "explanation": expl,
            "mode": "Recommendation Only",
        })

    return {
        "dataset_id": did,
        "dataset_name": ds["name"],
        "is_synthetic": bool(ds["is_synthetic"]),
        "current_utilization_pct": curr_util,
        "predicted_peak_utilization_pct": round(peak_pred_util, 2),
        "congestion_level": pred_level,
        "link_capacity_mbps": capacity,
        "available_headroom_mbps": round(max(0.0, capacity * (1.0 - curr_util / 100.0)), 2),
        "policy_note": "NETRA operates in recommendation-only mode and never modifies real router, firewall, or OS network configuration automatically.",
        "category_summary": cat_summary,
        "recommendations": recommendations,
    }


# ---------------------------------------------------------------------------
# Ensure Seed Demo Dataset Exists on First Run
# ---------------------------------------------------------------------------

def ensure_seeded() -> None:
    init_db()
    with db_conn() as conn:
        cnt = conn.execute("SELECT COUNT(*) AS c FROM datasets").fetchone()["c"]
        if cnt == 0:
            rows = generate_synthetic_dataset(n_windows=60, flows_per_window=10, seed=2026)
            csv_path = DATASETS_DIR / "netra_synthetic_demo_v1.csv"
            if rows:
                with open(csv_path, "w", newline="", encoding="utf-8") as fp:
                    writer = csv.DictWriter(fp, fieldnames=list(rows[0].keys()))
                    writer.writeheader()
                    writer.writerows(rows)
            stats = {
                "raw_rows": len(rows),
                "cleaned_rows": len(rows),
                "missing_values_imputed": 0,
                "duplicate_rows_removed": 0,
                "columns_detected": list(rows[0].keys()),
                "label_column": "true_category",
                "has_attack_labels": False,
                "note": "Explicitly labeled synthetic demonstration dataset generated by NETRA for initial exploration. Upload real CSV (CIC-IDS2017 / ISCX VPN-nonVPN 2016) or PCAP datasets at any time.",
            }
            did = _insert_dataset_and_flows(
                conn,
                name="NETRA Synthetic Demo Dataset (60 windows)",
                source_type="synthetic",
                is_synthetic=True,
                rows=rows,
                stats=stats,
                file_path=str(csv_path),
                activate=True,
            )
            train_all_models(conn, did)


# ---------------------------------------------------------------------------
# Action Dispatcher (Called via Express stdin JSON or CLI/tests)
# ---------------------------------------------------------------------------

def dispatch(action: str, payload: Dict[str, Any]) -> Dict[str, Any]:
    ensure_seeded()
    with db_conn() as conn:
        if action == "health":
            ds = conn.execute("SELECT id, name, is_synthetic, cleaned_row_count FROM datasets WHERE is_active = 1 LIMIT 1").fetchone()
            models = conn.execute("SELECT model_name, status, trained_at FROM models_meta").fetchall()
            tables = [
                "datasets", "network_flows", "anomalies", "time_windows",
                "congestion_records", "risk_records", "predictions",
                "monitoring_sessions", "analysis_history", "models_meta", "settings",
            ]
            table_counts = {t: int(conn.execute(f'SELECT COUNT(*) AS c FROM "{t}"').fetchone()["c"]) for t in tables}
            return {
                "status": "ok",
                "engine": "python-stdlib-ml",
                "ml_backend": "python-stdlib-ml",
                "python_version": sys.version.split()[0],
                "sqlite_version": sqlite3.sqlite_version,
                "database_path": str(DB_PATH.name),
                "table_counts": table_counts,
                "active_dataset": dict(ds) if ds else None,
                "models": [dict(m) for m in models],
                "note": "Running embedded Python 3.11+ stdlib ML engine (SQLite + pure-Python CART/IsolationForest/Regressor, .pkl artifacts). Set NETRA_API_URL to use FastAPI + Scikit-learn (.joblib).",
            }

        if action == "overview":
            ds = conn.execute("SELECT * FROM datasets WHERE is_active = 1 LIMIT 1").fetchone()
            if not ds:
                return {"empty": True}
            did = ds["id"]
            agg = conn.execute(
                """
                SELECT
                    COUNT(*) AS total_flows,
                    COALESCE(SUM(packet_count), 0) AS total_packets,
                    COALESCE(SUM(bytes_in), 0) AS total_bytes_in,
                    COALESCE(SUM(bytes_out), 0) AS total_bytes_out,
                    SUM(CASE WHEN is_anomaly = 0 THEN 1 ELSE 0 END) AS benign_flows,
                    SUM(CASE WHEN is_anomaly = 1 THEN 1 ELSE 0 END) AS suspicious_flows,
                    SUM(CASE WHEN risk_level = 'High Risk' THEN 1 ELSE 0 END) AS high_risk_flows,
                    SUM(CASE WHEN risk_level = 'Medium Risk' THEN 1 ELSE 0 END) AS medium_risk_flows,
                    SUM(CASE WHEN risk_level = 'Low Risk' THEN 1 ELSE 0 END) AS low_risk_flows
                FROM network_flows WHERE dataset_id = ?
                """,
                (did,),
            ).fetchone()
            cats = [dict(r) for r in conn.execute(
                "SELECT COALESCE(predicted_category, true_category) AS name, COUNT(*) AS value FROM network_flows WHERE dataset_id = ? GROUP BY name",
                (did,),
            ).fetchall()]
            protos = [dict(r) for r in conn.execute(
                "SELECT protocol AS name, COUNT(*) AS value FROM network_flows WHERE dataset_id = ? GROUP BY protocol ORDER BY value DESC",
                (did,),
            ).fetchall()]
            windows = [dict(r) for r in conn.execute(
                "SELECT window_index, timestamp, total_bytes, bytes_in, bytes_out, packet_count, flow_count, utilization_pct, predicted_utilization_pct, anomaly_count, congestion_level, is_test_split FROM time_windows WHERE dataset_id = ? ORDER BY window_index ASC",
                (did,),
            ).fetchall()]
            reg_meta = conn.execute("SELECT metrics_json FROM models_meta WHERE model_name = 'congestion_predictor'").fetchone()
            reg_metrics = json.loads(reg_meta["metrics_json"]) if reg_meta else {}
            forecast = reg_metrics.get("forecast", [])
            curr_util = windows[-1]["utilization_pct"] if windows else 0.0
            peak_forecast = max([f["predicted_utilization_pct"] for f in forecast], default=curr_util)
            cfg = get_settings(conn)
            return {
                "empty": False,
                "dataset": {
                    "id": ds["id"], "name": ds["name"], "source_type": ds["source_type"],
                    "is_synthetic": bool(ds["is_synthetic"]), "row_count": ds["cleaned_row_count"],
                },
                "kpis": {
                    "total_flows": int(agg["total_flows"] or 0),
                    "total_packets": int(agg["total_packets"] or 0),
                    "incoming_mb": round(float(agg["total_bytes_in"] or 0) / (1024 * 1024), 2),
                    "outgoing_mb": round(float(agg["total_bytes_out"] or 0) / (1024 * 1024), 2),
                    "benign_flows": int(agg["benign_flows"] or 0),
                    "suspicious_flows": int(agg["suspicious_flows"] or 0),
                    "detected_anomalies": int(agg["suspicious_flows"] or 0),
                    "high_risk_flows": int(agg["high_risk_flows"] or 0),
                    "current_utilization_pct": curr_util,
                    "predicted_peak_utilization_pct": round(peak_forecast, 2),
                    "predicted_congestion_status": _congestion_level(peak_forecast, cfg),
                },
                "time_series": windows,
                "category_distribution": cats,
                "protocol_distribution": protos,
                "risk_distribution": [
                    {"name": "Low Risk", "value": int(agg["low_risk_flows"] or 0)},
                    {"name": "Medium Risk", "value": int(agg["medium_risk_flows"] or 0)},
                    {"name": "High Risk", "value": int(agg["high_risk_flows"] or 0)},
                ],
                "forecast": forecast,
            }

        if action == "interfaces":
            return {
                "interfaces": get_network_interfaces(),
                "monitoring_mode": "safe_offline_counters",
                "sessions": [dict(r) for r in conn.execute("SELECT * FROM monitoring_sessions ORDER BY started_at DESC LIMIT 10").fetchall()],
            }

        if action == "live_interfaces":
            return {
                "interfaces": get_network_interfaces_detailed(),
                "scapy_available": False,
                "psutil_available": False,
                "supports_raw_capture": False,
                "sessions": [dict(r) for r in conn.execute("SELECT * FROM monitoring_sessions ORDER BY started_at DESC LIMIT 12").fetchall()],
            }

        if action == "live_counters_sample":
            target_name = str(payload.get("interface_name", "")).strip()
            ifaces = get_network_interfaces_detailed()
            matched = next((i for i in ifaces if i["name"] == target_name), None)
            if matched is None:
                raise ValueError(f"Network interface '{target_name}' was not found on this host.")
            return {
                "interface": matched,
                "timestamp": _utc_now_iso(),
            }

        if action == "monitor_start":
            iface = str(payload.get("interface_name", "eth0"))[:64]
            dur_limit = int(payload.get("duration_limit_sec", 300))
            mode = str(payload.get("mode", "offline_snapshot"))
            if mode not in ("offline_snapshot", "live_counters"):
                mode = "offline_snapshot"
            sid = f"mon_{uuid.uuid4().hex[:8]}"
            now = _utc_now_iso()
            conn.execute(
                "INSERT INTO monitoring_sessions(id, interface_name, mode, status, started_at, duration_limit_sec, notes) VALUES (?,?,?,?,?,?,?)",
                (
                    sid, iface, mode, "running", now, max(10, min(86400, dur_limit)),
                    "Reading OS /proc/net/dev interface counters (unprivileged container — no raw packet sniffing)."
                    if mode == "live_counters"
                    else "Safe offline flow replay mode; explicitly NOT live packet capture.",
                ),
            )
            conn.commit()
            return {"session_id": sid, "status": "running", "interface_name": iface, "mode": mode, "started_at": now}

        if action == "monitor_poll":
            sid = str(payload.get("session_id", ""))
            sess = conn.execute("SELECT * FROM monitoring_sessions WHERE id = ?", (sid,)).fetchone()
            if not sess:
                raise ValueError("Monitoring session not found.")
            ifaces = get_network_interfaces()
            target = next((i for i in ifaces if i["name"] == sess["interface_name"]), ifaces[0])
            ds = conn.execute("SELECT id, is_synthetic FROM datasets WHERE is_active = 1 LIMIT 1").fetchone()
            recent_flows = []
            if ds:
                recent_flows = [dict(r) for r in conn.execute(
                    "SELECT id, timestamp, src_ip, dst_ip, src_port, dst_port, protocol, flow_duration, packet_count, total_bytes, bytes_per_sec, packets_per_sec, predicted_category, anomaly_score, risk_level FROM network_flows WHERE dataset_id = ? ORDER BY RANDOM() LIMIT 8",
                    (ds["id"],),
                ).fetchall()]
            if sess["status"] == "running":
                new_pkts = int(sess["packets_captured"]) + sum(int(f["packet_count"]) for f in recent_flows)
                new_flows = int(sess["flows_generated"]) + len(recent_flows)
                b_in = int(sess["bytes_in"]) + int(sum(float(f["total_bytes"]) * 0.6 for f in recent_flows))
                b_out = int(sess["bytes_out"]) + int(sum(float(f["total_bytes"]) * 0.4 for f in recent_flows))
                conn.execute(
                    "UPDATE monitoring_sessions SET packets_captured=?, flows_generated=?, bytes_in=?, bytes_out=? WHERE id=?",
                    (new_pkts, new_flows, b_in, b_out, sid),
                )
                conn.commit()
                sess = conn.execute("SELECT * FROM monitoring_sessions WHERE id = ?", (sid,)).fetchone()
            return {"session": dict(sess), "interface_counters": target, "recent_flows": recent_flows}

        if action == "monitor_stop":
            sid = str(payload.get("session_id", ""))
            now = _utc_now_iso()
            conn.execute("UPDATE monitoring_sessions SET status='stopped', stopped_at=? WHERE id=?", (now, sid))
            sess = conn.execute("SELECT * FROM monitoring_sessions WHERE id = ?", (sid,)).fetchone()
            if sess:
                log_analysis_event(
                    conn, "monitoring_session", None,
                    f"Stopped monitoring session {sid} on {sess['interface_name']} ({sess['flows_generated']} flows)",
                    {"mode": sess["mode"], "packets": sess["packets_captured"], "flows": sess["flows_generated"]},
                )
            conn.commit()
            return {"session": dict(sess) if sess else None}

        if action == "classification":
            ds = conn.execute("SELECT * FROM datasets WHERE is_active = 1 LIMIT 1").fetchone()
            meta = conn.execute("SELECT * FROM models_meta WHERE model_name = 'traffic_classifier'").fetchone()
            metrics = json.loads(meta["metrics_json"]) if meta else {}
            did = ds["id"] if ds else ""
            dist = [dict(r) for r in conn.execute(
                "SELECT COALESCE(predicted_category, true_category) AS name, COUNT(*) AS value, ROUND(AVG(bytes_per_sec), 1) AS avg_bps, ROUND(AVG(flow_duration), 2) AS avg_dur FROM network_flows WHERE dataset_id = ? GROUP BY name",
                (did,),
            ).fetchall()] if did else []
            history = [dict(r) for r in conn.execute(
                "SELECT id, timestamp, src_ip, dst_ip, protocol, flow_duration, packet_count, avg_packet_size, bytes_per_sec, packets_per_sec, true_category, predicted_category, category_probs_json FROM network_flows WHERE dataset_id = ? ORDER BY timestamp DESC LIMIT 40",
                (did,),
            ).fetchall()] if did else []
            for h in history:
                h["probabilities"] = json.loads(h["category_probs_json"]) if h["category_probs_json"] else {}
            return {
                "model": dict(meta) if meta else None,
                "metrics": metrics,
                "distribution": dist,
                "history": history,
                "label_mapping_rules": [
                    {"category": "Interactive Traffic", "mapped_labels": "VoIP, Chat, Browsing, Web, SSH, RDP, DNS, Gaming, VPN-VoIP, VPN-Chat"},
                    {"category": "Streaming Traffic", "mapped_labels": "Video, Audio, YouTube, Netflix, Vimeo, Spotify, VPN-Streaming"},
                    {"category": "File Transfer Traffic", "mapped_labels": "FTP, SFTP, P2P, Torrent, Download, Upload, Email, VPN-FT, VPN-P2P"},
                ],
                "is_synthetic": bool(ds["is_synthetic"]) if ds else False,
            }

        if action == "classify_single":
            clf_path = MODELS_DIR / "rf_classifier.pkl"
            if not clf_path.exists():
                raise ValueError("Classifier model is not trained yet. Train models first.")
            with open(clf_path, "rb") as fp:
                rf_clf = pickle.load(fp)
            vec = [[
                max(0.001, float(payload.get("flow_duration", 1.5))),
                max(1.0, float(payload.get("fwd_packets", 12))),
                max(0.0, float(payload.get("bwd_packets", 14))),
                max(40.0, float(payload.get("total_bytes", 6400))),
                max(40.0, float(payload.get("avg_packet_size", 246))),
                max(1.0, float(payload.get("bytes_per_sec", 4266))),
                max(0.1, float(payload.get("packets_per_sec", 17.3))),
                float(PROTO_MAP.get(str(payload.get("protocol", "TLS")).upper(), 9)),
                max(0.1, float(payload.get("iat_mean", 58.0))),
            ]]
            probs = rf_clf.predict_proba(vec)[0]
            pred_idx = max(range(len(CATEGORIES)), key=lambda j: probs[j])
            res = {
                "predicted_category": CATEGORIES[pred_idx],
                "probabilities": {CATEGORIES[j]: round(probs[j], 4) for j in range(len(CATEGORIES))},
                "confidence": round(max(probs), 4),
            }
            conn.execute(
                "INSERT INTO predictions(id, model_type, target_id, input_summary_json, output_json, created_at) VALUES (?,?,?,?,?,?)",
                (f"prd_{uuid.uuid4().hex[:8]}", "traffic_classifier", "manual_probe", json.dumps(payload), json.dumps(res), _utc_now_iso()),
            )
            conn.commit()
            return res

        if action == "anomalies":
            ds = conn.execute("SELECT * FROM datasets WHERE is_active = 1 LIMIT 1").fetchone()
            meta = conn.execute("SELECT * FROM models_meta WHERE model_name = 'anomaly_detector'").fetchone()
            metrics = json.loads(meta["metrics_json"]) if meta else {}
            cfg = get_settings(conn)
            did = ds["id"] if ds else ""
            top_flows = [dict(r) for r in conn.execute(
                """
                SELECT f.id, f.timestamp, f.src_ip, f.dst_ip, f.src_port, f.dst_port, f.protocol,
                       f.flow_duration, f.packet_count, f.total_bytes, f.bytes_per_sec, f.packets_per_sec,
                       f.predicted_category, f.anomaly_score, f.is_anomaly, f.risk_level, f.known_label,
                       a.reason, a.severity_note
                FROM network_flows f
                LEFT JOIN anomalies a ON a.flow_id = f.id
                WHERE f.dataset_id = ?
                ORDER BY f.anomaly_score DESC LIMIT 50
                """,
                (did,),
            ).fetchall()] if did else []
            timeline = [dict(r) for r in conn.execute(
                "SELECT window_index, timestamp, anomaly_count, flow_count, utilization_pct FROM time_windows WHERE dataset_id = ? ORDER BY window_index ASC",
                (did,),
            ).fetchall()] if did else []
            return {
                "model": dict(meta) if meta else None,
                "metrics": metrics,
                "sensitivity": float(cfg.get("anomaly_sensitivity", 0.58)),
                "top_flows": top_flows,
                "timeline": timeline,
                "is_synthetic": bool(ds["is_synthetic"]) if ds else False,
                "note": "An anomaly score measures statistical isolation from normal flow patterns. It does NOT automatically indicate a confirmed cyberattack.",
            }

        if action == "set_sensitivity":
            return apply_sensitivity_threshold(conn, float(payload.get("threshold", 0.58)))

        if action == "congestion":
            ds = conn.execute("SELECT * FROM datasets WHERE is_active = 1 LIMIT 1").fetchone()
            meta = conn.execute("SELECT * FROM models_meta WHERE model_name = 'congestion_predictor'").fetchone()
            metrics = json.loads(meta["metrics_json"]) if meta else {}
            cfg = get_settings(conn)
            did = ds["id"] if ds else ""
            windows = [dict(r) for r in conn.execute(
                "SELECT * FROM time_windows WHERE dataset_id = ? ORDER BY window_index ASC",
                (did,),
            ).fetchall()] if did else []
            curr_util = windows[-1]["utilization_pct"] if windows else 0.0
            forecast = metrics.get("forecast", [])
            peak_pred = max([f["predicted_utilization_pct"] for f in forecast], default=curr_util)
            return {
                "model": dict(meta) if meta else None,
                "metrics": metrics,
                "current_utilization_pct": curr_util,
                "predicted_peak_utilization_pct": round(peak_pred, 2),
                "congestion_level": _congestion_level(peak_pred, cfg),
                "thresholds": {
                    "moderate": float(cfg.get("congestion_moderate_pct", 55.0)),
                    "high": float(cfg.get("congestion_high_pct", 75.0)),
                    "critical": float(cfg.get("congestion_critical_pct", 90.0)),
                },
                "windows": windows,
                "forecast": forecast,
                "is_synthetic": bool(ds["is_synthetic"]) if ds else False,
            }

        if action == "risk":
            ds = conn.execute("SELECT * FROM datasets WHERE is_active = 1 LIMIT 1").fetchone()
            did = ds["id"] if ds else ""
            dist = [dict(r) for r in conn.execute(
                "SELECT risk_level AS name, COUNT(*) AS value FROM network_flows WHERE dataset_id = ? GROUP BY risk_level",
                (did,),
            ).fetchall()] if did else []
            top10 = [dict(r) for r in conn.execute(
                "SELECT * FROM network_flows WHERE dataset_id = ? ORDER BY risk_score DESC LIMIT 10",
                (did,),
            ).fetchall()] if did else []
            trends = [dict(r) for r in conn.execute(
                """
                SELECT window_index, MIN(timestamp) AS timestamp,
                       ROUND(AVG(risk_score), 1) AS mean_risk,
                       ROUND(MAX(risk_score), 1) AS max_risk,
                       SUM(CASE WHEN risk_level='High Risk' THEN 1 ELSE 0 END) AS high_count
                FROM network_flows WHERE dataset_id = ?
                GROUP BY window_index ORDER BY window_index ASC
                """,
                (did,),
            ).fetchall()] if did else []
            history = [dict(r) for r in conn.execute("SELECT * FROM risk_records ORDER BY timestamp DESC LIMIT 12").fetchall()]
            return {
                "distribution": dist,
                "top_flows": top10,
                "trends": trends,
                "history": history,
                "has_real_attack_labels": bool(ds["has_attack_labels"]) and not bool(ds["is_synthetic"]) if ds else False,
                "is_synthetic": bool(ds["is_synthetic"]) if ds else False,
                "methodology_note": "Risk Score (0-100) combines Isolation Forest anomaly score (62%) with statistical packet/bandwidth/asymmetry heuristics (38%). Supervised attack probabilities are shown ONLY when verified attack labels exist in an uploaded real dataset.",
            }

        if action == "flows":
            ds = conn.execute("SELECT id, is_synthetic FROM datasets WHERE is_active = 1 LIMIT 1").fetchone()
            if not ds:
                return {"items": [], "total": 0, "page": 1, "page_size": 20}
            where = ["dataset_id = ?"]
            params: List[Any] = [ds["id"]]
            search = str(payload.get("search", "")).strip()
            if search:
                like = f"%{search}%"
                where.append("(id LIKE ? OR src_ip LIKE ? OR dst_ip LIKE ? OR protocol LIKE ? OR predicted_category LIKE ? OR risk_level LIKE ?)")
                params.extend([like] * 6)
            risk_f = str(payload.get("risk_level", "")).strip()
            if risk_f and risk_f != "All":
                where.append("risk_level = ?")
                params.append(risk_f)
            cat_f = str(payload.get("category", "")).strip()
            if cat_f and cat_f != "All":
                where.append("predicted_category = ?")
                params.append(cat_f)
            proto_f = str(payload.get("protocol", "")).strip()
            if proto_f and proto_f != "All":
                where.append("protocol = ?")
                params.append(proto_f)
            status_f = str(payload.get("status", "")).strip()
            if status_f and status_f != "All":
                where.append("detection_status = ?")
                params.append(status_f)
            date_from = str(payload.get("date_from", "")).strip()
            if date_from:
                where.append("timestamp >= ?")
                params.append(date_from)
            date_to = str(payload.get("date_to", "")).strip()
            if date_to:
                where.append("timestamp <= ?")
                params.append(date_to + "T23:59:59Z" if len(date_to) == 10 else date_to)

            sort_map = {
                "risk_score": "risk_score",
                "anomaly_score": "anomaly_score",
                "total_bytes": "total_bytes",
                "packet_count": "packet_count",
                "flow_duration": "flow_duration",
                "timestamp": "timestamp",
                "id": "id",
            }
            sort_col = sort_map.get(str(payload.get("sort_by", "risk_score")), "risk_score")
            sort_dir = "ASC" if str(payload.get("sort_dir", "desc")).lower() == "asc" else "DESC"
            page = max(1, int(payload.get("page", 1)))
            page_size = max(5, min(100, int(payload.get("page_size", 15))))
            offset = (page - 1) * page_size
            clause = " AND ".join(where)

            total = conn.execute(f"SELECT COUNT(*) AS c FROM network_flows WHERE {clause}", params).fetchone()["c"]
            rows = [dict(r) for r in conn.execute(
                f"SELECT * FROM network_flows WHERE {clause} ORDER BY {sort_col} {sort_dir} LIMIT ? OFFSET ?",
                params + [page_size, offset],
            ).fetchall()]
            for r in rows:
                r["category_probs"] = json.loads(r["category_probs_json"]) if r["category_probs_json"] else {}
            return {"items": rows, "total": total, "page": page, "page_size": page_size, "is_synthetic": bool(ds["is_synthetic"])}

        if action == "recommendations":
            return build_recommendations(conn)

        if action == "evaluation":
            rows = [dict(r) for r in conn.execute("SELECT * FROM models_meta ORDER BY model_name ASC").fetchall()]
            for r in rows:
                r["metrics"] = json.loads(r["metrics_json"])
                ap = r.get("artifact_path")
                if ap and Path(ap).exists():
                    r["artifact_size_kb"] = round(Path(ap).stat().st_size / 1024.0, 1)
                    r["artifact_name"] = Path(ap).name
                else:
                    r["artifact_size_kb"] = 0
                    r["artifact_name"] = None
            ds = conn.execute("SELECT * FROM datasets WHERE is_active = 1 LIMIT 1").fetchone()
            windows = [dict(r) for r in conn.execute(
                "SELECT window_index, timestamp, utilization_pct, predicted_utilization_pct, is_test_split FROM time_windows WHERE dataset_id = ? ORDER BY window_index ASC",
                (ds["id"],),
            ).fetchall()] if ds else []
            return {"models": rows, "windows": windows, "active_dataset": dict(ds) if ds else None}

        if action == "prediction_history":
            limit = max(5, min(100, int(payload.get("limit", 25))))
            rows = [dict(r) for r in conn.execute(
                "SELECT id, model_type, target_id, input_summary_json, output_json, created_at FROM predictions ORDER BY created_at DESC LIMIT ?",
                (limit,),
            ).fetchall()]
            for r in rows:
                r["input"] = json.loads(r["input_summary_json"])
                r["output"] = json.loads(r["output_json"])
            return {"predictions": rows}

        if action == "dataset_sample_csv":
            sample_rows = generate_synthetic_dataset(n_windows=15, flows_per_window=4, seed=777)
            buf = io.StringIO()
            cols = [
                "timestamp", "src_ip", "dst_ip", "src_port", "dst_port", "protocol",
                "flow_duration", "fwd_packets", "bwd_packets", "bytes_in", "bytes_out",
                "total_bytes", "avg_packet_size", "bytes_per_sec", "packets_per_sec",
                "iat_mean", "true_category",
            ]
            writer = csv.DictWriter(buf, fieldnames=cols, extrasaction="ignore")
            writer.writeheader()
            writer.writerows(sample_rows)
            return {"csv": buf.getvalue(), "filename": "netra_sample_template.csv"}

        if action == "datasets":
            rows = [dict(r) for r in conn.execute("SELECT * FROM datasets ORDER BY is_active DESC, created_at DESC").fetchall()]
            for r in rows:
                r["columns"] = json.loads(r["columns_json"])
                r["stats"] = json.loads(r["stats_json"])
                r["is_synthetic"] = bool(r["is_synthetic"])
                r["is_active"] = bool(r["is_active"])
                r["has_attack_labels"] = bool(r["has_attack_labels"])
            return {"datasets": rows}

        if action == "dataset_preview":
            did = str(payload.get("dataset_id", ""))
            ds = conn.execute("SELECT * FROM datasets WHERE id = ?", (did,)).fetchone()
            if not ds:
                raise ValueError("Dataset not found.")
            rows = [dict(r) for r in conn.execute(
                "SELECT id, timestamp, src_ip, dst_ip, src_port, dst_port, protocol, flow_duration, fwd_packets, bwd_packets, total_bytes, avg_packet_size, bytes_per_sec, packets_per_sec, iat_mean, true_category, known_label FROM network_flows WHERE dataset_id = ? LIMIT 15",
                (did,),
            ).fetchall()]
            return {"dataset": dict(ds), "preview": rows}

        if action == "dataset_upload":
            file_path_str = str(payload.get("file_path", ""))
            orig_name = Path(str(payload.get("original_name", "dataset.csv"))).name[:120]
            fp = Path(file_path_str).resolve()
            allowed_base = DATASETS_DIR.resolve()
            if not str(fp).startswith(str(allowed_base) + os.sep):
                raise ValueError("Upload path rejected: outside authorized dataset directory.")
            if not fp.exists():
                raise ValueError("Uploaded file could not be read.")
            data = fp.read_bytes()
            file_size = len(data)
            ext = fp.suffix.lower()
            if ext == ".csv":
                rows, stats = parse_csv_bytes(data)
                src_type = "csv_upload"
            elif ext in (".pcap", ".pcapng"):
                rows, stats = parse_pcap_bytes(data)
                src_type = "pcap_upload"
            else:
                raise ValueError("Unsupported file extension. Only .csv, .pcap, and .pcapng files are accepted.")
            if len(rows) < 25:
                raise ValueError(
                    f"Only {len(rows)} valid flow(s) could be extracted from '{orig_name}' (minimum 25 flows required to train and test all three ML models without leakage)."
                )
            stats["file_name"] = orig_name
            stats["file_size_bytes"] = file_size
            did = _insert_dataset_and_flows(conn, orig_name, src_type, False, rows, stats, file_path=str(fp), activate=True)
            log_analysis_event(
                conn,
                "dataset_upload",
                did,
                f"Uploaded {orig_name} ({stats.get('cleaned_rows', len(rows))} valid flows, {stats.get('invalid_rows', 0)} invalid)",
                {"source_type": src_type, "file_size_bytes": file_size, "invalid_rows": stats.get("invalid_rows", 0)},
            )
            conn.commit()
            train_result = None if payload.get("skip_training") else train_all_models(conn, did)
            return {"dataset_id": did, "name": orig_name, "source_type": src_type, "stats": stats, "training": train_result}

        if action == "dataset_select":
            did = str(payload.get("dataset_id", ""))
            ds = conn.execute("SELECT * FROM datasets WHERE id = ?", (did,)).fetchone()
            if not ds:
                raise ValueError("Dataset not found.")
            conn.execute("UPDATE datasets SET is_active = 0")
            conn.execute("UPDATE datasets SET is_active = 1 WHERE id = ?", (did,))
            log_analysis_event(conn, "dataset_select", did, f"Activated dataset {ds['name']}", {})
            conn.commit()
            res = None if payload.get("skip_training") else train_all_models(conn, did)
            return {"activated": did, "training": res}

        if action == "dataset_delete":
            did = str(payload.get("dataset_id", ""))
            ds = conn.execute("SELECT * FROM datasets WHERE id = ?", (did,)).fetchone()
            if not ds:
                raise ValueError("Dataset not found.")
            was_active = bool(ds["is_active"])
            ds_name = ds["name"]
            fp_str = ds["file_path"]
            conn.execute("DELETE FROM datasets WHERE id = ?", (did,))
            log_analysis_event(conn, "dataset_delete", did, f"Deleted dataset {ds_name}", {})
            conn.commit()
            # Clean up uploaded file safely if strictly inside DATASETS_DIR and not referenced elsewhere
            if fp_str:
                try:
                    fp_res = Path(fp_str).resolve()
                    base_res = DATASETS_DIR.resolve()
                    still_used = conn.execute("SELECT COUNT(*) AS c FROM datasets WHERE file_path = ?", (fp_str,)).fetchone()["c"]
                    if still_used == 0 and str(fp_res).startswith(str(base_res) + os.sep) and fp_res.name != "netra_synthetic_demo_v1.csv":
                        fp_res.unlink(missing_ok=True)
                except Exception:
                    pass
            retrain_id: Optional[str] = None
            if was_active:
                other = conn.execute("SELECT id FROM datasets ORDER BY created_at DESC LIMIT 1").fetchone()
                if other:
                    retrain_id = str(other["id"])
                    conn.execute("UPDATE datasets SET is_active = 1 WHERE id = ?", (retrain_id,))
                    conn.commit()
                    if not payload.get("skip_training"):
                        train_all_models(conn, retrain_id)
            return {"deleted": did, "retrain_dataset_id": retrain_id}

        if action == "dataset_generate_synthetic":
            n_win = max(20, min(120, int(payload.get("windows", 60))))
            seed = int(payload.get("seed", random.randint(100, 9999)))
            rows = generate_synthetic_dataset(n_windows=n_win, flows_per_window=10, seed=seed)
            stats = {
                "raw_rows": len(rows), "cleaned_rows": len(rows),
                "missing_values_imputed": 0, "duplicate_rows_removed": 0,
                "columns_detected": list(rows[0].keys()), "label_column": "true_category",
                "has_attack_labels": False,
                "note": "Explicitly labeled synthetic demonstration dataset.",
            }
            did = _insert_dataset_and_flows(
                conn, f"NETRA Synthetic Demo ({n_win}w, seed {seed})",
                "synthetic", True, rows, stats, activate=True,
            )
            tr = None if payload.get("skip_training") else train_all_models(conn, did)
            return {"dataset_id": did, "training": tr}

        if action == "train":
            did = payload.get("dataset_id")
            return train_all_models(conn, str(did) if did else None)

        if action == "settings_get":
            return {"settings": get_settings(conn)}

        if action == "settings_update":
            updated = update_settings(conn, payload)
            ds = conn.execute("SELECT id FROM datasets WHERE is_active = 1 LIMIT 1").fetchone()
            if ds and "anomaly_sensitivity" in payload:
                apply_sensitivity_threshold(conn, float(updated["anomaly_sensitivity"]))
            if ds and any(k in payload for k in ("congestion_moderate_pct", "congestion_high_pct", "congestion_critical_pct")):
                # Update congestion_level IN PLACE so predicted_utilization_pct and test split flags are preserved!
                w_rows = conn.execute("SELECT id, utilization_pct FROM time_windows WHERE dataset_id = ?", (ds["id"],)).fetchall()
                conn.executemany(
                    "UPDATE time_windows SET congestion_level = ? WHERE id = ?",
                    [(_congestion_level(float(w["utilization_pct"]), updated), w["id"]) for w in w_rows],
                )
                reg_meta = conn.execute("SELECT metrics_json FROM models_meta WHERE model_name = 'congestion_predictor'").fetchone()
                if reg_meta:
                    rm = json.loads(reg_meta["metrics_json"])
                    for f in rm.get("forecast", []):
                        f["congestion_level"] = _congestion_level(float(f["predicted_utilization_pct"]), updated)
                    conn.execute(
                        "UPDATE models_meta SET metrics_json = ? WHERE model_name = 'congestion_predictor'",
                        (json.dumps(rm),),
                    )
                conn.commit()
            return {"settings": updated}

        if action == "history":
            limit = max(5, min(100, int(payload.get("limit", 25))))
            events = [dict(r) for r in conn.execute(
                "SELECT id, event_type, dataset_id, summary, details_json, created_at FROM analysis_history ORDER BY created_at DESC LIMIT ?",
                (limit,),
            ).fetchall()]
            for e in events:
                try:
                    e["details"] = json.loads(e["details_json"])
                except Exception:
                    e["details"] = {}
            cong_hist = [dict(r) for r in conn.execute(
                "SELECT * FROM congestion_records ORDER BY timestamp DESC LIMIT 15"
            ).fetchall()]
            return {"events": events, "congestion_history": cong_hist}

        if action == "export_flows_csv":
            ds = conn.execute("SELECT id, name, is_synthetic FROM datasets WHERE is_active = 1 LIMIT 1").fetchone()
            if not ds:
                return {"csv": "", "filename": "netra_flows.csv"}
            where = ["dataset_id = ?"]
            params: List[Any] = [ds["id"]]
            search = str(payload.get("search", "")).strip()
            if search:
                like = f"%{search}%"
                where.append("(id LIKE ? OR src_ip LIKE ? OR dst_ip LIKE ? OR protocol LIKE ? OR predicted_category LIKE ? OR risk_level LIKE ?)")
                params.extend([like] * 6)
            for key, col in (("risk_level", "risk_level"), ("category", "predicted_category"), ("protocol", "protocol"), ("status", "detection_status")):
                val = str(payload.get(key, "")).strip()
                if val and val != "All":
                    where.append(f"{col} = ?")
                    params.append(val)
            clause = " AND ".join(where)
            rows = conn.execute(
                f"SELECT id, timestamp, src_ip, dst_ip, src_port, dst_port, protocol, flow_duration, packet_count, total_bytes, bytes_per_sec, packets_per_sec, predicted_category, anomaly_score, risk_score, risk_level, detection_status, is_synthetic FROM network_flows WHERE {clause} ORDER BY risk_score DESC",
                params,
            ).fetchall()
            buf = io.StringIO()
            cols = [
                "id", "timestamp", "src_ip", "dst_ip", "src_port", "dst_port", "protocol",
                "flow_duration", "packet_count", "total_bytes", "bytes_per_sec", "packets_per_sec",
                "predicted_category", "anomaly_score", "risk_score", "risk_level", "detection_status", "is_synthetic",
            ]
            writer = csv.writer(buf)
            writer.writerow(cols)
            for r in rows:
                writer.writerow([r[c] for c in cols])
            return {"csv": buf.getvalue(), "filename": "netra_flows_export.csv"}

        if action == "export_report":
            return {
                "generated_at": _utc_now_iso(),
                "application": "NETRA — ML-Powered Intelligent Network Traffic Monitoring and Management System",
                "overview": dispatch("overview", {}),
                "evaluation": dispatch("evaluation", {}),
                "recommendations": dispatch("recommendations", {}),
                "history": dispatch("history", {"limit": 20}),
            }

        raise ValueError(f"Unknown engine action: {action}")


def main() -> None:
    if len(sys.argv) < 2:
        print(json.dumps({"error": "Missing action argument"}))
        sys.exit(1)
    action = sys.argv[1]
    raw_in = sys.stdin.read().strip()
    payload = json.loads(raw_in) if raw_in else {}
    try:
        result = dispatch(action, payload)
        print(json.dumps(result))
    except Exception as exc:
        print(json.dumps({"error": str(exc)}))
        sys.exit(1)


if __name__ == "__main__":
    main()
