"""Isolation Forest Anomaly Detection module (Scikit-learn + Joblib)."""
from typing import Any, Dict, List, Optional
import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.metrics import precision_recall_fscore_support
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler
from app.core.config import FLOW_FEATURES, MODELS_DIR

ARTIFACT_PATH = MODELS_DIR / "sklearn_isolation_forest.joblib"


def train_anomaly_detector(df: pd.DataFrame, contamination: float = 0.08) -> Dict[str, Any]:
    if len(df) < 25:
        raise ValueError("Insufficient training data for Isolation Forest (minimum 25 flows).")

    indices = np.arange(len(df))
    has_labels = "is_known_attack" in df.columns and df["is_known_attack"].notna().any()
    stratify = None
    if has_labels and df["is_known_attack"].notna().all():
        y_all = df["is_known_attack"].astype(int).values
        u_vals, u_counts = np.unique(y_all, return_counts=True)
        test_n = max(1, int(round(len(df) * 0.2)))
        if len(u_vals) > 1 and int(np.min(u_counts)) >= 2 and test_n >= len(u_vals):
            stratify = y_all
    train_idx, test_idx = train_test_split(indices, test_size=0.2, random_state=42, stratify=stratify)

    train_df = df.iloc[train_idx]
    test_df = df.iloc[test_idx]
    normal_train_df = train_df[train_df["is_known_attack"] == 0] if has_labels else train_df
    if len(normal_train_df) < 15:
        normal_train_df = train_df

    X_fit = normal_train_df[FLOW_FEATURES].values
    pipe = Pipeline([
        ("scaler", StandardScaler()),
        ("iso", IsolationForest(
            n_estimators=150, contamination=min(0.45, max(0.01, contamination)), random_state=42
        )),
    ])
    pipe.fit(X_fit)

    # Calibrate normalization bounds strictly on training scores (no test leakage)
    train_raw = -pipe.decision_function(train_df[FLOW_FEATURES].values)
    s_min, s_max = float(np.min(train_raw)), float(np.max(train_raw))
    joblib.dump({"pipeline": pipe, "s_min": s_min, "s_max": s_max}, ARTIFACT_PATH)

    all_raw = -pipe.decision_function(df[FLOW_FEATURES].values)
    norm_scores = np.clip((all_raw - s_min) / max(1e-6, (s_max - s_min)), 0.0, 1.0)
    all_preds = (pipe.predict(df[FLOW_FEATURES].values) == -1).astype(int)

    metrics: Dict[str, Any] = {
        "train_count": len(X_fit),
        "test_count": len(test_df),
        "flagged_count": int(all_preds.sum()),
        "normal_count": int((1 - all_preds).sum()),
        "artifact_path": str(ARTIFACT_PATH),
    }
    labeled_test = test_df[test_df["is_known_attack"].notna()] if has_labels else pd.DataFrame()
    if len(labeled_test) > 0:
        test_preds = (pipe.predict(labeled_test[FLOW_FEATURES].values) == -1).astype(int)
        y_true = labeled_test["is_known_attack"].astype(int).values
        prec, rec, f1, _ = precision_recall_fscore_support(y_true, test_preds, average="binary", zero_division=0)
        fp = int(((test_preds == 1) & (y_true == 0)).sum())
        tn = int(((test_preds == 0) & (y_true == 0)).sum())
        metrics.update({
            "precision": round(float(prec), 4),
            "recall": round(float(rec), 4),
            "f1_score": round(float(f1), 4),
            "false_positive_rate": round(fp / max(1, fp + tn), 4),
            "labeled_test_count": int(len(labeled_test)),
        })
    return {"metrics": metrics, "scores": norm_scores.tolist(), "flags": all_preds.tolist()}


def score_flows(X: List[List[float]]) -> List[float]:
    if not ARTIFACT_PATH.exists():
        raise FileNotFoundError("Isolation Forest model not trained yet.")
    bundle = joblib.load(ARTIFACT_PATH)
    pipe = bundle["pipeline"] if isinstance(bundle, dict) else bundle
    raw = -pipe.decision_function(np.array(X))
    if isinstance(bundle, dict) and "s_min" in bundle and "s_max" in bundle:
        s_min, s_max = float(bundle["s_min"]), float(bundle["s_max"])
        norm = np.clip((raw - s_min) / max(1e-6, (s_max - s_min)), 0.0, 1.0)
        return [round(float(v), 4) for v in norm]
    return [round(float(1.0 / (1.0 + np.exp(-3.0 * v))), 4) for v in raw]
