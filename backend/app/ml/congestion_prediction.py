"""Random Forest Congestion Predictor with strict chronological split (Scikit-learn + Joblib)."""
from typing import Any, Dict, List
import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestRegressor
from sklearn.metrics import mean_absolute_error, mean_squared_error, r2_score
from app.core.config import MODELS_DIR

ARTIFACT_PATH = MODELS_DIR / "sklearn_rf_regressor.joblib"


def build_lag_features(windows_df: pd.DataFrame) -> tuple[np.ndarray, np.ndarray]:
    df = windows_df.sort_values("window_index").reset_index(drop=True)
    X_rows, y_rows = [], []
    for i in range(3, len(df)):
        w1, w2, w3 = df.iloc[i - 1], df.iloc[i - 2], df.iloc[i - 3]
        fc = max(1.0, float(w1["flow_count"]))
        X_rows.append([
            float(w1["utilization_pct"]),
            float(w2["utilization_pct"]),
            float(w3["utilization_pct"]),
            float(w1["total_bytes"]) / 1_000_000.0,
            float(w1["packet_count"]),
            float(w1["interactive_count"]) / fc,
            float(w1["streaming_count"]) / fc,
            float(w1["file_transfer_count"]) / fc,
            float(w1["anomaly_count"]),
        ])
        y_rows.append(float(df.iloc[i]["utilization_pct"]))
    return np.array(X_rows), np.array(y_rows)


def train_congestion_model(windows_df: pd.DataFrame) -> Dict[str, Any]:
    if len(windows_df) < 12:
        raise ValueError("Need at least 12 chronological time windows to train the congestion regressor.")
    X, y = build_lag_features(windows_df)
    split = max(4, int(round(len(X) * 0.8)))
    X_train, y_train = X[:split], y[:split]
    X_test, y_test = X[split:], y[split:]

    reg = RandomForestRegressor(n_estimators=150, max_depth=10, random_state=42, n_jobs=-1)
    reg.fit(X_train, y_train)
    preds = reg.predict(X_test)
    mae = float(mean_absolute_error(y_test, preds))
    rmse = float(np.sqrt(mean_squared_error(y_test, preds)))
    r2 = float(r2_score(y_test, preds)) if len(y_test) > 1 else 0.0

    joblib.dump(reg, ARTIFACT_PATH)
    return {
        "train_count": len(X_train),
        "test_count": len(X_test),
        "mae": round(mae, 3),
        "rmse": round(rmse, 3),
        "r2": round(r2, 4),
        "artifact_path": str(ARTIFACT_PATH),
    }


def predict_next_windows(last_features: List[float], steps: int = 6) -> List[float]:
    if not ARTIFACT_PATH.exists():
        raise FileNotFoundError("Congestion predictor artifact not found.")
    reg = joblib.load(ARTIFACT_PATH)
    cur = list(last_features)
    out = []
    for _ in range(steps):
        pred = float(np.clip(reg.predict([cur])[0], 0.0, 100.0))
        ratio = pred / max(10.0, float(cur[0]))
        cur[3] = max(0.05, float(cur[3]) * ratio)
        cur[4] = max(1.0, float(cur[4]) * ratio)
        out.append(round(pred, 2))
        cur[2], cur[1], cur[0] = cur[1], cur[0], pred
    return out
