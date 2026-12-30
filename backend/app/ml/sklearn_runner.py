"""Canonical Scikit-learn + Joblib ML runner for FastAPI mode.

Connects app/ml/classification.py, app/ml/anomaly_detection.py, and
app/ml/congestion_prediction.py directly to the shared SQLite database so FastAPI
genuinely trains, persists (.joblib), evaluates, and predicts with Scikit-learn.
"""
from __future__ import annotations

import json
import sqlite3
import statistics
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

import numpy as np
import pandas as pd

import netra_engine
from app.core.config import FLOW_FEATURES, TRAFFIC_CATEGORIES
from app.ml.anomaly_detection import (
    ARTIFACT_PATH as ISO_ARTIFACT,
    train_anomaly_detector,
)
from app.ml.classification import (
    ARTIFACT_PATH as CLF_ARTIFACT,
    predict_single_flow as sklearn_predict_single,
    train_classifier,
)
from app.ml.congestion_prediction import (
    ARTIFACT_PATH as REG_ARTIFACT,
    build_lag_features,
    predict_next_windows,
    train_congestion_model,
)
from app.risk.engine import assess_flow_risk


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _congestion_level(util_pct: float, cfg: Dict[str, Any]) -> str:
    mod = float(cfg.get("congestion_moderate_pct", 55.0))
    high = float(cfg.get("congestion_high_pct", 75.0))
    crit = float(cfg.get("congestion_critical_pct", 90.0))
    if util_pct >= crit:
        return "Critical"
    if util_pct >= high:
        return "High"
    if util_pct >= mod:
        return "Moderate"
    return "Normal"


def train_all_sklearn(dataset_id: Optional[str] = None) -> Dict[str, Any]:
    """Train all 3 Scikit-learn models on the active dataset and persist Joblib artifacts + DB metadata."""
    netra_engine.ensure_seeded()
    with netra_engine.db_conn() as conn:
        cfg = netra_engine.get_settings(conn)
        if dataset_id:
            ds = conn.execute("SELECT * FROM datasets WHERE id = ?", (dataset_id,)).fetchone()
        else:
            ds = conn.execute("SELECT * FROM datasets WHERE is_active = 1 LIMIT 1").fetchone()
        if not ds:
            raise ValueError("No active dataset found. Upload a CSV/PCAP/PCAPNG file first.")

        did = ds["id"]
        is_synth = bool(ds["is_synthetic"])
        has_real_atk = bool(ds["has_attack_labels"]) and not is_synth
        rows = [
            dict(r)
            for r in conn.execute(
                "SELECT * FROM network_flows WHERE dataset_id = ? ORDER BY timestamp ASC",
                (did,),
            ).fetchall()
        ]
        if len(rows) < 25:
            raise ValueError(f"Insufficient training data: {len(rows)} flows (minimum 25 required).")

        df = pd.DataFrame(rows)
        for col in FLOW_FEATURES:
            df[col] = pd.to_numeric(df[col], errors="coerce").fillna(0.0)
        df["true_category"] = df["true_category"].fillna("Unknown").astype(str)

        now = _utc_now_iso()
        sensitivity = float(cfg.get("anomaly_sensitivity", 0.58))

        # --- 1. Random Forest Classifier (strictly on explicitly mapped application categories) ---
        labeled_df = df[df["true_category"].isin(TRAFFIC_CATEGORIES)].copy()
        n_classes = int(labeled_df["true_category"].nunique()) if len(labeled_df) > 0 else 0
        clf_status = "not_applicable"
        clf_train_n = 0
        clf_test_n = 0
        clf_artifact: Optional[str] = None
        if len(labeled_df) >= 25 and n_classes >= 2:
            try:
                clf_res = train_classifier(labeled_df)
                clf_status = "trained"
                clf_train_n = int(clf_res["train_count"])
                clf_test_n = int(clf_res["test_count"])
                clf_artifact = str(CLF_ARTIFACT)
                rep_rows = []
                for lbl in clf_res["classes"]:
                    entry = clf_res["classification_report"].get(lbl, {})
                    rep_rows.append({
                        "label": lbl,
                        "precision": round(float(entry.get("precision", 0.0)), 4),
                        "recall": round(float(entry.get("recall", 0.0)), 4),
                        "f1_score": round(float(entry.get("f1-score", 0.0)), 4),
                        "support": int(entry.get("support", 0)),
                    })
                import joblib
                bundle = joblib.load(CLF_ARTIFACT)
                pipe = bundle["pipeline"]
                clf_est = pipe.named_steps["clf"]
                importances = [
                    {"feature": feat, "importance": round(float(imp), 4)}
                    for feat, imp in sorted(zip(FLOW_FEATURES, clf_est.feature_importances_), key=lambda x: -x[1])
                ]
                clf_metrics: Dict[str, Any] = {
                    "accuracy": clf_res["accuracy"],
                    "precision": clf_res["precision"],
                    "recall": clf_res["recall"],
                    "f1_score": clf_res["f1_score"],
                    "confusion_matrix": clf_res["confusion_matrix"],
                    "classes": clf_res["classes"],
                    "classification_report": rep_rows,
                    "feature_importances": importances,
                    "ml_backend": "scikit-learn+joblib",
                    "labeled_flow_count": len(labeled_df),
                    "unlabeled_flow_count": int(len(df) - len(labeled_df)),
                }
                all_probs_mat = pipe.predict_proba(df[FLOW_FEATURES].values)
                pipe_classes = [str(c) for c in bundle["classes"]]
                pred_cats = [pipe_classes[int(np.argmax(p))] for p in all_probs_mat]
                pred_prob_dicts = [
                    {pipe_classes[j]: round(float(p[j]), 4) for j in range(len(pipe_classes))}
                    for p in all_probs_mat
                ]
            except Exception as exc:
                clf_status = "failed"
                clf_metrics = {
                    "error": str(exc),
                    "status_reason": f"Classifier training failed: {exc}",
                    "ml_backend": "scikit-learn+joblib",
                    "labeled_flow_count": len(labeled_df),
                    "unlabeled_flow_count": int(len(df) - len(labeled_df)),
                    "classes": TRAFFIC_CATEGORIES,
                    "confusion_matrix": [],
                    "classification_report": [],
                    "feature_importances": [],
                }
                pred_cats = [str(r["true_category"]) if r["true_category"] in TRAFFIC_CATEGORIES else "Unknown" for r in rows]
                pred_prob_dicts = [{} for _ in rows]
        else:
            clf_metrics = {
                "status_reason": (
                    f"Only {len(labeled_df)} flow(s) across {n_classes} mapped traffic category/categories found. "
                    "Security labels (e.g. BENIGN/DDoS) and unmapped labels are never forced into application categories."
                ),
                "ml_backend": "scikit-learn+joblib",
                "labeled_flow_count": len(labeled_df),
                "unlabeled_flow_count": int(len(df) - len(labeled_df)),
                "classes": TRAFFIC_CATEGORIES,
                "confusion_matrix": [],
                "classification_report": [],
                "feature_importances": [],
            }
            pred_cats = [str(r["true_category"]) if r["true_category"] in TRAFFIC_CATEGORIES else "Unknown" for r in rows]
            pred_prob_dicts = [{} for _ in rows]

        # --- 2. Isolation Forest (Scikit-learn, disjoint normal-only training split) ---
        iso_status = "trained"
        iso_artifact: Optional[str] = str(ISO_ARTIFACT)
        try:
            iso_res = train_anomaly_detector(df, contamination=0.08)
            iso_scores = iso_res["scores"]
            iso_metrics: Dict[str, Any] = dict(iso_res["metrics"])
            iso_metrics["threshold"] = sensitivity
            iso_metrics["flagged_count_total"] = sum(1 for s in iso_scores if s >= sensitivity)
            iso_metrics["normal_count_total"] = sum(1 for s in iso_scores if s < sensitivity)
            iso_metrics["ml_backend"] = "scikit-learn+joblib"
            iso_metrics["ground_truth_source"] = (
                "Synthetic anomaly labels (demo only)" if is_synth
                else "Dataset security labels (held-out test split)" if "f1_score" in iso_metrics
                else "Unlabeled dataset (precision/FPR require labeled test data)"
            )
            bins = [0] * 10
            for s in iso_scores:
                bins[min(9, int(s * 10))] += 1
            iso_metrics["score_histogram"] = [{"range": f"{i / 10:.1f}-{(i + 1) / 10:.1f}", "count": bins[i]} for i in range(10)]
        except Exception as exc:
            iso_status = "failed"
            iso_artifact = None
            iso_scores = [0.0 for _ in rows]
            iso_metrics = {
                "error": str(exc),
                "train_count": 0,
                "test_count": 0,
                "flagged_count_total": 0,
                "normal_count_total": len(rows),
                "threshold": sensitivity,
                "ml_backend": "scikit-learn+joblib",
                "score_histogram": [],
            }

        # Update flow predictions, anomaly scores, and risk scores in SQLite
        normal_mask = df["is_known_attack"] == 0
        base_df = df[normal_mask] if int(normal_mask.sum()) >= 10 else df
        pps_mean = float(base_df["packets_per_sec"].mean())
        pps_std = float(base_df["packets_per_sec"].std() or 1.0)
        bps_mean = float(base_df["bytes_per_sec"].mean())
        bps_std = float(base_df["bytes_per_sec"].std() or 1.0)

        conn.execute("DELETE FROM anomalies WHERE dataset_id = ?", (did,))
        flow_updates = []
        anom_rows = []
        low_c = med_c = high_c = 0
        risk_sum = 0.0
        risk_max = 0.0

        for i, f in enumerate(rows):
            ascore = round(float(iso_scores[i]), 4)
            is_anom = ascore >= sensitivity
            rscore, rlevel, atk_prob = assess_flow_risk(
                ascore, is_anom, float(f["packets_per_sec"]), float(f["bytes_per_sec"]),
                float(f["flow_duration"]), int(f["fwd_packets"]), int(f["bwd_packets"]),
                pps_mean, pps_std, bps_mean, bps_std,
                has_verified_attack_labels=has_real_atk, known_is_attack=f["is_known_attack"],
            )
            status = "Confirmed Attack (Labeled)" if (has_real_atk and f["is_known_attack"] == 1) else ("Flagged Outlier" if is_anom else "Normal")
            risk_sum += rscore
            risk_max = max(risk_max, rscore)
            if rlevel == "High Risk":
                high_c += 1
            elif rlevel == "Medium Risk":
                med_c += 1
            else:
                low_c += 1
            flow_updates.append((
                pred_cats[i], json.dumps(pred_prob_dicts[i]), ascore, 1 if is_anom else 0,
                rscore, rlevel, atk_prob, status, f["id"],
            ))
            if is_anom:
                anom_rows.append((
                    f"ANM-{uuid.uuid4().hex[:8]}", f["id"], did, f["timestamp"],
                    ascore, sensitivity, "Scikit-learn Isolation Forest multi-feature outlier",
                    "Anomaly indicates statistical deviation only, not a confirmed cyberattack.",
                ))

        conn.executemany(
            """
            UPDATE network_flows
            SET predicted_category=?, category_probs_json=?, anomaly_score=?, is_anomaly=?,
                risk_score=?, risk_level=?, attack_probability=?, detection_status=?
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
            (f"rsk_{uuid.uuid4().hex[:8]}", did, now, low_c, med_c, high_c, round(risk_sum / len(rows), 2), round(risk_max, 2)),
        )
        conn.commit()

        # --- 3. Random Forest Regressor (Scikit-learn, chronological split) ---
        windows = netra_engine._rebuild_time_windows(conn, did, cfg)
        reg_status = "insufficient_data"
        reg_train_n = 0
        reg_test_n = 0
        reg_artifact: Optional[str] = None
        reg_metrics: Dict[str, Any] = {}

        if len(windows) >= 12:
            try:
                wdf = pd.DataFrame(windows)
                reg_res = train_congestion_model(wdf)
                reg_status = "trained"
                reg_train_n = int(reg_res["train_count"])
                reg_test_n = int(reg_res["test_count"])
                reg_artifact = str(REG_ARTIFACT)

                X_lag, _ = build_lag_features(wdf)
                import joblib
                reg_model = joblib.load(REG_ARTIFACT)
                all_preds = np.clip(reg_model.predict(X_lag), 0.0, 100.0).tolist()
                split = max(4, int(round(len(X_lag) * 0.8)))
                for idx_lag, pred_u in enumerate(all_preds):
                    win_idx = int(wdf.sort_values("window_index").iloc[idx_lag + 3]["window_index"])
                    is_tst = 1 if idx_lag >= split else 0
                    conn.execute(
                        "UPDATE time_windows SET predicted_utilization_pct=?, is_test_split=? WHERE dataset_id=? AND window_index=?",
                        (round(float(pred_u), 2), is_tst, did, win_idx),
                    )

                last_feat = list(X_lag[-1])
                fc_vals = predict_next_windows(last_feat, steps=6)
                last_w = windows[-1]
                try:
                    last_dt = datetime.fromisoformat(str(last_w["timestamp"]).replace("Z", "+00:00"))
                except ValueError:
                    last_dt = datetime.now(timezone.utc)
                b_cur = float(last_w["total_bytes"]) / 1_000_000.0
                p_cur = max(1.0, float(last_w["packet_count"]))
                u_cur = max(10.0, float(last_w["utilization_pct"]))
                forecast = []
                for step_i, pred_u in enumerate(fc_vals, start=1):
                    ratio = pred_u / max(10.0, u_cur)
                    b_cur = max(0.05, b_cur * ratio)
                    p_cur = max(1.0, p_cur * ratio)
                    forecast.append({
                        "step": f"+{step_i}m",
                        "timestamp": (last_dt + timedelta(minutes=step_i)).isoformat().replace("+00:00", "Z"),
                        "predicted_utilization_pct": pred_u,
                        "expected_volume_mb": round(b_cur, 2),
                        "expected_packets": int(round(p_cur)),
                        "congestion_level": _congestion_level(pred_u, cfg),
                    })
                    u_cur = pred_u

                reg_metrics = {
                    "mae": reg_res["mae"],
                    "rmse": reg_res["rmse"],
                    "r2": reg_res["r2"],
                    "forecast": forecast,
                    "ml_backend": "scikit-learn+joblib",
                    "chronological_split": f"Train {reg_train_n} windows / Test {reg_test_n} chronological windows",
                    "calibration_note": "Deterministic Scikit-learn RandomForestRegressor estimates from lagged windows.",
                }
            except Exception as exc:
                reg_status = "failed"
                reg_artifact = None
                reg_metrics = {
                    "error": str(exc),
                    "mae": None,
                    "rmse": None,
                    "r2": None,
                    "forecast": [],
                    "ml_backend": "scikit-learn+joblib",
                    "note": f"Congestion regressor training failed: {exc}",
                }
        else:
            reg_metrics = {
                "mae": None, "rmse": None, "r2": None, "forecast": [],
                "ml_backend": "scikit-learn+joblib",
                "note": f"Need at least 12 time windows to train chronologically (currently {len(windows)}).",
            }

        meta_entries = [
            (
                "traffic_classifier", "Random Forest Classifier (Scikit-learn, 150 trees)", "v1.0-sklearn-joblib", clf_status,
                did, ds["name"], 1 if is_synth else 0, clf_train_n, clf_test_n,
                json.dumps(clf_metrics), clf_artifact, now,
                "Canonical Scikit-learn pipeline (StandardScaler + RandomForestClassifier) saved with Joblib.",
            ),
            (
                "anomaly_detector", "Isolation Forest (Scikit-learn, 150 trees)", "v1.0-sklearn-joblib", iso_status,
                did, ds["name"], 1 if is_synth else 0, int(iso_metrics.get("train_count", 0)), int(iso_metrics.get("test_count", 0)),
                json.dumps(iso_metrics), iso_artifact, now,
                "Canonical Scikit-learn pipeline fitted on normal training split only; bounds calibrated on train scores.",
            ),
            (
                "congestion_predictor", "Random Forest Regressor (Scikit-learn, 150 trees)", "v1.0-sklearn-joblib", reg_status,
                did, ds["name"], 1 if is_synth else 0, reg_train_n, reg_test_n,
                json.dumps(reg_metrics), reg_artifact, now,
                "Canonical Scikit-learn RandomForestRegressor with strict chronological 80/20 split.",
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
        curr_u = float(windows[-1]["utilization_pct"]) if windows else 0.0
        fc_list = reg_metrics.get("forecast", [])
        peak_u = max([float(f["predicted_utilization_pct"]) for f in fc_list], default=curr_u)
        conn.execute(
            "INSERT INTO congestion_records(id, dataset_id, timestamp, current_utilization_pct, predicted_peak_utilization_pct, congestion_level, mae, rmse, r2) VALUES (?,?,?,?,?,?,?,?,?)",
            (
                f"cng_{uuid.uuid4().hex[:8]}", did, now, curr_u, round(peak_u, 2),
                _congestion_level(peak_u, cfg), reg_metrics.get("mae"), reg_metrics.get("rmse"), reg_metrics.get("r2"),
            ),
        )
        netra_engine.log_analysis_event(
            conn, "model_training", did,
            f"Trained Scikit-learn/Joblib models on {ds['name']} ({len(rows)} flows)",
            {"ml_backend": "scikit-learn+joblib", "clf_status": clf_status, "iso_status": iso_status, "reg_status": reg_status},
        )
        conn.commit()
        return {
            "dataset_id": did,
            "dataset_name": ds["name"],
            "ml_backend": "scikit-learn+joblib",
            "is_synthetic": is_synth,
            "trained_at": now,
            "classification": clf_metrics,
            "anomaly_detection": iso_metrics,
            "congestion_prediction": reg_metrics,
        }


def predict_single_sklearn(payload: Dict[str, Any]) -> Dict[str, Any]:
    """Run single-flow inference using the persisted Scikit-learn Joblib Random Forest pipeline."""
    from app.preprocessing.pipeline import PROTO_MAP
    feats = [
        max(0.001, float(payload.get("flow_duration", 1.5))),
        max(1.0, float(payload.get("fwd_packets", 12))),
        max(0.0, float(payload.get("bwd_packets", 14))),
        max(40.0, float(payload.get("total_bytes", 6400))),
        max(40.0, float(payload.get("avg_packet_size", 246))),
        max(1.0, float(payload.get("bytes_per_sec", 4266))),
        max(0.1, float(payload.get("packets_per_sec", 17.3))),
        float(PROTO_MAP.get(str(payload.get("protocol", "TLS")).upper(), 9)),
        max(0.1, float(payload.get("iat_mean", 58.0))),
    ]
    res = sklearn_predict_single(feats)
    res["ml_backend"] = "scikit-learn+joblib"
    with netra_engine.db_conn() as conn:
        conn.execute(
            "INSERT INTO predictions(id, model_type, target_id, input_summary_json, output_json, created_at) VALUES (?,?,?,?,?,?)",
            (f"prd_{uuid.uuid4().hex[:8]}", "traffic_classifier_sklearn", "manual_probe", json.dumps(payload), json.dumps(res), _utc_now_iso()),
        )
        conn.commit()
    return res
