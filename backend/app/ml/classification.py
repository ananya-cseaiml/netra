"""Random Forest Traffic Classifier module (Scikit-learn + Joblib)."""
from pathlib import Path
from typing import Any, Dict, List
import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix, precision_recall_fscore_support
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler
from app.core.config import FLOW_FEATURES, MODELS_DIR, TRAFFIC_CATEGORIES

ARTIFACT_PATH = MODELS_DIR / "sklearn_rf_classifier.joblib"


def train_classifier(df: pd.DataFrame) -> Dict[str, Any]:
    if len(df) < 25:
        raise ValueError("Insufficient training data: at least 25 flows required.")
    X = df[FLOW_FEATURES].values
    y = df["true_category"].astype(str).values
    unique_classes, counts = np.unique(y, return_counts=True)
    if len(unique_classes) < 2:
        raise ValueError("Need at least 2 distinct application traffic categories to train the classifier.")
    test_n = max(1, int(round(len(y) * 0.2)))
    can_stratify = int(np.min(counts)) >= 2 and test_n >= len(unique_classes)
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y if can_stratify else None
    )
    pipe = Pipeline([
        ("scaler", StandardScaler()),
        ("clf", RandomForestClassifier(
            n_estimators=150, max_depth=12, class_weight="balanced", random_state=42, n_jobs=-1
        )),
    ])
    pipe.fit(X_train, y_train)
    preds = pipe.predict(X_test)
    labels = sorted(list(set(pipe.classes_) | set(y_test)))
    prec, rec, f1, _ = precision_recall_fscore_support(y_test, preds, average="weighted", zero_division=0)
    cm = confusion_matrix(y_test, preds, labels=labels).tolist()
    report = classification_report(y_test, preds, labels=labels, output_dict=True, zero_division=0)

    joblib.dump({"pipeline": pipe, "classes": list(pipe.classes_)}, ARTIFACT_PATH)
    return {
        "train_count": len(X_train),
        "test_count": len(X_test),
        "accuracy": round(float(accuracy_score(y_test, preds)), 4),
        "precision": round(float(prec), 4),
        "recall": round(float(rec), 4),
        "f1_score": round(float(f1), 4),
        "confusion_matrix": cm,
        "classes": labels,
        "classification_report": report,
        "artifact_path": str(ARTIFACT_PATH),
    }


def load_classifier() -> Dict[str, Any]:
    if not ARTIFACT_PATH.exists():
        raise FileNotFoundError("Classifier model artifact not found. Train the model first.")
    return joblib.load(ARTIFACT_PATH)


def predict_single_flow(features: List[float]) -> Dict[str, Any]:
    bundle = load_classifier()
    pipe = bundle["pipeline"]
    classes = bundle["classes"]
    probs = pipe.predict_proba([features])[0]
    best_idx = int(np.argmax(probs))
    return {
        "predicted_category": str(classes[best_idx]),
        "probabilities": {str(c): round(float(p), 4) for c, p in zip(classes, probs)},
        "confidence": round(float(probs[best_idx]), 4),
    }
