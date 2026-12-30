"""Pytest API integration test suite for the FastAPI + Scikit-learn NETRA backend.

Uses an isolated temporary SQLite database so tests never modify or delete user data.
"""
import io
import os
import tempfile
from pathlib import Path

_TMP_DB_DIR = tempfile.TemporaryDirectory(prefix="netra_pytest_")
_TMP_DB_PATH = Path(_TMP_DB_DIR.name) / "test_netra_fastapi.db"
os.environ["NETRA_DB_PATH"] = str(_TMP_DB_PATH)
os.environ["NETRA_DATABASE_URL"] = f"sqlite:///{_TMP_DB_PATH.as_posix()}"

from fastapi.testclient import TestClient  # noqa: E402
from main import app  # noqa: E402

client = TestClient(app)


def test_health_endpoint():
    res = client.get("/api/health")
    assert res.status_code == 200
    body = res.json()
    assert body["status"] == "ok"
    assert body["engine"] == "fastapi-sklearn"
    assert body["ml_backend"] == "scikit-learn+joblib"
    assert body["database_path"] == _TMP_DB_PATH.name


def test_overview_endpoint():
    res = client.get("/api/overview")
    assert res.status_code == 200
    assert "kpis" in res.json()


def test_interfaces_endpoint():
    res = client.get("/api/interfaces")
    assert res.status_code == 200
    assert isinstance(res.json()["interfaces"], list)


def test_train_and_classification_predict():
    tr = client.post("/api/models/train", json={})
    assert tr.status_code == 200
    assert tr.json()["ml_backend"] == "scikit-learn+joblib"

    res = client.get("/api/classification")
    assert res.status_code == 200
    assert "metrics" in res.json()

    pred = client.post("/api/classification/predict", json={
        "flow_duration": 1.8, "fwd_packets": 14, "bwd_packets": 16,
        "total_bytes": 7500, "avg_packet_size": 250,
        "bytes_per_sec": 4166, "packets_per_sec": 16.7,
        "protocol": "TLS", "iat_mean": 60.0,
    })
    assert pred.status_code == 200
    assert "predicted_category" in pred.json()
    assert pred.json()["ml_backend"] == "scikit-learn+joblib"


def test_anomalies_and_sensitivity():
    res = client.get("/api/anomalies")
    assert res.status_code == 200
    upd = client.post("/api/anomalies/sensitivity", json={"threshold": 0.62})
    assert upd.status_code == 200
    assert upd.json()["threshold"] == 0.62


def test_congestion_endpoint():
    res = client.get("/api/congestion")
    assert res.status_code == 200
    assert "forecast" in res.json()


def test_risk_and_recommendations():
    r1 = client.get("/api/risk")
    assert r1.status_code == 200
    r2 = client.get("/api/recommendations")
    assert r2.status_code == 200
    assert len(r2.json()["recommendations"]) > 0


def test_reject_invalid_upload_extension():
    res = client.post(
        "/api/datasets/upload",
        files={"file": ("malware.exe", io.BytesIO(b"MZ"), "application/octet-stream")},
    )
    assert res.status_code == 400


def test_reject_incompatible_csv():
    bad = b"flow_duration,name,city\n1.2,Alice,Austin\n2.3,Bob,Boston\n"
    res = client.post(
        "/api/datasets/upload",
        files={"file": ("bad.csv", io.BytesIO(bad), "text/csv")},
    )
    assert res.status_code == 400


def test_export_csv():
    res = client.get("/api/export/flows.csv")
    assert res.status_code == 200
    assert "src_ip" in res.text
