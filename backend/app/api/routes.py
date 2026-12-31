"""FastAPI REST API routes implementing the complete NETRA contract.

Uses ONE consistent SQLite database (app.core.config.DB_PATH) and the canonical
Scikit-learn + Joblib ML modules (app.ml.sklearn_runner) for training, evaluation,
and prediction.
"""
import asyncio
import json
import os
import sys
import uuid
from pathlib import Path
from typing import Optional
from fastapi import APIRouter, File, HTTPException, Query, Request, UploadFile
from fastapi.responses import PlainTextResponse, StreamingResponse

# Ensure backend root is importable
BACKEND_ROOT = Path(__file__).resolve().parents[2]
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from app.core.config import ALLOWED_UPLOAD_EXTS, DATA_DIR, DB_PATH, MAX_UPLOAD_MB, MODELS_DIR
import netra_engine

# Synchronize storage layer strictly to FastAPI's configured SQLite database and directories
netra_engine.DB_PATH = DB_PATH
netra_engine.DATASETS_DIR = DATA_DIR
netra_engine.MODELS_DIR = MODELS_DIR

from app.collectors.monitor import (
    PSUTIL_AVAILABLE,
    SCAPY_AVAILABLE,
    list_interfaces_detailed,
    live_manager,
)
from app.ml import sklearn_runner
from app.schemas.schemas import (
    ClassifyFlowRequest,
    LiveStartRequest,
    MonitorStartRequest,
    SensitivityUpdateRequest,
    SettingsUpdateRequest,
    TrainModelsRequest,
)

router = APIRouter(prefix="/api", tags=["NETRA"])


@router.get("/health")
def health():
    res = netra_engine.dispatch("health", {})
    res["engine"] = "fastapi-sklearn"
    res["ml_backend"] = "scikit-learn+joblib"
    res["database_path"] = str(DB_PATH.name)
    res["note"] = (
        "Running FastAPI + Scikit-learn + Joblib backend on unified SQLite database. "
        "All uploads, model training, and predictions use this backend exclusively."
    )
    return res


@router.get("/overview")
def overview():
    return netra_engine.dispatch("overview", {})


@router.get("/interfaces")
def interfaces():
    return netra_engine.dispatch("interfaces", {})


@router.post("/monitor/start")
def monitor_start(body: MonitorStartRequest):
    return netra_engine.dispatch("monitor_start", body.model_dump())


@router.post("/monitor/poll")
def monitor_poll(session_id: str = Query(...)):
    try:
        return netra_engine.dispatch("monitor_poll", {"session_id": session_id})
    except ValueError as e:
        raise HTTPException(status_code=404, detail=str(e))


@router.post("/monitor/stop")
def monitor_stop(session_id: str = Query(...)):
    return netra_engine.dispatch("monitor_stop", {"session_id": session_id})


# ---------------------------------------------------------------------------
# Genuine Live Network Capture Endpoints (Scapy + Psutil + SSE)
# ---------------------------------------------------------------------------

@router.get("/live/interfaces")
def live_interfaces():
    ifaces = list_interfaces_detailed()
    with netra_engine.db_conn() as conn:
        sessions = [
            dict(r)
            for r in conn.execute(
                "SELECT * FROM monitoring_sessions ORDER BY started_at DESC LIMIT 12"
            ).fetchall()
        ]
    return {
        "interfaces": ifaces,
        "scapy_available": SCAPY_AVAILABLE,
        "psutil_available": PSUTIL_AVAILABLE,
        "supports_raw_capture": SCAPY_AVAILABLE,
        "active_status": live_manager.snapshot().get("status", "stopped"),
        "sessions": sessions,
    }


@router.get("/live/status")
def live_status():
    return live_manager.snapshot()


@router.post("/live/start")
def live_start(body: LiveStartRequest):
    try:
        return live_manager.start(
            interface_name=body.interface_name,
            mode=body.mode,
            duration_limit_sec=body.duration_limit_sec,
        )
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except RuntimeError as e:
        raise HTTPException(status_code=403, detail=str(e))


@router.post("/live/stop")
def live_stop():
    return live_manager.stop()


@router.post("/live/clear")
def live_clear():
    return live_manager.clear()


@router.get("/live/stream")
async def live_stream(request: Request):
    async def event_generator():
        try:
            while True:
                if await request.is_disconnected():
                    break
                snap = live_manager.snapshot()
                yield f"event: snapshot\ndata: {json.dumps(snap)}\n\n"
                await asyncio.sleep(1.0)
        except asyncio.CancelledError:
            return

    return StreamingResponse(
        event_generator(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache, no-transform",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )


@router.get("/classification")
def classification():
    res = netra_engine.dispatch("classification", {})
    res["ml_backend"] = "scikit-learn+joblib"
    return res


@router.post("/classification/predict")
def classify_predict(body: ClassifyFlowRequest):
    try:
        return sklearn_runner.predict_single_sklearn(body.model_dump())
    except FileNotFoundError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))


@router.get("/anomalies")
def anomalies():
    return netra_engine.dispatch("anomalies", {})


@router.post("/anomalies/sensitivity")
def set_sensitivity(body: SensitivityUpdateRequest):
    return netra_engine.dispatch("set_sensitivity", {"threshold": body.threshold})


@router.get("/congestion")
def congestion():
    return netra_engine.dispatch("congestion", {})


@router.get("/risk")
def risk():
    return netra_engine.dispatch("risk", {})


@router.get("/flows")
def flows(
    search: str = "",
    risk_level: str = "All",
    category: str = "All",
    protocol: str = "All",
    status: str = "All",
    date_from: str = "",
    date_to: str = "",
    sort_by: str = "risk_score",
    sort_dir: str = "desc",
    page: int = Query(1, ge=1),
    page_size: int = Query(15, ge=5, le=100),
):
    return netra_engine.dispatch("flows", {
        "search": search, "risk_level": risk_level, "category": category,
        "protocol": protocol, "status": status, "date_from": date_from,
        "date_to": date_to, "sort_by": sort_by, "sort_dir": sort_dir,
        "page": page, "page_size": page_size,
    })


@router.get("/recommendations")
def recommendations():
    return netra_engine.dispatch("recommendations", {})


@router.get("/evaluation")
def evaluation():
    res = netra_engine.dispatch("evaluation", {})
    res["ml_backend"] = "scikit-learn+joblib"
    return res


@router.get("/datasets")
def datasets():
    return netra_engine.dispatch("datasets", {})


@router.get("/predictions")
def predictions(limit: int = Query(25, ge=5, le=100)):
    return netra_engine.dispatch("prediction_history", {"limit": limit})


@router.get("/datasets/sample.csv", response_class=PlainTextResponse)
def dataset_sample_csv():
    res = netra_engine.dispatch("dataset_sample_csv", {})
    return PlainTextResponse(
        content=res["csv"],
        headers={"Content-Disposition": 'attachment; filename="netra_sample_template.csv"'},
    )


@router.get("/datasets/{dataset_id}/preview")
def dataset_preview(dataset_id: str):
    try:
        return netra_engine.dispatch("dataset_preview", {"dataset_id": dataset_id})
    except ValueError as e:
        raise HTTPException(status_code=404, detail=str(e))


@router.post("/datasets/upload")
async def dataset_upload(file: UploadFile = File(...)):
    orig = Path(file.filename or "dataset.csv").name
    ext = Path(orig).suffix.lower()
    if ext not in ALLOWED_UPLOAD_EXTS:
        raise HTTPException(status_code=400, detail="Only .csv, .pcap, and .pcapng files are accepted.")
    content = await file.read()
    max_bytes = MAX_UPLOAD_MB * 1024 * 1024
    if len(content) > max_bytes:
        raise HTTPException(status_code=413, detail=f"File exceeds {MAX_UPLOAD_MB} MB limit.")
    safe_name = f"upload_{uuid.uuid4().hex[:10]}{ext}"
    dest = (DATA_DIR / safe_name).resolve()
    if not str(dest).startswith(str(DATA_DIR.resolve()) + os.sep):
        raise HTTPException(status_code=400, detail="Invalid upload path.")
    dest.write_bytes(content)
    try:
        uploaded = netra_engine.dispatch("dataset_upload", {
            "file_path": str(dest),
            "original_name": orig,
            "skip_training": True,
        })
        # Train canonical Scikit-learn + Joblib models on the uploaded dataset
        uploaded["training"] = sklearn_runner.train_all_sklearn(uploaded["dataset_id"])
        return uploaded
    except ValueError as e:
        dest.unlink(missing_ok=True)
        raise HTTPException(status_code=400, detail=str(e))


@router.post("/datasets/{dataset_id}/select")
def dataset_select(dataset_id: str):
    try:
        res = netra_engine.dispatch("dataset_select", {"dataset_id": dataset_id, "skip_training": True})
        res["training"] = sklearn_runner.train_all_sklearn(dataset_id)
        return res
    except ValueError as e:
        raise HTTPException(status_code=404, detail=str(e))


@router.delete("/datasets/{dataset_id}")
def dataset_delete(dataset_id: str):
    try:
        res = netra_engine.dispatch("dataset_delete", {"dataset_id": dataset_id, "skip_training": True})
        retrain_id = res.get("retrain_dataset_id")
        if retrain_id:
            res["training"] = sklearn_runner.train_all_sklearn(str(retrain_id))
        return res
    except ValueError as e:
        raise HTTPException(status_code=404, detail=str(e))


@router.post("/datasets/synthetic")
def dataset_synthetic(windows: int = Query(60, ge=20, le=120)):
    res = netra_engine.dispatch("dataset_generate_synthetic", {"windows": windows, "skip_training": True})
    res["training"] = sklearn_runner.train_all_sklearn(res["dataset_id"])
    return res


@router.post("/models/train")
def train_models(body: Optional[TrainModelsRequest] = None):
    try:
        did = body.dataset_id if body else None
        return sklearn_runner.train_all_sklearn(did)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))


@router.get("/settings")
def get_settings():
    return netra_engine.dispatch("settings_get", {})


@router.get("/history")
def history(limit: int = Query(25, ge=5, le=100)):
    return netra_engine.dispatch("history", {"limit": limit})


@router.put("/settings")
def update_settings(body: SettingsUpdateRequest):
    updates = {k: v for k, v in body.model_dump().items() if v is not None}
    try:
        return netra_engine.dispatch("settings_update", updates)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))


@router.get("/export/flows.csv", response_class=PlainTextResponse)
def export_flows_csv(
    search: str = "",
    risk_level: str = "All",
    category: str = "All",
    protocol: str = "All",
    status: str = "All",
):
    res = netra_engine.dispatch("export_flows_csv", {
        "search": search, "risk_level": risk_level,
        "category": category, "protocol": protocol, "status": status,
    })
    return PlainTextResponse(
        content=res["csv"],
        headers={"Content-Disposition": 'attachment; filename="netra_flows_export.csv"'},
    )


@router.get("/export/report.json")
def export_report():
    return netra_engine.dispatch("export_report", {})


@router.get("/export/recommendations.json")
def export_recommendations():
    return netra_engine.dispatch("recommendations", {})
