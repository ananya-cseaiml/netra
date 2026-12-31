"""Configuration for the NETRA FastAPI + Scikit-learn backend."""
from pathlib import Path
import logging
import os

logger = logging.getLogger(__name__)

BASE_DIR = Path(__file__).resolve().parents[2]
DATA_DIR = BASE_DIR / "datasets"
MODELS_DIR = BASE_DIR / "models"
DB_DIR = BASE_DIR / "data"
DATA_DIR.mkdir(parents=True, exist_ok=True)
MODELS_DIR.mkdir(parents=True, exist_ok=True)
DB_DIR.mkdir(parents=True, exist_ok=True)


def _is_valid_sqlite_path(raw: str) -> bool:
    return raw == ":memory:" or Path(raw).suffix.lower() in (".db", ".sqlite", ".sqlite3")


def _resolve_sqlite_target() -> tuple[Path, str]:
    """Resolve ONE canonical SQLite file path and matching SQLAlchemy URL."""
    explicit_path = os.environ.get("NETRA_DB_PATH", "").strip()
    env_url = os.environ.get("NETRA_DATABASE_URL", "").strip()

    if explicit_path:
        if _is_valid_sqlite_path(explicit_path):
            if explicit_path == ":memory:":
                return Path(":memory:"), "sqlite:///:memory:"
            p = Path(explicit_path)
            if not p.is_absolute():
                p = BASE_DIR / p
            p = p.resolve()
            p.parent.mkdir(parents=True, exist_ok=True)
            return p, f"sqlite:///{p.as_posix()}"
        logger.warning(
            "NETRA_DB_PATH=%r does not end with .db/.sqlite/.sqlite3; ignoring invalid value.",
            explicit_path,
        )

    if env_url:
        if env_url.startswith("sqlite:////"):
            p = Path("/" + env_url[len("sqlite:////"):]).resolve()
            p.parent.mkdir(parents=True, exist_ok=True)
            return p, f"sqlite:///{p.as_posix()}"
        if env_url.startswith("sqlite:///"):
            raw = env_url[len("sqlite:///"):]
            if raw == ":memory:":
                return Path(":memory:"), "sqlite:///:memory:"
            p = Path(raw) if Path(raw).is_absolute() else (BASE_DIR / raw)
            p = p.resolve()
            p.parent.mkdir(parents=True, exist_ok=True)
            return p, f"sqlite:///{p.as_posix()}"
        if env_url.startswith(("postgresql://", "postgres://", "mysql://")):
            fallback = (DB_DIR / "netra_fastapi.db").resolve()
            return fallback, env_url

    default_path = (DB_DIR / "netra_fastapi.db").resolve()
    default_path.parent.mkdir(parents=True, exist_ok=True)
    return default_path, f"sqlite:///{default_path.as_posix()}"


DB_PATH, DATABASE_URL = _resolve_sqlite_target()

# Keep netra_engine and any child modules synchronized to the exact same SQLite database file
if DATABASE_URL.startswith("sqlite"):
    os.environ["NETRA_DB_PATH"] = str(DB_PATH)

MAX_UPLOAD_MB = max(1, min(100, int(os.environ.get("NETRA_MAX_UPLOAD_MB", "25"))))
ALLOWED_UPLOAD_EXTS = {".csv", ".pcap", ".pcapng"}
CORS_ORIGINS = [
    o.strip()
    for o in os.environ.get(
        "NETRA_CORS_ORIGINS",
        "http://localhost:3000,http://127.0.0.1:3000,https://localhost,capacitor://localhost",
    ).split(",")
    if o.strip()
]

TRAFFIC_CATEGORIES = [
    "Interactive Traffic",
    "Streaming Traffic",
    "File Transfer Traffic",
]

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
