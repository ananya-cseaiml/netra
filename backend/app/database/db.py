"""SQLAlchemy ORM database setup matching NETRA's canonical 11-table SQLite schema."""
from datetime import datetime, timezone
from typing import Any, Dict

from sqlalchemy import (
    Column,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    create_engine,
    event,
)
from sqlalchemy.orm import declarative_base, sessionmaker

from app.core.config import DATABASE_URL, DB_PATH
from app.database.schema import ensure_sqlite_schema, utc_now_iso, validate_sqlite_file


def utc_now() -> datetime:
    """Return timezone-aware UTC datetime without using deprecated datetime.utcnow()."""
    return datetime.now(timezone.utc)


is_sqlite = DATABASE_URL.startswith("sqlite")
connect_args = {"check_same_thread": False, "timeout": 15.0} if is_sqlite else {}
engine = create_engine(DATABASE_URL, connect_args=connect_args, future=True)

if is_sqlite:
    @event.listens_for(engine, "connect")
    def _configure_sqlite_connection(dbapi_conn, _connection_record) -> None:
        cursor = dbapi_conn.cursor()
        try:
            cursor.execute("PRAGMA foreign_keys=ON;")
            if str(DB_PATH) != ":memory:":
                cursor.execute("PRAGMA journal_mode=WAL;")
        finally:
            cursor.close()


SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine, future=True)
Base = declarative_base()


class DatasetRecord(Base):
    __tablename__ = "datasets"
    id = Column(String(64), primary_key=True, index=True)
    name = Column(String(255), nullable=False)
    source_type = Column(String(32), nullable=False)
    is_synthetic = Column(Integer, nullable=False, default=0)
    file_path = Column(String(512), nullable=True)
    row_count = Column(Integer, nullable=False, default=0)
    cleaned_row_count = Column(Integer, nullable=False, default=0)
    missing_values = Column(Integer, nullable=False, default=0)
    duplicate_rows = Column(Integer, nullable=False, default=0)
    feature_count = Column(Integer, nullable=False, default=9)
    columns_json = Column(Text, nullable=False, default="[]")
    label_column = Column(String(128), nullable=True)
    has_attack_labels = Column(Integer, nullable=False, default=0)
    stats_json = Column(Text, nullable=False, default="{}")
    is_active = Column(Integer, nullable=False, default=0)
    created_at = Column(String(64), nullable=False, default=utc_now_iso)


class MonitoringSession(Base):
    __tablename__ = "monitoring_sessions"
    id = Column(String(64), primary_key=True, index=True)
    interface_name = Column(String(64), nullable=False)
    mode = Column(String(32), nullable=False)
    status = Column(String(32), nullable=False)
    started_at = Column(String(64), nullable=False, default=utc_now_iso)
    stopped_at = Column(String(64), nullable=True)
    packets_captured = Column(Integer, nullable=False, default=0)
    flows_generated = Column(Integer, nullable=False, default=0)
    bytes_in = Column(Integer, nullable=False, default=0)
    bytes_out = Column(Integer, nullable=False, default=0)
    duration_limit_sec = Column(Integer, nullable=False, default=300)
    notes = Column(Text, nullable=True)


class NetworkFlow(Base):
    __tablename__ = "network_flows"
    __table_args__ = (
        Index("idx_flows_dataset", "dataset_id"),
        Index("idx_flows_risk", "risk_score"),
        Index("idx_flows_anomaly", "anomaly_score"),
        Index("idx_flows_ts", "timestamp"),
    )
    id = Column(String(80), primary_key=True)
    dataset_id = Column(String(64), ForeignKey("datasets.id", ondelete="CASCADE"), nullable=True)
    session_id = Column(String(64), nullable=True)
    timestamp = Column(String(64), nullable=False, default=utc_now_iso)
    window_index = Column(Integer, nullable=False, default=0)
    src_ip = Column(String(64), nullable=False)
    dst_ip = Column(String(64), nullable=False)
    src_port = Column(Integer, nullable=False, default=0)
    dst_port = Column(Integer, nullable=False, default=0)
    protocol = Column(String(16), nullable=False)
    protocol_code = Column(Integer, nullable=False, default=0)
    flow_duration = Column(Float, nullable=False, default=0.0)
    fwd_packets = Column(Integer, nullable=False, default=0)
    bwd_packets = Column(Integer, nullable=False, default=0)
    packet_count = Column(Integer, nullable=False, default=0)
    bytes_in = Column(Float, nullable=False, default=0.0)
    bytes_out = Column(Float, nullable=False, default=0.0)
    total_bytes = Column(Float, nullable=False, default=0.0)
    avg_packet_size = Column(Float, nullable=False, default=0.0)
    bytes_per_sec = Column(Float, nullable=False, default=0.0)
    packets_per_sec = Column(Float, nullable=False, default=0.0)
    iat_mean = Column(Float, nullable=False, default=0.0)
    true_category = Column(String(64), nullable=True)
    predicted_category = Column(String(64), nullable=True)
    category_probs_json = Column(Text, nullable=True)
    known_label = Column(String(128), nullable=True)
    is_known_attack = Column(Integer, nullable=True)
    anomaly_score = Column(Float, nullable=False, default=0.0)
    is_anomaly = Column(Integer, nullable=False, default=0)
    risk_score = Column(Float, nullable=False, default=0.0)
    risk_level = Column(String(32), nullable=False, default="Low Risk")
    attack_probability = Column(Float, nullable=True)
    detection_status = Column(String(64), nullable=False, default="Normal")
    is_synthetic = Column(Integer, nullable=False, default=0)
    is_test_split = Column(Integer, nullable=False, default=0)


class AnomalyRecord(Base):
    __tablename__ = "anomalies"
    id = Column(String(64), primary_key=True)
    flow_id = Column(String(80), ForeignKey("network_flows.id", ondelete="CASCADE"), nullable=False)
    dataset_id = Column(String(64), nullable=True)
    timestamp = Column(String(64), nullable=False, default=utc_now_iso)
    anomaly_score = Column(Float, nullable=False, default=0.0)
    threshold_used = Column(Float, nullable=False, default=0.58)
    reason = Column(Text, nullable=False, default="")
    severity_note = Column(Text, nullable=False, default="")


class TimeWindow(Base):
    __tablename__ = "time_windows"
    id = Column(String(64), primary_key=True)
    dataset_id = Column(String(64), ForeignKey("datasets.id", ondelete="CASCADE"), nullable=False)
    window_index = Column(Integer, nullable=False, default=0)
    timestamp = Column(String(64), nullable=False, default=utc_now_iso)
    total_bytes = Column(Float, nullable=False, default=0.0)
    bytes_in = Column(Float, nullable=False, default=0.0)
    bytes_out = Column(Float, nullable=False, default=0.0)
    packet_count = Column(Integer, nullable=False, default=0)
    flow_count = Column(Integer, nullable=False, default=0)
    utilization_pct = Column(Float, nullable=False, default=0.0)
    predicted_utilization_pct = Column(Float, nullable=True)
    interactive_count = Column(Integer, nullable=False, default=0)
    streaming_count = Column(Integer, nullable=False, default=0)
    file_transfer_count = Column(Integer, nullable=False, default=0)
    anomaly_count = Column(Integer, nullable=False, default=0)
    congestion_level = Column(String(32), nullable=False, default="Normal")
    is_test_split = Column(Integer, nullable=False, default=0)


class PredictionRecord(Base):
    __tablename__ = "predictions"
    id = Column(String(64), primary_key=True)
    model_type = Column(String(64), nullable=False)
    target_id = Column(String(80), nullable=True)
    input_summary_json = Column(Text, nullable=False, default="{}")
    output_json = Column(Text, nullable=False, default="{}")
    created_at = Column(String(64), nullable=False, default=utc_now_iso)


class RiskRecord(Base):
    __tablename__ = "risk_records"
    id = Column(String(64), primary_key=True)
    dataset_id = Column(String(64), nullable=True)
    timestamp = Column(String(64), nullable=False, default=utc_now_iso)
    low_count = Column(Integer, nullable=False, default=0)
    medium_count = Column(Integer, nullable=False, default=0)
    high_count = Column(Integer, nullable=False, default=0)
    mean_risk_score = Column(Float, nullable=False, default=0.0)
    max_risk_score = Column(Float, nullable=False, default=0.0)


class ModelMetadata(Base):
    __tablename__ = "models_meta"
    model_name = Column(String(64), primary_key=True)
    algorithm = Column(String(128), nullable=False)
    version = Column(String(32), nullable=False)
    status = Column(String(32), nullable=False)
    dataset_id = Column(String(64), nullable=True)
    dataset_name = Column(String(255), nullable=True)
    is_synthetic = Column(Integer, nullable=False, default=0)
    train_count = Column(Integer, nullable=False, default=0)
    test_count = Column(Integer, nullable=False, default=0)
    metrics_json = Column(Text, nullable=False, default="{}")
    artifact_path = Column(String(512), nullable=True)
    trained_at = Column(String(64), nullable=True)
    notes = Column(Text, nullable=True)


class SettingRecord(Base):
    __tablename__ = "settings"
    key = Column(String(64), primary_key=True)
    value_json = Column(Text, nullable=False, default="{}")
    updated_at = Column(String(64), nullable=False, default=utc_now_iso)


class AnalysisHistory(Base):
    __tablename__ = "analysis_history"
    __table_args__ = (Index("idx_history_created", "created_at"),)
    id = Column(String(64), primary_key=True)
    event_type = Column(String(64), nullable=False)
    dataset_id = Column(String(64), nullable=True)
    summary = Column(String(255), nullable=False, default="")
    details_json = Column(Text, nullable=False, default="{}")
    created_at = Column(String(64), nullable=False, default=utc_now_iso)


class CongestionRecord(Base):
    __tablename__ = "congestion_records"
    id = Column(String(64), primary_key=True)
    dataset_id = Column(String(64), nullable=True)
    timestamp = Column(String(64), nullable=False, default=utc_now_iso)
    current_utilization_pct = Column(Float, nullable=False, default=0.0)
    predicted_peak_utilization_pct = Column(Float, nullable=False, default=0.0)
    congestion_level = Column(String(32), nullable=False, default="Normal")
    mae = Column(Float, nullable=True)
    rmse = Column(Float, nullable=True)
    r2 = Column(Float, nullable=True)


def init_db() -> Dict[str, Any]:
    """Initialize, safely migrate (preserving existing user data), and validate the database schema."""
    if is_sqlite:
        # Migrate & verify canonical tables FIRST so existing legacy tables are repaired safely
        # before any ORM query or netra_engine action touches them.
        report = ensure_sqlite_schema(DB_PATH, seed_defaults=True)
        Base.metadata.create_all(bind=engine)
        validate_sqlite_file(DB_PATH)
        return report

    Base.metadata.create_all(bind=engine)
    return {"status": "ok", "database_path": DATABASE_URL, "tables_verified": len(Base.metadata.tables)}


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
