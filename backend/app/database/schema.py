"""Canonical zero-dependency SQLite schema, safe migrations, and startup validation for NETRA.

This module is the single source of truth shared by:
- backend/app/database/db.py (SQLAlchemy + FastAPI mode)
- backend/netra_engine.py (Embedded Python 3.11+ stdlib mode)

Using only the Python standard library ensures both runtimes always create, migrate,
and validate the exact same 11 tables and columns without losing existing user data.
"""
from __future__ import annotations

import datetime as dt
import json
import sqlite3
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


DEFAULT_SETTINGS: Dict[str, Any] = {
    "interface_name": "eth0",
    "monitoring_duration_sec": 300,
    "anomaly_sensitivity": 0.58,
    "congestion_moderate_pct": 55.0,
    "congestion_high_pct": 75.0,
    "congestion_critical_pct": 90.0,
    "link_capacity_mbps": 100.0,
    "export_format": "csv",
    "include_synthetic_label": True,
}

# Ordered mapping of table_name -> (create_sql, {column_name: alter_column_def})
# Every column in alter_column_def has a SQLite-safe default or is nullable so
# ALTER TABLE ADD COLUMN succeeds safely on existing non-empty user tables.
CANONICAL_TABLES: Dict[str, Tuple[str, Dict[str, str]]] = {
    "datasets": (
        """
        CREATE TABLE IF NOT EXISTS datasets (
            id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            source_type TEXT NOT NULL,
            is_synthetic INTEGER NOT NULL DEFAULT 0,
            file_path TEXT,
            row_count INTEGER NOT NULL DEFAULT 0,
            cleaned_row_count INTEGER NOT NULL DEFAULT 0,
            missing_values INTEGER NOT NULL DEFAULT 0,
            duplicate_rows INTEGER NOT NULL DEFAULT 0,
            feature_count INTEGER NOT NULL DEFAULT 9,
            columns_json TEXT NOT NULL DEFAULT '[]',
            label_column TEXT,
            has_attack_labels INTEGER NOT NULL DEFAULT 0,
            stats_json TEXT NOT NULL DEFAULT '{}',
            is_active INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL DEFAULT ''
        )
        """,
        {
            "id": "TEXT",
            "name": "TEXT NOT NULL DEFAULT ''",
            "source_type": "TEXT NOT NULL DEFAULT 'csv_upload'",
            "is_synthetic": "INTEGER NOT NULL DEFAULT 0",
            "file_path": "TEXT",
            "row_count": "INTEGER NOT NULL DEFAULT 0",
            "cleaned_row_count": "INTEGER NOT NULL DEFAULT 0",
            "missing_values": "INTEGER NOT NULL DEFAULT 0",
            "duplicate_rows": "INTEGER NOT NULL DEFAULT 0",
            "feature_count": "INTEGER NOT NULL DEFAULT 9",
            "columns_json": "TEXT NOT NULL DEFAULT '[]'",
            "label_column": "TEXT",
            "has_attack_labels": "INTEGER NOT NULL DEFAULT 0",
            "stats_json": "TEXT NOT NULL DEFAULT '{}'",
            "is_active": "INTEGER NOT NULL DEFAULT 0",
            "created_at": "TEXT NOT NULL DEFAULT ''",
        },
    ),
    "monitoring_sessions": (
        """
        CREATE TABLE IF NOT EXISTS monitoring_sessions (
            id TEXT PRIMARY KEY,
            interface_name TEXT NOT NULL,
            mode TEXT NOT NULL,
            status TEXT NOT NULL,
            started_at TEXT NOT NULL DEFAULT '',
            stopped_at TEXT,
            packets_captured INTEGER NOT NULL DEFAULT 0,
            flows_generated INTEGER NOT NULL DEFAULT 0,
            bytes_in INTEGER NOT NULL DEFAULT 0,
            bytes_out INTEGER NOT NULL DEFAULT 0,
            duration_limit_sec INTEGER NOT NULL DEFAULT 300,
            notes TEXT
        )
        """,
        {
            "id": "TEXT",
            "interface_name": "TEXT NOT NULL DEFAULT 'eth0'",
            "mode": "TEXT NOT NULL DEFAULT 'offline_snapshot'",
            "status": "TEXT NOT NULL DEFAULT 'stopped'",
            "started_at": "TEXT NOT NULL DEFAULT ''",
            "stopped_at": "TEXT",
            "packets_captured": "INTEGER NOT NULL DEFAULT 0",
            "flows_generated": "INTEGER NOT NULL DEFAULT 0",
            "bytes_in": "INTEGER NOT NULL DEFAULT 0",
            "bytes_out": "INTEGER NOT NULL DEFAULT 0",
            "duration_limit_sec": "INTEGER NOT NULL DEFAULT 300",
            "notes": "TEXT",
        },
    ),
    "network_flows": (
        """
        CREATE TABLE IF NOT EXISTS network_flows (
            id TEXT PRIMARY KEY,
            dataset_id TEXT,
            session_id TEXT,
            timestamp TEXT NOT NULL DEFAULT '',
            window_index INTEGER NOT NULL DEFAULT 0,
            src_ip TEXT NOT NULL DEFAULT '0.0.0.0',
            dst_ip TEXT NOT NULL DEFAULT '0.0.0.0',
            src_port INTEGER NOT NULL DEFAULT 0,
            dst_port INTEGER NOT NULL DEFAULT 0,
            protocol TEXT NOT NULL DEFAULT 'TCP',
            protocol_code INTEGER NOT NULL DEFAULT 0,
            flow_duration REAL NOT NULL DEFAULT 0.0,
            fwd_packets INTEGER NOT NULL DEFAULT 0,
            bwd_packets INTEGER NOT NULL DEFAULT 0,
            packet_count INTEGER NOT NULL DEFAULT 0,
            bytes_in REAL NOT NULL DEFAULT 0.0,
            bytes_out REAL NOT NULL DEFAULT 0.0,
            total_bytes REAL NOT NULL DEFAULT 0.0,
            avg_packet_size REAL NOT NULL DEFAULT 0.0,
            bytes_per_sec REAL NOT NULL DEFAULT 0.0,
            packets_per_sec REAL NOT NULL DEFAULT 0.0,
            iat_mean REAL NOT NULL DEFAULT 0.0,
            true_category TEXT,
            predicted_category TEXT,
            category_probs_json TEXT,
            known_label TEXT,
            is_known_attack INTEGER,
            anomaly_score REAL NOT NULL DEFAULT 0.0,
            is_anomaly INTEGER NOT NULL DEFAULT 0,
            risk_score REAL NOT NULL DEFAULT 0.0,
            risk_level TEXT NOT NULL DEFAULT 'Low Risk',
            attack_probability REAL,
            detection_status TEXT NOT NULL DEFAULT 'Normal',
            is_synthetic INTEGER NOT NULL DEFAULT 0,
            is_test_split INTEGER NOT NULL DEFAULT 0,
            FOREIGN KEY (dataset_id) REFERENCES datasets(id) ON DELETE CASCADE
        )
        """,
        {
            "id": "TEXT",
            "dataset_id": "TEXT",
            "session_id": "TEXT",
            "timestamp": "TEXT NOT NULL DEFAULT ''",
            "window_index": "INTEGER NOT NULL DEFAULT 0",
            "src_ip": "TEXT NOT NULL DEFAULT '0.0.0.0'",
            "dst_ip": "TEXT NOT NULL DEFAULT '0.0.0.0'",
            "src_port": "INTEGER NOT NULL DEFAULT 0",
            "dst_port": "INTEGER NOT NULL DEFAULT 0",
            "protocol": "TEXT NOT NULL DEFAULT 'TCP'",
            "protocol_code": "INTEGER NOT NULL DEFAULT 0",
            "flow_duration": "REAL NOT NULL DEFAULT 0.0",
            "fwd_packets": "INTEGER NOT NULL DEFAULT 0",
            "bwd_packets": "INTEGER NOT NULL DEFAULT 0",
            "packet_count": "INTEGER NOT NULL DEFAULT 0",
            "bytes_in": "REAL NOT NULL DEFAULT 0.0",
            "bytes_out": "REAL NOT NULL DEFAULT 0.0",
            "total_bytes": "REAL NOT NULL DEFAULT 0.0",
            "avg_packet_size": "REAL NOT NULL DEFAULT 0.0",
            "bytes_per_sec": "REAL NOT NULL DEFAULT 0.0",
            "packets_per_sec": "REAL NOT NULL DEFAULT 0.0",
            "iat_mean": "REAL NOT NULL DEFAULT 0.0",
            "true_category": "TEXT",
            "predicted_category": "TEXT",
            "category_probs_json": "TEXT",
            "known_label": "TEXT",
            "is_known_attack": "INTEGER",
            "anomaly_score": "REAL NOT NULL DEFAULT 0.0",
            "is_anomaly": "INTEGER NOT NULL DEFAULT 0",
            "risk_score": "REAL NOT NULL DEFAULT 0.0",
            "risk_level": "TEXT NOT NULL DEFAULT 'Low Risk'",
            "attack_probability": "REAL",
            "detection_status": "TEXT NOT NULL DEFAULT 'Normal'",
            "is_synthetic": "INTEGER NOT NULL DEFAULT 0",
            "is_test_split": "INTEGER NOT NULL DEFAULT 0",
        },
    ),
    "anomalies": (
        """
        CREATE TABLE IF NOT EXISTS anomalies (
            id TEXT PRIMARY KEY,
            flow_id TEXT NOT NULL,
            dataset_id TEXT,
            timestamp TEXT NOT NULL DEFAULT '',
            anomaly_score REAL NOT NULL DEFAULT 0.0,
            threshold_used REAL NOT NULL DEFAULT 0.58,
            reason TEXT NOT NULL DEFAULT '',
            severity_note TEXT NOT NULL DEFAULT '',
            FOREIGN KEY (flow_id) REFERENCES network_flows(id) ON DELETE CASCADE
        )
        """,
        {
            "id": "TEXT",
            "flow_id": "TEXT NOT NULL DEFAULT ''",
            "dataset_id": "TEXT",
            "timestamp": "TEXT NOT NULL DEFAULT ''",
            "anomaly_score": "REAL NOT NULL DEFAULT 0.0",
            "threshold_used": "REAL NOT NULL DEFAULT 0.58",
            "reason": "TEXT NOT NULL DEFAULT ''",
            "severity_note": "TEXT NOT NULL DEFAULT ''",
        },
    ),
    "time_windows": (
        """
        CREATE TABLE IF NOT EXISTS time_windows (
            id TEXT PRIMARY KEY,
            dataset_id TEXT NOT NULL,
            window_index INTEGER NOT NULL DEFAULT 0,
            timestamp TEXT NOT NULL DEFAULT '',
            total_bytes REAL NOT NULL DEFAULT 0.0,
            bytes_in REAL NOT NULL DEFAULT 0.0,
            bytes_out REAL NOT NULL DEFAULT 0.0,
            packet_count INTEGER NOT NULL DEFAULT 0,
            flow_count INTEGER NOT NULL DEFAULT 0,
            utilization_pct REAL NOT NULL DEFAULT 0.0,
            predicted_utilization_pct REAL,
            interactive_count INTEGER NOT NULL DEFAULT 0,
            streaming_count INTEGER NOT NULL DEFAULT 0,
            file_transfer_count INTEGER NOT NULL DEFAULT 0,
            anomaly_count INTEGER NOT NULL DEFAULT 0,
            congestion_level TEXT NOT NULL DEFAULT 'Normal',
            is_test_split INTEGER NOT NULL DEFAULT 0,
            FOREIGN KEY (dataset_id) REFERENCES datasets(id) ON DELETE CASCADE
        )
        """,
        {
            "id": "TEXT",
            "dataset_id": "TEXT NOT NULL DEFAULT ''",
            "window_index": "INTEGER NOT NULL DEFAULT 0",
            "timestamp": "TEXT NOT NULL DEFAULT ''",
            "total_bytes": "REAL NOT NULL DEFAULT 0.0",
            "bytes_in": "REAL NOT NULL DEFAULT 0.0",
            "bytes_out": "REAL NOT NULL DEFAULT 0.0",
            "packet_count": "INTEGER NOT NULL DEFAULT 0",
            "flow_count": "INTEGER NOT NULL DEFAULT 0",
            "utilization_pct": "REAL NOT NULL DEFAULT 0.0",
            "predicted_utilization_pct": "REAL",
            "interactive_count": "INTEGER NOT NULL DEFAULT 0",
            "streaming_count": "INTEGER NOT NULL DEFAULT 0",
            "file_transfer_count": "INTEGER NOT NULL DEFAULT 0",
            "anomaly_count": "INTEGER NOT NULL DEFAULT 0",
            "congestion_level": "TEXT NOT NULL DEFAULT 'Normal'",
            "is_test_split": "INTEGER NOT NULL DEFAULT 0",
        },
    ),
    "predictions": (
        """
        CREATE TABLE IF NOT EXISTS predictions (
            id TEXT PRIMARY KEY,
            model_type TEXT NOT NULL,
            target_id TEXT,
            input_summary_json TEXT NOT NULL DEFAULT '{}',
            output_json TEXT NOT NULL DEFAULT '{}',
            created_at TEXT NOT NULL DEFAULT ''
        )
        """,
        {
            "id": "TEXT",
            "model_type": "TEXT NOT NULL DEFAULT ''",
            "target_id": "TEXT",
            "input_summary_json": "TEXT NOT NULL DEFAULT '{}'",
            "output_json": "TEXT NOT NULL DEFAULT '{}'",
            "created_at": "TEXT NOT NULL DEFAULT ''",
        },
    ),
    "risk_records": (
        """
        CREATE TABLE IF NOT EXISTS risk_records (
            id TEXT PRIMARY KEY,
            dataset_id TEXT,
            timestamp TEXT NOT NULL DEFAULT '',
            low_count INTEGER NOT NULL DEFAULT 0,
            medium_count INTEGER NOT NULL DEFAULT 0,
            high_count INTEGER NOT NULL DEFAULT 0,
            mean_risk_score REAL NOT NULL DEFAULT 0.0,
            max_risk_score REAL NOT NULL DEFAULT 0.0
        )
        """,
        {
            "id": "TEXT",
            "dataset_id": "TEXT",
            "timestamp": "TEXT NOT NULL DEFAULT ''",
            "low_count": "INTEGER NOT NULL DEFAULT 0",
            "medium_count": "INTEGER NOT NULL DEFAULT 0",
            "high_count": "INTEGER NOT NULL DEFAULT 0",
            "mean_risk_score": "REAL NOT NULL DEFAULT 0.0",
            "max_risk_score": "REAL NOT NULL DEFAULT 0.0",
        },
    ),
    "models_meta": (
        """
        CREATE TABLE IF NOT EXISTS models_meta (
            model_name TEXT PRIMARY KEY,
            algorithm TEXT NOT NULL,
            version TEXT NOT NULL,
            status TEXT NOT NULL,
            dataset_id TEXT,
            dataset_name TEXT,
            is_synthetic INTEGER NOT NULL DEFAULT 0,
            train_count INTEGER NOT NULL DEFAULT 0,
            test_count INTEGER NOT NULL DEFAULT 0,
            metrics_json TEXT NOT NULL DEFAULT '{}',
            artifact_path TEXT,
            trained_at TEXT,
            notes TEXT
        )
        """,
        {
            "model_name": "TEXT",
            "algorithm": "TEXT NOT NULL DEFAULT ''",
            "version": "TEXT NOT NULL DEFAULT 'v1.0'",
            "status": "TEXT NOT NULL DEFAULT 'untrained'",
            "dataset_id": "TEXT",
            "dataset_name": "TEXT",
            "is_synthetic": "INTEGER NOT NULL DEFAULT 0",
            "train_count": "INTEGER NOT NULL DEFAULT 0",
            "test_count": "INTEGER NOT NULL DEFAULT 0",
            "metrics_json": "TEXT NOT NULL DEFAULT '{}'",
            "artifact_path": "TEXT",
            "trained_at": "TEXT",
            "notes": "TEXT",
        },
    ),
    "settings": (
        """
        CREATE TABLE IF NOT EXISTS settings (
            key TEXT PRIMARY KEY,
            value_json TEXT NOT NULL DEFAULT '{}',
            updated_at TEXT NOT NULL DEFAULT ''
        )
        """,
        {
            "key": "TEXT",
            "value_json": "TEXT NOT NULL DEFAULT '{}'",
            "updated_at": "TEXT NOT NULL DEFAULT ''",
        },
    ),
    "analysis_history": (
        """
        CREATE TABLE IF NOT EXISTS analysis_history (
            id TEXT PRIMARY KEY,
            event_type TEXT NOT NULL,
            dataset_id TEXT,
            summary TEXT NOT NULL DEFAULT '',
            details_json TEXT NOT NULL DEFAULT '{}',
            created_at TEXT NOT NULL DEFAULT ''
        )
        """,
        {
            "id": "TEXT",
            "event_type": "TEXT NOT NULL DEFAULT 'info'",
            "dataset_id": "TEXT",
            "summary": "TEXT NOT NULL DEFAULT ''",
            "details_json": "TEXT NOT NULL DEFAULT '{}'",
            "created_at": "TEXT NOT NULL DEFAULT ''",
        },
    ),
    "congestion_records": (
        """
        CREATE TABLE IF NOT EXISTS congestion_records (
            id TEXT PRIMARY KEY,
            dataset_id TEXT,
            timestamp TEXT NOT NULL DEFAULT '',
            current_utilization_pct REAL NOT NULL DEFAULT 0.0,
            predicted_peak_utilization_pct REAL NOT NULL DEFAULT 0.0,
            congestion_level TEXT NOT NULL DEFAULT 'Normal',
            mae REAL,
            rmse REAL,
            r2 REAL
        )
        """,
        {
            "id": "TEXT",
            "dataset_id": "TEXT",
            "timestamp": "TEXT NOT NULL DEFAULT ''",
            "current_utilization_pct": "REAL NOT NULL DEFAULT 0.0",
            "predicted_peak_utilization_pct": "REAL NOT NULL DEFAULT 0.0",
            "congestion_level": "TEXT NOT NULL DEFAULT 'Normal'",
            "mae": "REAL",
            "rmse": "REAL",
            "r2": "REAL",
        },
    ),
}

CANONICAL_INDEXES: List[str] = [
    "CREATE INDEX IF NOT EXISTS idx_flows_dataset ON network_flows(dataset_id)",
    "CREATE INDEX IF NOT EXISTS idx_flows_risk ON network_flows(risk_score DESC)",
    "CREATE INDEX IF NOT EXISTS idx_flows_anomaly ON network_flows(anomaly_score DESC)",
    "CREATE INDEX IF NOT EXISTS idx_flows_ts ON network_flows(timestamp)",
    "CREATE INDEX IF NOT EXISTS idx_history_created ON analysis_history(created_at DESC)",
]


def utc_now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat().replace("+00:00", "Z")


def get_table_columns(conn: sqlite3.Connection, table_name: str) -> List[str]:
    rows = conn.execute(f'PRAGMA table_info("{table_name}")').fetchall()
    return [str(r[1]) for r in rows]


def validate_sqlite_schema(conn: sqlite3.Connection, db_path: Path | str) -> Dict[str, List[str]]:
    """Verify every canonical table and required column exists. Raises RuntimeError if incomplete."""
    missing: Dict[str, List[str]] = {}
    existing_tables = {
        str(r[0])
        for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
    }
    for table_name, (_create_sql, expected_cols) in CANONICAL_TABLES.items():
        if table_name not in existing_tables:
            missing[table_name] = list(expected_cols.keys())
            continue
        actual_cols = set(get_table_columns(conn, table_name))
        missing_cols = [col for col in expected_cols.keys() if col not in actual_cols]
        if missing_cols:
            missing[table_name] = missing_cols

    if missing:
        details = "; ".join(f"{tbl}: missing columns {cols}" for tbl, cols in missing.items())
        raise RuntimeError(
            f"NETRA SQLite schema validation failed for '{db_path}'. {details}. "
            "Existing user data was not deleted. Check file permissions and retry migration."
        )
    return {}


def apply_migrations_on_conn(
    conn: sqlite3.Connection,
    db_path: Path | str,
    seed_defaults: bool = True,
) -> Dict[str, Any]:
    """Create missing tables, safely migrate missing columns without deleting data, and validate."""
    columns_added: Dict[str, List[str]] = {}
    try:
        conn.execute("PRAGMA foreign_keys=ON;")
        if str(db_path) != ":memory:":
            conn.execute("PRAGMA journal_mode=WAL;")

        for table_name, (create_sql, expected_cols) in CANONICAL_TABLES.items():
            conn.execute(create_sql)
            actual_cols = set(get_table_columns(conn, table_name))
            for col_name, col_def in expected_cols.items():
                if col_name not in actual_cols:
                    try:
                        conn.execute(f'ALTER TABLE "{table_name}" ADD COLUMN "{col_name}" {col_def}')
                    except sqlite3.Error as exc:
                        raise RuntimeError(
                            f"Database migration failed while adding column '{col_name}' to table "
                            f"'{table_name}' in '{db_path}': {exc}. Existing user data was preserved."
                        ) from exc
                    columns_added.setdefault(table_name, []).append(col_name)

        for idx_sql in CANONICAL_INDEXES:
            conn.execute(idx_sql)

        if seed_defaults:
            now = utc_now_iso()
            for key, value in DEFAULT_SETTINGS.items():
                conn.execute(
                    "INSERT OR IGNORE INTO settings(key, value_json, updated_at) VALUES (?, ?, ?)",
                    (key, json.dumps(value), now),
                )

        conn.commit()
    except RuntimeError:
        conn.rollback()
        raise
    except sqlite3.Error as exc:
        conn.rollback()
        raise RuntimeError(
            f"Database schema initialization/migration failed for '{db_path}': {exc}. "
            "Existing user data was preserved. Verify the database file is writable and not corrupted."
        ) from exc

    validate_sqlite_schema(conn, db_path)
    return {
        "status": "ok",
        "database_path": str(db_path),
        "tables_verified": len(CANONICAL_TABLES),
        "columns_added": columns_added,
    }


def ensure_sqlite_schema(db_path: Path | str, seed_defaults: bool = True) -> Dict[str, Any]:
    """Open SQLite connection safely, migrate & validate schema, and ALWAYS close the connection."""
    target = str(db_path)
    if target != ":memory:":
        Path(target).parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(target, timeout=15.0)
    try:
        return apply_migrations_on_conn(conn, target, seed_defaults=seed_defaults)
    finally:
        conn.close()


def validate_sqlite_file(db_path: Path | str) -> Dict[str, Any]:
    """Read-only schema verification on an existing SQLite file."""
    conn: Optional[sqlite3.Connection] = None
    try:
        conn = sqlite3.connect(str(db_path), timeout=15.0)
        validate_sqlite_schema(conn, db_path)
        return {"status": "ok", "tables_verified": len(CANONICAL_TABLES)}
    finally:
        if conn is not None:
            conn.close()
