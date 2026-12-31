"""Executable unittest suite for NETRA Python ML & SQLite engine (runs with zero third-party deps)."""
import io
import os
import struct
import sys
import tempfile
import unittest
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

# Use an isolated temporary SQLite DB for tests
TMP_DIR = tempfile.TemporaryDirectory()
os.environ["NETRA_DB_PATH"] = str(Path(TMP_DIR.name) / "test_netra.db")

import netra_engine


def _build_minimal_pcap(packet_specs):
    """Build a valid libpcap byte stream (Ethernet + IPv4 + TCP/UDP headers, no payloads)."""
    buf = bytearray()
    # Global header: little-endian microsec, v2.4, snaplen 65535, Ethernet=1
    buf += struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    for ts_sec, src_ip, dst_ip, sport, dport, proto_num, orig_len in packet_specs:
        eth = b"\x00" * 12 + struct.pack("!H", 0x0800)
        src_b = bytes(int(x) for x in src_ip.split("."))
        dst_b = bytes(int(x) for x in dst_ip.split("."))
        ip = struct.pack("!BBHHHBBH", 0x45, 0, 40, 0, 0, 64, proto_num, 0) + src_b + dst_b
        l4 = struct.pack("!HH", sport, dport) + b"\x00" * 16
        frame = eth + ip + l4
        buf += struct.pack("<IIII", ts_sec, 0, len(frame), orig_len) + frame
    return bytes(buf)


class TestNetraEngine(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        netra_engine.ensure_seeded()

    @classmethod
    def tearDownClass(cls):
        try:
            TMP_DIR.cleanup()
        except Exception:
            pass

    def test_01_health_and_db_init(self):
        res = netra_engine.dispatch("health", {})
        self.assertEqual(res["status"], "ok")
        self.assertIsNotNone(res["active_dataset"])
        self.assertEqual(len(res["models"]), 3)

    def test_02_overview_metrics(self):
        res = netra_engine.dispatch("overview", {})
        self.assertFalse(res["empty"])
        self.assertGreater(res["kpis"]["total_flows"], 50)
        self.assertGreater(len(res["time_series"]), 10)
        self.assertEqual(len(res["risk_distribution"]), 3)

    def test_03_classification_model_and_predict(self):
        res = netra_engine.dispatch("classification", {})
        m = res["metrics"]
        self.assertIn("accuracy", m)
        self.assertIn("confusion_matrix", m)
        self.assertEqual(len(m["confusion_matrix"]), 3)
        self.assertGreater(m["accuracy"], 0.6)

        pred = netra_engine.dispatch("classify_single", {
            "flow_duration": 1.2, "fwd_packets": 10, "bwd_packets": 12,
            "total_bytes": 4200, "avg_packet_size": 190,
            "bytes_per_sec": 3500, "packets_per_sec": 18.3,
            "protocol": "TLS", "iat_mean": 54.0,
        })
        self.assertIn(pred["predicted_category"], netra_engine.CATEGORIES)
        self.assertAlmostEqual(sum(pred["probabilities"].values()), 1.0, delta=0.02)

    def test_04_isolation_forest_and_sensitivity(self):
        res = netra_engine.dispatch("anomalies", {})
        self.assertIn("score_histogram", res["metrics"])
        self.assertGreater(len(res["top_flows"]), 0)
        upd_low = netra_engine.dispatch("set_sensitivity", {"threshold": 0.45})
        upd_high = netra_engine.dispatch("set_sensitivity", {"threshold": 0.72})
        self.assertGreaterEqual(upd_low["flagged"], upd_high["flagged"])
        # Reset sensitivity back to default
        netra_engine.dispatch("set_sensitivity", {"threshold": 0.58})

    def test_05_congestion_prediction_chronological(self):
        res = netra_engine.dispatch("congestion", {})
        self.assertIsNotNone(res["metrics"]["mae"])
        self.assertIsNotNone(res["metrics"]["rmse"])
        self.assertEqual(len(res["forecast"]), 6)

    def test_06_risk_analysis_and_no_fake_attack_prob(self):
        res = netra_engine.dispatch("risk", {})
        self.assertEqual(len(res["top_flows"]), 10)
        self.assertFalse(res["has_real_attack_labels"])
        # Synthetic dataset must NOT populate confirmed attack_probability
        self.assertIsNone(res["top_flows"][0]["attack_probability"])

    def test_07_flows_search_filter_sort_pagination(self):
        res = netra_engine.dispatch("flows", {
            "search": "192.168", "risk_level": "All", "page": 1, "page_size": 10,
            "sort_by": "risk_score", "sort_dir": "desc",
        })
        self.assertLessEqual(len(res["items"]), 10)
        self.assertGreater(res["total"], 0)

    def test_08_recommendations_engine(self):
        res = netra_engine.dispatch("recommendations", {})
        self.assertGreater(len(res["recommendations"]), 3)
        self.assertEqual(res["recommendations"][0]["mode"], "Recommendation Only")

    def test_09_csv_parser_and_cleaning(self):
        csv_text = (
            "flow_duration,fwd_packets,bwd_packets,total_bytes,avg_packet_size,bytes_per_sec,packets_per_sec,protocol,iat_mean,label\n"
            "1.5,10,12,4800,218,3200,14.6,TCP,68,browsing\n"
            "1.5,10,12,4800,218,3200,14.6,TCP,68,browsing\n"
            "22.0,40,180,210000,954,9545,10.0,QUIC,inf,video\n"
            "10.0,80,260,460000,1352,46000,34.0,FTP,,file transfer\n"
        )
        rows, stats = netra_engine.parse_csv_bytes(csv_text.encode("utf-8"))
        self.assertEqual(stats["duplicate_rows_removed"], 1)
        self.assertEqual(stats["cleaned_rows"], 3)
        self.assertGreaterEqual(stats["missing_values_imputed"], 2)
        self.assertEqual(rows[0]["true_category"], "Interactive Traffic")
        self.assertEqual(rows[1]["true_category"], "Streaming Traffic")
        self.assertEqual(rows[2]["true_category"], "File Transfer Traffic")

    def test_10_invalid_csv_raises(self):
        with self.assertRaises(ValueError):
            netra_engine.parse_csv_bytes(b"foo,bar\n1,2\n")
        with self.assertRaises(ValueError):
            netra_engine.parse_csv_bytes(b"")

    def test_11_binary_pcap_parser(self):
        pcap = _build_minimal_pcap([
            (1700000000, "192.168.1.5", "10.0.0.8", 51000, 443, 6, 120),
            (1700000001, "10.0.0.8", "192.168.1.5", 443, 51000, 6, 1300),
            (1700000002, "192.168.1.5", "10.0.0.8", 51000, 443, 6, 90),
            (1700000005, "192.168.1.9", "8.8.8.8", 52000, 53, 17, 78),
        ])
        rows, stats = netra_engine.parse_pcap_bytes(pcap)
        self.assertEqual(stats["packets_parsed"], 4)
        self.assertEqual(stats["flows_extracted"], 2)
        self.assertEqual(rows[0]["fwd_packets"], 2)
        self.assertEqual(rows[0]["bwd_packets"], 1)

    def test_12_invalid_pcap_raises(self):
        with self.assertRaises(ValueError):
            netra_engine.parse_pcap_bytes(b"not a pcap file at all!!")

    def test_13_monitoring_lifecycle(self):
        ifaces = netra_engine.dispatch("interfaces", {})
        self.assertGreater(len(ifaces["interfaces"]), 0)
        start = netra_engine.dispatch("monitor_start", {"interface_name": ifaces["interfaces"][0]["name"], "mode": "offline_snapshot"})
        sid = start["session_id"]
        poll = netra_engine.dispatch("monitor_poll", {"session_id": sid})
        self.assertGreater(poll["session"]["flows_generated"], 0)
        stop = netra_engine.dispatch("monitor_stop", {"session_id": sid})
        self.assertEqual(stop["session"]["status"], "stopped")

    def test_14_export_csv_and_report(self):
        csv_res = netra_engine.dispatch("export_flows_csv", {})
        self.assertIn("src_ip,dst_ip", csv_res["csv"])
        rep = netra_engine.dispatch("export_report", {})
        self.assertIn("overview", rep)
        self.assertIn("recommendations", rep)

    def test_15_path_confinement_rejects_escape(self):
        with self.assertRaises(ValueError):
            netra_engine.dispatch("dataset_upload", {"file_path": "/etc/passwd", "original_name": "passwd.csv"})

    def test_16_prediction_history_persists(self):
        netra_engine.dispatch("classify_single", {
            "flow_duration": 22.0, "fwd_packets": 48, "bwd_packets": 200,
            "total_bytes": 230000, "avg_packet_size": 927,
            "bytes_per_sec": 10454, "packets_per_sec": 11.2,
            "protocol": "QUIC", "iat_mean": 27.0,
        })
        hist = netra_engine.dispatch("prediction_history", {"limit": 10})
        self.assertGreaterEqual(len(hist["predictions"]), 1)
        self.assertIn("predicted_category", hist["predictions"][0]["output"])

    def test_17_sample_csv_is_valid_and_reparseable(self):
        res = netra_engine.dispatch("dataset_sample_csv", {})
        self.assertIn("flow_duration", res["csv"])
        rows, stats = netra_engine.parse_csv_bytes(res["csv"].encode("utf-8"))
        self.assertGreaterEqual(len(rows), 30)
        self.assertEqual(stats["duplicate_rows_removed"], 0)

    def test_18_settings_update_preserves_congestion_predictions(self):
        before = netra_engine.dispatch("congestion", {})
        pred_before = [w["predicted_utilization_pct"] for w in before["windows"] if w["predicted_utilization_pct"] is not None]
        self.assertGreater(len(pred_before), 0)
        netra_engine.dispatch("settings_update", {"congestion_moderate_pct": 50.0, "congestion_high_pct": 70.0, "congestion_critical_pct": 85.0})
        after = netra_engine.dispatch("congestion", {})
        pred_after = [w["predicted_utilization_pct"] for w in after["windows"] if w["predicted_utilization_pct"] is not None]
        self.assertEqual(len(pred_before), len(pred_after))
        netra_engine.dispatch("settings_update", {"congestion_moderate_pct": 55.0, "congestion_high_pct": 75.0, "congestion_critical_pct": 90.0})

    def test_19_evaluation_exposes_model_artifacts(self):
        ev = netra_engine.dispatch("evaluation", {})
        for m in ev["models"]:
            if m["status"] == "trained":
                self.assertIsNotNone(m["artifact_name"])
                self.assertGreater(m["artifact_size_kb"], 0)

    def test_20_forecast_scales_volume_and_packets(self):
        c = netra_engine.dispatch("congestion", {})
        self.assertEqual(len(c["forecast"]), 6)
        for step in c["forecast"]:
            self.assertIn("expected_packets", step)
            self.assertGreater(step["expected_volume_mb"], 0)
            self.assertGreater(step["expected_packets"], 0)

    def test_21_csv_tracks_invalid_rows(self):
        csv_text = (
            "flow_duration,fwd_packets,bwd_packets,total_bytes,avg_packet_size,bytes_per_sec,packets_per_sec,protocol,iat_mean,label\n"
            "1.5,10,12,4800,218,3200,14.6,TCP,68,browsing\n"
            ",,,,,,,,,\n"
            "bad,bad,bad,bad,bad,bad,bad,TCP,bad,browsing\n"
            "12.0,30,120,140000,933,11666,12.5,QUIC,25,streaming\n"
        )
        rows, stats = netra_engine.parse_csv_bytes(csv_text.encode("utf-8"))
        self.assertEqual(stats["valid_rows"], 2)
        self.assertEqual(stats["invalid_rows"], 2)
        self.assertEqual(len(stats["invalid_examples"]), 2)
        self.assertEqual(len(rows), 2)

    def test_22_pcapng_epb_parser(self):
        # Build minimal SHB + IDB (Ethernet=1) + 2 EPB packets (little-endian pcapng)
        shb_body = struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1)
        shb = struct.pack("<II", 0x0A0D0D0A, 12 + len(shb_body)) + shb_body + struct.pack("<I", 12 + len(shb_body))
        idb_body = struct.pack("<HHI", 1, 0, 65535)
        idb = struct.pack("<II", 1, 12 + len(idb_body)) + idb_body + struct.pack("<I", 12 + len(idb_body))
        def _epb(ts_us, src_ip, dst_ip, sport, dport, proto_num, orig_len):
            eth = b"\x00" * 12 + struct.pack("!H", 0x0800)
            ip = struct.pack("!BBHHHBBH", 0x45, 0, 40, 0, 0, 64, proto_num, 0) + bytes(int(x) for x in src_ip.split(".")) + bytes(int(x) for x in dst_ip.split("."))
            frame = eth + ip + struct.pack("!HH", sport, dport) + b"\x00" * 16
            pad = (4 - (len(frame) % 4)) % 4
            body = struct.pack("<IIIII", 0, ts_us >> 32, ts_us & 0xFFFFFFFF, len(frame), orig_len) + frame + b"\x00" * pad
            blen = 12 + len(body)
            return struct.pack("<II", 6, blen) + body + struct.pack("<I", blen)
        blob = shb + idb + _epb(1700000000_000000, "192.168.1.2", "10.0.0.5", 50000, 443, 6, 128) + _epb(1700000001_000000, "10.0.0.5", "192.168.1.2", 443, 50000, 6, 1200)
        rows, stats = netra_engine.parse_pcap_bytes(blob)
        self.assertEqual(stats["format"], "pcapng")
        self.assertEqual(stats["packets_parsed"], 2)
        self.assertEqual(stats["flows_extracted"], 1)
        self.assertEqual(rows[0]["fwd_packets"], 1)
        self.assertEqual(rows[0]["bwd_packets"], 1)

    def test_23_history_and_congestion_records_persist(self):
        hist = netra_engine.dispatch("history", {"limit": 20})
        self.assertGreaterEqual(len(hist["events"]), 1)
        self.assertGreaterEqual(len(hist["congestion_history"]), 1)

    def test_24_settings_rejects_misordered_thresholds(self):
        with self.assertRaises(ValueError):
            netra_engine.dispatch("settings_update", {
                "congestion_moderate_pct": 80.0,
                "congestion_high_pct": 60.0,
                "congestion_critical_pct": 90.0,
            })

    def test_25_health_exposes_sqlite_table_counts(self):
        h = netra_engine.dispatch("health", {})
        self.assertIn("table_counts", h)
        self.assertIn("analysis_history", h["table_counts"])
        self.assertIn("congestion_records", h["table_counts"])
        self.assertGreater(h["table_counts"]["network_flows"], 0)

    def test_26_filtered_export_flows_csv(self):
        full = netra_engine.dispatch("export_flows_csv", {})
        filt = netra_engine.dispatch("export_flows_csv", {"risk_level": "High Risk"})
        self.assertIn("src_ip,dst_ip", filt["csv"])
        self.assertLessEqual(len(filt["csv"].splitlines()), len(full["csv"].splitlines()))

    def test_27_cicids2017_separates_security_labels_from_categories(self):
        # Representative CIC-IDS2017 schema with microsecond durations and security labels
        csv_text = (
            "Destination Port,Flow Duration,Total Fwd Packets,Total Backward Packets,"
            "Total Length of Fwd Packets,Total Length of Bwd Packets,Average Packet Size,"
            "Flow Bytes/s,Flow Packets/s,Flow IAT Mean,Label\n"
            "443,1500000,12,18,1200,9800,366.6,7333.3,20.0,50000,BENIGN\n"
            "80,45000,200,2,18000,120,89.7,402666.0,4488.0,223,DDoS\n"
            "22,12000,10,0,600,0,60.0,50000.0,833.3,1200,PortScan\n"
        )
        rows, stats = netra_engine.parse_csv_bytes(csv_text.encode("utf-8"))
        self.assertEqual(stats["cleaned_rows"], 3)
        self.assertTrue(stats["has_attack_labels"])
        self.assertEqual(stats["security_label_count"], 3)
        self.assertEqual(stats["mapped_category_count"], 0)
        self.assertEqual(stats["unmapped_label_count"], 3)
        # BENIGN, DDoS, PortScan MUST NOT be forced into Interactive Traffic
        for r in rows:
            self.assertEqual(r["true_category"], "Unknown")
        self.assertEqual(rows[0]["known_label"], "BENIGN")
        self.assertEqual(rows[0]["is_known_attack"], 0)
        self.assertEqual(rows[1]["known_label"], "DDoS")
        self.assertEqual(rows[1]["is_known_attack"], 1)
        self.assertEqual(rows[2]["known_label"], "PortScan")
        self.assertEqual(rows[2]["is_known_attack"], 1)

    def test_28_iscx_vpn_nonvpn_mapping_and_unknown_count(self):
        csv_text = (
            "flow_duration,fwd_packets,bwd_packets,total_bytes,avg_packet_size,bytes_per_sec,packets_per_sec,protocol,iat_mean,label\n"
            "2.0,15,15,6000,200,3000,15.0,UDP,65,VPN-VoIP\n"
            "25.0,40,180,220000,1000,8800,8.8,QUIC,28,VPN-Streaming\n"
            "12.0,90,300,520000,1333,43333,32.5,TCP,10,VPN-FT\n"
            "5.0,20,25,14000,311,2800,9.0,TCP,40,CustomMysteryApp\n"
        )
        rows, stats = netra_engine.parse_csv_bytes(csv_text.encode("utf-8"))
        self.assertEqual(rows[0]["true_category"], "Interactive Traffic")
        self.assertEqual(rows[1]["true_category"], "Streaming Traffic")
        self.assertEqual(rows[2]["true_category"], "File Transfer Traffic")
        self.assertEqual(rows[3]["true_category"], "Unknown")
        self.assertEqual(rows[3]["known_label"], "CustomMysteryApp")
        self.assertEqual(stats["mapped_category_count"], 3)
        self.assertEqual(stats["unmapped_label_count"], 1)
        self.assertIn("CustomMysteryApp", stats["unmapped_labels"])

    def test_29_incompatible_csv_schema_rejected(self):
        # Only 1 recognizable numeric column (flow_duration) among unrelated columns
        bad_csv = "flow_duration,employee_name,department,city\n1.5,Alice,Sales,Austin\n2.1,Bob,HR,Denver\n"
        with self.assertRaises(ValueError):
            netra_engine.parse_csv_bytes(bad_csv.encode("utf-8"))

    def test_30_health_reports_honest_ml_backend(self):
        h = netra_engine.dispatch("health", {})
        self.assertEqual(h["engine"], "python-stdlib-ml")
        self.assertEqual(h["ml_backend"], "python-stdlib-ml")

    def test_31_legacy_incomplete_schema_migrates_preserving_data(self):
        import sqlite3
        from app.database.schema import CANONICAL_TABLES, ensure_sqlite_schema, get_table_columns

        legacy_db = Path(TMP_DIR.name) / "legacy_incomplete.db"
        conn = sqlite3.connect(str(legacy_db))
        try:
            # Reproduce exact old incomplete SQLAlchemy schema (missing feature_count, columns_json, label_column, etc.)
            conn.executescript(
                """
                CREATE TABLE datasets (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    source_type TEXT NOT NULL,
                    is_synthetic INTEGER DEFAULT 0,
                    file_path TEXT,
                    row_count INTEGER DEFAULT 0,
                    cleaned_row_count INTEGER DEFAULT 0,
                    missing_values INTEGER DEFAULT 0,
                    duplicate_rows INTEGER DEFAULT 0,
                    has_attack_labels INTEGER DEFAULT 0,
                    stats_json TEXT DEFAULT '{}',
                    is_active INTEGER DEFAULT 0,
                    created_at TEXT
                );
                CREATE TABLE monitoring_sessions (
                    id TEXT PRIMARY KEY,
                    interface_name TEXT NOT NULL,
                    mode TEXT NOT NULL,
                    status TEXT NOT NULL,
                    started_at TEXT,
                    stopped_at TEXT,
                    packets_captured INTEGER DEFAULT 0,
                    flows_generated INTEGER DEFAULT 0,
                    bytes_in INTEGER DEFAULT 0,
                    bytes_out INTEGER DEFAULT 0
                );
                CREATE TABLE models_meta (
                    model_name TEXT PRIMARY KEY,
                    algorithm TEXT NOT NULL,
                    version TEXT NOT NULL,
                    status TEXT NOT NULL,
                    dataset_id TEXT,
                    train_count INTEGER DEFAULT 0,
                    test_count INTEGER DEFAULT 0,
                    metrics_json TEXT DEFAULT '{}',
                    artifact_path TEXT,
                    trained_at TEXT
                );
                INSERT INTO datasets (id, name, source_type, is_synthetic, row_count, cleaned_row_count, is_active, created_at)
                VALUES ('ds_existing', 'User Preserved Dataset', 'csv_upload', 0, 42, 42, 1, '2026-01-01T00:00:00Z');
                """
            )
            conn.commit()
        finally:
            conn.close()

        # First migration must add missing columns including datasets.feature_count
        rep1 = ensure_sqlite_schema(legacy_db, seed_defaults=True)
        self.assertEqual(rep1["status"], "ok")
        self.assertIn("feature_count", rep1["columns_added"].get("datasets", []))
        self.assertIn("columns_json", rep1["columns_added"].get("datasets", []))
        self.assertIn("label_column", rep1["columns_added"].get("datasets", []))

        # Second startup must be idempotent with zero errors and zero additional columns
        rep2 = ensure_sqlite_schema(legacy_db, seed_defaults=True)
        self.assertEqual(rep2["columns_added"], {})

        # Verify every canonical table & column exists and existing user row was preserved
        verify_conn = sqlite3.connect(str(legacy_db))
        try:
            for tbl, (_sql, expected_cols) in CANONICAL_TABLES.items():
                actual = set(get_table_columns(verify_conn, tbl))
                for col in expected_cols:
                    self.assertIn(col, actual, f"Missing migrated column {tbl}.{col}")
            row = verify_conn.execute("SELECT id, name, feature_count FROM datasets WHERE id = 'ds_existing'").fetchone()
            self.assertIsNotNone(row)
            self.assertEqual(row[1], "User Preserved Dataset")
            self.assertEqual(row[2], 9)
        finally:
            verify_conn.close()

    def test_32_fresh_isolated_db_end_to_end_upload_workflow(self):
        orig_db = netra_engine.DB_PATH
        orig_ds_dir = netra_engine.DATASETS_DIR
        iso_dir = tempfile.TemporaryDirectory(prefix="netra_e2e_iso_")
        try:
            netra_engine.DB_PATH = Path(iso_dir.name) / "fresh_isolated.db"
            netra_engine.DATASETS_DIR = Path(iso_dir.name) / "datasets"
            netra_engine.DATASETS_DIR.mkdir(parents=True, exist_ok=True)
            netra_engine.init_db()

            lines = ["timestamp,src_ip,dst_ip,src_port,dst_port,protocol,flow_duration,fwd_packets,bwd_packets,total_bytes,avg_packet_size,bytes_per_sec,packets_per_sec,iat_mean,label"]
            for i in range(60):
                mm = i % 60
                if i % 3 == 0:
                    lbl = "VoIP"
                elif i % 3 == 1:
                    lbl = "Streaming"
                else:
                    lbl = "FTP"
                if i == 5 or i == 25:
                    lbl = "DDoS"
                lines.append(
                    f"2026-06-01T10:{mm:02d}:00Z,10.0.0.{(i%10)+1},192.168.1.{(i%5)+1},"
                    f"{40000+i},443,TCP,{1.5+(i%7)*0.4:.2f},{10+(i%15)},{12+(i%12)},"
                    f"{5000+(i%20)*1500},{200+(i%9)*40},{3000+(i%10)*2000},{15+(i%12)},{40+(i%10)*5},{lbl}"
                )
            upload_file = netra_engine.DATASETS_DIR / "upload_e2e_test.csv"
            upload_file.write_text("\n".join(lines) + "\n", encoding="utf-8")

            up = netra_engine.dispatch("dataset_upload", {
                "file_path": str(upload_file),
                "original_name": "e2e_test.csv",
            })
            did = up["dataset_id"]
            self.assertEqual(up["stats"]["cleaned_rows"], 60)
            self.assertEqual(up["stats"]["security_label_count"], 2)

            prev = netra_engine.dispatch("dataset_preview", {"dataset_id": did})
            self.assertEqual(prev["dataset"]["id"], did)
            self.assertEqual(prev["dataset"]["is_active"], 1)
            self.assertGreater(len(prev["preview"]), 0)

            clf = netra_engine.dispatch("classification", {})
            self.assertIn("metrics", clf)
            anom = netra_engine.dispatch("anomalies", {})
            self.assertIn("top_flows", anom)
            self.assertIn("timeline", anom)
            self.assertEqual(len(anom["top_flows"]), 50)
            cong = netra_engine.dispatch("congestion", {})
            self.assertIn("forecast", cong)
            self.assertGreater(len(cong["forecast"]), 0)
            hist = netra_engine.dispatch("history", {"limit": 20})
            event_types = {e["event_type"] for e in hist["events"]}
            self.assertIn("dataset_upload", event_types)
            self.assertIn("model_training", event_types)
        finally:
            netra_engine.DB_PATH = orig_db
            netra_engine.DATASETS_DIR = orig_ds_dir
            iso_dir.cleanup()

    def test_33_schema_validation_raises_clear_error_on_missing_column(self):
        import sqlite3
        from app.database.schema import validate_sqlite_schema

        bad_db = Path(TMP_DIR.name) / "bad_schema.db"
        conn = sqlite3.connect(str(bad_db))
        try:
            conn.execute("CREATE TABLE datasets (id TEXT PRIMARY KEY, name TEXT)")
            with self.assertRaises(RuntimeError) as ctx:
                validate_sqlite_schema(conn, bad_db)
            self.assertIn("feature_count", str(ctx.exception))
            self.assertIn("not deleted", str(ctx.exception))
        finally:
            conn.close()

    def test_34_orm_column_parity_with_canonical_schema(self):
        import ast
        from app.database.schema import CANONICAL_TABLES

        db_py = Path(__file__).resolve().parents[1] / "app" / "database" / "db.py"
        tree = ast.parse(db_py.read_text(encoding="utf-8"))
        orm_tables = {}
        for node in tree.body:
            if isinstance(node, ast.ClassDef):
                tbl_name = None
                cols = set()
                for stmt in node.body:
                    if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
                        attr = stmt.targets[0].id
                        if attr == "__tablename__" and isinstance(stmt.value, ast.Constant):
                            tbl_name = str(stmt.value.value)
                        elif isinstance(stmt.value, ast.Call) and isinstance(stmt.value.func, ast.Name) and stmt.value.func.id == "Column":
                            cols.add(attr)
                if tbl_name:
                    orm_tables[tbl_name] = cols

        self.assertEqual(set(orm_tables.keys()), set(CANONICAL_TABLES.keys()))
        for tbl_name, (_sql, expected_cols) in CANONICAL_TABLES.items():
            self.assertEqual(
                orm_tables[tbl_name],
                set(expected_cols.keys()),
                f"ORM column mismatch on table '{tbl_name}'",
            )

    def test_35_live_interfaces_honest_capabilities(self):
        res = netra_engine.dispatch("live_interfaces", {})
        self.assertIn("interfaces", res)
        self.assertFalse(res["scapy_available"])
        self.assertFalse(res["supports_raw_capture"])
        self.assertIsInstance(res["interfaces"], list)
        if res["interfaces"]:
            first = res["interfaces"][0]
            for key in ("name", "status", "rx_bytes", "tx_bytes", "rx_packets", "tx_packets", "supports_raw_capture"):
                self.assertIn(key, first)
            self.assertFalse(first["supports_raw_capture"])

    def test_36_live_counters_sample_validation(self):
        res = netra_engine.dispatch("live_interfaces", {})
        if res["interfaces"]:
            name = res["interfaces"][0]["name"]
            sample = netra_engine.dispatch("live_counters_sample", {"interface_name": name})
            self.assertEqual(sample["interface"]["name"], name)
            self.assertIn("timestamp", sample)
        with self.assertRaises(ValueError):
            netra_engine.dispatch("live_counters_sample", {"interface_name": "nonexistent_iface_xyz999"})

    def test_37_live_capture_manager_feature_check(self):
        from app.collectors.monitor import LiveCaptureManager, _FlowEntry
        mgr = LiveCaptureManager()
        snap = mgr.snapshot()
        self.assertEqual(snap["status"], "stopped")
        self.assertIn("direction_method", snap)
        self.assertIn("stats", snap)
        self.assertEqual(snap["stats"]["total_packets"], 0)
        # Single-packet flow MUST report missing features instead of fabricating them
        entry = _FlowEntry(
            ("10.0.0.1", "10.0.0.2", 50000, 443, "TCP"),
            "10.0.0.1", "10.0.0.2", 50000, 443, "TCP", "TLS", "outgoing", 120, 1700000000.0,
        )
        feats, missing = entry.to_feature_check()
        self.assertIsNone(feats)
        self.assertIn("flow_duration", missing)
        self.assertIn("iat_mean", missing)
        # Multi-packet flow with positive duration computes all 9 compatible features
        entry.update("incoming", 240, 1700000001.5)
        feats2, missing2 = entry.to_feature_check()
        self.assertIsNotNone(feats2)
        self.assertEqual(missing2, [])
        self.assertEqual(len(feats2), 9)


if __name__ == "__main__":
    unittest.main()


