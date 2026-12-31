# NETRA — ML-Powered Intelligent Network Traffic Monitoring and Management System

> **Monitor. Understand. Predict. Manage.**

NETRA is a full-stack Computer Networks & Machine Learning platform with 12 independent windows that analyzes network flow telemetry, classifies traffic patterns, detects statistical anomalies, forecasts future congestion, assesses flow risk, generates printable reports, and recommends advisory-only QoS policies.

---

## Unified Backend & ML Architecture

NETRA guarantees **one consistent backend and one SQLite database** per execution mode — Express never mixes uploads or queries between two different backends.

| Execution Mode | Trigger | ML Implementation | Model Artifacts | SQLite Database |
| :--- | :--- | :--- | :--- | :--- |
| **FastAPI + Scikit-learn (Recommended for local / Docker)** | `NETRA_API_URL=http://127.0.0.1:8000` | `backend/app/ml/classification.py`, `anomaly_detection.py`, `congestion_prediction.py` via `sklearn_runner.py` | `.joblib` (`sklearn_*.joblib`) | `backend/data/netra_fastapi.db` |
| **Embedded Python 3.11+ Engine (Preview / zero-pip mode)** | `NETRA_API_URL` unset | Pure-Python CART Random Forest, Liu et al. Isolation Forest, MSE Regression Forest (`backend/netra_engine.py`) | `.pkl` (`rf_*.pkl`, `isolation_forest.pkl`) | `backend/netra.db` |

- When `NETRA_API_URL` is configured, **ALL** `/api/*` requests — including `POST /api/datasets/upload` (multipart CSV/PCAP/PCAPNG up to 25 MB) — are proxied exclusively to FastAPI. If FastAPI is unreachable, Express returns HTTP `503` instead of silently falling back to a separate database.
- Each mode clearly identifies itself in `/api/health` (`engine`, `ml_backend`) and in the sidebar footer.

### Label Mapping & Dataset Validation Rules

- **Strict label separation:** Application traffic categories (`Interactive Traffic`, `Streaming Traffic`, `File Transfer Traffic`) are separated from security labels (`BENIGN`, `DDoS`, `PortScan`, etc.). Security-only or unsupported labels are preserved verbatim in `known_label` and marked `Unknown` in `true_category` — never silently forced into `Interactive Traffic`.
- **Schema rejection:** CSV uploads must contain at least **3 recognized core numeric flow features** (`flow_duration`, `fwd_packets`, `bwd_packets`, `total_bytes`, `bytes_in`, `bytes_out`, `avg_packet_size`, `bytes_per_sec`, `packets_per_sec`, `iat_mean`) and **25 valid rows**; incompatible datasets are rejected with HTTP `400` and a clear explanation.
- **No fabricated classifier accuracy:** If an uploaded dataset (e.g., unlabeled PCAP or security-only CIC-IDS2017 CSV) has fewer than 25 mapped application-category rows or fewer than 2 distinct categories, the classifier marks itself `not_applicable` rather than inventing ground-truth labels.

---

## Project Structure

```text
NETRA/
├── backend/
│   ├── app/
│   │   ├── api/routes.py                  # Unified FastAPI REST endpoints
│   │   ├── collectors/monitor.py          # Scapy + Psutil metadata-only collector
│   │   ├── core/config.py                 # Unified SQLite DB path & config
│   │   ├── database/
│   │   │   ├── db.py                      # SQLAlchemy ORM (all 11 canonical tables)
│   │   │   └── schema.py                  # Shared zero-dep schema, safe migrations & validator
│   │   ├── management/recommender.py      # Advisory-only QoS scheduler
│   │   ├── ml/
│   │   │   ├── classification.py          # Scikit-learn RandomForestClassifier (.joblib)
│   │   │   ├── anomaly_detection.py       # Scikit-learn IsolationForest (.joblib)
│   │   │   ├── congestion_prediction.py   # Scikit-learn RandomForestRegressor (.joblib)
│   │   │   └── sklearn_runner.py          # Canonical FastAPI <-> Scikit-learn bridge
│   │   ├── preprocessing/pipeline.py      # Alias mapping, strict label separation
│   │   ├── risk/engine.py                 # Risk score heuristic engine
│   │   └── schemas/schemas.py             # Pydantic v2 schemas
│   ├── datasets/
│   │   └── netra_synthetic_demo_v1.csv    # Explicitly labeled synthetic demo CSV
│   ├── tests/
│   │   ├── test_engine_stdlib.py          # 30 zero-dependency unittest checks
│   │   └── test_netra.py                  # Pytest FastAPI + Scikit-learn suite
│   ├── .dockerignore
│   ├── Dockerfile
│   ├── main.py
│   ├── netra_engine.py                    # Embedded Python 3.11+ engine (fallback mode)
│   └── requirements.txt
├── src/
│   ├── components/                        # Layout (collapsible sidebar), Logo, Modals
│   ├── pages/                             # 12 independent hash-routed windows
│   ├── services/api.ts                    # Typed REST client
│   └── types/netra.ts                     # TypeScript contracts
├── docker-compose.yml                     # Persistent named volumes + healthchecks
├── server.ts                              # Express BFF + consistent FastAPI proxy
├── .env.example
├── .gitignore
└── package.json
```

---

## Windows PowerShell Quick Start

### Option A — Full FastAPI + Scikit-learn + React Stack (Recommended)

**Terminal 1 (FastAPI Backend):**
```powershell
cd backend
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
uvicorn main:app --host 127.0.0.1 --port 8000 --reload
```

**Terminal 2 (React + Express Proxy):**
```powershell
npm install
$env:NETRA_API_URL="http://127.0.0.1:8000"
npm run dev
```
Open `http://localhost:3000`.

### Option B — Embedded Python 3.11+ Engine (No pip / FastAPI required)

```powershell
npm install
# Optional if Python is installed under a custom name/path:
$env:NETRA_PYTHON_BIN="py"   # or "python" or "C:\Python311\python.exe"
npm run dev
```

### Linux / macOS Quick Start

```bash
# Terminal 1 (FastAPI + Scikit-learn)
cd backend && python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
uvicorn main:app --host 127.0.0.1 --port 8000 --reload

# Terminal 2 (Frontend + Express proxy)
npm install
NETRA_API_URL=http://127.0.0.1:8000 npm run dev
```

### Option C — Docker Compose

```powershell
docker compose up --build
```
Named volumes (`netra_db_data`, `netra_datasets`, `netra_models`) persist SQLite data, uploaded files, and trained `.joblib` artifacts across restarts.

> Note: Docker is not installed in the hosted preview container, so `docker compose up --build` could not be executed here and should be run locally to verify container startup.

---

## Running Tests

```powershell
# 1. Embedded Python ML, SQLite, CSV, PCAP/PCAPNG & label-separation tests (30 tests)
npm run test:python

# 2. FastAPI + Scikit-learn integration tests (inside activated backend .venv)
cd backend
python -m pytest tests/test_netra.py -v

# 3. TypeScript check & production Vite build
npm run lint
npm run build
```

---

## Windows Live Packet Capture (Scapy + Psutil + Npcap)

NETRA supports **two genuine live monitoring modes** streamed over Server-Sent Events (`GET /api/live/stream`):
1. **Scapy Raw Packet Capture (`live_scapy`)** — captures packet headers only (`store=False`, zero payloads retained) using Scapy in a background worker thread, aggregates 5-tuple flows, tracks TCP/UDP/ICMP/Other protocols, determines direction from the adapter's assigned IPv4/IPv6 addresses, and scores flows with trained Scikit-learn Joblib models only when all 9 required features are present.
2. **OS Interface Counters (`live_counters`)** — reads genuine kernel RX/TX byte and packet deltas via `psutil` (FastAPI) or `/proc/net/dev` (embedded Linux preview). Does not fabricate per-packet headers or protocol breakdowns.

### Windows Setup Steps
1. **Install Npcap** from `https://npcap.com/` and check **"Install Npcap in WinPcap API-compatible Mode"**.
2. **Open PowerShell as Administrator** and install backend dependencies:
   ```powershell
   cd backend
   py -3 -m venv .venv
   .\.venv\Scripts\Activate.ps1
   pip install -r requirements.txt
   ```
3. **Start the FastAPI backend** (Terminal 1, elevated):
   ```powershell
   uvicorn main:app --host 127.0.0.1 --port 8000
   ```
4. **Start the React + Express frontend** (Terminal 2):
   ```powershell
   $env:NETRA_API_URL="http://127.0.0.1:8000"
   npm run dev
   ```
5. Open `http://localhost:3000/#/monitoring`, select your active Wi-Fi or Ethernet adapter, choose **Scapy Raw Packet Capture**, and click **Start Live Capture**.

### Common Troubleshooting
- **Permission denied / access denied**: Make sure Terminal 1 (running `uvicorn`) was launched via *Run as Administrator*.
- **`wpcap.dll` / Npcap missing**: Reinstall Npcap with *WinPcap API-compatible Mode* enabled, then restart PowerShell.
- **No packets appear on selected adapter**: Verify the adapter status is `up`, has an assigned IPv4/IPv6 address, and is not bypassed by a VPN virtual interface. Click **Refresh Adapters** to reload.
- **Preview / unprivileged environments**: When Scapy or raw sockets are unavailable, NETRA disables fabricated packet claims and offers **OS Interface Counters** plus CSV/PCAP/PCAPNG upload analysis.
- Only capture traffic on networks you own or have explicit permission to monitor.

---

## Security & Safety Notes

- Header-only packet analysis (raw payloads are never stored).
- Recommendation-only QoS advice (never modifies real OS/router/firewall settings).
- Runtime databases (`*.db`), journals, temporary uploads, and generated model binaries are excluded via `.gitignore`.
- Parameterized SQLite queries, path-confined file uploads (`25 MB` max), extension allowlist (`.csv`, `.pcap`, `.pcapng`), and safe subprocess spawning (`shell: false`).
