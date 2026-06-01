# SentinelSphere Enterprise NIDS

SentinelSphere is an industrial-style Network Intrusion Detection System built with a FastAPI backend and a React SOC dashboard. It combines signature-based rules and anomaly-based machine learning to inspect live or simulated packet streams, classify threats, persist telemetry, and push realtime updates over WebSockets.

## Features

- Live packet capture through Scapy with graceful fallback to simulation mode when raw capture privileges are unavailable
- Hybrid detection engine with signature rules for SYN flood, ICMP flood, port scanning, brute-force activity, and MITM/ARP spoofing
- ML pipeline using Isolation Forest for anomaly scoring and Random Forest for attack family classification
- Attack families: `Normal`, `DoS/DDoS`, `Probe`, `R2L`, `U2R`
- FastAPI REST endpoints for capture control, logs, alerts, history, exports, and authenticated session management
- JWT authentication with seeded `admin` and `analyst` roles
- SQLite persistence for packet logs, alerts, and replayable attack history
- SOC dashboard with live charts, suspicious IP watchlist, intrusion timeline, attack heatmap, and a geo threat map
- Export logs as CSV and a branded PDF summary report
- Attack replay controls for re-running past scenarios in the simulator

## Project Structure

```text
nids_project/
├── backend/
│   ├── api_routes.py
│   ├── auth.py
│   ├── config.py
│   ├── controller.py
│   ├── database.py
│   ├── detection_engine.py
│   ├── main.py
│   ├── ml_model.py
│   ├── packet_sniffer.py
│   ├── schemas.py
│   ├── train_models.py
│   └── tests/
├── frontend/
│   ├── public/
│   ├── src/
│   ├── package.json
│   └── vite.config.js
├── data/
├── logs/
├── artifacts/
├── requirements.txt
└── README.md
```

## Architecture

### 1. Packet Capture Layer

- `backend/packet_sniffer.py` uses `AsyncSniffer` from Scapy for live traffic.
- The simulator generates enterprise baseline traffic plus threat bursts for `syn_flood`, `icmp_flood`, `port_scan`, `brute_force`, and `mitm`.
- Extracted features include IPs, ports, protocols, TCP flags, payload size, TTL, and MAC/ARP metadata.

### 2. Feature Engineering Pipeline

- Rolling state is maintained per source IP to derive:
  - SYN rate over 10 seconds
  - ICMP rate over 10 seconds
  - unique destination ports over 30 seconds
  - authentication attempt rate over 60 seconds
  - flow volume over 30 seconds
- Features are normalized in the ML pipeline before classification.

### 3. Hybrid Detection Engine

Signature detection:

- SYN flood: high volume of TCP SYN packets from the same source in a 10 second window
- Port scan: wide destination port spread from a single source in a 30 second window
- ICMP flood: elevated ICMP echo activity
- Brute force: repeated connections toward authentication-sensitive ports
- MITM: multiple MAC addresses claiming the same IP in ARP traffic

Anomaly detection:

- `IsolationForest` models normal enterprise traffic and scores deviations
- `RandomForestClassifier` predicts the attack family across `Normal`, `DoS/DDoS`, `Probe`, `R2L`, and `U2R`
- Signature hits override ML output; ML still contributes anomaly score and confidence for triage

### 4. Frontend Dashboard

- React + Vite + Recharts + Framer Motion
- Cyber SOC visual language with packet pulse chart, network map, attack heatmap, alert queue, packet table, and replay console
- WebSocket stream at `/ws/stream` updates the dashboard in near real time

## Setup Guide

### Backend

1. Create and activate a virtual environment.
2. Install Python dependencies:

```powershell
cd "C:\PROJECTS (DO NOT DELETE)\MINI PROJECT\nids_project"
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

3. Generate the synthetic dataset and ML model:

```powershell
python -m backend.train_models
```

4. Start the API server:

```powershell
uvicorn backend.main:app --reload --host 127.0.0.1 --port 8000
```

### Frontend

1. In a new terminal:

```powershell
cd "C:\PROJECTS (DO NOT DELETE)\MINI PROJECT\nids_project\frontend"
copy .env.example .env
npm install
npm run dev
```

2. Open `http://127.0.0.1:5173`

### Seeded Credentials

- `admin / Admin@123`
- `analyst / Analyst@123`

## API Endpoints

- `POST /auth/login`
- `GET /auth/me`
- `GET /capture-state`
- `POST /start-capture`
- `POST /stop-capture`
- `GET /get-logs`
- `GET /alerts`
- `GET /metrics`
- `GET /attack-history`
- `POST /simulations/replay/{history_id}`
- `GET /export/logs.csv`
- `GET /export/alerts.csv`
- `GET /export/report.pdf`
- `WS /ws/stream`

## Attack Simulation and Testing

### Start simulated mixed traffic

Use the admin dashboard controls or:

```powershell
curl -X POST http://127.0.0.1:8000/start-capture `
  -H "Authorization: Bearer <token>" `
  -H "Content-Type: application/json" `
  -d "{\"mode\":\"simulation\",\"scenario\":\"mixed\"}"
```

### Replay a historical attack

Use the replay button in the UI or call the replay endpoint after retrieving `attack-history`.

### Run backend tests

```powershell
python -m pytest backend/tests -q
```

## Screenshots

Generated screenshots are stored in [`artifacts/`](C:\PROJECTS (DO NOT DELETE)\MINI PROJECT\nids_project\artifacts) after running the screenshot capture step described below.

```powershell
cd "C:\PROJECTS (DO NOT DELETE)\MINI PROJECT\nids_project\frontend"
npm run build
npm run preview
```

In another terminal, capture the UI:

```powershell
npx playwright screenshot --device="Desktop Chrome" http://127.0.0.1:4173 "..\artifacts\dashboard.png"
```

## Algorithms Used

- `IsolationForest`: Unsupervised anomaly detection against a normal-traffic baseline. Useful for spotting previously unseen packet distributions.
- `RandomForestClassifier`: Supervised family classification over engineered network features. Used for enterprise-friendly, explainable multiclass attack labeling.
- Signature rules: Deterministic thresholds on temporal packet features, ideal for fast detection of high-volume and well-known attack behavior.

## Notes

- Live capture usually requires administrator privileges or packet capture permissions from the host OS.
- Public IP geolocation uses `ipapi.co` when enabled; private ranges are labeled as internal segments.
- The simulator is intentionally rich enough to demo the dashboard even on laptops or lab machines with no privileged packet access.
