# Backend — AI-Based Real-Time Cyber Threat Detection System

Flask REST API + SQLite + scikit-learn Random Forest. The React frontend
talks to this backend at `http://127.0.0.1:5000`.

## Demo login

| Username | Password   | Role          |
|----------|------------|---------------|
| `admin`  | `admin123` | Administrator |

This account is seeded automatically on first startup and is **only for
the university demonstration**. The password is stored hashed
(PBKDF2-SHA256), never in plain text. Change it before any real use.

## Setup (Windows, step by step)

Open the `backend` folder in VS Code, then open the terminal with
**Terminal → New Terminal** (shortcut: `` Ctrl+Shift+` ``).
Run these commands **one at a time**, waiting for each to finish:

```powershell
py -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
python app.py
```

What each command does:

1. `py -m venv .venv` — creates a private Python environment (`.venv`
   folder) for this project. It may take a minute and print nothing;
   that is normal. Wait until the prompt line returns.
2. `.venv\Scripts\activate` — activates it. Your prompt now starts with
   `(.venv)`. If PowerShell blocks the script, run
   `Set-ExecutionPolicy -Scope Process Bypass` once, then activate again.
3. `pip install -r requirements.txt` — installs Flask, scikit-learn,
   pandas, Scapy, etc. Needs internet; takes a few minutes.
4. `python app.py` — starts the API at `http://127.0.0.1:5000`.
   Leave this terminal running. Press `Ctrl+C` to stop.

On Linux/macOS the same steps work with `python3 -m venv .venv` and
`source .venv/bin/activate`.

> Do NOT run `generate_demo_model.py`: the trained CICIDS2017 model already
> lives in `model/model.pkl` and that script would overwrite it with a
> synthetic demo model. If `model.pkl` is missing, the backend still runs: prediction falls back to a
> clearly labelled rule-based scorer and `GET /api/model` reports
> `model_loaded: false`. Nothing crashes.

## Modes

- **Demo mode** (`{"mode": "demo"}`): a simulator thread generates a
  realistic simulated flow event about every 2 seconds (normal,
  suspicious and malicious patterns). Events are classified by the real
  detector, stored in SQLite, and alerts are created automatically.
  Simulated data must be described as simulated — it is not captured
  traffic.
- **Live mode** (`{"mode": "live"}`): Scapy captures packets from your
  own/authorized network, groups them into simple flows, and classifies
  them. Requirements: `scapy` installed; on Windows also
  [Npcap](https://npcap.com/) and running the terminal as
  **Administrator**; on Linux run with `sudo`. If Scapy or permission is
  missing, the API returns HTTP 400 with a clear error and demo mode
  keeps working. **Only monitor networks you own or have permission to
  monitor.**

## API reference

| Method | Endpoint | Description |
|--------|----------|-------------|
| POST | `/api/login` | Body `{"username","password"}` → `{success, token, user}`; wrong credentials → 401 |
| GET | `/api/status` | `{monitoring, mode, model_loaded, model_name, started_at, events_processed, uptime_seconds}` |
| POST | `/api/monitoring/start` | Body `{"mode":"demo"\|"live"}` → status object; live unavailable → 400 with error |
| POST | `/api/monitoring/stop` | → status object |
| GET | `/api/alerts?limit=50&status=New` | `{alerts:[...]}` newest first; status filter optional |
| GET | `/api/alerts/<id>` | `{alert:{...}}` or 404 |
| PATCH | `/api/alerts/<id>/status` | Body `{"status":"New"\|"Acknowledged"\|"Resolved"}` → `{success, alert}` |
| GET | `/api/events/history?limit=100` | `{events:[...]}` newest first |
| GET | `/api/statistics` | Totals, class counts, alerts by severity/status |
| GET | `/api/model` | Model name, version, dataset, metrics, features, honesty note |
| POST | `/api/predict` | Body `{"features":{...}}` → `{predicted_class, confidence, severity, probability_malicious}` |

Classification thresholds on the malicious probability `p`:
`p < 0.40` → **Normal**, `0.40–0.70` → **Suspicious**, `p > 0.70` →
**Malicious**. Severity: Normal=Low, Suspicious=Medium/High,
Malicious=High, and Critical when `p >= 0.90`.

## Files (what to explain in viva)

| File | Responsibility |
|------|----------------|
| `app.py` | Flask app, all REST endpoints, monitoring state |
| `config.py` | Paths, host/port, thresholds, demo account |
| `database.py` | SQLite schema (users, traffic_events, predictions, alerts, models), parameterized queries |
| `features.py` | The 15 flow features, in fixed order; validation |
| `detector.py` | Loads Random Forest, `predict_proba`, thresholds, rule-based fallback |
| `simulator.py` | Demo-mode simulated flow generator (background thread) |
| `capture.py` | Optional Scapy live capture + flow aggregation |
| `generate_demo_model.py` | Trains demo model on **synthetic** data |
| `train_model.py` | Trains on a real CSV dataset (CICIDS2017) |
| `tests/test_api.py` | API tests (unittest, temporary database) |

## Current model vs. the synthetic fallback script

The model currently in `model/model.pkl` is the real CICIDS2017-trained
Random Forest (accuracy 99.60%, precision 98.78%, recall 99.21%,
F1 99.00%) — those are the numbers to present to your supervisor and in viva.

`generate_demo_model.py` is only a fallback script: it creates **synthetic**
normal/attack flow data, and any metrics it reports describe that synthetic
data only, not CICIDS2017. Do not run it while the trained model is present,
because it would overwrite `model/model.pkl`.

## Retraining on the real CICIDS2017 dataset (only if asked)

The trained model already exists, so retraining is not needed for normal use
or the viva demo. If your supervisor specifically asks for it, back up
`model/model.pkl` first, then:

1. Download CICIDS2017 from the Canadian Institute for Cybersecurity
   and unzip it somewhere outside this folder (it is large).
2. Run:

   ```powershell
   python train_model.py --dataset C:\datasets\CICIDS2017
   ```

   It loads every CSV, uses the `Label` column (BENIGN vs attack),
   cleans infinity/NaN values, does a stratified train/test split,
   trains a Random Forest, and saves the model plus **real measured
   metrics** to `model/model_metadata.json`.

3. **Feature-schema warning:** CICIDS2017 columns (e.g. *Flow Duration*,
   *Total Fwd Packets*) do not match the live feature list in
   `features.py`. A model trained on those columns can be evaluated
   honestly on the dataset, but it cannot directly classify live Scapy
   flows until live features are computed with the same names/meanings
   as the training columns. The backend detects this mismatch:
   `GET /api/model` explains it and live prediction uses the labelled
   rule-based fallback instead of silently giving wrong predictions.
   Building that feature mapping (flow statistics compatible with
   CICFlowMeter) is the main future-work item.

## Tests

```powershell
python -m unittest discover -s tests -v
```

Tests use a temporary database and an empty model folder, so they never
touch your real database or model.

## Generated files (do not commit / not needed in submission ZIP)

`.venv/`, `__pycache__/`, `cyber_threat.db` (created on first run),
`model/model.pkl`, `model/model_metadata.json` — all listed in
`.gitignore`. The database and demo model regenerate automatically by
following the setup steps above.
