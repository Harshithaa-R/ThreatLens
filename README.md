# 🛡️ ThreatLens

Detects suspicious **network traffic** and unusual **Linux authentication events** using
MITRE ATT&CK-mapped rules plus machine learning, generates **alerts that explain why they fired**,
and shows everything on a **monitoring dashboard**.

```
network flows ──┐                        ┌─> rules (ATT&CK-tagged)
                ├─> FastAPI ──> engine ──┼─> Random Forest / Isolation Forest
auth.log lines ─┘                        └─> explanation (deviation from normal)
                                              │
                                        SQLite alerts ──> Streamlit dashboard
```

## Quick start (use VS Code, not Jupyter)

```bash
# 1. setup (Python 3.10+)
python -m venv .venv
source .venv/bin/activate          # Windows PowerShell: .venv\Scripts\Activate.ps1
pip install -r requirements.txt

# 2. test + train (synthetic data: checks the whole pipeline works)
python -m pytest
python train.py

# 3. run the system: three terminals
uvicorn threatlens.api:app --port 8000                      # terminal 1: API
python scripts/simulate.py                                  # terminal 2: loads demo data
streamlit run dashboard/app.py                              # terminal 3: dashboard -> http://localhost:8501
```
Docker alternative (after `python train.py`): `docker compose up --build`.
Config via env vars: `THREATLENS_API_KEY` (default `dev-key`; **change it**), `THREATLENS_DB`, `THREATLENS_MODEL`.

## Using REAL data (required for resume numbers)
**Network:** download CIC-IDS2017 "MachineLearningCSV" files into `data/CIC-IDS2017/`, then
`python train.py --data data/CIC-IDS2017/`. Start with 1-2 CSVs (they are large).
**Auth logs:** run an SSH server in a VM you own, collect `/var/log/auth.log` for a normal period, then
`python train.py --auth-log path/to/auth.log`. Attack your *own* VM with Hydra to generate labelled
malicious activity. Only test on systems you own or have written permission to test.

## What it detects
| Source | Detection | ATT&CK (approximate, verify before claiming) |
|---|---|---|
| network | port scan, brute force (SSH/FTP), DoS flood | T1046, T1110, T1498 |
| auth | SSH brute force, password spraying, user enumeration, success-after-failures (possible compromise), root login attempts, off-hours password login, sudo root shell | T1110.001, T1110.003, T1087, T1078, T1078.003, T1548.003 |
| both | statistical anomalies (Isolation Forest) with no specific rule | n/a |

## API 
`POST /analyze/flows` · `POST /analyze/auth` · `GET /alerts` · `GET /alerts/{id}` · `GET /stats` · docs at `/docs`

## How "why was this flagged?" works
Every alert has a plain-English explanation: which rule fired and with what values, which detectors agreed,
and the features that deviate most from normal behaviour (robust z-score in log space, weighted by Random Forest
feature importance). This is a transparent deviation explanation, **not SHAP**. SHAP is a possible upgrade.


