# AI Cyber Risk Exposure Platform

A defensive cybersecurity research prototype for collecting endpoint telemetry, recording verified vulnerability findings, enriching CVEs with public threat intelligence, calculating explainable risk scores, visualizing potential asset connectivity, and producing live dashboard/PDF reports.

> Portfolio-safe public edition. Runtime databases, host telemetry, credentials, legacy sample data, and hard-coded development secrets from the working archive are intentionally excluded.

## What it demonstrates

- **FastAPI REST API and web server** with bearer-token authentication.
- **Windows/Linux endpoint telemetry** for host inventory, listening ports, installed software, and selected security events.
- **Evidence-based vulnerability workflow**: CVEs are recorded only after manual/scanner confirmation or version-aware OSV matching.
- **Threat-intelligence enrichment** using public NVD, CISA KEV, FIRST EPSS and OSV sources.
- **Explainable 0-100 cyber-risk scoring** and low-confidence MITRE ATT&CK candidate mapping for selected events.
- **Continuous defensive monitoring** with deduplication and SQLite persistence.
- **Potential topology hypotheses** from enrolled assets; these are not verified attack paths.
- **Live HTML/CSS/JavaScript dashboard** and generated PDF reports.
- **Automated tests** for authentication, ingestion, deduplication, reporting, OSV matching, scoring, and topology behavior.
- Optional AI-assisted defensive narrative analysis when an API key is supplied; numeric risk scoring remains deterministic.

## Repository structure

```text
ai-cyber-risk-exposure-platform/
├── src/cyberrisk/
│   ├── app.py            # FastAPI server, dashboard and reporting
│   ├── agent.py          # Endpoint agent
│   ├── collector.py      # Windows/Linux inventory and event collection
│   ├── continuous.py     # Scheduled OSV version-aware discovery
│   ├── intel.py          # NVD / KEV / EPSS enrichment
│   ├── engine.py         # Detection rules and deterministic risk scoring
│   ├── topology.py       # Potential connectivity hypotheses
│   └── ai_analysis.py    # Optional AI narrative analysis
├── tests/
├── docs/
├── .env.example
├── .gitignore
├── SECURITY.md
└── requirements.txt
```

## Quick start

Requires Python 3.10+.

```bash
python -m venv .venv
```

Windows PowerShell:

```powershell
.\.venv\Scripts\Activate.ps1
pip install -r requirements-dev.txt
$env:PYTHONPATH="src"
$env:CYBER_TOKEN="replace-with-a-long-random-secret"
python -m uvicorn cyberrisk.app:app --host 127.0.0.1 --port 8000
```

Linux/macOS:

```bash
source .venv/bin/activate
pip install -r requirements-dev.txt
export PYTHONPATH=src
export CYBER_TOKEN='replace-with-a-long-random-secret'
python -m uvicorn cyberrisk.app:app --host 127.0.0.1 --port 8000
```

Open `http://127.0.0.1:8000`. FastAPI documentation is available at `/docs`.

## Endpoint agent

With the same `CYBER_TOKEN` configured:

```bash
PYTHONPATH=src python -m cyberrisk.agent --server http://127.0.0.1:8000 --once
```

Use the agent only on systems you own or are explicitly authorized to monitor. Some Windows Security Event Log and Linux journal data requires elevated read permissions.

## Main API capabilities

| Endpoint | Purpose |
|---|---|
| `GET /health` | Service health |
| `POST /api/ingest` | Authenticated endpoint telemetry ingest |
| `POST /api/findings` | Record a verified CVE-to-asset finding |
| `POST /api/intel/{cve_id}/refresh` | Refresh public CVE intelligence |
| `GET /api/summary` | Assets, events, findings and risk summary |
| `GET /api/report.pdf` | Generate a defensive PDF report |
| `POST /api/analyze` | Deterministic/optional AI triage narrative |
| `POST /api/discover` | Trigger version-aware OSV discovery |
| `GET /api/topology` | Potential connectivity hypotheses |

## Tests

```bash
PYTHONPATH=src pytest -q
```

## Security and scope

This is a **research/portfolio prototype**, not a production SIEM/EDR. It does not perform exploitation, password attacks, unauthenticated network scanning, or lateral movement. Event-to-MITRE labels are candidates, not proof of compromise. Potential topology links are hypotheses, not verified routes or attack paths.

Do not expose the built-in HTTP service or bearer token to an untrusted network. Use HTTPS, proper secret management, restricted access, and credential rotation for remote deployments. Runtime telemetry can contain sensitive host information and should be protected and minimized.

## Public-repository sanitization

This edition intentionally excludes the original `legacy/` directory and sample SQLite database. The working archive contained legacy development material that is unnecessary for demonstrating the validated implementation and should not be published. No real API keys or deployment credentials are included.

## Project context

Developed as part of a cybersecurity internship/project focused on cyber-risk exposure, endpoint visibility, vulnerability intelligence, risk scoring, and defensive analysis. This public edition is presented as a technical portfolio artifact and does **not** imply endorsement by, ownership by, or affiliation of any organization beyond the author's documented experience.

## Responsible use

Use only for defensive research, learning, portfolio demonstration, and systems for which you have explicit authorization.
