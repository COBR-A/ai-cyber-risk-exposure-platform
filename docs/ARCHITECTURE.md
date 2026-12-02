# Architecture

1. `agent.py` collects read-only endpoint inventory and selected security events.
2. `app.py` authenticates and persists telemetry in a local runtime SQLite database.
3. `engine.py` maps selected observations to low-confidence defensive candidates and computes deterministic risk scores.
4. Verified CVE findings can be enriched by `intel.py`; `continuous.py` can perform version-aware OSV matching for PyPI packages.
5. `topology.py` produces explicitly unverified connectivity hypotheses from enrolled asset metadata.
6. The FastAPI service exposes a live dashboard, JSON APIs, and PDF reporting.

Trust boundaries: endpoint -> authenticated API -> local persistence -> optional public intelligence APIs. Runtime telemetry and credentials are sensitive and intentionally excluded from version control.
