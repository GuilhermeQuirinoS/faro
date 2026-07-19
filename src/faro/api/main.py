"""FARO API — FastAPI gateway.

Start with::

    uvicorn faro.api.main:app --reload
"""

from __future__ import annotations

from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware

from faro.api.schemas import (
    AnalyzeRequest,
    AnalyzeResponse,
    CaseSummary,
    MetricTable,
)
from faro.api.service import (
    agent_findings,
    agent_run_investigate,
    agent_summary,
    agent_timeline,
    analyze_records,
    case_summary,
    ip_enrichment,
    list_packs,
    metric_table,
    suspects,
)

@asynccontextmanager
async def _lifespan(_app: FastAPI):
    """Make the app self-sufficient and multi-case aware.

    * If artifacts exist but nothing is registered yet, adopt the shipped
      pre-computed run as a reusable case (no re-run).
    * If artifacts are missing and the CSV is available, run the pipeline in
      the background. Never blocks startup or crashes if the CSV is absent.

    Set ``FARO_NO_BOOTSTRAP=1`` to disable (used by the test suite so TestClient
    startup never hashes the 1.18 GB CSV)."""
    import os

    if os.environ.get("FARO_NO_BOOTSTRAP") != "1":
        from faro import pipeline
        try:
            if pipeline.artifacts_exist():
                pipeline.adopt_current_if_needed()
            elif pipeline.csv_available():
                pipeline.run_pipeline_background(enrich=False)
        except Exception:
            pass
    yield


app = FastAPI(
    title="FARO API",
    description="Forensic Analysis & Reproducible Observatory — API Gateway",
    version="0.2.0",
    docs_url="/docs",
    lifespan=_lifespan,
)

# Allow TUI (localhost) and any dev tooling
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:*", "http://127.0.0.1:*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# ---------------------------------------------------------------------------
# Analysis endpoints
# ---------------------------------------------------------------------------

@app.post("/analyze", response_model=AnalyzeResponse)
async def analyze(body: AnalyzeRequest):
    """Classify one or more log records."""
    verdicts = analyze_records(body.records)
    return AnalyzeResponse(results=verdicts)


@app.post("/analyze/batch", response_model=AnalyzeResponse)
async def analyze_batch(body: AnalyzeRequest):
    """Classify a batch of log records (alias for /analyze)."""
    return await analyze(body)


# ---------------------------------------------------------------------------
# Read endpoints (backing for the TUI)
# ---------------------------------------------------------------------------

@app.get("/case/summary", response_model=CaseSummary)
async def get_case_summary():
    """Return the forensic case summary."""
    try:
        return case_summary()
    except Exception as exc:
        raise HTTPException(status_code=500, detail=str(exc))


@app.get("/metrics/{name}", response_model=MetricTable)
async def get_metrics(name: str):
    """Return a metric table by name (e.g. top_ips, status_by_ip)."""
    try:
        return metric_table(name)
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc))


@app.get("/packs")
async def get_packs():
    """List available evidence pack names."""
    return {"packs": list_packs()}


@app.get("/suspects")
async def get_suspects():
    """Return the discovered suspect IPs (from unsupervised detection)."""
    return {"suspects": suspects()}


@app.get("/enrichment/{ip}")
async def get_enrichment(ip: str):
    """Return cached enrichment data for an IP."""
    return ip_enrichment(ip)


@app.get("/agent/findings")
async def get_agent_findings():
    """Return the latest agent findings."""
    return agent_findings()


@app.get("/agent/summary")
async def get_agent_summary():
    """Return the FULL persisted agent investigation for the active dataset."""
    return agent_summary()


@app.get("/agent/timeline")
async def get_agent_timeline():
    """Return the latest agent timeline (Markdown)."""
    return {"timeline": agent_timeline()}


# ---------------------------------------------------------------------------
# Agent endpoint
# ---------------------------------------------------------------------------

@app.get("/detectors")
async def list_detectors_endpoint():
    """List available vulnerability detectors (from the registry)."""
    from faro.forensics.detectors.registry import list_detectors
    return {"detectors": list_detectors()}


@app.post("/investigate")
async def investigate(body: dict):
    """Run a new investigation with the Solver-Critic agent.

    The **playbook** drives the investigation; ``question`` is an optional focus.
    If omitted, the playbook's objective is used.  ``detector`` selects which
    vulnerability detector to investigate (default ``"idor"``).
    """
    question = body.get("question") or None
    playbook = body.get("playbook", "idor")
    detector = body.get("detector", "idor")
    try:
        result = agent_run_investigate(question=question, playbook=playbook, detector=detector)
        return result
    except Exception as exc:
        raise HTTPException(status_code=500, detail=str(exc))


# ---------------------------------------------------------------------------
# Pipeline (deterministic analysis engine — replaces notebook dependency)
# ---------------------------------------------------------------------------

@app.post("/pipeline/run")
async def pipeline_run(body: dict | None = None):
    """Process a dataset (or reuse it if already processed) in the background.

    Body: ``{"csv_path": "...", "force": false, "enrich": false}``. If
    ``csv_path`` is omitted, the default sample is used. A dataset already
    processed (by content hash) is restored instantly instead of recomputed
    (unless ``force``). Poll ``GET /pipeline/status``.
    """
    from faro import pipeline

    body = body or {}
    csv_path = body.get("csv_path")
    force = bool(body.get("force", False))
    enrich = bool(body.get("enrich", False))

    if not pipeline.csv_available(csv_path or pipeline.DEFAULT_CSV):
        raise HTTPException(status_code=409, detail=f"CSV not found: {csv_path or pipeline.DEFAULT_CSV}")
    if pipeline.status().get("state") == "running":
        return {"status": "already running", **pipeline.status()}
    pipeline.run_pipeline_background(csv_path, enrich=enrich, force=force)
    return {"status": "started", "csv_path": csv_path or pipeline.DEFAULT_CSV, "force": force, "enrich": enrich}


@app.get("/pipeline/status")
async def pipeline_status():
    """Return the deterministic pipeline's current state + active case."""
    from faro import pipeline, workspace

    return {
        "artifacts_exist": pipeline.artifacts_exist(),
        "active_case": workspace.active_case(),
        **pipeline.status(),
    }


@app.get("/datasets")
async def datasets():
    """List all processed datasets/cases (newest first)."""
    from faro import workspace

    return {"active": workspace.active_case(), "cases": workspace.list_cases()}


@app.get("/datasets/available")
async def datasets_available():
    """List every CSV on disk (data/raw) with processed/active status.

    This is what the UI should show to *pick* a dataset — it includes files not
    yet processed, unlike ``/datasets`` which lists only processed cases.
    """
    from faro import workspace
    from faro.api.service import available_datasets

    return {"active": workspace.active_case(), "datasets": available_datasets()}


@app.post("/datasets/activate")
async def activate_dataset(body: dict):
    """Switch the active case to an already-processed dataset (instant restore).

    Archives the CURRENT active case first so that AI findings, reports and
    any artifacts produced after the pipeline ran are preserved — switching
    back later restores them without re-running the agent.
    """
    from faro import workspace

    case_id = (body or {}).get("case_id")
    if not case_id:
        raise HTTPException(status_code=422, detail="case_id is required")
    if not workspace.is_processed(case_id):
        raise HTTPException(status_code=404, detail=f"Case '{case_id}' not found")

    # Archive the current active case BEFORE switching, so agent runs and
    # reports generated after the pipeline are persisted in the archive.
    current = workspace.active_case()
    if current and current != case_id:
        try:
            workspace.archive_active(current)
        except Exception:
            pass  # never block a switch on archive failure

    workspace.restore(case_id)
    workspace.set_active(case_id)
    # Regenerate reports so they reflect the newly activated dataset. Never fatal.
    try:
        from faro.reporting import render_reports
        render_reports()
    except Exception:
        pass
    return {"status": "activated", "active": case_id}


# ---------------------------------------------------------------------------
# Infrastructure
# ---------------------------------------------------------------------------

@app.get("/health")
async def health():
    """Health check."""
    return {"status": "ok"}


@app.get("/ruleset")
async def ruleset():
    """Return the current detection heuristics."""
    from faro.forensics import detect
    return {
        "version": "0.2.0",
        "method": "unsupervised discovery (derived indicators + anomaly + connected components)",
        "tool_user_agents": sorted(detect.TOOL_USER_AGENTS),
        "tool_ua_pattern": detect.TOOL_UA_PATTERN.pattern,
        "derived_compromised_tokens": sorted(detect.COMPROMISED_TOKENS),
        "success_codes": sorted(detect.SUCCESS_CODES),
        "thresholds": {
            "TOKEN_TOOL_RATIO_MIN": detect.TOKEN_TOOL_RATIO_MIN,
            "TOKEN_MIN_REQUESTS": detect.TOKEN_MIN_REQUESTS,
            "AUTOMATION_FLOOR": detect.AUTOMATION_FLOOR,
            "ANOMALY_SCORE_THRESHOLD": detect.ANOMALY_SCORE_THRESHOLD,
            "SUBNET_ACTIVE_MIN_REQ": detect.SUBNET_ACTIVE_MIN_REQ,
        },
    }
