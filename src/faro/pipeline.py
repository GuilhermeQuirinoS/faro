"""Deterministic analysis pipeline — the single code structure that produces
every artifact the API, agent and reports consume.

This is the application's own analysis engine. The delivery **notebooks call
this same module** (so they document the analysis without being a runtime
dependency), and the API can run it on startup / on demand. Nothing outside
this module orchestrates the deterministic pipeline.

Steps: integrity → ingest+parse → clean.parquet → metrics → detection
(unsupervised) → enrichment (optional) → evidence packs.
"""

from __future__ import annotations

import threading
import time
from pathlib import Path
from typing import Any

import polars as pl
from dotenv import load_dotenv

from faro import workspace
from faro.forensics import detect, ingest, metrics, parse
from faro.forensics.detectors.registry import applicable_detectors, get_detector
from faro.forensics.enrich import CachedEnricher
from faro.forensics.pack import build_evidence_packs

DEFAULT_CSV = "data/raw/three_months_2025.csv"
AGG = Path("evidence/aggregates")
CLEAN = AGG / "clean.parquet"
PACKS = Path("evidence/evidence_packs")

# Module-level run status so the API can report progress (thread-safe enough
# for a single background run: writes are simple dict replacements).
_STATUS: dict[str, Any] = {"state": "idle", "step": "", "summary": None, "error": None}
_LOCK = threading.Lock()


def artifacts_exist() -> bool:
    """True if the core artifacts the app serves are already present."""
    return CLEAN.exists() and (PACKS / "case_summary.json").exists()


def csv_available(csv_path: str | Path = DEFAULT_CSV) -> bool:
    return Path(csv_path).exists()


def status() -> dict:
    """Current pipeline status (for GET /pipeline/status)."""
    with _LOCK:
        return dict(_STATUS)


def _set(**kw: Any) -> None:
    with _LOCK:
        _STATUS.update(kw)


def _render_reports_safe() -> None:
    """Regenerate reports for the active dataset. Never fatal to the pipeline."""
    try:
        from faro.reporting import render_reports
        render_reports()
    except Exception:
        pass


def _build_clean(csv_path: str | Path) -> None:
    lf = ingest.scan_raw(csv_path)
    ingest.validate_schema(lf)
    lf = parse.parse_timestamp(lf)
    lf = parse.add_time_parts(lf)
    lf = parse.extract_uri_fields(lf)
    lf = parse.normalize_referer(lf)
    lf = parse.flag_mojibake_ua(lf)
    AGG.mkdir(parents=True, exist_ok=True)
    lf.sink_parquet(CLEAN)


def adopt_current_if_needed(csv_path: str | Path = DEFAULT_CSV) -> str | None:
    """Register the shipped pre-computed run as a case (no re-run).

    Called on startup: if artifacts exist but nothing is registered yet, adopt
    the current ``evidence/`` as the case for *csv_path* so it appears in the
    registry and is reused instead of recomputed.
    """
    if not (artifacts_exist() and workspace.registry_is_empty() and csv_available(csv_path)):
        return None
    from faro.forensics.integrity import sha256_file
    sha = sha256_file(csv_path)
    cid = workspace.case_id_for(csv_path, sha)
    rows = 0
    try:
        rows = pl.scan_parquet(CLEAN).select(pl.len()).collect(engine="auto").item()
    except Exception:
        pass
    workspace.archive_active(cid)
    workspace.register(cid, name=Path(csv_path).stem, csv_path=str(csv_path), sha256=sha, rows=rows)
    workspace.set_active(cid)
    return cid


def run_pipeline(
    csv_path: str | Path | None = None,
    *,
    enrich: bool = True,
    force: bool = False,
    name: str | None = None,
) -> dict:
    """Run (or reuse) the deterministic pipeline for a dataset.

    Args:
        csv_path: Path to the raw CSV (default: the sample ``DEFAULT_CSV``).
        enrich: If True, query the (cached) enrichment APIs for the suspect IPs.
        force: If True, always reprocess even if the dataset was seen before.
        name: Optional human name for the case (default: the file stem).

    Behaviour:
        * If the dataset (by SHA-256) was already processed → **restore** its
          archived artifacts and activate it (no re-run).
        * On first use of the shipped sample with an empty registry → **adopt**
          the pre-computed ``evidence/`` (no re-run).
        * Otherwise → **run** the engine, then archive + register + activate.
    """
    load_dotenv()  # enrichment / LLM keys
    csv_path = str(csv_path or DEFAULT_CSV)
    name = name or Path(csv_path).stem

    if not csv_available(csv_path):
        _set(state="error", step="", error=f"CSV not found: {csv_path}")
        raise FileNotFoundError(f"CSV not found: {csv_path}")

    # Identify the dataset by content hash (also gives row count).
    _set(state="running", step="identify", error=None)
    rep = ingest.integrity_report(csv_path)
    sha, rows = rep["file_sha256"], rep["rows"]
    cid = workspace.case_id_for(csv_path, sha)

    # 1) Already processed → restore + activate (no re-run).
    if not force and workspace.is_processed(cid):
        # Archive the current active case before switching, so AI findings
        # and reports produced after the pipeline ran are not lost.
        current = workspace.active_case()
        if current and current != cid:
            try:
                workspace.archive_active(current)
            except Exception:
                pass
        workspace.restore(cid)
        workspace.set_active(cid)
        _render_reports_safe()  # reports reflect the now-active dataset
        _set(state="reused", step=f"reused case {cid}", summary={"case_id": cid, "reused": True})
        return {"case_id": cid, "reused": True, "rows": rows, "sha256": sha}

    # 2) Shipped sample, empty registry, artifacts present → adopt (no re-run).
    same_as_default = Path(csv_path).resolve() == Path(DEFAULT_CSV).resolve()
    if not force and same_as_default and workspace.registry_is_empty() and artifacts_exist():
        workspace.archive_active(cid)
        workspace.register(cid, name=name, csv_path=csv_path, sha256=sha, rows=rows)
        workspace.set_active(cid)
        _set(state="adopted", step=f"adopted case {cid}", summary={"case_id": cid, "adopted": True})
        return {"case_id": cid, "adopted": True, "rows": rows, "sha256": sha}

    # 3) Run the engine into the active evidence/ dirs.
    # A new dataset must start with a clean agent-run dir, otherwise the
    # previously-active case's AI findings bleed into this case's report. The
    # previous case keeps its own archived copy; the agent repopulates this when
    # it runs on this dataset.
    import shutil
    agent_runs = Path("evidence/agent_runs")
    shutil.rmtree(agent_runs, ignore_errors=True)
    agent_runs.mkdir(parents=True, exist_ok=True)

    t0 = time.perf_counter()
    timings: dict[str, float] = {}

    def step(name_: str, fn):
        _set(state="running", step=name_, error=None)
        s = time.perf_counter()
        out = fn()
        timings[name_] = round(time.perf_counter() - s, 2)
        return out

    step("clean", lambda: _build_clean(csv_path))

    clean = pl.scan_parquet(CLEAN)
    step("metrics", lambda: metrics.export_all(clean))

    # ---- Multi-detector detection step (ADR-016) ----
    schema = set(clean.collect_schema().names())
    detector_names = applicable_detectors(schema)

    if not detector_names:
        _set(state="error", step="detect", error="No applicable detector found for dataset schema")
        raise RuntimeError(f"No applicable detector found. Schema: {sorted(schema)}")

    import json as _json
    import shutil as _shutil

    all_labeled: dict[str, pl.DataFrame] = {}
    all_br: dict[str, dict] = {}
    all_suspects: list[str] = []

    for det_name in detector_names:
        det = get_detector(det_name)
        feats = det.features(clean)
        scored = det.score(feats)
        labeled_df = det.cluster(scored)
        all_labeled[det_name] = labeled_df
        d_br = det.blast_radius(clean, labeled_df)
        all_br[det_name] = d_br
        sus = sorted(labeled_df.filter(pl.col("cluster").is_not_null())["source_ip"].to_list())
        all_suspects.extend(sus)

    # For single-detector (the current reality), use the IDOR detector as primary.
    primary_det = detector_names[0]
    br = all_br[primary_det]
    labeled = all_labeled[primary_det]
    suspects = sorted(set(all_suspects))

    # Write detectors manifest
    manifest = {"detectors": detector_names, "primary": primary_det}
    (PACKS / "detectors_manifest.json").write_text(
        _json.dumps(manifest, indent=2), encoding="utf-8")

    # Enrichment MUST run before packs: build_evidence_packs reads the
    # enrichment cache (evidence/enrichment/{ip}.json) to populate ip_profiles.
    # Building packs first would emit empty enrichment on a cold cache.
    if enrich:
        step("enrich", lambda: CachedEnricher().enrich_many(
            suspects, out_csv="evidence/enrichment/enrichment_results.csv"))

    # Build evidence packs to root dir (legacy compatibility)
    root_packs = step("packs", lambda: build_evidence_packs(
        raw_csv=csv_path, clean_parquet=CLEAN, out_dir=str(PACKS)))

    # Copy packs to namespaced dir per detector (ADR-016) so tools can resolve
    for det_name in detector_names:
        ns_out = PACKS / det_name
        ns_out.mkdir(parents=True, exist_ok=True)
        for p in root_packs:
            _shutil.copy2(p, ns_out / p.name)

    _render_reports_safe()  # reports reflect this (now active) dataset

    # Validation (ground-truth check for IDOR detector)
    validation = detect.validate_against_known(labeled)

    # Archive this dataset's artifacts as a reusable case + activate it.
    workspace.archive_active(cid)
    workspace.register(cid, name=name, csv_path=csv_path, sha256=sha, rows=rows)
    workspace.set_active(cid)

    summary = {
        "case_id": cid,
        "rows": rows,
        "sha256": sha,
        "clusters": validation["n_clusters"],
        "suspects": suspects,
        "blast_radius": br,
        "tokens_match_ground_truth": validation["tokens_match"],
        "detectors": detector_names,
        "packs": [str(p) for p in root_packs],
        "timings_s": timings,
        "total_s": round(time.perf_counter() - t0, 2),
    }
    _set(state="done", step="complete", summary=summary, error=None)
    return summary


def run_pipeline_background(
    csv_path: str | Path | None = None, *, enrich: bool = False, force: bool = False
) -> None:
    """Kick off ``run_pipeline`` in a daemon thread (non-blocking, for startup)."""
    def _worker() -> None:
        try:
            run_pipeline(csv_path, enrich=enrich, force=force)
        except Exception as exc:  # noqa: BLE001 - surfaced via status()
            _set(state="error", error=f"{type(exc).__name__}: {exc}")

    threading.Thread(target=_worker, name="faro-pipeline", daemon=True).start()
