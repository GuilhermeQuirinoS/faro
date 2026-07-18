"""Service layer — thin glue between API routes and faro.forensics core.

Never duplicates logic; only calls into the core and translates results
into API schema objects.
"""

from __future__ import annotations

import json
from pathlib import Path

import polars as pl

from faro.api.schemas import CaseSummary, LogRecord, MetricTable, Verdict
from faro.forensics.detect import (
    COMPROMISED_TOKENS,
    TOOL_UA_PATTERN,
    ip_features,
    label_clusters,
)
from faro.forensics.enrich import CachedEnricher
from faro.forensics.parse import TS_FORMAT, extract_uri_fields, normalize_referer

# ---------------------------------------------------------------------------
# Paths
# ---------------------------------------------------------------------------

PACKS_DIR = Path("evidence/evidence_packs")
AGG_DIR = Path("evidence/aggregates")
ENRICH_DIR = Path("evidence/enrichment")
AGENT_DIR = Path("evidence/agent_runs")

# ---------------------------------------------------------------------------
# Analysis
# ---------------------------------------------------------------------------

def analyze_records(
    records: list[LogRecord],
    *,
    enrich: bool = False,
) -> list[Verdict]:
    """Classify one or more log records.

    Builds an in-memory Polars DataFrame, runs the parse + detect
    pipeline, and returns a ``Verdict`` per record.
    """
    if not records:
        return []

    # Build raw DataFrame from records
    rows = []
    for r in records:
        rows.append({
            "timestamp": r.timestamp,
            "http_staus": str(r.http_staus),
            "http_host": r.http_host,
            "http_uri": r.http_uri,
            "http_method": r.http_method,
            "http_referer": r.http_referer or "",
            "http_user_agent": r.http_user_agent,
            "source_ip": r.source_ip,
        })
    df = pl.DataFrame(rows)

    # Parse — timestamp + URI fields
    df = df.lazy().pipe(_parse_ts).pipe(extract_uri_fields).pipe(normalize_referer)
    df = df.with_columns([
        pl.col("date").cast(pl.Date),
        pl.col("hour").cast(pl.Int8),
    ]).collect(engine="auto")

    # Feature extraction for these IPs
    feats = ip_features(df.lazy())
    labeled = label_clusters(feats)

    # Enrichment (optional, cached)
    enricher = CachedEnricher(cache_dir=ENRICH_DIR) if enrich else None

    verdicts: list[Verdict] = []
    for i, rec in enumerate(records):
        ip = rec.source_ip
        row = labeled.filter(pl.col("source_ip") == ip)
        signal_str: str = row["signals"][0] if row.height > 0 and row["signals"][0] else ""
        cluster_val: str | None = row["cluster"][0] if row.height > 0 else None

        classification, score, signals, action = _classify(
            rec=rec,
            cluster=cluster_val,
            signal_str=signal_str,
        )

        enrichment = None
        if enrich:
            enrichment = enricher.enrich(ip)
            enrichment.pop("ip", None)

        verdicts.append(Verdict(
            classification=classification,
            cluster=cluster_val,
            score=score,
            matched_signals=signals,
            enrichment=enrichment,
            recommended_action=action,
        ))

    return verdicts


def _parse_ts(lf: pl.LazyFrame) -> pl.LazyFrame:
    """Parse timestamp and add date/hour columns inline."""
    ts_expr = pl.col("timestamp").str.to_datetime(format=TS_FORMAT, strict=False)
    return lf.with_columns(
        ts_expr.alias("ts"),
        ts_expr.dt.date().alias("date"),
        ts_expr.dt.hour().cast(pl.Int8).alias("hour"),
    )


def _classify(
    rec: LogRecord,
    cluster: str | None,
    signal_str: str,
) -> tuple[str, float, list[str], str]:
    """Map cluster label + UA/token signals to classification."""
    ua = rec.http_user_agent

    signals: list[str] = []
    score = 0.0

    # Tool UA (broad heuristic — matches known AND unlisted automation)
    if TOOL_UA_PATTERN.search(ua or ""):
        signals.append(f"tool_ua:{ua}")
        score += 0.3

    # Compromised token
    for tok in COMPROMISED_TOKENS:
        if tok in rec.http_uri:
            signals.append(f"compromised_token:{tok}")
            score += 0.3
            break

    # Test token
    if "TEST-ID" in rec.http_uri:
        signals.append("test_token")
        score += 0.2

    # Membership in ANY discovered attacker cluster (the letter is an emergent
    # volume-ordering label — it carries no severity of its own).
    if cluster:
        signals.append(f"cluster:{cluster}")
        score += 0.2

    score = min(score, 1.0)

    # Severity is signal-driven, not letter-driven: strong automation/credential
    # signals → malicioso; belonging to a discovered cluster → at least suspeito.
    if score >= 0.5:
        classification = "malicioso"
        action = "block_ip_and_revoke_tokens"
    elif cluster is not None or score >= 0.3:
        classification = "suspeito"
        action = "investigate_and_audit_tokens"
    else:
        classification = "benigno"
        action = "monitor"

    return classification, score, signals, action


# ---------------------------------------------------------------------------
# Read-only accessors (for GET endpoints)
# ---------------------------------------------------------------------------

def case_summary() -> CaseSummary:
    """Return the case summary from evidence packs."""
    data = _read_pack("case_summary.json")
    return CaseSummary(**data)


def metric_table(name: str) -> MetricTable:
    """Read a metric parquet and return as a generic table."""
    pq_path = AGG_DIR / f"{name}.parquet"
    if not pq_path.exists():
        raise FileNotFoundError(f"Metric '{name}' not found at {pq_path}")

    df = pl.read_parquet(pq_path)
    columns = df.columns
    # Limit rows for API response
    rows = df.head(500).rows()
    return MetricTable(
        name=name,
        columns=columns,
        rows=[list(r) for r in rows],
        row_count=df.height,
    )


def list_packs() -> list[str]:
    """List available evidence pack names."""
    return sorted(p.stem for p in PACKS_DIR.glob("*.json"))


def available_datasets(raw_dir: str | Path = "data/raw") -> list[dict]:
    """List CSV datasets present on disk, cross-referenced with the registry.

    Unlike ``/datasets`` (which lists only *processed* cases), this surfaces
    every CSV the analyst could import — marking which are already processed and
    which is active — so the UI can show what is available, not just what ran.
    """
    from faro import workspace

    raw = Path(raw_dir)
    active = workspace.active_case()
    by_path: dict[str, dict] = {}
    for c in workspace.list_cases():
        p = c.get("csv_path", "")
        if p:
            by_path[Path(p).as_posix()] = c

    out: list[dict] = []
    if raw.exists():
        for f in sorted(raw.glob("*.csv")):
            key = f.as_posix()
            c = by_path.get(key)
            out.append({
                "path": key,
                "name": f.stem,
                "size_mb": round(f.stat().st_size / 1_000_000, 1),
                "processed": bool(c),
                "case_id": c.get("case_id") if c else None,
                "active": bool(c and c.get("case_id") == active),
            })
    return out


def suspects() -> list[str]:
    """Return the DISCOVERED suspect IPs (from detection), not a hard-coded list."""
    path = AGG_DIR / "suspect_ips.json"
    if path.exists():
        data = json.loads(path.read_text(encoding="utf-8"))
        return list(data.get("suspect_ips", []))
    # Fallback: derive from the ip_profiles evidence pack if present.
    prof = _read_pack("ip_profiles.json")
    profiles = prof.get("profiles") if isinstance(prof, dict) else None
    if isinstance(profiles, dict):
        return sorted(profiles.keys())
    return []


def ip_enrichment(ip: str) -> dict:
    """Read cached enrichment for an IP."""
    cache = ENRICH_DIR / f"{ip}.json"
    if not cache.exists():
        return {"ip": ip, "error": "not found"}
    return json.loads(cache.read_text(encoding="utf-8"))


def agent_findings(run: str | None = None) -> dict:
    """Return agent findings from the latest run."""
    path = _latest_agent_file("findings.json", run)
    if not path:
        return {"error": "no agent run found"}
    return json.loads(path.read_text(encoding="utf-8"))


def agent_summary(run: str | None = None) -> dict:
    """Return the FULL latest agent investigation output (persisted).

    Includes ``answer``, ``methodology``, ``analysis``, ``findings``,
    ``hypotheses``, ``gaps``, ``next_steps`` — so the UI can restore the full
    result when the user returns to the Agent tab, without re-running (no extra
    LLM cost). Returns ``{}`` when the agent has not run on the active dataset.
    """
    path = _latest_agent_file("summary.json", run)
    if not path:
        return {}
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return {}


def agent_timeline(run: str | None = None) -> str:
    """Return agent timeline Markdown from the latest run."""
    path = _latest_agent_file("timeline.md", run)
    if not path:
        return "# No timeline found"
    return path.read_text(encoding="utf-8")


def agent_run_investigate(question: str | None = None, playbook: str = "idor",
                         detector: str = "idor") -> dict:
    """Run the full investigation and return results.

    The playbook drives the investigation; ``question`` is an optional focus.
    *detector* selects which vulnerability detector to investigate.
    """
    from faro.agent.graph import run_investigation

    result = run_investigation(question=question, playbook=playbook)
    # The agent just produced findings for the active dataset → refresh reports
    # so the AI sections stop showing the "not run" placeholder. Never fatal.
    try:
        from faro.reporting import render_reports
        render_reports()
    except Exception:
        pass
    return {
        "findings": result.get("findings", []),
        "hypotheses": result.get("hypotheses", ""),
        "timeline": result.get("timeline", ""),
        "iterations": result.get("iterations", 0),
    }


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------

def _read_pack(name: str) -> dict:
    path = PACKS_DIR / name
    if path.exists():
        return json.loads(path.read_text(encoding="utf-8"))
    return {}


def _latest_agent_file(filename: str, run: str | None = None) -> Path | None:
    """Find the agent-run *filename* — flat layout first, then newest subdir.

    ``run_investigation`` writes outputs FLAT into ``evidence/agent_runs/`` (e.g.
    ``evidence/agent_runs/findings.json``), so the flat file must be checked
    first. Older/timestamped-subdir layouts are still supported as a fallback.
    """
    base = Path(run) if run else AGENT_DIR
    if not base.exists():
        return None
    if run:
        p = base / filename
        return p if p.exists() else None
    # Current layout: flat file at the top level.
    top = base / filename
    if top.exists():
        return top
    # Fallback: newest timestamped subdirectory.
    dirs = sorted([d for d in base.iterdir() if d.is_dir()], reverse=True)
    for d in dirs:
        p = d / filename
        if p.exists():
            return p
    return None
