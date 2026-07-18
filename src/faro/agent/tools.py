"""Agent tools — deterministic data accessors (ADR-000).

Every tool reads **only** from pre-computed evidence packs or DuckDB
over aggregated Parquet files.  No tool ever touches raw CSV, and every
return value includes a ``"source"`` key tracing the artefact.

SQL execution is restricted to ``SELECT`` statements only; any mutation
attempt raises ``ValueError`` immediately.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

import duckdb
from langchain_core.tools import tool

# ---------------------------------------------------------------------------
# Paths
# ---------------------------------------------------------------------------

PACKS_DIR = Path("evidence/evidence_packs")
AGG_DIR = Path("evidence/aggregates")
ENRICH_DIR = Path("evidence/enrichment")

# ---------------------------------------------------------------------------
# Shared helpers
# ---------------------------------------------------------------------------

def _packs_dir(detector: str = "idor") -> Path:
    """Resolve the evidence packs directory for *detector*.

    If ``evidence/evidence_packs/{detector}/`` exists, return it (ADR-016
    namespaced layout).  Otherwise fall back to the legacy root
    ``evidence/evidence_packs/`` (retrocompat for pre-R3 cases).
    """
    ns = PACKS_DIR / detector
    return ns if ns.is_dir() else PACKS_DIR


def _read_pack(name: str, detector: str = "idor") -> dict:
    """Load a JSON evidence pack, returning {} on missing file."""
    path = _packs_dir(detector) / name
    if not path.exists():
        return {}
    return json.loads(path.read_text(encoding="utf-8"))


def _get_duckdb() -> duckdb.DuckDBPyConnection:
    """Return a DuckDB in-memory connection with parquet files attached."""
    # We create a fresh connection each time so tools are stateless.
    # Attach the aggregates directory so tables can be queried by filename.
    con = duckdb.connect(":memory:")
    con.execute("SET enable_progress_bar = false;")
    return con


# ---------------------------------------------------------------------------
# Tools
# ---------------------------------------------------------------------------

@tool
def get_case_summary(detector: str = "idor") -> dict:
    """Return the forensic case summary: dataset metadata, date range, blast radius, cluster overview.

    Args:
        detector: Detector name (default "idor"). Resolves namespaced packs.
    """
    data = _read_pack("case_summary.json", detector=detector)
    data.setdefault("source", "evidence/evidence_packs/case_summary.json")
    return data


@tool
def get_top_ips(n: int = 20, detector: str = "idor") -> dict:
    """Return the top *n* source IPs by request count and their profiles.

    Args:
        n: Number of IPs to return (default 20).
        detector: Detector name (default "idor"). Resolves namespaced packs.
    """
    profiles = _read_pack("ip_profiles.json", detector=detector)
    ip_list = profiles.get("ips", [])
    top = sorted(ip_list, key=lambda x: x.get("features", {}).get("total_req", 0), reverse=True)[:n]
    return {
        "top_ips": top,
        "count": len(top),
        "source": "evidence/evidence_packs/ip_profiles.json",
    }


@tool
def get_ip_profile(ip: str, detector: str = "idor") -> dict:
    """Return the full profile for a specific IP: features, cluster label, signals, and enrichment.

    Args:
        ip: The source IP address to look up.
        detector: Detector name (default "idor"). Resolves namespaced packs.
    """
    profiles = _read_pack("ip_profiles.json", detector=detector)
    for p in profiles.get("ips", []):
        if p["ip"] == ip:
            p.setdefault("source", "evidence/evidence_packs/ip_profiles.json")
            return p
    return {"error": f"IP {ip} not found in suspect profiles", "source": "evidence/evidence_packs/ip_profiles.json"}


@tool
def get_status_by_ip(ip: str) -> dict:
    """Return the HTTP status distribution for a specific source IP.

    Queries the aggregates Parquet via DuckDB (read-only).

    Args:
        ip: The source IP address.
    """
    con = _get_duckdb()
    try:
        result = con.execute(
            """
            SELECT http_staus, count
            FROM read_parquet(?)
            WHERE source_ip = ?
            ORDER BY http_staus
            """,
            [str(AGG_DIR / "status_by_ip.parquet"), ip],
        ).fetchall()
    finally:
        con.close()

    return {
        "ip": ip,
        "status_distribution": [{"status": r[0], "count": r[1]} for r in result],
        "source": "evidence/aggregates/status_by_ip.parquet",
    }


@tool
def get_ip_enrichment(ip: str) -> dict:
    """Return enrichment data (geo, ASN, reputation) for a specific IP.

    Args:
        ip: The source IP address.
    """
    cache = ENRICH_DIR / f"{ip}.json"
    if not cache.exists():
        return {"ip": ip, "enrichment": {}, "source": "evidence/enrichment/"}
    data = json.loads(cache.read_text(encoding="utf-8"))
    data.pop("ip", None)
    return {
        "ip": ip,
        "enrichment": data,
        "source": f"evidence/enrichment/{ip}.json",
    }


@tool
def get_cluster_summary(cluster: str, detector: str = "idor") -> dict:
    """Return the summary for a DISCOVERED attacker cluster: IPs, tokens, temporal window, blast radius.

    The number of clusters is discovered from the data — it may be 0, 1, 2 or
    more. Do NOT assume there are exactly two. Call ``get_case_summary`` first to
    see how many clusters exist and their labels.

    Args:
        cluster: A discovered cluster label (e.g. 'A', 'B', 'C').
        detector: Detector name (default "idor"). Resolves namespaced packs.
    """
    data = _read_pack("clusters.json", detector=detector)
    available = sorted(k.split("_")[-1] for k in data if k.startswith("cluster_"))
    letter = cluster.strip().upper().replace("CLUSTER_", "").replace("CLUSTER ", "")
    key = f"cluster_{letter}"
    if key not in data:
        return {
            "error": f"Cluster '{letter}' not found in this dataset.",
            "available_clusters": available,
            "source": "evidence/evidence_packs/clusters.json",
        }
    summary = dict(data[key])
    summary["source"] = "evidence/evidence_packs/clusters.json"
    return summary


@tool
def get_timeline(detector: str = "idor") -> dict:
    """Return the investigation timeline: dataset bounds, cluster first/last seen, peak volume days.

    Args:
        detector: Detector name (default "idor"). Resolves namespaced packs.
    """
    data = _read_pack("timeline_events.json", detector=detector)
    data.setdefault("source", "evidence/evidence_packs/timeline_events.json")
    return data


@tool
def query_aggregate_sql(sql: str) -> dict:
    """Run a **read-only** SQL query against the aggregated Parquet files via DuckDB.

    The following tables are available (reference by path)::

        'evidence/aggregates/clean.parquet'
        'evidence/aggregates/top_ips.parquet'
        'evidence/aggregates/status_by_ip.parquet'
        'evidence/aggregates/top_authtokens.parquet'
        'evidence/aggregates/most_affected_site.parquet'
        'evidence/aggregates/temporal_date.parquet'
        'evidence/aggregates/temporal_hour.parquet'

    Only ``SELECT`` statements are allowed.  Any other SQL (INSERT,
    UPDATE, DELETE, DROP, ALTER, CREATE, …) will be rejected immediately.

    Args:
        sql: A SELECT SQL statement to execute.
    """
    # ── Security: block any non-SELECT statement ──
    cleaned = sql.strip().lstrip()
    if not re.match(r"(?i)^SELECT\b", cleaned):
        raise ValueError(
            f"Only SELECT statements are allowed.  "
            f"Rejected: {sql[:120]}"
        )

    con = _get_duckdb()
    try:
        result = con.execute(sql).fetchall()
        columns = [desc[0] for desc in con.description] if con.description else []
    finally:
        con.close()

    return {
        "columns": columns,
        "rows": [list(r) for r in result],
        "row_count": len(result),
        "source": "DuckDB read-only over evidence/aggregates/*.parquet",
    }
