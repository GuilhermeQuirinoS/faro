"""Forensic aggregates — deterministic metrics over the cleaned dataset.

All functions operate over a ``pl.LazyFrame`` (typically loaded from
``evidence/aggregates/clean.parquet``), filter to the billing endpoint,
and return ``pl.DataFrame`` via streaming collect.  Every number is
traceable to code — no LLM involvement (ADR-000).
"""

from __future__ import annotations

import json
from pathlib import Path

import polars as pl

ENDPOINT = "/invoices/search"


def _filter(lf: pl.LazyFrame) -> pl.LazyFrame:
    """Keep only rows for the billing endpoint."""
    return lf.filter(pl.col("endpoint") == ENDPOINT)


# ---------------------------------------------------------------------------
# Per-metric functions
# ---------------------------------------------------------------------------

def top_ips(lf: pl.LazyFrame, n: int = 20) -> pl.DataFrame:
    """Top *n* source IPs by request count.

    Returns:
        DataFrame with columns ``source_ip``, ``requests`` (descending).
    """
    return (
        _filter(lf)
        .group_by("source_ip")
        .agg(pl.len().alias("requests"))
        .sort("requests", descending=True)
        .head(n)
        .collect(engine="streaming")
    )


def status_by_ip(lf: pl.LazyFrame) -> pl.DataFrame:
    """Count of each HTTP status code per source IP.

    Returns:
        Long-format DataFrame: ``source_ip``, ``http_staus``, ``count``.
    """
    return (
        _filter(lf)
        .group_by("source_ip", "http_staus")
        .agg(pl.len().alias("count"))
        .sort(["source_ip", "http_staus"])
        .collect(engine="streaming")
    )


def top_authtokens(lf: pl.LazyFrame, n: int = 10) -> pl.DataFrame:
    """Top *n* authtokens by usage frequency.

    Returns:
        DataFrame with columns ``authtoken``, ``requests`` (descending).
    """
    return (
        _filter(lf)
        .group_by("authtoken")
        .agg(pl.len().alias("requests"))
        .sort("requests", descending=True)
        .head(n)
        .collect(engine="streaming")
    )


def unique_invoices(lf: pl.LazyFrame) -> int:
    """Number of distinct ``invoice_id`` values queried.

    This is the **blast-radius** metric for the IDOR case — how many
    invoices the attacker(s) successfully enumerated.
    """
    return (
        _filter(lf)
        .select(pl.col("invoice_id").n_unique())
        .collect(engine="streaming")
        .item()
    )


def most_affected_site(lf: pl.LazyFrame) -> pl.DataFrame:
    """Request count per ``site_id``, ordered most → least.

    Returns:
        DataFrame with columns ``site_id``, ``requests``.
    """
    return (
        _filter(lf)
        .group_by("site_id")
        .agg(pl.len().alias("requests"))
        .sort("requests", descending=True)
        .collect(engine="streaming")
    )


def temporal_volume(lf: pl.LazyFrame, by: str = "date") -> pl.DataFrame:
    """Request volume over time.

    Args:
        lf: LazyFrame with a ``date`` and/or ``hour`` column.
        by: Aggregation level — ``"date"`` (daily) or ``"hour"`` (hourly).

    Returns:
        DataFrame with columns ``{by}``, ``requests``, sorted ascending.
    """
    if by not in ("date", "hour"):
        raise ValueError(f"`by` must be 'date' or 'hour', got {by!r}")

    return (
        _filter(lf)
        .group_by(by)
        .agg(pl.len().alias("requests"))
        .sort(by)
        .collect(engine="streaming")
    )


# ---------------------------------------------------------------------------
# Batch export
# ---------------------------------------------------------------------------

def export_all(
    lf: pl.LazyFrame, out_dir: str | Path = "evidence/aggregates"
) -> dict[str, Path]:
    """Run every metric and persist each as Parquet + CSV.

    Args:
        lf: LazyFrame over the cleaned dataset.
        out_dir: Destination directory (created if missing).

    Returns:
        Dict mapping metric name → Parquet path.
    """
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    # Each function collects internally — materialised DataFrames.
    tables: dict[str, pl.DataFrame] = {
        "top_ips": top_ips(lf),
        "status_by_ip": status_by_ip(lf),
        "top_authtokens": top_authtokens(lf),
        "most_affected_site": most_affected_site(lf),
        "temporal_date": temporal_volume(lf, by="date"),
        "temporal_hour": temporal_volume(lf, by="hour"),
    }

    result: dict[str, Path] = {}
    for name, df in tables.items():
        pq = out_dir / f"{name}.parquet"
        csv = out_dir / f"{name}.csv"
        df.write_parquet(pq)
        df.write_csv(csv)
        result[name] = pq

    # Scalar metric — save as tiny JSON for convenience.
    inv = unique_invoices(lf)
    inv_path = out_dir / "unique_invoices.json"
    inv_path.write_text(json.dumps({"unique_invoices": inv}), encoding="utf-8")
    result["unique_invoices"] = inv_path

    return result
