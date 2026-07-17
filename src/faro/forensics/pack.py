"""Evidence packs — compact JSON summaries for the agent (ADR-000).

Every JSON produced here contains **only aggregates** — no raw log
lines.  Each numeric field includes a ``source`` key tracing the value
back to its deterministic artefact so the agent (and a human reviewer)
can verify provenance.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

import polars as pl

from faro.forensics.detect import (
    COMPROMISED_TOKENS,
    blast_radius,
    ip_features,
    label_clusters,
)
from faro.forensics.integrity import sha256_file
from faro.forensics.metrics import (
    temporal_volume,
    top_authtokens,
    unique_invoices,
)

# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def build_evidence_packs(
    agg_dir: str | Path = "evidence/aggregates",
    enrich_dir: str | Path = "evidence/enrichment",
    out_dir: str | Path = "evidence/evidence_packs",
    *,
    clean_parquet: str | Path = "evidence/aggregates/clean.parquet",
    raw_csv: str | Path = "data/raw/three_months_2025.csv",
) -> list[Path]:
    """Generate all evidence-pack JSONs consumed by the agent.

    Args:
        agg_dir: Directory with pre-computed metric parquet files.
        enrich_dir: Directory with cached enrichment JSONs (``{ip}.json``).
        out_dir: Where to write the pack files.
        clean_parquet: Path to the cleaned dataset.
        raw_csv: Path to the original CSV (for integrity hash).

    Returns:
        Paths of the five generated JSON files.
    """
    agg_dir = Path(agg_dir)
    enrich_dir = Path(enrich_dir)
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    lf = pl.scan_parquet(clean_parquet)

    # Pre-compute shared data
    feats = ip_features(lf)
    labeled = label_clusters(feats)
    br = blast_radius(lf)
    total_inv = unique_invoices(lf)

    # Persist DERIVED indicators (no hard-coded IOCs) so the API / real-time
    # matching and the enrichment step reuse what detection discovered.
    from faro.forensics.detect import COMPROMISED_TOKENS, write_indicators
    write_indicators(COMPROMISED_TOKENS)
    suspect_ips = _suspect_ips(labeled)
    _write_json(
        agg_dir / "suspect_ips.json",
        {"suspect_ips": sorted(suspect_ips), "source": "detect.label_clusters (discovered)"},
    )

    packs: list[Path] = []

    # 1. Case summary
    packs.append(
        _write_json(
            out_dir / "case_summary.json",
            _build_case_summary(lf, feats, labeled, br, total_inv, raw_csv),
        )
    )

    # 2. IP profiles (suspect IPs only)
    suspect_ips = _suspect_ips(labeled)
    packs.append(
        _write_json(
            out_dir / "ip_profiles.json",
            _build_ip_profiles(feats, labeled, enrich_dir, suspect_ips),
        )
    )

    # 3. Clusters
    packs.append(
        _write_json(
            out_dir / "clusters.json",
            _build_clusters(lf, labeled, br),
        )
    )

    # 4. Tokens
    packs.append(
        _write_json(
            out_dir / "tokens.json",
            _build_tokens(lf),
        )
    )

    # 5. Timeline events
    packs.append(
        _write_json(
            out_dir / "timeline_events.json",
            _build_timeline(lf, labeled),
        )
    )

    return packs


# ---------------------------------------------------------------------------
# Pack builders
# ---------------------------------------------------------------------------

def _build_case_summary(
    lf: pl.LazyFrame,
    feats: pl.DataFrame,
    labeled: pl.DataFrame,
    br: dict,
    total_inv: int,
    raw_csv: str | Path,
) -> dict:
    """Build case_summary.json."""
    date_range = (
        lf.select([
            pl.col("date").min().alias("dmin"),
            pl.col("date").max().alias("dmax"),
        ])
        .collect(engine="auto")
    )
    dmin = date_range["dmin"][0]
    dmax = date_range["dmax"][0]
    span_days = (dmax - dmin).days + 1 if dmin is not None and dmax is not None else 0

    # Cluster count is DISCOVERED, not assumed — build these blocks dynamically
    # so a dataset with 0, 1, 2 or N clusters never KeyErrors.
    discovered = _discovered_clusters(labeled)
    combined = br.get("combined", 0)

    blast = {f"cluster_{c}": br.get(f"cluster_{c}", 0) for c in discovered}
    blast["combined"] = combined
    blast["pct_of_invoice_space"] = round(100 * combined / total_inv, 1) if total_inv else 0.0
    blast["source"] = "detect.blast_radius + aggregates/unique_invoices.json"

    clusters_summary: dict = {}
    for c in discovered:
        cf = feats.filter(pl.col("source_ip").is_in(_cluster_ips(labeled, c)))
        clusters_summary[c] = {
            "label": _cluster_label(labeled, c),
            "ip_count": int(cf.height),
            "total_requests": int(cf["total_req"].sum()) if cf.height else 0,
            "source": "detect.label_clusters",
        }

    return {
        "case": "IDOR investigation — /invoices/search billing endpoint",
        "dataset": {
            "file": str(raw_csv),
            "sha256": sha256_file(raw_csv) if Path(raw_csv).exists() else "unavailable",
            "total_rows": int(lf.select(pl.len()).collect(engine="auto").item()),
            "total_source_ips": len(feats),
            "total_unique_tokens": int(
                lf.select(pl.col("authtoken").n_unique())
                .collect(engine="auto")
                .item()
            ),
            "total_unique_invoices": total_inv,
            "date_range": {
                "min": str(dmin),
                "max": str(dmax),
                "span_days": span_days,
            },
            "source": "clean.parquet via faro.forensics.ingest",
        },
        "blast_radius": blast,
        "clusters_summary": clusters_summary,
        "n_clusters": len(discovered),
        "generated_at": datetime.now(timezone.utc).isoformat(),
    }


def _build_ip_profiles(
    feats: pl.DataFrame,
    labeled: pl.DataFrame,
    enrich_dir: Path,
    suspect_ips: list[str],
) -> dict:
    """Build ip_profiles.json."""
    profiles: list[dict] = []
    for ip in suspect_ips:
        row = feats.filter(pl.col("source_ip") == ip)
        lab = labeled.filter(pl.col("source_ip") == ip)
        if row.height == 0:
            continue
        r = row.row(0, named=True)
        cluster = lab["cluster"][0] if lab.height else None
        signals = lab["signals"][0] if lab.height else None

        enrichment = {}
        cache_path = enrich_dir / f"{ip}.json"
        if cache_path.exists():
            enrichment = json.loads(cache_path.read_text(encoding="utf-8"))
            enrichment.pop("ip", None)  # already the key

        profiles.append({
            "ip": ip,
            "cluster": cluster,
            "signals": signals,
            "features": {
                "total_req": r["total_req"],
                "tool_req": r["tool_req"],
                "tool_ratio": round(r["tool_req"] / r["total_req"], 3),
                "max_req_per_minute": r["max_req_per_minute"],
                "active_days": r["active_days"],
                "hour_span": r["hour_span"],
                "distinct_tokens": r["distinct_tokens"],
                "distinct_invoices": r["distinct_invoices"],
                "success_invoices": r["success_invoices"],
                "subnet_24": r["subnet_24"],
                "uses_test_token": r["uses_test_token"],
                "uses_compromised_token": r["uses_compromised_token"],
            },
            "enrichment": enrichment,
            "source": "detect.ip_features + evidence/enrichment/{ip}.json",
        })

    return {
        "ips": profiles,
        "count": len(profiles),
        "source": "detect.ip_features + detect.label_clusters + evidence/enrichment/",
    }


def _build_clusters(
    lf: pl.LazyFrame,
    labeled: pl.DataFrame,
    br: dict,
) -> dict:
    """Build clusters.json.

    Iterates over the DISCOVERED clusters (however many there are), so a
    single-actor dataset (1 cluster), a clean baseline (0) or a multi-campaign
    dataset (N) all serialise correctly. Labels and patterns are derived from
    each cluster's own features — no hard-coded A/B assumptions.
    """
    result: dict = {}
    for cluster_name in _discovered_clusters(labeled):
        ips = sorted(_cluster_ips(labeled, cluster_name))

        # Tokens used by this cluster
        cluster_tokens = (
            lf.filter(pl.col("source_ip").is_in(ips))
            .select(pl.col("authtoken").unique())
            .collect(engine="auto")
            .get_column("authtoken")
            .to_list()
        )

        # Temporal bounds
        ts_range = (
            lf.filter(pl.col("source_ip").is_in(ips))
            .select([
                pl.col("ts").min().alias("first"),
                pl.col("ts").max().alias("last"),
                pl.col("date").n_unique().alias("active_days"),
                pl.col("hour").n_unique().alias("hour_span"),
            ])
            .collect(engine="auto")
        )
        first = ts_range["first"][0]
        last = ts_range["last"][0]
        active_days = int(ts_range["active_days"][0])
        hour_span = int(ts_range["hour_span"][0])
        total_req = int(
            lf.filter(pl.col("source_ip").is_in(ips))
            .select(pl.len())
            .collect(engine="auto")
            .item()
        )

        result[f"cluster_{cluster_name}"] = {
            "label": _cluster_label(labeled, cluster_name),
            "ip_count": len(ips),
            "ips": ips,
            "total_requests": total_req,
            "tokens": sorted(cluster_tokens),
            "temporal": {
                "first_seen": str(first),
                "last_seen": str(last),
                "active_days": active_days,
                "hour_span": hour_span,
                "pattern": _pattern(active_days, hour_span, len(ips), total_req),
            },
            "blast_radius": br.get(f"cluster_{cluster_name}", 0),
            "source": "detect.label_clusters + detect.blast_radius",
        }
    return result


def _build_tokens(lf: pl.LazyFrame) -> dict:
    """Build tokens.json."""
    all_tokens = top_authtokens(lf, n=35)

    token_list: list[dict] = []
    for row in all_tokens.iter_rows(named=True):
        tok = row["authtoken"]
        req = row["requests"]
        if tok in COMPROMISED_TOKENS:
            ttype, risk = "compromised", "critical"
        elif (tok or "").startswith("TEST-ID"):
            ttype, risk = "test", "high"
        else:
            ttype, risk = "normal", "low"
        token_list.append({
            "token": tok,
            "requests": req,
            "type": ttype,
            "risk": risk,
        })

    return {
        "tokens": token_list,
        "total_unique": len(token_list),
        "compromised_count": sum(1 for t in token_list if t["type"] == "compromised"),
        "test_count": sum(1 for t in token_list if t["type"] == "test"),
        "compromised_tokens": sorted(COMPROMISED_TOKENS),
        "source": "aggregates/top_authtokens.parquet",
    }


def _build_timeline(
    lf: pl.LazyFrame,
    labeled: pl.DataFrame,
) -> dict:
    """Build timeline_events.json."""
    events: list[dict] = []

    # Global bounds
    global_ts = (
        lf.select([
            pl.col("ts").min().alias("first"),
            pl.col("ts").max().alias("last"),
        ])
        .collect(engine="auto")
    )
    events.append({
        "date": str(global_ts["first"][0]),
        "event": "dataset_start",
        "description": "First logged request in the dataset",
        "source": "clean.parquet",
    })

    # Per-cluster bounds (however many clusters were discovered)
    for cluster_name in _discovered_clusters(labeled):
        ips = sorted(_cluster_ips(labeled, cluster_name))
        cluster_ts = (
            lf.filter(pl.col("source_ip").is_in(ips))
            .select([
                pl.col("ts").min().alias("first"),
                pl.col("ts").max().alias("last"),
            ])
            .collect(engine="auto")
        )
        events.append({
            "date": str(cluster_ts["first"][0]),
            "event": f"cluster_{cluster_name}_first_seen",
            "description": (
                f"First request from Cluster {cluster_name} — {_cluster_label(labeled, cluster_name)}"
            ),
            "source": "detect.label_clusters",
        })
        events.append({
            "date": str(cluster_ts["last"][0]),
            "event": f"cluster_{cluster_name}_last_seen",
            "description": (
                f"Last request from Cluster {cluster_name}"
            ),
            "source": "detect.label_clusters",
        })

    # Peak volume days (top 3)
    tv = temporal_volume(lf, by="date")
    top_days = tv.sort("requests", descending=True).head(3)
    for row in top_days.iter_rows(named=True):
        events.append({
            "date": str(row["date"]),
            "event": "peak_volume_day",
            "description": f"Peak request day: {row['requests']:,} requests",
            "requests": row["requests"],
            "source": "aggregates/temporal_date.parquet",
        })

    events.append({
        "date": str(global_ts["last"][0]),
        "event": "dataset_end",
        "description": "Last logged request in the dataset (log window closes)",
        "source": "clean.parquet",
    })

    return {
        "events": sorted(events, key=lambda e: e["date"]),
        "total_events": len(events),
        "source": "clean.parquet + detect.label_clusters + aggregates/temporal_date.parquet",
    }


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------

def _discovered_clusters(labeled: pl.DataFrame) -> list[str]:
    """Sorted list of the cluster letters actually discovered (may be empty)."""
    return sorted(
        c for c in labeled.get_column("cluster").drop_nulls().unique().to_list()
    )


def _cluster_label(labeled: pl.DataFrame, cluster: str) -> str:
    """Human-readable label for a cluster, DERIVED from its own profile."""
    prof = labeled.filter(pl.col("cluster") == cluster).get_column("profile")
    if prof.len() and prof[0]:
        return str(prof[0])
    return "anomalous coordinated activity"


def _pattern(active_days: int, hour_span: int, ip_count: int, total_req: int) -> str:
    """Concise temporal profile derived from the cluster's own features."""
    cadence = "24/7 continuous" if hour_span >= 20 else (
        "business-hours skew" if hour_span <= 12 else "extended-hours"
    )
    per_ip = total_req // ip_count if ip_count else total_req
    return f"{cadence}, {active_days} active day(s), ~{per_ip:,} req/IP across {ip_count} IP(s)"


def _suspect_ips(labeled: pl.DataFrame) -> list[str]:
    """All IPs assigned to any discovered cluster, sorted."""
    ips = (
        labeled.filter(pl.col("cluster").is_not_null())
        .get_column("source_ip")
        .sort()
        .to_list()
    )
    return ips


def _cluster_ips(labeled: pl.DataFrame, cluster: str) -> set[str]:
    """Set of source_ip for a given cluster label."""
    return set(
        labeled.filter(pl.col("cluster") == cluster)
        .get_column("source_ip")
        .to_list()
    )


def _write_json(path: Path, data: dict) -> Path:
    """Write *data* as compact JSON to *path*."""
    path.write_text(
        json.dumps(data, indent=2, default=str, ensure_ascii=False),
        encoding="utf-8",
    )
    return path
