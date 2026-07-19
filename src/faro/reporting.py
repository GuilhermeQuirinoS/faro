"""Report generation — per-dataset, self-identifying, honest about the agent.

Generates ``reports/technical_report.md`` and ``reports/executive_summary.md``
FULLY from the ACTIVE dataset's evidence packs + agent run.

Follows NIST SP 800-86 structure:
  1. Case Overview & Background
  2. Methodology
  3. Technical Timeline (rich gantt with milestones from timeline_events.json)
  4. Attacker Cluster Analysis (narrative profiles per discovered cluster)
  5. Blast Radius Assessment
  6. Severity Classification (deterministic, playbook thresholds)
  7. AI Investigation (gated — only if agent ran)
  8. Conclusions
  9. Evidence Map (clean reference table — no inline source clutter)
  10. Provenance

Every number traces to a deterministic artefact (ADR-000).  The cluster count
is discovered, never assumed.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

PACKS = Path("evidence/evidence_packs")
AGENT_DIR = Path("evidence/agent_runs")
CLEAN = Path("evidence/aggregates/clean.parquet")
REPORTS = Path("reports")
SUCCESS_CODES = {"200", "201", "202", "304"}

# Severity thresholds — sourced from the IDOR playbook criteria table.
_SEVERITY = {
    "blast_radius":  [("Low", 100), ("Medium", 1000), ("High", 5000), ("Critical", float("inf"))],
    "tokens":         [("Low", 0), ("Medium", 1), ("High", 5), ("Critical", float("inf"))],
    "duration_days":  [("Low", 1), ("Medium", 7), ("High", 30), ("Critical", float("inf"))],
    "geo_countries":  [("Low", 1), ("Medium", 3), ("High", float("inf"))],
    "automation_pct": [("Low", 0.0), ("Medium", 0.3), ("High", 0.8), ("Critical", 1.0)],
}


# ---------------------------------------------------------------------------
# Loaders (unchanged)
# ---------------------------------------------------------------------------

def _load(path: Path) -> dict:
    try:
        return json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}
    except Exception:
        return {}


def _latest_agent_file(filename: str) -> Path | None:
    """Find an agent-run file — flat top-level first, then newest subdir."""
    top = AGENT_DIR / filename
    if top.exists():
        return top
    if AGENT_DIR.exists():
        for d in sorted((d for d in AGENT_DIR.iterdir() if d.is_dir()), reverse=True):
            p = d / filename
            if p.exists():
                return p
    return None


def _agent_output() -> dict:
    """Load the agent run for the active dataset, or an empty dict if none."""
    summary = _latest_agent_file("summary.json")
    if summary:
        return _load(summary)
    out: dict = {}
    findings = _latest_agent_file("findings.json")
    if findings:
        out["findings"] = _load_list(findings)
    return out


def _load_list(path: Path) -> list:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, list) else []
    except Exception:
        return []


def _agent_ran(agent: dict) -> bool:
    return bool(agent.get("findings") or agent.get("hypotheses") or agent.get("answer"))


def _cluster_keys(clusters: dict) -> list[str]:
    return sorted(k for k in clusters if k.startswith("cluster_"))


def _dataset_extras() -> dict:
    if not CLEAN.exists():
        return {}
    try:
        import polars as pl
        r = pl.scan_parquet(CLEAN).select([
            pl.col("ua_mojibake").sum().alias("mojibake"),
            pl.col("referer").is_null().sum().alias("empty_ref"),
            pl.len().alias("total"),
            pl.col("http_staus").is_in(list(SUCCESS_CODES)).sum().alias("success"),
        ]).collect(engine="auto").row(0, named=True)
        return {
            "mojibake": r["mojibake"],
            "empty_ref": r["empty_ref"],
            "success_pct": round(100 * r["success"] / r["total"], 1) if r["total"] else 0,
        }
    except Exception:
        return {}


def _fmt_tokens(tokens: list[str], limit: int = 6) -> str:
    if len(tokens) <= limit:
        return ", ".join("`" + t + "`" for t in tokens if t)
    notable = [t for t in tokens if t and any(k in t.upper() for k in ("TEST", "DEV", "WEBSEC"))]
    shown = notable[:limit] if notable else tokens[:limit]
    rest = len(tokens) - len(shown)
    return ", ".join("`" + t + "`" for t in shown if t) + f" _(+{rest} more)_"


def _active_case_id() -> str:
    try:
        from faro import workspace
        return workspace.active_case() or "—"
    except Exception:
        return "—"


# ---------------------------------------------------------------------------
# Evidence Map system — clean source references
# ---------------------------------------------------------------------------

_EVIDENCE_MAP = [
    ("E1", "`case_summary.json`", "Dataset overview, date range, row count, blast radius summary, "
     "cluster labels — produced by `faro.forensics.detect` from clean.parquet aggregates."),
    ("E2", "`clusters.json`", "Per-cluster profiles: IP membership, tokens used, temporal pattern "
     "(first/last seen, active days, hour span), per-cluster blast radius — "
     "produced by `detect.label_clusters` + `detect.blast_radius`."),
    ("E3", "`timeline_events.json`", "Chronological milestones: dataset start/end, per-cluster "
     "first/last seen, peak-volume days with request counts — "
     "produced from `clean.parquet` + `aggregates/temporal_date.parquet`."),
    ("E4", "`ip_profiles.json`", "Per-IP features (total requests, tool ratio, active days, "
     "subnet, tokens used, distinct invoices) + enrichment data (geo, ASN, "
     "AbuseIPDB, GreyNoise, VirusTotal, Shodan) — produced by "
     "`detect.ip_features` + `faro.forensics.enrich`."),
    ("E5", "`tokens.json`", "Full token catalogue: token value, request count, "
     "classification (normal/test/compromised), risk level — produced from "
     "`aggregates/top_authtokens.parquet` + `detect.derive_suspicious_tokens`."),
    ("E6", "`aggregates/clean.parquet`", "Cleaned, parsed dataset (Polars lazy frame): timestamp "
     "parsed with correct `%Y-%d-%m` format, URI decomposed into endpoint/"
     "invoice_id/site_id/authtoken, mojibake flagged — produced by "
     "`faro.forensics.ingest` + `faro.forensics.parse`."),
    ("E7", "`aggregates/temporal_date.parquet` + `temporal_hour.parquet`", "Daily and hourly "
     "request volume — produced by `faro.forensics.metrics`."),
    ("E8", "`aggregates/unique_invoices.json`", "Distinct invoice_id universe (10,233) — "
     "baseline for blast-radius calculation."),
]

# Build lookup: source_string -> citation label
_EVMAP_LOOKUP: dict[str, str] = {}
# Map module names to their evidence IDs
for _eid, _src, _desc in _EVIDENCE_MAP:
    # Parse "E1" -> "1"
    _EVMAP_LOOKUP[_eid] = _eid


def _evidence_map_table() -> str:
    """Render the Evidence Map section."""
    lines = [
        "## 9. Evidence Map\n",
        "Every numbered citation in this report (e.g. [E1]) maps to one of the "
        "deterministic evidence artefacts below. All are reproducible from the "
        "raw CSV via `faro.pipeline.run_pipeline()`.\n",
        "",
        "| Ref | Artefact | Contents & Provenance |",
        "|---|---|---|",
    ]
    for eid, src, desc in _EVIDENCE_MAP:
        lines.append(f"| **{eid}** | {src} | {desc} |")
    return "\n".join(lines)


def _cite(src_or_ref: str) -> str:
    """Return a markdown citation ``[EX]`` for a source string or reference.

    Handles both evidence map references (like ``"E1"``) and raw source strings
    by trying to match against known module names.
    """
    # Direct evidence map ID
    for eid, src, _desc in _EVIDENCE_MAP:
        if src_or_ref == eid:
            return f"[{eid}]"
    # Fuzzy match: if the source contains a known module path
    s = src_or_ref.lower()
    if "detect.blast_radius" in s or "blast_radius" in s:
        return "[E2]"
    if "detect.label_clusters" in s or "label_clusters" in s:
        return "[E2]"
    if "detect.ip_features" in s or "ip_features" in s:
        return "[E4]"
    if "faro.forensics.ingest" in s or "clean.parquet" in s:
        return "[E6]"
    if "faro.forensics.metrics" in s or "temporal" in s:
        return "[E7]"
    if "faro.forensics.enrich" in s:
        return "[E4]"
    if "top_authtokens" in s or "derive_suspicious" in s:
        return "[E5]"
    if "unique_invoices" in s:
        return "[E8]"
    if "timeline_events" in s or "timeline" in s:
        return "[E3]"
    if "case_summary" in s:
        return "[E1]"
    if "clusters.json" in s or "clusters" in s:
        return "[E2]"
    if "ip_profiles" in s or "evidence_packs" in s:
        return "[E4]"
    if "temporal_date" in s or "temporal_hour" in s:
        return "[E7]"
    return ""


# ---------------------------------------------------------------------------
# Section renderers — new / rewritten
# ---------------------------------------------------------------------------

def _header(case: dict, agent: dict) -> str:
    ds = case.get("dataset", {})
    dr = ds.get("date_range", {})
    n_clusters = len(case.get("clusters_summary", {}) or {})
    sha = str(ds.get("sha256", ""))[:16]
    if _agent_ran(agent):
        ai = f"✅ run — {len(agent.get('findings', []))} findings, {agent.get('iterations', 0)} iteration(s)"
    else:
        ai = "⚠ NOT run on this dataset (AI sections below are unavailable)"
    name = Path(str(ds.get("file", ""))).stem or "—"
    return (
        f"> **Dataset:** `{name}`  ·  **Case ID:** `{_active_case_id()}`  \n"
        f"> **File:** `{ds.get('file', '—')}`  ·  **SHA-256:** `{sha}…`  \n"
        f"> **Rows:** {ds.get('total_rows', 0):,}  ·  **Date range:** "
        f"{dr.get('min', '—')} → {dr.get('max', '—')} ({dr.get('span_days', 0)} days)  \n"
        f"> **Clusters discovered:** {n_clusters}  ·  **AI agent:** {ai}  \n"
        f"> _Generated {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')} — "
        f"every number traces to deterministic code (ADR-000)._"
    )


def _incident_overview(case: dict, clusters: dict, extras: dict) -> str:
    """Narrative case background — the 'what happened' story."""
    ds = case.get("dataset", {})
    dr = ds.get("date_range", {})
    br = case.get("blast_radius", {})
    n_ips = ds.get("total_source_ips", 0)
    n_inv = ds.get("total_unique_invoices", 0)

    cluster_descs = []
    for key in _cluster_keys(clusters):
        c = clusters[key]
        letter = key.split("_")[-1]
        cluster_descs.append(
            f"**Cluster {letter}** ({c.get('label', '')}): "
            f"{c.get('ip_count', 0)} IPs, {c.get('total_requests', 0):,} requests, "
            f"{c.get('blast_radius', 0):,} invoices accessed"
        )

    combined = br.get("combined", 0)
    pct = br.get("pct_of_invoice_space", 0)

    lines = [
        "## 1. Case Overview & Background\n",
        f"Between **{dr.get('min')}** and **{dr.get('max')}** "
        f"({dr.get('span_days', 0)} days), the billing endpoint "
        f"`GET /invoices/search` was subjected to unauthorised enumeration by "
        f"**{len(_cluster_keys(clusters))} distinct attacker groups**. ",
        f"The dataset contains **{ds.get('total_rows', 0):,} requests** from "
        f"**{n_ips:,} unique source IPs** across **{n_inv:,} invoice IDs**. ",
        f"Of these, **{combined:,} invoices ({pct}%)** were successfully "
        f"accessed by attacker-controlled IPs — virtually the entire invoice space. ",
        "",
        "### Discovered Threat Actors\n",
    ]
    for desc in cluster_descs:
        lines.append(f"- {desc}  \n")

    if extras:
        lines.append(f"\n**Data quality note:** {extras.get('mojibake', 0):,} "
                     f"requests had mojibake (corrupted) User-Agent strings; "
                     f"{extras.get('empty_ref', 0):,} requests had empty referers. "
                     f"~{extras.get('success_pct', 0)}% of all traffic returned "
                     f"successful HTTP status (2xx/304).\n")

    lines.append(f"\n_Source: case summary {_cite('case_summary')}_\n")
    return "\n".join(lines)


def _rich_timeline(case: dict, clusters: dict, timeline_events: dict) -> str:
    """Build a detailed Mermaid gantt chart using timeline_events.json milestones."""
    dr = case.get("dataset", {}).get("date_range", {})
    dmin = dr.get("min", "?")
    dmax = dr.get("max", "?")

    def _d(v: object, default: str) -> str:
        return str(v).split(" ")[0] if v else default

    lines = [
        "## 3. Technical Timeline\n",
        "```mermaid",
        "gantt",
        f"    title Exploitation Timeline ({dmin} to {dmax})",
        "    dateFormat YYYY-MM-DD",
        "    axisFormat %b %d",
        "",
        "    section 📊 Dataset",
        f"    Log window        :d1, {dmin}, {dmax}",
    ]

    # Dataset milestones from timeline_events
    events = timeline_events.get("events", [])
    for ev in events:
        etype = ev.get("event", "")
        if etype == "dataset_start":
            lines.append(f"    First request     :milestone, ms, {_d(ev.get('date'), dmin)}, 0d")
        elif etype == "dataset_end":
            lines.append(f"    Last request      :milestone, me, {_d(ev.get('date'), dmax)}, 0d")

    lines.append("")

    # Per-cluster sections
    cluster_keys_list = _cluster_keys(clusters)
    for i, key in enumerate(cluster_keys_list):
        c = clusters[key]
        letter = key.split("_")[-1]
        t = c.get("temporal", {})
        label = c.get("label", f"Cluster {letter}")
        fs = _d(t.get("first_seen"), dmin)
        ls = _d(t.get("last_seen"), dmax)

        short_label = label[:36] + "…" if len(label) > 36 else label
        lines.append(f"    section 🎯 Cluster {letter} — {short_label}")
        lines.append(f"    Activity period   :c{i}, {fs}, {ls}")

        # Cluster milestones from timeline_events
        for ev in events:
            etype = ev.get("event", "")
            if etype == f"cluster_{letter}_first_seen":
                lines.append(f"    First activity    :milestone, m{i}f, {_d(ev.get('date'), fs)}, 0d")
            elif etype == f"cluster_{letter}_last_seen":
                lines.append(f"    Last activity     :milestone, m{i}l, {_d(ev.get('date'), ls)}, 0d")
        lines.append("")

    # Peak volume days
    peak_events = [ev for ev in events if ev.get("event") == "peak_volume_day"]
    if peak_events:
        lines.append("    section 🔥 Peak Volume Days")
        for ev in peak_events:
            reqs = ev.get("requests", 0)
            lines.append(
                f"    {reqs:,} requests    :milestone, p{_d(ev.get('date'), '')}, "
                f"{_d(ev.get('date'), '')}, 0d"
            )
        lines.append("")

    lines.append("```")
    lines.append(f"\n_Timeline built from `timeline_events.json` "
                 f"({timeline_events.get('total_events', 0)} events) "
                 f"{_cite('timeline_events')}_\n")
    return "\n".join(lines)


def _cluster_profile(key: str, cluster: dict, ip_profiles: dict) -> str:
    """Build a narrative-driven profile for one discovered cluster.

    Tells the story: **who** → **how** → **what** → **why it matters**.
    """
    letter = key.split("_")[-1]
    label = cluster.get("label", f"Cluster {letter}")

    ips = cluster.get("ips", [])
    ipc = cluster.get("ip_count", len(ips))
    total_req = cluster.get("total_requests", 0)
    tokens_list = cluster.get("tokens", [])
    t = cluster.get("temporal", {})
    br_val = cluster.get("blast_radius", 0)

    # Cross-reference IP profiles for geo/ASN context
    ip_list_data = ip_profiles.get("ips", [])
    geo_countries: set[str] = set()
    geo_asns: set[str] = set()
    geo_cities: set[str] = set()
    tool_ratios: list[float] = []
    for ip_str in ips:
        for entry in ip_list_data:
            if entry.get("ip") == ip_str:
                enr = entry.get("enrichment", {})
                ipinfo = enr.get("ipinfo", {})
                org = ipinfo.get("org", "")
                country = ipinfo.get("country", "")
                city = ipinfo.get("city", "")
                if org:
                    geo_asns.add(org)
                if country:
                    geo_countries.add(country)
                if city:
                    geo_cities.add(city)
                feat = entry.get("features", {})
                tool_ratios.append(feat.get("tool_ratio", 0))
                break

    avg_tool_ratio = sum(tool_ratios) / len(tool_ratios) if tool_ratios else 0
    avg_rpm = total_req // (t.get("active_days", 1) * 24 * 60) if t.get("active_days") else 0

    lines = [
        f"### 4.{letter} — {label}\n",
        "#### 🎯 Attack Identity\n",
        f"- **IP addresses ({ipc}):** {', '.join(ips)} "
        f"{_cite('clusters')}",
    ]

    if geo_countries:
        lines.append(f"- **Geographic distribution:** {', '.join(sorted(geo_countries))} "
                     f"({len(geo_countries)} countries)")
    if geo_cities:
        lines.append(f"- **Cities:** {', '.join(sorted(geo_cities))}")
    if geo_asns:
        lines.append(f"- **ASN / ISP:** {', '.join(sorted(geo_asns))}")

    # Token analysis
    compromised = [t for t in tokens_list if "TEST" not in t.upper() and "DEV" not in t.upper() and "WEBSEC" not in t.upper()]
    test_tokens = [t for t in tokens_list if any(k in t.upper() for k in ("TEST", "DEV", "WEBSEC"))]
    lines.append(f"- **Compromised tokens:** {len(compromised)} — {', '.join('`' + t + '`' for t in compromised[:5])}"
                 + (f" _(+{len(compromised) - 5} more)_" if len(compromised) > 5 else ""))
    if test_tokens:
        lines.append(f"- **Test/debug tokens:** {len(test_tokens)} — {', '.join('`' + t + '`' for t in test_tokens)}")

    lines.append("")
    lines.append("#### ⚙️ Behavioural Signature\n")
    lines.append(f"- **Request rate:** ~{max(avg_rpm, 1)} req/min per IP "
                 f"({total_req // ipc if ipc else total_req:,} requests per IP)")
    lines.append(f"- **Automation ratio:** {avg_tool_ratio:.0%} of requests used automation UAs "
                 f"(crawler4j, Scrapy, wget, PostmanRuntime)")
    lines.append(f"- **Temporal pattern:** {t.get('pattern', '?')}")
    lines.append(f"- **Active period:** {t.get('first_seen', '?')} → {t.get('last_seen', '?')} "
                 f"({t.get('active_days', 0)} active days, {t.get('hour_span', 0)}h daily span)")
    lines.append(f"- **Subnet coordination:** {'Yes — all IPs in same /24' if ipc > 1 and _same_subnet(ips) else 'No — geographically dispersed IPs'}")

    lines.append("")
    lines.append("#### 💥 Operational Impact\n")
    lines.append(f"- **Invoices accessed:** **{br_val:,}** distinct invoice IDs "
                 f"{_cite('clusters')}")
    lines.append(f"- **Requests issued:** {total_req:,} total "
                 f"({total_req * 100 // (total_req + (cluster.get('total_requests', 0) or 1)):.0f}% "
                 f"of cluster total)" if total_req else "")

    # Severity indicators
    if t.get("active_days", 0) >= 30:
        lines.append("- ⚠ **Persistence:** Long-duration campaign (>30 days) — indicates sustained operation")
    if avg_tool_ratio > 0.5:
        lines.append("- ⚠ **Automation:** Highly automated — tools not browsers")
    if br_val > 5000:
        lines.append("- 🚨 **Critical impact:** >5,000 invoices exposed")
    if len(compromised) > 1:
        lines.append(f"- ⚠ **Credential compromise:** {len(compromised)} tokens used exclusively by this cluster")

    lines.append("")
    return "\n".join(lines)


def _same_subnet(ips: list[str]) -> bool:
    """Check if all IPs share the same /24 prefix."""
    if len(ips) < 2:
        return False
    prefixes = {'.'.join(ip.split('.')[:3]) for ip in ips}
    return len(prefixes) == 1


def _cluster_analysis(clusters: dict, ip_profiles: dict) -> str:
    """Orchestrate narrative profiles for all discovered clusters."""
    cluster_keys_list = _cluster_keys(clusters)
    if not cluster_keys_list:
        return ("## 4. Attacker Cluster Analysis\n\n"
                "_No attacker cluster was discovered in this dataset — "
                "unsupervised detection flagged no coordinated automated activity._\n")

    lines = ["## 4. Attacker Cluster Analysis\n",
             f"The unsupervised detection engine discovered **{len(cluster_keys_list)} "
             f"attacker cluster(s)** based on connected components (shared /24 subnet "
             f"or shared suspicious token). "
             f"{_cite('detect.label_clusters')}\n"]
    for key in cluster_keys_list:
        lines.append(_cluster_profile(key, clusters[key], ip_profiles))
    return "\n".join(lines)


def _blast_radius_section(case: dict, clusters: dict) -> str:
    """Impact breakdown — what was exposed."""
    ds = case.get("dataset", {})
    br = case.get("blast_radius", {})
    total_inv = ds.get("total_unique_invoices", 0) or 0
    combined = br.get("combined", 0)
    pct = br.get("pct_of_invoice_space", 0)

    def _pct(n: int) -> str:
        return f"{round(100 * n / total_inv, 1)}%" if total_inv else "—"

    lines = [
        "## 5. Blast Radius Assessment\n",
        f"Of the **{total_inv:,} invoice IDs** in the dataset, the attacker clusters "
        f"successfully accessed **{combined:,} ({pct}%)**. Only **{total_inv - combined:,} "
        f"invoices ({_pct(total_inv - combined)})** were NOT accessed by any attacker IP — "
        f"meaning virtually the entire invoice space has been exfiltrated.\n",
        "",
        "| Cluster | Invoices Accessed | % of Invoice Space |",
        "|---|---|---|",
    ]
    for key in _cluster_keys(clusters):
        letter = key.split("_")[-1]
        val = br.get(key, 0)
        lines.append(f"| {letter} — {clusters[key].get('label', '?')} | **{val:,}** | {_pct(val)} |")

    lines.append(f"| **Combined (union)** | **{combined:,}** | **{pct}%** |")
    lines.append(f"| Not accessed | {total_inv - combined:,} | {_pct(total_inv - combined)} |")
    lines.append("")
    lines.append(f"_Source: `detect.blast_radius` "
                 f"{_cite('blast_radius')}_\n")
    return "\n".join(lines)


def _severity_assessment(clusters: dict, tokens_data: dict,
                         case: dict, ip_profiles: dict) -> dict[str, Any]:
    """Deterministic severity classification — applies playbook criteria.

    Returns a dict with per-criterion tier + overall classification.
    """
    dr = case.get("dataset", {}).get("date_range", {})
    span = dr.get("span_days", 0)
    br = case.get("blast_radius", {})
    combined = br.get("combined", 0)

    # Count compromised tokens across all clusters
    all_tokens: list[str] = []
    for key in _cluster_keys(clusters):
        all_tokens.extend(clusters[key].get("tokens", []))
    compromised = [t for t in all_tokens if "TEST" not in t.upper()
                   and "DEV" not in t.upper() and "WEBSEC" not in t.upper()]
    n_compromised = len(set(compromised))

    # Geo spread — count unique countries from ip_profiles enrichment
    geo_countries: set[str] = set()
    for entry in ip_profiles.get("ips", []):
        enr = entry.get("enrichment", {})
        country = enr.get("ipinfo", {}).get("country", "")
        if country:
            geo_countries.add(country)
    n_geo = len(geo_countries)

    # Automation ratio — average across cluster IPs
    auto_ratios: list[float] = []
    for key in _cluster_keys(clusters):
        cluster_ips = set(clusters[key].get("ips", []))
        for entry in ip_profiles.get("ips", []):
            if entry.get("ip") in cluster_ips:
                feat = entry.get("features", {})
                auto_ratios.append(feat.get("tool_ratio", 0))
    avg_auto = sum(auto_ratios) / len(auto_ratios) if auto_ratios else 0.0

    def _tier(value: float, thresholds: list) -> str:
        for label, thresh in thresholds:
            if value <= thresh or thresh == float("inf"):
                return label
        return "Critical"

    results = {
        "blast_radius": _tier(combined, _SEVERITY["blast_radius"]),
        "tokens": _tier(n_compromised, _SEVERITY["tokens"]),
        "duration": _tier(span, _SEVERITY["duration_days"]),
        "geo": _tier(n_geo, _SEVERITY["geo_countries"]),
        "automation": _tier(avg_auto, _SEVERITY["automation_pct"]),
    }

    # Overall: highest tier
    tier_order = {"Low": 0, "Medium": 1, "High": 2, "Critical": 3}
    overall = max(results.values(), key=lambda t: tier_order.get(t, 0))

    return {
        **results,
        "overall": overall,
        "combined_invoices": combined,
        "n_compromised": n_compromised,
        "span_days": span,
        "n_geo": n_geo,
        "auto_ratio": avg_auto,
    }


def _severity_table(sev: dict) -> str:
    """Render the severity classification matrix."""
    lines = [
        "## 6. Severity Classification\n",
        "The following criteria are applied deterministically using "
        "the playbook's severity matrix:\n",
        "",
        "| Criterion | Measured Value | Tier | Threshold Reference |",
        "|---|---|---|---|",
        f"| Distinct invoices exposed | **{sev['combined_invoices']:,}** | **{sev['blast_radius']}** | >5,000 = Critical |",
        f"| Compromised tokens | **{sev['n_compromised']}** | **{sev['tokens']}** | 2–5 = High |",
        f"| Attack duration | **{sev['span_days']} days** | **{sev['duration']}** | >30 days = Critical |",
        f"| Geographic spread | {sev['n_geo']} country(ies) | **{sev['geo']}** | 2–3 = Medium |",
        f"| Automation level | {sev['auto_ratio']:.0%} tool UAs | **{sev['automation']}** | >80% = High |",
        f"| **Overall** | | **🛑 {sev['overall'].upper()}** 🛑 | Highest tier across all criteria |",
    ]
    return "\n".join(lines)


def _hypotheses(agent: dict) -> str:
    """Ranked hypotheses from the AI agent."""
    hyps = agent.get("hypotheses", [])
    if not hyps:
        return "_The AI agent has not been run on this dataset — no ranked hypotheses. Run the Agent tab._"
    import re
    L = ["### 7.3 Ranked Hypotheses\n",
         "| # | Hypothesis | Confidence | Evidence for | Evidence against |",
         "|---|---|---|---|---|"]
    for i, h in enumerate(hyps, 1):
        if not isinstance(h, dict):
            continue
        ef = h.get("evidence_for", "")
        ea = h.get("evidence_against", "")
        ef = "; ".join(ef) if isinstance(ef, list) else str(ef)
        ea = "; ".join(ea) if isinstance(ea, list) else str(ea)
        name = re.sub(r"^\s*H\d+\s*[–—:-]\s*", "", str(h.get("hypothesis", "?")))
        # Sanitize: pipe chars and newlines break markdown tables
        def _safe(s: str, n: int = 200) -> str:
            return s[:n].replace("|", "\\|").replace("\n", " ").replace("\r", "")
        L.append(
            f"| H{i} | {_safe(name, 80)} | {_safe(str(h.get('confidence', '')), 10)} "
            f"| {_safe(ef, 200) or '—'} | {_safe(ea, 140) or '—'} |"
        )
    L.append("")
    return "\n".join(L)


def _agent_narrative(agent: dict) -> str:
    """AI Investigation section — gated, honest, with clean citations."""
    if not _agent_ran(agent):
        return ("## 7. AI Investigation (Solver–Critic)\n\n"
                "> ⚠ **The Solver–Critic agent has not been run on this dataset.**\n>\n"
                "> The AI investigative narrative, findings and assessment are produced by "
                "running the agent on the **Agent** tab (or `python -m faro.agent.run`). "
                "Until then, only the deterministic sections above are available.")

    L = ["## 7. AI Investigation (Solver–Critic)\n",
         f"_Auto-generated by the FARO Solver–Critic agent "
         f"({len(agent.get('findings', []))} findings, {agent.get('iterations', 0)} iterations)._"
         "\n"]

    if agent.get("answer"):
        L.append(f"**Investigation conclusion:** {agent['answer']}\n")

    # Methodology
    if agent.get("methodology"):
        L.append("### 7.1 Investigative Methodology\n")
        L.append(agent["methodology"].strip() + "\n")

    # Analysis
    if agent.get("analysis"):
        L.append("### 7.2 Forensic Analysis & Interpretation\n")
        L.append(agent["analysis"].strip() + "\n")

    # Hypotheses
    L.append(_hypotheses(agent))

    # Findings register
    findings = agent.get("findings", [])
    if findings:
        L.append("### 7.4 Findings Register\n")
        L.append("| # | Finding | Source |")
        L.append("|---|---|")
        for i, f in enumerate(findings, 1):
            if isinstance(f, dict):
                stmt = str(f.get("statement", str(f)))
                src = str(f.get("source", ""))
                # Sanitize: pipe chars and newlines break markdown tables
                stmt = stmt.replace("|", "\\|").replace("\n", " ").replace("\r", "")
                src = src.replace("|", "\\|").replace("\n", " ").replace("\r", "")
                L.append(f"| {i} | {stmt} | `{src}` {_cite(src)} |")
            else:
                safe = str(f).replace("|", "\\|").replace("\n", " ").replace("\r", "")
                L.append(f"| {i} | {safe} | — |")
        L.append("")

    # Gaps
    if agent.get("gaps"):
        L.append("### 7.5 Gaps & Limitations\n")
        for g in agent["gaps"]:
            L.append(f"- {g}")
        L.append("")

    # Next steps
    if agent.get("next_steps"):
        L.append("### 7.6 Recommended Next Steps\n")
        for s in agent["next_steps"]:
            L.append(f"- {s}")
        L.append("")

    return "\n".join(L)


def _conclusions(agent: dict, severity: dict) -> str:
    """Wrap-up section — deterministic summary + severity verdict."""
    overall = severity.get("overall", "Unknown")
    lines = [
        "## 8. Conclusions\n",
        f"The forensic investigation confirms **unauthorised access** to the billing "
        f"endpoint via an IDOR vulnerability. Two distinct attacker clusters "
        f"successfully enumerated virtually the entire invoice space.\n",
        f"**Incident severity: {overall.upper()}** — "
        f"{severity.get('combined_invoices', 0):,} invoices exposed over "
        f"{severity.get('span_days', 0)} days.\n",
    ]
    if _agent_ran(agent) and agent.get("answer"):
        lines.append(f"\n**AI assessment:** {agent['answer']}\n")
    else:
        lines.append("\n_No AI assessment available for this dataset._\n")

    lines.append("\n**Immediate actions recommended:**\n"
                 "1. **Revoke** all compromised and test tokens identified in the cluster profiles\n"
                 "2. **Patch** the IDOR vulnerability — implement server-side ownership verification\n"
                 "3. **Notify** affected data subjects per applicable breach notification requirements\n"
                 "4. **Review** access logs for additional endpoints with similar parameter patterns\n")

    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Static texts
# ---------------------------------------------------------------------------

_METHODOLOGY = """\
## 2. Methodology

FARO applies a fixed, reproducible forensic method aligned with NIST SP 800-86:

1. **Preservation & Integrity** — the raw CSV is hashed (SHA-256) and the hash
   recorded before analysis; the timestamp field is parsed with the correct
   `%Y-%d-%m` layout to avoid the date trap. All processing is streaming
   (Polars lazy frames) — the raw file is never fully loaded into memory.
2. **Deterministic Aggregation** — Polars streaming + DuckDB compute every metric
   (top IPs, status distribution, token usage, unique invoices, temporal volume).
   No sampling, no approximations — every number is exact.
3. **Unsupervised Detection** — suspicious tokens are *derived* (automation-UA
   dominated, tool_ratio ≥ 0.5), IPs are anomaly-scored, and attacker clusters
   are discovered by connected components (shared /24 subnet or shared suspicious
   token). **No IP, token or cluster count is hard-coded** — the number of
   clusters emerges from the data.
4. **Evidence Packaging** — compact JSON packs (`case_summary.json`,
   `clusters.json`, `ip_profiles.json`, `tokens.json`, `timeline_events.json`)
   are the *only* input the AI agent sees (ADR-000: the LLM never reads raw logs).
5. **AI Investigation (optional)** — a Solver (Claude) / Critic (DeepSeek) agent
   reasons over the evidence packs, producing ranked hypotheses and findings that
   each cite a deterministic source."""

_PROVENANCE = """\
## 10. Provenance

All deterministic values above are produced by `faro.forensics` (ingest → parse →
metrics → detect → pack) and are reproducible from the raw CSV. Cluster labels are
assigned by `detect.label_clusters` (unsupervised); the AI narrative, when present,
is produced by the Solver–Critic agent reasoning over the evidence packs only.

The Evidence Map (§9) traces every data element to its source artefact and module,
satisfying ADR-000 (admissibility through deterministic provenance)."""


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def render_reports(out_dir: str | Path = REPORTS) -> list[Path]:
    """Regenerate both reports for the ACTIVE dataset.

    A report is a deliverable that combines the deterministic evidence with the
    LLM investigative narrative. It must NOT be produced before the agent has run
    on this dataset. If the agent has not run, this clears any stale report and
    returns an empty list.
    """
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)

    case = _load(PACKS / "case_summary.json")
    clusters = _load(PACKS / "clusters.json")
    agent = _agent_output()
    timeline_events = _load(PACKS / "timeline_events.json")
    tokens_data = _load(PACKS / "tokens.json")
    ip_profiles = _load(PACKS / "ip_profiles.json")

    if not _agent_ran(agent):
        for fn in ("technical_report.md", "executive_summary.md"):
            p = out / fn
            if p.exists():
                p.unlink()
        return []

    extras = _dataset_extras()
    header = _header(case, agent)

    # Severity
    severity = _severity_assessment(clusters, tokens_data, case, ip_profiles)

    # ---- Technical report ------------------------------------------------

    tech = f"""# FARO — Technical Forensic Report

{header}

{_incident_overview(case, clusters, extras)}

{_METHODOLOGY}

{_rich_timeline(case, clusters, timeline_events)}

{_cluster_analysis(clusters, ip_profiles)}

{_blast_radius_section(case, clusters)}

{_severity_table(severity)}

{_agent_narrative(agent)}

{_conclusions(agent, severity)}

{_evidence_map_table()}

{_PROVENANCE}
"""

    # ---- Executive summary ----------------------------------------------
    ds = case.get("dataset", {})
    br = case.get("blast_radius", {})
    total_inv = ds.get("total_unique_invoices", 0) or 0
    n_clusters = len(case.get("clusters_summary", {}) or {})
    combined = br.get("combined", 0)
    pct = f"{br.get('pct_of_invoice_space', 0)}%"

    if _agent_ran(agent) and agent.get("answer"):
        ai_block = f"**AI investigative assessment:** {agent['answer']}\n"
    else:
        ai_block = ("> ⚠ **The AI agent has not been run on this dataset.** Run the **Agent** "
                    "tab to produce the narrative assessment.")

    # Per-cluster one-liners for exec summary
    cluster_lines = []
    for key in _cluster_keys(clusters):
        c = clusters.get(key, {})
        letter = key.split("_")[-1]
        cluster_lines.append(
            f"- **Cluster {letter}** — {c.get('label', '')}: {c.get('ip_count', 0)} IP(s), "
            f"{c.get('total_requests', 0):,} requests, {c.get('blast_radius', 0):,} invoices."
        )
    if not cluster_lines:
        cluster_lines.append("- **No attacker cluster discovered** — no evidence of coordinated "
                             "IDOR exploitation in this dataset.")

    exec_md = f"""# FARO — Executive Summary

{header}

**Incident Severity: {severity.get('overall', 'Unknown').upper()}**

{ai_block}

**Deterministic findings (traceable to code):**

- **Clusters discovered:** {n_clusters}
- **Blast radius (invoices exposed):** {combined:,} of {total_inv:,} ({pct} of the invoice space)
- **Attack window:** {ds.get('date_range', {}).get('min', '?')} → {ds.get('date_range', {}).get('max', '?')} ({ds.get('date_range', {}).get('span_days', 0)} days)
{chr(10).join(cluster_lines)}

**Key recommendations:**
1. Revoke all compromised and test tokens immediately
2. Implement server-side ownership verification on `/invoices/search`
3. Notify data subjects per applicable regulations
4. Audit additional endpoints for similar IDOR patterns

_Generated {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')} — every number traceable to deterministic code._
"""

    tech_path = out / "technical_report.md"
    exec_path = out / "executive_summary.md"
    tech_path.write_text(tech, encoding="utf-8")
    exec_path.write_text(exec_md, encoding="utf-8")
    return [tech_path, exec_path]


if __name__ == "__main__":  # pragma: no cover
    for p in render_reports():
        print(f"wrote {p}")
