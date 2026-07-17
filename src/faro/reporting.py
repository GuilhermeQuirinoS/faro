"""Report generation — per-dataset, self-identifying, honest about the agent.

Generates ``reports/technical_report.md`` and ``reports/executive_summary.md``
FULLY from the ACTIVE dataset's evidence packs + agent run. Unlike the old
marker-injection approach (which left ML-case-specific prose in place), these
reports are regenerated for whichever dataset is active, so they never show
another dataset's numbers or an AI assessment that wasn't produced for THIS
dataset.

Key properties the user asked for:

* **Dataset identification** — a header block names the case, file, hash, rows,
  date range and cluster count.
* **Honest AI section** — if the Solver–Critic agent has not been run on this
  dataset, the AI sections say so plainly instead of showing stale findings.
* **N-cluster aware** — the number of clusters is discovered, never assumed.

Every number traces to a deterministic artefact (ADR-000).
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

PACKS = Path("evidence/evidence_packs")
AGENT_DIR = Path("evidence/agent_runs")
CLEAN = Path("evidence/aggregates/clean.parquet")
REPORTS = Path("reports")
SUCCESS_CODES = {"200", "201", "202", "304"}


# ---------------------------------------------------------------------------
# Loaders
# ---------------------------------------------------------------------------

def _load(path: Path) -> dict:
    try:
        return json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}
    except Exception:
        return {}


def _latest_agent_file(filename: str) -> Path | None:
    """Find an agent-run file — flat top-level first, then newest subdir.

    Mirrors ``faro.api.service._latest_agent_file`` so the report layer and the
    API agree on whether the agent ran (a subdir layout must not be missed).
    """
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
    return ", ".join("`" + t + "`" for t in shown if t) + f" _(+{rest} more tokens)_"


def _active_case_id() -> str:
    try:
        from faro import workspace
        return workspace.active_case() or "—"
    except Exception:
        return "—"


# ---------------------------------------------------------------------------
# Section renderers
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


def _findings_data(case: dict, clusters: dict, extras: dict) -> str:
    ds = case.get("dataset", {})
    dr = ds.get("date_range", {})
    br = case.get("blast_radius", {})
    total_inv = ds.get("total_unique_invoices", 0) or 0

    def pct(n: int) -> str:
        return f"{round(100 * n / total_inv, 1)}%" if total_inv else "—"

    L = ["### Dataset Overview\n", "| Metric | Value | Source |", "|---|---|---|"]
    L.append(f"| Total requests | {ds.get('total_rows', 0):,} | `integrity_report` |")
    L.append(f"| Unique source IPs | {ds.get('total_source_ips', 0):,} | `ip_features` |")
    L.append(f"| Unique authtokens | {ds.get('total_unique_tokens', 0)} | `top_authtokens` |")
    L.append(f"| Unique invoice IDs | {ds.get('total_unique_invoices', 0):,} | `unique_invoices` |")
    L.append(f"| Date range | {dr.get('min')} to {dr.get('max')} ({dr.get('span_days')} days) | `temporal_volume` |")
    if extras:
        L.append(f"| Successful status (2xx/304) | ~{extras['success_pct']}% | `status_by_ip` |")
        L.append(f"| Mojibake UAs | {extras['mojibake']:,} | `flag_mojibake_ua` |")
        L.append(f"| Empty referers | {extras['empty_ref']:,} | `normalize_referer` |")
    L.append("")

    cluster_keys = _cluster_keys(clusters)
    for key in cluster_keys:
        c = clusters.get(key, {})
        if not c:
            continue
        letter = key.split("_")[-1]
        t = c.get("temporal", {})
        ipc = c.get("ip_count", 0) or 1
        L += [f"### Cluster {letter} — {c.get('label', '')}\n", "| Field | Value |", "|---|---|"]
        L.append(f"| IPs | {', '.join(c.get('ips', []))} |")
        L.append(f"| Total requests | {c.get('total_requests', 0):,} |")
        L.append(f"| Requests per IP | ~{c.get('total_requests', 0) // ipc:,} |")
        L.append(f"| Tokens | {_fmt_tokens(c.get('tokens', []))} |")
        L.append(f"| Temporal | {t.get('pattern', '')} |")
        L.append(f"| Active days | {t.get('active_days', '')} |")
        L.append(f"| First / last seen | {t.get('first_seen', '')} → {t.get('last_seen', '')} |")
        L.append(f"| Success invoices | **{c.get('blast_radius', 0):,}** |")
        L.append("")

    if not cluster_keys:
        L += ["### Clusters\n",
              "_No attacker cluster was discovered in this dataset — unsupervised "
              "detection flagged no coordinated automated activity._\n"]

    comb = br.get("combined", 0)
    L += ["### Blast Radius\n", "| Cluster | Distinct Invoices Accessed | % of Total |", "|---|---|---|"]
    for key in cluster_keys:
        letter = key.split("_")[-1]
        L.append(f"| Cluster {letter} | {br.get(key, 0):,} | {pct(br.get(key, 0))} |")
    if not cluster_keys:
        L.append("| _(none discovered)_ | 0 | 0% |")
    L.append(f"| **Combined (union)** | **{comb:,}** | **{br.get('pct_of_invoice_space', 0)}%** |")
    L.append(f"| Invoices NOT accessed | {total_inv - comb:,} | {pct(total_inv - comb)} |")
    L.append("\nSource: `detect.blast_radius` + evidence packs (deterministic). "
             "The cluster count is discovered, not assumed.")
    return "\n".join(L)


def _timeline(case: dict, clusters: dict) -> str:
    dr = case.get("dataset", {}).get("date_range", {})

    def dpart(s: object) -> str:
        return str(s).split(" ")[0] if s else ""

    cluster_keys = _cluster_keys(clusters)
    L = ["```mermaid", "timeline",
         f"    title Exploitation Timeline ({dr.get('min')} to {dr.get('max')})"]
    for key in cluster_keys:
        c = clusters.get(key)
        if not c:
            continue
        letter = key.split("_")[-1]
        t = c.get("temporal", {})
        L.append(f"    section Cluster {letter}")
        L.append(f"        {dpart(t.get('first_seen'))} : First activity ({c.get('ip_count', 0)} IPs)")
        L.append(f"        {dpart(t.get('last_seen'))} : Last activity ({t.get('active_days', '')} active days)")
    L.append("    section Dataset")
    L.append(f"        {dr.get('min')} : Log window begins")
    L.append(f"        {dr.get('max')} : Log window ends ({dr.get('span_days')} days)")
    L.append("```")
    if not cluster_keys:
        L.append("\n_No cluster activity to plot — no attacker cluster discovered._")
    return "\n".join(L)


def _hypotheses(agent: dict) -> str:
    hyps = agent.get("hypotheses", [])
    if not hyps:
        return "_The AI agent has not been run on this dataset — no ranked hypotheses. Run the Agent tab._"
    import re
    L = ["| # | Hypothesis | Confidence | Evidence for | Evidence against |",
         "|---|---|---|---|---|"]
    for i, h in enumerate(hyps, 1):
        if not isinstance(h, dict):
            continue
        ef = h.get("evidence_for", "")
        ea = h.get("evidence_against", "")
        ef = "; ".join(ef) if isinstance(ef, list) else str(ef)
        ea = "; ".join(ea) if isinstance(ea, list) else str(ea)
        name = re.sub(r"^\s*H\d+\s*[–—:-]\s*", "", str(h.get("hypothesis", "?")))
        L.append(f"| H{i} | {name} | {h.get('confidence', '')} | {ef[:200] or '—'} | {ea[:140] or '—'} |")
    L.append("\n_Ranked by the FARO Solver–Critic agent over the deterministic evidence._")
    return "\n".join(L)


def _agent_narrative(agent: dict) -> str:
    if not _agent_ran(agent):
        return ("> ⚠ **The Solver–Critic agent has not been run on this dataset.**\n>\n"
                "> The AI investigative narrative, findings and assessment are produced by "
                "running the agent on the **Agent** tab (or `python -m faro.agent.run`). "
                "Until then, only the deterministic sections above are available for this dataset.")
    L: list[str] = []
    L.append(f"_Auto-generated from the FARO Solver–Critic agent run "
             f"({len(agent.get('findings', []))} findings, {agent.get('iterations', 0)} iterations)._\n")
    if agent.get("answer"):
        L.append(f"**Agent answer:** {agent['answer']}\n")
    if agent.get("methodology"):
        L.append("**Investigative methodology:**\n")
        L.append(agent["methodology"].strip() + "\n")
    if agent.get("analysis"):
        L.append("**Forensic analysis & interpretation:**\n")
        L.append(agent["analysis"].strip() + "\n")
    findings = agent.get("findings", [])
    if findings:
        L.append("**Findings (each traceable to a deterministic tool):**\n")
        for f in findings:
            stmt = f.get("statement", str(f)) if isinstance(f, dict) else str(f)
            src = f.get("source", "") if isinstance(f, dict) else ""
            L.append(f"- {stmt}" + (f"  \n  _source: `{src}`_" if src else ""))
        L.append("")
    if agent.get("gaps"):
        L.append("**Visibility gaps identified by the agent:**\n")
        for g in agent["gaps"]:
            L.append(f"- {g}")
        L.append("")
    if agent.get("next_steps"):
        L.append("**Recommended next investigative steps:**\n")
        for s in agent["next_steps"]:
            L.append(f"- {s}")
        L.append("")
    return "\n".join(L).strip()


_METHODOLOGY = """\
FARO applies a fixed, reproducible method to every dataset:

1. **Preservation & integrity** — the raw CSV is hashed (SHA-256) and the hash
   recorded before analysis; the timestamp field is parsed with the correct
   `%Y-%d-%m` layout to avoid the date trap.
2. **Deterministic aggregation** — Polars streaming + DuckDB compute every metric
   (top IPs, status distribution, tokens, unique invoices, temporal volume).
3. **Unsupervised detection** — suspicious tokens are *derived* (automation-UA
   dominated), IPs are anomaly-scored, and attacker clusters are discovered by
   connected components (shared /24 or shared suspicious token). **No attacker
   IP, token or cluster count is hard-coded** — the number of clusters emerges.
4. **AI investigation (optional)** — a Solver (Claude) / Critic (DeepSeek) agent
   reasons *only* over the deterministic evidence packs (ADR-000: the LLM never
   sees raw logs), producing ranked hypotheses and findings that each cite a
   deterministic source."""


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def render_reports(out_dir: str | Path = REPORTS) -> list[Path]:
    """Regenerate both reports for the ACTIVE dataset — **only after the agent ran**.

    A report is a deliverable that combines the deterministic evidence with the
    LLM investigative narrative. It must NOT be produced before the agent has run
    on this dataset. If the agent has not run, this clears any stale report (so
    the Reports tab never shows a premature or other-dataset report) and returns
    an empty list. Once the agent runs, call this again to produce the reports.
    """
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)

    case = _load(PACKS / "case_summary.json")
    clusters = _load(PACKS / "clusters.json")
    agent = _agent_output()

    if not _agent_ran(agent):
        # Do not generate a report before the LLM analysis exists.
        for fn in ("technical_report.md", "executive_summary.md"):
            p = out / fn
            if p.exists():
                p.unlink()
        return []

    extras = _dataset_extras()
    header = _header(case, agent)

    # ---- Technical report ------------------------------------------------
    tech = f"""# FARO — Technical Forensic Report

{header}

## 1. Ranked Hypotheses

{_hypotheses(agent)}

## 2. Timeline

{_timeline(case, clusters)}

## 3. Methodology

{_METHODOLOGY}

## 4. Findings (deterministic)

{_findings_data(case, clusters, extras)}

## 5. AI Investigation (Solver–Critic)

{_agent_narrative(agent)}

## 6. Provenance

All deterministic values above are produced by `faro.forensics` (ingest → parse →
metrics → detect → pack) and are reproducible from the raw CSV. Cluster labels are
assigned by `detect.label_clusters` (unsupervised); the AI narrative, when present,
is produced by the Solver–Critic agent reasoning over the evidence packs only.
"""

    # ---- Executive summary ----------------------------------------------
    ds = case.get("dataset", {})
    br = case.get("blast_radius", {})
    total_inv = ds.get("total_unique_invoices", 0) or 0
    n_clusters = len(case.get("clusters_summary", {}) or {})
    comb = br.get("combined", 0)

    if _agent_ran(agent) and agent.get("answer"):
        ai_block = f"**AI investigative assessment:** {agent['answer']}\n"
        if agent.get("analysis"):
            ai_block += "\n" + agent["analysis"].strip().split("\n\n", 1)[0]
    else:
        ai_block = ("> ⚠ **The AI agent has not been run on this dataset.** Run the **Agent** "
                    "tab to produce the narrative assessment. The deterministic findings below "
                    "stand on their own.")

    cluster_lines = []
    for key in _cluster_keys(clusters):
        c = clusters.get(key, {})
        letter = key.split("_")[-1]
        cluster_lines.append(
            f"- **Cluster {letter}** — {c.get('label', '')}: {c.get('ip_count', 0)} IP(s), "
            f"{c.get('total_requests', 0):,} requests, {c.get('blast_radius', 0):,} invoices accessed."
        )
    if not cluster_lines:
        cluster_lines.append("- **No attacker cluster discovered** — no evidence of coordinated "
                             "IDOR exploitation in this dataset.")

    pct = f"{br.get('pct_of_invoice_space', 0)}%"
    exec_md = f"""# FARO — Executive Summary

{header}

{ai_block}

**Deterministic findings (traceable to code):**

- **Clusters discovered:** {n_clusters}
- **Blast radius (invoices exposed):** {comb:,} of {total_inv:,} ({pct} of the invoice space)
{chr(10).join(cluster_lines)}

_This summary is generated for the active dataset. For the full investigative
narrative, run the AI agent on this dataset and regenerate._
"""

    tech_path = out / "technical_report.md"
    exec_path = out / "executive_summary.md"
    tech_path.write_text(tech, encoding="utf-8")
    exec_path.write_text(exec_md, encoding="utf-8")
    return [tech_path, exec_path]


if __name__ == "__main__":  # pragma: no cover
    for p in render_reports():
        print(f"wrote {p}")
