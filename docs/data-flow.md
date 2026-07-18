# Data Flow — end to end

This page answers *exactly what is done with the data* from the raw CSV to the final report. The guiding
principle is **ADR-000**: the LLM never sees a raw log line — only deterministic aggregates.

## Lifecycle

```{mermaid}
flowchart LR
    A["1 · raw CSV"] --> B["2 · integrity<br/>SHA-256 + custody"]
    B --> C["3 · clean<br/>parse YYYY-DD-MM<br/>URI extraction · clean.parquet"]
    C --> D["4 · metrics<br/>Polars/DuckDB · aggregates/*.parquet"]
    C --> E["5 · detection<br/>unsupervised · clusters emerge"]
    D --> F["6 · evidence packs<br/>compact JSON"]
    E --> F
    G["intel APIs (cached)"] -.-> F
    F ==>|"ONLY LLM input"| H["7 · Solver–Critic agent"]
    H --> I["8 · reports (gated)"]
```

| Stage | Module | In | Out | Deterministic? |
|---|---|---|---|---|
| 1–2 Integrity | `forensics.integrity` | CSV | `manifest.sha256`, custody | ✅ |
| 3 Clean | `forensics.ingest` + `parse` | CSV (streaming) | `clean.parquet` (+ `ts, date, hour, invoice_id, site_id, authtoken`) | ✅ |
| 4 Metrics | `forensics.metrics` | `clean.parquet` | `aggregates/*.parquet` | ✅ |
| 5 Detection | `forensics.detectors` (registry → IdorDetector) | `clean.parquet` | discovered clusters + blast radius, per applicable detector | ✅ |
| 6 Enrichment | `forensics.enrich` | suspect IPs | `enrichment/{ip}.json` (cache) | ✅ (online source, cached) |
| 6 Packs | `forensics.pack` | aggregates + detection + enrich | `evidence_packs/*.json` | ✅ |
| 7 Agent | `agent.graph` | **only the packs** | `summary.json` | ❌ (LLM, but cites evidence) |
| 8 Reports | `reporting` | packs + `summary.json` | `reports/*.md` | hybrid (deterministic + AI narrative) |

## What exactly reaches the agent

The agent receives **only** the `evidence_packs/*.json` — never the CSV, never raw lines:

- **`case_summary.json`** — dataset (hash, rows, date range, invoices), blast radius, cluster summary.
- **`clusters.json`** — per discovered cluster: IPs, tokens, temporal window, pattern, blast radius.
- **`ip_profiles.json`** — per suspect IP: features (tool_ratio, rpm, active days, tokens, subnet) + enrichment.
- **`tokens.json`** — tokens by frequency, type (normal/test/compromised), risk.
- **`timeline_events.json`** — milestones (start/end, per-cluster first/last seen, volume peaks).

Every field carries a `source` key pointing to the deterministic artifact it came from — the agent
**cites**, it does not invent. Its tools (`get_top_ips`, `get_cluster_summary`, `get_ip_profile`,
`get_timeline`, and a read-only `query_aggregate_sql` over DuckDB) read those same artifacts.

Under the pluggable-detector architecture (ADR-013/016) packs are written per detector under
`evidence/evidence_packs/{detector}/`, with a `detectors_manifest.json` listing which detectors ran. The
legacy root layout is still written for backward compatibility, and the tools default to `detector="idor"`.

## Where the numbers come from (admissibility)

Because stages 1–6 are pure code over Polars/DuckDB, every figure in the final report can be re-derived
from the raw CSV. The known ground truth of the reference case (Cluster A ≈ 61,961 requests; Cluster B ≈
14,698; blast radius = 10,199 of 10,233 invoices) is reproduced **by discovery** — the detector is
unsupervised — and cross-checked by `detect.validate_against_known`, which never produces the answer.
