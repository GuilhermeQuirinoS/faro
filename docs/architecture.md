# Architecture

FARO is layered **núcleo → API-gateway → UI** (one core, one service boundary, thin frontends). The
transversal rule is **ADR-000**: the LLM only ever sees deterministic aggregates, never raw logs.

## System diagram

```{mermaid}
flowchart TB
    CSV["data/raw/*.csv"]

    subgraph PIPE["faro.pipeline — analysis engine (multi-case via faro.workspace)"]
      subgraph CORE["NÚCLEO faro.forensics · Polars + DuckDB"]
          direction LR
          ING["ingest"]-->PAR["parse"]-->MET["metrics"] & DET["detect (unsupervised)"] & ENR["enrich"]
      end
    end

    subgraph EVID["EVIDENCE — ADR-000 boundary (the LLM sees ONLY this)"]
        direction LR
        CLEAN["clean.parquet"]; AGG["aggregates/*.parquet"]; ENRC["enrichment/*.json"]; PACKS["evidence_packs/*.json"]
    end

    subgraph AGENT["faro.agent — LangGraph Solver–Critic"]
        direction LR
        PB["playbook.md"]-->SOLV["Solver · Claude"]-->CRIT["Critic · DeepSeek"]-->OUTA["summary.json"]
    end

    REPT["faro.reporting (gated: only after the agent)"]
    API["faro.api — FastAPI gateway"]
    TUI["faro.tui — Textual (API client)"]

    CSV-->ING
    ENR-.->EXT["6 intel APIs (cached)"]
    MET-->AGG; DET-->AGG; PAR-->CLEAN; ENR-->ENRC
    AGG-->PACKS; ENRC-->PACKS
    PACKS==>|"only LLM input"|SOLV
    OUTA-->REPT
    PIPE-->API; EVID-->API; OUTA-->API; REPT-->API
    API<-->TUI
```

## Design principles

**ADR-000 — the LLM never processes raw logs.** The deterministic core writes compact JSON *evidence
packs*; the agent reasons only over those. Every number is reproducible from code → **admissible**.

**Service boundary (ADR-006).** Every UI goes through the FastAPI gateway. The TUI imports **only**
`faro.api.client` — no `forensics`/`agent` imports, no reading parquet directly. The same API could serve
a web UI tomorrow.

**Unsupervised detection (ADR-009).** `faro.forensics.detect` hard-codes **no** attacker IP, token, or
cluster count. It derives suspicious tokens (tool-UA ratio), scores IPs for anomaly, and discovers clusters
by connected components (shared /24 **or** shared suspicious token). The **number of clusters emerges** from
the data (0, 1, N). The known ground truth is used only to *validate* the discovery, never to produce it.

**Multi-case workspace (ADR-008).** Each dataset is identified by the SHA-256 of its content
(`faro.workspace`). Artifacts are archived under `evidence/cases/{id}/`; the active case lives in the usual
`evidence/` dirs via archive/restore, so every reader/writer stays unchanged. Re-importing the same file is
recognized and reused (no re-run).

**Gated reporting (ADR-010).** `faro.reporting.render_reports` writes the technical + executive reports
**only** when the agent has run on the active dataset; otherwise it clears any stale report. Hypotheses,
methodology and analysis are LLM-formulated, so a report without them would be misleading.

## Package layout

```
src/faro/
├── forensics/    ingest · parse · metrics · detect · enrich · pack · integrity   (Polars + DuckDB)
├── pipeline.py   the analysis engine that orchestrates the core (multi-case)
├── workspace.py  multi-case archive/restore/registry, keyed by content SHA-256
├── agent/        graph · tools · llms · trace · run · playbooks/ · prompts/       (LangGraph)
├── reporting.py  per-dataset report generation (gated on the agent run)
├── api/          main · schemas · service · client                               (FastAPI)
└── tui/          app · api_client · screens/                                      (Textual, API client)
```

See {doc}`data-flow` for the end-to-end lifecycle of the data, {doc}`agent` for the Solver–Critic process
and playbook provenance, and {doc}`decisions` for the full rationale of each technology choice.
