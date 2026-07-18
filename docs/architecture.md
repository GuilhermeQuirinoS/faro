# Architecture

FARO is layered **core → API gateway → frontend** with a transversal rule: **ADR-000 — the LLM never sees raw
logs, only deterministic aggregates.**

## Code structure (packages × technologies)

```{mermaid}
graph TB
    subgraph INPUT["📥 Input"]
        CSV["data/raw/*.csv<br/><i>web access logs</i>"]
    end

    subgraph CORE["🔬 faro.forensics — Deterministic Engine"]
        direction TB
        ING["<b>ingest.py</b><br/>Polars · scan_csv streaming<br/>utf8-lossy · ignore_errors"]
        PAR["<b>parse.py</b><br/>Polars expressions<br/>timestamp fix %Y-%d-%m"]
        INT["<b>integrity.py</b><br/>hashlib · SHA-256<br/>streaming chunks 1 MiB"]
        MET["<b>metrics.py</b><br/>Polars + DuckDB<br/>6 aggregate tables"]
        DET["<b>detectors/</b><br/>pluggable registry · IdorDetector<br/>Polars · UnionFind clustering"]
        ENR["<b>enrich.py</b><br/>httpx → 6 threat APIs<br/>JSON disk cache"]
        PCK["<b>pack.py</b><br/>5 evidence-pack JSONs<br/>source-traced fields"]
    end

    subgraph ORCH["⚙️ Orchestration"]
        PIP["<b>pipeline.py</b><br/>steps: clean → metrics → detect<br/>→ enrich → packs"]
        WS["<b>workspace.py</b><br/>multi-case: archive/restore<br/>SHA-256 content addressing"]
    end

    subgraph AGENT["🤖 faro.agent — GenAI Investigation"]
        direction TB
        PB["<b>playbooks/*.md</b><br/>Markdown checklists<br/>OWASP · MITRE · NIST"]
        GRAPH["<b>graph.py</b><br/>LangGraph StateGraph<br/>4 nodes · conditional edges"]
        TOOLS["<b>tools.py</b><br/>8 read-only tools<br/>LangChain @tool decorator"]
        LLMS["<b>llms.py</b><br/>Claude API · DeepSeek API<br/>httpx direct (no SDK)"]
        TRACE["<b>trace.py</b><br/>JSON audit trail<br/>chain of custody"]
    end

    subgraph API["🌐 faro.api — REST Gateway"]
        MAIN["<b>main.py</b><br/>FastAPI · Uvicorn<br/>19 endpoints · lifespan"]
        SCH["<b>schemas.py</b><br/>Pydantic v2<br/>8 models · validators"]
        SRV["<b>service.py</b><br/>thin glue<br/>Polars in-memory"]
        CLT["<b>client.py</b><br/>httpx · sync + async<br/>FaroClient class"]
    end

    subgraph TUI["🖥️ faro.tui — Terminal Cockpit"]
        APP["<b>app.py</b><br/>Textual App<br/>6-tab TabbedContent"]
        SCR["<b>screens/*.py</b><br/>6 screens · pure API client<br/>ADR-006 boundary"]
        TUIC["<b>api_client.py</b><br/>in-memory cache<br/>imports ONLY faro.api.client"]
    end

    subgraph OUT["📤 Outputs"]
        EVID["evidence/<br/>aggregates · packs<br/>enrichment · agent_runs<br/>cases/"]
        REPT["reports/<br/>technical_report.md<br/>executive_summary.md"]
        REG["registry.json"]
    end

    CSV --> ING
    ING --> PAR
    ING --> INT
    PAR --> MET & DET
    MET --> PCK
    DET --> PCK
    ENR --> PCK
    PCK --> EVID
    INT --> EVID

    PIP --> CORE
    PIP --> WS
    WS --> REG

    PCK -->|"ADR-000 boundary<br/>only evidence packs"| TOOLS
    PB --> GRAPH
    TOOLS --> GRAPH
    LLMS --> GRAPH
    GRAPH --> TRACE
    TRACE --> EVID

    PIP --> API
    EVID --> API
    GRAPH --> API
    REPT --> API

    API --> CLT
    CLT --> TUIC
    TUIC --> APP & SCR

    PIP --> REPT
    GRAPH --> REPT
```

## Layer dependency rules

| Layer | Can import | Must NOT import |
|---|---|---|
| `faro.forensics` | `polars`, `duckdb`, `httpx`, `hashlib` | `faro.agent`, `faro.api`, `faro.tui` |
| `faro.pipeline` | `faro.forensics`, `faro.workspace` | `faro.agent`, `faro.api`, `faro.tui` |
| `faro.workspace` | `pathlib`, `json`, `shutil` | any FARO module |
| `faro.agent` | `faro.forensics` (via tools), `langgraph`, `langchain` | `faro.api`, `faro.tui` |
| `faro.reporting` | `faro.workspace`, evidence packs | `faro.api`, `faro.tui` |
| `faro.api` | `faro.forensics`, `faro.agent`, `faro.pipeline`, `faro.workspace` | `faro.tui` |
| `faro.tui` | **only** `faro.api.client` (ADR-006) | `faro.forensics`, `faro.agent`, `faro.pipeline` |

## System data flow (end-to-end, technology-annotated)

```{mermaid}
flowchart LR
    A["<b>1. Ingest</b><br/>Polars scan_csv<br/>utf8-lossy streaming"] -->|"raw CSV"| B["<b>2. Integrity</b><br/>hashlib SHA-256<br/>manifest.sha256"]
    B --> C["<b>3. Parse + Clean</b><br/>Polars expressions<br/>%Y-%d-%mT%H:%M fix<br/>URI regex extraction"]
    C -->|"clean.parquet"| D["<b>4. Metrics</b><br/>Polars + DuckDB<br/>6 aggregates"]
    C -->|"clean.parquet"| E["<b>5. Detection</b><br/>Polars + UnionFind<br/>unsupervised clusters"]
    D --> F["<b>6. Evidence Packs</b><br/>5 JSON files<br/>source-traced fields"]
    E --> F
    G["<b>Enrichment</b><br/>httpx → 6 APIs<br/>JSON disk cache"] -.->|"suspect IPs"| F
    F ==>|"<b>ADR-000 boundary</b>"| H["<b>7. Solver-Critic Agent</b><br/>LangGraph + Claude + DeepSeek<br/>8 read-only tools"]
    H -->|"summary.json"| I["<b>8. Reports</b><br/>technical + executive<br/>gated on agent run"]
```

## Design principles

**ADR-000 — the LLM never processes raw logs.** The deterministic core writes compact JSON *evidence
packs*; the agent reasons only over those. Every number is reproducible from code → **admissible**.

**Service boundary (ADR-006).** Every frontend goes through the FastAPI gateway. The TUI imports **only**
`faro.api.client` — no `forensics`/`agent` imports. The same API could serve a web UI tomorrow.

**Unsupervised detection (ADR-009).** The detection layer hard-codes **no** attacker IP, token, or
cluster count. It derives suspicious tokens (tool-UA ratio), scores IPs for anomaly, and discovers clusters
by connected components (shared /24 **or** shared suspicious token). The **number of clusters emerges** from
the data (0, 1, N).

**Pluggable detectors (ADR-013 – ADR-018).** Each vulnerability class is a module in
`faro.forensics.detectors` implementing a `Detector` protocol (`features → score → cluster → blast_radius`)
over a shared skeleton (`_shared/`: automation signal, robust scoring, union-find). A registry selects the
applicable detectors for a dataset's schema; the pipeline runs each and writes packs under
`evidence/evidence_packs/{detector}/`. Today **IDOR** is the only implemented detector; the seams operate at
N=1 and are tested at N=2 with a fake detector. Adding an attack type = one `Detector` + one playbook `.md`,
with no change to the skeleton, agent, API, TUI or reports. `detect.py` remains as a backward-compat shim.

**Multi-case workspace (ADR-008).** Each dataset is identified by the SHA-256 of its content. Artifacts are
archived under `evidence/cases/{id}/`; the active case lives in the usual `evidence/` dirs via
archive/restore. Re-importing the same file is recognized and reused (no re-run).

**Gated reporting (ADR-010).** Reports are generated **only** when the agent has run on the active dataset;
otherwise stale reports are cleared. Hypotheses, methodology and analysis are LLM-formulated.

## Package layout

```
src/faro/
├── __init__.py        version 0.2.0 · banner
├── pipeline.py        analysis engine orchestrator (multi-case aware)
├── workspace.py       case registry · archive/restore by SHA-256
├── reporting.py       per-dataset report generation (gated on agent run)
├── qa_agents.py       6 QA agents → HTML report (137 checks)
├── forensics/         deterministic ETL core (Polars + DuckDB)
│   ├── ingest.py      CSV scanning (streaming, utf8-lossy)
│   ├── parse.py       timestamp fix · URI extraction · UA quality flag
│   ├── integrity.py   SHA-256 hashing · manifest generation/verification
│   ├── metrics.py     6 aggregate functions (top IPs, status, tokens, etc.)
│   ├── detect.py      backward-compat shim → delegates to detectors/idor.py
│   ├── detectors/     pluggable detectors (ADR-013): base · registry · idor · _shared/{automation,scoring,clustering}
│   ├── adapters/      log normalization (ADR-014): base · access_log → canonical schema
│   ├── enrich.py      6 threat-intel APIs with disk cache
│   └── pack.py        5 evidence-pack JSON builders
├── agent/             GenAI investigation (LangGraph)
│   ├── graph.py       Solver-Critic state machine (4 nodes)
│   ├── tools.py       8 read-only data-accessor tools
│   ├── llms.py        Claude + DeepSeek API wrappers (httpx)
│   ├── trace.py       audit trail (chain of custody for LLM reasoning)
│   ├── run.py         CLI entrypoint (--mock for testing)
│   ├── playbooks/     3 investigation checklists (idor, scraping, account_takeover)
│   └── prompts/       solver.md · critic.md (externalized, variable-substituted)
├── api/               REST gateway (FastAPI)
│   ├── main.py        19 endpoints · lifespan bootstrap · CORS
│   ├── schemas.py     Pydantic v2 models (8 classes)
│   ├── service.py     thin service layer (never duplicates core logic)
│   └── client.py      Python HTTP client (sync + async)
└── tui/               terminal cockpit (Textual)
    ├── app.py         6-tab application
    ├── api_client.py  caching HTTP wrapper (ADR-006 compliant)
    └── screens/       6 screen modules (datasets, case, metrics, enrichment, agent, reports)
```

See {doc}`data-flow` for the end-to-end data lifecycle, {doc}`agent` for the Solver-Critic state machine
and tools, and {doc}`decisions` for why each technology was chosen.
