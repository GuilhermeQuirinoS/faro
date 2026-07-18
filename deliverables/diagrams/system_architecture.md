# FARO — System Architecture (tech-stack annotated)

> Canonical version with dependency rules and layer table: `docs/architecture.md` (Sphinx).
> This is the standalone reference diagram for the deliverables package.

```mermaid
graph TB
    subgraph INPUT["Input"]
        CSV["data/raw/*.csv<br/><i>web access logs</i>"]
    end

    subgraph CORE["faro.forensics — Deterministic Engine"]
        direction TB
        ING["<b>ingest.py</b><br/>Polars scan_csv · streaming"]
        PAR["<b>parse.py</b><br/>Polars expressions<br/>%Y-%d-%m fix"]
        INT["<b>integrity.py</b><br/>hashlib · SHA-256"]
        MET["<b>metrics.py</b><br/>Polars + DuckDB · 6 tables"]
        DET["<b>detectors/</b><br/>pluggable registry · IdorDetector<br/>+ _shared skeleton (UnionFind)"]
        ENR["<b>enrich.py</b><br/>httpx → 6 threat APIs<br/>JSON disk cache"]
        PCK["<b>pack.py</b><br/>5 evidence-pack JSONs"]
    end

    subgraph ORCH["Orchestration"]
        PIP["<b>pipeline.py</b><br/>clean→metrics→detect→enrich→packs"]
        WS["<b>workspace.py</b><br/>multi-case · SHA-256 keyed"]
    end

    subgraph AGENT["faro.agent — GenAI Investigation"]
        PB["<b>playbooks/*.md</b><br/>Markdown checklists<br/>OWASP · MITRE · NIST"]
        GRAPH["<b>graph.py</b><br/>LangGraph StateGraph<br/>4 nodes · conditional edges"]
        TOOLS["<b>tools.py</b><br/>8 read-only tools<br/>LangChain @tool"]
        LLMS["<b>llms.py</b><br/>Claude API · DeepSeek API<br/>httpx direct"]
        TRACE["<b>trace.py</b><br/>JSON audit trail"]
    end

    subgraph API["faro.api — REST Gateway"]
        MAIN["<b>main.py</b><br/>FastAPI · Uvicorn<br/>19 endpoints"]
        SCH["<b>schemas.py</b><br/>Pydantic v2 · 8 models"]
        SRV["<b>service.py</b><br/>thin glue layer"]
        CLT["<b>client.py</b><br/>httpx · sync+async"]
    end

    subgraph TUI["faro.tui — Terminal Cockpit"]
        APP["<b>app.py</b><br/>Textual App · 6 tabs"]
        SCR["<b>screens/*.py</b><br/>6 screens · pure API client"]
    end

    subgraph OUT["Outputs"]
        EVID["evidence/"]
        REPT["reports/*.md"]
    end

    CSV --> ING --> PAR --> MET & DET
    ENR --> PCK
    MET & DET --> PCK --> EVID
    PCK -->|"ADR-000: only packs"| TOOLS
    PB --> GRAPH
    TOOLS --> GRAPH
    LLMS --> GRAPH --> TRACE --> EVID
    PIP --> API
    EVID --> API
    GRAPH --> API
    API --> CLT --> TUI
    PIP --> REPT
    GRAPH --> REPT
```
