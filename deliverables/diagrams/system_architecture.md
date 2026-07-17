# FARO System Architecture

```mermaid
graph TD
    subgraph "Evidence Layer"
        CSV[three_months_2025.csv<br/>1.18 GB / 4.48M rows]
        SHA[evidence/manifest.sha256]
        COC[evidence/chain_of_custody.md]
    end

    subgraph "Core (faro.forensics)"
        INGEST[ingest.py<br/>scan_raw / validate_schema]
        PARSE[parse.py<br/>timestamp / URI / UA flags]
        METRICS[metrics.py<br/>top_ips / status / tokens / temporal]
        DETECT[detect.py<br/>ip_features / label_clusters / blast_radius]
        ENRICH[enrich.py<br/>ipinfo / AbuseIPDB / GreyNoise / VT / Shodan]
        INTEGRITY[integrity.py<br/>sha256_file / verify_manifest]
        PACK[pack.py<br/>build_evidence_packs]
    end

    subgraph "Agent (faro.agent)"
        PLAYBOOKS[playbooks/<br/>idor.md / account_takeover.md / scraping.md]
        TOOLS[tools.py<br/>8 @tool functions]
        LLMS[llms.py<br/>Claude Solver + DeepSeek Critic]
        GRAPH[graph.py<br/>LangGraph StateGraph<br/>Triage → Solver → Critic → Compose]
        TRACE[trace.py<br/>Tracer audit trail]
    end

    subgraph "API (faro.api)"
        API[FastAPI Gateway<br/>POST /analyze<br/>POST /investigate<br/>GET metrics/packs]
        CLI[CLI run.py<br/>python -m faro.agent --question ...]
    end

    subgraph "UI (faro.tui)"
        TUI[Textual Cockpit<br/>HTTP client to API]
    end

    subgraph "Outputs"
        AGG[evidence/aggregates/<br/>*.parquet + *.csv]
        PACKS[evidence/evidence_packs/<br/>*.json]
        RUNS[evidence/agent_runs/<br/>findings / hypotheses / timeline / trace]
        REPORTS[reports/<br/>executive_summary.md<br/>technical_report.md]
    end

    CSV --> INGEST
    CSV --> SHA
    SHA --> COC
    INGEST --> PARSE
    PARSE --> METRICS
    PARSE --> DETECT
    METRICS --> DETECT
    DETECT --> PACK
    ENRICH --> PACK
    PACK --> PACKS
    PACKS --> TOOLS
    PLAYBOOKS --> GRAPH
    TOOLS --> GRAPH
    LLMS --> GRAPH
    GRAPH --> TRACE
    GRAPH --> RUNS
    METRICS --> AGG
    GRAPH --> CLI
    GRAPH --> API
    API --> TUI
    PACKS --> REPORTS
    AGG --> REPORTS
    RUNS --> REPORTS
```
