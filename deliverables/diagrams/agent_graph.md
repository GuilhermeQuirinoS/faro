# FARO — Agent State Machine & Tools (Solver–Critic)

> Canonical version with full state fields table and tool details: `docs/agent.md` (Sphinx).
> This is the standalone reference for the deliverables package.

## State machine (nodes, edges, LLM roles)

Detector-aware graph (ADR-015): a deterministic `route` node fans out one Solver–Critic subgraph per
detector; `correlate` merges results before `compose`. At N=1 (IDOR-only) it is identical to the previous
linear graph.

```mermaid
stateDiagram-v2
    direction LR

    [*] --> route
    route --> triage
    triage --> solver
    solver --> critic
    critic --> solver : revisions_required
    critic --> correlate : approved
    correlate --> compose
    compose --> [*]

    note right of route
        <b>route</b>
        reads detectors_manifest.json
        DETERMINISTIC — no LLM
        fan-out per detector (N=1 → idor)
    end note

    note right of triage
        <b>triage</b>
        loads playbook.md
        collects evidence summary
        tools: get_case_summary
        get_timeline · get_top_ips
    end note

    note left of correlate
        <b>correlate</b>
        merges per-detector findings
        N=1 pass-through; N&gt;1 cross-correlate
    end note

    note right of solver
        <b>solver</b>
        LLM: Claude · claude-sonnet-5
        Anthropic API via httpx
        ReAct: bind_tools → invoke
        max 8192 output tokens
    end note

    note left of critic
        <b>critic</b>
        LLM: DeepSeek · deepseek-chat
        OpenAI-compatible API via httpx
        reviews for: missing evidence
        fallacies · unsourced claims
        max 4096 output tokens
    end note

    note left of compose
        <b>compose</b>
        consolidates best parsed draft
        outputs: answer · methodology
        analysis · findings · hypotheses
        gaps · next_steps · timeline
    end note
```

## Solver tools (8 read-only data accessors)

```mermaid
graph LR
    subgraph TOOLS["8 Agent Tools"]
        T1["<b>get_case_summary</b><br/>case_summary.json"]
        T2["<b>get_top_ips</b><br/>ip_profiles.json"]
        T3["<b>get_ip_profile</b><br/>ip_profiles.json"]
        T4["<b>get_status_by_ip</b><br/>DuckDB · status_by_ip.parquet"]
        T5["<b>get_ip_enrichment</b><br/>enrichment/{ip}.json"]
        T6["<b>get_cluster_summary</b><br/>clusters.json"]
        T7["<b>get_timeline</b><br/>timeline_events.json"]
        T8["<b>query_aggregate_sql</b><br/>DuckDB · SELECT-only"]
    end

    subgraph DATA["Data Sources"]
        D1["evidence_packs/"]
        D2["evidence/enrichment/"]
        D3["evidence/aggregates/"]
    end

    T1 & T2 & T3 & T6 & T7 --> D1
    T4 & T8 --> D3
    T5 --> D2
```

## Investigation lifecycle (sequence)

```mermaid
sequenceDiagram
    actor User
    participant TUI as TUI / CLI
    participant API as FastAPI Gateway
    participant Graph as LangGraph StateGraph
    participant Solver as Claude API
    participant Critic as DeepSeek API
    participant Tools as 8 Read-Only Tools
    participant Disk as evidence/

    User->>TUI: select playbook + Run
    TUI->>API: POST /investigate
    API->>Graph: run_investigation()

    Graph->>Graph: triage — load playbook
    Graph->>Tools: get_case_summary()
    Tools->>Disk: read case_summary.json
    Disk-->>Tools: {dataset, blast_radius}
    Tools-->>Graph: evidence summary

    loop max 2 iterations
        Graph->>Solver: prompt + evidence
        Solver->>Tools: ReAct tool calls
        Tools->>Disk: read evidence packs
        Disk-->>Tools: deterministic data
        Tools-->>Solver: results with source
        Solver-->>Graph: draft JSON
        Graph->>Critic: draft for review
        Critic-->>Graph: approved / revisions_required
    end

    Graph->>Graph: compose best draft
    Graph->>Disk: persist summary.json + trace
    Graph-->>API: {findings, hypotheses, timeline}
    API-->>TUI: investigation complete
    TUI-->>User: findings rendered
```
