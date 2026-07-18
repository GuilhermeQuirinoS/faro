# The GenAI Agent — Solver–Critic

The agent (`faro.agent`) is a **LangGraph** state machine with two LLM roles. It reasons **only** over the
deterministic evidence packs (ADR-000) and produces ranked hypotheses, findings and a timeline — every
conclusion traceable to a deterministic source via the `trace.json` audit trail.

## State machine (nodes, edges, tech stack)

The graph is now **detector-aware** (ADR-015): a deterministic `route` node reads the detectors manifest and
fans out one Solver–Critic **subgraph** per applicable detector; a `correlate` node merges the per-detector
results before `compose`. At **N=1** (the current IDOR-only reality) this is behaviorally identical to the
previous linear graph — `route → triage → (solver ⇄ critic) → correlate → compose`.

```{mermaid}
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
        <b>route node</b><br/>
        reads detectors_manifest.json<br/>
        DETERMINISTIC — no LLM<br/>
        fan-out: one subgraph per detector<br/>
        (N=1 today → IDOR)
    end note

    note right of triage
        <b>triage node</b><br/>
        loads playbook.md<br/>
        collects evidence summary<br/>
        tools: get_case_summary<br/>
        get_timeline · get_top_ips
    end note

    note left of correlate
        <b>correlate node</b><br/>
        merges per-detector findings<br/>
        N=1: pass-through<br/>
        N&gt;1: cross-correlate shared<br/>
        IPs/tokens → coordinated actor
    end note

    note right of solver
        <b>solver node</b><br/>
        LLM: Claude · claude-sonnet-5<br/>
        Anthropic API via httpx<br/>
        ReAct: bind_tools → invoke<br/>
        max 8192 output tokens
    end note

    note left of critic
        <b>critic node</b><br/>
        LLM: DeepSeek · deepseek-chat<br/>
        OpenAI-compatible API via httpx<br/>
        reviews for: missing evidence<br/>
        fallacies · unsourced claims<br/>
        max 4096 output tokens
    end note

    note left of compose
        <b>compose node</b><br/>
        consolidates best parsed draft<br/>
        outputs: answer · methodology<br/>
        analysis · findings · hypotheses<br/>
        gaps · next_steps · timeline
    end note
```

### State fields (`InvestigationState` TypedDict)

| Field | Type | Set by | Description |
|---|---|---|---|
| `question` | `str` | input | Investigative question (or playbook objective) |
| `detectors` | `list[str]` | route | Detectors to investigate (from the manifest; `["idor"]` at N=1) |
| `by_detector` | `dict` | fan-out | Per-detector results, merged by `correlate` |
| `playbook_name` | `str` | input | Which playbook to load (`idor`, `scraping`, `account_takeover`) |
| `playbook_text` | `str` | triage | Loaded playbook Markdown content |
| `evidence_summary` | `str` | triage | Case summary + top IPs + timeline (JSON) |
| `draft` | `str` | solver | Raw LLM output (JSON with findings, hypotheses, etc.) |
| `parsed` | `dict` | solver | Best parsed JSON across refinement iterations |
| `critique` | `str` | critic | Critic review (JSON with issues, missing evidence, approved claims) |
| `iterations` | `int` | solver | Current refinement count (incremented each solver pass) |
| `max_iterations` | `int` | input | Hard limit on solver→critic→solver loops (default 2) |
| `approved` | `bool` | refine router | `True` when critic approves OR max iterations reached |
| `answer` | `str` | compose | Final answer text |
| `findings` | `list[dict]` | compose | Structured findings (each cites a `source`) |
| `hypotheses` | `str` | compose | Ranked hypotheses JSON string |
| `timeline` | `str` | compose | Mermaid Gantt chart Markdown |
| `gaps` | `list` | compose | Evidence gaps identified |
| `next_steps` | `list` | compose | Recommended next investigative steps |

## Solver tools (8 read-only data accessors)

Each tool returns deterministic data with a `source` key tracing provenance. Tools are implemented as
`@tool`-decorated functions (LangChain) and read **only** from pre-computed evidence packs or DuckDB
over Parquet files. No tool ever touches raw CSV.

```{mermaid}
graph LR
    subgraph TOOLS["8 Agent Tools"]
        T1["<b>get_case_summary</b><br/>reads case_summary.json"]
        T2["<b>get_top_ips</b><br/>reads ip_profiles.json<br/>sorted by total_req"]
        T3["<b>get_ip_profile</b><br/>reads ip_profiles.json<br/>filter by source_ip"]
        T4["<b>get_status_by_ip</b><br/>DuckDB over<br/>status_by_ip.parquet"]
        T5["<b>get_ip_enrichment</b><br/>reads enrichment/{ip}.json<br/>6 threat-intel sources"]
        T6["<b>get_cluster_summary</b><br/>reads clusters.json<br/>N-cluster aware"]
        T7["<b>get_timeline</b><br/>reads timeline_events.json<br/>milestones + peaks"]
        T8["<b>query_aggregate_sql</b><br/>DuckDB in-memory<br/>SELECT-only guard"]
    end

    subgraph DATA["Data Sources"]
        D1["evidence_packs/<br/>case_summary.json"]
        D2["evidence_packs/<br/>ip_profiles.json"]
        D3["evidence_packs/<br/>clusters.json"]
        D4["evidence_packs/<br/>timeline_events.json"]
        D5["evidence_packs/<br/>tokens.json"]
        D6["evidence/enrichment/<br/>{ip}.json"]
        D7["evidence/aggregates/<br/>*.parquet files"]
    end

    T1 --> D1
    T2 --> D2
    T3 --> D2
    T4 --> D7
    T5 --> D6
    T6 --> D3
    T7 --> D4
    T8 --> D7
```

### SQL security (tool #8)

`query_aggregate_sql` enforces a read-only sandbox:

```python
if not re.match(r"(?i)^SELECT\b", sql):
    raise ValueError("Only SELECT statements are allowed.")
```

The DuckDB connection is created fresh each call (`:memory:`), no persistent state. Available tables are
the 7 Parquet files in `evidence/aggregates/`. Any `INSERT`, `UPDATE`, `DELETE`, `DROP`, `ALTER`, or
`CREATE` is rejected before execution.

### Graceful degradation

Both LLM calls are wrapped in `try/except` — a failed API call never crashes the investigation:

- **Solver failure** → structured JSON with `"Solver unavailable"`, `gaps` describing the error,
  `next_steps: ["Check API keys in .env", "Retry investigation"]`.
- **Critic failure** → fallback `{"verdict": "approved", "issues": [], ...}` so the graph proceeds
  to compose with whatever the Solver produced.

## Investigation lifecycle (end-to-end)

```{mermaid}
sequenceDiagram
    actor User
    participant TUI as TUI / CLI
    participant API as FastAPI Gateway
    participant Graph as LangGraph StateGraph
    participant Solver as Claude (Anthropic API)
    participant Critic as DeepSeek API
    participant Tools as 8 Read-Only Tools
    participant Disk as evidence/

    User->>TUI: select playbook + click Run
    TUI->>API: POST /investigate {playbook, question}
    API->>Graph: run_investigation(question, playbook)

    Graph->>Graph: triage — load playbook.md
    Graph->>Tools: get_case_summary()
    Tools->>Disk: read case_summary.json
    Disk-->>Tools: {dataset, blast_radius, clusters}
    Tools-->>Graph: evidence summary assembled

    loop max 2 iterations
        Graph->>Solver: prompt + evidence + playbook
        Solver->>Tools: ReAct tool calls (on demand)
        Tools->>Disk: read evidence packs
        Disk-->>Tools: deterministic data
        Tools-->>Solver: results with source keys
        Solver-->>Graph: draft JSON (findings, hypotheses)
        Graph->>Critic: draft + evidence for review
        Critic-->>Graph: critique (approved / revisions_required)
    end

    Graph->>Graph: compose — consolidate best draft
    Graph->>Disk: persist summary.json + trace.json + timeline.md
    Graph-->>API: {findings, hypotheses, timeline}
    API-->>TUI: investigation complete
    TUI-->>User: findings rendered

    API->>Disk: render_reports() (gated on agent run)
    Disk-->>Disk: technical_report.md + executive_summary.md
```

## Playbook provenance

The investigation steps are **not** ad-hoc or hard-coded: they come from a **playbook** Markdown file
(`agent/playbooks/*.md`). Each playbook defines the **what** (coverage), not the **how** (method):

| Playbook | Attack Type | Framework Grounding |
|---|---|---|
| `idor.md` | Insecure Direct Object Reference (BOLA) | OWASP API1:2023, WSTG-ATHZ-04, MITRE T1190/T1078/T1119 |
| `scraping.md` | Web Scraping / Enumeration | OWASP OAT-011, MITRE T1119 |
| `account_takeover.md` | Account Takeover / Credential Stuffing | MITRE T1078/T1110, OWASP OAT-008 |

Each playbook contains:

- **`> **Objective:**`** — the single line that drives the investigation. Selecting a playbook **is** the question.
- **Mandatory questions** — what the report must answer.
- **Evidence to collect** — which packs/metrics to consult.
- **Default hypotheses** — investigation lines with expected signatures.
- **Severity criteria** — how to classify (Low → Critical).
- **References** — OWASP / MITRE / NIST standards that ground each question.

A new attack type = a new `.md` file. No code change needed.

## Cost per run (reference)

For the IDOR case, one full investigation (2 Solver-Critic iterations):
- **Claude** ≈ 8k input / 6.6k output tokens
- **DeepSeek** ≈ 11k input / 2.2k output tokens
- **Total** ≈ US$0.09–0.13 per run (dominated by Solver output; Critic is ~4% of cost)
