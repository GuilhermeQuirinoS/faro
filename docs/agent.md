# The GenAI Agent — Solver–Critic

The agent (`faro.agent`) is a **LangGraph** state machine with two LLM roles. It reasons **only** over the
deterministic evidence packs (ADR-000) and produces ranked hypotheses, findings and a timeline — every
conclusion traceable to a deterministic source via the trace file.

## The Solver–Critic loop

```{mermaid}
flowchart LR
    T["Triage<br/>load playbook +<br/>evidence summary"] --> S1["Solver · Claude<br/>ReAct: calls tools,<br/>hypotheses cite evidence"]
    S1 --> CR["Critic · DeepSeek<br/>hunts missing evidence,<br/>fallacies, unsourced claims"]
    CR -->|"request refinement"| S1
    CR -->|"approve"| CP["Compose<br/>answer · methodology · analysis<br/>findings · hypotheses · timeline"]
    CP --> P["Persist summary.json + trace"]
    P --> R["reporting: generate reports"]
```

- **Solver = Claude** (`claude-sonnet-5`) investigates via ReAct: it calls deterministic tools, interprets
  the results, and drafts hypotheses that cite evidence.
- **Critic = DeepSeek** (`deepseek-chat`) reviews the Solver's reasoning for **missing evidence**,
  fallacies and unsourced claims before anything is finalized (max 2 refinement iterations).
- This is more defensible than "two models vote": the Critic actively looks for gaps rather than agreeing.
- The result is persisted to `evidence/agent_runs/summary.json` plus a **trace** of the reasoning chain and
  every tool call.

## Why the agent cannot hallucinate numbers

The agent's tools are the *only* source of figures, and each returns a deterministic value with a `source`
reference:

| Tool | Returns |
|---|---|
| `get_case_summary` | dataset overview + blast radius + cluster count |
| `get_top_ips`, `get_status_by_ip` | request/status aggregates |
| `get_cluster_summary` | a **discovered** cluster's IPs/tokens/temporal/blast radius |
| `get_ip_profile`, `get_ip_enrichment` | per-IP features + threat intel |
| `get_timeline` | dataset + per-cluster milestones |
| `query_aggregate_sql` | **read-only** SQL over the aggregate Parquet files (DuckDB) |

Tests assert the Critic blocks findings without evidence and that no value appears that isn't in a pack.

## Playbook provenance — where the investigation steps come from

The investigation steps are **not** ad-hoc or hard-coded: they come from a **playbook** Markdown file
(`agent/playbooks/*.md`), a pattern adopted from **OpenTriage-Agentic-SOC** (SOC triage runbooks as *data*,
not scripts). Each playbook is a **lightweight checklist** that defines the *coverage* of the investigation
— the **what**, not the **how**:

- **`> **Objective:**`** — the line that *drives* the investigation. In the TUI, selecting a playbook **is**
  the question.
- **Mandatory questions** — what the report must answer (was there unauthorized access? what is the blast
  radius? what is the likely token-leak origin?).
- **Evidence to collect** — which packs/metrics to consult.
- **Default hypotheses** — investigation lines to consider (distributed scraping, test-credential abuse,
  token leakage, insider, no-exploitation…).
- **Severity criteria** — how to classify.

A playbook does **not** list prescriptive steps or say which tools to call — that is the LLM's job (ReAct).
This guarantees **coverage and reproducibility** (admissibility) without constraining the reasoning, and it
makes multi-attack reuse literal: **a new attack type = a new `.md`**, with no code change.

Prompts are externalized in `agent/prompts/` (`solver.md`, `critic.md`) with variable substitution, so
tuning the agent's behaviour never requires touching code.

## Cost per run (reference)

For the IDOR case, one full investigation (2 Solver–Critic iterations) uses roughly: Claude ≈ 8k input /
6.6k output tokens; DeepSeek ≈ 11k input / 2.2k output tokens — on the order of **US$0.09–0.13 per run**,
dominated by the Solver's output. The Critic is ~4% of the cost.
