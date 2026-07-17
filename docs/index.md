# FARO — Forensic Analysis & Reproducible Observatory

**FARO** is a reusable, multi-attack DFIR platform for web-log investigation, born from the Mercado Livre
**IDOR** case (~1.18 GB of billing-endpoint logs). It determines **whether** an attack occurred and **what
the blast radius was**, producing evidence that is **admissible** because every number is traceable to
deterministic code — never to an LLM's generation.

This is the **official documentation**. For the master plan, the full decision log and the as-built
narrative, see [`deliverables/implementation-plan.md`](https://github.com) in the repository.

## The one rule that shapes everything — ADR-000

> **The LLM never sees a raw log line.** The deterministic core computes every metric and writes compact
> *evidence packs*; the Solver–Critic agent reasons **only** over those packs. Every figure in a report
> traces back to reproducible code, which is what makes the evidence admissible.

## Layered architecture

| Layer | Package | Role |
|---|---|---|
| Deterministic core | `faro.forensics` | Polars streaming + DuckDB: ingest, parse, metrics, unsupervised detection, enrichment, evidence packs |
| Analysis engine | `faro.pipeline` | Orchestrates the core; multi-dataset aware (`faro.workspace`) |
| GenAI agent | `faro.agent` | LangGraph **Solver (Claude) – Critic (DeepSeek)**, driven by Markdown playbooks |
| Reporting | `faro.reporting` | Per-dataset technical + executive reports (only after the agent runs) |
| Gateway | `faro.api` | FastAPI; every UI goes through it |
| Cockpit | `faro.tui` | Textual TUI — a pure HTTP client of the API |

```{toctree}
:maxdepth: 2
:caption: Guides

getting-started
architecture
data-flow
agent
decisions
tech-stack
```

```{toctree}
:maxdepth: 2
:caption: Reference

api-reference
```
