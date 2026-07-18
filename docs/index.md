# FARO — Forensic Analysis & Reproducible Observatory

**FARO** is a reusable, multi-attack DFIR platform for web-log investigation, born from an e-commerce
**IDOR** case (~1.18 GB of billing-endpoint logs). It determines **whether** an attack occurred and **what
the blast radius was**, producing evidence that is **admissible** because every number is traceable to
deterministic code — never to an LLM's generation.

![Python](https://img.shields.io/badge/Python-3.11+-3776AB?logo=python&logoColor=white)
![Polars](https://img.shields.io/badge/Polars-streaming%20ETL-CD792C?logo=polars&logoColor=white)
![DuckDB](https://img.shields.io/badge/DuckDB-SQL%20sandbox-FFF000?logo=duckdb&logoColor=black)
![LangGraph](https://img.shields.io/badge/LangGraph-agent%20graph-1C3C3C?logo=langchain&logoColor=white)
![Claude](https://img.shields.io/badge/Claude-Solver-D97757?logo=anthropic&logoColor=white)
![DeepSeek](https://img.shields.io/badge/DeepSeek-Critic-4D6BFE)
![FastAPI](https://img.shields.io/badge/FastAPI-gateway-009688?logo=fastapi&logoColor=white)
![Textual](https://img.shields.io/badge/Textual-TUI-5A5AFF?logo=textualize&logoColor=white)
![Docker](https://img.shields.io/badge/Docker-container-2496ED?logo=docker&logoColor=white)
![pytest](https://img.shields.io/badge/tests-402%20passing-brightgreen?logo=pytest&logoColor=white)

## The one rule that shapes everything — ADR-000

> **The LLM never sees a raw log line.** The deterministic core computes every metric and writes compact
> *evidence packs*; the Solver-Critic agent reasons **only** over those packs. Every figure in a report
> traces back to reproducible code, which is what makes the evidence admissible.

## Layered architecture

| Layer | Package | Technologies | Role |
|---|---|---|---|
| Deterministic core | `faro.forensics` | Polars, DuckDB, httpx | Ingest, parse, metrics, pluggable detectors (registry), enrichment, evidence packs |
| Orchestration | `faro.pipeline`, `faro.workspace` | Python threading, SHA-256 | Pipeline execution, multi-case archive/restore |
| GenAI agent | `faro.agent` | LangGraph, Claude API, DeepSeek API | Solver-Critic investigation over evidence packs |
| Reporting | `faro.reporting` | Python, Mermaid | Per-dataset technical + executive reports (gated on agent) |
| Gateway | `faro.api` | FastAPI, Pydantic v2, Uvicorn | REST API — every frontend goes through it |
| Cockpit | `faro.tui` | Textual | Terminal UI — pure HTTP client (ADR-006) |
| QA | `faro.qa_agents` | Python, pytest | 6 QA agents → 137 automated checks |

```{toctree}
:maxdepth: 2
:caption: Guides

getting-started
architecture
data-flow
methodology
agent
decisions
```

```{toctree}
:maxdepth: 2
:caption: Reference

api-reference
```

```{toctree}
:maxdepth: 2
:caption: Quality Assurance

manual-test-plan
test-results
```
