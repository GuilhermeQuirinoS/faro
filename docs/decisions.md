# Decision Rationale — "why this and not that"

Every significant technology and methodology choice, with the alternatives that were considered and the
decisive reason. The full Architecture Decision Records (ADR-000 … ADR-012) live in the master plan
(`deliverables/implementation-plan.md`); this page is the quick-reference.

## Stack choices

| Layer | Chosen | Alternatives rejected | Decisive reason |
|---|---|---|---|
| ETL / data | **Polars** (streaming) | Pandas + chunking, Dask, Spark | Out-of-core over 1.18 GB in seconds with low RAM; no cluster; deterministic. Pandas risked OOM. |
| Agent's query engine | **DuckDB** | SQLite, `pandas.query` | In-process analytical SQL that reads Parquet directly, and a **read-only sandbox** for the agent. |
| Agent orchestration | **LangGraph** | plain SDK, LlamaIndex (RAG), CrewAI/AutoGen | The requirement is a reusable *tool-calling* agent, not RAG; an explicit state graph, extensible per playbook. |
| LLM roles | **Claude (Solver) + DeepSeek (Critic)** | one model; "two models vote" | Solver–Critic is more defensible than voting: the Critic hunts for missing evidence. DeepSeek is cheap for critique/bulk. |
| Gateway | **FastAPI** | Flask (sync), Django REST (heavy) | Async (fits LLM/intel calls), automatic OpenAPI/Swagger, Pydantic validation. UI fully decoupled. |
| UI | **Textual (TUI)** | web (React), prompt_toolkit, urwid | Rich widgets, async-native, runs in a terminal (good for DFIR/servers), pure HTTP client. |
| Enrichment | **online APIs** (ipinfo, AbuseIPDB, GreyNoise, VirusTotal, AlienVault OTX, Shodan) | MaxMind GeoIP offline | Demonstrates integration with real security tooling; routable IPs → plausible data; disk cache keeps it reproducible. |
| Deliverables | **Markdown + Mermaid** (single source) | native DOCX/PPTX | Diffable git repo (the repo is a deliverable); binaries are generated, never hand-edited. |
| Report export | **pure-Python HTML** (markdown-it-py) | Marp (npm), Pandoc-only | Zero mandatory external tools; the previous Marp path needed `npm install`. PDF/DOCX optional via Pandoc. |
| Container | **Docker + compose** | venv only, Nix | One-command run in any environment; volumes for data/evidence/reports. |
| Docs | **Sphinx** | MkDocs, loose docstrings | The "official" Python standard; `autodoc`/`napoleon` generate the API reference from docstrings. |

## Methodology choices

**ADR-000 — the LLM never processes raw logs.** *Alternative:* feed log samples to the model. *Why not:*
cost, and above all **admissibility** — every figure in a forensic report must trace to reproducible code,
not to a model's generation. *Consequence:* the deterministic core emits compact evidence packs; the agent
operates only on those.

**Unsupervised detection (ADR-009).** *Alternative:* rules seeded with the known attacker IPs/tokens.
*Why not:* a detector that "already knows the answer" is not forensic. FARO derives suspicious tokens,
scores anomalies, and discovers clusters by connected components — the **cluster count emerges** from the
data. The ground truth only *validates* the discovery.

**Playbooks as data, not code (ADR-002).** *Alternative:* hard-coded investigation scripts. *Why not:*
reuse across attack types would require code changes and would constrain the model's reasoning. A playbook
is a lightweight coverage checklist (the *what*); the LLM decides the *how*. A new attack type is a new
`.md`. See {doc}`agent`.

**Gated reporting (ADR-010).** *Alternative:* always render a report from the deterministic data. *Why
not:* the hypotheses/methodology/analysis are LLM-formulated; a report without them would be misleading.
The report is generated as part of the agent run.

**Multi-case by content hash (ADR-008).** *Alternative:* one dataset, or cases keyed by filename. *Why
not:* to test the app on N datasets without code changes, and to recognize a re-imported file (same hash)
and reuse its results instead of recomputing.
