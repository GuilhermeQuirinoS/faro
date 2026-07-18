# Technology & Methodology Decisions

Every significant choice, with alternatives considered and the decisive reason for the selection.

## Technology stack

| Layer | Chosen | Rejected alternatives | Decisive reason |
|---|---|---|---|
| ETL / data | **Polars** (streaming) | Pandas + chunking, Dask, Spark | Out-of-core over 1.18 GB in seconds with low RAM; deterministic |
| Agent's query engine | **DuckDB** | SQLite, `pandas.query` | In-process analytical SQL, reads Parquet directly, read-only sandbox |
| Agent orchestration | **LangGraph** | plain SDK, LlamaIndex (RAG), CrewAI/AutoGen | Explicit state graph for tool-calling agent, extensible per playbook |
| Solver LLM | **Claude** (`claude-sonnet-5`) | GPT-4o, Gemini | Anthropic API via httpx; ReAct tool-use; 8192 output tokens |
| Critic LLM | **DeepSeek** (`deepseek-chat`) | Claude (dual-role), GPT-4o-mini | OpenAI-compatible API; cheap for critique/bulk review; independent perspective |
| Gateway | **FastAPI** | Flask (sync), Django REST (heavy) | Async (fits LLM/intel calls), auto OpenAPI/Swagger, Pydantic validation |
| UI | **Textual (TUI)** | React (web), prompt_toolkit, urwid | Rich widgets, async-native, runs in terminal (good for DFIR/servers), pure HTTP client |
| Schemas | **Pydantic v2** | dataclasses, marshmallow | Tight FastAPI integration, validators with clear error messages |
| HTTP client | **httpx** | `requests` (sync-only), `aiohttp` | Unified sync + async API; used by enrichment + API client |
| Enrichment | **6 online APIs** (ipinfo, AbuseIPDB, GreyNoise, VirusTotal, AlienVault OTX, Shodan) | MaxMind GeoIP offline | Real threat-intel integration; routable IPs → plausible data; disk cache keeps it reproducible |
| Container | **Docker + compose** | venv only, Nix | One-command run in any environment; volumes for data/evidence/reports |
| Docs | **Sphinx** + furo + MyST | MkDocs, loose docstrings | Python standard; `autodoc`/`napoleon` from docstrings; Markdown via MyST |
| Diagrams | **Mermaid** (sphinxcontrib-mermaid) | Graphviz, PlantUML, Excalidraw | Inline in Markdown, diffable, renders in GitHub + Sphinx |
| Report export | **markdown-it-py** (pure Python) | Marp (npm), Pandoc-only | Zero mandatory external tools; PDF/DOCX optional via Pandoc |
| Testing | **pytest** | unittest, nose | Standard, fixture-based, 368 tests passing |

## Methodology decisions

### ADR-000 — the LLM never processes raw logs

*Alternative:* feed log samples to the model. *Why not:* cost and **admissibility** — every figure in a
forensic report must trace to reproducible code, not to a model's generation. *Consequence:* the
deterministic core emits compact evidence packs; the agent operates only on those.

### ADR-002 — playbooks as data, not code

*Alternative:* hard-coded investigation scripts. *Why not:* reuse across attack types would require code
changes and constrain the model's reasoning. A playbook is a lightweight coverage checklist (the *what*);
the LLM decides the *how* (ReAct). A new attack type = a new `.md`.

### ADR-006 — TUI boundary

*Alternative:* let the TUI import `faro.forensics` directly. *Why not:* couples the UI to the engine,
defeating the API as the single integration surface. The TUI imports **only** `faro.api.client` — the
same boundary a future web UI would use.

### ADR-008 — multi-case by content hash

*Alternative:* one dataset, or cases keyed by filename. *Why not:* to test on N datasets without code
changes, and to recognize a re-imported file (same SHA-256) and reuse its results instead of recomputing.

### ADR-009 — unsupervised detection

*Alternative:* rules seeded with the known attacker IPs/tokens. *Why not:* a detector that "already knows
the answer" is not forensic. FARO derives suspicious tokens, scores anomalies, and discovers clusters by
connected components — the **cluster count emerges** from the data. The ground truth only *validates*.

### ADR-010 — gated reporting

*Alternative:* always render a report from deterministic data alone. *Why not:* the
hypotheses/methodology/analysis sections are LLM-formulated; a report without them would be misleading.
Reports are generated as part of the agent run, never before.

### ADR-012 — Solver-Critic dual-model

*Alternative:* single-model self-critique or "two models vote." *Why not:* dual-role on one model risks
confirmation bias; simple voting doesn't actively hunt for gaps. Solver-Critic separation means the
Critic's only job is to find missing evidence, fallacies, and unsourced claims.

## Enrichment providers

| Provider | Data | Auth | Free tier |
|---|---|---|---|
| **ipinfo.io** | Geo (country, city), ASN, org | `IPINFO_TOKEN` | 50k req/month |
| **AbuseIPDB** | Abuse confidence score (0-100) | `ABUSEIPDB_KEY` | 1k req/day |
| **GreyNoise** | Internet background noise classification | `GREYNOISE_KEY` | Community API |
| **VirusTotal** | Malicious detections, reputation | `VT_API_KEY` | 500 req/day |
| **AlienVault OTX** | Community threat pulses | `ALIENVAULT_KEY` | Free |
| **Shodan** | Open ports, services, tags | `SHODAN_KEY` | Query credits |

All providers are optional — each returns `{}` on missing key or error, and the pipeline never breaks.
Results are cached to `evidence/enrichment/{ip}.json` for reproducibility.

See {doc}`architecture` for the system design and {doc}`agent` for the Solver-Critic process.
