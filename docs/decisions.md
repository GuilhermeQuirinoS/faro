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
| Testing | **pytest** | unittest, nose | Standard, fixture-based, 402 tests passing |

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

## Multi-vulnerability architecture (ADR-013 – ADR-018)

These decisions generalize FARO from a single-vulnerability (IDOR) analyzer into a **pluggable detector**
platform, so it fits the real AppSec workflow where a vulnerability arrives *already identified* ("we found
SQLi — validate whether it was exploited"). The determinism (ADR-000) is the **contract**, not the
bottleneck: extensibility comes from a pluggable *set* of detectors, not from a fuzzier detector. The LLM
never becomes the detector — it stays the router and synthesizer over deterministic evidence. Today **one**
detector (IDOR) is implemented; the seams operate at N=1 and are exercised at N=2 by a fake detector in the
test suite.

### ADR-013 — pluggable detector registry

*Alternative:* keep `if vuln == "idor"` branching spread across the code. *Why not:* reuse across attack
types (Challenge Task 3) requires generalizing the deterministic layer, not just the playbooks. Each
vulnerability class is now a module implementing a `Detector` protocol (`features → score → cluster →
blast_radius → validate`), registered in `forensics/detectors/registry.py`. *Consequence:* `detect.py`
became a shim; the IDOR logic lives in `detectors/idor.py` as the first plugin; the shared skeleton
(automation signal, robust scoring, union-find clustering) lives in `detectors/_shared/`.

### ADR-014 — canonical event schema + normalization adapters

*Alternative:* each detector parses the raw log its own way. *Why not:* separating *where fields come from*
from *what the detector does with them* lets the shared clustering/scoring skeleton operate on one schema.
Each detector declares `required_fields`; a `LogAdapter` maps a log format onto the canonical schema
(`ts, source_ip, principal, action, object, outcome, user_agent`). *Consequence:* the IDOR access-log is
the first adapter (`adapters/access_log.py`); new log types plug in without touching detectors.

### ADR-015 — agent graph: route → fan-out → correlate → compose

*Alternative:* keep the linear single-playbook graph and run it N times externally. *Why not:* cross-vuln
correlation (same IP in scraping **and** ATO → coordinated actor) is only possible with a reduce step. A
deterministic `route` node reads the detectors manifest; the Solver-Critic pair became a reusable subgraph
instantiated per detector; a `correlate` node merges findings. *Consequence:* at N=1 it is behaviorally
identical to the old linear graph; adding a detector requires **no** graph change.

### ADR-016 — evidence packs namespaced per detector

*Alternative:* one shared set of packs. *Why not:* two detectors produce different clusters over the same
dataset; mixing them would break source traceability (ADR-000). Packs are written under
`evidence/evidence_packs/{detector}/` plus a `detectors_manifest.json`. *Consequence:* tools and reporting
are detector-aware; the legacy root layout is still written for backward compatibility (`detector="idor"`
default).

### ADR-017 — explicit Playbook ⇄ Detector contract

*Alternative:* couple playbook and detection implicitly. *Why not:* "swap the playbook" and "swap the
detector" must move together. Each `Detector` declares its `playbook_name`; a contract test asserts every
detector has a matching playbook. *Consequence:* a new attack type = one `Detector` implementation + one
playbook `.md`; the rest (clustering, scoring, agent, API, TUI, report) is reused.

### ADR-018 — ground-truth non-regression as a guardrail

*Alternative:* trust that a structural refactor preserves behavior. *Why not:* the refactor must **move**
code, not **change** results. The IDOR detector must reproduce the reference ground truth exactly (blast
radius 10,199; the two clusters' IPs; the four derived tokens). *Consequence:* `validate_against_known`
became the IDOR plugin's `validate()`; a regression test is the gate — if it breaks after a change, the
change altered IDOR behavior and must be reverted.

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
