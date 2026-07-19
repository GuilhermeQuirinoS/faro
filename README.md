<div align="center">

<img src="assets/logo_faro.svg" alt="FARO" width="120" />

# FARO — Forensic Analysis & Reproducible Observatory

Reproducible, admissible web-log forensics — deterministic ETL, unsupervised attacker detection, and a
graph-orchestrated **Solver–Critic** GenAI agent — wrapped in a FastAPI backend and a Textual TUI.

![Python](https://img.shields.io/badge/Python-3.11-3776AB?logo=python&logoColor=white) ![Polars](https://img.shields.io/badge/Polars-streaming%20ETL-CD792C?logo=polars&logoColor=white) ![DuckDB](https://img.shields.io/badge/DuckDB-SQL-FFF000?logo=duckdb&logoColor=black) ![LangGraph](https://img.shields.io/badge/LangGraph-agent-1C3C3C?logo=langchain&logoColor=white) ![FastAPI](https://img.shields.io/badge/FastAPI-gateway-009688?logo=fastapi&logoColor=white) ![Textual](https://img.shields.io/badge/Textual-TUI-5A5AFF?logo=textualize&logoColor=white) ![Docker](https://img.shields.io/badge/Docker-compose-2496ED?logo=docker&logoColor=white) ![tests](https://img.shields.io/badge/tests-401%20passing-brightgreen?logo=pytest&logoColor=white) ![License](https://img.shields.io/badge/license-MIT-informational)

</div>

## ⚡ Easy Setup

### 🐧 Linux (one command)

```bash
curl -sSL https://raw.githubusercontent.com/GuilhermeQuirinoS/faro/main/quick-setup/linux/install.sh | bash
```

### 🍎 macOS

```bash
curl -sSL https://raw.githubusercontent.com/GuilhermeQuirinoS/faro/main/quick-setup/macos/install.sh | bash
```

### 🪟 Windows (PowerShell)

```powershell
git clone https://github.com/GuilhermeQuirinoS/faro.git
cd faro
.\quick-setup\windows\install.ps1
```

---

**What the installer does:** clones the repo, installs Docker (if needed),
asks for your API keys, creates `.env`, sets up directories, installs the
Python package — **ready in under a minute.**

```bash
# Linux / macOS:
./quick-setup/<os>/start.sh           # start the API (→ http://localhost:8000)
./quick-setup/<os>/stop.sh            # stop the platform
./quick-setup/<os>/start.sh --tui     # start + launch the TUI cockpit

# Windows:
.\quick-setup\windows\start.ps1              # start the API
.\quick-setup\windows\stop.ps1               # stop the platform
.\quick-setup\windows\start.ps1 -Tui         # start + TUI cockpit
```

> 📖 See **[quick-setup/README.md](quick-setup/README.md)** for detailed per-platform instructions.
>
> **Requirements:** Docker & Docker Compose. API keys are optional — the
> deterministic engine runs without them; only the AI agent needs LLM keys.

<details>
<summary><b>Manual setup (without the script)</b></summary>

```bash
cp .env.example .env          # fill in the keys you have (all optional — see Configuration)
docker compose up --build     # API → http://localhost:8000  ·  Swagger → /docs

# TUI (separate terminal, on the host):
pip install -e .
FARO_API_URL=http://localhost:8000 python -m faro.tui.app
```

</details>

## ⚠️ Disclaimers

### Data handling

* The reference dataset (`data/raw/three_months_2025.csv`, ~1.18 GB) contains **web-log records with PII**
  (invoice IDs, tokens). It is **git-ignored** — only its SHA-256 manifest is tracked. Handle it in a
  controlled environment; never commit raw logs.
* **The timestamp trap.** The CSV timestamp uses `YYYY-DD-MM` (day in position 2, month in position 3 =
  only 10/11/12). `2025-01-12T00:16` = **1 Dec 2025**, not 12 Jan. FARO parses with `%Y-%d-%mT%H:%M`; a
  naive `YYYY-MM-DD` parse misreads half the rows and crashes on the rest. This is both a forensic finding
  and an engineering constraint.

### Model support

* The agent uses **Claude** (`claude-sonnet-5`) as the **Solver** and **DeepSeek** (`deepseek-chat`) as the
  **Critic**. Model IDs are configurable via env (`FARO_SOLVER_MODEL`).
* Without LLM keys, the deterministic analysis (metrics, detection, enrichment) still runs fully; only the
  agent investigation and the report's AI sections are unavailable.

## Why FARO

- **Admissible by construction (ADR-000).** The LLM never sees a raw log line — only deterministic
  *evidence packs*. Every number in a report traces back to reproducible code, not to a model's generation.
- **Unsupervised detection.** No attacker IP, token, or cluster count is hard-coded. FARO derives suspicious
  tokens, scores anomalies, and discovers attacker clusters by connected components — the **number of
  clusters emerges** from the data (0, 1, N).
- **Reusable & multi-dataset.** Swap a Markdown playbook to investigate a new attack type; drop a CSV into
  `data/raw/` to investigate a new dataset — no code changes.
- **Pragmatic.** Runs locally or via Docker Compose, ships a terminal cockpit, and is covered by 401 tests.

## Features

- **Deterministic core** (Polars streaming + DuckDB): ingest, timestamp/URI parsing, Task-2 metrics
  (top IPs, status×IP, top tokens, unique invoices, most-affected site, temporal volume), unsupervised
  cluster detection, blast-radius analysis.
- **Threat-intel enrichment**: ipinfo (Geo/ASN), AbuseIPDB, GreyNoise, VirusTotal, **AlienVault OTX**,
  Shodan — cached to disk, degrade gracefully without keys.
- **Solver–Critic agent** (LangGraph): Claude investigates via ReAct over deterministic tools; DeepSeek
  reviews for missing evidence before closing. Every finding cites its source; a trace file records the
  reasoning chain.
- **Playbook-driven** investigation: attack coverage is *data* (`agent/playbooks/*.md`), not code.
- **Per-dataset reports** (technical + executive), generated only after the agent runs, exportable to
  styled **HTML** (pure-Python — no npm/Pandoc needed) → print to PDF.
- **Multi-case workspace**: datasets identified by content SHA-256; process, switch and reuse without re-runs.
- **FastAPI gateway** with OpenAPI/Swagger + a **Textual TUI** that is a pure HTTP client of the API.

## Architecture

Layered **núcleo → API-gateway → UI**. A deterministic core feeds compact evidence packs (the boundary the
LLM sees), the Solver–Critic agent investigates over them, and everything is served through the API.

```mermaid
flowchart TB
    CSV["data/raw/*.csv"] --> PIPE
    subgraph PIPE["faro.pipeline · engine (multi-case)"]
      CORE["faro.forensics · Polars + DuckDB<br/>ingest · parse · metrics · detect · enrich"]
    end
    PIPE --> EVID["EVIDENCE — ADR-000 boundary<br/>clean.parquet · aggregates · evidence_packs · enrichment"]
    EVID ==>|"only LLM input"| AGENT["faro.agent · LangGraph<br/>Solver (Claude) → Critic (DeepSeek)"]
    AGENT --> REP["faro.reporting<br/>technical + executive (gated)"]
    PIPE & EVID & AGENT & REP --> API["faro.api · FastAPI gateway"]
    API <--> TUI["faro.tui · Textual (API client)"]
    EXT["6 intel APIs (cached)"] -.-> EVID
```

Full architecture, end-to-end data flow, and playbook provenance are in the
[official documentation](docs/) (Sphinx) and the
[implementation plan](deliverables/arquitetura_faro/documentacao/implementation-plan.md).

## Quickstart

**Option A — Docker Compose (recommended):**

```bash
cp .env.example .env
docker compose up --build

# API → http://localhost:8000     Swagger → http://localhost:8000/docs
# TUI (on host) → FARO_API_URL=http://localhost:8000 python -m faro.tui.app
```

**Option B — Local Python:**

```bash
python -m venv .venv
source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -e .
cp .env.example .env

# FARO_NO_BOOTSTRAP=1 lets you pick the dataset instead of auto-processing the default 1.18 GB CSV
FARO_NO_BOOTSTRAP=1 uvicorn faro.api.main:app     # OpenAPI → /docs · health → /health
python -m faro.tui.app                            # cockpit (separate terminal)
```

### Run an investigation from zero

In the TUI: **Datasets** → highlight a dataset → **▶ Process** (deterministic) → **Agent** → **Run
Investigation** (LLM + generates the reports) → **Reports** (export to HTML). Or the CLI, which chains
process → agent → report:

```bash
python scripts/generate_datasets.py                                  # synthetic validation datasets
python scripts/analyze_dataset.py --csv data/raw/idor_mixed_two_clusters.csv
```

> A report is never generated before the agent runs — the hypotheses/methodology/analysis are LLM-formulated.

## Configuration (.env)

All keys are optional; features degrade gracefully without them.

```dotenv
# LLM agent
ANTHROPIC_API_KEY=your_anthropic_key      # Claude — Solver
DEEPSEEK_API_KEY=your_deepseek_key        # DeepSeek — Critic

# Threat-intelligence enrichment
IPINFO_TOKEN=your_ipinfo_token
ABUSEIPDB_KEY=your_abuseipdb_key
GREYNOISE_KEY=your_greynoise_key
VT_API_KEY=your_virustotal_key
ALIENVAULT_KEY=your_otx_key               # free at otx.alienvault.com
SHODAN_KEY=your_shodan_key
```

In Docker Compose, `data/`, `evidence/` and `reports/` are mounted as volumes so datasets and results
persist across runs. `FARO_NO_BOOTSTRAP=1` (set in compose) makes the API wait for you to pick a dataset.

## API

Base URL (local): `http://localhost:8000` · Swagger UI: `/docs`

- **Health / ruleset:** `GET /health`, `GET /ruleset`
- **Analysis:** `POST /analyze` (classify one or more log records → verdict + cluster + score + signals)
- **Pipeline (deterministic engine):** `POST /pipeline/run`, `GET /pipeline/status`
- **Datasets (multi-case):** `GET /datasets`, `GET /datasets/available`, `POST /datasets/activate`
- **Case reads (backing the UI):** `GET /case/summary`, `GET /metrics/{name}`, `GET /packs`,
  `GET /suspects`, `GET /enrichment/{ip}`
- **Agent:** `POST /investigate`, `GET /agent/summary`, `GET /agent/findings`, `GET /agent/timeline`

```bash
# classify a log record
curl -sS -X POST http://localhost:8000/analyze -H 'Content-Type: application/json' -d '{
  "records":[{"timestamp":"2025-01-12T00:16","http_staus":200,"http_host":"api.example.com",
  "http_uri":"/invoices/search?invoice_id=1&site_id=MLB&authtoken=ATUSER-ID-x",
  "http_method":"GET","http_user_agent":"crawler4j","source_ip":"73.130.229.200"}]}' | jq .

# process a dataset, then investigate
curl -sS -X POST http://localhost:8000/pipeline/run -H 'Content-Type: application/json' \
  -d '{"csv_path":"data/raw/idor_mixed_two_clusters.csv"}'
curl -sS -X POST http://localhost:8000/investigate -H 'Content-Type: application/json' \
  -d '{"playbook":"idor"}' | jq .
```

## Project Structure

```
src/faro/            # THE APPLICATION (containerized)
├── forensics/       #   deterministic core: ingest · parse · metrics · detect · enrich · pack · integrity
├── pipeline.py      #   analysis engine (multi-case) · workspace.py (archive/restore by SHA-256)
├── agent/           #   LangGraph Solver–Critic · playbooks/ (the "what") · prompts/ (the "how")
├── reporting.py     #   per-dataset reports, gated on the agent run
├── api/             #   FastAPI gateway (main · schemas · service · client)
└── tui/             #   Textual cockpit (app · api_client · screens/)
scripts/             # run_pipeline · analyze_dataset · generate_datasets · build_reports · export_reports
reports/             # generated reports (runtime output — part of the app)
data/raw/            # datasets (git-ignored)
evidence/            # deterministic + agent artifacts (runtime) + chain of custody
docs/                # official documentation (Sphinx)
deliverables/        # activity deliverables — NOT shipped in the image
                     #   arquitetura_faro/{documentacao,diagramas} · notebooks · slides · relatorios (formal PDFs)
Dockerfile · docker-compose.yml · .dockerignore · pyproject.toml · requirements.txt · .env.example
```

## Development

```bash
pip install -e ".[dev]"
pytest -q                    # 401 tests
```

Serve the official docs locally (Sphinx):

```bash
pip install -e ".[docs]"
python -m sphinx -b html docs docs/_build/html     # → open docs/_build/html/index.html
```

## Next Steps

- Additional playbooks (account takeover, credential stuffing, scraping) beyond IDOR
- Optional Pandoc/PPTX export path for formal delivery
- Web UI served by the same API gateway (the TUI proves the client/server split)

## License

MIT. See `LICENSE`.

## Acknowledgements

- Built with **Polars**, **DuckDB**, **LangGraph**/LangChain, **FastAPI**, and **Textual**.
- Threat-intel providers: ipinfo, AbuseIPDB, GreyNoise (Labs), VirusTotal, AlienVault OTX, Shodan.
- Playbook-as-data + Solver–Critic patterns inspired by OpenTriage-Agentic-SOC; TUI patterns by
  Textualize's toolong/frogmouth; enrichment shape by IP-Enrichment-Python.
