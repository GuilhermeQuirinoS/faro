# Getting Started

## Run with Docker (recommended)

```bash
cp .env.example .env          # fill in ANTHROPIC_API_KEY, DEEPSEEK_API_KEY, ALIENVAULT_KEY, …
docker compose up --build     # API on http://localhost:8000 (Swagger at /docs)
```

The TUI is an interactive terminal client, so run it on the host against the container:

```bash
pip install -e .
FARO_API_URL=http://localhost:8000 python -m faro.tui.app
```

Only the application is containerized (`src/faro` + `scripts` + `reports`). Activity deliverables
(`deliverables/`, `docs/`, `tests/`) are excluded from the image via `.dockerignore`.

## Run locally (no Docker)

```bash
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -e .
cp .env.example .env

# API — FARO_NO_BOOTSTRAP=1 lets you choose the dataset instead of auto-processing the default 1.18 GB CSV
FARO_NO_BOOTSTRAP=1 uvicorn faro.api.main:app

# TUI (separate terminal)
python -m faro.tui.app
```

## An investigation from zero (per dataset)

FARO is multi-dataset. Drop any CSV with the same 8-column schema into `data/raw/`, then in the TUI:

1. **Datasets** → highlight a dataset → **▶ Process** — runs the deterministic engine (no report yet).
2. **Agent** → **Run Investigation** — the Solver–Critic agent runs **and generates the reports**.
3. **Reports** — technical + executive report for that dataset. **Export → styled HTML → print to PDF.**

```{admonition} A report is never generated before the agent runs
:class: important
The hypotheses, methodology and analysis sections are formulated by the LLM, so the report is produced
as part of the agent execution. Processing a dataset alone yields the deterministic views (Metrics, Case,
Enrichment) but **not** a report.
```

Or via the CLI (chains process → agent → report):

```bash
python scripts/analyze_dataset.py --csv data/raw/idor_mixed_two_clusters.csv
python scripts/analyze_dataset.py --csv data/raw/clean_baseline.csv --no-agent   # deterministic only
```

## Validation datasets

Generate small, deterministic synthetic IDOR datasets (distinct attack behaviours + a benign control):

```bash
python scripts/generate_datasets.py     # writes data/raw/*.csv + a ground-truth key
```

```{admonition} The timestamp trap
:class: warning
The CSV timestamp uses `YYYY-DD-MM` (day in position 2, month in position 3 = only 10/11/12).
`2025-01-12T00:16` = **1 Dec 2025**. FARO parses with `%Y-%d-%mT%H:%M`; a naive `YYYY-MM-DD` parse
misreads half the rows and crashes on the rest.
```

## API keys

All keys are optional — features degrade gracefully without them. Set them in `.env`:

| Key | Used by |
|---|---|
| `ANTHROPIC_API_KEY` | Claude (Solver) |
| `DEEPSEEK_API_KEY` | DeepSeek (Critic) |
| `IPINFO_TOKEN`, `ABUSEIPDB_KEY`, `GREYNOISE_KEY`, `VT_API_KEY`, `ALIENVAULT_KEY`, `SHODAN_KEY` | IP enrichment |

`ALIENVAULT_KEY` is free at [otx.alienvault.com](https://otx.alienvault.com).

## Tests

```bash
pytest -q     # 361 tests
```
