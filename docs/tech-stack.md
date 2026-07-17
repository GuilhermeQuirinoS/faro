# Technology Stack

![Python](https://img.shields.io/badge/Python-3.11-3776AB?logo=python&logoColor=white) ![Polars](https://img.shields.io/badge/Polars-streaming%20ETL-CD792C?logo=polars&logoColor=white) ![DuckDB](https://img.shields.io/badge/DuckDB-SQL%20sandbox-FFF000?logo=duckdb&logoColor=black) ![LangGraph](https://img.shields.io/badge/LangGraph-agent%20graph-1C3C3C?logo=langchain&logoColor=white) ![Claude](https://img.shields.io/badge/Claude-Solver-D97757?logo=anthropic&logoColor=white) ![DeepSeek](https://img.shields.io/badge/DeepSeek-Critic-4D6BFE) ![FastAPI](https://img.shields.io/badge/FastAPI-gateway-009688?logo=fastapi&logoColor=white) ![Textual](https://img.shields.io/badge/Textual-TUI-5A5AFF?logo=textualize&logoColor=white) ![Pydantic](https://img.shields.io/badge/Pydantic-schemas-E92063?logo=pydantic&logoColor=white) ![Docker](https://img.shields.io/badge/Docker-container-2496ED?logo=docker&logoColor=white) ![pytest](https://img.shields.io/badge/tests-361%20passing-brightgreen?logo=pytest&logoColor=white)

| Technology | Role in FARO | Where |
|---|---|---|
| **Python 3.11+** | Language | everywhere |
| **Polars** | Streaming, out-of-core ETL over the 1.18 GB CSV | `faro.forensics.ingest/parse/metrics/detect` |
| **DuckDB** | In-process analytical SQL; read-only sandbox for the agent | `faro.forensics`, agent `query_aggregate_sql` |
| **LangGraph** + **LangChain** | Agent state graph + tool abstraction | `faro.agent.graph/tools` |
| **Claude** (Anthropic) | Solver — investigates via ReAct | `faro.agent.llms` |
| **DeepSeek** | Critic — reviews for missing evidence | `faro.agent.llms` |
| **FastAPI** + **Uvicorn** | Async API gateway with OpenAPI/Swagger | `faro.api` |
| **Pydantic v2** | Request/response schema validation | `faro.api.schemas` |
| **Textual** | Terminal UI (cockpit), API client only | `faro.tui` |
| **httpx** | Async HTTP (API client + enrichment) | `faro.api.client`, `faro.forensics.enrich` |
| **markdown-it-py** | Pure-Python report → HTML export | `scripts/export_reports.py` |
| **Docker** + **compose** | Containerized, portable deployment | `Dockerfile`, `docker-compose.yml` |
| **pytest** | 361-test suite | `tests/` |
| **Sphinx** + **furo** + **MyST** | This documentation | `docs/` |

## Enrichment providers

Threat-intel is pulled from six providers (all optional, all cached to `evidence/enrichment/{ip}.json`):
**ipinfo** (Geo/ASN), **AbuseIPDB** (abuse confidence), **GreyNoise** (internet noise),
**VirusTotal** (reputation), **AlienVault OTX** (threat pulses — free), **Shodan** (open ports/services).

See {doc}`decisions` for why each of these was chosen over the alternatives.
