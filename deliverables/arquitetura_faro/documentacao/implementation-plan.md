# FARO — Plano Mestre & Documento "As-Built" (Investigação Forense IDOR · Prova Técnica DFIR)

![Python](https://img.shields.io/badge/Python-3.11+-3776AB?logo=python&logoColor=white) ![Polars](https://img.shields.io/badge/Polars-streaming%20ETL-CD792C?logo=polars&logoColor=white) ![DuckDB](https://img.shields.io/badge/DuckDB-SQL%20sandbox-FFF000?logo=duckdb&logoColor=black) ![LangGraph](https://img.shields.io/badge/LangGraph-agent%20graph-1C3C3C?logo=langchain&logoColor=white) ![Claude](https://img.shields.io/badge/Claude-Solver-D97757?logo=anthropic&logoColor=white) ![DeepSeek](https://img.shields.io/badge/DeepSeek-Critic-4D6BFE) ![FastAPI](https://img.shields.io/badge/FastAPI-gateway-009688?logo=fastapi&logoColor=white) ![Textual](https://img.shields.io/badge/Textual-TUI-5A5AFF?logo=textualize&logoColor=white) ![Docker](https://img.shields.io/badge/Docker-container-2496ED?logo=docker&logoColor=white) ![pytest](https://img.shields.io/badge/tests-368%20passing-brightgreen?logo=pytest&logoColor=white) ![QA](https://img.shields.io/badge/QA-137%20checks%20passing-success)

> **FARO** é a plataforma forense construída neste projeto. Nasce para o caso IDOR, mas é desenhada
> como ferramenta **multi-ataque e multi-dataset** reutilizável. Arquitetura em camadas:
> **núcleo → API-gateway → UI**. O núcleo (`faro.forensics`) é uma biblioteca determinística; o
> `faro.pipeline` é o motor que a orquestra; o `faro.agent` (LangGraph Solver–Critic) investiga sobre a
> evidência; o `faro.reporting` gera os laudos; a **API (FastAPI)** é o gateway que expõe tudo por HTTP; e
> a **TUI (Textual)** é um **cliente puro da API** — zero lógica de negócio na UI. Os notebooks são
> entregáveis finos que chamam o mesmo `faro.pipeline`.
>
> **Status: as-built.** Este documento começou como blueprint de execução e agora reflete a estrutura
> **final** do projeto (código implementado, containerizado, 368 testes verdes, 137 checks de QA).
> Serve como: (a) Decision Log apresentável, (b) mapa da arquitetura final, (c) explicação ponta-a-ponta
> do que acontece com o dado. A separação **app ↔ entregáveis** foi aplicada: a aplicação containerizável
> vive na raiz (`src/faro` + `scripts` + `reports`); este plano e os demais entregáveis vivem em
> `deliverables/`.
>
> **Documentação oficial (Sphinx):** a documentação canônica do projeto está em `docs/` (construída com
> Sphinx + MyST + Mermaid). Inclui diagramas de arquitetura anotados com stacks tecnológicas, máquina de
> estados do agente, fluxo de dados, metodologia forense, referência de API (autodoc), e documentação de
> QA (plano de testes manuais com 52 cenários + resultados). Gere com `python -m sphinx -b html docs
> docs/_build/html`. Os diagramas neste documento são versões simplificadas; os diagramas canônicos
> estão em `docs/architecture.md` e `docs/agent.md`.

---

## 1. Contexto

**Cenário.** Em 01/jan/2026 o time de Web Application Security detectou uma vulnerabilidade **IDOR**
no endpoint de faturamento da plataforma:
`GET /invoices/search?invoice_id={id}&site_id={site}&authtoken={token}` — que expõe PII de usuários.
A Legal pediu análise forense de **três meses** de logs (`three_months_2025.csv`, ~1.18 GB) para
determinar **se houve exploração e qual foi o alcance**.

**Objetivo do projeto.** Entregar uma investigação forense completa e *reprodutível*: integridade
da evidência, análise técnica (notebooks), um agente GenAI reutilizável e relatórios formais
(sumário executivo + técnico), tudo em um repositório git.

**Achados do profiling exploratório já executado (ground truth do caso).**
O CSV foi perfilado em 3 passadas completas. Fatos estabelecidos:

- **Volume:** 4.478.619 linhas, 8 colunas. Header tem typo original: `http_staus` (preservar como está).
- **ARMADILHA CRÍTICA — formato de data `YYYY-DD-MM`.** O campo `timestamp` é `2025-DD-MMThh:mm`.
  Ex.: `2025-01-12T00:16` = **1º de dezembro de 2025**, não 12/jan. Posição-2 = dia (01–31),
  posição-3 = mês (só 10, 11, 12). Range real: **01/out/2025 → 31/dez/2025** (92 dias), consistente
  com a detecção em 01/jan/2026. Parse obrigatório: `format="%Y-%d-%mT%H:%M"`. Um parse ingênuo
  *misparseia* metade e *quebra* na outra (não existe mês 31). **Isto é achado forense E restrição de engenharia.**
- **Ruído sintético:** ~98% do tráfego é enchimento uniforme (183k req/hora achatado nas 24h,
  31 tokens `ATUSER-ID-*` com ~142k req cada, 4 sites empatados). O sinal do atacante está sobre esse ruído.
- **Dois clusters de ataque (≈76.659 req = 1,7% do total):**

  | | Cluster A — scraping distribuído | Cluster B — abuso de credencial de teste |
  |---|---|---|
  | IPs | 5 dispersos: 73.130.229.200, 216.21.168.27, 74.88.210.56, 204.210.158.207, 24.163.83.34 | 5 no mesmo /24: 181.88.192.16/48/59/87/115 (Telecom Argentina) |
  | Volume | ~12,4k req/IP · **61.961** total | ~2,9k req/IP · **14.698** total |
  | User-Agent | crawler4j, Scrapy/2.3.0, wget | PostmanRuntime/7.25.0 + UAs de browser rotativos |
  | Tokens | 4 contas comprometidas (só aparecem aqui): `mateuser`, `jacintobuyer`, `marcianobuyer`, `mantecoluser` | `TEST-ID-developuser/websectest/websecuser` + amostragem de muitos ATUSER |
  | Temporal | 24h/dia, 92 dias, low-and-slow (máx 4 req/min) | horário comercial (pico 08–18h), 61 dias |
  | Perfil | botnet/scraper distribuído | insider ou credencial de websec vazada |

- **Blast radius / exposição de PII:** acesso **com sucesso** (2xx/304) a **10.199 invoice_id distintos
  de 10.233 no universo (~99,7%)**. Praticamente toda a base de faturas foi raspada.
- **Status:** sucesso = 200/201/202/304; erro = 400/401/406/408.
- **Qualidade de dados:** 9 UAs distintos, alguns com mojibake (`Ê` — corrupção de encoding Latin-1/UTF-8);
  `http_referer` vazio em 10.407 linhas; referer varia entre `/billing`, `google.com` e vazio.
- **IPs suspeitos são faixas reais e roteáveis** → enriquecimento Geo/ASN/threat-intel retorna dados plausíveis.

---

## 2. Decision Log (ADR resumido)

> Formato: Decisão → Alternativas → Justificativa → Consequência. Detalhar em `docs/decisions/ADR-XXX.md`
> (um arquivo por decisão) na execução.

- **ADR-000 — O LLM nunca processa logs crus, apenas agregados determinísticos.**
  *Alternativa:* jogar amostras/linhas no contexto do LLM. *Justificativa:* custo e sobretudo
  **admissibilidade** — todo número no laudo deve ser rastreável a código reproduzível, não a geração
  de modelo. *Consequência:* notebooks emitem Parquet/JSON compactos; agente opera sobre eles. Decisão transversal.
- **ADR-001 — Motor: Polars (ETL/streaming) + DuckDB (query do agente).**
  *Alternativas:* Pandas+chunking, só DuckDB. *Justificativa:* Pandas arrisca OOM em 1.18 GB e exige
  chunking manual (fragiliza reprodutibilidade); Polars faz streaming out-of-core em segundos; DuckDB
  dá ao agente interface SQL parametrizada e *sandboxada*. *Consequência:* dois papéis distintos, não redundância.
- **ADR-002 — Agente: LangGraph + LangChain, dual-LLM Claude + DeepSeek em padrão Solver–Critic,
  orientado a playbooks.** *Alternativas:* LlamaIndex (RAG), SDK puro, single-agent, "dois modelos votam".
  *Justificativa:* requisito é agente *tool-calling reutilizável*, não RAG; LangGraph permite adicionar
  novos tipos de caso sem reescrever o núcleo. Padrões adotados do OpenTriage-Agentic-SOC:
  (a) **playbooks como checklist leve** — cada tipo de ataque é um playbook Markdown (dados, não código)
  que lista *o que* a investigação precisa cobrir (perguntas obrigatórias, evidências a coletar,
  hipóteses-padrão, critérios de severidade) — **não** um script de passos. O LLM decide *como* (quais
  tools, interpretação, novas linhas, veredito). Garante cobertura/reprodutibilidade (admissibilidade) e
  materializa a reutilização multi-ataque sem engessar o raciocínio; (b) **Solver–Critic** — Claude (Solver) investiga
  e gera hipóteses via ReAct; DeepSeek (Critic) revisa procurando lacunas de evidência/falácias antes de
  fechar (mais defensável que voto simples); DeepSeek também faz classificação em massa barata;
  (c) **prompts externalizados** em templates editáveis; (d) **citação de evidência + trace file** — toda
  conclusão cita linha/timestamp; trace grava a cadeia de raciocínio e tool calls. *Consequência:* dois
  provedores com papéis distintos; agente extensível por playbook; saída auditável linha a linha.
- **ADR-003 — Enriquecimento via APIs de segurança online, não GeoIP offline.**
  APIs: ip-api/ipinfo (Geo+ASN — requisito), AbuseIPDB, GreyNoise, VirusTotal/Shodan.
  *Alternativa:* MaxMind offline. *Justificativa:* usuário quer demonstrar integração com ferramentas
  reais de segurança; IPs são faixas roteáveis reais → resultados plausíveis. Apenas ~10 IPs → sem
  problema de rate-limit. *Consequência:* respostas cacheadas em disco (`evidence/enrichment/*.json`)
  para garantir reprodutibilidade apesar da fonte online; chaves via `.env`.
- **ADR-004 — Entregáveis: Markdown + Mermaid como fonte única, export para PDF/DOCX/PPTX.**
  *Alternativa:* DOCX/PPTX nativos. *Justificativa:* repo git limpo e diffável (o repo é entregável e
  demonstra método); export cobre o público de liderança/Legal. *Consequência:* MD é a verdade;
  binários são gerados, nunca editados à mão.
- **ADR-006 — API (FastAPI) é o gateway de serviço; toda UI passa por ela.**
  *Alternativas:* Flask (sync, sem OpenAPI nativo), Django REST (pesado), UI falando direto com o núcleo.
  *Justificativa:* contexto de microserviços na empresa — a API na frente da UI é o padrão cliente-servidor
  mais forte de demonstrar. FastAPI é async (casa com chamadas LLM/intel), gera OpenAPI/Swagger automático
  e valida com Pydantic. A API **reusa a mesma camada `forensics/` + `agent/`** e expõe: (a) análise/scoring
  (`POST /analyze`), (b) **leitura** do caso (GET de métricas/evidence packs/enriquecimento/saídas do agente)
  para alimentar a UI, (c) o agente (`POST /investigate`). *Consequência:* recebe registro(s) de log e
  devolve veredito determinístico (benigno/suspeito/malicioso + cluster + score + sinais + enriquecimento +
  ação recomendada); serve o caso à TUI; containerizável (Dockerfile); nenhuma lógica de negócio na UI.
- **ADR-005 — UI: TUI com Textual, como cliente da API (sem tocar no núcleo).**
  *Alternativas:* prompt_toolkit (REPL-first), urwid/npyscreen (legado), UI acessando artefatos direto.
  *Justificativa:* Textual tem widgets ricos (DataTable, Tabs, Tree, Log) e é async-nativo (chamadas HTTP à
  API não travam a UI). A TUI é **casca de apresentação pura** — fala só com a API (via `httpx`/client),
  não importa `forensics`/`agent` nem lê parquet direto. *Consequência:* separação cliente-servidor limpa;
  a mesma API poderia servir uma web UI amanhã; UI 100% sem lógica de negócio; mantém ADR-000.
- **ADR-007 — Nome/identidade: FARO.** Curto, memorável, temático (faro investigativo), comando `faro`
  limpo e bom como banner ASCII; genérico o bastante para escalar de IDOR a multi-ataque.

**Decisões adicionais tomadas na construção (as-built):**

- **ADR-008 — Multi-caso por conteúdo (SHA-256), não por nome.** Cada dataset é identificado pelo hash do
  conteúdo (`faro.workspace`); artefatos arquivados em `evidence/cases/{id}/`; o caso ativo vive nos dirs
  usuais de `evidence/` via *archive/restore* (leitores/escritores ficam iguais). *Por quê:* permite testar
  a app em N datasets sem mudar código, e re-importar o mesmo arquivo é reconhecido e reusado (sem re-rodar).
- **ADR-009 — Detecção NÃO-supervisionada (sem answer-leakage).** `detect.py` não tem nenhum IP/token/nº de
  clusters hard-coded: deriva tokens suspeitos por razão-de-ferramenta, pontua IPs por anomalia e descobre
  clusters por *componentes conexos* (mesmo /24 **ou** token suspeito compartilhado). O **número de clusters
  emerge dos dados** (0, 1, N). *Por quê:* um detector que "já sabe a resposta" não é forense; a validação
  contra o ground truth é feita à parte (`validate_against_known`), nunca produz o resultado.
- **ADR-010 — Relatório gerado *dentro* da execução do agente, nunca antes.** `faro.reporting.render_reports`
  só escreve os laudos quando existe análise do LLM para o dataset ativo; caso contrário limpa relatórios
  obsoletos. *Por quê:* as seções de hipótese/metodologia/análise são formuladas pela IA — um laudo sem elas
  seria enganoso. Determinístico (métricas, blast radius) fica disponível nas outras telas antes disso.
- **ADR-011 — Export pure-Python (sem npm/Pandoc).** O export dos relatórios usa `markdown-it-py` (já
  vem com o Textual) para gerar **HTML estilizado e imprimível** (→ PDF pelo navegador). PDF/DOCX diretos só
  se o Pandoc estiver presente (opcional). *Por quê:* zero dependência externa obrigatória → roda em qualquer
  ambiente; a versão anterior (Marp) exigia `npm install`.
- **ADR-012 — Separação app ↔ entregáveis + containerização.** A raiz é só a aplicação; entregáveis da
  atividade (plano, notebooks, slides, diagramas, ADRs) vivem em `deliverables/` e são excluídos da imagem
  via `.dockerignore`. *Por quê:* ao entregar, a aplicação vai containerizada e autossuficiente; os demais
  arquivos seguem à parte.

**Evolução multi-vulnerabilidade (as-built parcial — ADR-013 a 018):**

- **ADR-013 a 018 — arquitetura de detectores plugáveis.** O FARO foi generalizado de "só IDOR" para uma
  plataforma onde cada vulnerabilidade é um *plugin* determinístico que implementa um contrato `Detector`
  (`features → score → cluster → blast_radius`) sobre um esqueleto compartilhado (`detectors/_shared/`:
  automação, scoring robusto, union-find). Um *registry* seleciona os detectores aplicáveis; o pipeline roda
  cada um e grava packs em `evidence/evidence_packs/{detector}/`; o grafo do agente virou
  `route → subgraph Solver–Critic (por detector) → correlate → compose`. **Estado:** o IDOR é o primeiro (e
  único) detector implementado; as costuras operam em N=1 e são testadas em N=2 com um detector fake. `detect.py`
  permanece como *shim* de retrocompatibilidade; o ground truth (blast 10.199) é o *gate* de não-regressão.
  Racional completo e mapa de execução em [`multi-vuln-refactor-plan.md`](multi-vuln-refactor-plan.md); prompts
  de construção em [`refactor-prompts.md`](refactor-prompts.md); ADRs detalhados em `docs/decisions.md`.

### 2b. Racional das stacks — "por que isto e não aquilo"

| Camada | Escolhido | Alternativas descartadas | Motivo decisivo |
|---|---|---|---|
| ETL / dados | **Polars** (streaming) | Pandas + chunking, Dask, Spark | Out-of-core em segundos sobre 1.18 GB com RAM baixa; sem cluster; API expressiva e determinística. Pandas arriscava OOM. |
| Query do agente | **DuckDB** | SQLite, Pandas.query | SQL analítico *in-process*, lê Parquet direto, **sandbox read-only** para o agente (SELECT parametrizado). |
| Orquestração do agente | **LangGraph** | SDK puro, LlamaIndex (RAG), CrewAI/AutoGen | Requisito é *tool-calling reutilizável*, não RAG; grafo de estado explícito (triagem→solver→critic) e extensível por playbook sem reescrever núcleo. |
| Papéis de LLM | **Claude (Solver) + DeepSeek (Critic)** | 1 modelo só; "2 modelos votam" | Solver–Critic é mais defensável que voto: o Critic caça lacunas de evidência antes de fechar. DeepSeek é barato para a crítica/classificação em massa. |
| Gateway | **FastAPI** | Flask (sync), Django REST (pesado) | Async (casa com LLM/intel), OpenAPI/Swagger automático, validação Pydantic. UI 100% desacoplada. |
| UI | **Textual (TUI)** | Web (React), prompt_toolkit, urwid | Widgets ricos (DataTable/Tabs/Markdown), async-nativo, roda no terminal (bom para DFIR/servidor), cliente HTTP puro. |
| Enriquecimento | **APIs online** (ipinfo, AbuseIPDB, GreyNoise, VirusTotal, **AlienVault OTX**, Shodan) | MaxMind GeoIP offline | Demonstra integração com ferramentas reais; IPs são faixas roteáveis → dados plausíveis; cache em disco garante reprodutibilidade. |
| Entregáveis | **Markdown + Mermaid** (fonte única) | DOCX/PPTX nativos | Repo git diffável (o repo é entregável); export gerado, nunca editado à mão. |
| Container | **Docker + compose** | venv only, Nix | Roda em qualquer ambiente com um comando; volumes para data/evidence/reports. |
| Docs | **Sphinx** | MkDocs, docstrings soltos | Padrão "oficial" Python; `autodoc`/`autosummary` gera a referência de API a partir dos docstrings. |

---

## 3. Arquitetura do repositório

A raiz é **só a aplicação** (containerizável); os entregáveis da atividade ficam isolados em
`deliverables/`. `reports/` fica na app por ser saída de runtime.

```
faro/                                   # raiz = APLICAÇÃO (o que é containerizado)
├── src/faro/                           # pacote Python `faro`
│   ├── forensics/                      #   NÚCLEO determinístico (Polars streaming + DuckDB)
│   │   └── ingest · parse · metrics · detect · enrich · pack · integrity
│   ├── pipeline.py                     #   motor de análise que orquestra o núcleo (multi-caso)
│   ├── workspace.py                    #   multi-caso: archive/restore/registry por SHA-256 do conteúdo
│   ├── agent/                          #   AGENTE LangGraph Solver–Critic
│   │   ├── graph.py · tools.py · llms.py · trace.py · run.py
│   │   ├── playbooks/  (idor.md · account_takeover.md · scraping.md)   ← "o quê" investigar
│   │   └── prompts/    (solver.md · critic.md)                          ← "como" raciocinar
│   ├── reporting.py                    #   gera os laudos do dataset ATIVO (só após o agente rodar)
│   ├── api/                            #   GATEWAY FastAPI: main · schemas · service · client
│   └── tui/                            #   COCKPIT Textual (cliente puro da API): app · api_client · screens/
├── scripts/                            # tooling: run_pipeline · analyze_dataset · generate_datasets
│                                       #          · build_reports · export_reports · gen_manifest · reenrich
├── reports/                            # laudos GERADOS (runtime — parte da app)
├── data/raw/                           # datasets .csv (gitignored)
├── evidence/                           # artefatos determinísticos + agente (runtime) + custódia
│   ├── aggregates/ · evidence_packs/ · enrichment/ · agent_runs/ · cases/
│   └── manifest.sha256 · chain_of_custody.md · registry.json
├── tests/                              # suíte pytest (361 testes)
├── docs/                               # DOCUMENTAÇÃO OFICIAL (Sphinx)
├── deliverables/                       # ENTREGÁVEIS da atividade — NÃO fazem parte da app
│   ├── implementation-plan.md          #   este documento (plano + as-built + decision log)
│   ├── notebooks/  (01_ingest · 02_analysis — finos: chamam faro.pipeline)
│   ├── diagrams/ · slides/ · decisions/ · build-prompts.md
├── Dockerfile · docker-compose.yml · .dockerignore     # containerização (exclui deliverables/docs/tests)
├── pyproject.toml · requirements.txt · .env.example
└── README.md
```

> **Fronteira de empacotamento:** o `.dockerignore` exclui `deliverables/`, `docs/`, `tests/`, `data/`
> e `evidence/` da imagem — o container carrega **apenas** `src/faro` + `scripts` + `reports`. Assim a
> aplicação viaja sozinha; os entregáveis seguem à parte.

---

## 3b. Diagrama completo do sistema

Fluxo ponta a ponta do FARO: um núcleo determinístico alimenta a evidência, que alimenta o agente
GenAI e os três frontends. Setas tracejadas = enriquecimento/citação; blocos de evidência são a fronteira
que o LLM enxerga (ADR-000: o agente nunca toca no CSV cru).

```mermaid
flowchart TB
    CSV["📄 data/raw/*.csv<br/>(ex.: three_months_2025.csv · 1.18 GB · out–dez/2025)"]

    subgraph PIPE["⚙️ faro.pipeline — motor de análise (multi-caso via faro.workspace)"]
      direction TB
      subgraph CORE["🧠 NÚCLEO faro.forensics · Polars + DuckDB"]
          direction LR
          ING["ingest<br/>streaming + schema"]
          PAR["parse<br/>YYYY-DD-MM + URI"]
          MET["metrics<br/>agregados Tarefa 2"]
          DET["detect<br/>NÃO-supervisionado<br/>(clusters emergem)"]
          ENR["enrich<br/>CachedEnricher"]
          ING --> PAR --> MET & DET & ENR
      end
    end

    subgraph EXT["🌐 Intel externa (via enrich)"]
        direction LR
        IPI["ipinfo · Geo/ASN"]; ABU["AbuseIPDB"]; GRY["GreyNoise"]
        VTS["VirusTotal"]; ALV["AlienVault OTX"]; SHO["Shodan"]
    end

    subgraph EVID["🔒 EVIDÊNCIA — fronteira ADR-000 (o LLM só vê ISTO)"]
        direction LR
        CLEAN["clean.parquet"]; AGG["aggregates/*.parquet"]
        ENRC["enrichment/*.json"]; PACKS["evidence_packs/*.json"]
    end

    subgraph AGENT["🤖 faro.agent — LangGraph Solver–Critic (playbook-driven)"]
        direction LR
        PB["playbook.md<br/>(o quê investigar)"]
        SOLV["Solver · Claude<br/>ReAct + tools + citação"]
        CRIT["Critic · DeepSeek<br/>caça lacunas"]
        OUTA["summary.json<br/>findings · hypotheses · timeline · trace"]
        PB --> SOLV --> CRIT --> SOLV
        CRIT --> OUTA
    end

    REPT["📑 faro.reporting<br/>technical + executive report<br/>(GATED: só após o agente)"]

    subgraph SVC["🔌 faro.api — GATEWAY FastAPI (toda UI passa aqui)"]
        API["/analyze · /pipeline · /metrics · /suspects<br/>/investigate · /agent/summary · /datasets"]
    end

    TUI["🖥️ faro.tui — Textual (cliente puro da API)"]
    NB["📓 deliverables/notebooks<br/>(finos — chamam faro.pipeline)"]

    CSV --> ING
    ENR -. consulta .-> EXT
    PAR --> CLEAN
    MET --> AGG
    DET --> AGG
    ENR --> ENRC
    AGG --> PACKS
    ENRC --> PACKS

    PACKS ==>|"único input do LLM"| SOLV
    ENRC -. contexto .-> SOLV
    OUTA --> REPT

    PIPE --> API
    EVID --> API
    OUTA --> API
    REPT --> API
    API <--> TUI
    PIPE -. reusa .- NB

    classDef ev fill:#fef3c7,stroke:#d97706,color:#0f172a;
    classDef ag fill:#ede9fe,stroke:#7c3aed,color:#0f172a;
    class CLEAN,AGG,ENRC,PACKS ev;
    class PB,SOLV,CRIT,OUTA ag;
```

**Versão renderizada (imagem SVG).** O SVG abaixo é a versão-imagem do diagrama (renderiza em viewers com
SVG inline, ex.: VS Code preview; exportável a PNG para slides). É a "arte" do sistema em camadas.

<details><summary>▶ SVG do sistema (clique para expandir)</summary>

```svg
<svg viewBox="0 0 680 664" xmlns="http://www.w3.org/2000/svg" role="img" font-family="sans-serif">
  <title>Arquitetura do sistema FARO</title>
  <desc>Fluxo em camadas: CSV de origem, núcleo forensics (Polars/DuckDB), APIs externas de intel,
  artefatos de evidência, agente LangGraph Solver-Critic, três frontends e entregáveis.</desc>
  <defs>
    <marker id="ar" markerWidth="9" markerHeight="9" refX="6.5" refY="3" orient="auto">
      <path d="M0,0 L6.5,3 L0,6 Z" fill="#94a3b8"/></marker>
  </defs>
  <!-- 1 ORIGEM -->
  <text x="30" y="20" font-size="11" font-weight="600" fill="#64748b">1 · ORIGEM &amp; INTEGRIDADE</text>
  <rect x="30" y="28" width="400" height="46" rx="8" fill="#e2e8f0" stroke="#64748b"/>
  <text x="230" y="49" text-anchor="middle" font-size="12.5" font-weight="700" fill="#0f172a" font-family="monospace">three_months_2025.csv</text>
  <text x="230" y="64" text-anchor="middle" font-size="9.5" fill="#334155">1.18 GB · 4.48M linhas · out–dez 2025</text>
  <rect x="446" y="28" width="204" height="46" rx="8" fill="#e2e8f0" stroke="#64748b"/>
  <text x="548" y="49" text-anchor="middle" font-size="12" font-weight="700" fill="#0f172a">🔒 manifest.sha256</text>
  <text x="548" y="64" text-anchor="middle" font-size="9.5" fill="#334155">cadeia de custódia</text>
  <line x1="430" y1="51" x2="444" y2="51" stroke="#94a3b8" stroke-width="1.5" stroke-dasharray="4 3" marker-end="url(#ar)"/>
  <line x1="230" y1="74" x2="230" y2="100" stroke="#94a3b8" stroke-width="1.6" marker-end="url(#ar)"/>
  <!-- 2 NUCLEO -->
  <text x="30" y="94" font-size="11" font-weight="600" fill="#64748b">2 · NÚCLEO — faro.forensics (Polars + DuckDB)</text>
  <g font-size="12" font-weight="700" font-family="monospace" fill="#0f172a">
    <rect x="29" y="102" width="118" height="48" rx="8" fill="#dbeafe" stroke="#2563eb"/><text x="88" y="131" text-anchor="middle">ingest</text>
    <rect x="155" y="102" width="118" height="48" rx="8" fill="#dbeafe" stroke="#2563eb"/><text x="214" y="131" text-anchor="middle">parse</text>
    <rect x="281" y="102" width="118" height="48" rx="8" fill="#dbeafe" stroke="#2563eb"/><text x="340" y="131" text-anchor="middle">metrics</text>
    <rect x="407" y="102" width="118" height="48" rx="8" fill="#dbeafe" stroke="#2563eb"/><text x="466" y="131" text-anchor="middle">detect</text>
    <rect x="533" y="102" width="118" height="48" rx="8" fill="#dbeafe" stroke="#2563eb"/><text x="592" y="131" text-anchor="middle">enrich</text>
  </g>
  <line x1="592" y1="150" x2="592" y2="176" stroke="#94a3b8" stroke-width="1.5" stroke-dasharray="4 3" marker-end="url(#ar)"/>
  <line x1="284" y1="150" x2="284" y2="248" stroke="#94a3b8" stroke-width="1.6" marker-end="url(#ar)"/>
  <!-- 3 APIS -->
  <text x="30" y="170" font-size="11" font-weight="600" fill="#64748b">3 · APIs EXTERNAS DE INTEL (via enrich)</text>
  <g font-size="11.5" font-weight="600" fill="#0f172a">
    <rect x="380" y="178" width="128" height="40" rx="8" fill="#ccfbf1" stroke="#0d9488"/><text x="444" y="203" text-anchor="middle">ipinfo · Geo+ASN</text>
    <rect x="516" y="178" width="134" height="40" rx="8" fill="#ccfbf1" stroke="#0d9488"/><text x="583" y="203" text-anchor="middle">AbuseIPDB</text>
    <rect x="380" y="222" width="128" height="34" rx="8" fill="#ccfbf1" stroke="#0d9488"/><text x="444" y="243" text-anchor="middle">GreyNoise</text>
    <rect x="516" y="222" width="134" height="34" rx="8" fill="#ccfbf1" stroke="#0d9488"/><text x="583" y="243" text-anchor="middle">VirusTotal · Shodan</text>
  </g>
  <!-- 4 EVIDENCIA -->
  <text x="30" y="272" font-size="11" font-weight="600" fill="#64748b">4 · EVIDÊNCIA — fronteira que o LLM enxerga (ADR-000)</text>
  <g font-family="monospace" font-weight="700" fill="#0f172a">
    <rect x="30" y="280" width="200" height="46" rx="8" fill="#fef3c7" stroke="#d97706"/><text x="130" y="301" text-anchor="middle" font-size="11.5">aggregates .parquet</text><text x="130" y="316" text-anchor="middle" font-size="9" font-weight="400" font-family="sans-serif" fill="#334155">métricas Tarefa 2</text>
    <rect x="240" y="280" width="200" height="46" rx="8" fill="#fef3c7" stroke="#d97706"/><text x="340" y="301" text-anchor="middle" font-size="11.5">evidence_packs .json</text><text x="340" y="316" text-anchor="middle" font-size="9" font-weight="400" font-family="sans-serif" fill="#334155">input do agente</text>
    <rect x="450" y="280" width="200" height="46" rx="8" fill="#fef3c7" stroke="#d97706"/><text x="550" y="301" text-anchor="middle" font-size="11.5">enrichment cache</text><text x="550" y="316" text-anchor="middle" font-size="9" font-weight="400" font-family="sans-serif" fill="#334155">respostas das APIs</text>
  </g>
  <line x1="583" y1="256" x2="550" y2="279" stroke="#94a3b8" stroke-width="1.5" stroke-dasharray="4 3" marker-end="url(#ar)"/>
  <line x1="340" y1="326" x2="340" y2="352" stroke="#94a3b8" stroke-width="1.6" marker-end="url(#ar)"/>
  <!-- 5 AGENTE -->
  <text x="30" y="346" font-size="11" font-weight="600" fill="#64748b">5 · AGENTE — LangGraph Solver–Critic (playbooks)</text>
  <g font-size="11.5" font-weight="700" fill="#0f172a">
    <rect x="28" y="354" width="150" height="52" rx="8" fill="#ede9fe" stroke="#7c3aed"/><text x="103" y="378" text-anchor="middle">playbooks .md</text><text x="103" y="393" text-anchor="middle" font-size="9" font-weight="400" fill="#334155">idor · ato · scraping</text>
    <rect x="186" y="354" width="150" height="52" rx="8" fill="#ede9fe" stroke="#7c3aed"/><text x="261" y="378" text-anchor="middle">Solver · Claude</text><text x="261" y="393" text-anchor="middle" font-size="9" font-weight="400" fill="#334155">ReAct + citação</text>
    <rect x="344" y="354" width="150" height="52" rx="8" fill="#ede9fe" stroke="#7c3aed"/><text x="419" y="378" text-anchor="middle">Critic · DeepSeek</text><text x="419" y="393" text-anchor="middle" font-size="9" font-weight="400" fill="#334155">revisa evidência</text>
    <rect x="502" y="354" width="150" height="52" rx="8" fill="#ede9fe" stroke="#7c3aed"/><text x="577" y="375" text-anchor="middle">findings · timeline</text><text x="577" y="390" text-anchor="middle" font-size="9" font-weight="400" fill="#334155">+ trace file</text>
  </g>
  <line x1="178" y1="380" x2="185" y2="380" stroke="#94a3b8" stroke-width="1.6" marker-end="url(#ar)"/>
  <line x1="336" y1="380" x2="343" y2="380" stroke="#94a3b8" stroke-width="1.6" marker-end="url(#ar)"/>
  <line x1="494" y1="380" x2="501" y2="380" stroke="#94a3b8" stroke-width="1.6" marker-end="url(#ar)"/>
  <line x1="340" y1="406" x2="340" y2="432" stroke="#94a3b8" stroke-width="1.6" marker-end="url(#ar)"/>
  <!-- 6 FRONTENDS -->
  <text x="30" y="426" font-size="11" font-weight="600" fill="#64748b">6 · API — GATEWAY DE SERVIÇO (FastAPI) · toda UI passa por ela</text>
  <g font-weight="700" fill="#0f172a">
    <rect x="30" y="432" width="150" height="48" rx="8" fill="#dcfce7" stroke="#16a34a"/><text x="105" y="453" text-anchor="middle" font-size="11.5">📓 Notebooks</text><text x="105" y="468" text-anchor="middle" font-size="8.5" font-weight="400" fill="#334155">produz evidência</text>
    <rect x="200" y="432" width="450" height="48" rx="8" fill="#e0f2fe" stroke="#0284c7"/><text x="425" y="452" text-anchor="middle" font-size="12.5">API · FastAPI (gateway)</text><text x="425" y="468" text-anchor="middle" font-size="9" font-weight="400" fill="#334155" font-family="monospace">POST /analyze · GET métricas/packs · POST /investigate</text>
  </g>
  <line x1="425" y1="480" x2="425" y2="506" stroke="#94a3b8" stroke-width="1.6" marker-end="url(#ar)"/>
  <!-- 7 UI -->
  <text x="30" y="500" font-size="11" font-weight="600" fill="#64748b">7 · UI — cockpit Textual (CLIENTE da API)</text>
  <g font-weight="700" fill="#0f172a">
    <rect x="200" y="506" width="450" height="44" rx="8" fill="#dcfce7" stroke="#16a34a"/><text x="425" y="527" text-anchor="middle" font-size="12.5">TUI · Textual</text><text x="425" y="542" text-anchor="middle" font-size="9" font-weight="400" fill="#334155">consome a API via HTTP — zero lógica de negócio</text>
  </g>
  <!-- 8 ENTREGAVEIS -->
  <text x="30" y="574" font-size="11" font-weight="600" fill="#64748b">8 · ENTREGÁVEIS</text>
  <g font-size="12" font-weight="700" fill="#0f172a">
    <rect x="30" y="580" width="300" height="44" rx="8" fill="#ffe4e6" stroke="#e11d48"/><text x="180" y="601" text-anchor="middle">reports .md — exec + técnico</text><text x="180" y="616" text-anchor="middle" font-size="9" font-weight="400" fill="#334155">+ diagrams · slides</text>
    <rect x="350" y="580" width="300" height="44" rx="8" fill="#ffe4e6" stroke="#e11d48"/><text x="500" y="606" text-anchor="middle">export PDF · DOCX · PPTX</text>
  </g>
  <line x1="105" y1="480" x2="105" y2="580" stroke="#94a3b8" stroke-width="1.5" marker-end="url(#ar)"/>
  <line x1="330" y1="602" x2="349" y2="602" stroke="#94a3b8" stroke-width="1.6" marker-end="url(#ar)"/>
</svg>
```

</details>

---

## 3c. O que acontece com o dado — ponta a ponta

> Esta é a resposta à pergunta "o que exatamente é feito com o dado até a etapa final". O princípio
> transversal (**ADR-000**) é a chave: **o LLM nunca vê uma linha de log crua** — só agregados
> determinísticos. Todo número do laudo nasce de código reproduzível.

### Ciclo de vida do dado

```mermaid
flowchart LR
    A["1 · CSV cru<br/>data/raw/*.csv"] --> B["2 · Integridade<br/>SHA-256 + custódia"]
    B --> C["3 · Limpeza<br/>parse YYYY-DD-MM<br/>extração URI · clean.parquet"]
    C --> D["4 · Métricas determinísticas<br/>Polars/DuckDB · aggregates/*.parquet"]
    C --> E["5 · Detecção NÃO-supervisionada<br/>tokens derivados · anomalia · componentes conexos"]
    D --> F["6 · Evidence packs<br/>JSON compactos por IP/cluster/token/timeline"]
    E --> F
    G["Intel externa<br/>(6 APIs, cache)"] -.-> F
    F ==>|"ÚNICO input do LLM"| H["7 · Agente Solver–Critic<br/>hipóteses · findings · timeline"]
    H --> I["8 · Laudos<br/>técnico + executivo (gated)"]
```

| Etapa | Módulo | Entra | Sai | Determinístico? |
|---|---|---|---|---|
| 1–2 Integridade | `forensics.integrity` | CSV | `manifest.sha256`, custódia | ✅ |
| 3 Limpeza | `forensics.ingest`+`parse` | CSV (streaming) | `clean.parquet` (+colunas `ts,date,hour,invoice_id,site_id,authtoken`) | ✅ |
| 4 Métricas | `forensics.metrics` | `clean.parquet` | `aggregates/*.parquet` (top IPs, status×IP, tokens, invoices, site, volumetria) | ✅ |
| 5 Detecção | `forensics.detect` | `clean.parquet` | clusters descobertos + blast radius (nº de clusters **emerge**) | ✅ |
| 6 Enriquecimento | `forensics.enrich` | IPs suspeitos | `enrichment/{ip}.json` (cache) | ✅ (fonte online, cacheada) |
| 6 Packs | `forensics.pack` | agregados+detecção+enrich | `evidence_packs/*.json` | ✅ |
| 7 Agente | `agent.graph` | **só os packs** | `summary.json` (hipóteses/findings/timeline) | ❌ (LLM, mas cita evidência) |
| 8 Laudos | `reporting` | packs + `summary.json` | `reports/*.md` | híbrido (determinístico + narrativa IA) |

### O que EXATAMENTE chega ao agente (a fronteira ADR-000)

O agente recebe **apenas** os `evidence_packs/*.json` (nunca o CSV, nunca linhas cruas):

- **`case_summary.json`** — dataset (hash, linhas, range, invoices), blast radius, resumo de clusters.
- **`clusters.json`** — por cluster descoberto: IPs, tokens, janela temporal, padrão, blast radius.
- **`ip_profiles.json`** — features por IP suspeito (tool_ratio, rpm, dias ativos, tokens, subnet) + enrich.
- **`tokens.json`** — tokens por frequência, tipo (normal/test/compromised) e risco.
- **`timeline_events.json`** — marcos (início/fim, primeiro/último de cada cluster, picos).

Cada campo carrega uma chave `source` que aponta ao artefato determinístico de origem — o agente **cita**,
não inventa. As *tools* do agente (`get_top_ips`, `get_cluster_summary`, `get_ip_profile`, `get_timeline`,
`query_aggregate_sql` read-only via DuckDB) leem esses mesmos artefatos — nenhuma fabrica número.

### Processo de análise do agente (Solver–Critic)

```mermaid
flowchart LR
    T["Triagem<br/>carrega playbook +<br/>evidence_summary"] --> S1["Solver · Claude<br/>ReAct: chama tools,<br/>gera hipóteses citando evidência"]
    S1 --> CR["Critic · DeepSeek<br/>procura lacunas de evidência,<br/>falácias, achados sem fonte"]
    CR -->|"pede refino"| S1
    CR -->|"aprova"| CP["Compose<br/>answer · methodology · analysis<br/>findings · hypotheses · timeline"]
    CP --> P["Persiste summary.json<br/>+ trace (cadeia + tool calls)"]
    P --> R["reporting: gera laudos"]
```

O **Critic** é o que torna o resultado defensável: em vez de "dois modelos votam", o DeepSeek revisa o
raciocínio do Claude buscando **evidência ausente** antes de fechar (máx. 2 iterações). Toda conclusão
é rastreável até a linha/artefato via o **trace file**.

### Proveniência dos playbooks — "de onde saem esses passos?"

Os passos de investigação **não** são inventados ad-hoc nem hard-coded no código: vêm de um **playbook**
Markdown (`agent/playbooks/*.md`), inspirado no padrão do **OpenTriage-Agentic-SOC** (runbooks de triagem
de SOC como *dados*, não como script). Cada playbook é um **checklist leve** que define a *cobertura* da
investigação — **o quê**, não **o como**:

- **`> **Objective:**`** — a linha que *dirige* a investigação (na TUI, escolher o playbook É a pergunta).
- **Perguntas obrigatórias** — o que o laudo precisa responder (ex.: houve acesso não-autorizado? qual o
  blast radius? qual a origem do vazamento de token?).
- **Evidências a coletar** — quais packs/métricas consultar.
- **Hipóteses-padrão** — linhas de investigação a considerar (scraping distribuído, credencial de teste,
  vazamento de token, insider, sem-exploração…).
- **Critérios de severidade** — como classificar.

O playbook **não** lista passos prescritivos nem diz quais *tools* chamar — isso fica com o LLM (ReAct).
Assim, garante-se **cobertura e reprodutibilidade** (admissibilidade) sem engessar o raciocínio, e a
reutilização multi-ataque é literal: **um novo tipo de caso = um novo `.md`**, sem tocar no código.
Fontes/inspiração: OpenTriage-Agentic-SOC (playbooks-como-dados + Solver/Critic), templates DFIR
(`incident-report-template`) para a estrutura do laudo, e o padrão ReAct para o loop tool-calling.

---

## 4. Breakdown de tasks (fonte dos prompts)

> Ordem de dependência. Tarefas 2 e 3 do enunciado (código) primeiro; relatórios por último.
> Cada task abaixo é escopada para virar um prompt autocontido. Critérios de aceitação inclusos.

### EPIC 0 — Scaffold, integridade e cadeia de custódia
- **T0.1** Criar estrutura de pastas + `requirements.txt`/`pyproject.toml` + `.gitignore` (ignorar `data/raw`,
  `.env`, `__pycache__`, checkpoints de notebook) + `.env.example` (chaves: `ANTHROPIC_API_KEY`,
  `DEEPSEEK_API_KEY`, `IPINFO_TOKEN`, `ABUSEIPDB_KEY`, `GREYNOISE_KEY`, `VT_API_KEY`, `SHODAN_KEY`).
- **T0.2** `evidence/`: gerar `manifest.sha256` do CSV (hash SHA-256), template de `chain_of_custody.md`
  (quem/quando/como coletou, hash na aquisição, ambiente). *Aceite:* hash reproduzível documentado.
- **T0.3** README com passo-a-passo de reprodução (setup env, ordem dos notebooks, como rodar o agente).

### EPIC 1 — Ingestão, integridade e validação (→ `notebooks/01`, `src/forensics/ingest.py`, `parse.py`)
- **T1.1** `ingest.py`: leitura via **Polars LazyFrame/scan_csv streaming**; validar schema (8 colunas,
  nomes exatos incl. `http_staus`), contar linhas, detectar linhas malformadas. *Aceite:* processa 1.18 GB
  com pico de RAM < 3 GB; retorna relatório de integridade.
- **T1.2** `parse.py`: **parse do timestamp com `%Y-%d-%mT%H:%M`**; documentar e testar a armadilha
  (linhas que um parse ingênuo quebraria). Derivar colunas `date`, `hour`, `weekday`. *Aceite:* teste
  unitário provando que `2025-01-12T00:16` → 2025-12-01 00:16; range resultante = out–dez/2025.
- **T1.3** `parse.py`: extrair `invoice_id`, `site_id`, `authtoken` da `http_uri` (query string) de forma
  vetorizada. Normalizar `http_referer` vazio. Sinalizar mojibake em `http_user_agent`. *Aceite:* colunas
  extraídas sem perda; contagem de nulos reportada.
- **T1.4** `notebooks/01`: orquestra T1.1–T1.3, documenta integridade + o achado do timestamp + qualidade
  de dados, e persiste um dataset limpo em `evidence/aggregates/clean.parquet`. Reprodutível de ponta a ponta.

### EPIC 2 — Análise forense / métricas exigidas (→ `notebooks/02`, `metrics.py`, `enrich.py`, `detect.py`)
- **T2.1** `metrics.py` — entregar TODOS os itens da Tarefa 2 sobre o endpoint `/invoices/search`:
  Top 20 IPs por nº de requisições; distribuição de `http_staus` por IP; Top 10 authtokens; nº de
  `invoice_id` únicos; site (`site_id`) mais afetado; volumetria temporal. *Aceite:* cada métrica em
  Parquet/CSV em `evidence/aggregates/`.
- **T2.2** `enrich.py` — inspiração: `IP-Enrichment-Python`. Classe `CachedEnricher` com um client por API
  (ipinfo: ASN/org/geo; AbuseIPDB: confidence score/país; GreyNoise: classification/noise; VirusTotal:
  malicious detections/reputation; Shodan: portas/serviços). Chaves via `.env` (python-dotenv);
  **cache em `evidence/enrichment/{ip}.json`** + CSV consolidado; rodar sobre os ~10 IPs suspeitos + Top 20.
  *Aceite:* saída unificada por IP (source-keyed); tabela Top países/ASNs; degrada graciosamente se faltar
  chave ou API falhar (log claro, sem quebrar o pipeline).
- **T2.3** `detect.py` — heurísticas que separam sinal de ruído e rotulam os clusters: UA de ferramenta,
  volume/IP, cadência (req/min, cobertura horária), tokens de teste vs. comprometidos, agrupamento por /24.
  Calcular **blast radius** (invoices distintos com sucesso por cluster e no total). *Aceite:* reproduz os
  números do ground truth (Cluster A ≈61.961; B ≈14.698; 10.199 invoices comprometidos).
- **T2.4** `notebooks/02` — orquestra T2.1–T2.3, com visualizações (volumetria temporal, heatmap hora×dia,
  status por IP) e a seção "**gaps de visibilidade**" (o que estes logs NÃO respondem: corpo das respostas/
  tamanho de payload exfiltrado, autenticação real por trás do token, sessão, geolocalização confiável,
  WAF/rate-limit; quais fontes pedir: logs de auth, logs de app/DB, NetFlow, WAF).
- **T2.5** Emitir **evidence packs JSON** compactos (`evidence/evidence_packs/*.json`) — agregados por IP/
  cluster/token/timeline — que serão o *único* input do agente (materializa ADR-000).

### EPIC 3 — Agente GenAI (→ `src/faro/agent/*`) — inspiração: agent-service-toolkit + OpenTriage-Agentic-SOC
> O agente DEVE produzir resultado concreto e versionado: (a) classificação/resumo de padrões,
> (b) achados + linhas de investigação ranqueadas, (c) timeline técnica — a partir dos evidence packs.
> Adota Solver–Critic + playbooks + prompts externalizados + citação de evidência (ver ADR-002).
- **T3.1** `tools.py` — ferramentas determinísticas (LangChain tools) sobre os evidence packs e DuckDB:
  `get_top_ips`, `get_status_by_ip`, `get_ip_enrichment`, `get_cluster_summary`, `get_timeline`,
  `query_aggregate_sql` (SQL parametrizado read-only). *Aceite:* toda tool retorna número determinístico;
  nenhuma inventa dados; toda resposta traz referência (linha/pack) para citação.
- **T3.2** `playbooks/` + loader — playbook como **checklist leve** em Markdown (o "o quê", não o "como"):
  perguntas obrigatórias, evidências a coletar, hipóteses-padrão e critérios de severidade. **Não** listar
  passos prescritivos nem dizer quais tools chamar — isso fica com o LLM. Escrever `idor.md` (cobrir:
  separar acesso autorizado × não-autorizado a invoice_id, identificar clusters, medir blast radius,
  hipóteses de origem do vazamento de token) + esqueleto de `account_takeover.md`/`scraping.md`.
  *Aceite:* trocar o playbook muda a *cobertura* da investigação sem alterar código; o agente ainda
  raciocina livremente sobre tools e interpretação.
- **T3.3** `prompts/` + `llms.py` — templates externalizados (`solver.md`, `critic.md`) com substituição de
  variáveis; wrappers Claude (Solver) e DeepSeek (Critic + classificação em massa). *Aceite:* editar prompt
  não requer mudança de código.
- **T3.4** `graph.py` — grafo LangGraph: **triagem → Solver (ReAct: investiga via tools + playbook, gera
  hipóteses citando evidência) → Critic (revisa lacunas/falácias, pede refino) → construção de timeline →
  redação**. Estado compartilhado; extensível por playbook. *Aceite:* rodar ponta-a-ponta gera
  `findings.json`, `hypotheses.md`, `timeline.md` (+ Mermaid).
- **T3.5** `trace.py` — grava trace file (cadeia de raciocínio + tool calls + evidências citadas) por
  execução, em `evidence/agent_runs/`. *Aceite:* cada conclusão do laudo é rastreável até a linha de origem.
- **T3.6** `run.py` — CLI que recebe diretório de evidence packs + nome do playbook e emite os artefatos.
  Reutilizável: outro caso/playbook → roda sem alteração de código.
- **T3.7** Testes: mockar LLMs; garantir que tools são a fonte dos números, que o Critic barra achados sem
  evidência, e que o agente não alucina valores fora dos evidence packs.

### EPIC 4 — Relatórios e apresentação (→ `reports/`, `diagrams/`, `slides/`)
- **T4.1** `reports/executive_summary.md` — 1 página, liderança/Legal: o que aconteceu, alcance
  (10.199 invoices ~99,7%), impacto de PII, recomendações imediatas. Sem jargão.
- **T4.2** `reports/technical_report.md` — hipóteses testadas; **linha do tempo técnica**; metodologia
  (preservação, integridade, análise, interpretação); achados com evidências (tabelas/gráficos dos
  notebooks + saída do agente); conclusões (impacto + admissibilidade); recomendações (imediatas +
  estratégicas). Incorporar seção de cross-validation dos modelos.
- **T4.3** `diagrams/` — Mermaid: arquitetura da solução, fluxo do ataque IDOR, timeline, grafo do agente.
- **T4.4** `slides/` — apresentação (Marp/Markdown) resumindo caso, método, achados e o agente.
- **T4.5** Pipeline de export (Pandoc/Marp) MD → PDF/DOCX/PPTX para entrega formal.

### EPIC 5 — API / gateway de serviço (→ `src/faro/api/*`) — inspiração: agent-service-toolkit
> Gateway FastAPI que reusa `forensics/` + `agent/`. É a **fronteira de serviço**: expõe análise/scoring,
> leitura do caso e o agente por HTTP. Toda UI passa por aqui (ADR-006). Construir **antes** da TUI.
- **T5.1** `api/schemas.py` — modelos Pydantic: `LogRecord` (8 campos do CSV), `AnalyzeRequest` (record
  único ou lote), `Verdict` (classification benigno|suspeito|malicioso, cluster A|B|null, score 0–1,
  matched_signals[], enrichment, recommended_action), `CaseSummary`/`MetricTable` (para os GETs).
  *Aceite:* validação rejeita payload malformado com 422.
- **T5.2** `api/service.py` — orquestra `parse → detect → enrich` do núcleo sobre o input (importa
  `faro.forensics`, sem duplicar lógica) e lê os agregados/packs para os GETs. *Aceite:* mesmo input
  reproduz o mesmo veredito que a detecção offline.
- **T5.3** `api/main.py` — FastAPI async. **Análise:** `POST /analyze`, `POST /analyze/batch`.
  **Leitura do caso (backing da UI):** `GET /case/summary`, `GET /metrics/{nome}`, `GET /packs`,
  `GET /enrichment/{ip}`, `GET /agent/findings|timeline`. **Agente:** `POST /investigate` (aciona o agente).
  **Infra:** `GET /health`, `GET /ruleset`. OpenAPI/Swagger em `/docs`. *Aceite:* Swagger navegável com
  exemplos de request/response.
- **T5.4** `api/client.py` — cliente Python reutilizável (sync+async, httpx) que encapsula os endpoints;
  é o que a TUI usa. *Aceite:* `AnalyzeResult = client.analyze(record)` funciona contra o serviço rodando.
- **T5.5** `api/Dockerfile` (+ opcional `docker-compose.yml`) — empacota o serviço (uvicorn). *Aceite:*
  `docker run` sobe a API e `/analyze` responde.
- **T5.6** Testes com `TestClient`/httpx: caso benigno, Cluster A (UA de ferramenta), Cluster B (token
  TEST) → veredito esperado; GETs de leitura; validação 422; `/health`. *Aceite:* suíte verde.

### EPIC 6 — UI / TUI cockpit (→ `src/faro/tui/*`) — cliente da API — inspiração: toolong + frogmouth
> Cockpit em Textual que é **cliente puro da API** (ADR-005): fala só via `faro.api.client`, não importa
> `forensics`/`agent` nem lê parquet direto. Async para não travar a UI nas chamadas HTTP.
- **T6.1** `tui/api_client.py` — wrapper fino sobre `faro.api.client` para uso assíncrono na UI, com
  cache/estado em memória. *Aceite:* nenhuma importação de `forensics`/`agent`; tudo via HTTP.
- **T6.2** `tui/app.py` + layout base — App Textual com navegação por abas/telas e tema. *Aceite:* roda
  com `python -m faro.tui.app` apontando para a URL da API.
- **T6.3** Tela **Caso & Integridade** — via `GET /case/summary`: hash do CSV, cadeia de custódia, range
  (out–dez/2025), contagem de linhas, qualidade de dados.
- **T6.4** Tela **Métricas** — DataTables navegáveis via `GET /metrics/*`: Top 20 IPs, status por IP, Top
  10 tokens, invoices únicos, site mais afetado, volumetria. Filtro/ordenação.
- **T6.5** Tela **Enriquecimento** — via `GET /enrichment/*`: país/ASN + reputação dos IPs suspeitos.
- **T6.6** Tela **Agente** — chat async via `POST /investigate` + `GET /agent/*`: exibe findings,
  hipóteses/linhas e timeline; dispara nova investigação sem travar a UI.
- **T6.7** Tela **Relatórios** — visualizar os relatórios MD (viewer estilo frogmouth) e disparar export.
- **T6.8** Testes de smoke da TUI (Textual `run_test`/pilot) com a API mockada, garantindo que as telas
  montam e consomem os endpoints.

---

## 5. Verificação (como validar de ponta a ponta)

- **Integridade:** hash do CSV bate com `manifest.sha256`; notebook 01 roda limpo e prova o range out–dez/2025.
- **Correção das métricas:** os números de `detect.py`/`metrics.py` reproduzem o ground truth da Seção 1
  (Cluster A ≈61.961 req / 5 IPs / 4 tokens comprometidos; Cluster B ≈14.698 / /24 argentino / tokens TEST;
  blast radius = 10.199 invoices). Divergência = bug.
- **Enriquecimento:** Top países/ASNs preenchido para os IPs suspeitos; respostas cacheadas permitem re-run offline.
- **Agente:** rodar `agent/run.py` sobre os evidence packs gera findings/hypotheses/timeline coerentes com o
  ground truth; teste confirma que números vêm das tools, não do LLM; cross-validation registra concordância.
- **Reprodutibilidade global:** `README` permite a um terceiro reexecutar tudo do zero (env → notebooks →
  agente → export de relatórios).
- **API (gateway):** `uvicorn faro.api.main:app` sobe o serviço; `/docs` mostra o Swagger; `POST /analyze`
  com um registro de Cluster A/B retorna o veredito esperado; os GETs servem métricas/packs/enriquecimento;
  suíte `TestClient` verde; `docker run` funciona.
- **TUI (cliente):** `python -m faro.tui.app` abre o cockpit apontando para a URL da API; navega métricas,
  enriquecimento e agente **apenas via HTTP** (não importa `forensics`/`agent`); testes de pilot montam as telas.

## 5b. Referências de reuso (GitHub) — inspiração por camada

> Pesquisadas para não desenvolver do zero. Regra: **inspiração/estrutura, não cópia**; adaptar ao FARO.
> Achado-chave: ferramentas de IDOR no GitHub são quase todas **ofensivas** (Burp/fuzzers para *achar* a
> falha) — o lado **forense** (detectar exploração em logs) é pouco coberto → a camada `detect.py` é nossa.

| Camada FARO | Referência principal | Por que serve |
|---|---|---|
| **Agente + API + UI (scaffold-mãe)** | `JoshuaC215/agent-service-toolkit` (⭐4.4k) | Padrão exato "LangGraph agent → FastAPI → client/UI" com streaming, registro modular de agentes, `/info`, cliente reutilizável, Docker Compose. Molde para integrar Epics 3+5 (agente↔API) e o client que a TUI (Epic 6) consome. |
| **Agente forense (conceito)** | `ProfArcanex01/achilles` (LangGraph+Volatility); `Ziedao/SOC-alert-triage-X-langgraph`; `far-light/OpenTriage-Agentic-SOC`; `romrocha/SOC_triage_AI_agent` | Estrutura de nós de triagem/investigação, human-approval gates, correlação de alertas em "campanhas" — mapeia nosso grafo triagem→hipóteses→timeline. |
| **TUI — log viewer** | `Textualize/toolong` (⭐3.9k) | View/tail/merge/search de logs e JSONL em Textual. Base para a tela de Métricas/registros. |
| **TUI — viewer de Markdown** | `Textualize/frogmouth` (⭐3.2k) | Navegador de Markdown no terminal com TOC. Molde da tela **Relatórios** (abrir os `.md`). |
| **TUI — UX de referência** | `darrenburns/posting` (⭐12k) | API client em Textual; ótimo padrão de layout/tema/atalhos para um app sério. |
| **API — segurança/scoring** | `rennf93/fastapi-guard` (⭐0.8k) | Middleware FastAPI que controla IPs, loga requests e detecta padrões de ataque. Padrões para `POST /analyze`. |
| **Enriquecimento (4 APIs)** | `sadiq-95/IP-Enrichment-Python` | Integra AbuseIPDB + IPInfo + VirusTotal + GreyNoise — exatamente nosso `enrich.py`. Referência de clients + shape de saída. |
| **Relatório DFIR (template)** | `AnttiKurittu/incident-report-template`; `counteractive/incident-response-plan-template`; `chocolatecoat/DFIR-Templates` | Seções numeradas em Markdown, viewer com TOC/export PDF, guias de escrita. Molde dos Epics 4.1/4.2. |
| **IDOR (contexto ofensivo, p/ metodologia)** | `bugcrowd/HUNT` (passive IDOR ZAP script); `bm402/apidor` | Não para detecção forense, mas úteis para descrever no relatório *como* a exploração acontece (contexto de hipóteses). |

**Consequência para o plano:** cada task de código deve citar sua referência no prompt ("inspire-se na
estrutura de X, adaptando para Y"). Isso acelera e vira argumento de domínio de ecossistema no laudo.

## 6. Ordem de execução recomendada
EPIC 0 → EPIC 1 → EPIC 2 (inclui evidence packs T2.5) → EPIC 3 → EPIC 4 → **EPIC 5 (API-gateway)** →
**EPIC 6 (TUI cliente)**. Núcleo/código (Epics 1–3) primeiro; relatórios (Epic 4) consomem as saídas.
A **API (Epic 5) vem antes da TUI (Epic 6)**, pois a TUI é cliente da API (ADR-006): a UI depende dos
endpoints existirem. A API depende só do núcleo (Epics 1–3); a TUI depende da API.