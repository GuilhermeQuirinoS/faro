# FARO — Pacote de Prompts de Construção

Este arquivo contém os prompts prontos para dispatch a um modelo construtor (ex.: DeepSeek via IDE
agêntica). **Fluxo de uso:**

1. **Cole o `PROMPT 0` primeiro** (ou coloque-o nas *rules*/system da sua IDE). Ele estabelece todo o
   contexto do projeto e as regras invioláveis. Mantenha-o em contexto durante toda a sessão.
2. Depois, envie **uma task por vez** (na ordem: EPIC 0 → 1 → 2 → 3 → 4 → 5 → 6). Cada prompt de task é
   autocontido e repete as restrições críticas — não confie que o modelo "lembra".
3. Ao terminar uma task, rode os testes/critérios de aceitação antes de passar para a próxima.

> Regra de ouro para modelo fraco: **um arquivo por task, escopo fechado, critério de aceitação explícito.**
> Se o modelo tentar fazer mais de uma task de uma vez, corte e reenvie só a task atual.

---

## PROMPT 0 — Contextualização do projeto (cole primeiro / use como *rules*)

```
Você é um engenheiro de software encarregado de construir, INCREMENTALMENTE, uma plataforma forense
chamada FARO. Você receberá UMA task de programação por vez, cada uma com escopo fechado (geralmente um
arquivo) e um "Critério de aceitação". Sua função: implementar EXATAMENTE o escopo daquela task — nada a
mais, nada a menos — e parar. Não crie arquivos de outras tasks. Não refatore código fora do escopo.

## O que é o FARO
Uma investigação forense reprodutível sobre ~1.18 GB de logs web do endpoint de faturamento do Mercado
Livre, que tinha uma vulnerabilidade IDOR (GET /invoices/search?invoice_id&site_id&authtoken) expondo PII.
O objetivo é determinar SE houve exploração e QUAL foi o alcance, de forma admissível (rastreável a código).
O FARO nasce para IDOR mas é desenhado como ferramenta multi-ataque reutilizável.

## Arquitetura (em camadas: núcleo → API-gateway → UI)
- Pacote Python único: `src/faro/`.
- `faro.forensics` (NÚCLEO): ETL com Polars (streaming) + DuckDB. Módulos: ingest, parse, metrics, detect, enrich.
- `faro.agent`: agente GenAI em LangGraph, padrão Solver–Critic (Claude=Solver, DeepSeek=Critic). Investigação
  guiada por "playbooks" (checklists Markdown). — Estes são os modelos do PRODUTO, não têm relação com qual
  modelo está te usando para programar.
- `faro.api`: gateway FastAPI. TODA UI passa por ele. Expõe análise (POST /analyze), leitura do caso
  (GETs de métricas/packs/enriquecimento) e o agente (POST /investigate). Tem um client.py reutilizável.
- `faro.tui`: cockpit em Textual, que é CLIENTE PURO da API (só fala HTTP; NUNCA importa forensics/agent).
- Notebooks (`notebooks/`) usam o núcleo direto para PRODUZIR a evidência.
- Evidência determinística fica em `evidence/` (parquet, evidence_packs JSON, enrichment cache, hashes).

## GROUND TRUTH do dataset (verificado; use para validar seu código — divergência = bug)
Arquivo: `data/raw/three_months_2025.csv` (~1.18 GB, 4.478.619 linhas, 8 colunas).
- Header (typo ORIGINAL, preserve exatamente): timestamp, http_staus, http_host, http_uri, http_method,
  http_referer, http_user_agent, source_ip
- ⚠️ ARMADILHA DO TIMESTAMP: o formato é `YYYY-DD-MM` (dia na posição 2 = 01–31; mês na posição 3 = só 10/11/12).
  Ex.: "2025-01-12T00:16" = 1º de DEZEMBRO de 2025, NÃO 12 de janeiro. Range real = 01/out → 31/dez/2025 (92 dias).
  Parse SEMPRE com format="%Y-%d-%mT%H:%M". Um parse ingênuo misparseia metade e quebra na outra (não há mês 31).
- ~98% do tráfego é ruído sintético uniforme (183k req/hora achatado; 31 tokens ATUSER-ID-* com ~142k cada; 4
  sites ~empatados MeliBR/MeliMX/MeliAR/MeliCO). O sinal do atacante está por cima disso.
- Cluster A (scraping distribuído): 5 IPs = 73.130.229.200, 216.21.168.27, 74.88.210.56, 204.210.158.207,
  24.163.83.34; ~61.961 req; UAs = crawler4j/Scrapy/wget; 4 tokens comprometidos (só aparecem aqui):
  mateuser, jacintobuyer, marcianobuyer, mantecoluser; 24/7 low-and-slow (máx ~4 req/min), 92 dias.
- Cluster B (abuso de credencial de teste): 5 IPs no mesmo /24 = 181.88.192.16/48/59/87/115 (Telecom Argentina);
  ~14.698 req; UAs = PostmanRuntime + browsers rotativos; tokens TEST-ID-developuser/websectest/websecuser +
  amostragem de vários ATUSER; horário comercial (pico 08–18h), 61 dias.
- Blast radius: acesso com sucesso (status 200/201/202/304) a 10.199 invoice_id distintos de 10.233 (~99,7%).
- Status: sucesso = 200/201/202/304; erro = 400/401/406/408.
- Qualidade: 9 UAs distintos, alguns com mojibake (caractere "Ê", corrupção Latin-1/UTF-8); http_referer vazio
  em 10.407 linhas; referer varia entre "https://mercadolibre.com/billing", "google.com" e "".

## REGRAS INVIOLÁVEIS
1. ADR-000: o LLM (agente do produto) NUNCA lê logs crus — só agregados determinísticos (parquet/JSON). Todo
   número vem de código, não de geração de modelo.
2. Sempre parsear timestamp com "%Y-%d-%mT%H:%M". Nunca assuma YYYY-MM-DD.
3. Preserve o typo "http_staus" no schema — é o nome real da coluna.
4. Fronteiras: `forensics` não importa `agent`/`api`/`tui`. `tui` só importa `faro.api.client` (HTTP), nunca
   `forensics`/`agent`. A API reusa `forensics`/`agent` sem duplicar lógica.
5. Enriquecimento: cachear respostas em `evidence/enrichment/{ip}.json`; degradar graciosamente se faltar
   chave de API (logar e continuar, nunca quebrar o pipeline). Chaves via `.env`.
6. Entregáveis (relatórios) em Markdown + Mermaid como fonte única.

## STACK E CONVENÇÕES
- Python 3.11+. Type hints em tudo. Docstrings curtas e objetivas. Nomes de identificadores em inglês.
- Bibliotecas: polars, duckdb, pydantic v2, fastapi, uvicorn, httpx, textual, langgraph, langchain,
  langchain-anthropic, python-dotenv, pytest. Não adicione dependências além do necessário para a task.
- Testes com pytest em `tests/`. Código determinístico deve ter teste. Mocke LLMs e APIs externas nos testes.
- Não faça I/O de rede em testes. Não commite `.env` nem `data/raw/`.

## COMO RESPONDER A CADA TASK
- Entregue o(s) arquivo(s) COMPLETO(s) com o caminho exato no topo (ex.: `# src/faro/forensics/parse.py`).
- Implemente as assinaturas pedidas exatamente como especificadas.
- No fim, liste como validar (comando de teste) e confirme o Critério de aceitação atendido.
- Se algo estiver ambíguo, escolha o default mais simples e explícito e ANOTE a suposição — não invente escopo.
```

---

## EPIC 0 — Scaffold, integridade e cadeia de custódia

### PROMPT T0.1 — Estrutura do projeto e dependências

```
TASK T0.1 — Criar o scaffold do repositório FARO.

Crie:
1. A árvore de diretórios (com __init__.py onde for pacote Python):
   src/faro/{forensics,agent,api,tui}/__init__.py, src/faro/__init__.py
   notebooks/  evidence/{aggregates,evidence_packs,enrichment,agent_runs}/  reports/  diagrams/
   slides/  docs/decisions/  tests/  data/raw/
   (crie um .gitkeep nas pastas de dados/saída que nascem vazias)
2. `pyproject.toml` com projeto "faro", Python >=3.11, e as dependências: polars, duckdb, pydantic>=2,
   fastapi, uvicorn, httpx, textual, langgraph, langchain, langchain-anthropic, python-dotenv;
   dev: pytest. Configure o pacote em src/ (setuptools, package-dir src).
3. `requirements.txt` equivalente (runtime).
4. `.gitignore` ignorando: data/raw/, .env, __pycache__/, *.pyc, .ipynb_checkpoints/, .pytest_cache/,
   evidence/**/ (mas mantenha os .gitkeep), dist/, build/, *.egg-info/.
5. `.env.example` com as chaves (valores vazios): ANTHROPIC_API_KEY, DEEPSEEK_API_KEY, IPINFO_TOKEN,
   ABUSEIPDB_KEY, GREYNOISE_KEY, VT_API_KEY, SHODAN_KEY, FARO_API_URL (default http://localhost:8000).
6. `src/faro/__init__.py` com __version__ = "0.1.0" e uma constante BANNER (ASCII art curto "FARO").

Critério de aceitação: `pip install -e .` funciona; `python -c "import faro; print(faro.__version__)"`
imprime 0.1.0; `git status` não lista data/raw nem .env.
```

### PROMPT T0.2 — Integridade e cadeia de custódia

```
TASK T0.2 — Integridade da evidência.

Crie `src/faro/forensics/integrity.py` com:
- `sha256_file(path: str | Path, chunk_size: int = 1<<20) -> str` — hash SHA-256 lendo em chunks (não
  carregar o arquivo inteiro na memória; o CSV tem ~1.18 GB).
- `write_manifest(paths: list[str | Path], out: str | Path = "evidence/manifest.sha256") -> Path` — grava
  linhas no formato "<sha256>  <caminho relativo>" (compatível com `sha256sum -c`).
- `verify_manifest(manifest: str | Path) -> dict[str, bool]` — recomputa e compara; retorna {caminho: ok}.

Crie um script `scripts/gen_manifest.py` que gera o manifesto do CSV em data/raw/three_months_2025.csv e
imprime o hash.

Crie `evidence/chain_of_custody.md` (template) com seções: Identificação do caso, Fonte da evidência,
Data/hora de aquisição, Responsável, Ambiente (SO/host), Hash SHA-256 na aquisição, Método de preservação,
Registro de acessos/alterações (tabela vazia com colunas Data | Ação | Responsável | Hash após ação).

Critério de aceitação: `python scripts/gen_manifest.py` grava evidence/manifest.sha256 e imprime um hash de
64 hex; `verify_manifest` retorna True para o arquivo recém-gerado. Teste unitário em tests/test_integrity.py
usando um arquivo temporário pequeno (não o CSV real).
```

### PROMPT T0.3 — README de reprodução

```
TASK T0.3 — README raiz.

Crie `README.md` com: (1) o que é o FARO (2 parágrafos); (2) requisitos (Python 3.11+, chaves de API
opcionais); (3) setup (`python -m venv`, `pip install -e .`, copiar `.env.example` para `.env`); (4) onde
colocar o dado (data/raw/three_months_2025.csv) e como gerar o manifesto (scripts/gen_manifest.py); (5)
ordem de reprodução: notebook 01 → notebook 02 → agente (faro.agent.run) → subir API (uvicorn
faro.api.main:app) → TUI (python -m faro.tui.app); (6) aviso do formato de data YYYY-DD-MM; (7) estrutura
de pastas resumida.

Critério de aceitação: README renderiza sem erros de Markdown; todos os comandos citados batem com os nomes
de arquivos/módulos reais do projeto.
```

---

## EPIC 1 — Ingestão, integridade e validação

### PROMPT T1.1 — Ingestão em streaming com Polars

```
TASK T1.1 — Leitura e validação de schema do CSV grande.

Crie `src/faro/forensics/ingest.py`.

Contexto: o CSV tem ~1.18 GB e 4.478.619 linhas. Colunas (nomes EXATOS, com o typo): timestamp, http_staus,
http_host, http_uri, http_method, http_referer, http_user_agent, source_ip. Alguns http_user_agent contêm
o caractere "Ê" (mojibake) — leia com encoding tolerante (utf8-lossy).

Implemente:
- Constante EXPECTED_COLUMNS: list[str] com os 8 nomes acima na ordem correta.
- `scan_raw(path: str | Path) -> pl.LazyFrame` — usa polars.scan_csv em modo streaming/lazy (não carregar
  tudo em memória), com schema de strings e encoding tolerante.
- `validate_schema(lf: pl.LazyFrame) -> None` — confere que as colunas batem com EXPECTED_COLUMNS; levanta
  ValueError com mensagem clara se divergir.
- `integrity_report(path: str | Path) -> dict` — retorna {"rows": int, "columns": list[str],
  "malformed_rows": int, "file_sha256": str}. Conte as linhas via streaming (collect com streaming=True em
  uma agregação de contagem). Reuse faro.forensics.integrity.sha256_file para o hash.

Critério de aceitação: em uma máquina comum, `integrity_report` processa o arquivo com pico de RAM bem
abaixo de 3 GB (graças ao streaming) e retorna rows == 4478619 e columns == EXPECTED_COLUMNS. Teste unitário
em tests/test_ingest.py com um CSV pequeno de fixture (5–10 linhas) cobrindo schema correto e schema inválido.
```

### PROMPT T1.2 — Parse do timestamp (a armadilha) + colunas derivadas

```
TASK T1.2 — Parse correto do timestamp YYYY-DD-MM.

Edite/estenda `src/faro/forensics/parse.py`.

⚠️ CRÍTICO: o campo `timestamp` está no formato "YYYY-DD-MM" + "T" + "HH:MM", ou seja, o formato de parsing
correto é "%Y-%d-%mT%H:%M". Exemplo obrigatório de teste: "2025-01-12T00:16" DEVE virar o instante
2025-12-01 00:16 (1º de dezembro). NUNCA use YYYY-MM-DD. O range real dos dados é out–dez/2025.

Implemente (funções que operam sobre Polars, retornando expressões ou LazyFrame):
- `parse_timestamp(lf: pl.LazyFrame, col: str = "timestamp") -> pl.LazyFrame` — adiciona coluna `ts`
  (Datetime) parseando com format="%Y-%d-%mT%H:%M". Registre em uma coluna booleana `ts_malformed` as linhas
  que não parsearam (strict=False) em vez de quebrar.
- `add_time_parts(lf: pl.LazyFrame) -> pl.LazyFrame` — a partir de `ts`, adiciona `date` (Date), `hour`
  (Int8), `weekday` (Int8).

Critério de aceitação: teste unitário tests/test_parse_timestamp.py provando que "2025-01-12T00:16" → 2025-12-01
00:16 e que "2025-31-12T23:59" → 2025-12-31 23:59; que o min/max de datas de um pequeno fixture cai em
out–dez/2025; e que uma string inválida marca ts_malformed=True sem lançar exceção.
```

### PROMPT T1.3 — Extração de invoice_id / site_id / authtoken da URI

```
TASK T1.3 — Extrair campos da query string da http_uri (vetorizado).

Edite `src/faro/forensics/parse.py` adicionando:
- `extract_uri_fields(lf: pl.LazyFrame, col: str = "http_uri") -> pl.LazyFrame` — adiciona colunas
  `endpoint` (parte antes do "?", ex.: "/invoices/search"), `invoice_id` (str), `site_id` (str),
  `authtoken` (str), extraídas da query string de forma vetorizada (use pl.col(col).str.extract com regex,
  NÃO faça loop em Python). Se um parâmetro faltar, a coluna fica null.
- `normalize_referer(lf: pl.LazyFrame, col: str = "http_referer") -> pl.LazyFrame` — transforma string vazia
  em null numa coluna `referer` (mantém a original).
- `flag_mojibake_ua(lf: pl.LazyFrame, col: str = "http_user_agent") -> pl.LazyFrame` — adiciona booleano
  `ua_mojibake` True quando o UA contém o caractere "Ê" (U+00CA) ou bytes de substituição.

Regex de referência (query string): invoice_id=([^&]+) ; site_id=([^&]+) ; authtoken=([^&]+).

Critério de aceitação: teste tests/test_parse_uri.py com a linha de exemplo
"/invoices/search?invoice_id=229933235&site_id=MeliMX&authtoken=ATUSER-ID-jaxsonbuyer" extraindo
endpoint="/invoices/search", invoice_id="229933235", site_id="MeliMX", authtoken="ATUSER-ID-jaxsonbuyer";
e uma URI sem authtoken retornando authtoken=null.
```

### PROMPT T1.4 — Notebook 01 (ingestão + integridade + dataset limpo)

```
TASK T1.4 — Notebook 01_ingest_integrity.ipynb.

Crie `notebooks/01_ingest_integrity.ipynb` (pode gerar como .ipynb via nbformat ou como script pareado
jupytext; entregue .ipynb). Ele deve, de forma reprodutível e narrada em Markdown:
1. Calcular e exibir o SHA-256 do CSV (faro.forensics.integrity) e mostrar o integrity_report (rows, colunas).
2. Documentar em célula Markdown a ARMADILHA DO TIMESTAMP (YYYY-DD-MM) e comprovar com um exemplo
   ("2025-01-12T00:16" → 2025-12-01) usando faro.forensics.parse.
3. Aplicar scan_raw → parse_timestamp → add_time_parts → extract_uri_fields → normalize_referer →
   flag_mojibake_ua.
4. Mostrar um resumo de qualidade: contagem de ts_malformed, referers vazios, ua_mojibake, range de datas.
5. Persistir o dataset limpo em evidence/aggregates/clean.parquet (via sink_parquet em modo streaming).

Use apenas o núcleo faro.forensics (não reimplemente lógica no notebook). Restrinja o processamento pesado
a streaming para caber em memória.

Critério de aceitação: o notebook roda de cima a baixo sem erro; a célula do timestamp prova o range
out–dez/2025; ao final existe evidence/aggregates/clean.parquet. Mantenha as saídas limpas (sem dumps enormes).
```

---

## EPIC 2 — Análise forense: métricas, enriquecimento, detecção

### PROMPT T2.1 — Métricas exigidas pela prova

```
TASK T2.1 — Agregados forenses.

Crie `src/faro/forensics/metrics.py`. Opera sobre o dataset limpo (evidence/aggregates/clean.parquet, com as
colunas derivadas ts/date/hour/endpoint/invoice_id/site_id/authtoken) via Polars lazy/streaming. Todas as
métricas filtram o endpoint "/invoices/search".

Implemente (cada função recebe um pl.LazyFrame e retorna um pl.DataFrame):
- `top_ips(lf, n=20)` — Top N source_ip por nº de requisições. Colunas: source_ip, requests.
- `status_by_ip(lf)` — contagem de cada http_staus por source_ip (tabela longa: source_ip, http_staus, count).
- `top_authtokens(lf, n=10)` — Top N authtoken por uso. Colunas: authtoken, requests.
- `unique_invoices(lf) -> int` — nº de invoice_id distintos consultados.
- `most_affected_site(lf)` — contagem por site_id ordenada desc. Colunas: site_id, requests.
- `temporal_volume(lf, by="date")` — volume de requisições por dia (e uma variante por hora).
E `export_all(lf, out_dir="evidence/aggregates") -> dict[str, Path]` — roda todas e salva cada uma em
parquet + csv, retornando o mapa nome→caminho.

Critério de aceitação: rodando sobre o dataset real, unique_invoices retorna 10233; most_affected_site lista
os 4 sites MeliBR/MeliMX/MeliAR/MeliCO com contagens próximas (~1,1M cada). Teste tests/test_metrics.py com
um fixture pequeno validando cada função (valores exatos calculados à mão no fixture).
```

### PROMPT T2.2 — Enriquecimento (Geo/ASN + threat intel) com cache

```
TASK T2.2 — Enriquecimento de IPs via APIs de segurança, com cache.

Crie `src/faro/forensics/enrich.py`. Design: um client por API, chaves via .env, saída unificada por IP,
cache em disco, degradação graciosa (nunca quebrar o pipeline).

Implemente:
- Funções client (uma por fonte), cada uma recebe (ip: str, key: str | None) e retorna um dict parcial ou {}
  em caso de falta de chave/erro (nunca levantar):
  * `q_ipinfo(ip, token)` -> {asn, org, country, city}  (Geo+ASN — obrigatório para a prova)
  * `q_abuseipdb(ip, key)` -> {abuse_score, country_code}
  * `q_greynoise(ip, key)` -> {classification, noise}
  * `q_virustotal(ip, key)` -> {malicious, reputation}
  * `q_shodan(ip, key)` -> {ports, tags}
  Use httpx com timeout curto. Em erro/rate-limit/sem chave: logar warning e retornar {}.
- Classe `CachedEnricher(cache_dir="evidence/enrichment")`:
  * `enrich(ip: str) -> dict` — se existir cache evidence/enrichment/{ip}.json, retorna dele; senão consulta
    todas as fontes (lendo chaves do ambiente via os.environ / python-dotenv), grava o JSON e retorna.
  * `enrich_many(ips: list[str]) -> pl.DataFrame` — enriquece uma lista e devolve tabela source-keyed;
    também grava um CSV consolidado evidence/enrichment/enrichment_results.csv.

Critério de aceitação: com as chaves ausentes, enrich(ip) NÃO quebra — retorna dict com campos vazios e grava
cache. Teste tests/test_enrich.py mockando httpx (monkeypatch) para: (a) resposta ok → campos preenchidos e
cache criado; (b) sem chave → {} e pipeline continua; (c) segunda chamada lê do cache sem tocar a rede.
```

### PROMPT T2.3 — Detecção e rotulagem de clusters + blast radius

```
TASK T2.3 — Heurísticas de detecção (o coração forense; é código NOSSO, não há lib pronta).

Crie `src/faro/forensics/detect.py`. Opera sobre o clean.parquet via Polars.

Contexto/ground truth para calibrar e validar:
- Ferramentas automatizadas (UA): crawler4j, Scrapy/2.3.0 (+https://scrapy.org), wget, PostmanRuntime/7.25.0.
- Cluster A (scraping distribuído): IPs 73.130.229.200, 216.21.168.27, 74.88.210.56, 204.210.158.207,
  24.163.83.34; ~61.961 req; tokens comprometidos mateuser/jacintobuyer/marcianobuyer/mantecoluser; 24/7.
- Cluster B (abuso de credencial de teste): /24 181.88.192.0/24 (IPs .16/.48/.59/.87/.115); ~14.698 req;
  tokens TEST-ID-*; horário comercial.
- Sucesso = status em {200,201,202,304}.

Implemente (não hardcode os IPs como "resposta"; derive por heurística e depois valide contra o ground truth):
- `TOOL_USER_AGENTS: set[str]` com os UAs acima.
- `ip_features(lf) -> pl.DataFrame` — por source_ip: total_req, distinct_ua, tool_req (req com UA de tool),
  distinct_tokens, distinct_invoices, success_invoices (invoices distintos com status de sucesso),
  max_req_per_minute, active_days, hour_span, uses_test_token (bool), uses_compromised_token (bool),
  subnet_24 (os três primeiros octetos).
- `label_clusters(features: pl.DataFrame) -> pl.DataFrame` — adiciona coluna `cluster` ∈ {"A","B",None} e
  `signals` (lista de strings do porquê). Heurística sugerida: A = alto tool_req + baixa taxa (low&slow) +
  cobertura 24h + token comprometido; B = agrupamento no mesmo /24 + PostmanRuntime + token TEST + skew de
  horário comercial. Deixe os thresholds em constantes no topo, comentados.
- `blast_radius(lf) -> dict` — {"cluster_A": int, "cluster_B": int, "combined": int} = invoice_id distintos
  com sucesso atribuídos a cada cluster e ao total.

Critério de aceitação: sobre o dataset real, label_clusters identifica exatamente os 5 IPs do Cluster A e os 5
do Cluster B listados acima; blast_radius["combined"] == 10199. Teste tests/test_detect.py com um fixture que
reproduz em miniatura um IP-tool low&slow e um IP-postman-/24 e valida os rótulos e o blast radius do fixture.
```

### PROMPT T2.4 — Notebook 02 (análise + visualizações + gaps)

```
TASK T2.4 — Notebook 02_forensic_analysis.ipynb.

Crie `notebooks/02_forensic_analysis.ipynb`. Consome evidence/aggregates/clean.parquet e usa APENAS o núcleo
faro.forensics (metrics, enrich, detect). Deve, narrado em Markdown:
1. Rodar metrics.export_all e exibir: Top 20 IPs, distribuição de http_staus por IP (pivô), Top 10 authtokens,
   nº de invoice_id únicos, site mais afetado, volumetria temporal.
2. Visualizações (matplotlib ou plotly; escolha uma e liste como dependência apenas se ainda não estiver):
   série temporal de volume por dia; heatmap hora×dia; barras de status por IP para os IPs suspeitos.
3. Rodar detect.ip_features + label_clusters e apresentar a tabela dos clusters A/B com seus sinais; exibir
   blast_radius (destacar 10.199 invoices ~99,7%).
4. Rodar enrich.CachedEnricher sobre os ~10 IPs suspeitos + Top 20; apresentar tabela Top países/ASNs e
   reputação (AbuseIPDB/GreyNoise/VT/Shodan).
5. Seção Markdown "Gaps de visibilidade": o que estes logs NÃO respondem (corpo/tamanho da resposta e volume
   de PII exfiltrado; autenticação real por trás do token; sessão; geolocalização confiável; presença de
   WAF/rate-limit) e quais fontes adicionais solicitar (logs de auth, logs de app/DB, NetFlow/PCAP, WAF).

Critério de aceitação: roda de ponta a ponta; produz os agregados em evidence/aggregates/; a tabela de
clusters bate com o ground truth; a seção de gaps está presente.
```

### PROMPT T2.5 — Evidence packs (input do agente)

```
TASK T2.5 — Empacotar evidência compacta para o agente (materializa ADR-000).

Crie `src/faro/forensics/pack.py` com `build_evidence_packs(agg_dir="evidence/aggregates",
enrich_dir="evidence/enrichment", out_dir="evidence/evidence_packs") -> list[Path]`. Gera JSONs COMPACTOS
(sem linhas cruas de log) que serão o ÚNICO input do agente:
- `case_summary.json`: totais (rows, range de datas out–dez/2025, nº IPs, nº tokens, nº invoices, blast radius).
- `ip_profiles.json`: por IP suspeito — features (de detect.ip_features), cluster, signals, enriquecimento.
- `clusters.json`: A e B com IPs, volume, tokens, janela temporal, perfil.
- `tokens.json`: Top tokens + flag comprometido/teste.
- `timeline_events.json`: marcos (primeira/última atividade por cluster, dias de pico).

Regras: nenhum campo deve conter registros de log individuais; só agregados. Cada número deve ter uma
referência ao artefato de origem (ex.: "source": "aggregates/top_ips.parquet").

Critério de aceitação: os JSONs são gerados e são pequenos (KB, não MB); um teste tests/test_pack.py valida o
schema mínimo de cada pack a partir de agregados de fixture.
```

---

## EPIC 3 — Agente GenAI (LangGraph, Solver–Critic, playbooks)

### PROMPT T3.1 — Ferramentas determinísticas do agente

```
TASK T3.1 — Tools do agente (fonte dos números; o LLM nunca inventa).

Crie `src/faro/agent/tools.py`. Ferramentas LangChain (@tool) que leem SOMENTE os evidence packs
(evidence/evidence_packs/*.json) e, quando útil, consultam os parquet via DuckDB (read-only). NÃO acessam o
CSV cru.

Implemente as tools (cada uma retorna dict/JSON serializável e inclui um campo "source" apontando o artefato):
- `get_case_summary()` — lê case_summary.json.
- `get_top_ips(n=20)` — do ip_profiles/aggregates.
- `get_status_by_ip(ip)` — distribuição de status do IP.
- `get_ip_enrichment(ip)` — enriquecimento do IP.
- `get_cluster_summary(cluster)` — "A" ou "B".
- `get_timeline()` — timeline_events.json.
- `query_aggregate_sql(sql)` — executa SELECT read-only nos parquet via DuckDB; bloqueie qualquer statement
  que não seja SELECT (levante ValueError).

Critério de aceitação: cada tool retorna dados dos packs de fixture e o campo "source"; query_aggregate_sql
rejeita INSERT/UPDATE/DELETE/DROP. Teste tests/test_tools.py com packs de fixture.
```

### PROMPT T3.2 — Playbooks (checklist leve) + loader

```
TASK T3.2 — Playbooks como checklist leve (o "o quê", não o "como").

Crie o diretório `src/faro/agent/playbooks/` e um loader `src/faro/agent/playbooks/__init__.py` com
`load_playbook(name: str) -> str` (lê o .md correspondente) e `list_playbooks() -> list[str]`.

Escreva `playbooks/idor.md` como CHECKLIST (NÃO um script de passos, NÃO diga quais tools chamar). Deve conter
seções: "Perguntas obrigatórias" (ex.: houve acesso não-autorizado a invoice_id? qual o alcance? de quais
origens?), "Evidências a coletar" (separar acesso autorizado × não-autorizado; identificar clusters de
origem; medir blast radius; mapear tokens comprometidos vs. de teste), "Hipóteses-padrão" (scraping
distribuído; abuso de credencial de teste/insider; vazamento de token), "Critérios de severidade" (volume de
PII exposta; nº de contas/tokens; duração). Deixe claro no topo que o agente decide livremente COMO investigar.
Crie também esqueletos mínimos `account_takeover.md` e `scraping.md` com as mesmas seções (conteúdo curto).

Critério de aceitação: load_playbook("idor") retorna o texto; list_playbooks() lista os três; o idor.md não
contém instruções de "chame a tool X" nem passos numerados prescritivos. Teste tests/test_playbooks.py.
```

### PROMPT T3.3 — Prompts externalizados + wrappers de LLM

```
TASK T3.3 — Templates de prompt e wrappers Claude/DeepSeek.

Crie:
- `src/faro/agent/prompts/solver.md` e `src/faro/agent/prompts/critic.md` — templates com placeholders
  {playbook}, {evidence_summary}, {question} (solver) e {draft_findings}, {evidence_summary} (critic). O
  solver instrui: investigar usando as tools, citar evidência (source + valor) em cada afirmação, propor
  hipóteses ranqueadas e linhas de investigação. O critic instrui: revisar buscando afirmações sem evidência,
  saltos lógicos e números não ancorados nas tools; devolver uma lista de correções/aprovação.
- `src/faro/agent/llms.py` com:
  * `get_solver()` -> LLM Claude via langchain-anthropic (modelo configurável por env FARO_SOLVER_MODEL,
    default claude-sonnet-5).
  * `get_critic()` -> LLM DeepSeek (via API OpenAI-compatible; base_url e key por env DEEPSEEK_API_KEY;
    modelo default deepseek-chat).
  * `render_prompt(name: str, **vars) -> str` — carrega o template .md e substitui os placeholders.

Critério de aceitação: render_prompt("solver", playbook="x", evidence_summary="y", question="z") retorna o
texto com placeholders resolvidos. get_solver/get_critic constroem o client sem chamar a API na importação.
Teste tests/test_prompts.py (render) — não chame LLM real.
```

### PROMPT T3.4 — Grafo LangGraph Solver–Critic

```
TASK T3.4 — Grafo de investigação.

Crie `src/faro/agent/graph.py` com um StateGraph (LangGraph). Estado (TypedDict): question, playbook_name,
evidence (resumo dos packs), draft (rascunho do solver), critique (saída do critic), findings, hypotheses,
timeline, iterations.

Nós:
- `triage` — carrega o playbook (T3.2) e um resumo dos evidence packs (via tools T3.1).
- `solver` — usa get_solver + tools num loop ReAct para investigar conforme o checklist, produzindo draft
  (achados + hipóteses citando evidência).
- `critic` — usa get_critic para revisar o draft; se houver lacunas, sinaliza para refino.
- `refine` — condicional: se o critic reprovou e iterations < MAX (default 2), volta ao solver; senão segue.
- `compose` — consolida findings.json, hypotheses (md) e timeline (md + bloco Mermaid `timeline`).

Exponha `build_graph()` e `run_investigation(question, playbook="idor", packs_dir=..., out_dir="evidence/agent_runs")`
que executa o grafo e grava findings.json, hypotheses.md, timeline.md.

Critério de aceitação: com LLMs MOCKADOS (injete fakes que retornam textos fixos), run_investigation gera os
três arquivos e o loop de refino respeita MAX iterações. Teste tests/test_graph.py com mocks (sem rede).
```

### PROMPT T3.5 — Trace file (auditabilidade)

```
TASK T3.5 — Registro de trace para admissibilidade.

Crie `src/faro/agent/trace.py` com uma classe `Tracer(run_dir="evidence/agent_runs/<timestamp>")`:
- `log_step(node: str, input, output)` — anexa um evento estruturado.
- `log_tool_call(tool: str, args, result, source)` — registra chamada de tool + a evidência citada.
- `save() -> Path` — grava trace.json (cadeia completa) e trace.md (legível) no run_dir.
Integre o Tracer ao graph.py (T3.4) para que cada nó e cada tool call sejam registrados.

Critério de aceitação: após uma run (mockada), existe evidence/agent_runs/<ts>/trace.json e trace.md, e cada
conclusão em findings.json tem ao menos uma tool call correspondente no trace (rastreabilidade). Teste
tests/test_trace.py.
```

### PROMPT T3.6 — CLI do agente

```
TASK T3.6 — CLI reutilizável.

Crie `src/faro/agent/run.py` com um entrypoint (argparse ou typer):
`python -m faro.agent.run --packs evidence/evidence_packs --playbook idor --question "..." --out evidence/agent_runs`.
Deve chamar run_investigation (T3.4), imprimir um resumo dos findings e o caminho dos artefatos. Reutilizável:
apontar --packs para outro caso e trocar --playbook deve rodar sem alterar código.

Critério de aceitação: `python -m faro.agent.run --help` mostra as opções; com LLMs mockados (flag/env de
teste), roda sobre packs de fixture e gera os artefatos. Teste tests/test_run_cli.py.
```

### PROMPT T3.7 — Testes do agente (anti-alucinação)

```
TASK T3.7 — Suíte de testes do agente.

Crie/complete testes em tests/ garantindo:
- Tools são a única fonte dos números (um teste que verifica que findings.json só contém valores presentes
  nos evidence packs de fixture; qualquer número fora deles = falha).
- O critic barra um draft com afirmação sem evidência (injete um draft "achado sem source" e verifique que o
  fluxo pede refino).
- query_aggregate_sql rejeita statements não-SELECT.
Mocke todos os LLMs e qualquer rede.

Critério de aceitação: `pytest -q` passa; nenhum teste faz chamada de rede real.
```

---

## EPIC 4 — Relatórios e apresentação

### PROMPT T4.1 — Sumário executivo

```
TASK T4.1 — reports/executive_summary.md (1 página, liderança/Legal).

Escreva `reports/executive_summary.md`, no máximo ~1 página, SEM jargão técnico. Deve cobrir: o que aconteceu
(exploração da IDOR em /invoices/search durante out–dez/2025); alcance (acesso a 10.199 faturas distintas de
10.233, ~99,7% da base — exposição massiva de PII); dois grupos de atividade (scraping distribuído via
ferramentas automatizadas; e uso de credenciais de teste a partir de uma sub-rede única); impacto para o
negócio/clientes; e 3–5 recomendações imediatas. Use números do ground truth. Tom para executivos e Legal.

Critério de aceitação: 1 página; sem termos técnicos não explicados; números consistentes com o ground truth.
```

### PROMPT T4.2 — Relatório técnico

```
TASK T4.2 — reports/technical_report.md.

Escreva `reports/technical_report.md` com as seções: (1) Hipóteses testadas (e veredito de cada); (2) Linha do
tempo técnica (marcos de out–dez/2025 por cluster; inclua um bloco Mermaid `timeline`); (3) Metodologia
(preservação/integridade via SHA-256 e cadeia de custódia; parsing incl. a armadilha YYYY-DD-MM; análise em
Polars/DuckDB; interpretação); (4) Achados com evidências (tabelas dos agregados + saída do agente; Cluster A
e B detalhados; blast radius); (5) Conclusões (impacto + admissibilidade — por que os números são
defensáveis, ADR-000); (6) Recomendações (imediatas + estratégicas); (7) Anexo: seção de cross-validation
Solver(Claude)×Critic(DeepSeek). Referencie os artefatos em evidence/ e reports.

Critério de aceitação: todas as seções presentes; números batem com o ground truth; o bloco Mermaid da
timeline é válido; cita a metodologia de integridade.
```

### PROMPT T4.3 — Diagramas Mermaid

```
TASK T4.3 — diagrams/.

Crie em `diagrams/` (arquivos .md ou .mmd, um por diagrama): (1) system_architecture — arquitetura do FARO em
camadas núcleo→API→UI; (2) attack_flow — fluxo da exploração IDOR (atacante → endpoint → parâmetro
manipulado → PII); (3) timeline — linha do tempo dos clusters; (4) agent_graph — o grafo LangGraph
Solver–Critic. Todos em sintaxe Mermaid válida.

Critério de aceitação: cada arquivo contém um diagrama Mermaid que renderiza sem erro de sintaxe.
```

### PROMPT T4.4 — Slides

```
TASK T4.4 — slides/.

Crie `slides/faro_deck.md` no formato Marp (Markdown). ~10–12 slides: capa; o caso; método (integridade +
armadilha do timestamp); arquitetura FARO; achados (clusters A/B); blast radius; o agente GenAI
(Solver–Critic + playbooks); gaps de visibilidade; recomendações; encerramento. Use os diagramas/tabelas
resumidos.

Critério de aceitação: header Marp válido; slides separados por `---`; conteúdo consistente com os relatórios.
```

### PROMPT T4.5 — Pipeline de export

```
TASK T4.5 — Export MD → PDF/DOCX/PPTX.

Crie `scripts/export_reports.py` que converte os relatórios e slides em Markdown para PDF/DOCX (relatórios,
via Pandoc) e PPTX/PDF (slides, via Marp CLI), com verificação de que as ferramentas existem (mensagem clara
se faltar Pandoc/Marp). Documente no README como instalar as dependências externas.

Critério de aceitação: rodando com Pandoc/Marp instalados, gera os arquivos em reports/out/ e slides/out/;
sem eles, falha com mensagem instrutiva (não stacktrace cru).
```

---

## EPIC 5 — API / gateway de serviço (construir ANTES da TUI)

### PROMPT T5.1 — Schemas Pydantic

```
TASK T5.1 — src/faro/api/schemas.py (Pydantic v2).

Defina os modelos:
- `LogRecord` — os 8 campos do CSV (timestamp:str, http_staus:int, http_host:str, http_uri:str,
  http_method:str, http_referer:str|None, http_user_agent:str, source_ip:str).
- `AnalyzeRequest` — records: list[LogRecord] (aceita 1 ou N).
- `Verdict` — classification: Literal["benigno","suspeito","malicioso"]; cluster: Literal["A","B"]|None;
  score: float (0–1); matched_signals: list[str]; enrichment: dict|None; recommended_action: str.
- `AnalyzeResponse` — results: list[Verdict].
- `CaseSummary` e `MetricTable` (name: str; columns: list[str]; rows: list[list]) para os GETs de leitura.

Critério de aceitação: modelos validam; um LogRecord com http_staus não-inteiro dá erro de validação (→ 422 na
API). Teste tests/test_schemas.py.
```

### PROMPT T5.2 — Camada de serviço

```
TASK T5.2 — src/faro/api/service.py (cola API ↔ núcleo, sem duplicar lógica).

Implemente:
- `analyze_records(records: list[LogRecord]) -> list[Verdict]` — monta um pl.DataFrame a partir dos records,
  aplica faro.forensics.parse (timestamp %Y-%d-%m + extração de URI) e faro.forensics.detect (features +
  rótulo de cluster) e traduz para Verdict (classification/score/signals/recommended_action). Enriquecimento
  do source_ip é opcional (parâmetro enrich: bool=False) via CachedEnricher.
- Funções de leitura para os GETs: `case_summary()`, `metric_table(name)`, `list_packs()`,
  `ip_enrichment(ip)`, `agent_findings()`, `agent_timeline()` — leem de evidence/ (parquet/JSON). Não recalcule
  o pipeline pesado; só leia artefatos.

Critério de aceitação: analyze_records sobre um registro com UA=Scrapy e IP do Cluster A retorna
classification="malicioso"/cluster="A"; mesmo input → mesmo veredito (determinístico). Teste tests/test_service.py.
```

### PROMPT T5.3 — App FastAPI

```
TASK T5.3 — src/faro/api/main.py (FastAPI async).

Endpoints:
- Análise: `POST /analyze` (AnalyzeRequest→AnalyzeResponse), `POST /analyze/batch` (idem, otimizado p/ lote).
- Leitura do caso (backing da UI): `GET /case/summary`, `GET /metrics/{name}`, `GET /packs`,
  `GET /enrichment/{ip}`, `GET /agent/findings`, `GET /agent/timeline`.
- Agente: `POST /investigate` (body: question, playbook) → aciona faro.agent.run_investigation (async;
  execute em threadpool se necessário) e retorna findings/hypotheses/timeline.
- Infra: `GET /health`, `GET /ruleset` (versão das heurísticas de detect).
Tudo com response_model dos schemas; OpenAPI/Swagger automático em /docs. Habilite CORS para localhost.

Critério de aceitação: `uvicorn faro.api.main:app` sobe; /docs lista todos os endpoints; POST /analyze com um
registro do Cluster B retorna cluster="B". (Testes ficam na T5.6.)
```

### PROMPT T5.4 — Cliente Python da API

```
TASK T5.4 — src/faro/api/client.py (cliente reutilizável; a TUI usa isto).

Implemente `FaroClient(base_url: str = env FARO_API_URL or "http://localhost:8000")` com métodos sync e async
(httpx.Client e httpx.AsyncClient) cobrindo todos os endpoints: analyze(record|records), case_summary(),
metrics(name), packs(), enrichment(ip), agent_findings(), agent_timeline(), investigate(question, playbook),
health(). Métodos async com sufixo _async.

Critério de aceitação: contra a API rodando, client.analyze(registro_clusterA).results[0].cluster == "A".
Teste tests/test_client.py usando o TestClient do FastAPI como transporte (httpx transport), sem subir servidor real.
```

### PROMPT T5.5 — Containerização

```
TASK T5.5 — src/faro/api/Dockerfile (+ opcional docker-compose.yml).

Dockerfile baseado em python:3.11-slim: instala o pacote (pip install .), expõe 8000, CMD
`uvicorn faro.api.main:app --host 0.0.0.0 --port 8000`. Monte evidence/ como volume. Opcional: docker-compose
com o serviço da API e variáveis de ambiente a partir de .env.

Critério de aceitação: `docker build` conclui; `docker run -p 8000:8000` sobe a API e GET /health responde 200.
```

### PROMPT T5.6 — Testes da API

```
TASK T5.6 — tests/test_api.py com TestClient.

Cubra: POST /analyze com (a) registro benigno → classification="benigno"; (b) registro Cluster A (UA de tool)
→ "malicioso"/cluster="A"; (c) registro Cluster B (token TEST, IP 181.88.192.x) → cluster="B"; payload inválido
→ 422; GET /health → 200; GETs de leitura retornam o shape esperado a partir de evidence/ de fixture. Mocke o
agente em /investigate.

Critério de aceitação: `pytest -q tests/test_api.py` passa; sem rede real.
```

---

## EPIC 6 — UI / TUI cockpit (cliente puro da API)

### PROMPT T6.1 — Cliente da TUI

```
TASK T6.1 — src/faro/tui/api_client.py.

Wrapper fino sobre faro.api.client.FaroClient para uso assíncrono na UI, com cache em memória (dict) das
respostas de leitura (métricas, packs, enrichment) para não repetir chamadas. NÃO importe faro.forensics nem
faro.agent aqui — só faro.api.client (HTTP). Exponha métodos async que as telas vão consumir.

Critério de aceitação: import estático não puxa forensics/agent (um teste que verifica que
"faro.forensics" e "faro.agent" não estão em sys.modules após importar faro.tui.api_client, com a API mockada).
```

### PROMPT T6.2 — App base Textual

```
TASK T6.2 — src/faro/tui/app.py.

App Textual com navegação por abas/telas (uma por: Caso & Integridade, Métricas, Enriquecimento, Agente,
Relatórios), header com o BANNER do FARO, footer com atalhos, e um tema. A URL da API vem de env FARO_API_URL.
Rodável com `python -m faro.tui.app`. As telas serão preenchidas nas próximas tasks; aqui monte o esqueleto
com placeholders e a troca de abas funcionando.

Critério de aceitação: `python -m faro.tui.app` abre sem erro; navegação entre as 5 abas funciona. Teste de
pilot (Textual run_test) que monta o app e troca de aba.
```

### PROMPT T6.3 — Tela Caso & Integridade

```
TASK T6.3 — src/faro/tui/screens/case.py.

Tela que consome GET /case/summary (via api_client): exibe hash do CSV, resumo da cadeia de custódia, range de
datas (out–dez/2025), contagem de linhas e um resumo de qualidade de dados (ts_malformed, referers vazios,
ua_mojibake). Layout com labels/painéis; sem lógica de negócio (só formatação).

Critério de aceitação: com a API mockada, a tela monta e mostra os campos do case_summary. Teste de pilot.
```

### PROMPT T6.4 — Tela Métricas

```
TASK T6.4 — src/faro/tui/screens/metrics.py.

Tela com DataTables navegáveis (widget DataTable do Textual) consumindo GET /metrics/{name}: Top 20 IPs,
status por IP, Top 10 tokens, invoices únicos, site mais afetado, volumetria. Permita alternar entre as
métricas (ex.: lista lateral ou tabs internas) e ordenar por coluna. Referência de UX: log viewers em Textual
usam DataTable virtualizado para grandes tabelas.

Critério de aceitação: com API mockada retornando MetricTable de fixture, as tabelas renderizam e a troca de
métrica funciona. Teste de pilot.
```

### PROMPT T6.5 — Tela Enriquecimento

```
TASK T6.5 — src/faro/tui/screens/enrichment.py.

Tela que consome GET /enrichment/{ip} para os IPs suspeitos: tabela com país, ASN/org, AbuseIPDB score,
GreyNoise classification, VirusTotal malicious, Shodan ports. Permita selecionar um IP e ver o detalhe.

Critério de aceitação: com API mockada, a tabela de enriquecimento renderiza e o detalhe por IP funciona.
Teste de pilot.
```

### PROMPT T6.6 — Tela Agente

```
TASK T6.6 — src/faro/tui/screens/agent.py.

Tela de investigação: um campo para a pergunta + seletor de playbook; botão que chama POST /investigate de
forma ASSÍNCRONA (não travar a UI — use workers do Textual); enquanto processa, mostra um indicador; ao
terminar, exibe findings, hipóteses/linhas de investigação e a timeline (via GET /agent/*). Um painel de
"chat"/log acumula as interações.

Critério de aceitação: com a API mockada (investigate retorna findings/timeline fixos), a tela dispara a
chamada sem congelar e renderiza o resultado. Teste de pilot.
```

### PROMPT T6.7 — Tela Relatórios

```
TASK T6.7 — src/faro/tui/screens/reports.py.

Tela que lista os relatórios Markdown (reports/*.md) e os renderiza no terminal (widget Markdown do Textual,
estilo frogmouth), com navegação/TOC; um botão para disparar o export (chama scripts/export_reports.py ou um
endpoint, à sua escolha — mantenha simples). Ler os .md pode ser local (é apresentação de arquivo, não lógica
de negócio de caso).

Critério de aceitação: a tela lista e renderiza um .md de fixture; o botão de export chama o pipeline. Teste
de pilot.
```

### PROMPT T6.8 — Testes de smoke da TUI

```
TASK T6.8 — tests/test_tui.py.

Usando o Textual pilot (run_test), com a API totalmente mockada (monkeypatch do api_client): monte o app,
navegue por todas as 5 telas e verifique que cada uma monta e consome seu(s) endpoint(s) sem exceção. Garanta
também o teste de fronteira de T6.1 (TUI não importa forensics/agent).

Critério de aceitação: `pytest -q tests/test_tui.py` passa; nenhuma chamada de rede real; nenhuma importação
de forensics/agent na camada TUI.
```

---

Fim do pacote. Ordem de dispatch recomendada: EPIC 0 → 1 → 2 → 3 → 4 → 5 → 6. Valide o Critério de aceitação
de cada task (rode `pytest -q`) antes de seguir para a próxima.
