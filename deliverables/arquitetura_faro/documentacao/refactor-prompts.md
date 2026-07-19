# FARO — Pacote de Prompts de Refatoração Multi-Vulnerabilidade

Prompts prontos para dispatch a um **modelo construtor de menor capacidade** (ex.: DeepSeek/Qwen via IDE
agêntica). Implementam o [multi-vuln-refactor-plan.md](multi-vuln-refactor-plan.md) (EPICs R0..R9): transformar
o FARO de "só IDOR" numa plataforma de **detectores plugáveis**, SEM implementar uma segunda vulnerabilidade.

**Fluxo de uso (idêntico ao [build-prompts.md](build-prompts.md)):**

1. **Cole o `PROMPT R0` primeiro** (ou coloque nas *rules*/system da IDE). Ele carrega o contexto do
   projeto, o *ground truth* e as regras invioláveis desta refatoração. Mantenha em contexto a sessão toda.
2. Envie **uma task por vez**, na ordem R0.1 → … → R9.3. Cada task é autocontida e repete as restrições
   críticas — não confie que o modelo "lembra".
3. Ao terminar uma task, **rode `pytest -q` e o gate de ground truth** antes de seguir. Se qualquer número do
   IDOR mudar, a task está errada: reverta e reenvie.

> **Regra de ouro para modelo fraco:** um arquivo por task, escopo fechado, critério de aceitação explícito,
> e o mantra da refatoração: **mover código, não mudar comportamento.** Se o modelo tentar "melhorar" a
> lógica de detecção ou fazer duas tasks de uma vez, corte e reenvie só a task atual.

---

## PROMPT R0 — Contexto da refatoração (cole primeiro / use como *rules*)

```
Você é um engenheiro de software fazendo uma REFATORAÇÃO INCREMENTAL de uma plataforma forense em Python
chamada FARO. Você receberá UMA task por vez, com escopo fechado (em geral 1 arquivo) e um "Critério de
aceitação". Sua função: executar EXATAMENTE aquela task — nada a mais — e parar.

## Natureza do trabalho: é REFATORAÇÃO, não reescrita
O objetivo é MOVER código existente para uma nova estrutura de "detectores plugáveis", SEM alterar o
comportamento nem os resultados. A regra número 1: **os números que o FARO produz para o caso IDOR não podem
mudar.** Refatorar = mesma saída, estrutura diferente. Se você se pegar "melhorando" a heurística de
detecção, PARE — não é isso.

## O que é o FARO
Uma investigação forense reprodutível sobre ~1.18 GB de logs web de um endpoint de faturamento com uma
vulnerabilidade IDOR (GET /invoices/search?invoice_id&site_id&authtoken) que expõe PII. Determina SE houve
exploração e QUAL o alcance, de forma admissível (todo número rastreável a código, não a geração de modelo).

## Por que esta refatoração
Hoje a camada de detecção (src/faro/forensics/detect.py) é fisicamente amarrada ao IDOR. Queremos que cada
tipo de vulnerabilidade seja um "detector plugável" que implementa um contrato comum, reaproveitando um
esqueleto compartilhado (clustering, scoring, deteção de automação). NÃO vamos implementar uma segunda
vulnerabilidade agora — só generalizar o IDOR como o PRIMEIRO plugin e construir as costuras.

## Estrutura ALVO (você vai construí-la ao longo das tasks)
    src/faro/forensics/
      detectors/
        __init__.py        # expõe o registry
        base.py            # Protocol Detector + tipos do evento canônico
        registry.py        # DETECTORS, get_detector, applicable_detectors
        idor.py            # IdorDetector — o primeiro plugin (código atual de detect.py)
        _shared/
          __init__.py
          automation.py    # TOOL_USER_AGENTS, TOOL_UA_PATTERN, _is_tool_ua  (movidos de detect.py)
          scoring.py       # _robust_z, anomaly_score genérico              (movidos de detect.py)
          clustering.py    # _UnionFind, componentes conexos, _letter        (movidos de detect.py)
      adapters/
        __init__.py
        base.py            # LogAdapter protocol
        access_log.py      # mapeia o CSV do IDOR → schema canônico
      detect.py            # vira um SHIM fino: reexporta a API antiga delegando ao IdorDetector

## ESTADO ATUAL de src/faro/forensics/detect.py (o que existe hoje — você vai mover, não apagar)
Símbolos públicos que OUTROS módulos importam e que NÃO podem sumir (mantenha via shim):
  - TOOL_USER_AGENTS, TOOL_UA_PATTERN, SUCCESS_CODES, TEST_TOKEN_PATTERN, COMPROMISED_TOKENS
  - derive_suspicious_tokens(lf, ...), write_indicators(...), load_indicators(...)
  - ip_features(lf, suspicious_tokens=None) -> pl.DataFrame
  - anomaly_score(features) -> pl.DataFrame
  - discover_clusters(features) -> pl.DataFrame  e  label_clusters(features) (alias)
  - blast_radius(lf) -> dict
  - validate_against_known(labeled) -> dict ; KNOWN_COMPROMISED_TOKENS
Consumidores conhecidos (NÃO quebre os imports deles):
  - src/faro/pipeline.py  → detect.label_clusters(detect.ip_features(clean)), detect.blast_radius, detect.validate_against_known
  - src/faro/api/service.py, src/faro/forensics/pack.py, tests/test_detect.py

## GROUND TRUTH do dataset (o gate de não-regressão — divergência = bug seu)
Arquivo: data/raw/three_months_2025.csv (~1.18 GB, 4.478.619 linhas, 8 colunas).
- Header com typo ORIGINAL (preserve): timestamp, http_staus, http_host, http_uri, http_method, http_referer,
  http_user_agent, source_ip
- Timestamp em formato YYYY-DD-MM (parse "%Y-%d-%mT%H:%M"). Range real out–dez/2025. NÃO mexa nisso.
- Cluster A (scraping distribuído): 5 IPs = 73.130.229.200, 216.21.168.27, 74.88.210.56, 204.210.158.207,
  24.163.83.34; tokens comprometidos mateuser/jacintobuyer/marcianobuyer/mantecoluser.
- Cluster B (credencial de teste): /24 181.88.192.0/24 (IPs .16/.48/.59/.87/.115); tokens TEST-ID-*.
- Blast radius: 10.199 invoice_id distintos com sucesso (status 200/201/202/304) de 10.233 (~99,7%).
- A detecção é NÃO-supervisionada: detect.py NÃO tem IPs hardcoded; deriva tokens e descobre clusters por
  componentes conexos (mesmo /24 OU token suspeito compartilhado). O nº de clusters EMERGE. Preserve isso.

## REGRAS INVIOLÁVEIS DESTA REFATORAÇÃO
1. Comportamento idêntico: a saída do IDOR (clusters, blast radius, tokens derivados) não muda. Rode o gate.
2. NUNCA hardcode os IPs/tokens do ground truth como "resposta" no detector (continua não-supervisionado).
   O ground truth serve só para VALIDAR (validate_against_known), nunca para produzir o resultado.
3. Retrocompatibilidade via SHIM: detect.py continua exportando os mesmos nomes; consumidores não mudam até
   a task que explicitamente os migra.
4. Fronteiras de camada: forensics NÃO importa agent/api/tui. Sem novas dependências externas.
5. ADR-000: o LLM nunca lê logs crus — só evidence packs. Isso não muda.
6. Determinismo primeiro: todo código movido continua com teste; mocke LLMs/rede nos testes.

## STACK E CONVENÇÕES
- Python 3.11+. Type hints em tudo. Docstrings curtas. Identificadores em inglês. Polars para dados.
- Testes: pytest em tests/. Não faça I/O de rede em teste. Não commite .env nem data/raw/.

## COMO RESPONDER A CADA TASK
- Entregue o(s) arquivo(s) COMPLETO(s) com o caminho exato no topo (ex.: # src/faro/forensics/detectors/idor.py).
- Ao MOVER código, copie a lógica VERBATIM; só ajuste imports. Não reescreva algoritmos.
- No fim: liste o comando de teste e confirme o Critério de aceitação + o gate de ground truth.
- Ambiguidade → escolha o default mais simples e ANOTE a suposição. Não invente escopo novo.
```

---

## EPIC R0 — Fundação: contrato, registry e esqueleto compartilhado

### PROMPT R0.1 — Esqueleto compartilhado (mover, não mudar)

```
TASK R0.1 — Extrair o esqueleto agnóstico de detect.py para detectors/_shared/.

Crie o pacote src/faro/forensics/detectors/_shared/ e MOVA para lá, VERBATIM (mesma lógica, só ajustando
imports), os seguintes símbolos que hoje vivem em src/faro/forensics/detect.py:

1. src/faro/forensics/detectors/_shared/automation.py:
   - TOOL_USER_AGENTS (set[str])
   - TOOL_UA_PATTERN (re.Pattern) e a função _is_tool_ua() -> pl.Expr
   - SUCCESS_CODES (set[str]) e TEST_TOKEN_PATTERN
2. src/faro/forensics/detectors/_shared/scoring.py:
   - _robust_z(series) -> pl.Series
   - anomaly_score(features) -> pl.DataFrame  (mantenha a assinatura e a fórmula EXATAS)
3. src/faro/forensics/detectors/_shared/clustering.py:
   - a classe _UnionFind
   - a função _letter(idx) -> str
   (a lógica de componentes conexos em si fica no detector por enquanto; aqui só as primitivas reutilizáveis)

Crie também src/faro/forensics/detectors/__init__.py e .../_shared/__init__.py (podem estar vazios ou
reexportar). NÃO altere detect.py ainda (isso é a próxima task). NÃO mude nenhuma fórmula.

Critério de aceitação: `python -c "from faro.forensics.detectors._shared import automation, scoring, clustering"`
importa sem erro; os valores de TOOL_USER_AGENTS e SUCCESS_CODES são idênticos aos de detect.py. Crie
tests/test_shared_skeleton.py verificando que _robust_z e _letter produzem os mesmos resultados de antes
(ex.: _letter(0)=="A", _letter(25)=="Z", _letter(26)=="AA").
```

### PROMPT R0.2 — Contrato Detector (protocolo) + tipos do evento canônico

```
TASK R0.2 — Definir o contrato dos detectores.

Crie src/faro/forensics/detectors/base.py. Ele NÃO implementa detecção — só define o contrato.

Conteúdo:
1. Um typing.Protocol `Detector` com estes atributos e métodos (use Protocol, não ABC):
   - name: str                     # ex.: "idor"
   - playbook_name: str            # ex.: "idor"
   - required_fields: set[str]     # colunas canônicas que o detector precisa
   - def applicable(self, schema: set[str]) -> bool
   - def features(self, lf: "pl.LazyFrame") -> "pl.DataFrame"
   - def score(self, feats: "pl.DataFrame") -> "pl.DataFrame"
   - def cluster(self, scored: "pl.DataFrame") -> "pl.DataFrame"
   - def blast_radius(self, lf: "pl.LazyFrame", labeled: "pl.DataFrame") -> dict
   - def build_packs(self, out_dir) -> list        # gera os evidence packs namespaced
   - def validate(self, labeled: "pl.DataFrame") -> dict   # opcional; default pode retornar {}
2. Constantes do schema canônico (apenas nomes, para documentar o contrato — ADR-014):
   CANONICAL_FIELDS = {"ts","source_ip","principal","action","object","outcome","user_agent"}
   com um comentário mapeando cada um ao campo do CSV IDOR (principal=authtoken, object=invoice_id,
   outcome=http_staus, action=endpoint/método, user_agent=http_user_agent).
3. Uma dataclass ou TypedDict `DetectorResult` opcional agrupando (features, scored, labeled, blast_radius)
   se ajudar — mantenha simples.

Use imports lazy/TYPE_CHECKING para polars, para base.py não forçar a dependência na importação.

Critério de aceitação: `from faro.forensics.detectors.base import Detector, CANONICAL_FIELDS` funciona;
CANONICAL_FIELDS tem os 7 campos. Sem lógica de detecção aqui. Teste tests/test_detector_contract.py que
apenas importa e confere CANONICAL_FIELDS.
```

### PROMPT R0.3 — Registry de detectores

```
TASK R0.3 — Registry central de detectores.

Crie src/faro/forensics/detectors/registry.py com:
- DETECTORS: dict[str, Detector] — começa VAZIO (será populado quando o IdorDetector existir; por ora deixe
  um comentário indicando onde ele será registrado).
- register(detector) -> None — adiciona ao dict pelo .name.
- get_detector(name: str) -> Detector — retorna o detector ou levanta KeyError com mensagem clara listando os
  disponíveis.
- applicable_detectors(schema: set[str]) -> list[str] — retorna os names cujo .applicable(schema) é True.
- list_detectors() -> list[str].

NÃO importe idor.py aqui de forma circular; o registro do IdorDetector acontecerá dentro de idor.py (que
chama register) e detectors/__init__.py fará o import para efetivar o registro.

Critério de aceitação: com o registry vazio, list_detectors()==[] e get_detector("idor") levanta KeyError
com mensagem útil. Teste tests/test_registry.py cobrindo register/get/applicable com um detector fake mínimo
(objeto dummy com name, required_fields e applicable).
```

---

## EPIC R1 — IDOR vira o primeiro plugin

### PROMPT R1.1 — Implementar o IdorDetector (empacotar o código atual)

```
TASK R1.1 — Criar src/faro/forensics/detectors/idor.py implementando o contrato Detector com o código IDOR
que hoje vive em detect.py. MOVER a lógica, não mudá-la.

Crie a classe IdorDetector implementando o Protocol de base.py:
- name = "idor"; playbook_name = "idor"
- required_fields = {"source_ip","authtoken","invoice_id","http_staus","http_user_agent","ts","date","hour"}
- applicable(schema) = required_fields <= schema
- features(lf): a lógica ATUAL de detect.ip_features (incl. derive_suspicious_tokens quando suspicious_tokens
  é None). Importe _is_tool_ua/SUCCESS_CODES/TEST_TOKEN_PATTERN de detectors._shared.automation.
- score(feats): delega a detectors._shared.scoring.anomaly_score.
- cluster(scored): a lógica ATUAL de detect.discover_clusters (componentes conexos por /24 OU token suspeito
  compartilhado; ordena por volume; rótulos A,B,…; _profile; coluna signals). Use _UnionFind e _letter de
  detectors._shared.clustering. Mantenha _profile como método/privado do módulo.
- blast_radius(lf, labeled): a lógica ATUAL de detect.blast_radius (invoices distintos com sucesso por cluster
  descoberto + combined).
- build_packs(out_dir): por ora pode delegar ao pack.build_evidence_packs existente (mantendo caminhos atuais);
  o namespacing por detector vem em R3 — deixe um TODO comentado.
- validate(labeled): a lógica ATUAL de detect.validate_against_known (compara com KNOWN_COMPROMISED_TOKENS).
Também mantenha aqui: derive_suspicious_tokens, write_indicators, load_indicators, COMPROMISED_TOKENS e
KNOWN_COMPROMISED_TOKENS (ou importe-os do shim; escolha um lar único e evite duplicação de estado do
COMPROMISED_TOKENS — o cache deve ser um só objeto compartilhado).

No fim do arquivo: `from .registry import register; register(IdorDetector())`. E faça detectors/__init__.py
importar idor para efetivar o registro (`from . import idor`).

NÃO mude fórmulas, thresholds nem regex. É cópia fiel + reorganização em métodos.

Critério de aceitação: get_detector("idor") retorna o IdorDetector; applicable_detectors com o schema do
clean.parquet inclui "idor". Rodar features→score→cluster→blast_radius sobre o dataset real reproduz o GROUND
TRUTH (Cluster A com os 5 IPs certos, Cluster B com o /24, blast combined == 10199, tokens derivados ==
KNOWN_COMPROMISED_TOKENS). Teste: adapte um teste de fixture (como o de test_detect.py) para o IdorDetector.
```

### PROMPT R1.2 — Transformar detect.py em shim de retrocompatibilidade

```
TASK R1.2 — Reduzir src/faro/forensics/detect.py a um SHIM que delega ao IdorDetector, mantendo TODOS os
símbolos públicos que outros módulos importam.

Reescreva detect.py para que ele apenas reexporte/adapte, sem lógica duplicada:
- from .detectors._shared.automation import TOOL_USER_AGENTS, TOOL_UA_PATTERN, _is_tool_ua, SUCCESS_CODES, TEST_TOKEN_PATTERN
- from .detectors._shared.scoring import anomaly_score, _robust_z
- from .detectors.idor import (IdorDetector, derive_suspicious_tokens, write_indicators, load_indicators,
    COMPROMISED_TOKENS, KNOWN_COMPROMISED_TOKENS)
- Defina um singleton: _IDOR = IdorDetector()
- ip_features(lf, suspicious_tokens=None) -> delega a _IDOR.features (mantendo o parâmetro).
- discover_clusters(features) -> _IDOR.cluster(_IDOR.score-aware...) — replique a composição que discover_clusters
  fazia (score interno + cluster). label_clusters = alias de discover_clusters.
- blast_radius(lf) -> reproduz a assinatura antiga (recebe só lf): internamente faz features→cluster→blast.
- validate_against_known(labeled) -> _IDOR.validate(labeled).
Garanta que a semântica de cada função é IDÊNTICA à de antes (mesmos argumentos, mesmo retorno).

Consumidores a NÃO quebrar (rode os imports deles): pipeline.py, api/service.py, forensics/pack.py, tests/*.

Critério de aceitação: `pytest -q` passa SEM alterar pipeline.py/service.py/pack.py. tests/test_detect.py
continua verde. O gate de ground truth (rodar o pipeline no dataset real e conferir 10199 + os 10 IPs) bate.
```

---

## EPIC R2 — Normalização de logs (adapters)

### PROMPT R2.1 — Adapter do access-log IDOR → schema canônico

```
TASK R2.1 — Camada de normalização (ADR-014), começando pelo formato que já temos.

Crie src/faro/forensics/adapters/base.py com um Protocol LogAdapter:
- format_name: str
- def detect(self, columns: set[str]) -> bool   # este adapter reconhece este log?
- def to_canonical(self, lf: "pl.LazyFrame") -> "pl.LazyFrame"  # adiciona colunas canônicas

Crie src/faro/forensics/adapters/access_log.py com AccessLogAdapter (format_name="idor_access_log"):
- detect: True quando as colunas incluem {"http_uri","http_staus","source_ip","http_user_agent"}.
- to_canonical: recebe o clean.parquet (que já tem ts/date/hour/endpoint/invoice_id/site_id/authtoken via
  parse.py) e ADICIONA colunas-alias canônicas SEM remover as originais:
    principal   = authtoken
    object      = invoice_id
    outcome     = http_staus
    action      = endpoint  (ou http_method se preferir; documente)
    user_agent  = http_user_agent
  (source_ip e ts já existem com o nome canônico). NÃO altere/renomeie as colunas existentes — só adicione as
  aliases. Assim o IdorDetector continua lendo as colunas originais e nada quebra.

Critério de aceitação: AccessLogAdapter().detect(cols_do_clean) == True; to_canonical adiciona
principal/object/outcome/action/user_agent preservando as colunas originais. Teste tests/test_adapters.py com
um LazyFrame de fixture pequeno.
```

### PROMPT R2.2 — Ligar required_fields ao schema disponível (checagem de aplicabilidade)

```
TASK R2.2 — Fazer applicable() operar sobre o schema real, sem mudar comportamento.

Objetivo: garantir que applicable_detectors(schema) escolhe o IDOR corretamente para o dataset da prova.
- Adicione um helper em src/faro/forensics/detectors/registry.py:
    schema_of(lf_or_columns) -> set[str]  # extrai o set de nomes de coluna de um LazyFrame/DataFrame ou aceita
                                          # um set já pronto.
- Confirme que IdorDetector.required_fields é subconjunto do schema do clean.parquet (as 8 originais + as
  derivadas ts/date/hour/endpoint/invoice_id/site_id/authtoken). Se você usou as colunas canônicas em algum
  lugar, garanta consistência: o IDOR deve funcionar tanto com as colunas originais quanto após o adapter.
NÃO mude a lógica de detecção. Apenas a plumbing de checagem de schema.

Critério de aceitação: applicable_detectors(schema_do_clean) == ["idor"]; applicable_detectors(set()) == [].
Teste em tests/test_registry.py estendido.
```

---

## EPIC R3 — Pipeline multi-detector

### PROMPT R3.1 — pipeline.py roda detectores via registry + packs namespaced

```
TASK R3.1 — Generalizar o passo de detecção em src/faro/pipeline.py.

ESTADO ATUAL (a linha a substituir): dentro de run_pipeline há
    labeled = step("detect", lambda: detect.label_clusters(detect.ip_features(clean)))
    suspects = ...
    br = detect.blast_radius(clean)
    ...
    validation = detect.validate_against_known(labeled)

Refatore para iterar sobre os detectores aplicáveis:
1. Determine o schema do clean (via registry.schema_of) e obtenha detectors = applicable_detectors(schema).
2. Para cada name em detectors: obtenha det = get_detector(name); rode feats=det.features(clean);
   labeled=det.cluster(det.score(feats)); br=det.blast_radius(clean, labeled); det.build_packs(...).
   Escreva os packs em evidence/evidence_packs/{name}/ (ADR-016). Grave também
   evidence/evidence_packs/detectors_manifest.json = {"detectors": [names...], "primary": names[0]}.
3. RETROCOMPAT: quando o único detector for "idor", ALÉM de escrever em .../idor/, garanta que os leitores
   legados que esperam evidence/evidence_packs/*.json diretamente continuem funcionando. Escolha UMA
   estratégia e documente: (a) escrever também na raiz (cópia/symlink lógico), ou (b) fazer os leitores
   resolverem "primary" pelo manifesto. Prefira (a) para menor risco nesta fase.
4. Mantenha o summary final com os mesmos campos (clusters, suspects, blast_radius, tokens_match_ground_truth).
   Para o IDOR, tokens_match continua vindo de det.validate(labeled).

NÃO mude a ordem das etapas clean→metrics→detect→enrich→packs nem a lógica de workspace/cases.

Critério de aceitação: rodar o pipeline no dataset real gera evidence/evidence_packs/idor/*.json E mantém os
packs acessíveis no caminho legado; detectors_manifest.json lista ["idor"]; summary["blast_radius"] e os
suspects batem com o ground truth. `pytest -q` verde.
```

---

## EPIC R4 — Tools do agente detector-aware

### PROMPT R4.1 — Tools aceitam parâmetro detector (default "idor")

```
TASK R4.1 — Tornar as tools do agente detector-aware, preservando o comportamento default.

ESTADO ATUAL: src/faro/agent/tools.py tem PACKS_DIR = Path("evidence/evidence_packs") e _read_pack(name) que
lê PACKS_DIR/name. As tools get_case_summary, get_top_ips, get_ip_profile, get_status_by_ip, get_ip_enrichment,
get_cluster_summary, get_timeline, query_aggregate_sql leem desses caminhos fixos.

Refatore com o MÍNIMO de superfície:
- Adicione um helper _packs_dir(detector: str = "idor") -> Path que resolve evidence/evidence_packs/{detector}
  se existir, senão cai no caminho legado evidence/evidence_packs (retrocompat da estratégia R3.1a).
- Faça _read_pack(name, detector="idor") usar _packs_dir(detector).
- Adicione um parâmetro opcional detector: str = "idor" às tools que leem packs (get_case_summary, get_top_ips,
  get_ip_profile, get_cluster_summary, get_timeline). Mantenha o default "idor" para não mudar o comportamento
  atual. query_aggregate_sql e get_status_by_ip (que usam DuckDB sobre aggregates) ficam iguais.
- Toda tool continua retornando o campo "source".

NÃO altere a assinatura observável quando detector não é passado (as chamadas atuais no graph.py continuam
funcionando sem mudança).

Critério de aceitação: chamadas sem detector reproduzem o comportamento atual (tests/test_tools* ou equivalente
verdes); com detector="idor" leem de evidence/evidence_packs/idor. Teste com packs de fixture nos dois layouts.
```

---

## EPIC R5 — Grafo: router → subgraph Solver–Critic (fan-out) → correlate → compose

### PROMPT R5.1 — Extrair o par Solver–Critic para um subgraph parametrizável

```
TASK R5.1 — Refatorar src/faro/agent/graph.py para que os nós solver/critic/refine formem um SUBGRAPH
reutilizável, parametrizado por detector — SEM mudar o resultado no caso de 1 detector.

ESTADO ATUAL: build_graph() monta um StateGraph linear: triage → solver → critic → (conditional refine) →
compose → END. Os nós são _triage, _solver, _critic, _refine, _compose. run_investigation(question, playbook,
...) invoca o grafo e persiste findings/hypotheses/timeline/summary.

Refatore:
- Crie build_investigation_subgraph(detector: str, solver_llm, critic_llm) -> compiled graph, contendo
  solver→critic→refine(loop)→(saída), operando sobre um estado que carrega o detector/playbook. Mantenha a
  lógica atual de _solver/_critic/_refine VERBATIM (mesma parsing de JSON, mesmo best-parse across iterations,
  mesmo max_iterations). O playbook usado é o do detector (por ora "idor").
- build_graph() continua existindo e, no caso de 1 detector, produz um grafo equivalente ao atual
  (triage → subgraph(idor) → compose). O objetivo é ZERO mudança de saída para o IDOR.

NÃO altere prompts, _extract_json, _build_timeline_md, nem a persistência de arquivos.

Critério de aceitação: tests/test_graph.py (com LLMs mockados) continua verde e run_investigation gera os
mesmos artefatos que antes. Adicione um teste que monta build_investigation_subgraph("idor", mock, mock) e
roda um passo.
```

### PROMPT R5.2 — Nó `route` (determinístico) lendo o manifesto de detectores

```
TASK R5.2 — Adicionar o nó de roteamento ao grafo.

Crie um nó _route(state) em src/faro/agent/graph.py que:
- Lê evidence/evidence_packs/detectors_manifest.json (se não existir, assume ["idor"] para retrocompat).
- Popula state["detectors"] = lista de names a investigar (por ora, os do manifesto).
- É DETERMINÍSTICO: nenhuma chamada de LLM aqui. É só leitura de arquivo + decisão.

Ligue _route como novo entry point antes de triage (route → triage → subgraph → …), ou funda route dentro de
triage se for mais simples — desde que state["detectors"] fique disponível. Mantenha o comportamento N=1.

Critério de aceitação: com manifesto ausente ou ["idor"], state["detectors"]==["idor"] e a investigação roda
igual. Teste tests/test_graph_route.py com um manifesto de fixture (["idor"]) e sem manifesto.
```

### PROMPT R5.3 — Fan-out por detector (Send) + nó `correlate` (pass-through em N=1)

```
TASK R5.3 — Fan-out sobre os detectores e junção dos resultados.

Usando o padrão de fan-out do LangGraph (Send) a partir de _route:
- Para cada name em state["detectors"], despache uma execução do subgraph de investigação daquele detector
  (build_investigation_subgraph). Acumule os resultados por detector no estado (use um reducer/Annotated ou
  um dict state["by_detector"][name] = resultado). Se o Send não estiver disponível na versão instalada do
  langgraph, faça um laço sequencial equivalente (documente a escolha) — o importante é a ESTRUTURA por
  detector.
- Crie o nó _correlate(state): funde os findings de todos os detectores. Em N=1 é PASS-THROUGH (copia o único
  resultado para o estado top-level, exatamente como hoje). Deixe comentado o ponto de extensão: correlação
  cruzada (mesmo IP/token/subnet entre detectores → elevar severidade / marcar ator coordenado).
- _compose consolida a partir de state["by_detector"] (em N=1, idêntico ao atual).

REGRA CRÍTICA: para 1 detector (IDOR), a saída final (findings/hypotheses/timeline/summary) deve ser
BYTE-A-BYTE equivalente à de antes desta task (a não ser por ordenação estável). Se divergir, ajuste o
pass-through.

Critério de aceitação: tests/test_graph.py (mock) verde e saída IDOR inalterada. Novo teste com um "detector
fake" registrado (2 detectores) que exercita o fan-out e o _correlate juntando 2 conjuntos de findings —
provando a costura sem depender de uma 2ª vulnerabilidade real.
```

---

## EPIC R6 — API detector-aware

### PROMPT R6.1 — Endpoints expõem o detector (default preserva comportamento)

```
TASK R6.1 — Tornar a API detector-aware sem quebrar clientes atuais.

Em src/faro/api/main.py e service.py:
- Novo endpoint GET /detectors → lista os detectores do registry (name, playbook_name, applicable para o caso
  ativo via applicable_detectors(schema do clean)).
- POST /investigate ganha um campo opcional detector: str = "idor" no body (ou query). Default "idor" ⇒
  comportamento atual. Passe-o adiante a run_investigation/route.
- Os GETs de leitura de caso (case/summary, metrics, packs, agent/*) ganham um query param opcional
  ?detector=idor que, quando presente, resolve os packs namespaced; ausente ⇒ comportamento legado.
Atualize os schemas Pydantic conforme necessário (campo detector opcional).

Critério de aceitação: chamadas existentes SEM detector continuam retornando o mesmo (tests/test_api.py
verde); GET /detectors lista ["idor"]; POST /investigate?detector=idor funciona. Adicione casos a
tests/test_api.py.
```

---

## EPIC R7 — TUI: seleção de vulnerabilidade

### PROMPT R7.1 — Seletor de detector na tela do Agente

```
TASK R7.1 — Adicionar seleção de detector/vulnerabilidade à TUI, mantendo-a cliente puro da API.

Em src/faro/tui/screens/agent.py: adicione um seletor (Select/RadioSet) de detector, populado via GET
/detectors (através do faro.api.client, nunca importando forensics/agent). Ao investigar, envie o detector
escolhido no POST /investigate. Default: "idor". Se só houver um detector, o seletor pode ficar desabilitado
mostrando "idor".

NÃO introduza lógica de negócio na TUI; tudo via HTTP. Mantenha os workers async (não travar a UI).

Critério de aceitação: com a API mockada retornando /detectors=["idor"], a tela monta, mostra o seletor e
dispara /investigate com o detector selecionado. Teste de pilot em tests/test_tui.py (ou equivalente).
```

---

## EPIC R8 — Reporting multi-detector

### PROMPT R8.1 — Laudo com seções por detector + correlação (idêntico em N=1)

```
TASK R8.1 — Generalizar src/faro/reporting.py para múltiplos detectores sem mudar o laudo do IDOR.

- Refatore render_reports para iterar sobre os detectores presentes no caso ativo (via detectors_manifest.json;
  fallback ["idor"]). Para cada detector, emita a seção de achados a partir dos seus packs namespaced +
  summary.json do agente daquele detector.
- Adicione uma seção "Correlação entre vulnerabilidades" que, em N=1, sai vazia/nota "N/A (único vetor
  analisado)". Deixe o ponto de extensão comentado.
- REGRA: para o caso IDOR sozinho, o relatório gerado deve ser equivalente ao atual (mesmas seções, mesmos
  números). O gating do ADR-010 (só gera laudo após o agente rodar) permanece.

Critério de aceitação: com só o IDOR, os reports/*.md saem equivalentes aos de antes; a estrutura aceita N
seções. Testes de reporting (se existirem) verdes; senão adicione um teste mínimo de smoke com fixtures.
```

---

## EPIC R9 — Testes de contrato e não-regressão

### PROMPT R9.1 — Testes de contrato do Detector

```
TASK R9.1 — tests/test_detector_contracts.py.

Escreva testes que, para CADA detector em registry.list_detectors():
- tem name e playbook_name não-vazios; existe o arquivo de playbook correspondente em
  src/faro/agent/playbooks/{playbook_name}.md;
- required_fields é um set não-vazio de strings;
- applicable(required_fields) é True e applicable(set()) é False;
- os métodos features/score/cluster/blast_radius existem e são chamáveis.
Isso garante que qualquer detector futuro respeite o contrato.

Critério de aceitação: `pytest -q tests/test_detector_contracts.py` passa para o IDOR (o único detector real).
```

### PROMPT R9.2 — Gate de não-regressão do IDOR (ground truth)

```
TASK R9.2 — tests/test_idor_regression.py (o gate).

Escreva um teste que roda o IdorDetector sobre um FIXTURE que reproduz em miniatura os dois clusters (um IP
low&slow com UA de tool + token "comprometido"; um bloco de IPs no mesmo /24 com PostmanRuntime + token TEST)
e valida: os rótulos A/B corretos, o blast radius combinado esperado do fixture, e derive_suspicious_tokens
retornando o conjunto esperado. NÃO use o CSV real no teste (é grande e lento) — o fixture deve ser
determinístico e pequeno, mas replicar a ESTRUTURA que produz o ground truth.

Documente no topo do arquivo: "Este teste é o guardrail do ADR-018 — se ele quebrar após uma refatoração, a
refatoração alterou o comportamento do IDOR e deve ser revertida."

Critério de aceitação: passa com o IdorDetector atual; se alguém mudar uma fórmula/threshold do IDOR, quebra.
```

### PROMPT R9.3 — Teste do fan-out com detector fake (N=2)

```
TASK R9.3 — tests/test_router_fanout.py.

Registre (só no teste, via registry.register) um "FakeDetector" mínimo (name="fake", required_fields simples,
features/score/cluster/blast_radius triviais sobre um fixture) e um detectors_manifest de fixture com
["idor","fake"]. Verifique que:
- applicable_detectors inclui ambos quando o schema serve;
- o grafo (com LLMs mockados) faz fan-out para os dois e o _correlate junta os findings dos dois detectores;
- com manifesto ["idor"] apenas, a saída é a de N=1 (não-regressão).
Limpe o registro do FakeDetector ao fim do teste (fixture/teardown) para não vazar estado entre testes.

Critério de aceitação: `pytest -q tests/test_router_fanout.py` passa; demonstra o caminho multi-detector sem
uma segunda vulnerabilidade real.
```

---

Fim do pacote de refatoração. Ordem de dispatch: R0.1 → R0.2 → R0.3 → R1.1 → R1.2 → R2.1 → R2.2 → R3.1 →
R4.1 → R5.1 → R5.2 → R5.3 → (R6.1, R7.1, R8.1) → R9.1 → R9.2 → R9.3.

**Após CADA task:** rode `pytest -q`. Após R1.2, R2.2, R3.1 e R5.3 rode também o gate de ground truth (pipeline
no dataset real, conferindo blast radius 10.199 + os 10 IPs dos clusters A/B). Divergência = a task alterou o
comportamento do IDOR → reverta e reenvie a task.
```
