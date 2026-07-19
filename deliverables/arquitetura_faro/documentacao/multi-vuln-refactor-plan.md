# FARO — Plano de Refatoração Multi-Vulnerabilidade (arquitetura de *detectores plugáveis*)

> **Status: PLANO (não executado).** Este documento descreve a refatoração que transforma o FARO de um
> analisador de **um** tipo de vulnerabilidade (IDOR) em uma plataforma **multi-ataque** onde cada
> vulnerabilidade é um *plugin* determinístico. Nenhuma linha foi alterada ainda — este é o roteiro de
> execução, o racional de design (por que assim) e o mapa do que muda no código, na documentação (`docs/`)
> e nos entregáveis (`deliverables/`).
>
> **Checkpoint de referência:** `cf7f2b9` (estado single-IDOR salvo antes desta refatoração).

---

## 0. Por que esta refatoração — o argumento de valor

O enunciado da prova pede explicitamente (Tarefa 3):

> *"O agente deve ser **reutilizável para casos semelhantes**."* … *"Serão valorizadas **capacidades
> adicionais** que agreguem ao desafio."*

Hoje o FARO já entrega isso **no nível do agente** (playbooks como dados: um novo ataque = um novo `.md`).
Mas a **camada determinística** (`detect.py`) ainda é fisicamente amarrada ao IDOR: os *eixos de feature*, o
*objeto de blast radius* (`invoice_id`) e a hipótese "abuso = token comprometido" estão hard-coded. Ou seja:
o **cérebro** (agente) é reutilizável, mas os **olhos** (detecção) só enxergam IDOR.

### O fluxo de trabalho que esta refatoração atende

O cenário da prova é um fluxo real de time de AppSec/DFIR:

```
WebAppSec identifica a vulnerabilidade  ─►  Legal/IR pede: "isto foi explorado? qual o alcance?"
        (IDOR, SQLi, path traversal…)              └─►  FARO valida a exploração sobre os logs
```

A demanda **chega com a vulnerabilidade já identificada**. O valor do FARO não é *descobrir* a falha
(isso é pentest/scanner) — é **validar forensemente se aquela falha específica foi explorada e medir o
alcance**, de forma admissível (ADR-000). Para caber nesse fluxo, o FARO precisa aceitar *qual* vulnerabilidade
validar como **entrada**, e ter um detector determinístico por classe de vulnerabilidade.

> **Frase-âncora para a banca:** *"O determinismo é o contrato (admissibilidade), não o gargalo. A
> extensibilidade não vem de tornar o detector 'menos estático' — vem de tornar o **conjunto de detectores
> plugável**. O LLM nunca vira o detector; ele continua sendo o roteador e o sintetizador sobre evidência
> determinística."*

**Escopo explícito deste trabalho:** NÃO vamos implementar uma segunda vulnerabilidade agora. Vamos (a)
**generalizar** o código extraindo o IDOR como o *primeiro* detector plugável, (b) **construir as costuras**
(registry, router, reduce) já operando no caso degenerado N=1, e (c) **documentar** o mecanismo de extensão
com um *exemplo trabalhado em papel* (spec de um detector de SQLi) — provando a escalabilidade sem construí-la.

---

## 1. Diagnóstico — o que já é genérico vs. o que está amarrado ao IDOR

Auditoria do [detect.py](../../../src/faro/forensics/detect.py) atual:

| Componente | Situação | Destino na refatoração |
|---|---|---|
| `TOOL_UA_PATTERN`, `_is_tool_ua()` | genérico (automação é sinal transversal) | **compartilhado** (`signals/automation.py`) |
| `_robust_z`, `anomaly_score` | scoring robusto sobre eixos | **compartilhado** (esqueleto), eixos vêm do detector |
| `_UnionFind`, `discover_clusters` | graph clustering puro | **compartilhado** (`clustering.py`) |
| `ip_features` (colunas `distinct_invoices`, `success_invoices`, `uses_compromised_token`) | **amarrado ao IDOR** | vira `IdorDetector.features()` |
| `blast_radius` (conta `invoice_id`) | **amarrado ao IDOR** | vira `IdorDetector.blast_radius()` |
| `derive_suspicious_tokens` | específico (token-cêntrico) | vira `IdorDetector` (ou signal compartilhado) |
| `validate_against_known`, `KNOWN_COMPROMISED_TOKENS` | validação IDOR | vira `IdorDetector.validate()` |

Outras camadas com acoplamento a IDOR a tratar:

- [tools.py](../../../src/faro/agent/tools.py) — lê caminhos **fixos** (`clusters.json`, `ip_profiles.json`).
- [graph.py](../../../src/faro/agent/graph.py) — grafo **linear mono-playbook**; `_triage` já assume os packs IDOR.
- [pipeline.py](../../../src/faro/pipeline.py) — `step("detect", …)` chama `detect.label_clusters` diretamente.
- `api/`, `tui/`, `reporting.py` — assumem "os" clusters (singular, IDOR).

---

## 2. Novos ADRs (a documentar em `docs/decisions.md` + `deliverables/decisions/`)

> Formato existente: Decisão → Alternativas → Justificativa → Consequência. Estes **estendem** os ADR-000..012.

- **ADR-013 — Arquitetura de *detectores plugáveis* (registry).** Cada classe de vulnerabilidade é um módulo
  que implementa o protocolo `Detector`. Um `DETECTORS` registry mapeia `name → Detector`. *Alternativa:*
  manter `if vuln == "idor"` espalhado. *Justificativa:* materializa a reutilização exigida pela Tarefa 3 no
  nível dos "olhos", não só do "cérebro"; adicionar vuln = adicionar um plugin, sem tocar no esqueleto.
  *Consequência:* `detect.py` vira `forensics/detectors/` (pacote); o IDOR é o primeiro plugin.

- **ADR-014 — Esquema de evento canônico + camada de normalização.** Cada tipo de log (access log, auth log,
  WAF, app/DB) é normalizado para um **schema canônico** mínimo (`ts, source_ip, principal, action, object,
  outcome, user_agent, raw…`). Cada detector declara `required_fields`. *Alternativa:* cada detector parseia
  o log cru do seu jeito. *Justificativa:* separa "de onde vêm os campos" de "o que o detector faz com eles";
  o esqueleto de clustering/scoring opera sobre o canônico. *Consequência:* `ingest`/`parse` ganham
  *adapters* por formato; o IDOR access-log é o primeiro adapter.

- **ADR-015 — Grafo do agente evolui de linear para *supervisor → fan-out → reduce*.** Um nó `route`
  (determinístico) escolhe quais detectores/playbooks rodar; o par Solver–Critic vira um **subgraph
  reutilizável** instanciado por detector (via `Send` do LangGraph); um nó `correlate/reduce` funde os
  achados e faz correlação cruzada. *Alternativa:* manter linear e rodar N vezes por fora. *Justificativa:*
  a correlação entre vulnerabilidades (mesmo IP em scraping **e** em ATO = ator coordenado) só é possível com
  um reduce; o `Send` é o padrão nativo de fan-out do LangGraph. *Consequência:* funciona no caso N=1
  (degenerado) hoje; adicionar detector depois **não** muda o grafo.

- **ADR-016 — Evidence packs *namespaced* por detector.** Packs passam a viver em
  `evidence/evidence_packs/{detector}/…`; um `manifest` por caso lista os detectores executados. *Alternativa:*
  um único conjunto de packs. *Justificativa:* dois detectores produzem clusters diferentes sobre o mesmo
  dataset; misturá-los quebraria a rastreabilidade (ADR-000). *Consequência:* tools e reporting ficam
  detector-aware; retrocompatibilidade via *default detector = idor*.

- **ADR-017 — Contrato explícito Playbook ⇄ Detector.** Cada `Detector` declara seu `playbook_name`; cada
  playbook declara (em front-matter) `detector:` e a definição de *objeto de blast radius* e *critérios de
  severidade*. *Justificativa:* hoje playbook e detecção são acoplados implicitamente; formalizar o contrato
  garante que "trocar o playbook" e "trocar o detector" andem juntos. *Consequência:* validação de contrato
  em teste (todo detector tem playbook e vice-versa).

- **ADR-018 — Retrocompatibilidade e não-regressão como *guardrail*.** O `IdorDetector` **deve** reproduzir
  exatamente o ground truth atual (Cluster A ≈61.961; B ≈14.698; 10.199 invoices; tokens batem). *Justificativa:*
  a refatoração é estrutural, não deve mudar resultados. *Consequência:* os 368 testes atuais continuam verdes;
  `validate_against_known` vira teste de contrato do plugin IDOR.

---

## 3. Arquitetura alvo

```mermaid
flowchart TB
    subgraph NORM["🧱 Normalização (ADR-014)"]
      RAW["logs crus<br/>(access · auth · WAF · app)"] --> ADP["adapters por formato"] --> CANON["evento canônico<br/>ts·ip·principal·action·object·outcome"]
    end

    subgraph REG["🧩 Registry de detectores (ADR-013)"]
      direction LR
      SHARED["esqueleto compartilhado<br/>signals · robust_z · union-find · clustering"]
      IDOR["IdorDetector ✅"]
      SQLI["SqliDetector 📄 (spec)"]
      ATO["AtoDetector 📄 (spec)"]
      SHARED -.compõe.- IDOR & SQLI & ATO
    end

    CANON --> IDOR & SQLI & ATO
    IDOR --> PK["evidence_packs/{detector}/*.json<br/>(namespaced · ADR-016)"]

    subgraph GRAPH["🤖 Grafo (ADR-015)"]
      ROUTE["route<br/>quais detectores têm sinal?"] --fan-out (Send)--> SUB["subgraph Solver–Critic<br/>(1 por detector)"]
      SUB --> RED["correlate / reduce<br/>fusão + correlação cruzada"] --> COMP["compose"]
    end

    PK ==> ROUTE
    COMP --> REP["reporting multi-detector"]

    classDef done fill:#dcfce7,stroke:#16a34a;
    classDef spec fill:#fef3c7,stroke:#d97706;
    class IDOR done;
    class SQLI,ATO spec;
```

### O contrato `Detector` (esboço — não implementar ainda)

```python
class Detector(Protocol):
    name: str                    # "idor"
    playbook_name: str           # "idor"  (ADR-017)
    required_fields: set[str]    # campos canônicos que este detector precisa

    def applicable(self, schema: set[str]) -> bool: ...          # este log serve?
    def features(self, lf: pl.LazyFrame) -> pl.DataFrame: ...     # eixos próprios
    def score(self, feats: pl.DataFrame) -> pl.DataFrame: ...     # usa robust_z compartilhado
    def cluster(self, scored: pl.DataFrame) -> pl.DataFrame: ...  # usa union-find compartilhado
    def blast_radius(self, lf, labeled) -> dict: ...             # objeto próprio (invoice/conta/tabela)
    def build_packs(self, ...) -> list[Path]: ...               # packs namespaced
    def validate(self, labeled) -> dict: ...                    # opcional (ground-truth)
```

O `IdorDetector` é só o empacotamento do código atual atrás desse contrato — **mesmos números**.

---

## 4. EPICs de refatoração (código)

> Ordem por dependência. Cada EPIC tem critério de aceite. Marcador: **[estrutural agora]** = construído já
> operando em N=1; **[ativado depois]** = a costura existe, mas só exercita 2+ detectores quando um segundo
> plugin for escrito.

### EPIC R0 — Fundação: contrato + registry + schema canônico
- **R0.1** Criar `forensics/detectors/base.py` com o `Protocol Detector` e tipos do evento canônico (ADR-014).
- **R0.2** Criar `forensics/detectors/registry.py` (`DETECTORS`, `get_detector`, `applicable_detectors`).
- **R0.3** Extrair o esqueleto compartilhado para `forensics/detectors/_shared/` (`automation.py`,
  `scoring.py` com `robust_z`/`anomaly_score`, `clustering.py` com `_UnionFind`/componentes conexos, `_letter`).
- *Aceite:* import limpo; nenhum comportamento novo; testes existentes seguem verdes.

### EPIC R1 — IDOR vira o primeiro plugin  **[estrutural agora]**
- **R1.1** Mover a lógica IDOR-específica de `detect.py` → `forensics/detectors/idor.py` implementando o
  contrato (`features`, `score`, `cluster`, `blast_radius`, `build_packs`, `validate`).
- **R1.2** Manter `detect.py` como *shim* de retrocompatibilidade (reexporta `label_clusters`, `ip_features`,
  `blast_radius` delegando ao `IdorDetector`) para não quebrar consumidores durante a transição.
- *Aceite:* `IdorDetector` reproduz o ground truth (ADR-018); `test_detect.py` passa sem alterações materiais.

### EPIC R2 — Normalização de logs (adapters)  **[estrutural agora]**
- **R2.1** Definir o schema canônico e um `LogAdapter` por formato; o access-log IDOR atual (`parse.py`) vira
  `adapters/access_log.py` mapeando `http_uri→object(invoice_id)`, `authtoken→principal`, `http_staus→outcome`.
- **R2.2** Cada detector declara `required_fields`; `applicable()` compara com o schema do log normalizado.
- *Aceite:* o pipeline IDOR roda idêntico via o adapter; `required_fields` do IDOR são satisfeitos.

### EPIC R3 — Pipeline multi-detector  **[estrutural agora / ativado depois]**
- **R3.1** `pipeline.py`: `step("detect", …)` passa a iterar sobre `applicable_detectors(schema)` e rodar cada
  um; packs escritos em `evidence_packs/{detector}/` (ADR-016) + um `detectors_manifest.json` por caso.
- **R3.2** Retrocompat: quando só o IDOR se aplica, os caminhos default resolvem para `.../idor/` de forma
  transparente para leitores legados.
- *Aceite:* dataset da prova produz packs sob `.../idor/`; manifesto lista `["idor"]`.

### EPIC R4 — Tools detector-aware
- **R4.1** [tools.py](../../../src/faro/agent/tools.py): `get_cluster_summary`, `get_top_ips`, `get_ip_profile` etc.
  aceitam `detector="idor"` (default) e resolvem o pack namespaced. `query_aggregate_sql` inalterado.
- *Aceite:* toda tool continua determinística e *source-keyed*; default reproduz o comportamento atual.

### EPIC R5 — Grafo: router → subgraph Solver–Critic (fan-out) → reduce  **[estrutural agora / ativado depois]**
- **R5.1** Extrair o `_solver`/`_critic`/`_refine` atuais para um **subgraph** parametrizado por detector.
- **R5.2** Novo nó `route`: lê `detectors_manifest.json`, emite a lista de detectores com sinal (determinístico).
- **R5.3** Fan-out via `Send` (um subgraph por detector); estado por detector (via reducer/`Annotated`).
- **R5.4** Novo nó `correlate`: funde findings e faz correlação cruzada (IP/token/subnet compartilhados entre
  detectores → eleva severidade / marca ator coordenado). No caso N=1 é *pass-through*.
- **R5.5** `compose` consolida findings de todos os detectores.
- *Aceite:* com N=1 (IDOR) o resultado é idêntico ao atual; a estrutura aceita N sem mudança de código.

### EPIC R6 — API detector-aware
- **R6.1** `GET /detectors` (lista plugins + `applicable` para o caso ativo); `POST /investigate?detector=idor`
  (default preserva comportamento); GETs de leitura aceitam `?detector=`.
- *Aceite:* Swagger reflete os novos parâmetros; chamadas sem `detector` funcionam como hoje.

### EPIC R7 — TUI: seleção de vulnerabilidade
- **R7.1** Tela do Agente ganha seletor de detector/playbook (default IDOR). Continua cliente puro da API.
- *Aceite:* selecionar o detector muda a investigação via HTTP; nenhuma lógica de negócio na UI.

### EPIC R8 — Reporting multi-detector
- **R8.1** `reporting.py`: seções por detector + uma seção de **correlação cruzada**; no caso N=1 sai idêntico.
- *Aceite:* laudo IDOR atual reproduzido; estrutura pronta para múltiplas seções.

### EPIC R9 — Testes e não-regressão
- **R9.1** Testes de contrato do `Detector` (todo plugin: tem playbook, `required_fields` coerentes, packs válidos).
- **R9.2** Teste de retrocompat IDOR (ground truth — ADR-018).
- **R9.3** Teste do `route`/`reduce` no caso degenerado N=1 e com um **detector fake** (2 plugins) para exercitar
  o fan-out/correlação sem depender de uma vuln real.
- *Aceite:* 368 testes atuais verdes + novos testes de contrato/roteamento.

---

## 5. Documentação a atualizar (`docs/` — Sphinx)

| Arquivo | Mudança |
|---|---|
| [docs/decisions.md](../../../docs/decisions.md) | Adicionar ADR-013..018 (Seção 2 deste plano). |
| [docs/architecture.md](../../../docs/architecture.md) | Novo diagrama em camadas com normalização + registry + router; explicar a fronteira "esqueleto compartilhado × plugin". |
| [docs/agent.md](../../../docs/agent.md) | Nova máquina de estados: `route → fan-out(Send) → subgraph Solver–Critic × N → correlate → compose`. |
| [docs/methodology.md](../../../docs/methodology.md) | Seção "**Como uma nova vulnerabilidade entra no FARO**": mapear o fluxo AppSec (vuln identificada → validar exploração) ao contrato `Detector`; incluir o *worked example* SQLi (spec em papel). |
| [docs/data-flow.md](../../../docs/data-flow.md) | Atualizar ciclo de vida do dado com a etapa de normalização e packs namespaced. |
| [docs/index.md](../../../docs/index.md) | Destacar "multi-ataque" como capacidade de 1ª classe; link para o novo methodology. |
| API reference (autodoc) | Recompila sozinho ao surgir `forensics/detectors/` (docstrings). |

---

## 6. Entregáveis a atualizar (`deliverables/`)

| Arquivo | Mudança |
|---|---|
| [implementation-plan.md](implementation-plan.md) | Adicionar seção "Evolução multi-vulnerabilidade" apontando para este plano; quando executado, migrar os ADR-013..018 para o as-built. |
| [diagrams/system_architecture.md](../diagramas/system_architecture.md) | Substituir "detect (clusters emergem)" por a camada normalização→registry; refletir router no fluxo. |
| [diagrams/agent_graph.md](../diagramas/agent_graph.md) | Novo grafo supervisor/fan-out/reduce. |
| **novo** `diagrams/detector_registry.md` | Diagrama dedicado da extensibilidade (esqueleto × plugins × contrato). |
| [slides/faro_deck.md](../../slides/faro_deck.md) | Novo slide "**Escalabilidade multi-ataque**" como ponto de valor (fluxo AppSec + contrato Detector + "reutilizável para casos semelhantes"). |
| [notebooks/02_forensic_analysis.ipynb](../../notebooks/02_forensic_analysis.ipynb) | Nota de que a detecção agora é o `IdorDetector` (primeiro plugin); mesmos números. |
| **novo (opcional)** `notebooks/03_extending_detectors.ipynb` | Notebook curto mostrando o contrato e um *detector fake* rodando ponta a ponta (prova de extensibilidade sem 2ª vuln real). |
| [build-prompts.md](build-prompts.md) | Prompts autocontidos para os EPICs R0..R9. |
| **novo** `decisions/ADR-013..018.md` | Um arquivo por ADR (a pasta `decisions/` está prevista no as-built). |

---

## 7. *Worked example* de extensibilidade — detector de SQL Injection (só documentação)

Para **provar** a escalabilidade sem construí-la, o methodology documenta como um `SqliDetector` se encaixaria —
demonstrando que o esqueleto não muda e só o "miolo" é novo:

| Dimensão | IDOR (implementado) | SQLi (spec em papel) |
|---|---|---|
| Log de entrada | access log `/invoices/search` | WAF / app error log |
| `object` canônico | `invoice_id` | tabela/coluna alvo (derivada do payload) |
| Eixos de feature | tool_ratio, invoices distintos, success ratio | assinatura de payload no URI (`UNION`, `' OR 1=1`, `--`), taxa de 500, tempo de resposta anômalo |
| Sinal de sucesso | HTTP 2xx/304 no invoice | 200 com payload de injeção + variação de tamanho/tempo |
| Blast radius | invoices distintos acessados | nº de payloads bem-sucedidos / tabelas prováveis expostas |
| Playbook | `idor.md` | `sqli.md` (perguntas obrigatórias, hipóteses, severidade) |
| **Reusa do esqueleto** | union-find, robust_z, automation signal, packs, trace, Solver–Critic, reporting | **idêntico** |

Isso concretiza a mensagem: *escrever um detector novo = implementar 1 contrato + 1 playbook `.md`; o resto
(clustering, scoring, agente, API, TUI, laudo) é reaproveitado.*

---

## 8. Ordem de execução, riscos e guardrails

**Ordem:** R0 → R1 → R2 → R3 → R4 → R5 → (R6, R7, R8 em paralelo) → R9 (contínuo).

**Guardrails de não-regressão (críticos):**
- ADR-018: o IDOR **tem** que reproduzir o ground truth a cada passo. Rodar `test_detect.py` + o
  `validate_against_known` após R1, R2 e R3.
- Manter o *shim* `detect.py` até que todos os consumidores migrem (evita big-bang).
- Cada EPIC deixa a suíte (368 testes) verde antes do próximo.

**Riscos e mitigação:**
| Risco | Mitigação |
|---|---|
| Big-bang quebra tudo | Refator incremental atrás de *shim*; IDOR como plugin primeiro, só depois o router. |
| Router/reduce complexos sem 2ª vuln para justificar | Construir em N=1 (degenerado) + testar com *detector fake*; documentar como "costura pronta". |
| Divergência de números no IDOR | Teste de ground truth como *gate* obrigatório em R1/R2/R3. |
| Documentação e código dessincronizados | Migrar ADR-013..018 do "plano" para "as-built" só quando o código correspondente existir. |

---

## 9. Definição de pronto (Definition of Done)

1. `forensics/detectors/` com `base` (contrato), `registry`, `_shared` (esqueleto) e `idor` (1º plugin).
2. IDOR reproduz o ground truth; 368 testes verdes + novos testes de contrato/roteamento.
3. Grafo `route → fan-out → subgraph → correlate → compose` operando em N=1, testado com detector fake em N=2.
4. API/TUI aceitam `detector` (default IDOR, comportamento preservado).
5. `docs/` (decisions, architecture, agent, methodology, data-flow, index) atualizados com ADR-013..018 e o
   *worked example* SQLi.
6. `deliverables/` (plano, diagramas, slide de valor, build-prompts, ADRs) atualizados; este plano migrado
   para "as-built" nas partes já construídas.
7. Nenhuma segunda vulnerabilidade implementada — apenas a **capacidade** e sua **documentação/prova**.
