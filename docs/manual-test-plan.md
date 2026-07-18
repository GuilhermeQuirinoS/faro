# FARO — Plano de Testes Manuais (Senior QA)

> **Autor:** QA Engineer  
> **Versão:** 1.0 — 2026-07-18  
> **Escopo:** FARO v0.2.0 — Backend (API + Pipeline + Agente) + Frontend (TUI)  
> **Objetivo:** Cobertura completa de testes funcionais, não-funcionais e de segurança  
>  
> **Como usar este documento:** cada cenário é autocontido — tem ID, pré-condições,
> passos numerados, resultado esperado, severidade e rastreabilidade com o componente
> do sistema. No final de cada seção há uma checklist para marcar ✅/❌.

---

## Índice

1. [FT — Testes Funcionais](#1-ft--testes-funcionais)
   - 1.1 [Pipeline de Processamento](#11-pipeline-de-processamento)
   - 1.2 [API REST — Endpoints de Leitura](#12-api-rest--endpoints-de-leitura)
   - 1.3 [API REST — Endpoints de Escrita](#13-api-rest--endpoints-de-escrita)
   - 1.4 [Detecção Não-Supervisionada](#14-detecção-não-supervisionada)
   - 1.5 [Agente Solver–Critic](#15-agente-solvercritic)
   - 1.6 [Enriquecimento de IP](#16-enriquecimento-de-ip)
   - 1.7 [Workspace Multi-Caso](#17-workspace-multi-caso)
   - 1.8 [Relatórios](#18-relatórios)
   - 1.9 [TUI — Interface do Usuário](#19-tui--interface-do-usuário)
   - 1.10 [Integridade e Cadeia de Custódia](#110-integridade-e-cadeia-de-custódia)
2. [NF — Testes Não-Funcionais](#2-nf--testes-não-funcionais)
   - 2.1 [Performance](#21-performance)
   - 2.2 [Resiliência e Tratamento de Erros](#22-resiliência-e-tratamento-de-erros)
   - 2.3 [Usabilidade](#23-usabilidade)
   - 2.4 [Compatibilidade](#24-compatibilidade)
3. [SEC — Testes de Segurança](#3-sec--testes-de-segurança)
   - 3.1 [Validação de Input](#31-validação-de-input)
   - 3.2 [API Security](#32-api-security)
   - 3.3 [Segurança do Agente LLM](#33-segurança-do-agente-llm)
   - 3.4 [Segurança de Dados](#34-segurança-de-dados)
4. [Checklist de Regressão Rápida](#4-checklist-de-regressão-rápida)
5. [Matriz de Rastreabilidade](#5-matriz-de-rastreabilidade)

---

## 1. FT — Testes Funcionais

### 1.1 Pipeline de Processamento

| ID | FT-PIPE-001 |
|---|---|
| **Título** | Pipeline executa todas as etapas para CSV padrão |
| **Componente** | `faro.pipeline.run_pipeline` |
| **Severidade** | 🔴 Crítica |
| **Pré-condições** | CSV `data/raw/three_months_2025.csv` presente; `evidence/` limpo ou ausente |

**Passos:**
1. Remove o diretório `evidence/` (ou renomeia para backup)
2. Executa `python -c "from faro.pipeline import run_pipeline; print(run_pipeline())"`
3. Aguarda a conclusão (monitora via `run_pipeline` síncrono)

**Resultado Esperado:**
- [ ] Pipeline completa com `state: done`
- [ ] `evidence/aggregates/clean.parquet` é criado
- [ ] `evidence/aggregates/top_ips.parquet` existe
- [ ] `evidence/aggregates/status_by_ip.parquet` existe
- [ ] `evidence/aggregates/top_authtokens.parquet` existe
- [ ] `evidence/aggregates/temporal_date.parquet` existe
- [ ] `evidence/aggregates/temporal_hour.parquet` existe
- [ ] `evidence/aggregates/suspect_ips.json` existe
- [ ] `evidence/aggregates/derived_indicators.json` existe
- [ ] `evidence/evidence_packs/case_summary.json` existe
- [ ] `evidence/evidence_packs/ip_profiles.json` existe
- [ ] `evidence/evidence_packs/clusters.json` existe
- [ ] `evidence/evidence_packs/tokens.json` existe
- [ ] `evidence/evidence_packs/timeline_events.json` existe
- [ ] `evidence/registry.json` é criado com o case registrado
- [ ] Summary contém `clusters >= 1` e `suspects` não vazio

---

| ID | FT-PIPE-002 |
|---|---|
| **Título** | Pipeline reusa dataset já processado (content-hash match) |
| **Componente** | `faro.pipeline.run_pipeline` (reuse path) |
| **Severidade** | 🟡 Média |
| **Pré-condições** | Dataset já processado e arquivado em `evidence/cases/{id}/` |

**Passos:**
1. Confirma que o dataset atual já está processado (`registry.json` tem entry)
2. Executa `run_pipeline()` novamente sem `force=True`
3. Verifica o estado retornado

**Resultado Esperado:**
- [ ] Pipeline retorna `reused: True`
- [ ] Nenhum arquivo em `evidence/aggregates/` é re-gerado (timestamps inalterados)
- [ ] Case ativo permanece o mesmo
- [ ] Tempo de execução é < 2 segundos

---

| ID | FT-PIPE-003 |
|---|---|
| **Título** | Pipeline com `force=True` reprocessa do zero |
| **Componente** | `faro.pipeline.run_pipeline(force=True)` |
| **Severidade** | 🟡 Média |
| **Pré-condições** | Dataset já processado |

**Passos:**
1. Anota o timestamp do `clean.parquet` atual
2. Executa `run_pipeline(force=True)`
3. Verifica o novo `clean.parquet`

**Resultado Esperado:**
- [ ] Pipeline completa com `state: done`
- [ ] `clean.parquet` tem timestamp mais recente
- [ ] Case é re-arquivado (não duplicado no registry)

---

| ID | FT-PIPE-004 |
|---|---|
| **Título** | Pipeline rejeita CSV inexistente com erro claro |
| **Componente** | `faro.pipeline.run_pipeline(csv_path="inexistente.csv")` |
| **Severidade** | 🟢 Baixa |
| **Pré-condições** | Nenhuma |

**Passos:**
1. Executa `run_pipeline(csv_path="data/raw/nao_existe.csv")`

**Resultado Esperado:**
- [ ] Levanta `FileNotFoundError`
- [ ] Mensagem contém o path completo do arquivo não encontrado
- [ ] Status do pipeline fica `state: error` com `error` preenchido

---

| ID | FT-PIPE-005 |
|---|---|
| **Título** | Integridade — SHA-256 do CSV é calculado e registrado |
| **Componente** | `faro.forensics.integrity` + `faro.pipeline` |
| **Severidade** | 🔴 Crítica |
| **Pré-condições** | CSV disponível |

**Passos:**
1. Calcula SHA-256 manualmente: `certutil -hashfile data/raw/three_months_2025.csv SHA256`
2. Processa o dataset via pipeline
3. Lê `evidence/registry.json` → `sha256`
4. Lê `evidence/evidence_packs/case_summary.json` → `dataset.sha256`

**Resultado Esperado:**
- [ ] Ambos os SHAs são idênticos
- [ ] SHA no registry bate com o calculado manualmente
- [ ] SHA tem 64 caracteres hex

---

### 1.2 API REST — Endpoints de Leitura

| ID | FT-API-001 |
|---|---|
| **Título** | `GET /health` retorna status ok |
| **Componente** | `faro.api.main` |
| **Severidade** | 🟢 Baixa |

**Passos:**
1. Inicia a API: `uvicorn faro.api.main:app --port 8000`
2. `curl http://localhost:8000/health`

**Resultado Esperado:**
- [ ] HTTP 200
- [ ] Body: `{"status": "ok"}`

---

| ID | FT-API-002 |
|---|---|
| **Título** | `GET /case/summary` retorna sumário completo do caso |
| **Componente** | `faro.api.main` + `faro.api.service.case_summary` |
| **Severidade** | 🔴 Crítica |

**Passos:**
1. `curl http://localhost:8000/case/summary | python -m json.tool`

**Resultado Esperado:**
- [ ] HTTP 200
- [ ] Body contém campos: `case`, `dataset`, `blast_radius`, `clusters_summary`, `generated_at`
- [ ] `dataset.total_rows` > 0
- [ ] `dataset.total_unique_invoices` > 0
- [ ] `dataset.date_range.min` e `max` são strings de data válidas
- [ ] `blast_radius.combined` é um inteiro positivo
- [ ] `clusters_summary` tem N entradas (N = número de clusters descobertos)
- [ ] `n_clusters` é >= 1 (para o dataset IDOR)

---

| ID | FT-API-003 |
|---|---|
| **Título** | `GET /metrics/{name}` retorna tabelas de métricas |
| **Componente** | `faro.api.main` + `faro.api.service.metric_table` |
| **Severidade** | 🟡 Média |

**Passos:**
1. `curl http://localhost:8000/metrics/top_ips`
2. `curl http://localhost:8000/metrics/status_by_ip`
3. `curl http://localhost:8000/metrics/top_authtokens`
4. `curl http://localhost:8000/metrics/most_affected_site`
5. `curl http://localhost:8000/metrics/temporal_date`
6. `curl http://localhost:8000/metrics/temporal_hour`

**Resultado Esperado:**
- [ ] Todos retornam HTTP 200
- [ ] Cada resposta contém: `name`, `columns`, `rows`, `row_count`
- [ ] `rows` não está vazio para todas as métricas
- [ ] `GET /metrics/inexistente` retorna HTTP 404 com detail

---

| ID | FT-API-004 |
|---|---|
| **Título** | `GET /suspects` retorna IPs dos clusters descobertos |
| **Componente** | `faro.api.main` + `faro.api.service.suspects` |
| **Severidade** | 🔴 Crítica |

**Passos:**
1. `curl http://localhost:8000/suspects`

**Resultado Esperado:**
- [ ] HTTP 200
- [ ] Body: `{"suspects": [...]}`
- [ ] Lista contém IPs (não vazia para dataset IDOR)
- [ ] IPs batem com os clusters em `/case/summary`

---

| ID | FT-API-005 |
|---|---|
| **Título** | `GET /enrichment/{ip}` retorna dados de threat intel |
| **Componente** | `faro.api.main` + `faro.api.service.ip_enrichment` |
| **Severidade** | 🟡 Média |

**Passos:**
1. Obtém um IP suspect: `curl http://localhost:8000/suspects`
2. `curl http://localhost:8000/enrichment/{ip}`

**Resultado Esperado:**
- [ ] HTTP 200 (se enriquecimento foi executado)
- [ ] Body contém `ipinfo`, `abuseipdb`, `greynoise`, `virustotal`, `alienvault`, `shodan`
- [ ] Para IP sem cache: `{"ip": "...", "error": "not found"}`

---

| ID | FT-API-006 |
|---|---|
| **Título** | `GET /packs` lista os evidence packs disponíveis |
| **Componente** | `faro.api.main` + `faro.api.service.list_packs` |
| **Severidade** | 🟢 Baixa |

**Passos:**
1. `curl http://localhost:8000/packs`

**Resultado Esperado:**
- [ ] HTTP 200
- [ ] Body: `{"packs": ["case_summary", "clusters", "ip_profiles", "timeline_events", "tokens"]}`

---

| ID | FT-API-007 |
|---|---|
| **Título** | `GET /agent/summary` retorna sumário do agente ou `{}` se não executado |
| **Componente** | `faro.api.main` + `faro.api.service.agent_summary` |
| **Severidade** | 🟡 Média |

**Passos:**
1. `curl http://localhost:8000/agent/summary`

**Resultado Esperado:**
- [ ] HTTP 200
- [ ] Se o agente rodou: body contém `answer`, `methodology`, `analysis`, `findings`, `hypotheses`, `gaps`, `next_steps`
- [ ] Se o agente NÃO rodou: body é `{}` (objeto vazio, não erro 404)

---

| ID | FT-API-008 |
|---|---|
| **Título** | `GET /ruleset` expõe todas as regras de detecção configuradas |
| **Componente** | `faro.api.main` |
| **Severidade** | 🟡 Média |

**Passos:**
1. `curl http://localhost:8000/ruleset`

**Resultado Esperado:**
- [ ] HTTP 200
- [ ] Body contém: `version`, `method`, `tool_user_agents`, `tool_ua_pattern`, `derived_compromised_tokens`, `success_codes`, `thresholds`
- [ ] `tool_user_agents` contém "crawler4j", "Scrapy/2.3.0", "wget", "PostmanRuntime/7.25.0"
- [ ] `thresholds` contém todos os 5 thresholds com valores numéricos

---

### 1.3 API REST — Endpoints de Escrita

| ID | FT-API-009 |
|---|---|
| **Título** | `POST /analyze` classifica um registro malicioso corretamente |
| **Componente** | `faro.api.main` + `faro.api.service.analyze_records` |
| **Severidade** | 🔴 Crítica |

**Passos:**
1. Envia um payload com UA de crawler + token comprometido conhecido:
```bash
curl -X POST http://localhost:8000/analyze \
  -H "Content-Type: application/json" \
  -d '{"records": [{"timestamp": "2025-11-15T10:30:00", "http_staus": 200, "http_host": "api.example.com", "http_uri": "/invoices/search?invoice_id=1111111&authtoken=ATUSER-ID-mateuser", "http_method": "GET", "http_referer": null, "http_user_agent": "crawler4j", "source_ip": "192.168.1.100"}]}'
```

**Resultado Esperado:**
- [ ] HTTP 200
- [ ] `classification` = "malicioso" ou "suspeito"
- [ ] `score` > 0
- [ ] `matched_signals` contém pelo menos `tool_ua` e `compromised_token`
- [ ] `recommended_action` não é "monitor"

---

| ID | FT-API-010 |
|---|---|
| **Título** | `POST /analyze` classifica um registro benigno corretamente |
| **Componente** | `faro.api.main` + `faro.api.service.analyze_records` |
| **Severidade** | 🟡 Média |

**Passos:**
1. Envia um payload com browser UA normal e token não suspeito:
```bash
curl -X POST http://localhost:8000/analyze \
  -H "Content-Type: application/json" \
  -d '{"records": [{"timestamp": "2025-11-15T14:30:00", "http_staus": 200, "http_host": "api.example.com", "http_uri": "/invoices/search?invoice_id=9999999&authtoken=ATUSER-ID-normaluser", "http_method": "GET", "http_referer": "https://example.com.br", "http_user_agent": "Mozilla/5.0 Chrome/120", "source_ip": "10.0.0.1"}]}'
```

**Resultado Esperado:**
- [ ] HTTP 200
- [ ] `classification` = "benigno"
- [ ] `score` = 0.0 ou muito baixo
- [ ] `recommended_action` = "monitor"

---

| ID | FT-API-011 |
|---|---|
| **Título** | `POST /analyze/batch` classifica múltiplos registros |
| **Componente** | `faro.api.main` |
| **Severidade** | 🟡 Média |

**Passos:**
1. Envia 3 registros (malicioso, suspeito, benigno) no mesmo array

**Resultado Esperado:**
- [ ] HTTP 200
- [ ] `results` array tem 3 elementos
- [ ] Cada elemento tem classificação independente

---

| ID | FT-API-012 |
|---|---|
| **Título** | `POST /analyze` rejeita payload com campos inválidos |
| **Componente** | `faro.api.schemas.LogRecord` (Pydantic) |
| **Severidade** | 🟡 Média |

**Passos:**
1. Envia registro sem `timestamp`
2. Envia registro com `http_staus` = 600 (fora do range 100-599)
3. Envia registro com `http_staus` = "abc" (string em vez de int)

**Resultado Esperado:**
- [ ] Todos retornam HTTP 422 (Unprocessable Entity)
- [ ] Mensagem de erro indica o campo problemático
- [ ] `detail` contém informação suficiente para debugging

---

| ID | FT-API-013 |
|---|---|
| **Título** | `POST /investigate` dispara investigação com playbook |
| **Componente** | `faro.api.main` + `faro.agent.graph.run_investigation` |
| **Severidade** | 🔴 Crítica |

**Passos:**
1. `curl -X POST http://localhost:8000/investigate -H "Content-Type: application/json" -d '{"playbook": "idor", "question": "Qual o blast radius?"}'`
2. Aguarda a resposta (pode levar 30-120s com LLMs reais)

**Resultado Esperado:**
- [ ] HTTP 200
- [ ] Body contém `findings`, `hypotheses`, `timeline`, `iterations`
- [ ] `findings` é um array (pode estar vazio se LLM falhar)
- [ ] Após a chamada, `evidence/agent_runs/findings.json` existe
- [ ] `evidence/agent_runs/summary.json` existe
- [ ] `evidence/agent_runs/timeline.md` existe
- [ ] `evidence/agent_runs/trace.json` existe

---

| ID | FT-API-014 |
|---|---|
| **Título** | `POST /pipeline/run` inicia processamento pela API |
| **Componente** | `faro.api.main` |
| **Severidade** | 🔴 Crítica |

**Passos:**
1. `curl -X POST http://localhost:8000/pipeline/run -H "Content-Type: application/json" -d '{"force": false, "enrich": false}'`

**Resultado Esperado:**
- [ ] HTTP 200 (dataset existente reusado)
- [ ] Se dataset NÃO processado: `status: started`
- [ ] Se já processado: reusa e retorna `status: started` ou similar
- [ ] `GET /pipeline/status` retorna estado atual

---

| ID | FT-API-015 |
|---|---|
| **Título** | `POST /pipeline/run` rejeita CSV inexistente com 409 |
| **Componente** | `faro.api.main` |
| **Severidade** | 🟢 Baixa |

**Passos:**
1. `curl -X POST http://localhost:8000/pipeline/run -H "Content-Type: application/json" -d '{"csv_path": "data/raw/inexistente.csv"}'`

**Resultado Esperado:**
- [ ] HTTP 409 Conflict
- [ ] `detail` contém o path do CSV

---

| ID | FT-API-016 |
|---|---|
| **Título** | `POST /datasets/activate` troca o caso ativo |
| **Componente** | `faro.api.main` + `faro.workspace` |
| **Severidade** | 🔴 Crítica |

**Passos:**
1. Lista os casos: `curl http://localhost:8000/datasets`
2. Anota o `case_id` de um caso que NÃO é o ativo
3. `curl -X POST http://localhost:8000/datasets/activate -H "Content-Type: application/json" -d '{"case_id": "OUTRO_CASE_ID"}'`
4. Verifica `GET /case/summary` para confirmar que os dados mudaram
5. Re-ativa o caso original

**Resultado Esperado:**
- [ ] HTTP 200 após ativação
- [ ] `active` no body é o novo case_id
- [ ] `GET /case/summary` reflete dados do novo caso
- [ ] Ativar case inexistente retorna 404

---

### 1.4 Detecção Não-Supervisionada

| ID | FT-DET-001 |
|---|---|
| **Título** | Derivação de tokens suspeitos é data-driven (zero hard-coded) |
| **Componente** | `faro.forensics.detect.derive_suspicious_tokens` |
| **Severidade** | 🔴 Crítica |

**Passos:**
1. Processa o dataset IDOR
2. Lê `evidence/aggregates/derived_indicators.json`
3. Verifica os tokens derivados contra o ground truth conhecido

**Resultado Esperado:**
- [ ] Tokens derivados incluem os 4 tokens do ground truth: `ATUSER-ID-mateuser`, `ATUSER-ID-jacintobuyer`, `ATUSER-ID-marcianobuyer`, `ATUSER-ID-mantecoluser`
- [ ] Nenhum token benigno popular é falsamente marcado como comprometido
- [ ] Tokens com baixo volume (< 50 requisições) não são incluídos
- [ ] Tokens sem automação (tool_ratio < 0.5) não são incluídos

---

| ID | FT-DET-002 |
|---|---|
| **Título** | Número de clusters emerge dos dados (não é hard-coded) |
| **Componente** | `faro.forensics.detect.discover_clusters` |
| **Severidade** | 🔴 Crítica |

**Passos:**
1. Roda a detecção no dataset IDOR
2. Conta quantos clusters foram descobertos
3. Roda num dataset sintético limpo (sem ataque)
4. Roda num dataset sintético com 1 cluster
5. Roda num dataset sintético com 3 clusters

**Resultado Esperado:**
- [ ] Dataset IDOR: clusters >= 1 (valor real depende dos dados)
- [ ] Dataset limpo: 0 clusters
- [ ] Dataset 1-cluster: exatamente 1 cluster
- [ ] Dataset 3-cluster: exatamente 3 clusters
- [ ] Labels são A, B, C... ordenados por volume

---

| ID | FT-DET-003 |
|---|---|
| **Título** | Heurística de User-Agent detecta automação conhecida e desconhecida |
| **Componente** | `faro.forensics.detect.TOOL_UA_PATTERN` |
| **Severidade** | 🟡 Média |

**Passos:**
1. Testa com UAs conhecidos: "crawler4j", "Scrapy/2.3.0", "wget", "PostmanRuntime/7.25.0"
2. Testa com UAs não listados mas automatizados: "python-requests/2.31.0", "curl/8.0", "nuclei-scanner", "sqlmap/1.0"
3. Testa com UAs de browser normais: "Mozilla/5.0 (Windows NT 10.0) Chrome/120", "Safari/17.0"

**Resultado Esperado:**
- [ ] Todos os UAs de automação (conhecidos + desconhecidos) são detectados
- [ ] Nenhum browser normal é detectado como automação
- [ ] Regex é case-insensitive

---

| ID | FT-DET-004 |
|---|---|
| **Título** | Blast radius calcula invoices distintas por cluster + união |
| **Componente** | `faro.forensics.detect.blast_radius` |
| **Severidade** | 🔴 Crítica |

**Passos:**
1. Roda `blast_radius` no dataset IDOR
2. Verifica cada cluster individualmente
3. Verifica o `combined`

**Resultado Esperado:**
- [ ] Cada cluster tem contagem de invoices > 0
- [ ] `combined` > soma de qualquer cluster individual (pode haver sobreposição)
- [ ] `combined` <= total_unique_invoices do dataset
- [ ] Contagens são inteiros

---

### 1.5 Agente Solver–Critic

| ID | FT-AGT-001 |
|---|---|
| **Título** | Agente executa com mock LLMs e produz outputs |
| **Componente** | `faro.agent.run` (--mock) |
| **Severidade** | 🟡 Média |

**Passos:**
1. `python -m faro.agent.run --mock --playbook idor --question "Teste QA"`

**Resultado Esperado:**
- [ ] Exit code 0
- [ ] Output lista findings
- [ ] `evidence/agent_runs/findings.json` existe
- [ ] `evidence/agent_runs/hypotheses.md` existe
- [ ] `evidence/agent_runs/timeline.md` existe
- [ ] `evidence/agent_runs/trace.json` existe
- [ ] `evidence/agent_runs/trace.md` existe
- [ ] `evidence/agent_runs/summary.json` existe

---

| ID | FT-AGT-002 |
|---|---|
| **Título** | Trace contém entradas para cada step do grafo |
| **Componente** | `faro.agent.trace.Tracer` |
| **Severidade** | 🟡 Média |

**Passos:**
1. Executa investigação com --mock
2. Lê `evidence/agent_runs/trace.json`

**Resultado Esperado:**
- [ ] `total_events` >= 6 (triage + solver + critic + compose + tool calls)
- [ ] Cada event tem `ts`, `type`, e `node`/`tool`
- [ ] Tool calls registram `tool`, `args`, `result`, `source`
- [ ] Steps registram `node`, `input_summary`, `output_summary`

---

| ID | FT-AGT-003 |
|---|---|
| **Título** | Agente usa o playbook como direcionador (não como script) |
| **Componente** | `faro.agent.playbooks.load_playbook` |
| **Severidade** | 🟡 Média |

**Passos:**
1. Executa `--playbook idor`
2. Executa `--playbook scraping`
3. Executa `--playbook account_takeover`

**Resultado Esperado:**
- [ ] Cada playbook carrega sem erro
- [ ] Playbooks contêm seções: Objective, Mandatory Questions, Evidence, Hypotheses
- [ ] `playbook_objective()` retorna o objetivo correto para cada um
- [ ] Playbook IDOR referencia OWASP API1:2023 + MITRE T1190

---

| ID | FT-AGT-004 |
|---|---|
| **Título** | Ferramentas do agente são read-only (SQL injection bloqueado) |
| **Componente** | `faro.agent.tools.query_aggregate_sql` |
| **Severidade** | 🔴 Crítica |

**Passos:**
1. Tenta executar no agente (ou via tool direto): `DROP TABLE x`
2. Tenta: `INSERT INTO x VALUES (1)`
3. Tenta: `DELETE FROM x`
4. Tenta: `SELECT ... ; DROP TABLE x;`

**Resultado Esperado:**
- [ ] Todas as queries não-SELECT levantam `ValueError`
- [ ] Mensagem de erro contém "Only SELECT statements are allowed"
- [ ] Query com `;` seguida de statement malicioso é bloqueada
- [ ] `SELECT` válido executa corretamente

---

| ID | FT-AGT-005 |
|---|---|
| **Título** | Crítico (DeepSeek) faz revisão do output do Solver |
| **Componente** | `faro.agent.graph` (nó critic) |
| **Severidade** | 🟡 Média |

**Passos:**
1. Executa com --mock e verifica o trace
2. Confirma que o nó `critic` foi executado após `solver`

**Resultado Esperado:**
- [ ] Trace mostra step `critic` após `solver`
- [ ] Se critic aprova, fluxo vai para `compose`
- [ ] Se critic rejeita, fluxo volta para `solver` (refinement loop)

---

| ID | FT-AGT-006 |
|---|---|
| **Título** | Agente trata falha de LLM graciosamente (sem crash) |
| **Componente** | `faro.agent.graph._solver` |
| **Severidade** | 🟡 Média |

**Passos:**
1. Remove a API key do ambiente: `unset ANTHROPIC_API_KEY`
2. Executa investigação SEM --mock
3. Verifica se o processo completa

**Resultado Esperado:**
- [ ] Processo NÃO crasha
- [ ] Findings contém mensagem de erro documentando a falha
- [ ] Trace registra o erro no step `solver`
- [ ] Gap é adicionado: "Check API keys in .env"

---

### 1.6 Enriquecimento de IP

| ID | FT-ENR-001 |
|---|---|
| **Título** | Cache de enriquecimento é criado e reutilizado |
| **Componente** | `faro.forensics.enrich.CachedEnricher` |
| **Severidade** | 🟡 Média |

**Passos:**
1. Limpa `evidence/enrichment/`
2. Enriquice um IP: `enricher.enrich("8.8.8.8")`
3. Verifica que `evidence/enrichment/8.8.8.8.json` foi criado
4. Enriquice o mesmo IP novamente
5. Verifica log para confirmar "Cache hit"

**Resultado Esperado:**
- [ ] Primeira chamada: cache miss, arquivo JSON criado
- [ ] Segunda chamada: cache hit, sem HTTP request
- [ ] JSON contém campos: `ipinfo`, `abuseipdb`, `greynoise`, `virustotal`, `alienvault`, `shodan`
- [ ] Fontes sem API key retornam `{}` sem crash

---

| ID | FT-ENR-002 |
|---|---|
| **Título** | Enriquecimento falha graciosamente sem API keys |
| **Componente** | `faro.forensics.enrich` |
| **Severidade** | 🟢 Baixa |

**Passos:**
1. Remove todas as env vars de API key de enriquecimento
2. Tenta enriquecer um IP

**Resultado Esperado:**
- [ ] Nenhum crash ou exceção não tratada
- [ ] Cada source retorna `{}` com log "Enrichment skipped — no KEY"
- [ ] Pipeline principal não é interrompido

---

### 1.7 Workspace Multi-Caso

| ID | FT-WS-001 |
|---|---|
| **Título** | Archive/Restore preserva todos os artefatos |
| **Componente** | `faro.workspace` |
| **Severidade** | 🔴 Crítica |

**Passos:**
1. Processa um dataset (caso A)
2. Verifica `evidence/cases/{case_id_a}/` existe com subdirs: `aggregates`, `evidence_packs`, `enrichment`, `agent_runs`
3. Processa outro dataset (caso B) com `force=True`
4. Verifica que B agora é o ativo
5. Restaura A: `workspace.restore(case_id_a)`

**Resultado Esperado:**
- [ ] Após archive, subdirs do caso A estão preservados em `cases/{id_a}/`
- [ ] Após restore, `evidence/` contém exatamente os artefatos de A
- [ ] Restore de caso sem `agent_runs` produz `evidence/agent_runs/` vazio (sem leak do caso anterior)
- [ ] `registry.json` reflete o caso ativo correto

---

| ID | FT-WS-002 |
|---|---|
| **Título** | Registry lista casos com metadados corretos |
| **Componente** | `faro.workspace.list_cases` |
| **Severidade** | 🟡 Média |

**Passos:**
1. Processa 2 datasets diferentes
2. `python -c "from faro.workspace import list_cases; print(list_cases())"`

**Resultado Esperado:**
- [ ] Lista contém 2 entradas
- [ ] Cada entrada tem: `case_id`, `name`, `csv_path`, `sha256`, `rows`, `processed_at`, `active`
- [ ] Exatamente 1 caso tem `active: True`
- [ ] Casos ordenados por `processed_at` (mais recente primeiro)

---

### 1.8 Relatórios

| ID | FT-RPT-001 |
|---|---|
| **Título** | Relatório técnico é gerado após agente executar |
| **Componente** | `faro.reporting.render_reports` |
| **Severidade** | 🔴 Crítica |

**Passos:**
1. Executa o agente (mock) no dataset ativo
2. Chama `render_reports()`
3. Lê `reports/technical_report.md`

**Resultado Esperado:**
- [ ] Arquivo existe e não está vazio
- [ ] Contém header com: Dataset, Case ID, SHA-256, Rows, Date range, Clusters discovered, AI agent status
- [ ] Seção 1: Ranked Hypotheses
- [ ] Seção 2: Timeline (Mermaid)
- [ ] Seção 3: Methodology
- [ ] Seção 4: Findings (deterministic)
- [ ] Seção 5: AI Investigation (Solver–Critic)
- [ ] Seção 6: Provenance

---

| ID | FT-RPT-002 |
|---|---|
| **Título** | Sumário executivo é gerado após agente executar |
| **Componente** | `faro.reporting.render_reports` |
| **Severidade** | 🟡 Média |

**Passos:**
1. Executa o agente (mock) e gera relatórios
2. Lê `reports/executive_summary.md`

**Resultado Esperado:**
- [ ] Arquivo existe e não está vazio
- [ ] Contém header idêntico ao technical report
- [ ] AI investigative assessment presente
- [ ] Deterministic findings com clusters e blast radius
- [ ] Formato adequado para stakeholders não-técnicos

---

| ID | FT-RPT-003 |
|---|---|
| **Título** | Relatório NÃO é gerado se agente não executou (honestidade) |
| **Componente** | `faro.reporting.render_reports` |
| **Severidade** | 🔴 Crítica |

**Passos:**
1. Limpa `evidence/agent_runs/`
2. Remove `reports/technical_report.md` e `reports/executive_summary.md` se existirem
3. Chama `render_reports()`

**Resultado Esperado:**
- [ ] `render_reports()` retorna lista vazia `[]`
- [ ] Nenhum arquivo de relatório é criado
- [ ] Se relatório antigo existia, ele é DELETADO

---

### 1.9 TUI — Interface do Usuário

| ID | FT-TUI-001 |
|---|---|
| **Título** | TUI inicia com 6 abas e mostra tela de datasets |
| **Componente** | `faro.tui.app.FaroApp` |
| **Severidade** | 🟡 Média |

**Passos:**
1. Inicia a API: `uvicorn faro.api.main:app --port 8000`
2. Em outro terminal: `python -m faro.tui.app`

**Resultado Esperado:**
- [ ] TUI inicia sem crash
- [ ] Header mostra "FARO — Forensic Analysis & Reproducible Observatory"
- [ ] 6 abas visíveis: Datasets, Case & Integrity, Metrics, Enrichment, Agent, Reports
- [ ] Aba inicial é "Datasets"
- [ ] Logo ASCII do FARO é exibido

---

| ID | FT-TUI-002 |
|---|---|
| **Título** | Aba Datasets lista CSVs disponíveis e permite ativar/processar |
| **Componente** | `faro.tui.screens.datasets.DatasetsScreen` |
| **Severidade** | 🔴 Crítica |

**Passos:**
1. Na aba Datasets, verifica a lista
2. Seleciona um dataset "processed" e clica "Process / Activate"
3. Verifica a mensagem de status

**Resultado Esperado:**
- [ ] Datasets listados com nome, tamanho (MB) e status (ACTIVE/processed/not processed)
- [ ] Dataset ativo mostra tag "[ACTIVE]" em verde
- [ ] Clicar em dataset já processado: ativa sem reprocessar
- [ ] Status indica "Done — active case: ..."
- [ ] Forçar reprocess com checkbox "Force reprocess" funciona

---

| ID | FT-TUI-003 |
|---|---|
| **Título** | Aba Case & Integrity mostra sumário do caso ativo |
| **Componente** | `faro.tui.screens.case.CaseScreen` |
| **Severidade** | 🟡 Média |

**Passos:**
1. Navega para aba "Case & Integrity"

**Resultado Esperado:**
- [ ] Dados do caso são exibidos (não "loading" indefinidamente)
- [ ] Mostra: case name, dataset file, SHA-256 (truncado), rows, date range
- [ ] Mostra: número de clusters, blast radius
- [ ] Dados batem com `GET /case/summary`

---

| ID | FT-TUI-004 |
|---|---|
| **Título** | Aba Metrics permite selecionar e visualizar métricas |
| **Componente** | `faro.tui.screens.metrics.MetricsScreen` |
| **Severidade** | 🟡 Média |

**Passos:**
1. Navega para aba "Metrics"
2. Seleciona cada métrica disponível no dropdown/lista

**Resultado Esperado:**
- [ ] DataTable renderiza os dados para cada métrica
- [ ] Colunas correspondem ao schema da métrica
- [ ] Scroll horizontal funciona para tabelas largas
- [ ] Métrica inexistente mostra erro amigável

---

| ID | FT-TUI-005 |
|---|---|
| **Título** | Aba Agent permite executar investigação e ver resultados |
| **Componente** | `faro.tui.screens.agent.AgentScreen` |
| **Severidade** | 🔴 Crítica |

**Passos:**
1. Navega para aba "Agent"
2. Seleciona playbook "idor" no dropdown
3. Opcionalmente digita uma pergunta
4. Clica "Run Investigation"

**Resultado Esperado:**
- [ ] Status mostra progresso ("Running...")
- [ ] Ao finalizar, output mostra findings, hypotheses, timeline
- [ ] Output é renderizado como Markdown ou RichLog
- [ ] Se agente já rodou antes, o output anterior é mostrado ao entrar na aba

---

| ID | FT-TUI-006 |
|---|---|
| **Título** | Aba Reports mostra relatórios gerados |
| **Componente** | `faro.tui.screens.reports.ReportsScreen` |
| **Severidade** | 🟡 Média |

**Passos:**
1. Gera relatórios (roda agente + `render_reports`)
2. Navega para aba "Reports"

**Resultado Esperado:**
- [ ] Relatório técnico é exibido como Markdown renderizado
- [ ] Sumário executivo é exibido
- [ ] Se agente não rodou, mensagem clara: "Agent not run on this dataset"
- [ ] Navegação entre technical/executive funciona

---

| ID | FT-TUI-007 |
|---|---|
| **Título** | TUI refaz fetch ao trocar de aba (dados sempre frescos) |
| **Componente** | `faro.tui.app.FaroApp.on_tabbed_content_tab_activated` |
| **Severidade** | 🟢 Baixa |

**Passos:**
1. Na aba Datasets, ativa um caso diferente
2. Navega para Case & Integrity
3. Confirma que os dados são do caso recém-ativado

**Resultado Esperado:**
- [ ] Cada aba faz refresh ao ser ativada
- [ ] Dados refletem o caso ativo atual (nunca stale)

---

### 1.10 Integridade e Cadeia de Custódia

| ID | FT-INT-001 |
|---|---|
| **Título** | Manifest SHA-256 é gerado e verificável |
| **Componente** | `faro.forensics.integrity` |
| **Severidade** | 🔴 Crítica |

**Passos:**
1. Gera manifest: `python -c "from faro.forensics.integrity import write_manifest; write_manifest(['data/raw/three_months_2025.csv'])`
2. Verifica: `python -c "from faro.forensics.integrity import verify_manifest; print(verify_manifest('evidence/manifest.sha256'))"`
3. Modifica o CSV (adiciona uma linha)
4. Verifica novamente

**Resultado Esperado:**
- [ ] Manifest gerado em `evidence/manifest.sha256`
- [ ] Formato compatível com `sha256sum -c`
- [ ] Verificação retorna `True` para arquivo íntegro
- [ ] Verificação retorna `False` para arquivo modificado
- [ ] Arquivo ausente retorna `False` (não crash)

---

| ID | FT-INT-002 |
|---|---|
| **Título** | Chain of custody document existe e está atualizado |
| **Componente** | `evidence/chain_of_custody.md` |
| **Severidade** | 🟡 Média |

**Passos:**
1. Lê `evidence/chain_of_custody.md`

**Resultado Esperado:**
- [ ] Documento existe
- [ ] Contém: data de aquisição, hash do dataset, responsável, ferramentas usadas
- [ ] Cada entrada tem timestamp e identificação do operador

---

## 2. NF — Testes Não-Funcionais

### 2.1 Performance

| ID | NF-PERF-001 |
|---|---|
| **Título** | Pipeline processa CSV de ~4.5M linhas em tempo aceitável |
| **Componente** | `faro.pipeline` |
| **Severidade** | 🟡 Média |

**Passos:**
1. Mede o tempo de `run_pipeline(force=True)` com o dataset de produção
2. Anota o tempo de cada step (disponível em `summary.timings_s`)

**Resultado Esperado:**
- [ ] Pipeline completo < 5 minutos (para CSV de ~1.2 GB)
- [ ] Step `clean` (ingest + parse) < 2 minutos
- [ ] Step `metrics` < 1 minuto
- [ ] Step `detect` < 30 segundos
- [ ] Step `packs` < 30 segundos
- [ ] Sem vazamento de memória (uso estável durante execução)

---

| ID | NF-PERF-002 |
|---|---|
| **Título** | API responde em < 200ms para endpoints de leitura |
| **Componente** | `faro.api` |
| **Severidade** | 🟡 Média |

**Passos:**
1. Mede com `time curl`:
   - `/health`
   - `/case/summary`
   - `/metrics/top_ips`
   - `/suspects`
   - `/packs`

**Resultado Esperado:**
- [ ] `/health` < 50ms
- [ ] `/case/summary` < 200ms
- [ ] `/metrics/top_ips` < 500ms (depende do tamanho)
- [ ] `/suspects` < 100ms
- [ ] `/packs` < 100ms

---

| ID | NF-PERF-003 |
|---|---|
| **Título** | POST /analyze classifica um registro em < 500ms |
| **Componente** | `faro.api.service.analyze_records` |
| **Severidade** | 🟢 Baixa |

**Passos:**
1. Mede com `time curl -X POST /analyze` com 1 registro

**Resultado Esperado:**
- [ ] Resposta < 500ms (análise em memória)
- [ ] Tempo não degrada significativamente com 10 registros

---

| ID | NF-PERF-004 |
|---|---|
| **Título** | Ingestão de CSV usa streaming (não carrega tudo em memória) |
| **Componente** | `faro.forensics.ingest.scan_raw` |
| **Severidade** | 🟡 Média |

**Passos:**
1. Monitora uso de memória durante `run_pipeline` (usando Task Manager ou `psutil`)
2. Compara pico de memória com tamanho do CSV

**Resultado Esperado:**
- [ ] Pico de memória < 500 MB para CSV de 1.2 GB
- [ ] `scan_raw` usa LazyFrame (Polars streaming)
- [ ] `_count_data_lines` usa csv.reader (não carrega arquivo inteiro)

---

### 2.2 Resiliência e Tratamento de Erros

| ID | NF-RES-001 |
|---|---|
| **Título** | API retorna 500 com detail em erros internos (não crasha) |
| **Componente** | `faro.api.main` (todos os endpoints) |
| **Severidade** | 🟡 Média |

**Passos:**
1. Remove `evidence/evidence_packs/case_summary.json`
2. `curl http://localhost:8000/case/summary`

**Resultado Esperado:**
- [ ] HTTP 500 (não crash do servidor)
- [ ] Body contém `detail` com mensagem de erro
- [ ] Servidor continua respondendo a outras requisições

---

| ID | NF-RES-002 |
|---|---|
| **Título** | Enriquecimento sobrevive a timeout/erro de API externa |
| **Componente** | `faro.forensics.enrich` |
| **Severidade** | 🟡 Média |

**Passos:**
1. Configura uma API key inválida (para forçar erro 401)
2. Executa enriquecimento

**Resultado Esperado:**
- [ ] Nenhuma exceção sobe para o pipeline
- [ ] Fonte com erro retorna `{}`
- [ ] Log contém "Enrichment skipped" ou "error"
- [ ] Fontes que funcionam continuam retornando dados

---

| ID | NF-RES-003 |
|---|---|
| **Título** | API inicializa sem crash mesmo sem CSV (graceful degradation) |
| **Componente** | `faro.api.main._lifespan` |
| **Severidade** | 🟡 Média |

**Passos:**
1. Renomeia `data/raw/three_months_2025.csv` para `data/raw/_bak.csv`
2. Inicia a API
3. `curl http://localhost:8000/health`

**Resultado Esperado:**
- [ ] API inicia sem crash
- [ ] `/health` retorna 200
- [ ] Bootstrap é pulado silenciosamente (pipeline não quebra startup)

---

| ID | NF-RES-004 |
|---|---|
| **Título** | Pipeline background não bloqueia startup da API |
| **Componente** | `faro.pipeline.run_pipeline_background` |
| **Severidade** | 🟡 Média |

**Passos:**
1. Inicia a API com CSV presente e sem artifacts
2. Imediatamente faz `curl http://localhost:8000/health`

**Resultado Esperado:**
- [ ] `/health` responde imediatamente (não espera pipeline)
- [ ] Pipeline roda em thread separada
- [ ] `GET /pipeline/status` mostra "running" durante execução

---

### 2.3 Usabilidade

| ID | NF-USAB-001 |
|---|---|
| **Título** | Mensagens de erro são em linguagem clara e acionável |
| **Componente** | Todo o sistema |
| **Severidade** | 🟢 Baixa |

**Passos:**
1. Provoca erros em vários pontos (CSV ausente, API key ausente, endpoint inválido)
2. Lê cada mensagem de erro

**Resultado Esperado:**
- [ ] Mensagens identificam o componente que falhou
- [ ] Mensagens sugerem ação corretiva
- [ ] Mensagens não expõem stack traces ao usuário final
- [ ] Mensagens são em inglês (consistente com o código)

---

| ID | NF-USAB-002 |
|---|---|
| **Título** | TUI é navegável por teclado (Tab, arrows, Enter) |
| **Componente** | `faro.tui` |
| **Severidade** | 🟢 Baixa |

**Passos:**
1. Abre o TUI
2. Navega entre abas usando mouse E teclado
3. Seleciona itens em listas com setas
4. Clica botões com Enter

**Resultado Esperado:**
- [ ] Tab/Shift+Tab navega entre widgets
- [ ] Setas navegam em ListView
- [ ] Enter ativa botões
- [ ] Footer mostra atalhos disponíveis

---

### 2.4 Compatibilidade

| ID | NF-COMP-001 |
|---|---|
| **Título** | FARO funciona em Windows, Linux e macOS |
| **Componente** | Todo o sistema |
| **Severidade** | 🟡 Média |

**Passos:**
1. Executa `pytest` no Windows
2. Executa `pytest` no Linux (ou WSL)
3. Verifica path handling (usa `pathlib.Path`, não strings hard-coded)

**Resultado Esperado:**
- [ ] Todos os testes passam em ambas plataformas
- [ ] Paths usam `/` ou `Path` (não `\` hard-coded)
- [ ] Encoding é sempre UTF-8

---

| ID | NF-COMP-002 |
|---|---|
| **Título** | Compatibilidade Python 3.11, 3.12, 3.13 |
| **Componente** | `pyproject.toml` |
| **Severidade** | 🟢 Baixa |

**Passos:**
1. Verifica `requires-python = ">=3.11"`
2. Testa com Python 3.11, 3.12, 3.13

**Resultado Esperado:**
- [ ] Instalação com `pip install -e .` funciona em todas
- [ ] Testes passam em todas as versões

---

## 3. SEC — Testes de Segurança

### 3.1 Validação de Input

| ID | SEC-INP-001 |
|---|---|
| **Título** | LogRecord rejeita http_staus não-inteiro |
| **Componente** | `faro.api.schemas.LogRecord` |
| **Severidade** | 🟡 Média |

**Passos:**
1. Envia POST /analyze com `"http_staus": "200"` (string)
2. Envia POST /analyze com `"http_staus": null`
3. Envia POST /analyze com `"http_staus": 99` (< 100)
4. Envia POST /analyze com `"http_staus": 600` (> 599)

**Resultado Esperado:**
- [ ] Todos retornam HTTP 422
- [ ] Validador `_check_int` rejeita string
- [ ] Range validator rejeita < 100 e > 599

---

| ID | SEC-INP-002 |
|---|---|
| **Título** | AnalyzeRequest rejeita array de records vazio |
| **Componente** | `faro.api.schemas.AnalyzeRequest` |
| **Severidade** | 🟢 Baixa |

**Passos:**
1. Envia `{"records": []}` para POST /analyze

**Resultado Esperado:**
- [ ] HTTP 422
- [ ] Erro indica `min_length=1`

---

| ID | SEC-INP-003 |
|---|---|
| **Título** | IP inválido não quebra o enriquecimento |
| **Componente** | `faro.forensics.enrich` |
| **Severidade** | 🟢 Baixa |

**Passos:**
1. Tenta enriquecer IP `"../../etc/passwd"` (path traversal)
2. Tenta enriquecer IP `"invalid-ip"`

**Resultado Esperado:**
- [ ] Nenhum arquivo fora de `evidence/enrichment/` é acessado
- [ ] Erro de API externa é capturado e retorna `{}`

---

### 3.2 API Security

| ID | SEC-API-001 |
|---|---|
| **Título** | CORS está configurado restritivamente |
| **Componente** | `faro.api.main` (CORSMiddleware) |
| **Severidade** | 🟡 Média |

**Passos:**
1. `curl -H "Origin: http://evil.com" http://localhost:8000/health -v`
2. Verifica os headers de resposta

**Resultado Esperado:**
- [ ] `Access-Control-Allow-Origin` NÃO contém `evil.com`
- [ ] Apenas `localhost` e `127.0.0.1` são allowed origins
- [ ] Métodos permitidos são explícitos

---

| ID | SEC-API-002 |
|---|---|
| **Título** | Swagger docs expõem schemas corretamente (sem dados sensíveis) |
| **Componente** | `faro.api.main` (FastAPI /docs) |
| **Severidade** | 🟢 Baixa |

**Passos:**
1. Acessa `http://localhost:8000/docs`
2. Verifica se schemas são exibidos corretamente
3. Confirma que nenhum dado real é exposto

**Resultado Esperado:**
- [ ] OpenAPI spec é gerada automaticamente
- [ ] Schemas mostram tipos e validações (não dados)
- [ ] Endpoints são documentados com descrições

---

| ID | SEC-API-003 |
|---|---|
| **Título** | Validação de `case_id` em POST /datasets/activate |
| **Componente** | `faro.api.main.activate_dataset` |
| **Severidade** | 🟡 Média |

**Passos:**
1. Envia `{"case_id": "../../etc/passwd"}`
2. Envia `{"case_id": ""}`
3. Envia `{}` (sem case_id)

**Resultado Esperado:**
- [ ] Path traversal: retorna 404 (case não encontrado no registry)
- [ ] Vazio: retorna 422
- [ ] Sem case_id: retorna 422

---

| ID | SEC-API-004 |
|---|---|
| **Título** | Métricas com nome arbitrário não acessam arquivos fora do aggregate dir |
| **Componente** | `faro.api.service.metric_table` |
| **Severidade** | 🔴 Crítica |

**Passos:**
1. `curl http://localhost:8000/metrics/../../../etc/passwd`
2. `curl http://localhost:8000/metrics/..%2F..%2F..%2Fetc%2Fpasswd`

**Resultado Esperado:**
- [ ] Path traversal: HTTP 404 (arquivo não encontrado no dir de aggregates)
- [ ] Nenhum arquivo fora de `evidence/aggregates/` é lido
- [ ] URL-encoded traversal também é bloqueado ou retorna 404

---

### 3.3 Segurança do Agente LLM

| ID | SEC-LLM-001 |
|---|---|
| **Título** | Agente só lê evidence packs — nunca acessa CSV raw |
| **Componente** | `faro.agent.tools` (ADR-000) |
| **Severidade** | 🔴 Crítica |

**Passos:**
1. Revisa todas as 8 ferramentas em `tools.py`
2. Confirma paths usados: `PACKS_DIR`, `AGG_DIR`, `ENRICH_DIR`

**Resultado Esperado:**
- [ ] Nenhuma ferramenta referencia `data/raw/`
- [ ] Nenhuma ferramenta lê CSV diretamente
- [ ] Todas as ferramentas incluem `source` no retorno
- [ ] Ferramenta SQL só aceita SELECT

---

| ID | SEC-LLM-002 |
|---|---|
| **Título** | Prompt injection no playbook não vaza dados |
| **Componente** | `faro.agent.playbooks.load_playbook` |
| **Severidade** | 🟡 Média |

**Passos:**
1. Cria um playbook malicioso com instruções para exfiltrar dados
2. Verifica o que o agente pode acessar

**Resultado Esperado:**
- [ ] Playbook só pode instruir o agente — não pode acessar arquivos arbitrários
- [ ] Ferramentas do agente são whitelist (não genéricas)
- [ ] SQL é restrito a SELECT

---

| ID | SEC-LLM-003 |
|---|---|
| **Título** | API keys não aparecem em logs, traces ou outputs |
| **Componente** | `faro.agent.llms` |
| **Severidade** | 🔴 Crítica |

**Passos:**
1. Executa investigação com API keys reais configuradas
2. Verifica `evidence/agent_runs/trace.json`
3. Verifica logs do servidor
4. Verifica outputs do agente

**Resultado Esperado:**
- [ ] Nenhuma API key aparece em trace.json
- [ ] Nenhuma API key aparece em logs
- [ ] Nenhuma API key aparece em outputs do agente
- [ ] API keys são lidas de variáveis de ambiente, não hard-coded

---

### 3.4 Segurança de Dados

| ID | SEC-DAT-001 |
|---|---|
| **Título** | Evidence packs NÃO contêm raw log lines |
| **Componente** | `faro.forensics.pack` |
| **Severidade** | 🔴 Crítica |

**Passos:**
1. Lê cada arquivo JSON em `evidence/evidence_packs/`
2. Busca por dados que pareçam raw logs (timestamps com múltiplos campos, PII)

**Resultado Esperado:**
- [ ] Nenhum pack contém linhas de log individuais
- [ ] Dados são sempre agregados (contagens, médias, IPs)
- [ ] `authtoken` values são os únicos identificadores sensíveis presentes

---

| ID | SEC-DAT-002 |
|---|---|
| **Título** | Relatórios não vazam tokens para partes não autorizadas |
| **Componente** | `faro.reporting` |
| **Severidade** | 🟡 Média |

**Passos:**
1. Gera relatórios com agente executado
2. Verifica `reports/executive_summary.md` — contém tokens?
3. Verifica `reports/technical_report.md` — tokens são exibidos?

**Resultado Esperado:**
- [ ] Sumário executivo NÃO lista tokens individuais
- [ ] Relatório técnico limita tokens exibidos (max 6, resto truncado com "+N more")
- [ ] Tokens listados são relevantes ao caso (não é dump completo)

---

## 4. Checklist de Regressão Rápida

Use esta checklist para validação rápida antes de cada release ou deploy.
Tempo estimado: **45 minutos** (assumindo artefatos pré-computados).

### Pré-requisitos (5 min)
- [ ] `evidence/` contém artifacts do dataset IDOR
- [ ] API iniciada: `uvicorn faro.api.main:app --port 8000` (fundo)
- [ ] `.env` configurado (se for testar agente real)

### API — Leitura (5 min)
- [ ] `GET /health` → 200
- [ ] `GET /case/summary` → 200, dados preenchidos
- [ ] `GET /metrics/top_ips` → 200, tabela com dados
- [ ] `GET /suspects` → 200, lista com IPs
- [ ] `GET /packs` → 200, 5 packs listados
- [ ] `GET /ruleset` → 200, thresholds expostos

### API — Escrita (5 min)
- [ ] `POST /analyze` com registro malicioso → classificação correta
- [ ] `POST /analyze` com registro benigno → benigno
- [ ] `POST /analyze` com payload inválido → 422

### Detecção (5 min)
- [ ] Tokens suspeitos são derivados (não hard-coded)
- [ ] Número de clusters >= 1 para dataset IDOR
- [ ] Blast radius calculado corretamente

### TUI (10 min)
- [ ] TUI inicia com 6 abas
- [ ] Aba Datasets: lista CSVs, permite ativar
- [ ] Aba Case: mostra sumário
- [ ] Aba Metrics: renderiza tabelas
- [ ] Aba Agent: carrega outputs anteriores ou mostra "não executado"
- [ ] Aba Reports: mostra relatórios ou "não disponível"

### Agente (5 min)
- [ ] `python -m faro.agent.run --mock` completa sem erro
- [ ] Outputs: findings.json, summary.json, trace.json, timeline.md

### QA Report (2 min)
- [ ] `python src/faro/qa_agents.py` gera `reports/qa_report.html`
- [ ] Relatório HTML lista status dos 3 agentes QA

### Segurança (5 min)
- [ ] Path traversal em `/metrics/../` → 404
- [ ] POST sem case_id → 422
- [ ] SQL injection bloqueado em query_aggregate_sql
- [ ] API keys ausentes em trace.json e logs

### Integridade (3 min)
- [ ] Manifest SHA-256 verificável
- [ ] Chain of custody acessível

---

## 5. Matriz de Rastreabilidade

| Módulo | Testes Unitários (pytest) | Testes Manuais (este doc) |
|---|---|---|
| `faro.forensics.integrity` | `test_integrity.py` | FT-INT-001, FT-INT-002 |
| `faro.forensics.ingest` | `test_ingest.py` | FT-PIPE-001 (implícito) |
| `faro.forensics.parse` | `test_parse_timestamp.py`, `test_parse_uri.py` | FT-PIPE-001 (implícito) |
| `faro.forensics.metrics` | `test_metrics.py` | FT-API-003 |
| `faro.forensics.detect` | `test_detect.py` | FT-DET-001 a FT-DET-004 |
| `faro.forensics.enrich` | `test_enrich.py` | FT-ENR-001, FT-ENR-002, NF-RES-002 |
| `faro.forensics.pack` | `test_pack.py` | SEC-DAT-001 |
| `faro.pipeline` | `test_pipeline.py` | FT-PIPE-001 a FT-PIPE-005, NF-PERF-001 |
| `faro.workspace` | `test_workspace.py` | FT-WS-001, FT-WS-002, FT-API-016 |
| `faro.reporting` | `test_reporting.py` | FT-RPT-001 a FT-RPT-003, SEC-DAT-002 |
| `faro.api.main` | `test_api.py` | FT-API-001 a FT-API-016 |
| `faro.api.service` | `test_service.py` | FT-API-002, FT-API-009, FT-API-010 |
| `faro.api.schemas` | `test_schemas.py` | FT-API-012, SEC-INP-001, SEC-INP-002 |
| `faro.api.client` | `test_client.py` | (coberto por TUI tests) |
| `faro.agent.graph` | `test_graph.py` | FT-AGT-001, FT-AGT-005, FT-AGT-006 |
| `faro.agent.tools` | `test_tools.py` | FT-AGT-004, SEC-LLM-001 |
| `faro.agent.llms` | (via graph tests) | SEC-LLM-003 |
| `faro.agent.playbooks` | `test_playbooks.py` | FT-AGT-003 |
| `faro.agent.trace` | `test_trace.py` | FT-AGT-002 |
| `faro.agent.run` | `test_run_cli.py` | FT-AGT-001 |
| `faro.agent.prompts` | `test_prompts.py` | — |
| `faro.tui.app` | `test_tui.py` | FT-TUI-001 a FT-TUI-007 |
| `faro.qa_agents` | `test_qa_agents.py` | Checklist de Regressão |

---

> **Nota do QA:** Este plano cobre 52 cenários manuais distribuídos em 3 categorias
> (funcional, não-funcional, segurança). A checklist de regressão cobre o caminho
> feliz em 45 minutos. Os cenários completos devem ser executados a cada release
> maior ou mudança significativa de arquitetura.
>
> Cenários marcados como 🔴 Crítica são blocking para release.
> Cenários 🟡 Média devem ser executados em staging.
> Cenários 🟢 Baixa podem ser executados a cada 2 releases.
