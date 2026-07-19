---
marp: true
theme: default
paginate: true
size: 16:9
---

# E-Commerce Platform — IDOR Investigation

## Billing Endpoint Exploitation (Oct–Dec 2025)

**FARO — Forensic Analysis & Reproducible Observatory**

---

## The Case

- **Endpoint:** `GET /invoices/search?invoice_id&site_id&authtoken`
- **Vulnerability:** Insecure Direct Object Reference (IDOR)
  - Changing `invoice_id` grants access to **any** invoice without re-authorisation
- **Dataset:** 4,478,619 requests over 92 days (Oct–Dec 2025)
- **Question:** Was the vulnerability exploited? What was the blast radius?

---

## Method — Deterministic & Admissible

- **SHA-256 integrity** — streaming hash before any processing
- **Timestamp trap** — `YYYY-DD-MM` format (not `YYYY-MM-DD`!)
  - `2025-01-12T00:16` = **1 December 2025**, not 12 January
- **Polars + DuckDB** — all aggregations in streaming mode (no in-memory loads)
- **GenAI agent** — Claude (Solver) + DeepSeek (Critic) loop
- **ADR-000:** the LLM **never** sees raw logs — only deterministic aggregates

---

## FARO Architecture

<!-- Use the system architecture diagram -->
![Architecture](../arquitetura_faro/diagramas/system_architecture.md)

**Layers:** Core (forensics) → Agent (LangGraph) → API (FastAPI) → TUI (Textual)

---

## Finding 1 — Two Attacker Clusters Identified

| | Cluster A | Cluster B |
|---|---|---|
| **IPs** | 5 dispersed | 5 in same /24 |
| **Requests** | 61,961 | 14,698 |
| **Tools** | crawler4j, Scrapy, wget | PostmanRuntime + browsers |
| **Tokens** | 4 compromised | 3 TEST-ID |
| **Pattern** | 24/7, max 4 req/min | Business hours, max 3 req/min |
| **Duration** | 92 days | 61 days |

---

## Finding 2 — Cluster A: Distributed Scraping

- 5 IPs in **different** networks (no /24 clustering)
- **100% automated** — crawler4j, Scrapy, wget exclusively
- **Low-and-slow** — max 4 req/min, 24/7 for 92 days
- **4 compromised tokens** — appear ONLY in these 5 IPs
- **10,181** distinct invoice IDs accessed

> Goal: silently enumerate the entire invoice space

---

## Finding 3 — Cluster B: Test Credential Abuse

- 5 IPs in **181.88.192.0/24** (Telecom Argentina)
- **PostmanRuntime** + rotating browser UAs
- **TEST-ID tokens** — `developuser`, `websectest`, `websecuser`
- **61 days**, business-hours skew
- **2,687** distinct invoice IDs accessed

> QA/testing activity that escaped containment

---

## Blast Radius — 99.7% of Invoice Space Exposed

| Cluster | Invoices Accessed | % of Total |
|---|---|---|
| Cluster A | 10,181 | 99.5% |
| Cluster B | 2,687 | 26.3% |
| **Combined** | **10,199** | **99.7%** |
| Not accessed | 34 | 0.3% |

> **Mass PII exposure** — names, addresses, tax IDs, payment methods, purchase histories

---

## The GenAI Agent — Solver–Critic Loop

- **Playbook** defines WHAT to investigate (questions, hypotheses, severity criteria)
- **Solver (Claude)** investigates using 8 tools — every number cited from tool output
- **Critic (DeepSeek)** reviews — flags unsourced claims, numerical errors, logical gaps
- **Up to 2 refinement iterations** before final report

> The agent confirms the same clusters via independent reasoning

---

## Built to Scale — Multi-Attack by Design

**The workflow it fits:** AppSec finds the flaw → *"validate if it was exploited, and the blast radius."*
The vulnerability arrives **already identified**; FARO validates exploitation forensically.

- Each vulnerability class is a **pluggable detector** (`features → score → cluster → blast_radius`) over a
  **shared skeleton** (automation signal, robust scoring, union-find clustering)
- A new attack type = **one `Detector` + one playbook `.md`** — no change to the agent, API, TUI or reports
- The determinism (ADR-000) is the **contract**, not the bottleneck — the LLM stays the router/synthesizer
- **Today:** IDOR implemented end-to-end; registry, router and namespaced packs operate at N=1, tested at N=2

| New attack (e.g. SQLi) | New | Reused |
|---|---|---|
| features (payload signatures, 500-rate), blast object, playbook | ✅ | union-find, scoring, agent, API, TUI, report |

---

## Visibility Gaps

| Gap | Impact |
|---|---|
| **Response body size** | Cannot estimate PII volume exfiltrated |
| **Token-to-user mapping** | Cannot identify which real accounts were compromised |
| **WAF/CDN logs** | Cannot confirm if any requests were silently blocked upstream |
| **Lateral movement** | Only billing endpoint logs available |
| **Session correlation** | No session cookies in these logs |

---

## Recommendations

1. **Close the IDOR** — server-side ownership check on `authtoken` → `invoice_id`
2. **Revoke tokens** — 4 compromised + 3 TEST tokens immediately
3. **LGPD notification** — Legal to assess duty for ~10,199 data subjects
4. **Rate limiting** — per-token and per-IP, with low-rate enumeration detection
5. **Investigate 181.88.192.0/24** — insider, contractor, or external actor?

---

## Thank You

**FARO** — Forensic Analysis & Reproducible Observatory

- Evidence: `evidence/evidence_packs/`
- Reports: `reports/`
- Source: `src/faro/`

*Every number traceable to deterministic code. ADR-000 compliant.*
