# FARO — Executive Summary

> **Dataset:** `three_months_2025`  ·  **Case ID:** `three_months_2025_db95ea38`  
> **File:** `data/raw/three_months_2025.csv`  ·  **SHA-256:** `db95ea3855eaab29…`  
> **Rows:** 4,478,619  ·  **Date range:** 2025-10-01 → 2025-12-31 (92 days)  
> **Clusters discovered:** 2  ·  **AI agent:** ✅ run — 7 findings, 2 iteration(s)  
> _Generated 2026-07-19 18:52 UTC — every number traces to deterministic code (ADR-000)._

**Incident Severity: CRITICAL**

**AI investigative assessment:** Yes — the IDOR vulnerability was actively exploited. Two distinct attacker clusters (A and B, 10 IPs total) accessed 10,199 of the 10,233 known invoice IDs (99.7% of the invoice space) via the /invoices/search endpoint between 2025-10-01 and 2025-12-31, using both dispersed automated scraping with compromised production tokens (Cluster A) and subnet-coordinated abuse of test/service tokens (Cluster B).


**Deterministic findings (traceable to code):**

- **Clusters discovered:** 2
- **Blast radius (invoices exposed):** 10,199 of 10,233 (99.7% of the invoice space)
- **Attack window:** 2025-10-01 → 2025-12-31 (92 days)
- **Cluster A** — distributed automated scraping (dispersed IPs, compromised tokens): 5 IP(s), 61,961 requests, 10,181 invoices.
- **Cluster B** — subnet-coordinated credential abuse (test/service tokens): 5 IP(s), 14,698 requests, 2,687 invoices.

**Key recommendations:**
1. Revoke all compromised and test tokens immediately
2. Implement server-side ownership verification on `/invoices/search`
3. Notify data subjects per applicable regulations
4. Audit additional endpoints for similar IDOR patterns

_Generated 2026-07-19 18:52 UTC — every number traceable to deterministic code._
