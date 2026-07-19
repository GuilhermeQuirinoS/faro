# FARO — Executive Summary

> **Dataset:** `idor_distributed_scraping`  ·  **Case ID:** `idor_distributed_scraping_18413cea`  
> **File:** `data/raw/idor_distributed_scraping.csv`  ·  **SHA-256:** `18413cea6541fb41…`  
> **Rows:** 40,400  ·  **Date range:** 2025-10-01 → 2025-12-31 (92 days)  
> **Clusters discovered:** 1  ·  **AI agent:** ✅ run — 13 findings, 2 iteration(s)  
> _Generated 2026-07-19 00:22 UTC — every number traces to deterministic code (ADR-000)._

**Incident Severity: CRITICAL**

**AI investigative assessment:** Yes — the IDOR vulnerability on the /invoices/search billing endpoint was exploited. A single automated cluster (Cluster A, 4 IPs) used compromised tokens with tool-ratio 1.0 to access 4,828 distinct invoice_id values (80.5% of the 5,994-invoice space) persistently from 2025-10-01 00:16:00 to 2025-12-31 23:43:00.


**Deterministic findings (traceable to code):**

- **Clusters discovered:** 1
- **Blast radius (invoices exposed):** 4,828 of 5,994 (80.5% of the invoice space)
- **Attack window:** 2025-10-01 → 2025-12-31 (92 days)
- **Cluster A** — distributed automated scraping (dispersed IPs, compromised tokens): 4 IP(s), 10,400 requests, 4,828 invoices.

**Key recommendations:**
1. Revoke all compromised and test tokens immediately
2. Implement server-side ownership verification on `/invoices/search`
3. Notify data subjects per applicable regulations
4. Audit additional endpoints for similar IDOR patterns

_Generated 2026-07-19 00:22 UTC — every number traceable to deterministic code._
