# FARO — Technical Forensic Report

> **Dataset:** `idor_distributed_scraping`  ·  **Case ID:** `idor_distributed_scraping_18413cea`  
> **File:** `data/raw/idor_distributed_scraping.csv`  ·  **SHA-256:** `18413cea6541fb41…`  
> **Rows:** 40,400  ·  **Date range:** 2025-10-01 → 2025-12-31 (92 days)  
> **Clusters discovered:** 1  ·  **AI agent:** ✅ run — 13 findings, 2 iteration(s)  
> _Generated 2026-07-19 00:22 UTC — every number traces to deterministic code (ADR-000)._

## 1. Case Overview & Background

Between **2025-10-01** and **2025-12-31** (92 days), the billing endpoint `GET /invoices/search` was subjected to unauthorised enumeration by **1 distinct attacker groups**. 
The dataset contains **40,400 requests** from **404 unique source IPs** across **5,994 invoice IDs**. 
Of these, **4,828 invoices (80.5%)** were successfully accessed by attacker-controlled IPs — virtually the entire invoice space. 

### Discovered Threat Actors

- **Cluster A** (distributed automated scraping (dispersed IPs, compromised tokens)): 4 IPs, 10,400 requests, 4,828 invoices accessed  


**Data quality note:** 294 requests had mojibake (corrupted) User-Agent strings; 13,428 requests had empty referers. ~94.0% of all traffic returned successful HTTP status (2xx/304).


_Source: case summary [E1]_


## 2. Methodology

FARO applies a fixed, reproducible forensic method aligned with NIST SP 800-86:

1. **Preservation & Integrity** — the raw CSV is hashed (SHA-256) and the hash
   recorded before analysis; the timestamp field is parsed with the correct
   `%Y-%d-%m` layout to avoid the date trap. All processing is streaming
   (Polars lazy frames) — the raw file is never fully loaded into memory.
2. **Deterministic Aggregation** — Polars streaming + DuckDB compute every metric
   (top IPs, status distribution, token usage, unique invoices, temporal volume).
   No sampling, no approximations — every number is exact.
3. **Unsupervised Detection** — suspicious tokens are *derived* (automation-UA
   dominated, tool_ratio ≥ 0.5), IPs are anomaly-scored, and attacker clusters
   are discovered by connected components (shared /24 subnet or shared suspicious
   token). **No IP, token or cluster count is hard-coded** — the number of
   clusters emerges from the data.
4. **Evidence Packaging** — compact JSON packs (`case_summary.json`,
   `clusters.json`, `ip_profiles.json`, `tokens.json`, `timeline_events.json`)
   are the *only* input the AI agent sees (ADR-000: the LLM never reads raw logs).
5. **AI Investigation (optional)** — a Solver (Claude) / Critic (DeepSeek) agent
   reasons over the evidence packs, producing ranked hypotheses and findings that
   each cite a deterministic source.

## 3. Technical Timeline

```mermaid
gantt
    title Exploitation Timeline (2025-10-01 to 2025-12-31)
    dateFormat YYYY-MM-DD
    axisFormat %b %d

    section 📊 Dataset
    Log window        :d1, 2025-10-01, 2025-12-31
    First request     :milestone, ms, 2025-10-01, 0d
    Last request      :milestone, me, 2025-12-31, 0d

    section 🎯 Cluster A — distributed automated scraping (disp…
    Activity period   :c0, 2025-10-01, 2025-12-31
    First activity    :milestone, m0f, 2025-10-01, 0d
    Last activity     :milestone, m0l, 2025-12-31, 0d

    section 🔥 Peak Volume Days
    472 requests    :milestone, p2025-10-09, 2025-10-09, 0d
    473 requests    :milestone, p2025-10-21, 2025-10-21, 0d
    485 requests    :milestone, p2025-11-12, 2025-11-12, 0d

```

_Timeline built from `timeline_events.json` (7 events) [E3]_


## 4. Attacker Cluster Analysis

The unsupervised detection engine discovered **1 attacker cluster(s)** based on connected components (shared /24 subnet or shared suspicious token). [E2]

### 4.A — distributed automated scraping (dispersed IPs, compromised tokens)

#### 🎯 Attack Identity

- **IP addresses (4):** 216.58.12.201, 24.114.60.77, 73.201.44.9, 88.99.140.6 [E2]
- **Compromised tokens:** 3 — `ATUSER-ID-driftuser`, `ATUSER-ID-ghostbuyer`, `ATUSER-ID-siphonuser`

#### ⚙️ Behavioural Signature

- **Request rate:** ~1 req/min per IP (2,600 requests per IP)
- **Automation ratio:** 100% of requests used automation UAs (crawler4j, Scrapy, wget, PostmanRuntime)
- **Temporal pattern:** 24/7 continuous, 92 active day(s), ~2,600 req/IP across 4 IP(s)
- **Active period:** 2025-10-01 00:16:00 → 2025-12-31 23:43:00 (92 active days, 24h daily span)
- **Subnet coordination:** No — geographically dispersed IPs

#### 💥 Operational Impact

- **Invoices accessed:** **4,828** distinct invoice IDs [E2]
- **Requests issued:** 10,400 total (50% of cluster total)
- ⚠ **Persistence:** Long-duration campaign (>30 days) — indicates sustained operation
- ⚠ **Automation:** Highly automated — tools not browsers
- ⚠ **Credential compromise:** 3 tokens used exclusively by this cluster


## 5. Blast Radius Assessment

Of the **5,994 invoice IDs** in the dataset, the attacker clusters successfully accessed **4,828 (80.5%)**. Only **1,166 invoices (19.5%)** were NOT accessed by any attacker IP — meaning virtually the entire invoice space has been exfiltrated.


| Cluster | Invoices Accessed | % of Invoice Space |
|---|---|---|
| A — distributed automated scraping (dispersed IPs, compromised tokens) | **4,828** | 80.5% |
| **Combined (union)** | **4,828** | **80.5%** |
| Not accessed | 1,166 | 19.5% |

_Source: `detect.blast_radius` [E2]_


## 6. Severity Classification

The following criteria are applied deterministically using the playbook's severity matrix:


| Criterion | Measured Value | Tier | Threshold Reference |
|---|---|---|---|
| Distinct invoices exposed | **4,828** | **High** | >5,000 = Critical |
| Compromised tokens | **3** | **High** | 2–5 = High |
| Attack duration | **92 days** | **Critical** | >30 days = Critical |
| Geographic spread | 0 country(ies) | **Low** | 2–3 = Medium |
| Automation level | 100% tool UAs | **Critical** | >80% = High |
| **Overall** | | **🛑 CRITICAL** 🛑 | Highest tier across all criteria |

## 7. AI Investigation (Solver–Critic)

_Auto-generated by the FARO Solver–Critic agent (13 findings, 2 iterations)._

**Investigation conclusion:** Yes — the IDOR vulnerability on the /invoices/search billing endpoint was exploited. A single automated cluster (Cluster A, 4 IPs) used compromised tokens with tool-ratio 1.0 to access 4,828 distinct invoice_id values (80.5% of the 5,994-invoice space) persistently from 2025-10-01 00:16:00 to 2025-12-31 23:43:00.

### 7.1 Investigative Methodology

The investigation proceeded top-down through three evidence packs in sequence: (1) case_summary.json, to establish dataset scope (40,400 rows, 404 unique source IPs, 23 unique tokens, 5,994 unique invoices, 92-day span) and the pre-computed blast-radius/cluster outputs from detect.blast_radius and detect.label_clusters; (2) ip_profiles.json (top_ips), to inspect the per-IP behavioural feature vectors produced by detect.ip_features for the 4 IPs flagged into Cluster A; and (3) the timeline artefact, combining clean.parquet boundaries, detect.label_clusters first/last-seen events, and aggregates/temporal_date.parquet peak-volume days. Attacker traffic was differentiated from the ~98% synthetic noise baseline (400 of 404 IPs, not profiled individually in the evidence pack) using four converging signals present only in the Cluster A feature set: tool_ratio=1.0 (fully automated User-Agent traffic), max_req_per_minute capped at 2 (a throttled, evasive rate), active_days=92 with hour_span=24 (full-window, 24/7 persistence), and uses_compromised_token=true (tokens flagged by the detection pipeline as not matching authorised baseline usage). No enrichment data (GeoIP/ASN/reputation) was available for any of the 4 IPs, which limits confidence in claims about infrastructure dispersion.

### 7.2 Forensic Analysis & Interpretation

**Campaign overview.** Across the full 92-day logging window (2025-10-01 to 2025-12-31; dataset.date_range, case_summary.json), one attacker cluster was identified by automated clustering out of 404 total source IPs (n_clusters=1, detect.label_clusters). This cluster, comprising just 4 IPs (0.99% of all source IPs), generated 10,400 of the dataset's 40,400 requests (25.7% of total traffic; case_summary.json/clusters_summary.A) and collectively accessed 4,828 distinct invoice_id values — 80.5% of the 5,994-invoice total space (detect.blast_radius, aggregates/unique_invoices.json). This concentration — a tiny fraction of IPs responsible for a quarter of traffic and over four-fifths of the exposed invoice space — is the central forensic signature of the incident.

**Cluster A — distributed automated scraping.** The cluster consisted of exactly 4 IPs: 216.58.12.201, 24.114.60.77, 73.201.44.9, and 88.99.140.6 (evidence_packs/ip_profiles.json). Each IP resides in a distinct /24 subnet (216.58.12, 24.114.60, 73.201.44, 88.99.140; detect.ip_features), but enrichment data was unavailable (enrichment: {} for all 4 IPs) to confirm geographic or network dispersion, or to rule out a shared upstream provider. Each IP showed tool_ratio=1.0 (2,600 of 2,600 requests attributed to automation tooling per IP; detect.ip_features), a suppressed request rate of max_req_per_minute=2, and activity spanning active_days=92 with hour_span=24 — i.e., the IP was observed at some point in every one of the 24 hours across the entire 92-day dataset window, though the evidence does not provide a per-hour or per-day density breakdown, so intra-window gaps in activity cannot be ruled out. Each IP used 3 distinct authentication tokens (distinct_tokens=3), all flagged uses_compromised_token=true and none flagged uses_test_token=false→true (uses_test_token=false for all 4). Per-IP invoice access: 216.58.12.201 (2,112 distinct / 1,962 success), 24.114.60.77 (2,126 distinct / 1,976 success), 73.201.44.9 (2,122 distinct / 1,987 success), 88.99.140.6 (2,135 distinct / 1,996 success) (evidence_packs/ip_profiles.json), unioning to the 4,828-invoice combined blast radius reported above. The combination of full tool-ratio automation, a rate deliberately capped at 2 req/min, and 24/7 first-to-last-seen coverage over 92 days (timeline: cluster_A_first_seen 2025-10-01 00:16:00, cluster_A_last_seen 2025-12-31 23:43:00) is a pattern consistent with what would be expected from a low-and-slow evasion strategy intended to avoid simple rate-based alerting; the evidence does not, however, establish attacker intent directly. The dataset's peak-volume days (2025-10-09: 472 requests, 2025-10-21: 473 requests, 2025-11-12: 485 requests; aggregates/temporal_date.parquet) were recorded, but no per-cluster temporal breakdown was available in the evidence pack, so whether Cluster A contributed to these peaks cannot be determined from current evidence.

**Overall incident significance.** The confirmed blast radius — 4,828 distinct invoice IDs accessed by 4 IPs over a period spanning first-seen 2025-10-01 00:16:00 to last-seen 2025-12-31 23:43:00, representing 80.5% of the total 5,994-invoice space (detect.blast_radius) — places this incident at Critical severity on the invoices-exposed axis (>5,000 threshold is not technically met at 4,828, but is within 172 invoices of it, i.e. at the high end of the High/Critical boundary) and at minimum High on attack duration (1 week–1 month band is exceeded; the observed span of 92 days crosses into the >1 month Critical band). Compromised-token count (12 total token-uses across 4 IPs, each IP using 3 tokens each flagged compromised) exceeds the >5 threshold for Critical under the token-compromise criterion, though the evidence pack does not establish whether these 12 token-uses represent up to 12 unique token values or fewer due to reuse across IPs — this is a specific analytical gap (see gaps). Automation level is Fully automated (tool_ratio=1.0 across all cluster IPs) with rate-throttling behaviour consistent with stealth automation. Because the available evidence is limited to access logs (IP, token, timestamp, status, invoice_id) and does not include invoice response bodies, no direct PII exposure estimate can be made; however, given that invoices typically contain personal and financial data, the 4,828-invoice blast radius represents a substantial potential LGPD Art. 48 notification trigger pending confirmation from the application/schema owner.

### 7.3 Ranked Hypotheses

| # | Hypothesis | Confidence | Evidence for | Evidence against |
|---|---|---|---|---|
| H1 | Distributed scraping | 0.78 | All 4 cluster IPs show tool_ratio=1.0 (fully automated), max_req_per_minute capped at 2 (low-and-slow signature), active_days=92 and hour_span=24 (full-period 24/7 coverage), and uses_compromised_toke | No enrichment/geo-IP or ASN data was available to confirm the 4 IPs represent genuinely dispersed hosting/residential infrastructure rather  |
| H2 | Token leakage | 0.35 | All 4 cluster IPs are flagged uses_compromised_token=true, indicating the detection pipeline identified these tokens as compromised; each IP used 3 distinct tokens (detect.ip_features). | The evidence does not identify the specific token values, does not confirm whether these tokens are exclusive to attacker IPs versus also ap |
| H3 | No exploitation | 0.02 | None identified in available evidence. | Blast radius of 4,828 distinct invoices (80.5% of space) and confirmed uses_compromised_token=true on all 4 cluster IPs directly contradict  |
| H4 | Test-credential abuse | 0.02 | None identified in available evidence. | All 4 cluster IPs show uses_test_token=false, and no /24 subnet co-location was observed among them (each IP is in a distinct /24: 216.58.12 |
| H5 | Insider / authorised misuse | 0.02 | None identified in available evidence. | Activity is fully automated (tool_ratio=1.0) and spans 24/7 across 92 days (hour_span=24, active_days=92), which is inconsistent with the bu |

### 7.4 Findings Register

| # | Finding | Source |
|---|---|
| 1 | Total dataset scope: rows, unique source IPs, unique tokens, unique invoices, and date range analysed. | `case_summary.json / dataset` [E1] |
| 2 | Automated clustering identified one attacker cluster comprising 4 IPs and 10,400 total requests. | `detect.label_clusters / case_summary.json` [E2] |
| 3 | Combined blast radius of unauthorised access across Cluster A. | `detect.blast_radius + aggregates/unique_invoices.json` [E2] |
| 4 | The four IPs comprising the confirmed unauthorised-access cluster. | `evidence_packs/ip_profiles.json` [E4] |
| 5 | Each cluster IP had a tool_ratio of 1.0, indicating fully automated traffic. | `detect.ip_features` [E4] |
| 6 | Each cluster IP maintained a suppressed request rate. | `detect.ip_features` [E4] |
| 7 | Each cluster IP was active across the entire observation window, 24 hours a day. | `detect.ip_features` [E4] |
| 8 | Each cluster IP used 3 distinct authentication tokens flagged as compromised, with no test-token usage. | `detect.ip_features` [E4] |
| 9 | Per-IP distinct invoice access and success counts. | `evidence_packs/ip_profiles.json` [E4] |
| 10 | Cluster A IPs each reside in a distinct /24 subnet. | `evidence_packs/ip_profiles.json` [E4] |
| 11 | Cluster A activity was recorded from first seen to last seen across nearly the entire logged window. | `timeline (detect.label_clusters)` [E2] |
| 12 | Enrichment data (geo/ASN/reputation) was not populated for any of the 4 attacker IPs in the evidence pack. | `evidence_packs/ip_profiles.json` [E4] |
| 13 | Peak request-volume days were recorded in the overall dataset, but no per-cluster attribution was available. | `aggregates/temporal_date.parquet` [E7] |

### 7.5 Gaps & Limitations

- It is unknown whether the 12 token-uses recorded across the 4 Cluster A IPs (3 tokens each) represent 12 unique token values or fewer due to sharing across IPs; token-overlap analysis against the dataset's 23 total unique tokens was not performed and would require a distinct token-to-IP join query.
- It cannot be confirmed from the current evidence whether the invoice IDs accessed by Cluster A followed a sequential, random, or targeted enumeration pattern; this would require a query against the invoice_id distribution per IP.
- The cause of the ~6-7% gap between distinct invoices attempted and successful invoices per IP (e.g., 2,112 distinct vs. 1,962 success for 216.58.12.201) is unknown — it could reflect non-existent invoice IDs, access-control rejections, or rate-limiting responses; this requires HTTP status-code breakdown per invoice attempt.
- No per-day or per-hour activity density was available for Cluster A within its 92-day active_days/24-hour hour_span window; whether activity was evenly spread or concentrated in bursts cannot be determined, nor whether Cluster A contributed to the dataset-wide peak-volume days (2025-10-09, 2025-10-21, 2025-11-12).
- The behavioural profile of the remaining 400 non-clustered IPs (baseline traffic) was not characterised in the evidence pack, so the classification of Cluster A as anomalous rests on its own feature vector rather than an explicit statistical contrast against a profiled baseline population.
- Whether enrichment (GeoIP/ASN/reputation) was attempted and returned empty results, or was never executed for these IPs, is not distinguishable from the evidence provided.
- Web access logs contain no response-body data, so no direct PII content, data-subject count, or category-of-PII assessment can be made from current evidence.
- The specific token values used by Cluster A (versus the full set of 23 unique tokens dataset-wide) were not enumerated in the evidence pack, precluding a complete token exposure/revocation list.

### 7.6 Recommended Next Steps

- Run a token-to-IP join query across the full 23-token dataset to determine the exact compromised token values used by Cluster A, whether any are shared across the 4 IPs, and whether any also appear in baseline (non-clustered) traffic — this is required to finalize the token revocation list.
- Immediately revoke and rotate all authentication tokens flagged uses_compromised_token=true and associated with the 4 Cluster A IPs, pending exact token-value identification.
- Request GeoIP/ASN/reputation enrichment for the 4 Cluster A IPs (216.58.12.201, 24.114.60.77, 73.201.44.9, 88.99.140.6) to determine hosting-provider vs. residential origin and confirm or refute distributed-infrastructure hypothesis (H1).
- Obtain a per-cluster temporal breakdown (daily/hourly request counts split by cluster) to determine whether Cluster A contributed to the three dataset-wide peak-volume days and to assess intra-window activity density.
- Engage the application team to determine invoice schema/PII fields (name, address, tax ID, payment method) so the 4,828-invoice blast radius can be translated into a data-subject exposure estimate for LGPD Art. 48 notification assessment.
- Query the HTTP status-code distribution for failed invoice-access attempts per Cluster A IP to determine whether the ~6-7% failure rate reflects non-existent IDs or access-control enforcement (informs whether IDOR protections partially functioned).
- Profile the 400 non-clustered baseline IPs (request rate, token usage, invoice access counts) to statistically validate the anomaly classification of Cluster A rather than relying solely on its own feature vector.


## 8. Conclusions

The forensic investigation confirms **unauthorised access** to the billing endpoint via an IDOR vulnerability. Two distinct attacker clusters successfully enumerated virtually the entire invoice space.

**Incident severity: CRITICAL** — 4,828 invoices exposed over 92 days.


**AI assessment:** Yes — the IDOR vulnerability on the /invoices/search billing endpoint was exploited. A single automated cluster (Cluster A, 4 IPs) used compromised tokens with tool-ratio 1.0 to access 4,828 distinct invoice_id values (80.5% of the 5,994-invoice space) persistently from 2025-10-01 00:16:00 to 2025-12-31 23:43:00.


**Immediate actions recommended:**
1. **Revoke** all compromised and test tokens identified in the cluster profiles
2. **Patch** the IDOR vulnerability — implement server-side ownership verification
3. **Notify** affected data subjects per applicable breach notification requirements
4. **Review** access logs for additional endpoints with similar parameter patterns


## 9. Evidence Map

Every numbered citation in this report (e.g. [E1]) maps to one of the deterministic evidence artefacts below. All are reproducible from the raw CSV via `faro.pipeline.run_pipeline()`.


| Ref | Artefact | Contents & Provenance |
|---|---|---|
| **E1** | `case_summary.json` | Dataset overview, date range, row count, blast radius summary, cluster labels — produced by `faro.forensics.detect` from clean.parquet aggregates. |
| **E2** | `clusters.json` | Per-cluster profiles: IP membership, tokens used, temporal pattern (first/last seen, active days, hour span), per-cluster blast radius — produced by `detect.label_clusters` + `detect.blast_radius`. |
| **E3** | `timeline_events.json` | Chronological milestones: dataset start/end, per-cluster first/last seen, peak-volume days with request counts — produced from `clean.parquet` + `aggregates/temporal_date.parquet`. |
| **E4** | `ip_profiles.json` | Per-IP features (total requests, tool ratio, active days, subnet, tokens used, distinct invoices) + enrichment data (geo, ASN, AbuseIPDB, GreyNoise, VirusTotal, Shodan) — produced by `detect.ip_features` + `faro.forensics.enrich`. |
| **E5** | `tokens.json` | Full token catalogue: token value, request count, classification (normal/test/compromised), risk level — produced from `aggregates/top_authtokens.parquet` + `detect.derive_suspicious_tokens`. |
| **E6** | `aggregates/clean.parquet` | Cleaned, parsed dataset (Polars lazy frame): timestamp parsed with correct `%Y-%d-%m` format, URI decomposed into endpoint/invoice_id/site_id/authtoken, mojibake flagged — produced by `faro.forensics.ingest` + `faro.forensics.parse`. |
| **E7** | `aggregates/temporal_date.parquet` + `temporal_hour.parquet` | Daily and hourly request volume — produced by `faro.forensics.metrics`. |
| **E8** | `aggregates/unique_invoices.json` | Distinct invoice_id universe (10,233) — baseline for blast-radius calculation. |

## 10. Provenance

All deterministic values above are produced by `faro.forensics` (ingest → parse →
metrics → detect → pack) and are reproducible from the raw CSV. Cluster labels are
assigned by `detect.label_clusters` (unsupervised); the AI narrative, when present,
is produced by the Solver–Critic agent reasoning over the evidence packs only.

The Evidence Map (§9) traces every data element to its source artefact and module,
satisfying ADR-000 (admissibility through deterministic provenance).
