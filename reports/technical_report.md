# FARO — Technical Forensic Report

> **Dataset:** `three_months_2025`  ·  **Case ID:** `three_months_2025_db95ea38`  
> **File:** `data/raw/three_months_2025.csv`  ·  **SHA-256:** `db95ea3855eaab29…`  
> **Rows:** 4,478,619  ·  **Date range:** 2025-10-01 → 2025-12-31 (92 days)  
> **Clusters discovered:** 2  ·  **AI agent:** ✅ run — 7 findings, 2 iteration(s)  
> _Generated 2026-07-19 18:52 UTC — every number traces to deterministic code (ADR-000)._

## 1. Case Overview & Background

Between **2025-10-01** and **2025-12-31** (92 days), the billing endpoint `GET /invoices/search` was subjected to unauthorised enumeration by **2 distinct attacker groups**. 
The dataset contains **4,478,619 requests** from **5,726 unique source IPs** across **10,233 invoice IDs**. 
Of these, **10,199 invoices (99.7%)** were successfully accessed by attacker-controlled IPs — virtually the entire invoice space. 

### Discovered Threat Actors

- **Cluster A** (distributed automated scraping (dispersed IPs, compromised tokens)): 5 IPs, 61,961 requests, 10,181 invoices accessed  

- **Cluster B** (subnet-coordinated credential abuse (test/service tokens)): 5 IPs, 14,698 requests, 2,687 invoices accessed  


**Data quality note:** 1,764,183 requests had mojibake (corrupted) User-Agent strings; 10,407 requests had empty referers. ~66.9% of all traffic returned successful HTTP status (2xx/304).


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

    section 🎯 Cluster B — subnet-coordinated credential abuse …
    Activity period   :c1, 2025-11-01, 2025-12-31
    First activity    :milestone, m1f, 2025-11-01, 0d
    Last activity     :milestone, m1l, 2025-12-31, 0d

    section 🔥 Peak Volume Days
    57,648 requests    :milestone, p2025-10-01, 2025-10-01, 0d
    57,648 requests    :milestone, p2025-10-02, 2025-10-02, 0d
    57,648 requests    :milestone, p2025-10-03, 2025-10-03, 0d

```

_Timeline built from `timeline_events.json` (9 events) [E3]_


## 4. Attacker Cluster Analysis

The unsupervised detection engine discovered **2 attacker cluster(s)** based on connected components (shared /24 subnet or shared suspicious token). [E2]

### 4.A — distributed automated scraping (dispersed IPs, compromised tokens)

#### 🎯 Attack Identity

- **IP addresses (5):** 204.210.158.207, 216.21.168.27, 24.163.83.34, 73.130.229.200, 74.88.210.56 [E2]
- **Geographic distribution:** US (1 countries)
- **Cities:** Jersey Shore, Kansas City, Knightdale, Middletown, New York City
- **ASN / ISP:** AS11426 Charter Communications Inc, AS12271 Charter Communications Inc, AS16591 Google Fiber Inc., AS6128 Cablevision Systems Corp., AS7922 Comcast Cable Communications, LLC
- **Compromised tokens:** 4 — `ATUSER-ID-jacintobuyer`, `ATUSER-ID-mantecoluser`, `ATUSER-ID-marcianobuyer`, `ATUSER-ID-mateuser`

#### ⚙️ Behavioural Signature

- **Request rate:** ~1 req/min per IP (12,392 requests per IP)
- **Automation ratio:** 100% of requests used automation UAs (crawler4j, Scrapy, wget, PostmanRuntime)
- **Temporal pattern:** 24/7 continuous, 92 active day(s), ~12,392 req/IP across 5 IP(s)
- **Active period:** 2025-10-01 00:00:00 → 2025-12-31 23:57:00 (92 active days, 24h daily span)
- **Subnet coordination:** No — geographically dispersed IPs

#### 💥 Operational Impact

- **Invoices accessed:** **10,181** distinct invoice IDs [E2]
- **Requests issued:** 61,961 total (50% of cluster total)
- ⚠ **Persistence:** Long-duration campaign (>30 days) — indicates sustained operation
- ⚠ **Automation:** Highly automated — tools not browsers
- 🚨 **Critical impact:** >5,000 invoices exposed
- ⚠ **Credential compromise:** 4 tokens used exclusively by this cluster

### 4.B — subnet-coordinated credential abuse (test/service tokens)

#### 🎯 Attack Identity

- **IP addresses (5):** 181.88.192.115, 181.88.192.16, 181.88.192.48, 181.88.192.59, 181.88.192.87 [E2]
- **Geographic distribution:** AR (1 countries)
- **Cities:** Buenos Aires
- **ASN / ISP:** AS7303 Telecom Argentina S.A.
- **Compromised tokens:** 28 — `ATUSER-ID-ambrosebuyer`, `ATUSER-ID-amiasbuyer`, `ATUSER-ID-angelbuyer`, `ATUSER-ID-azielbuyer`, `ATUSER-ID-bagsuser` _(+23 more)_
- **Test/debug tokens:** 3 — `TEST-ID-developuser`, `TEST-ID-websectest`, `TEST-ID-websecuser`

#### ⚙️ Behavioural Signature

- **Request rate:** ~1 req/min per IP (2,939 requests per IP)
- **Automation ratio:** 35% of requests used automation UAs (crawler4j, Scrapy, wget, PostmanRuntime)
- **Temporal pattern:** 24/7 continuous, 61 active day(s), ~2,939 req/IP across 5 IP(s)
- **Active period:** 2025-11-01 00:00:00 → 2025-12-31 23:42:00 (61 active days, 24h daily span)
- **Subnet coordination:** Yes — all IPs in same /24

#### 💥 Operational Impact

- **Invoices accessed:** **2,687** distinct invoice IDs [E2]
- **Requests issued:** 14,698 total (50% of cluster total)
- ⚠ **Persistence:** Long-duration campaign (>30 days) — indicates sustained operation
- ⚠ **Credential compromise:** 28 tokens used exclusively by this cluster


## 5. Blast Radius Assessment

Of the **10,233 invoice IDs** in the dataset, the attacker clusters successfully accessed **10,199 (99.7%)**. Only **34 invoices (0.3%)** were NOT accessed by any attacker IP — meaning virtually the entire invoice space has been exfiltrated.


| Cluster | Invoices Accessed | % of Invoice Space |
|---|---|---|
| A — distributed automated scraping (dispersed IPs, compromised tokens) | **10,181** | 99.5% |
| B — subnet-coordinated credential abuse (test/service tokens) | **2,687** | 26.3% |
| **Combined (union)** | **10,199** | **99.7%** |
| Not accessed | 34 | 0.3% |

_Source: `detect.blast_radius` [E2]_


## 6. Severity Classification

The following criteria are applied deterministically using the playbook's severity matrix:


| Criterion | Measured Value | Tier | Threshold Reference |
|---|---|---|---|
| Distinct invoices exposed | **10,199** | **Critical** | >5,000 = Critical |
| Compromised tokens | **32** | **Critical** | 2–5 = High |
| Attack duration | **92 days** | **Critical** | >30 days = Critical |
| Geographic spread | 2 country(ies) | **Medium** | 2–3 = Medium |
| Automation level | 67% tool UAs | **High** | >80% = High |
| **Overall** | | **🛑 CRITICAL** 🛑 | Highest tier across all criteria |

## 7. AI Investigation (Solver–Critic)

_Auto-generated by the FARO Solver–Critic agent (7 findings, 2 iterations)._

**Investigation conclusion:** Yes — the IDOR vulnerability was actively exploited. Two distinct attacker clusters (A and B, 10 IPs total) accessed 10,199 of the 10,233 known invoice IDs (99.7% of the invoice space) via the /invoices/search endpoint between 2025-10-01 and 2025-12-31, using both dispersed automated scraping with compromised production tokens (Cluster A) and subnet-coordinated abuse of test/service tokens (Cluster B).

### 7.1 Investigative Methodology

Investigation proceeded top-down through the aggregated evidence packs: (1) case_summary.json was used to establish dataset scope (4,478,619 rows, 5,726 source IPs, 35 tokens, 10,233 unique invoices, 92-day span) and the pre-computed blast-radius/cluster labels; (2) ip_profiles.json (top_ips) was inspected to extract behavioural features per IP — tool_ratio, max_req_per_minute, active_days, hour_span, distinct_tokens, uses_compromised_token/uses_test_token flags, and third-party enrichment (ipinfo, AbuseIPDB, GreyNoise, VirusTotal, AlienVault); (3) the timeline artefact was used to bound the attack window and confirm the two clusters' first/last-seen timestamps against the dataset's overall start/end. The synthetic noise baseline (~98% of the 4.48M rows, from the remaining 5,716 IPs not surfaced in the cluster packs) was implicitly excluded because detect.label_clusters had already partitioned traffic into two anomalous groups (A: 5 IPs / 61,961 requests; B: 5 IPs / 14,698 requests) — a combined 76,659 requests, or under 2% of total volume, yet responsible for 99.7% of the invoice-space exposure. The differentiating signals were tool_ratio=1.0 with rpm capped at 4 and 24/7, 92-day persistence (Cluster A) versus same-/24-subnet clustering with test-token usage and 61-day, tool_ratio≈0.34 mixed traffic (Cluster B) — both patterns statistically inconsistent with normal customer browsing.

### 7.2 Forensic Analysis & Interpretation

Across the full 92-day logging window (2025-10-01 to 2025-12-31, dataset span_days=92), two independent but temporally overlapping attacker clusters exploited the billing endpoint's lack of object-level authorization, jointly touching 10,199 of 10,233 total unique invoices (99.7% of the invoice space), per detect.blast_radius. Cluster A began on the very first day of the log window and Cluster B joined a month later, and both clusters were still active in the final minutes of the dataset (2025-12-31 23:42–23:57), indicating the exploitation was continuous and unresolved as of the log cutoff rather than a contained, one-off event.

Cluster A ('distributed automated scraping') comprised 5 IPs — 73.130.229.200, 216.21.168.27, 74.88.210.56, 204.210.158.207, 24.163.83.34 — geolocated across five different US cities (Jersey Shore, Kansas City, New York City, Middletown, Knightdale) on five different residential/consumer ISPs (Comcast AS7922, Google Fiber AS16591, Cablevision AS6128, Charter AS12271, Charter AS11426), each in a distinct /24 subnet (signals show peers=1, i.e., no subnet co-location), per evidence/enrichment/{ip}.json. Each IP exhibited tool_ratio=1.0 (100% automation-framework traffic), a capped max_req_per_minute of 4, active_days=92 and hour_span=24 — full-period, 24/7, deliberately throttled ('low-and-slow') enumeration. Each IP used exactly 4 distinct authtokens flagged uses_compromised_token=true, and individually accessed 6,082–6,207 successful invoices (success_invoices field), contributing a cluster total of 10,181 distinct invoices to the blast radius. Reputation enrichment showed AbuseIPDB scores of 0 and GreyNoise classification 'not_observed' for all five IPs, meaning none were previously known bad actors — but VirusTotal flagged low-level malicious hits (1, 9, 1, 1, 5) and AlienVault flagged 216.21.168.27 (2 pulses). This combination — clean reputational history plus confirmed compromised-token usage exclusive to these IPs — is the signature of leaked production credentials (H3) driving a coordinated distributed-scraping campaign (H1), not opportunistic noise.

Cluster B ('subnet-coordinated credential abuse') comprised 5 IPs — 181.88.192.48, .87, .16, .59, .115 — all in the same /24 subnet (181.88.192.0/24), all geolocated to Buenos Aires, Argentina on the same ISP (Telecom Argentina S.A., AS7303), per ipinfo enrichment. Their signals show peers=5, confirming genuine subnet co-location and coordination. Behaviourally these IPs differed sharply from Cluster A: tool_ratio ranged 0.334–0.351 (a mix of automation and browser-like traffic), max_req_per_minute was lower (2–3), active_days=61 (started 2025-11-01, one month after Cluster A per the timeline, and ran through 2025-12-31), and each IP carried uses_test_token=true with a much higher distinct_tokens count of 31 per IP — consistent with sampling across nearly the entire 35-token universe (total_unique_tokens=35, case_summary.json). Each IP contributed 1,416–1,473 successful invoices, and the cluster's combined contribution to blast radius was 2,687 distinct invoices (case_summary.json). This matches the test-credential-abuse hypothesis (H2): QA/service credentials that escaped containment and were used from a coordinated subnet to enumerate a large but bounded subset of the invoice space.

Overall, the incident represents a confirmed, large-scale BOLA/IDOR exploitation with two concurrent attack vectors: Cluster A's stealthy, fully-automated, long-duration scraping using compromised production tokens achieved near-total invoice space coverage (10,181/10,233 invoices, 99.5% alone), while Cluster B's subnet-coordinated test-token abuse added a further 2,687 invoices. Combined, 10,199 distinct invoice IDs (99.7% of the 10,233-invoice space) were exposed across 10 attacker IPs spanning two countries (US and AR) over the entire 92-day log window. Given that invoice records typically carry billing PII (name, address, tax ID, payment method — per the LGPD-relevant categories in the playbook), and that the access logs alone cannot confirm response-body content, this must be treated as a probable large-scale PII exposure event with LGPD Art. 48 notification implications pending confirmation from the application/data team.

### 7.3 Ranked Hypotheses

| # | Hypothesis | Confidence | Evidence for | Evidence against |
|---|---|---|---|---|
| H1 | Distributed scraping | 0.9 | Cluster A's 5 IPs each show tool_ratio=1.0, max_req_per_minute=4 (throttled), active_days=92, hour_span=24 (full 24/7 coverage for the entire log window), and each is geographically dispersed with no  | Raw User-Agent strings were not included in the evidence pack, so the specific automation framework (crawler4j/Scrapy/wget) cannot be confir |
| H2 | Token leakage | 0.85 | All 5 Cluster A IPs are flagged uses_compromised_token=true with exactly 4 distinct authtokens each, appearing only in attacker traffic per detect.label_clusters/ip_features; clean AbuseIPDB (score 0) | The evidence pack does not enumerate the actual compromised token strings or confirm their total unique count across the cluster (only per-I |
| H3 | Test-credential abuse | 0.8 | Cluster B's 5 IPs share the same /24 subnet (181.88.192.0/24, peers=5), all flagged uses_test_token=true, with a much higher distinct_tokens count (31 per IP) suggesting broad sampling of the ATUSER/T | Cluster B's hour_span=24 (not business-hours-skewed) and 61-day duration weaken the 'QA activity escaping containment briefly' narrative — t |
| H4 | Insider / authorised misuse | 0.1 | None of the observed IPs originate from a known corporate/office IP range in the enrichment data provided. | Both clusters run 24/7 (hour_span=24) rather than business-hours-only, and originate from residential ISPs (Comcast, Charter, Google Fiber,  |
| H5 | No exploitation | 0.02 | None found. | Blast radius of 10,199/10,233 invoices (99.7%) and confirmed compromised/test token usage directly contradict a 'no exploitation' finding (d |

### 7.4 Findings Register

| # | Finding | Source |
|---|---|
| 1 | Total dataset volume analysed | `case_summary.json (dataset)` [E1] |
| 2 | Combined blast radius across both attacker clusters | `detect.blast_radius` [E2] |
| 3 | Cluster A blast radius contribution | `detect.blast_radius / case_summary.json` [E2] |
| 4 | Cluster B blast radius contribution | `detect.blast_radius / case_summary.json` [E2] |
| 5 | Cluster A composition and volume | `detect.label_clusters` [E2] |
| 6 | Cluster B composition and volume | `detect.label_clusters` [E2] |
| 7 | Cluster | ``  |


## 8. Conclusions

The forensic investigation confirms **unauthorised access** to the billing endpoint via an IDOR vulnerability. Two distinct attacker clusters successfully enumerated virtually the entire invoice space.

**Incident severity: CRITICAL** — 10,199 invoices exposed over 92 days.


**AI assessment:** Yes — the IDOR vulnerability was actively exploited. Two distinct attacker clusters (A and B, 10 IPs total) accessed 10,199 of the 10,233 known invoice IDs (99.7% of the invoice space) via the /invoices/search endpoint between 2025-10-01 and 2025-12-31, using both dispersed automated scraping with compromised production tokens (Cluster A) and subnet-coordinated abuse of test/service tokens (Cluster B).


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
