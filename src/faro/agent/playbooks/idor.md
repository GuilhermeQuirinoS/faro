# IDOR — Insecure Direct Object Reference (Billing Endpoint)

> **Objective:** Determine whether the IDOR vulnerability on the billing endpoint was
> exploited; quantify the blast radius (distinct invoices accessed and % of the invoice
> space); identify, group and profile the attacker clusters; map compromised/test tokens;
> and assess severity and PII impact — addressing every mandatory question below.

> **This is a checklist, not a script.**  The agent is free to decide HOW to
> investigate — which tools to call, in what order, and how to synthesise the
> answer.  The sections below define the forensic questions that **must** be
> answered, the evidence categories to collect, the hypotheses to test, and
> how to judge severity.

---

## 1. Mandatory Questions

These questions **must** be answered by the investigation.  If the available
evidence cannot answer a question, the agent must state that explicitly and
recommend what additional data would be needed.

1. Was there **unauthorised access** to invoice IDs via the billing endpoint?
2. What is the **blast radius** — how many distinct `invoice_id` values were
   successfully accessed (HTTP 2xx / 304)?
3. How many **unique source IPs** were involved in the unauthorised access?
4. Can the IPs be grouped into **behavioural clusters** (tool fingerprint,
   request rate, temporal pattern, token usage)?
5. Are there **compromised authentication tokens** that appear **only** in
   attacker traffic and not in normal traffic?
6. Are there **test or debug tokens** (e.g. `TEST-ID-*`) being abused?
7. What is the **temporal window** of the attack?  Is it ongoing or contained?
8. Which **sites** (SiteBR / SiteMX / SiteAR / SiteCO) were targeted?
9. Was the attack **automated** (crawler/scraper UAs) or **manual** (browser UAs)?
10. Is there evidence of **coordination** among IPs (same subnet, synchronised
    timing, shared tokens)?

---

## 2. Evidence to Collect

For each category the agent should characterise **both** the authorised
baseline and the unauthorised activity, so the two can be contrasted.

### 2.1 Access baseline (authorised vs. unauthorised)

- Volume of requests per source IP — identify outliers.
- HTTP status distribution per IP — normal users vs. enumerators.
- Temporal pattern — business hours vs. 24/7 low-and-slow.

### 2.2 Attacker clusters

- **Tool fingerprint:** which User-Agent strings are associated with known
  automation frameworks (crawler4j, Scrapy, wget, PostmanRuntime)?
- **Request rate:** maximum requests per minute — bursty vs. slow-and-steady.
- **Temporal coverage:** active days and hour span — partial vs. full 24/7.
- **Token diversity:** how many distinct `authtoken` values per IP?
- **Subnet grouping:** do multiple attacker IPs share a /24 prefix?

### 2.3 Blast radius

- Count of distinct `invoice_id` values with successful HTTP status.
- Union of invoices accessed across all attacker clusters.
- Percentage of the total invoice space that was exposed.

### 2.4 Token mapping

- Identify tokens that appear **exclusively** in attacker IPs (compromised).
- Identify tokens with `TEST-ID` prefix (test/debug credentials).
- For each compromised token, determine which IPs used it and how many
  invoices it accessed.

### 2.5 Geographic and network attribution

- Geo-location (country, city) and ASN/organisation for each suspect IP.
- Reputation data: AbuseIPDB confidence score, GreyNoise classification,
  VirusTotal malicious count, Shodan open ports.
- Are the IPs from residential ISPs, hosting providers, VPNs, or Tor exits?

---

## 3. Default Hypotheses

These are the most common explanations for IDOR exploitation in billing
endpoints.  The agent should evaluate each against the evidence and assign
a confidence level.  Additional hypotheses may be generated if the data
suggests them.

| # | Hypothesis | Expected signature |
|---|---|---|
| H1 | **Distributed scraping** | Multiple dispersed IPs, 100% crawler UAs (crawler4j / Scrapy / wget), very low request rate (≤4 req/min), 24/7 coverage over the full period, small set of compromised tokens used exclusively by these IPs.  Goal: enumerate the entire invoice space. |
| H2 | **Test-credential abuse** | IPs clustered in the same /24 subnet, mix of PostmanRuntime and rotating browser UAs, `TEST-ID-*` tokens, business-hours skew, sampling of many ATUSER tokens.  Goal: QA/testing activity that escaped containment. |
| H3 | **Token leakage** | One or more production `ATUSER-ID-*` tokens appear in traffic from unexpected IPs or geolocations.  The token may have been leaked via source-code commit, log file, or phishing. |
| H4 | **Insider / authorised misuse** | Activity originates from a corporate IP range, during business hours, with a legitimate-looking browser UA but an abnormally high invoice enumeration rate. |
| H5 | **No exploitation** | All access to the billing endpoint is consistent with normal user behaviour and authorised automation.  The IDOR vulnerability exists but was not exploited. |

---

## 4. Severity Criteria

Use these thresholds to classify the incident severity.  The agent should
state the classification and the evidence supporting it.

| Criterion | Low | Medium | High | Critical |
|---|---|---|---|---|
| Distinct invoices exposed | < 100 | 100–1,000 | 1,000–5,000 | > 5,000 |
| Compromised tokens | 0 | 1 | 2–5 | > 5 |
| Attack duration | < 1 day | 1–7 days | 1 week–1 month | > 1 month |
| Geographic spread | 1 country | 2–3 countries | Multiple continents | Targeted / covert |
| Automation level | Manual | Mixed | Fully automated | Stealth (low-and-slow evasion) |

### PII exposure estimate (if invoice content is known)

> **Note:** web access logs alone do not contain response bodies.  The agent
> must flag this gap.  If invoice schemas are available from the application
> team, estimate:
>
> - Number of unique data subjects (invoice recipients) exposed.
> - Categories of PII per invoice (name, address, tax ID, payment method,
>   purchase history).
> - Regulatory implications (LGPD Art. 48 notification duty if PII was
>   exfiltrated).

---

## 5. Deliverables

The investigation must produce:

1. A **classification** (which hypotheses are confirmed / refuted / uncertain).
2. A **blast-radius statement** suitable for Legal: "X distinct invoice IDs
   were successfully accessed by Y IPs over Z days, representing W% of the
   total invoice space."
3. A **token exposure report**: compromised tokens, test tokens, and
   recommended revocation list.
4. An **evidence map** tracing every conclusion to its source artefact
   (ADR-000 compliance).
5. A **gaps and recommendations** section: what the logs cannot tell us and
   which additional data sources to request.

---

## 6. References (methodology grounding)

Grounded in published DFIR / application-security standards (full mapping in `docs/methodology.md`):

- **OWASP API Security Top 10 (2023) — API1:2023 Broken Object Level Authorization (BOLA)** — the standard name for IDOR — <https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/>
- **OWASP Top 10 (2021) — A01:2021 Broken Access Control** — <https://owasp.org/Top10/A01_2021-Broken_Access_Control/>
- **OWASP WSTG — Testing for IDOR (WSTG-ATHZ-04)** — <https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/05-Authorization_Testing/04-Testing_for_Insecure_Direct_Object_References>
- **MITRE ATT&CK** — T1190 Exploit Public-Facing Application <https://attack.mitre.org/techniques/T1190/> · T1078 Valid Accounts <https://attack.mitre.org/techniques/T1078/> · T1119 Automated Collection <https://attack.mitre.org/techniques/T1119/>
- **NIST SP 800-86** (forensic process) <https://csrc.nist.gov/pubs/sp/800/86/final> · **NIST SP 800-61 Rev.2** (incident scoping) <https://csrc.nist.gov/pubs/sp/800/61/r2/final>
- **PII / breach duty:** LGPD Lei 13.709/2018 <http://www.planalto.gov.br/ccivil_03/_ato2015-2018/2018/lei/l13709.htm>
