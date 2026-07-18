# Web Scraping

> **Objective:** Determine whether the endpoint was scraped/enumerated at scale;
> identify and profile the scraping infrastructure (IPs, tools, rate, coordination);
> quantify what was harvested; and assess impact — addressing every mandatory question below.

> **This is a checklist, not a script.**  The agent is free to decide HOW to
> investigate — which tools to call, in what order, and how to synthesise the
> answer.

---

## 1. Mandatory Questions

1. Which **endpoints** were scraped and at what **volume**?
2. Did the scraper target a **specific resource type** (product listings,
   prices, user profiles, invoices)?
3. Was the scraping **distributed** across multiple IPs or **single-origin**?
4. Did the scraper use **authenticated** or **unauthenticated** requests?
5. If authenticated, which **tokens or accounts** were used?
6. What was the **data exfiltration rate** (requests per minute, total data
   volume)?

---

## 2. Evidence to Collect

### 2.1 Request fingerprinting

- User-Agent strings — known scraper frameworks (Scrapy, BeautifulSoup,
  Selenium, headless Chrome, curl, wget).
- Request headers — missing or spoofed `Accept`, `Accept-Language`,
  `Accept-Encoding`.
- `robots.txt` compliance — did the scraper request `/robots.txt`?

### 2.2 Temporal and rate analysis

- Request rate per IP per minute.
- Active hours — 24/7 vs. business hours.
- Burst patterns — sustained low-and-slow vs. periodic bursts.

### 2.3 Target analysis

- Which URL patterns were accessed?
- Did the scraper follow pagination (`?page=N`, `?offset=N`)?
- Were there sequential ID enumeration patterns (`/product/1`, `/product/2`,
  …)?

### 2.4 Attribution

- Geo-location and ASN of source IPs.
- Whether IPs belong to known scraping services, proxy networks, or cloud
  providers.

---

## 3. Default Hypotheses

| # | Hypothesis | Expected signature |
|---|---|---|
| H1 | **Competitor price scraping** | Targeting product/price endpoints, high volume, distributed IPs, unauthenticated. |
| H2 | **Data harvesting for resale** | Targeting user profiles or invoice data, authenticated, low-and-slow evasion, diverse tokens. |
| H3 | **Search-engine indexing** | Respectful `robots.txt` access, known crawler UAs (Googlebot, Bingbot), moderate rate, no authentication. |
| H4 | **Academic / research crawl** | Broad crawling pattern, custom UA with contact info, moderate rate. |

---

## 4. Severity Criteria

| Criterion | Low | Medium | High | Critical |
|---|---|---|---|---|
| Data volume scraped | < 100 pages | 100–1,000 | 1,000–10,000 | > 10,000 |
| Authentication bypass | None | Weak token | Valid token abuse | Privilege escalation |
| PII exposure | None | Public data | Non-public non-PII | PII / financial data |
| Duration | < 1 hour | < 1 day | < 1 week | > 1 week |

---

## 5. Deliverables

1. Scraper profile (tool, rate, targeting pattern, attribution).
2. Data exposure assessment — what was taken and whether PII was involved.
3. Recommended countermeasures (rate limiting, CAPTCHA, IP block/allow-list,
   token rotation).
4. Evidence map and gaps statement.

---

## 6. References (methodology grounding)

Grounded in published DFIR / application-security standards (full mapping in `docs/methodology.md`):

- **OWASP Automated Threats (OAT)** — OAT-011 Scraping · OAT-012 Cashing-out · OAT-021 Denial of Inventory — <https://owasp.org/www-project-automated-threats-to-web-applications/>
- **MITRE ATT&CK** — T1119 Automated Collection <https://attack.mitre.org/techniques/T1119/> · T1595 Active Scanning <https://attack.mitre.org/techniques/T1595/> · T1213 Data from Information Repositories <https://attack.mitre.org/techniques/T1213/>
- **NIST SP 800-86** (forensic process) <https://csrc.nist.gov/pubs/sp/800/86/final> · **NIST SP 800-61 Rev.2** <https://csrc.nist.gov/pubs/sp/800/61/r2/final>
