# Forensic Methodology & References

This page grounds FARO's analysis in **authoritative DFIR / CSIRT / application-security frameworks**. It
exists because the tool's credibility depends on it: the LLM agent reasons **only** over the deterministic
evidence (ADR-000), so if the deterministic layer computed the *wrong* or *insufficient* evidence, the whole
AI analysis would be invalid. Every deterministic choice below is therefore tied to a published standard.

> Reference URLs were current at the time of writing (2026-07). Standards evolve — verify against the
> issuing body for the authoritative version.

## 1. The forensic process (and where FARO sits)

FARO follows the four-phase digital-forensics process of **NIST SP 800-86** — *Collection → Examination →
Analysis → Reporting* — operating inside the **NIST SP 800-61** incident-handling lifecycle and the SANS
**PICERL** model (Preparation, Identification, Containment, Eradication, Recovery, Lessons learned).

| FARO stage | Module | NIST SP 800-86 phase |
|---|---|---|
| Integrity + chain of custody | `forensics.integrity`, `evidence/chain_of_custody.md` | Collection (preserve) |
| Ingest, parse, clean | `forensics.ingest` + `parse` | Examination |
| Metrics, unsupervised detection, enrichment, evidence packs | `forensics.metrics/detect/enrich/pack` | Analysis |
| Reports (technical + executive) | `faro.reporting` | Reporting |

## 2. Admissibility — why "deterministic only" (ADR-000)

The **Daubert** standard (US Federal Rules of Evidence, Rule 702) asks whether a technique is *testable*,
has a *known error rate*, and is *reproducible*. FARO is built to answer "yes" on every count: each figure
in a report is produced by deterministic, versioned code over a hashed input, so it can be re-derived and
audited. The LLM never generates a number — it only interprets numbers the code produced. Evidence
integrity follows **ISO/IEC 27037** (identification, collection, acquisition, preservation) via the SHA-256
manifest and custody record; interpretation follows **ISO/IEC 27042**. This is the direct application of
**Locard's exchange principle** to web logs: the attacker's automated access left measurable traces.

## 3. What the LLM receives — and why each piece is necessary

The agent's context is assembled by the triage node (`agent/graph.py`): the **case summary**, the **top
IPs**, the **timeline**, plus the **playbook**; the Solver then pulls **clusters**, **IP profiles**,
**tokens** and **enrichment** on demand via read-only tools. For the IDOR case, each field is justified
below against the framework that says it matters.

| Deterministic evidence sent to the LLM | Why the LLM needs it (forensic rationale) | Framework / reference | Link |
|---|---|---|---|
| **Integrity manifest** (SHA-256, custody) | Establishes the evidence is unaltered — precondition for any admissible conclusion | ISO/IEC 27037; NIST SP 800-86; Daubert (FRE 702); Locard | [27037](https://www.iso.org/standard/44381.html) · [800-86](https://csrc.nist.gov/pubs/sp/800/86/final) · [FRE 702](https://www.law.cornell.edu/rules/fre/rule_702) · [Locard](https://en.wikipedia.org/wiki/Locard%27s_exchange_principle) |
| **Blast radius** — distinct `invoice_id` accessed with HTTP 2xx/304 | IDOR *is* unauthorized object access; the impact metric is *how many objects* were reached. This is the core damage figure for Legal | OWASP API1:2023 BOLA; OWASP Top 10 A01:2021 Broken Access Control | [BOLA](https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/) · [A01:2021](https://owasp.org/Top10/A01_2021-Broken_Access_Control/) |
| **HTTP status distribution** (2xx/304 vs 4xx) per IP | Separates *successful exploitation* (impact) from *failed attempts* (intent) — required to scope the incident | NIST SP 800-61 (incident scoping) | [800-61r2](https://csrc.nist.gov/pubs/sp/800/61/r2/final) |
| **authtoken** analysis (compromised vs test vs normal) | Identifies the abused identity/credential — attribution and the revocation list | MITRE ATT&CK T1078 Valid Accounts | [T1078](https://attack.mitre.org/techniques/T1078/) |
| **Automation detection** (tool-UA heuristic, request cadence) | Distinguishes scripted abuse from human traffic — "know normal, find evil" | MITRE ATT&CK T1119 Automated Collection, T1595 Active Scanning; SANS Hunt Evil | [T1119](https://attack.mitre.org/techniques/T1119/) · [T1595](https://attack.mitre.org/techniques/T1595/) · [SANS](https://www.sans.org/posters/hunt-evil/) |
| **Cluster grouping** (shared /24, shared token) | Groups IPs into a coordinated campaign/actor — turns raw IPs into an adversary picture | MITRE ATT&CK (adversary/campaign correlation) | [ATT&CK](https://attack.mitre.org/) |
| **Temporal window** (first/last seen, active days, hour span) | Establishes whether the attack is ongoing or contained, and its duration for severity | NIST SP 800-61 (containment/timeline) | [800-61r2](https://csrc.nist.gov/pubs/sp/800/61/r2/final) |
| **Geo/ASN + reputation enrichment** (ipinfo, AbuseIPDB, GreyNoise, VirusTotal, AlienVault OTX, Shodan) | Network attribution and threat context for each suspect IP | FIRST CSIRT Services Framework (intelligence); MITRE ATT&CK T1595 | [FIRST](https://www.first.org/standards/frameworks/csirts/) · [T1595](https://attack.mitre.org/techniques/T1595/) |
| **Exploitation vector context** (public-facing endpoint) | Frames the initial-access technique for the report | MITRE ATT&CK T1190 Exploit Public-Facing Application; OWASP WSTG-ATHZ-04 | [T1190](https://attack.mitre.org/techniques/T1190/) · [WSTG IDOR](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/05-Authorization_Testing/04-Testing_for_Insecure_Direct_Object_References) |
| **PII/regulatory impact** (data subjects exposed) | Converts technical blast radius into legal exposure | LGPD (Lei 13.709/2018), Art. 48 breach notification | [LGPD](http://www.planalto.gov.br/ccivil_03/_ato2015-2018/2018/lei/l13709.htm) |

## 4. Does the evidence change per attack type?

**Honest answer: the evidence packs and tools are currently fixed and IDOR-oriented; only the *playbook*
adapts.** The playbook (`agent/playbooks/*.md`) is a coverage checklist — grounded in the frameworks below
— that steers the LLM's *interpretation*; the *aggregates* the deterministic layer computes do not yet
change per attack type.

This is a deliberate, documented limitation. A genuinely different attack type needs different aggregates
that the current packs do not compute:

| Attack type | Playbook grounding | Deterministic aggregates that would be needed (future work) |
|---|---|---|
| **IDOR / BOLA** | OWASP API1:2023, WSTG-ATHZ-04; MITRE T1190 | invoice_id blast radius, token analysis *(implemented)* |
| **Account takeover** | MITRE T1078/T1110; OWASP OAT-008 Credential Stuffing | login success/failure per account, session/geo-velocity anomalies, post-login changes |
| **Scraping** | OWASP OAT-011 Scraping; MITRE T1119 | endpoint coverage, pagination/sequential-ID enumeration, robots.txt compliance, rate/entropy |

The path forward is **per-attack-type evidence packs**: each playbook would declare the aggregates its
investigation requires, and `faro.pipeline` would compute them. Until then, FARO is validated for the IDOR
case and the framework generalizes structurally, not yet in the aggregate content.

## 5. Playbooks as forensic runbooks

Treating an investigation as a **runbook of mandatory questions** (not a rigid script) is the DFIR/CSIRT
standard: **NIST SP 800-61** defines incident-handling procedures, and the **FIRST CSIRT Services
Framework** codifies analysis playbooks. FARO's playbooks encode the *coverage* required for admissibility
(every mandatory question must be answered or explicitly flagged as unanswerable) while leaving the *how* to
the agent (ReAct). Each playbook now carries a **References** section tying its questions to OWASP / MITRE /
NIST.

## 6. Limitations (stated for defensibility)

- **Web access logs lack response bodies** — FARO can prove *which* invoices were accessed, not the *PII
  content* inside them; the playbooks flag this and name the data sources to request (app/DB logs).
- **Detection keys on the User-Agent heuristic** — it now generalizes to unknown tooling (regex), but an
  attacker with a fully custom/spoofed UA on this dataset's adversarial noise floor is a known blind spot
  (see {doc}`agent`).
- **Evidence packs are IDOR-oriented** — see §4.

## References

- **NIST SP 800-86** — Guide to Integrating Forensic Techniques into Incident Response — <https://csrc.nist.gov/pubs/sp/800/86/final>
- **NIST SP 800-61 Rev. 2** — Computer Security Incident Handling Guide — <https://csrc.nist.gov/pubs/sp/800/61/r2/final>
- **ISO/IEC 27037:2012** — Identification, collection, acquisition and preservation of digital evidence — <https://www.iso.org/standard/44381.html>
- **ISO/IEC 27042:2015** — Analysis and interpretation of digital evidence — <https://www.iso.org/standard/44406.html>
- **MITRE ATT&CK** — <https://attack.mitre.org/> · T1190 <https://attack.mitre.org/techniques/T1190/> · T1078 <https://attack.mitre.org/techniques/T1078/> · T1119 <https://attack.mitre.org/techniques/T1119/> · T1595 <https://attack.mitre.org/techniques/T1595/> · T1110 <https://attack.mitre.org/techniques/T1110/>
- **OWASP API Security Top 10 (2023) — API1 BOLA** — <https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/>
- **OWASP Top 10 (2021) — A01 Broken Access Control** — <https://owasp.org/Top10/A01_2021-Broken_Access_Control/>
- **OWASP Web Security Testing Guide — Testing for IDOR** — <https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/05-Authorization_Testing/04-Testing_for_Insecure_Direct_Object_References>
- **OWASP Automated Threats to Web Applications (OAT)** — <https://owasp.org/www-project-automated-threats-to-web-applications/>
- **FIRST CSIRT Services Framework** — <https://www.first.org/standards/frameworks/csirts/>
- **SANS — Hunt Evil / "Know Normal, Find Evil"** — <https://www.sans.org/posters/hunt-evil/>
- **SANS — Incident Handler's Handbook (PICERL)** — <https://www.sans.org/white-papers/33901/>
- **Federal Rules of Evidence, Rule 702 (Daubert)** — <https://www.law.cornell.edu/rules/fre/rule_702>
- **Locard's exchange principle** — <https://en.wikipedia.org/wiki/Locard%27s_exchange_principle>
- **LGPD — Lei nº 13.709/2018** — <http://www.planalto.gov.br/ccivil_03/_ato2015-2018/2018/lei/l13709.htm>
