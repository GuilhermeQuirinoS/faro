# Account Takeover (ATO)

> **Objective:** Determine whether accounts were taken over; identify compromised
> accounts and the source IPs/sessions involved; establish the timeline and scope of
> unauthorised access; and assess impact — addressing every mandatory question below.

> **This is a checklist, not a script.**  The agent is free to decide HOW to
> investigate — which tools to call, in what order, and how to synthesise the
> answer.

---

## 1. Mandatory Questions

1. Were there **login attempts from unusual IPs or geolocations** for one or
   more user accounts?
2. Was there **credential stuffing** (high rate of failed logins followed by
   a success)?
3. Were there **session anomalies** (same session used from geographically
   distant IPs within a short time window)?
4. Did the attacker **change account details** (password, email, shipping
   address, payment method) after takeover?
5. What is the **scope** — how many accounts were compromised?

---

## 2. Evidence to Collect

### 2.1 Authentication logs

- Login success/failure per account per IP per timestamp.
- Geolocation and ASN of source IPs for login events.
- User-Agent strings associated with login attempts.

### 2.2 Session analysis

- Session duration and IP stability.
- Concurrent sessions from different IPs for the same account.

### 2.3 Post-login activity

- Account detail changes (password reset, email change, address update).
- Purchases or financial transactions initiated after takeover.
- API calls made with the compromised session token.

---

## 3. Default Hypotheses

| # | Hypothesis | Expected signature |
|---|---|---|
| H1 | **Credential stuffing** | High volume of failed logins across many accounts, low success rate, bot-like UAs. |
| H2 | **Targeted phishing** | Low-volume, high-success-rate logins to specific high-value accounts. |
| H3 | **Session hijacking** | No associated login event — the attacker obtained a valid session token via XSS, MITM, or malware. |

---

## 4. Severity Criteria

| Criterion | Low | Medium | High | Critical |
|---|---|---|---|---|
| Accounts compromised | 1 | 2–10 | 11–100 | > 100 |
| Financial impact | $0 | < $1,000 | $1,000–$10,000 | > $10,000 |
| PII exposed | None | Name/email | Address/phone | Tax ID / payment data |

---

## 5. Deliverables

1. List of compromised accounts with timeline.
2. Root cause assessment (credential stuffing, phishing, session hijack, or
   unknown).
3. Recommended remediation (forced password reset, session invalidation, MFA
   enforcement).
4. Evidence map and gaps statement.

---

## 6. References (methodology grounding)

Grounded in published DFIR / application-security standards (full mapping in `docs/methodology.md`):

- **MITRE ATT&CK** — T1078 Valid Accounts <https://attack.mitre.org/techniques/T1078/> · T1110 Brute Force <https://attack.mitre.org/techniques/T1110/> · T1110.004 Credential Stuffing <https://attack.mitre.org/techniques/T1110/004/>
- **OWASP Automated Threats (OAT)** — OAT-008 Credential Stuffing · OAT-007 Credential Cracking — <https://owasp.org/www-project-automated-threats-to-web-applications/>
- **OWASP Top 10 (2021) — A07:2021 Identification and Authentication Failures** — <https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/>
- **NIST SP 800-63B** (authentication / session management) <https://pages.nist.gov/800-63-3/sp800-63b.html> · **NIST SP 800-61 Rev.2** <https://csrc.nist.gov/pubs/sp/800/61/r2/final>
