# IDOR Attack Flow

```mermaid
sequenceDiagram
    participant A as Attacker (10 IPs)
    participant E as /invoices/search
    participant B as Billing Backend
    participant D as Invoice Database

    Note over A,D: Oct-Dec 2025 — 92 days

    loop Cluster A — Low & Slow (24/7, max 4 req/min)
        A->>E: GET /invoices/search?invoice_id=1001&site_id=SiteBR&authtoken=<b>compromised</b>
        E->>B: Forward request (no ownership check)
        B->>D: SELECT invoice WHERE id=1001
        D-->>B: Invoice data (name, address, tax ID, purchases)
        B-->>E: HTTP 200 + full PII
        E-->>A: Invoice PII exfiltrated
        Note right of A: 5 IPs, crawler4j/Scrapy/wget<br/>92 days, 10,181 invoices
    end

    loop Cluster B — Test Cred Abuse (Business hours, max 3 req/min)
        A->>E: GET /invoices/search?invoice_id=2001&site_id=SiteAR&authtoken=<b>TEST-ID-*</b>
        E->>B: Forward request (no ownership check)
        B->>D: SELECT invoice WHERE id=2001
        D-->>B: Invoice data
        B-->>E: HTTP 200
        E-->>A: Invoice PII exfiltrated
        Note right of A: 5 IPs in 181.88.192.0/24<br/>PostmanRuntime + browsers<br/>61 days, 2,687 invoices
    end

    Note over A,D: Combined: 10,199 of 10,233 invoices exposed (~99.7%)
```
