"""Synthetic IDOR dataset generator — validation fixtures for FARO.

Uses the Mercado Livre exercise as a *template* (same 8-column schema, same
`/invoices/search?invoice_id&site_id&authtoken` endpoint, same `YYYY-DD-MM`
timestamp trap) and injects **distinct IDOR attack behaviours** on top of a
benign noise floor, so the whole application (deterministic engine + AI agent)
can be validated end-to-end on datasets other than the 1.18 GB original.

Every dataset is generated deterministically (fixed seed) so runs are
reproducible. Each one is small (tens of thousands of rows) — processes in
seconds — yet reproduces the signatures the detector keys on.

Datasets produced (into ``data/raw/``):

    idor_seq_enum.csv            1 attacker, sequential invoice_id walk (wget)
    idor_distributed_scraping.csv 4 dispersed IPs, shared stolen tokens (crawler4j/Scrapy/wget)
    idor_testcred_insider.csv     3 IPs in one /24, TEST-ID tokens (PostmanRuntime)
    idor_mixed_two_clusters.csv   two simultaneous campaigns → 2 clusters
    clean_baseline.csv            benign only — negative control (0 clusters)

Also writes ``data/raw/SYNTHETIC_DATASETS.md`` — the ground-truth key listing
what FARO *should* discover for each file (so you can validate the output).

Usage::

    python scripts/generate_datasets.py               # all datasets
    python scripts/generate_datasets.py --only idor_seq_enum
    python scripts/generate_datasets.py --out data/raw --rows 40000
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import random
from datetime import date, datetime, timedelta
from pathlib import Path


def _stable_seed(name: str) -> int:
    """Deterministic per-scenario seed (``hash()`` on str is per-process random)."""
    return int.from_bytes(hashlib.sha256(name.encode()).digest()[:4], "big")

# ---------------------------------------------------------------------------
# Template constants (mirror the real case so the schema/parse code is exercised)
# ---------------------------------------------------------------------------

HOST = "mercadolibre.com"
ENDPOINT = "/invoices/search"
SITES = ["MLB", "MLA", "MLM", "MLC"]  # Brasil, Argentina, México, Chile
REFERERS = ["/billing", "https://www.google.com", ""]  # "" → empty referer path

SUCCESS_CODES = ["200", "200", "200", "304", "201"]  # weighted toward 200
ERROR_CODES = ["400", "401", "406", "408"]

# Browser UAs used by BENIGN traffic (never a tool UA → never flagged).
BROWSER_UAS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Safari/605.1.15",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 Mobile/15E148",
    "Mozilla/5.0 (X11; Linux x86_64; rv:121.0) Gecko/20100101 Firefox/121.0",
]
# One mojibake UA to exercise flag_mojibake_ua (Latin-1/UTF-8 corruption).
MOJIBAKE_UA = "Mozilla/5.0 (Windows NT 10.0) AppleWebKit/537.36 ChrÊme/119.0"

# Tool UAs — MUST match faro.forensics.detect.TOOL_USER_AGENTS exactly, else the
# unsupervised detector will not derive the tokens / flag the IPs.
UA_CRAWLER4J = "crawler4j"
UA_SCRAPY = "Scrapy/2.3.0 (+https://scrapy.org)"
UA_WGET = "wget"
UA_POSTMAN = "PostmanRuntime/7.25.0"

# Benign token name pool — deliberately avoids test/dev/websec/staging/qa so
# legitimate accounts are never mistaken for test credentials.
BENIGN_NAMES = [
    "carlos", "mariana", "bruno", "leticia", "rafael", "camila", "gustavo",
    "juliana", "felipe", "patricia", "andre", "beatriz", "thiago", "renata",
    "lucas", "fernanda", "diego", "aline", "marcos", "priscila",
]

WINDOW_START = date(2025, 10, 1)
WINDOW_DAYS = 92  # 01 Oct → 31 Dec 2025 (same window as the real case)

INVOICE_UNIVERSE = 6000  # distinct invoices that exist in the "billing DB"
INVOICE_BASE = 500000


# ---------------------------------------------------------------------------
# Row helpers
# ---------------------------------------------------------------------------

def _fmt_ts(dt: datetime) -> str:
    """Format a datetime in the case's ``YYYY-DD-MM`` trap layout.

    Day goes in position 2, month in position 3 — so a naive ``%Y-%m-%d`` parse
    misreads it. FARO parses with ``%Y-%d-%mT%H:%M`` and recovers the real date.
    """
    return f"{dt.year:04d}-{dt.day:02d}-{dt.month:02d}T{dt.hour:02d}:{dt.minute:02d}"


def _row(dt: datetime, status: str, ip: str, ua: str, token: str,
         invoice: int | str, site: str, referer: str) -> dict:
    uri = f"{ENDPOINT}?invoice_id={invoice}&site_id={site}&authtoken={token}"
    return {
        "timestamp": _fmt_ts(dt),
        "http_staus": status,   # original header typo preserved
        "http_host": HOST,
        "http_uri": uri,
        "http_method": "GET",
        "http_referer": referer,
        "http_user_agent": ua,
        "source_ip": ip,
    }


def _rand_dt(rng: random.Random, hour_lo: int = 0, hour_hi: int = 23) -> datetime:
    day = WINDOW_START + timedelta(days=rng.randint(0, WINDOW_DAYS - 1))
    return datetime(day.year, day.month, day.day,
                    rng.randint(hour_lo, hour_hi), rng.randint(0, 59))


# ---------------------------------------------------------------------------
# Benign noise floor (shared by every dataset)
# ---------------------------------------------------------------------------

def _benign_noise(rng: random.Random, n_rows: int) -> list[dict]:
    """Legitimate billing traffic: many users, browser UAs, spread invoices."""
    rows: list[dict] = []
    # A pool of ordinary customer IPs (distinct /24s, never coordinated).
    benign_ips = [f"{rng.randint(11, 223)}.{rng.randint(1, 254)}.{rng.randint(1, 254)}.{rng.randint(2, 253)}"
                  for _ in range(400)]
    for _ in range(n_rows):
        ip = rng.choice(benign_ips)
        name = rng.choice(BENIGN_NAMES)
        token = f"ATUSER-ID-{name}"
        ua = MOJIBAKE_UA if rng.random() < 0.01 else rng.choice(BROWSER_UAS)
        # A legit user looks at a handful of *their own* invoices → clustered ids.
        invoice = INVOICE_BASE + rng.randint(0, INVOICE_UNIVERSE - 1)
        status = rng.choice(SUCCESS_CODES) if rng.random() < 0.95 else rng.choice(ERROR_CODES)
        referer = rng.choice(REFERERS)
        rows.append(_row(_rand_dt(rng), status, ip, ua, token, invoice, rng.choice(SITES), referer))
    return rows


# ---------------------------------------------------------------------------
# Attack injectors — each reproduces a distinct IDOR behaviour
# ---------------------------------------------------------------------------

def _attack_sequential(rng: random.Random, ip: str, token: str,
                       n_req: int, start_day: int) -> list[dict]:
    """Single actor walking invoice_id sequentially (classic IDOR brute force).

    High cadence (several req/min), one stolen token, wget. Mostly successful.
    """
    rows: list[dict] = []
    base = WINDOW_START + timedelta(days=start_day)
    dt = datetime(base.year, base.month, base.day, 2, 0)
    invoice = INVOICE_BASE
    for i in range(n_req):
        # ~4 requests per minute → advance a minute every 4 reqs.
        if i and i % 4 == 0:
            dt += timedelta(minutes=1)
        invoice += 1
        exists = invoice < INVOICE_BASE + INVOICE_UNIVERSE
        status = rng.choice(SUCCESS_CODES) if exists else rng.choice(ERROR_CODES)
        rows.append(_row(dt, status, ip, UA_WGET, token, invoice, rng.choice(SITES),
                         "" if rng.random() < 0.7 else "/billing"))
    return rows


def _attack_distributed(rng: random.Random, ips: list[str], tokens: list[str],
                        n_per_ip: int) -> list[dict]:
    """Distributed low-and-slow scraping — dispersed IPs SHARING stolen tokens.

    The shared tokens are what connect the dispersed IPs into ONE cluster
    (connected-components on shared suspicious token). crawler4j/Scrapy/wget.
    """
    tool_uas = [UA_CRAWLER4J, UA_SCRAPY, UA_WGET]
    rows: list[dict] = []
    for ip in ips:
        for _ in range(n_per_ip):
            token = rng.choice(tokens)
            ua = rng.choice(tool_uas)
            invoice = INVOICE_BASE + rng.randint(0, INVOICE_UNIVERSE - 1)
            status = rng.choice(SUCCESS_CODES) if rng.random() < 0.92 else rng.choice(ERROR_CODES)
            # low-and-slow: any hour, any day, ≤1 req/min per IP (distinct minutes)
            rows.append(_row(_rand_dt(rng), status, ip, ua, token, invoice,
                             rng.choice(SITES), rng.choice(REFERERS)))
    return rows


def _attack_testcred(rng: random.Random, ips: list[str], tokens: list[str],
                     n_per_ip: int) -> list[dict]:
    """Test-credential abuse — IPs in ONE /24, TEST-ID tokens, business hours.

    PostmanRuntime dominant (tool UA) with some browser rotation. The shared
    /24 connects the IPs into one cluster; the TEST-ID tokens flag it as
    credential abuse.
    """
    rows: list[dict] = []
    for ip in ips:
        for _ in range(n_per_ip):
            token = rng.choice(tokens)
            ua = UA_POSTMAN if rng.random() < 0.65 else rng.choice(BROWSER_UAS)
            invoice = INVOICE_BASE + rng.randint(0, INVOICE_UNIVERSE - 1)
            status = rng.choice(SUCCESS_CODES) if rng.random() < 0.9 else rng.choice(ERROR_CODES)
            # business-hours skew (08–18h)
            rows.append(_row(_rand_dt(rng, 8, 18), status, ip, ua, token, invoice,
                             rng.choice(SITES), rng.choice(REFERERS)))
    return rows


# ---------------------------------------------------------------------------
# Scenario assembly
# ---------------------------------------------------------------------------

def _write_csv(rows: list[dict], path: Path) -> None:
    fields = ["timestamp", "http_staus", "http_host", "http_uri",
              "http_method", "http_referer", "http_user_agent", "source_ip"]
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=fields)
        w.writeheader()
        w.writerows(rows)


def build(name: str, noise_rows: int) -> tuple[list[dict], str]:
    """Build one scenario; return (rows, ground_truth_markdown)."""
    # Fixed per-scenario seed → reproducible datasets with distinct content hashes.
    rng = random.Random(_stable_seed(name))
    rows = _benign_noise(rng, noise_rows)

    if name == "idor_seq_enum":
        atk = _attack_sequential(rng, "45.146.164.110", "ATUSER-ID-enumbot",
                                 n_req=4200, start_day=20)
        rows += atk
        gt = ("**1 cluster, 1 IP** (`45.146.164.110`). Sequential invoice_id walk via "
              "`wget`, token `ATUSER-ID-enumbot` (derived compromised). High cadence "
              "(~4 req/min). Blast radius ≈ distinct successful invoices in the walk.")

    elif name == "idor_distributed_scraping":
        ips = ["73.201.44.9", "216.58.12.201", "88.99.140.6", "24.114.60.77"]
        toks = ["ATUSER-ID-ghostbuyer", "ATUSER-ID-siphonuser", "ATUSER-ID-driftuser"]
        rows += _attack_distributed(rng, ips, toks, n_per_ip=2600)
        gt = ("**1 cluster, 4 dispersed IPs** connected by 3 SHARED stolen tokens "
              f"({', '.join('`'+t+'`' for t in toks)}). crawler4j/Scrapy/wget, "
              "24/7 low-and-slow. Profile: distributed automated scraping.")

    elif name == "idor_testcred_insider":
        ips = ["200.55.140.10", "200.55.140.11", "200.55.140.12"]
        toks = ["TEST-ID-devuser", "TEST-ID-websectest", "TEST-ID-qarunner"]
        rows += _attack_testcred(rng, ips, toks, n_per_ip=2800)
        gt = ("**1 cluster, 3 IPs in one /24** (`200.55.140.0/24`). PostmanRuntime + "
              "browser rotation, TEST-ID tokens, business-hours skew. Profile: "
              "subnet-coordinated credential abuse.")

    elif name == "idor_mixed_two_clusters":
        ips_a = ["101.44.9.7", "203.190.55.12", "77.88.21.90"]
        toks_a = ["ATUSER-ID-vortexuser", "ATUSER-ID-relayuser"]
        ips_b = ["190.19.72.20", "190.19.72.21", "190.19.72.22"]
        toks_b = ["TEST-ID-devrunner", "TEST-ID-websecscan"]
        rows += _attack_distributed(rng, ips_a, toks_a, n_per_ip=2200)  # higher volume → Cluster A
        rows += _attack_testcred(rng, ips_b, toks_b, n_per_ip=1400)     # → Cluster B
        gt = ("**2 clusters discovered simultaneously.** Cluster A = distributed scraping "
              f"(3 IPs {', '.join('`'+i+'`' for i in ips_a)}, shared tokens). Cluster B = "
              f"test-cred abuse (/24 `190.19.72.0/24`). Validates multi-cluster discovery "
              "+ blast-radius union, like the real case in miniature.")

    elif name == "clean_baseline":
        gt = ("**0 clusters — negative control.** Only benign browser traffic, no tool "
              "UAs, no test/compromised tokens. The detector should flag nothing and the "
              "agent should conclude there is no evidence of IDOR exploitation.")

    else:
        raise SystemExit(f"unknown scenario: {name}")

    rng.shuffle(rows)
    return rows, gt


SCENARIOS = [
    "idor_seq_enum",
    "idor_distributed_scraping",
    "idor_testcred_insider",
    "idor_mixed_two_clusters",
    "clean_baseline",
]


def main() -> None:
    ap = argparse.ArgumentParser(description="Generate synthetic IDOR datasets for FARO validation.")
    ap.add_argument("--out", default="data/raw", help="Output directory (default: data/raw)")
    ap.add_argument("--rows", type=int, default=30000, help="Benign noise rows per dataset")
    ap.add_argument("--only", help="Generate a single scenario by name")
    args = ap.parse_args()

    out = Path(args.out)
    names = [args.only] if args.only else SCENARIOS
    key_lines = [
        "# Synthetic IDOR datasets — ground-truth validation key",
        "",
        "Generated by `scripts/generate_datasets.py` (deterministic). Each file uses the",
        "Mercado Livre exercise as a template — same 8-column schema, same",
        "`/invoices/search` endpoint, same `YYYY-DD-MM` timestamp trap — with a distinct",
        "IDOR attack behaviour injected over a benign noise floor.",
        "",
        "Import any of these on the **Datasets** screen (or `POST /pipeline/run` with its",
        "path), then check the app + agent against the expected findings below.",
        "",
        "| Dataset | Rows (approx) | Expected finding |",
        "|---|---|---|",
    ]

    for name in names:
        rows, gt = build(name, args.rows)
        path = out / f"{name}.csv"
        _write_csv(rows, path)
        print(f"wrote {path}  ({len(rows):,} rows)")
        key_lines.append(f"| `{name}.csv` | {len(rows):,} | {gt} |")

    key_lines += [
        "",
        "## How to validate end-to-end (from zero)",
        "",
        "```bash",
        "# 1. deterministic engine: clean → metrics → detect → packs",
        "python scripts/analyze_dataset.py --csv data/raw/idor_seq_enum.csv --no-agent",
        "# 2. full run incl. the AI agent + report injection:",
        "python scripts/analyze_dataset.py --csv data/raw/idor_seq_enum.csv",
        "```",
        "",
        "The **detector is unsupervised** — it discovers the clusters/tokens above without",
        "being told they exist. Divergence from this key is a real bug, not a tuning issue.",
    ]
    (out / "SYNTHETIC_DATASETS.md").write_text("\n".join(key_lines) + "\n", encoding="utf-8")
    print(f"wrote {out / 'SYNTHETIC_DATASETS.md'}")


if __name__ == "__main__":
    main()
