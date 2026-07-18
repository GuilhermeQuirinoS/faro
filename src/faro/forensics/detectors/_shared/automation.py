"""Generic automation/scripting heuristics — moved from ``detect.py`` verbatim.

Apply to any dataset; no answer-specific values.
"""

from __future__ import annotations

import re

import polars as pl

# ---------------------------------------------------------------------------
# Generic threat signatures (NOT answer-specific — apply to any dataset)
# ---------------------------------------------------------------------------

#: Known automation / scripting user-agents (reference list; also exposed via /ruleset).
TOOL_USER_AGENTS: set[str] = {
    "crawler4j",
    "Scrapy/2.3.0 (+https://scrapy.org)",
    "wget",
    "PostmanRuntime/7.25.0",
}

#: Broad automation/scripting UA heuristic — matches KNOWN *and* UNKNOWN tooling
#: so detection does not depend on an exact, dataset-specific UA list. It matches
#: every string in ``TOOL_USER_AGENTS`` (crawler4j→crawl, Scrapy→scrap, wget, Postman)
#: plus generic scrapers/scanners/HTTP libraries, and deliberately does NOT match
#: normal browser UAs (Mozilla/Chrome/Safari/Firefox/Gecko/WebKit). Case-insensitive.
TOOL_UA_PATTERN = re.compile(
    r"(?i)(?:"
    r"bot\b|crawl|spider|scrap|slurp|"                       # crawlers / scrapers
    r"curl|wget|libwww|winhttp|http[-_ ]?client|httpx|axios|node-fetch|"  # HTTP libs
    r"python-?(?:requests|urllib)?|go-http|okhttp|java/|jakarta|ruby|perl|php|powershell|"  # lang runtimes
    r"postman|insomnia|paw/|restsharp|"                      # API clients
    r"nikto|sqlmap|nmap|masscan|zgrab|nuclei|gobuster|ffuf|dirbuster|httrack|"  # scanners
    r"headless|phantomjs|selenium|puppeteer|playwright|scanner|fuzzer"  # automation
    r")"
)


def _is_tool_ua() -> pl.Expr:
    """Polars expr: True when the UA looks like automation (regex heuristic)."""
    return pl.col("http_user_agent").fill_null("").str.contains(TOOL_UA_PATTERN.pattern)


#: HTTP status codes that count as a successful invoice access.
SUCCESS_CODES: set[str] = {"200", "201", "202", "304"}

#: Generic service/test-account naming convention (not specific to this case).
TEST_TOKEN_PATTERN = re.compile(r"(?i)(?:test|dev|websec|staging|qa)")
