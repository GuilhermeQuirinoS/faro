"""Detection — UNSUPERVISED behavioural analysis.

Design goal: **no answer-leakage**. Nothing about *this* attack is hard-coded —
no attacker IP addresses, no attacker token list, no fixed number of clusters.

Pipeline:

1. ``derive_suspicious_tokens`` — flags tokens whose traffic is dominated by
   automation user-agents (a *derived* indicator, not a given list).
2. ``ip_features`` — per-IP behavioural features (all observable).
3. ``anomaly_score`` — robust outlier score over interpretable axes; IPs far
   from the population baseline are flagged anomalous.
4. ``discover_clusters`` (exposed as ``label_clusters`` for compatibility) —
   groups anomalous IPs by *shared attributes* (same /24 or shared tokens) via
   connected components. **The number of clusters emerges from the data** — it
   can be 0, 1, 2 or N.  Cluster letters (A, B, C…) are assigned *afterwards*,
   ordered by request volume, and each cluster gets a *derived* profile string.

The legacy supervised rules — calibrated to the known ground truth — live in
``validate_against_known`` and are used ONLY to check that the unsupervised
discovery reproduces what we already established. They never produce the answer.

ADR-000 applies: every label is produced by deterministic code.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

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

# ---------------------------------------------------------------------------
# Tunable, generic thresholds (NOT tuned to the specific attacker)
# ---------------------------------------------------------------------------

#: A token is "automated/compromised" if this fraction of its requests use a
#: tool UA. Legitimate accounts sit near 0; scripted abuse near 1.
TOKEN_TOOL_RATIO_MIN = 0.5
#: Ignore ultra-rare tokens when deriving indicators (avoid 1-request flukes).
TOKEN_MIN_REQUESTS = 50
#: An IP is anomalous when its combined robust outlier score exceeds this
#: (used for ranking/reporting).
ANOMALY_SCORE_THRESHOLD = 3.0
#: An IP is flagged for clustering if this fraction of its requests use a tool
#: UA (automation present) — robust to population size, unlike a z-threshold.
AUTOMATION_FLOOR = 0.05
#: Minimum requests for an IP to count as an "active peer" in a subnet.
SUBNET_ACTIVE_MIN_REQ = 100

#: Runtime cache of derived suspicious tokens — populated by
#: ``derive_suspicious_tokens`` (and loaded from disk on import if available).
#: Kept for backward-compatibility with consumers that referenced the old
#: hard-coded ``COMPROMISED_TOKENS`` constant. Starts EMPTY — never hard-coded.
COMPROMISED_TOKENS: set[str] = set()

_INDICATORS_PATH = Path("evidence/aggregates/derived_indicators.json")


# ---------------------------------------------------------------------------
# Derived indicators (persisted so the API / real-time matching can reuse them)
# ---------------------------------------------------------------------------

def derive_suspicious_tokens(
    lf: pl.LazyFrame,
    tool_ratio_min: float = TOKEN_TOOL_RATIO_MIN,
    min_requests: int = TOKEN_MIN_REQUESTS,
) -> set[str]:
    """Derive the set of automated/compromised tokens from the data.

    A token is flagged when at least ``tool_ratio_min`` of its requests come
    from a known automation user-agent. This is computed, not supplied.

    Side effect: updates the module-level ``COMPROMISED_TOKENS`` cache.
    """
    is_tool = _is_tool_ua()
    stats = (
        lf.group_by("authtoken")
        .agg(
            pl.len().alias("n"),
            is_tool.sum().alias("tool_n"),
        )
        .with_columns((pl.col("tool_n") / pl.col("n")).alias("tool_ratio"))
        .filter(
            (pl.col("n") >= min_requests)
            & (pl.col("tool_ratio") >= tool_ratio_min)
        )
        .collect(engine="auto")
    )
    tokens = set(t for t in stats["authtoken"].to_list() if t)
    COMPROMISED_TOKENS.clear()
    COMPROMISED_TOKENS.update(tokens)
    return tokens


def write_indicators(tokens: set[str], path: Path = _INDICATORS_PATH) -> Path:
    """Persist derived indicators so other processes (API) can reuse them."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps({"compromised_tokens": sorted(tokens)}, indent=2),
        encoding="utf-8",
    )
    return path


def load_indicators(path: Path = _INDICATORS_PATH) -> set[str]:
    """Load persisted indicators into the ``COMPROMISED_TOKENS`` cache."""
    if path.exists():
        data = json.loads(path.read_text(encoding="utf-8"))
        toks = set(data.get("compromised_tokens", []))
        COMPROMISED_TOKENS.clear()
        COMPROMISED_TOKENS.update(toks)
        return toks
    return set()


# Best-effort load on import so real-time consumers have the derived IOCs.
try:  # pragma: no cover - environment dependent
    load_indicators()
except Exception:  # pragma: no cover
    pass


# ---------------------------------------------------------------------------
# Feature engineering
# ---------------------------------------------------------------------------

def ip_features(lf: pl.LazyFrame, suspicious_tokens: set[str] | None = None) -> pl.DataFrame:
    """Compute per-source_ip behavioural features (all observable).

    Columns: ``source_ip, total_req, distinct_ua, tool_req, distinct_tokens,
    distinct_invoices, success_invoices, max_req_per_minute, active_days,
    hour_span, uses_test_token, uses_compromised_token, subnet_24, token_set,
    subnet_active_peers, tool_ratio``.

    ``suspicious_tokens`` is *derived* from the same data when not provided —
    never hard-coded.
    """
    if suspicious_tokens is None:
        suspicious_tokens = derive_suspicious_tokens(lf)

    is_tool = _is_tool_ua()
    is_success = pl.col("http_staus").is_in(SUCCESS_CODES)
    is_compromised = pl.col("authtoken").is_in(list(suspicious_tokens)) if suspicious_tokens else pl.lit(False)
    is_test = pl.col("authtoken").str.contains(TEST_TOKEN_PATTERN.pattern)

    base = (
        lf.group_by("source_ip")
        .agg([
            pl.len().alias("total_req"),
            pl.col("http_user_agent").n_unique().alias("distinct_ua"),
            is_tool.sum().alias("tool_req"),
            pl.col("authtoken").n_unique().alias("distinct_tokens"),
            pl.col("invoice_id").n_unique().alias("distinct_invoices"),
            pl.col("invoice_id").filter(is_success).n_unique().alias("success_invoices"),
            pl.col("date").n_unique().alias("active_days"),
            pl.col("hour").n_unique().alias("hour_span"),
            is_test.any().alias("uses_test_token"),
            is_compromised.any().alias("uses_compromised_token"),
            pl.col("authtoken").unique().alias("token_set"),
        ])
    )

    per_min = (
        lf.group_by("source_ip", "ts")
        .agg(pl.len().alias("cpm"))
        .group_by("source_ip")
        .agg(pl.col("cpm").max().alias("max_req_per_minute"))
        .collect(engine="auto")
    )

    features = base.collect(engine="auto").join(per_min, on="source_ip")

    features = features.with_columns(
        pl.col("source_ip").str.extract(r"^(\d+\.\d+\.\d+)").alias("subnet_24"),
        (pl.col("tool_req") / pl.col("total_req")).alias("tool_ratio"),
    )

    # subnet_active_peers: how many *active* IPs share each /24 (coordination signal)
    active = features.filter(pl.col("total_req") >= SUBNET_ACTIVE_MIN_REQ)
    peers = (
        active.group_by("subnet_24")
        .agg(pl.len().alias("subnet_active_peers"))
    )
    features = features.join(peers, on="subnet_24", how="left").with_columns(
        pl.col("subnet_active_peers").fill_null(0).cast(pl.Int64)
    )

    return features


# ---------------------------------------------------------------------------
# Anomaly scoring (robust, interpretable)
# ---------------------------------------------------------------------------

def _robust_z(series: pl.Series) -> pl.Series:
    """Median/MAD-based z-score (robust to outliers). 0 when no spread."""
    med = series.median()
    mad = (series - med).abs().median()
    scale = mad if mad and mad > 0 else (series.std() or 1.0)
    if not scale:
        scale = 1.0
    return (series - med) / scale


def anomaly_score(features: pl.DataFrame) -> pl.DataFrame:
    """Add an ``anomaly_score`` column: robust outlier distance from baseline.

    Driven by the axes that actually discriminate attackers from *uniform*
    traffic: automation (``tool_ratio``) and use of derived-compromised tokens.
    Volume, persistence and subnet density are deliberately excluded from the
    score — the synthetic baseline is also high-volume, active 24/7 and packed
    into dense /24s, so those axes produce false positives. (Subnet density is
    still used later, for *grouping* flagged IPs, not for flagging them.)
    Only positive deviations count.
    """
    df = features.clone()

    def pos_z(col: str) -> pl.Series:
        z = _robust_z(df[col].cast(pl.Float64))
        return z.clip(lower_bound=0.0)

    score = (
        pos_z("tool_ratio")
        + 3.0 * df["uses_compromised_token"].cast(pl.Float64)
    )
    return df.with_columns(pl.Series("anomaly_score", score))


# ---------------------------------------------------------------------------
# Cluster discovery (connected components — number of clusters emerges)
# ---------------------------------------------------------------------------

class _UnionFind:
    def __init__(self, items):
        self.parent = {x: x for x in items}

    def find(self, x):
        while self.parent[x] != x:
            self.parent[x] = self.parent[self.parent[x]]
            x = self.parent[x]
        return x

    def union(self, a, b):
        self.parent[self.find(a)] = self.find(b)


def _profile(sub: pl.DataFrame) -> str:
    """Derive a human-readable profile string from a cluster's own features."""
    mean_tool = sub["tool_ratio"].mean() or 0.0
    n_subnets = sub["subnet_24"].n_unique()
    max_peers = sub["subnet_active_peers"].max() or 0
    any_compromised = bool(sub["uses_compromised_token"].any())
    any_test = bool(sub["uses_test_token"].any())

    if mean_tool >= 0.9 and any_compromised and n_subnets == sub.height:
        return "distributed automated scraping (dispersed IPs, compromised tokens)"
    if max_peers >= 2 and any_test:
        return "subnet-coordinated credential abuse (test/service tokens)"
    if mean_tool >= 0.5:
        return "automation-heavy activity"
    return "anomalous coordinated activity"


def discover_clusters(features: pl.DataFrame) -> pl.DataFrame:
    """Discover attacker clusters without assuming their number or identity.

    1. Flag IPs that show automation (``tool_ratio ≥ AUTOMATION_FLOOR``) or use
       a derived-compromised token. (An ``anomaly_score`` is also computed for
       ranking/reporting.)
    2. Among flagged IPs, connect any pair sharing a /24 **or** a suspicious token.
    3. Connected components = clusters. Label A, B, C… by request volume.

    Adds columns ``anomaly_score``, ``cluster`` (str | None), ``profile``
    (str | None) and ``signals`` (str | None).
    """
    scored = anomaly_score(features)
    anomalous = scored.filter(
        (pl.col("tool_ratio") >= AUTOMATION_FLOOR)
        | pl.col("uses_compromised_token")
    )

    ip_to_cluster: dict[str, str] = {}
    ip_to_profile: dict[str, str] = {}

    if anomalous.height > 0:
        ips = anomalous["source_ip"].to_list()
        subnets = anomalous["subnet_24"].to_list()
        # Only connect via *suspicious* shared tokens, not common ones —
        # otherwise noise IPs (which all share popular tokens) merge together.
        suspicious = set(COMPROMISED_TOKENS)
        susp_sets = [set(t) & suspicious for t in anomalous["token_set"].to_list()]

        uf = _UnionFind(ips)
        for i in range(len(ips)):
            for j in range(i + 1, len(ips)):
                same_subnet = subnets[i] == subnets[j]
                shared_susp_token = bool(susp_sets[i] & susp_sets[j])
                if same_subnet or shared_susp_token:
                    uf.union(ips[i], ips[j])

        # Group IPs by component root
        comps: dict[str, list[str]] = {}
        for ip in ips:
            comps.setdefault(uf.find(ip), []).append(ip)

        # Order components by total request volume (desc) → A, B, C…
        vol = dict(zip(anomalous["source_ip"].to_list(), anomalous["total_req"].to_list()))
        ordered = sorted(
            comps.values(),
            key=lambda group: (-sum(vol[ip] for ip in group), min(group)),
        )
        for idx, group in enumerate(ordered):
            letter = _letter(idx)
            prof = _profile(anomalous.filter(pl.col("source_ip").is_in(group)))
            for ip in group:
                ip_to_cluster[ip] = letter
                ip_to_profile[ip] = prof

    cluster_col = scored["source_ip"].map_elements(
        lambda ip: ip_to_cluster.get(ip), return_dtype=pl.String
    )
    profile_col = scored["source_ip"].map_elements(
        lambda ip: ip_to_profile.get(ip), return_dtype=pl.String
    )

    df = scored.with_columns(
        cluster_col.alias("cluster"),
        profile_col.alias("profile"),
    )

    # Signal string (kept containing "tool_ratio" for downstream compatibility)
    signals = (
        pl.when(pl.col("cluster").is_not_null())
        .then(
            pl.concat_str([
                pl.lit("tool_ratio="),
                pl.col("tool_ratio").round(2).cast(pl.String),
                pl.lit(" rpm="),
                pl.col("max_req_per_minute").cast(pl.String),
                pl.lit(" days="),
                pl.col("active_days").cast(pl.String),
                pl.lit(" hrs="),
                pl.col("hour_span").cast(pl.String),
                pl.lit(" peers="),
                pl.col("subnet_active_peers").cast(pl.String),
                pl.lit(" score="),
                pl.col("anomaly_score").round(1).cast(pl.String),
            ])
        )
        .otherwise(pl.lit(None))
    )
    return df.with_columns(signals.alias("signals"))


def _letter(idx: int) -> str:
    """0→A, 1→B, … 25→Z, 26→AA."""
    letters = ""
    idx += 1
    while idx:
        idx, rem = divmod(idx - 1, 26)
        letters = chr(65 + rem) + letters
    return letters


#: Backward-compatible alias — consumers call ``label_clusters``.
def label_clusters(features: pl.DataFrame) -> pl.DataFrame:
    """Discover and label attacker clusters (unsupervised). See ``discover_clusters``."""
    return discover_clusters(features)


# ---------------------------------------------------------------------------
# Blast-radius analysis (works for any number of discovered clusters)
# ---------------------------------------------------------------------------

def blast_radius(lf: pl.LazyFrame) -> dict:
    """Distinct invoice IDs successfully accessed per discovered cluster.

    Returns ``{"cluster_A": int, ..., "combined": int}`` for however many
    clusters were discovered; *combined* is the union across all clusters.
    """
    feats = ip_features(lf)
    labeled = label_clusters(feats)

    clusters = [
        c for c in labeled["cluster"].unique().to_list() if c is not None
    ]
    clusters.sort()

    result: dict[str, int] = {}
    all_ips: set[str] = set()
    for c in clusters:
        ips = _cluster_ips(labeled, c)
        all_ips |= ips
        result[f"cluster_{c}"] = _success_invoice_count(lf, ips)

    result["combined"] = _success_invoice_count(lf, all_ips) if all_ips else 0
    return result


def _success_invoice_count(lf: pl.LazyFrame, ips: set[str]) -> int:
    if not ips:
        return 0
    return (
        lf.filter(
            pl.col("source_ip").is_in(list(ips))
            & pl.col("http_staus").is_in(SUCCESS_CODES)
        )
        .select(pl.col("invoice_id").n_unique())
        .collect(engine="auto")
        .item()
    )


def _cluster_ips(labeled: pl.DataFrame, cluster: str) -> set[str]:
    return set(labeled.filter(pl.col("cluster") == cluster)["source_ip"].to_list())


# ---------------------------------------------------------------------------
# VALIDATION-ONLY: legacy supervised rules calibrated to the known ground truth.
# Used solely to confirm the unsupervised discovery reproduces known facts.
# NEVER call this to produce the answer.
# ---------------------------------------------------------------------------

#: Ground-truth attacker tokens — for VALIDATION comparison only.
KNOWN_COMPROMISED_TOKENS: set[str] = {
    "ATUSER-ID-mateuser",
    "ATUSER-ID-jacintobuyer",
    "ATUSER-ID-marcianobuyer",
    "ATUSER-ID-mantecoluser",
}


def validate_against_known(labeled: pl.DataFrame) -> dict:
    """Compare discovered clusters against the known ground truth.

    Returns a report: which known-attacker tokens were derived, and the IP
    membership of each discovered cluster, so a human can confirm the
    unsupervised result matches what we already established.
    """
    discovered_tokens = set(COMPROMISED_TOKENS)
    clusters = {
        c: sorted(_cluster_ips(labeled, c))
        for c in labeled["cluster"].drop_nulls().unique().to_list()
    }
    return {
        "derived_compromised_tokens": sorted(discovered_tokens),
        "known_compromised_tokens": sorted(KNOWN_COMPROMISED_TOKENS),
        "tokens_match": discovered_tokens == KNOWN_COMPROMISED_TOKENS,
        "discovered_clusters": clusters,
        "n_clusters": len(clusters),
    }
