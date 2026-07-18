"""IdorDetector — the first pluggable vulnerability detector.

Moves the IDOR detection logic from ``detect.py`` verbatim into a class that
implements the ``Detector`` protocol.  The detection algorithm, thresholds and
regex patterns are EXACTLY the same as before this refactoring.

Design: unsupervised — nothing about *this* attack is hard-coded
(no IPs, no fixed cluster count).  The number of clusters emerges from the data.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, TYPE_CHECKING

import polars as pl

from ._shared.automation import (
    TOOL_USER_AGENTS, TOOL_UA_PATTERN, _is_tool_ua, SUCCESS_CODES, TEST_TOKEN_PATTERN,
)
from ._shared.scoring import anomaly_score as _anomaly_score
from ._shared.clustering import _UnionFind, _letter

if TYPE_CHECKING:
    from .base import Detector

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
#: Starts EMPTY — never hard-coded.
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
# Ground-truth tokens (VALIDATION ONLY — never used to produce the answer)
# ---------------------------------------------------------------------------

KNOWN_COMPROMISED_TOKENS: set[str] = {
    "ATUSER-ID-mateuser",
    "ATUSER-ID-jacintobuyer",
    "ATUSER-ID-marcianobuyer",
    "ATUSER-ID-mantecoluser",
}


# ---------------------------------------------------------------------------
# IdorDetector
# ---------------------------------------------------------------------------

class IdorDetector:
    """IDOR vulnerability detector for billing-endpoint access logs.

    Implements the ``Detector`` protocol.  The detection is fully unsupervised:
    tokens are derived, IPs are scored, and clusters emerge from connected
    components.  No IP, token or cluster count is hard-coded.
    """

    name = "idor"
    playbook_name = "idor"
    required_fields = {
        "source_ip", "authtoken", "invoice_id", "http_staus",
        "http_user_agent", "ts", "date", "hour",
    }

    def applicable(self, schema: set[str]) -> bool:
        """IDOR detector applies when all required columns are present."""
        return self.required_fields <= schema

    # -----------------------------------------------------------------------
    # Features
    # -----------------------------------------------------------------------

    def features(self, lf: pl.LazyFrame,
                 suspicious_tokens: set[str] | None = None) -> pl.DataFrame:
        """Compute per-``source_ip`` behavioural features.

        Columns: ``source_ip, total_req, distinct_ua, tool_req, distinct_tokens,
        distinct_invoices, success_invoices, max_req_per_minute, active_days,
        hour_span, uses_test_token, uses_compromised_token, subnet_24, token_set,
        subnet_active_peers, tool_ratio``.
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

        # subnet_active_peers: how many *active* IPs share each /24
        active = features.filter(pl.col("total_req") >= SUBNET_ACTIVE_MIN_REQ)
        peers = active.group_by("subnet_24").agg(pl.len().alias("subnet_active_peers"))
        features = features.join(peers, on="subnet_24", how="left").with_columns(
            pl.col("subnet_active_peers").fill_null(0).cast(pl.Int64)
        )

        return features

    # -----------------------------------------------------------------------
    # Scoring
    # -----------------------------------------------------------------------

    def score(self, feats: pl.DataFrame) -> pl.DataFrame:
        """Add anomaly_score via shared robust scoring."""
        return _anomaly_score(feats)

    # -----------------------------------------------------------------------
    # Clustering (unsupervised — number of clusters emerges)
    # -----------------------------------------------------------------------

    def cluster(self, scored: pl.DataFrame) -> pl.DataFrame:
        """Discover attacker clusters without assuming their number or identity.

        1. Flag IPs showing automation or compromised-token usage.
        2. Connect pairs sharing a /24 or a suspicious token.
        3. Label A, B, C… by descending request volume.
        """
        anomalous = scored.filter(
            (pl.col("tool_ratio") >= AUTOMATION_FLOOR)
            | pl.col("uses_compromised_token")
        )

        ip_to_cluster: dict[str, str] = {}
        ip_to_profile: dict[str, str] = {}

        if anomalous.height > 0:
            ips = anomalous["source_ip"].to_list()
            subnets = anomalous["subnet_24"].to_list()
            suspicious = set(COMPROMISED_TOKENS)
            susp_sets = [set(t) & suspicious for t in anomalous["token_set"].to_list()]

            uf = _UnionFind(ips)
            for i in range(len(ips)):
                for j in range(i + 1, len(ips)):
                    same_subnet = subnets[i] == subnets[j]
                    shared_susp_token = bool(susp_sets[i] & susp_sets[j])
                    if same_subnet or shared_susp_token:
                        uf.union(ips[i], ips[j])

            comps: dict[str, list[str]] = {}
            for ip in ips:
                comps.setdefault(uf.find(ip), []).append(ip)

            vol = dict(zip(anomalous["source_ip"].to_list(), anomalous["total_req"].to_list()))
            ordered = sorted(
                comps.values(),
                key=lambda group: (-sum(vol[ip] for ip in group), min(group)),
            )
            for idx, group in enumerate(ordered):
                letter = _letter(idx)
                prof = self._profile(anomalous.filter(pl.col("source_ip").is_in(group)))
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

    @staticmethod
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

    # -----------------------------------------------------------------------
    # Blast radius
    # -----------------------------------------------------------------------

    def blast_radius(self, lf: pl.LazyFrame, labeled: pl.DataFrame) -> dict:
        """Distinct invoice IDs successfully accessed per discovered cluster."""
        clusters = [
            c for c in labeled["cluster"].unique().to_list() if c is not None
        ]
        clusters.sort()

        result: dict[str, int] = {}
        all_ips: set[str] = set()
        for c in clusters:
            ips = self._cluster_ips(labeled, c)
            all_ips |= ips
            result[f"cluster_{c}"] = self._success_invoice_count(lf, ips)

        result["combined"] = self._success_invoice_count(lf, all_ips) if all_ips else 0
        return result

    @staticmethod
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

    @staticmethod
    def _cluster_ips(labeled: pl.DataFrame, cluster: str) -> set[str]:
        return set(labeled.filter(pl.col("cluster") == cluster)["source_ip"].to_list())

    # -----------------------------------------------------------------------
    # Evidence packs (TODO: namespace per-detector in R3)
    # -----------------------------------------------------------------------

    def build_packs(self, out_dir: str) -> list:
        """Generate evidence packs for this detector, namespaced under its name.

        Writes to ``{out_dir}/{self.name}/`` (ADR-016).  Note: the running
        pipeline currently builds packs directly via ``build_evidence_packs``
        and copies them into the namespaced dir; this method provides the same
        result for callers that drive a detector standalone.
        """
        from faro.forensics.pack import build_evidence_packs
        ns_out = str(Path(out_dir) / self.name)
        return build_evidence_packs(out_dir=ns_out)

    # -----------------------------------------------------------------------
    # Validation (ground-truth comparison ONLY)
    # -----------------------------------------------------------------------

    def validate(self, labeled: pl.DataFrame) -> dict:
        """Compare discovered clusters against the known ground truth.

        Returns a report: which known-attacker tokens were derived, and the IP
        membership of each discovered cluster.
        """
        discovered_tokens = set(COMPROMISED_TOKENS)
        clusters = {
            c: sorted(self._cluster_ips(labeled, c))
            for c in labeled["cluster"].drop_nulls().unique().to_list()
        }
        return {
            "derived_compromised_tokens": sorted(discovered_tokens),
            "known_compromised_tokens": sorted(KNOWN_COMPROMISED_TOKENS),
            "tokens_match": discovered_tokens == KNOWN_COMPROMISED_TOKENS,
            "discovered_clusters": clusters,
            "n_clusters": len(clusters),
        }


# ---------------------------------------------------------------------------
# Register on import
# ---------------------------------------------------------------------------

from .registry import register  # noqa: E402

register(IdorDetector())
