"""Unit tests for faro.forensics.detect — UNSUPERVISED discovery on a fixture.

The detector must DISCOVER the two attacker groups without any hard-coded IP,
token or cluster count. Tests assert the *groupings* (letter-agnostic), that
noise stays unlabeled, and that suspicious tokens are DERIVED.
"""

from __future__ import annotations

import datetime as _dt

import polars as pl
import pytest

from faro.forensics.detect import (
    SUCCESS_CODES,
    TOOL_UA_PATTERN,
    TOOL_USER_AGENTS,
    blast_radius,
    derive_suspicious_tokens,
    ip_features,
    label_clusters,
    validate_against_known,
)


# ---------------------------------------------------------------------------
# Miniature fixture reproducing both attack clusters
# ---------------------------------------------------------------------------
#
#   - 3 noise IPs (10.0.1.x)          — browser, ATUSER token, tool_ratio 0
#   - 2 Cluster-A IPs (dispersed)     — 100% crawler4j, mateuser token, 30 days
#   - 3 Cluster-B IPs (172.16.0.0/24) — mixed Postman/browser, TEST token
#
# Expected discovery:
#   * derived compromised tokens = {ATUSER-ID-mateuser} only
#   * one cluster = the 2 crawler IPs; another = the 3 subnet IPs; noise = None

A_IPS = {"192.168.1.1", "10.99.99.1"}
B_IPS = {"172.16.0.1", "172.16.0.2", "172.16.0.3"}
NOISE_IPS = {"10.0.1.1", "10.0.1.2", "10.0.1.3"}


@pytest.fixture(scope="module")
def fixture_lf() -> pl.LazyFrame:
    rows: list[dict] = []

    def add(ip, ua, token, date, hour, status, invoice):
        rows.append({
            "source_ip": ip, "http_user_agent": ua, "authtoken": token,
            "date": date, "hour": hour, "http_staus": status, "invoice_id": invoice,
            "ts": _dt.datetime(2025, 10, date, hour, 0),
            "http_host": "x", "http_uri": "/invoices/search",
            "http_method": "GET", "http_referer": "",
        })

    # Noise — browser, normal token
    for ip in NOISE_IPS:
        for day in [1, 2]:
            for h in [8, 14, 20]:
                add(ip, "Mozilla/5.0", "ATUSER-ID-someuser", day, h, "200", f"INV-{ip}-{day}-{h}")

    # Cluster A — 100% crawler4j, compromised token, low & slow, 24h × 30d
    for ip in A_IPS:
        for day in range(1, 31):
            for h in range(0, 24):
                if (day + h) % 4 == 0:
                    add(ip, "crawler4j", "ATUSER-ID-mateuser", day, h, "200", f"INV-A-{ip}-{day}")

    # Cluster B — subnet /24, MIXED UAs (3 Postman + 5 browser per day → tool_ratio ~0.37)
    for ip in B_IPS:
        for day in range(1, 21):
            for h in [8, 9, 10]:      # tool
                add(ip, "PostmanRuntime/7.25.0", "TEST-ID-developuser", day, h, "200", f"INV-B-{ip}-{day}-{h}")
            for h in [11, 14, 15, 16, 17]:  # browser rotation
                add(ip, "Mozilla/5.0", "TEST-ID-developuser", day, h, "200", f"INV-B-{ip}-{day}-{h}")

    return pl.DataFrame(rows).lazy()


# ---------------------------------------------------------------------------
# Derived indicators (no hard-coded token list)
# ---------------------------------------------------------------------------

class TestDeriveSuspiciousTokens:
    def test_derives_only_automation_token(self, fixture_lf: pl.LazyFrame) -> None:
        tokens = derive_suspicious_tokens(fixture_lf, min_requests=50)
        # mateuser is 100% crawler4j → derived; TEST token is mixed → not; noise → not
        assert tokens == {"ATUSER-ID-mateuser"}

    def test_no_hardcoded_answer(self) -> None:
        """The module must not ship a hard-coded attacker-token list."""
        import faro.forensics.detect as d
        # COMPROMISED_TOKENS is a runtime cache, not a literal answer set.
        # The declaration now lives in detectors/idor.py (R1 refactoring).
        src = (pytest.importorskip("pathlib").Path("src/faro/forensics/detectors/idor.py")
               .read_text(encoding="utf-8"))
        assert "COMPROMISED_TOKENS: set[str] = set()" in src


# ---------------------------------------------------------------------------
# ip_features
# ---------------------------------------------------------------------------

class TestIpFeatures:
    def test_has_expected_columns(self, fixture_lf: pl.LazyFrame) -> None:
        df = ip_features(fixture_lf)
        for col in {
            "source_ip", "total_req", "distinct_ua", "tool_req", "distinct_tokens",
            "distinct_invoices", "success_invoices", "max_req_per_minute",
            "active_days", "hour_span", "uses_test_token", "uses_compromised_token",
            "subnet_24", "token_set", "subnet_active_peers", "tool_ratio",
        }:
            assert col in df.columns

    def test_correct_ip_count(self, fixture_lf: pl.LazyFrame) -> None:
        assert len(ip_features(fixture_lf)) == 8

    def test_cluster_a_derived_compromised(self, fixture_lf: pl.LazyFrame) -> None:
        df = ip_features(fixture_lf)
        for ip in A_IPS:
            row = df.filter(pl.col("source_ip") == ip)
            assert row["uses_compromised_token"][0] is True

    def test_cluster_b_not_compromised_but_test(self, fixture_lf: pl.LazyFrame) -> None:
        df = ip_features(fixture_lf)
        for ip in B_IPS:
            row = df.filter(pl.col("source_ip") == ip)
            assert row["uses_compromised_token"][0] is False
            assert row["uses_test_token"][0] is True

    def test_noise_uses_neither(self, fixture_lf: pl.LazyFrame) -> None:
        df = ip_features(fixture_lf)
        for ip in NOISE_IPS:
            row = df.filter(pl.col("source_ip") == ip)
            assert row["uses_compromised_token"][0] is False
            assert row["uses_test_token"][0] is False

    def test_subnet_extraction(self, fixture_lf: pl.LazyFrame) -> None:
        df = ip_features(fixture_lf)
        assert df.filter(pl.col("source_ip") == "172.16.0.1")["subnet_24"][0] == "172.16.0"


# ---------------------------------------------------------------------------
# Cluster discovery (letter-agnostic: assert groupings, not fixed labels)
# ---------------------------------------------------------------------------

def _cluster_of(labeled: pl.DataFrame, ip: str):
    return labeled.filter(pl.col("source_ip") == ip)["cluster"][0]


class TestDiscovery:
    def test_discovers_two_clusters(self, fixture_lf: pl.LazyFrame) -> None:
        labeled = label_clusters(ip_features(fixture_lf))
        clusters = {c for c in labeled["cluster"].to_list() if c is not None}
        assert len(clusters) == 2

    def test_crawler_ips_grouped_together(self, fixture_lf: pl.LazyFrame) -> None:
        labeled = label_clusters(ip_features(fixture_lf))
        labels = {_cluster_of(labeled, ip) for ip in A_IPS}
        assert len(labels) == 1 and None not in labels

    def test_subnet_ips_grouped_together(self, fixture_lf: pl.LazyFrame) -> None:
        labeled = label_clusters(ip_features(fixture_lf))
        labels = {_cluster_of(labeled, ip) for ip in B_IPS}
        assert len(labels) == 1 and None not in labels

    def test_two_groups_are_distinct(self, fixture_lf: pl.LazyFrame) -> None:
        labeled = label_clusters(ip_features(fixture_lf))
        assert _cluster_of(labeled, "192.168.1.1") != _cluster_of(labeled, "172.16.0.1")

    def test_noise_is_unlabeled(self, fixture_lf: pl.LazyFrame) -> None:
        labeled = label_clusters(ip_features(fixture_lf))
        for ip in NOISE_IPS:
            assert _cluster_of(labeled, ip) is None

    def test_profile_and_signals_present(self, fixture_lf: pl.LazyFrame) -> None:
        labeled = label_clusters(ip_features(fixture_lf))
        row = labeled.filter(pl.col("source_ip") == "192.168.1.1")
        assert row["profile"][0] is not None
        assert row["signals"][0] is not None
        assert "tool_ratio" in row["signals"][0]


# ---------------------------------------------------------------------------
# blast_radius
# ---------------------------------------------------------------------------

class TestBlastRadius:
    def test_has_combined_and_per_cluster(self, fixture_lf: pl.LazyFrame) -> None:
        result = blast_radius(fixture_lf)
        assert "combined" in result
        # two discovered clusters → two cluster_* keys
        cluster_keys = [k for k in result if k.startswith("cluster_")]
        assert len(cluster_keys) == 2

    def test_combined_is_union(self, fixture_lf: pl.LazyFrame) -> None:
        result = blast_radius(fixture_lf)
        per = [v for k, v in result.items() if k.startswith("cluster_")]
        assert result["combined"] <= sum(per)


# ---------------------------------------------------------------------------
# Validation against known ground truth
# ---------------------------------------------------------------------------

class TestValidation:
    def test_report_structure(self, fixture_lf: pl.LazyFrame) -> None:
        labeled = label_clusters(ip_features(fixture_lf))
        rep = validate_against_known(labeled)
        assert set(rep) >= {
            "derived_compromised_tokens", "known_compromised_tokens",
            "tokens_match", "discovered_clusters", "n_clusters",
        }
        assert rep["n_clusters"] == 2


# ---------------------------------------------------------------------------
# Generalization: detection must NOT depend on the exact 4-item UA list.
# An attacker using a tool OUTSIDE the known list is still discovered — this
# is what kills the "the code is tuned to the specific dataset" concern.
# ---------------------------------------------------------------------------

class TestUAGeneralization:
    def test_regex_matches_unlisted_tools_not_browsers(self) -> None:
        # Tools OUTSIDE the exact TOOL_USER_AGENTS list must still be recognised.
        for ua in ["crawler4j", "Scrapy/2.9", "wget", "PostmanRuntime/7.25.0",
                   "curl/7.68.0", "python-requests/2.28.1", "Go-http-client/1.1",
                   "sqlmap/1.6", "Nikto/2.1.6", "okhttp/4.9", "masscan/1.3"]:
            assert TOOL_UA_PATTERN.search(ua), f"should match tool UA: {ua}"
        assert "curl/7.68.0" not in TOOL_USER_AGENTS  # proves curl is unlisted
        # Real browsers must NOT be flagged as tools (no false positives).
        for ua in ["Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120 Safari/537.36",
                   "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0) AppleWebKit/605.1.15 Mobile/15E148",
                   "Mozilla/5.0 (X11; Linux x86_64; rv:121.0) Gecko/20100101 Firefox/121.0"]:
            assert not TOOL_UA_PATTERN.search(ua), f"should NOT match browser: {ua}"

    def test_unlisted_tool_attacker_is_discovered(self) -> None:
        import faro.forensics.detect as d

        rows: list[dict] = []

        def add(ip, ua, token, day, hour, invoice):
            rows.append({
                "source_ip": ip, "http_user_agent": ua, "authtoken": token,
                "date": day, "hour": hour, "http_staus": "200", "invoice_id": invoice,
                "ts": _dt.datetime(2025, 10, day, hour, 0), "http_host": "x",
                "http_uri": "/invoices/search", "http_method": "GET", "http_referer": "",
            })

        # Benign browser noise
        for ip in ["10.0.5.1", "10.0.5.2", "10.0.5.3"]:
            for day in (1, 2):
                for h in (8, 12, 18):
                    add(ip, "Mozilla/5.0", "ATUSER-ID-normaluser", day, h, f"INV-{ip}-{day}-{h}")

        # Attacker: curl (NOT in TOOL_USER_AGENTS), one stolen token, >= 50 requests
        for k in range(60):
            add("5.5.5.5", "curl/7.68.0", "ATUSER-ID-thief", 1 + k % 20, k % 24, f"INV-CURL-{k}")

        d.COMPROMISED_TOKENS.clear()
        labeled = label_clusters(ip_features(pl.DataFrame(rows).lazy()))

        # The curl attacker is discovered even though curl is not in the known list.
        assert labeled.filter(pl.col("source_ip") == "5.5.5.5")["cluster"][0] is not None
        # Its stolen token was DERIVED from the tool-UA ratio (not hard-coded).
        assert "ATUSER-ID-thief" in d.COMPROMISED_TOKENS
        # Browser noise stays unlabeled (no false positives).
        for ip in ["10.0.5.1", "10.0.5.2", "10.0.5.3"]:
            assert labeled.filter(pl.col("source_ip") == ip)["cluster"][0] is None
