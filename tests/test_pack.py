"""Unit tests for faro.forensics.pack — schema validation of each pack."""

from __future__ import annotations

import json
import tempfile
from pathlib import Path

import polars as pl
import pytest

from faro.forensics.detect import ip_features, label_clusters
from faro.forensics.pack import (
    _build_case_summary,
    _build_clusters,
    _build_ip_profiles,
    _build_timeline,
    _build_tokens,
    build_evidence_packs,
)


# ---------------------------------------------------------------------------
# Miniature fixture — 8 IPs (3 noise, 2 Cluster A, 3 Cluster B)
# ---------------------------------------------------------------------------

@pytest.fixture(scope="module")
def fixture_lf() -> pl.LazyFrame:
    import datetime as _dt

    rows: list[dict] = []

    def add(ip, ua, token, date, hour, status, invoice):
        rows.append({
            "source_ip": ip,
            "http_user_agent": ua,
            "authtoken": token,
            "date": _dt.date(2025, 10, date),
            "hour": hour,
            "http_staus": status,
            "invoice_id": invoice,
            "ts": _dt.datetime(2025, 10, date, hour, 0),
            "endpoint": "/invoices/search",
            "http_host": "x",
            "http_uri": "/invoices/search",
            "http_method": "GET",
            "http_referer": "",
        })

    # Noise
    for ip in ["10.0.1.1", "10.0.1.2", "10.0.1.3"]:
        for day in [1, 2]:
            for h in [8, 14, 20]:
                add(ip, "Mozilla/5.0", "ATUSER-ID-someuser", day, h, "200", f"INV-N-{ip}-{day}")

    # Cluster A (2 IPs, crawler4j, compromised token, 24h x 30d sparse)
    for ip in ["192.168.1.1", "10.99.99.1"]:
        for day in range(1, 31):
            for h in range(0, 24):
                if (day + h) % 4 == 0:
                    add(ip, "crawler4j", "ATUSER-ID-mateuser", day, h, "200", f"INV-A-{ip}-{day}")

    # Cluster B (3 IPs, 172.16.0.0/24, PostmanRuntime, TEST token)
    for ip in ["172.16.0.1", "172.16.0.2", "172.16.0.3"]:
        for day in range(1, 21):
            for h in [8, 9, 10, 11, 14, 15, 16, 17]:
                add(ip, "PostmanRuntime/7.25.0", "TEST-ID-developuser", day, h, "200", f"INV-B-{ip}-{day}")
        for day in [5, 10, 15]:
            add(ip, "Mozilla/5.0", "TEST-ID-websecuser", day, 9, "200", f"INV-B2-{ip}-{day}")

    return pl.DataFrame(rows).lazy()


@pytest.fixture(scope="module")
def features(fixture_lf):
    return ip_features(fixture_lf)


@pytest.fixture(scope="module")
def labeled(features):
    return label_clusters(features)


# ---------------------------------------------------------------------------
# case_summary
# ---------------------------------------------------------------------------

class TestCaseSummary:
    @pytest.fixture
    def tmp_csv(self, tmp_path):
        p = tmp_path / "test.csv"
        p.write_text("a,b\n1,2\n", encoding="utf-8")
        return p

    def test_required_top_level_keys(self, fixture_lf, features, labeled, tmp_csv):
        br = {"cluster_A": 60, "cluster_B": 20, "combined": 80}
        p = _build_case_summary(fixture_lf, features, labeled, br, 100, tmp_csv)
        for k in ("case", "dataset", "blast_radius", "clusters_summary", "generated_at"):
            assert k in p, f"missing key: {k}"

    def test_dataset_has_sha256(self, fixture_lf, features, labeled, tmp_csv):
        br = {"cluster_A": 0, "cluster_B": 0, "combined": 0}
        p = _build_case_summary(fixture_lf, features, labeled, br, 100, tmp_csv)
        assert len(p["dataset"]["sha256"]) == 64

    def test_date_range_is_correct(self, fixture_lf, features, labeled, tmp_csv):
        br = {"cluster_A": 0, "cluster_B": 0, "combined": 0}
        p = _build_case_summary(fixture_lf, features, labeled, br, 100, tmp_csv)
        assert p["dataset"]["date_range"]["span_days"] >= 30


# ---------------------------------------------------------------------------
# ip_profiles
# ---------------------------------------------------------------------------

class TestIpProfiles:
    def test_has_ips_list(self, features, labeled):
        ips = ["192.168.1.1", "10.99.99.1"]
        with tempfile.TemporaryDirectory() as tmp:
            p = _build_ip_profiles(features, labeled, Path(tmp), ips)
            assert "ips" in p
            assert p["count"] == 2

    def test_each_profile_has_features(self, features, labeled):
        ips = ["192.168.1.1"]
        with tempfile.TemporaryDirectory() as tmp:
            p = _build_ip_profiles(features, labeled, Path(tmp), ips)
            prof = p["ips"][0]
            assert "features" in prof
            assert "cluster" in prof
            assert "signals" in prof
            assert "total_req" in prof["features"]

    def test_enrichment_included_when_cache_exists(self, features, labeled):
        ips = ["192.168.1.1"]
        with tempfile.TemporaryDirectory() as tmp:
            cache = Path(tmp) / "192.168.1.1.json"
            cache.write_text(json.dumps({"ipinfo": {"country": "BR"}}))
            p = _build_ip_profiles(features, labeled, Path(tmp), ips)
            assert p["ips"][0]["enrichment"]["ipinfo"]["country"] == "BR"

    def test_no_enrichment_when_no_cache(self, features, labeled):
        ips = ["192.168.1.1"]
        with tempfile.TemporaryDirectory() as tmp:
            p = _build_ip_profiles(features, labeled, Path(tmp), ips)
            assert p["ips"][0]["enrichment"] == {}


# ---------------------------------------------------------------------------
# clusters
# ---------------------------------------------------------------------------

class TestClusters:
    def test_both_clusters_present(self, fixture_lf, labeled):
        br = {"cluster_A": 60, "cluster_B": 20, "combined": 80}
        p = _build_clusters(fixture_lf, labeled, br)
        assert "cluster_A" in p
        assert "cluster_B" in p

    def test_cluster_a_has_required_keys(self, fixture_lf, labeled):
        br = {"cluster_A": 60, "cluster_B": 20, "combined": 80}
        p = _build_clusters(fixture_lf, labeled, br)
        a = p["cluster_A"]
        for k in ("label", "ip_count", "ips", "total_requests", "tokens", "temporal", "blast_radius"):
            assert k in a, f"missing key in cluster_A: {k}"

    def test_cluster_b_has_required_keys(self, fixture_lf, labeled):
        br = {"cluster_A": 60, "cluster_B": 20, "combined": 80}
        p = _build_clusters(fixture_lf, labeled, br)
        b = p["cluster_B"]
        for k in ("label", "ip_count", "ips", "total_requests", "tokens", "temporal", "blast_radius"):
            assert k in b, f"missing key in cluster_B: {k}"

    def test_ip_count_matches(self, fixture_lf, labeled):
        # Letter-agnostic: cluster letters are assigned by discovered volume,
        # so assert the two groups have the expected sizes regardless of label.
        br = {"cluster_A": 60, "cluster_B": 20, "combined": 80}
        p = _build_clusters(fixture_lf, labeled, br)
        counts = sorted(v["ip_count"] for k, v in p.items() if k.startswith("cluster_"))
        assert counts == [2, 3]


# ---------------------------------------------------------------------------
# tokens
# ---------------------------------------------------------------------------

class TestTokens:
    def test_required_keys(self, fixture_lf):
        p = _build_tokens(fixture_lf)
        for k in ("tokens", "total_unique", "compromised_count", "test_count", "compromised_tokens"):
            assert k in p, f"missing key: {k}"

    def test_compromised_tokens_flagged(self, fixture_lf):
        p = _build_tokens(fixture_lf)
        comp = [t for t in p["tokens"] if t["type"] == "compromised"]
        assert len(comp) > 0
        for t in comp:
            assert t["risk"] == "critical"

    def test_test_tokens_flagged(self, fixture_lf):
        p = _build_tokens(fixture_lf)
        test = [t for t in p["tokens"] if t["type"] == "test"]
        assert len(test) > 0
        for t in test:
            assert t["risk"] == "high"

    def test_each_token_has_required_fields(self, fixture_lf):
        p = _build_tokens(fixture_lf)
        for t in p["tokens"]:
            for k in ("token", "requests", "type", "risk"):
                assert k in t, f"missing key in token: {k}"


# ---------------------------------------------------------------------------
# timeline_events
# ---------------------------------------------------------------------------

class TestTimeline:
    def test_required_keys(self, fixture_lf, labeled):
        p = _build_timeline(fixture_lf, labeled)
        assert "events" in p
        assert "total_events" in p
        assert p["total_events"] > 0

    def test_dataset_start_and_end_present(self, fixture_lf, labeled):
        p = _build_timeline(fixture_lf, labeled)
        event_names = [e["event"] for e in p["events"]]
        assert "dataset_start" in event_names
        assert "dataset_end" in event_names

    def test_cluster_events_present(self, fixture_lf, labeled):
        p = _build_timeline(fixture_lf, labeled)
        event_names = [e["event"] for e in p["events"]]
        assert "cluster_A_first_seen" in event_names or any(
            "cluster_A" in n for n in event_names
        )

    def test_each_event_has_required_fields(self, fixture_lf, labeled):
        p = _build_timeline(fixture_lf, labeled)
        for e in p["events"]:
            for k in ("date", "event", "description", "source"):
                assert k in e, f"missing key in event: {k}"


# ---------------------------------------------------------------------------
# build_evidence_packs (integration)
# ---------------------------------------------------------------------------

class TestBuildEvidencePacks:
    def test_generates_five_files(self, fixture_lf):
        with tempfile.TemporaryDirectory() as tmp:
            # Write fixture as clean.parquet
            parquet_path = Path(tmp) / "clean.parquet"
            fixture_lf.collect(engine="auto").write_parquet(parquet_path)

            # Create dummy raw CSV for hash
            csv_path = Path(tmp) / "test.csv"
            csv_path.write_text("a,b\n1,2\n")

            enrich_dir = Path(tmp) / "enrich"
            enrich_dir.mkdir()

            packs = build_evidence_packs(
                agg_dir=tmp,
                enrich_dir=enrich_dir,
                out_dir=Path(tmp) / "packs",
                clean_parquet=parquet_path,
                raw_csv=csv_path,
            )
            assert len(packs) == 5
            for p in packs:
                assert p.exists(), f"{p.name} not written"
                assert p.suffix == ".json"

    def test_packs_are_compact(self, fixture_lf):
        """Pack files must be KB, not MB."""
        with tempfile.TemporaryDirectory() as tmp:
            parquet_path = Path(tmp) / "clean.parquet"
            fixture_lf.collect(engine="auto").write_parquet(parquet_path)
            csv_path = Path(tmp) / "test.csv"
            csv_path.write_text("a,b\n1,2\n")
            enrich_dir = Path(tmp) / "enrich"
            enrich_dir.mkdir()

            packs = build_evidence_packs(
                agg_dir=tmp,
                enrich_dir=enrich_dir,
                out_dir=Path(tmp) / "packs",
                clean_parquet=parquet_path,
                raw_csv=csv_path,
            )
            for p in packs:
                size_kb = p.stat().st_size / 1024
                assert size_kb < 500, f"{p.name} is {size_kb:.0f} KB — too large"

    def test_no_raw_log_lines(self, fixture_lf):
        """No pack must contain raw log lines (e.g. full http_uri)."""
        with tempfile.TemporaryDirectory() as tmp:
            parquet_path = Path(tmp) / "clean.parquet"
            fixture_lf.collect(engine="auto").write_parquet(parquet_path)
            csv_path = Path(tmp) / "test.csv"
            csv_path.write_text("a,b\n1,2\n")
            enrich_dir = Path(tmp) / "enrich"
            enrich_dir.mkdir()

            packs = build_evidence_packs(
                agg_dir=tmp,
                enrich_dir=enrich_dir,
                out_dir=Path(tmp) / "packs",
                clean_parquet=parquet_path,
                raw_csv=csv_path,
            )
            for p in packs:
                text = p.read_text()
                # No raw URIs or timestamps with full paths
                assert "/invoices/search?" not in text, f"{p.name} contains raw URI"
