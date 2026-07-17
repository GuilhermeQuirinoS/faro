"""Unit tests for faro.agent.tools — all tools tested against fixture packs."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import patch

import pytest

from faro.agent.tools import (
    AGG_DIR,
    ENRICH_DIR,
    PACKS_DIR,
    get_case_summary,
    get_cluster_summary,
    get_ip_enrichment,
    get_ip_profile,
    get_status_by_ip,
    get_timeline,
    get_top_ips,
    query_aggregate_sql,
)


# ---------------------------------------------------------------------------
# Fixture packs (written once per module)
# ---------------------------------------------------------------------------

@pytest.fixture(scope="module")
def packs_dir(tmp_path_factory) -> Path:
    d = tmp_path_factory.mktemp("packs")
    # case_summary
    (d / "case_summary.json").write_text(json.dumps({
        "case": "Test Case",
        "dataset": {"total_rows": 1000, "date_range": {"span_days": 92}},
        "blast_radius": {"cluster_A": 50, "cluster_B": 30, "combined": 80, "pct_of_invoice_space": 99.7},
    }))
    # ip_profiles
    (d / "ip_profiles.json").write_text(json.dumps({
        "ips": [
            {
                "ip": "10.0.0.1", "cluster": "A", "signals": "tool_ratio=1.0 rpm=4",
                "features": {"total_req": 500, "tool_req": 500, "max_req_per_minute": 4},
                "enrichment": {},
            },
            {
                "ip": "10.0.0.2", "cluster": "B", "signals": "test_token rpm=2",
                "features": {"total_req": 300, "tool_req": 100, "max_req_per_minute": 2},
                "enrichment": {},
            },
            {
                "ip": "10.0.0.3", "cluster": None, "signals": None,
                "features": {"total_req": 100, "tool_req": 0, "max_req_per_minute": 10},
                "enrichment": {},
            },
        ],
        "count": 3,
    }))
    # clusters
    (d / "clusters.json").write_text(json.dumps({
        "cluster_A": {"label": "A label", "ip_count": 1, "ips": ["10.0.0.1"], "blast_radius": 50, "tokens": ["tok1"], "temporal": {"active_days": 30}},
        "cluster_B": {"label": "B label", "ip_count": 1, "ips": ["10.0.0.2"], "blast_radius": 30, "tokens": ["tok2"], "temporal": {"active_days": 20}},
    }))
    # timeline
    (d / "timeline_events.json").write_text(json.dumps({
        "events": [
            {"date": "2025-10-01", "event": "dataset_start", "description": "Start", "source": "x"},
            {"date": "2025-12-31", "event": "dataset_end", "description": "End", "source": "x"},
        ],
        "total_events": 2,
    }))
    return d


@pytest.fixture(autouse=True)
def _patch_paths(packs_dir, monkeypatch):
    """Redirect all module-level paths to the fixture directory."""
    monkeypatch.setattr("faro.agent.tools.PACKS_DIR", packs_dir)
    monkeypatch.setattr("faro.agent.tools.ENRICH_DIR", packs_dir)  # same for simplicity
    # AGG_DIR still needs real parquet files for DuckDB tools — handled per test


# ---------------------------------------------------------------------------
# get_case_summary
# ---------------------------------------------------------------------------

class TestGetCaseSummary:
    def test_returns_dict(self):
        result = get_case_summary.invoke({})
        assert result["case"] == "Test Case"
        assert result["dataset"]["total_rows"] == 1000

    def test_has_source_field(self):
        result = get_case_summary.invoke({})
        assert "source" in result


# ---------------------------------------------------------------------------
# get_top_ips
# ---------------------------------------------------------------------------

class TestGetTopIps:
    def test_returns_top_n(self):
        result = get_top_ips.invoke({"n": 2})
        assert result["count"] == 2
        ips = [p["ip"] for p in result["top_ips"]]
        assert ips == ["10.0.0.1", "10.0.0.2"]  # sorted by total_req desc

    def test_default_n(self):
        result = get_top_ips.invoke({})
        assert result["count"] == 3  # all IPs fit within default n=20

    def test_has_source(self):
        result = get_top_ips.invoke({"n": 1})
        assert "source" in result


# ---------------------------------------------------------------------------
# get_ip_profile
# ---------------------------------------------------------------------------

class TestGetIpProfile:
    def test_found(self):
        result = get_ip_profile.invoke({"ip": "10.0.0.1"})
        assert result["ip"] == "10.0.0.1"
        assert result["cluster"] == "A"

    def test_not_found(self):
        result = get_ip_profile.invoke({"ip": "99.99.99.99"})
        assert "error" in result

    def test_has_source(self):
        result = get_ip_profile.invoke({"ip": "10.0.0.1"})
        assert "source" in result


# ---------------------------------------------------------------------------
# get_status_by_ip
# ---------------------------------------------------------------------------

class TestGetStatusByIp:
    def test_duckdb_query(self, packs_dir, monkeypatch):
        """Write a tiny status parquet and query it."""
        import polars as pl

        sbi_path = packs_dir / "status_by_ip.parquet"
        pl.DataFrame({
            "source_ip": ["10.0.0.1", "10.0.0.1", "10.0.0.2"],
            "http_staus": ["200", "201", "200"],
            "count": [10, 5, 20],
        }).write_parquet(sbi_path)

        monkeypatch.setattr("faro.agent.tools.AGG_DIR", packs_dir)

        result = get_status_by_ip.invoke({"ip": "10.0.0.1"})
        assert result["ip"] == "10.0.0.1"
        assert len(result["status_distribution"]) == 2
        assert result["status_distribution"][0] == {"status": "200", "count": 10}
        assert "source" in result

    def test_ip_not_found(self, packs_dir, monkeypatch):
        import polars as pl
        sbi_path = packs_dir / "status_by_ip.parquet"
        pl.DataFrame({
            "source_ip": ["10.0.0.1"], "http_staus": ["200"], "count": [1]
        }).write_parquet(sbi_path)
        monkeypatch.setattr("faro.agent.tools.AGG_DIR", packs_dir)

        result = get_status_by_ip.invoke({"ip": "99.99.99.99"})
        assert result["status_distribution"] == []


# ---------------------------------------------------------------------------
# get_ip_enrichment
# ---------------------------------------------------------------------------

class TestGetIpEnrichment:
    def test_cache_hit(self, packs_dir):
        (packs_dir / "10.0.0.1.json").write_text(json.dumps({
            "ip": "10.0.0.1", "ipinfo": {"country": "BR"}, "abuseipdb": {},
        }))
        result = get_ip_enrichment.invoke({"ip": "10.0.0.1"})
        assert result["enrichment"]["ipinfo"]["country"] == "BR"

    def test_cache_miss(self):
        result = get_ip_enrichment.invoke({"ip": "99.99.99.99"})
        assert result["enrichment"] == {}

    def test_ip_field_removed_from_enrichment(self, packs_dir):
        """The 'ip' key inside the cached dict must be stripped."""
        (packs_dir / "10.0.0.1.json").write_text(json.dumps({
            "ip": "10.0.0.1", "ipinfo": {"country": "BR"},
        }))
        result = get_ip_enrichment.invoke({"ip": "10.0.0.1"})
        assert "ip" not in result["enrichment"]


# ---------------------------------------------------------------------------
# get_cluster_summary
# ---------------------------------------------------------------------------

class TestGetClusterSummary:
    def test_cluster_a(self):
        result = get_cluster_summary.invoke({"cluster": "A"})
        assert result["label"] == "A label"
        assert result["ip_count"] == 1

    def test_cluster_b(self):
        result = get_cluster_summary.invoke({"cluster": "B"})
        assert result["blast_radius"] == 30

    def test_invalid_cluster(self):
        result = get_cluster_summary.invoke({"cluster": "C"})
        assert "error" in result

    def test_source_present(self):
        result = get_cluster_summary.invoke({"cluster": "A"})
        assert "source" in result


# ---------------------------------------------------------------------------
# get_timeline
# ---------------------------------------------------------------------------

class TestGetTimeline:
    def test_returns_events(self):
        result = get_timeline.invoke({})
        assert result["total_events"] == 2
        assert len(result["events"]) == 2

    def test_has_source(self):
        result = get_timeline.invoke({})
        assert "source" in result


# ---------------------------------------------------------------------------
# query_aggregate_sql
# ---------------------------------------------------------------------------

class TestQueryAggregateSql:
    def test_select_allowed(self):
        result = query_aggregate_sql.invoke({
            "sql": "SELECT 1 AS num, 'hello' AS greeting"
        })
        assert result["columns"] == ["num", "greeting"]
        assert result["rows"][0][0] == 1
        assert result["row_count"] == 1

    def test_insert_rejected(self):
        with pytest.raises(ValueError, match="Only SELECT"):
            query_aggregate_sql.invoke({"sql": "INSERT INTO foo VALUES (1)"})

    def test_update_rejected(self):
        with pytest.raises(ValueError, match="Only SELECT"):
            query_aggregate_sql.invoke({"sql": "UPDATE foo SET x=1"})

    def test_delete_rejected(self):
        with pytest.raises(ValueError, match="Only SELECT"):
            query_aggregate_sql.invoke({"sql": "DELETE FROM foo"})

    def test_drop_rejected(self):
        with pytest.raises(ValueError, match="Only SELECT"):
            query_aggregate_sql.invoke({"sql": "DROP TABLE foo"})

    def test_alter_rejected(self):
        with pytest.raises(ValueError, match="Only SELECT"):
            query_aggregate_sql.invoke({"sql": "ALTER TABLE foo ADD COLUMN x INT"})

    def test_create_rejected(self):
        with pytest.raises(ValueError, match="Only SELECT"):
            query_aggregate_sql.invoke({"sql": "CREATE TABLE foo (x INT)"})

    def test_select_case_insensitive(self):
        result = query_aggregate_sql.invoke({"sql": "select 42"})
        assert result["rows"][0][0] == 42

    def test_leading_whitespace(self):
        result = query_aggregate_sql.invoke({"sql": "   \n  SELECT 7"})
        assert result["rows"][0][0] == 7

    def test_parquet_read(self, packs_dir, monkeypatch):
        """SELECT from an actual parquet file via DuckDB."""
        import polars as pl
        p = packs_dir / "test.parquet"
        pl.DataFrame({"x": [1, 2, 3], "y": ["a", "b", "c"]}).write_parquet(p)
        result = query_aggregate_sql.invoke({
            "sql": f"SELECT * FROM read_parquet('{p}') ORDER BY x"
        })
        assert result["row_count"] == 3
        assert result["columns"] == ["x", "y"]

    def test_source_field(self):
        result = query_aggregate_sql.invoke({"sql": "SELECT 1"})
        assert "source" in result


# ---------------------------------------------------------------------------
# Tool metadata
# ---------------------------------------------------------------------------

class TestToolMetadata:
    def test_all_tools_have_names(self):
        tools = [
            get_case_summary, get_top_ips, get_ip_profile, get_status_by_ip,
            get_ip_enrichment, get_cluster_summary, get_timeline,
            query_aggregate_sql,
        ]
        for t in tools:
            assert t.name, f"{t} has no name"
            assert t.description, f"{t} has no description"
