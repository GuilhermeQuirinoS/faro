"""Unit tests for faro.forensics.metrics — small hand-computed fixture.

Every expected value in this file was computed MANUALLY from the fixture
below.  If a test fails, the code is wrong, not the expected value.
"""

from __future__ import annotations

import tempfile
from pathlib import Path

import polars as pl
import pytest

from faro.forensics.metrics import (
    export_all,
    most_affected_site,
    status_by_ip,
    temporal_volume,
    top_authtokens,
    top_ips,
    unique_invoices,
)


# ---------------------------------------------------------------------------
# Fixture — 15 rows, 4 IPs, 3 sites, 3 tokens, 10 invoice IDs, 2 dates
# ---------------------------------------------------------------------------
#
#  IP           Status  Site     Token      Invoice  Date
#  ───────────  ──────  ───────  ─────────  ───────  ──────────
#  10.0.0.1     200     MeliBR   TOK-A      1001     2025-10-01
#  10.0.0.1     200     MeliBR   TOK-A      1002     2025-10-01
#  10.0.0.1     201     MeliBR   TOK-A      1003     2025-10-01
#  10.0.0.2     200     MeliMX   TOK-B      1001     2025-10-01
#  10.0.0.2     200     MeliMX   TOK-B      1004     2025-10-01
#  10.0.0.2     400     MeliMX   TOK-B      1005     2025-10-02
#  10.0.0.3     200     MeliBR   TOK-A      1006     2025-10-02
#  10.0.0.3     200     MeliBR   TOK-A      1007     2025-10-02
#  10.0.0.3     200     MeliBR   TOK-A      1008     2025-10-02
#  10.0.0.3     304     MeliBR   TOK-A      1009     2025-10-02
#  10.0.0.4     200     MeliAR   TOK-C      1010     2025-10-02
#  10.0.0.4     200     MeliAR   TOK-C      1001     2025-10-02
#  10.0.0.4     200     MeliAR   TOK-C      1002     2025-10-02
#  10.0.0.4     401     MeliAR   TOK-C      1003     2025-10-02
#  10.0.0.4     200     MeliAR   TOK-C      1004     2025-10-02
#
# Hand-computed aggregates:
#   top_ips (3):        10.0.0.4=5, 10.0.0.3=4, 10.0.0.1=3, 10.0.0.2=3
#   status_by_ip:       10.0.0.1→200×2,201×1  10.0.0.2→200×2,400×1
#                       10.0.0.3→200×3,304×1  10.0.0.4→200×4,401×1
#   top_authtokens (3): TOK-A=7, TOK-C=5, TOK-B=3  → TOK-A first
#   unique_invoices:    10 (1001–1010)
#   most_affected_site: MeliBR=7, MeliAR=5, MeliMX=3
#   temporal_date:      2025-10-01=5, 2025-10-02=10
#   temporal_hour:      all hour=0 (no hour variation in fixture)

@pytest.fixture(scope="module")
def fixture_lf() -> pl.LazyFrame:
    """Build the 15-row fixture as a LazyFrame."""
    data = {
        "timestamp": ["2025-10-01T00:00"] * 15,
        "http_staus": [
            "200", "200", "201", "200", "200", "400",
            "200", "200", "200", "304", "200", "200",
            "200", "401", "200",
        ],
        "http_host": ["mercadolibre.com"] * 15,
        "http_uri": ["/invoices/search"] * 15,
        "http_method": ["GET"] * 15,
        "http_referer": [""] * 15,
        "http_user_agent": ["test"] * 15,
        "source_ip": [
            "10.0.0.1", "10.0.0.1", "10.0.0.1",
            "10.0.0.2", "10.0.0.2", "10.0.0.2",
            "10.0.0.3", "10.0.0.3", "10.0.0.3", "10.0.0.3",
            "10.0.0.4", "10.0.0.4", "10.0.0.4", "10.0.0.4", "10.0.0.4",
        ],
        "endpoint": ["/invoices/search"] * 15,
        "invoice_id": [
            "1001", "1002", "1003", "1001", "1004", "1005",
            "1006", "1007", "1008", "1009", "1010", "1001",
            "1002", "1003", "1004",
        ],
        "site_id": [
            "MeliBR", "MeliBR", "MeliBR",
            "MeliMX", "MeliMX", "MeliMX",
            "MeliBR", "MeliBR", "MeliBR", "MeliBR",
            "MeliAR", "MeliAR", "MeliAR", "MeliAR", "MeliAR",
        ],
        "authtoken": [
            "TOK-A", "TOK-A", "TOK-A",
            "TOK-B", "TOK-B", "TOK-B",
            "TOK-A", "TOK-A", "TOK-A", "TOK-A",
            "TOK-C", "TOK-C", "TOK-C", "TOK-C", "TOK-C",
        ],
        "date": [
            "2025-10-01", "2025-10-01", "2025-10-01",
            "2025-10-01", "2025-10-01", "2025-10-02",
            "2025-10-02", "2025-10-02", "2025-10-02", "2025-10-02",
            "2025-10-02", "2025-10-02", "2025-10-02", "2025-10-02", "2025-10-02",
        ],
        "hour": [0] * 15,
    }
    return (
        pl.DataFrame(data)
        .with_columns(pl.col("date").str.to_date())  # proper Date type
        .with_columns(pl.col("hour").cast(pl.Int8))
        .lazy()
    )


# ---------------------------------------------------------------------------
# top_ips
# ---------------------------------------------------------------------------

class TestTopIps:
    def test_returns_correct_order(self, fixture_lf: pl.LazyFrame) -> None:
        df = top_ips(fixture_lf, n=4)
        ips = df["source_ip"].to_list()
        counts = df["requests"].to_list()
        # 10.0.0.4=5, 10.0.0.3=4, then 10.0.0.1/10.0.0.2 both =3
        assert ips[0] == "10.0.0.4"
        assert counts[0] == 5
        assert ips[1] == "10.0.0.3"
        assert counts[1] == 4
        # .2 and .1 are tied at 3 — order among ties is not guaranteed
        assert set(ips[2:]) == {"10.0.0.1", "10.0.0.2"}

    def test_n_limit(self, fixture_lf: pl.LazyFrame) -> None:
        df = top_ips(fixture_lf, n=2)
        assert len(df) == 2

    def test_default_n(self, fixture_lf: pl.LazyFrame) -> None:
        df = top_ips(fixture_lf)  # default n=20, fixture has only 4 IPs
        assert len(df) == 4


# ---------------------------------------------------------------------------
# status_by_ip
# ---------------------------------------------------------------------------

class TestStatusByIp:
    def test_long_format(self, fixture_lf: pl.LazyFrame) -> None:
        df = status_by_ip(fixture_lf)
        assert list(df.columns) == ["source_ip", "http_staus", "count"]

    def test_ip_1_statuses(self, fixture_lf: pl.LazyFrame) -> None:
        df = status_by_ip(fixture_lf)
        ip1 = df.filter(pl.col("source_ip") == "10.0.0.1")
        assert ip1.filter(pl.col("http_staus") == "200")["count"].item() == 2
        assert ip1.filter(pl.col("http_staus") == "201")["count"].item() == 1

    def test_ip_4_statuses(self, fixture_lf: pl.LazyFrame) -> None:
        df = status_by_ip(fixture_lf)
        ip4 = df.filter(pl.col("source_ip") == "10.0.0.4")
        assert ip4.filter(pl.col("http_staus") == "200")["count"].item() == 4
        assert ip4.filter(pl.col("http_staus") == "401")["count"].item() == 1

    def test_total_counts_sum_to_fixture_size(self, fixture_lf: pl.LazyFrame) -> None:
        df = status_by_ip(fixture_lf)
        assert df["count"].sum() == 15


# ---------------------------------------------------------------------------
# top_authtokens
# ---------------------------------------------------------------------------

class TestTopAuthtokens:
    def test_returns_correct_order(self, fixture_lf: pl.LazyFrame) -> None:
        df = top_authtokens(fixture_lf, n=3)
        tokens = df["authtoken"].to_list()
        counts = df["requests"].to_list()
        assert tokens[0] == "TOK-A"
        assert counts[0] == 7
        assert tokens[1] == "TOK-C"
        assert counts[1] == 5
        assert tokens[2] == "TOK-B"
        assert counts[2] == 3

    def test_n_limit(self, fixture_lf: pl.LazyFrame) -> None:
        df = top_authtokens(fixture_lf, n=1)
        assert len(df) == 1
        assert df["authtoken"][0] == "TOK-A"


# ---------------------------------------------------------------------------
# unique_invoices
# ---------------------------------------------------------------------------

class TestUniqueInvoices:
    def test_returns_int(self, fixture_lf: pl.LazyFrame) -> None:
        result = unique_invoices(fixture_lf)
        assert isinstance(result, int)

    def test_counts_distinct_correctly(self, fixture_lf: pl.LazyFrame) -> None:
        result = unique_invoices(fixture_lf)
        # Invoices 1001–1010 = 10 distinct
        assert result == 10


# ---------------------------------------------------------------------------
# most_affected_site
# ---------------------------------------------------------------------------

class TestMostAffectedSite:
    def test_order(self, fixture_lf: pl.LazyFrame) -> None:
        df = most_affected_site(fixture_lf)
        sites = df["site_id"].to_list()
        counts = df["requests"].to_list()
        assert sites[0] == "MeliBR"
        assert counts[0] == 7
        assert sites[1] == "MeliAR"
        assert counts[1] == 5
        assert sites[2] == "MeliMX"
        assert counts[2] == 3

    def test_all_sites_present(self, fixture_lf: pl.LazyFrame) -> None:
        df = most_affected_site(fixture_lf)
        assert set(df["site_id"].to_list()) == {"MeliBR", "MeliMX", "MeliAR"}


# ---------------------------------------------------------------------------
# temporal_volume
# ---------------------------------------------------------------------------

class TestTemporalVolume:
    def test_by_date(self, fixture_lf: pl.LazyFrame) -> None:
        df = temporal_volume(fixture_lf, by="date")
        assert list(df.columns) == ["date", "requests"]
        assert len(df) == 2
        # Oct 1 = 5 rows, Oct 2 = 10 rows
        import datetime as _dt
        d1 = df.filter(pl.col("date") == _dt.date(2025, 10, 1))
        d2 = df.filter(pl.col("date") == _dt.date(2025, 10, 2))
        assert d1["requests"].item() == 5
        assert d2["requests"].item() == 10

    def test_by_hour(self, fixture_lf: pl.LazyFrame) -> None:
        df = temporal_volume(fixture_lf, by="hour")
        assert list(df.columns) == ["hour", "requests"]
        assert len(df) == 1
        assert df["hour"][0] == 0
        assert df["requests"][0] == 15

    def test_invalid_by_raises(self, fixture_lf: pl.LazyFrame) -> None:
        with pytest.raises(ValueError, match="must be 'date' or 'hour'"):
            temporal_volume(fixture_lf, by="minute")

    def test_sorted_ascending(self, fixture_lf: pl.LazyFrame) -> None:
        df = temporal_volume(fixture_lf, by="date")
        dates = df["date"].to_list()
        assert dates == sorted(dates)


# ---------------------------------------------------------------------------
# export_all
# ---------------------------------------------------------------------------

class TestExportAll:
    def test_creates_files(self, fixture_lf: pl.LazyFrame) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            result = export_all(fixture_lf, out_dir=tmp)

            expected_names = [
                "top_ips", "status_by_ip", "top_authtokens",
                "most_affected_site", "temporal_date", "temporal_hour",
                "unique_invoices",
            ]
            for name in expected_names:
                assert name in result, f"missing {name} in result"
                assert result[name].exists(), f"{name} file not written"

    def test_unique_invoices_is_json(self, fixture_lf: pl.LazyFrame) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            result = export_all(fixture_lf, out_dir=tmp)
            import json
            data = json.loads(result["unique_invoices"].read_text())
            assert data["unique_invoices"] == 10

    def test_parquet_files_readable(self, fixture_lf: pl.LazyFrame) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            result = export_all(fixture_lf, out_dir=tmp)
            for name, path in result.items():
                if path.suffix == ".parquet":
                    df = pl.read_parquet(path)
                    assert len(df) > 0, f"{name} parquet is empty"

    def test_csv_files_readable(self, fixture_lf: pl.LazyFrame) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            result = export_all(fixture_lf, out_dir=tmp)
            for name, path in result.items():
                if path.suffix != ".parquet":
                    continue  # unique_invoices is .json, not parquet
                csv_path = Path(str(path).replace(".parquet", ".csv"))
                if csv_path.exists():
                    df = pl.read_csv(csv_path)
                    assert len(df) > 0, f"{name} csv is empty"


# ---------------------------------------------------------------------------
# Endpoint filter — verify that non-billing rows are excluded
# ---------------------------------------------------------------------------

class TestEndpointFilter:
    def test_non_billing_excluded(self) -> None:
        """Rows with endpoint != /invoices/search must be ignored."""
        df = pl.DataFrame({
            "endpoint": ["/invoices/search", "/other", "/invoices/search"],
            "source_ip": ["1.1.1.1", "2.2.2.2", "1.1.1.1"],
            "invoice_id": ["A", "B", "C"],
            "site_id": ["X", "Y", "X"],
            "authtoken": ["t1", "t2", "t1"],
            "date": ["2025-10-01"] * 3,
            "hour": [0] * 3,
        })
        lf = df.lazy()

        assert top_ips(lf)["requests"].sum() == 2
        assert unique_invoices(lf) == 2  # A, C — B excluded
        assert most_affected_site(lf)["requests"].sum() == 2
