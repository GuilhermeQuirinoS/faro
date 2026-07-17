"""Unit tests for faro.forensics.parse — proves YYYY-DD-MM correctness.

CRITICAL: ``2025-01-12T00:16`` MUST parse as **1 December 2025**, not 12 January.
"""

from __future__ import annotations

import tempfile
from pathlib import Path

import polars as pl
import pytest

from faro.forensics.ingest import EXPECTED_COLUMNS, scan_raw
from faro.forensics.parse import TS_FORMAT, add_time_parts, parse_timestamp


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

VALID_HEADER = ",".join(EXPECTED_COLUMNS)


def _make_csv(path: Path, timestamps: list[str]) -> None:
    """Write a minimal CSV with just the timestamp column filled."""
    lines = [VALID_HEADER]
    for ts in timestamps:
        row = [
            ts,                # timestamp
            "200",             # http_staus
            "mercadolibre.com",
            "/invoices/search",
            "GET",
            "",
            "Mozilla/5.0",
            "10.0.0.1",
        ]
        lines.append(",".join(row))
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


# ---------------------------------------------------------------------------
# parse_timestamp
# ---------------------------------------------------------------------------

class TestParseTimestamp:
    """Tests for parse_timestamp()."""

    # -- smoke tests ----------------------------------------------------------

    def test_adds_ts_and_ts_malformed_columns(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            csv = Path(tmp) / "test.csv"
            _make_csv(csv, ["2025-01-12T00:16"])

            lf = scan_raw(csv)
            result = parse_timestamp(lf)
            cols = result.collect_schema().names()
            assert "ts" in cols
            assert "ts_malformed" in cols

    def test_ts_column_is_datetime(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            csv = Path(tmp) / "test.csv"
            _make_csv(csv, ["2025-01-12T00:16"])

            lf = scan_raw(csv)
            df = parse_timestamp(lf).collect()
            assert df["ts"].dtype == pl.Datetime("us")

    # -- YYYY-DD-MM correctness (the core acceptance criteria) ----------------

    def test_january_12_becomes_december_1(self) -> None:
        """2025-01-12T00:16 MUST be 1 December 2025, NOT 12 January."""
        with tempfile.TemporaryDirectory() as tmp:
            csv = Path(tmp) / "test.csv"
            _make_csv(csv, ["2025-01-12T00:16"])

            lf = scan_raw(csv)
            df = parse_timestamp(lf).collect()
            ts = df["ts"][0]

            assert ts.year == 2025
            assert ts.month == 12, f"expected month=12 (Dec), got {ts.month}"
            assert ts.day == 1, f"expected day=1, got {ts.day}"
            assert ts.hour == 0
            assert ts.minute == 16

    def test_december_31_end_of_year(self) -> None:
        """2025-31-12T23:59 MUST be 31 December 2025."""
        with tempfile.TemporaryDirectory() as tmp:
            csv = Path(tmp) / "test.csv"
            _make_csv(csv, ["2025-31-12T23:59"])

            lf = scan_raw(csv)
            df = parse_timestamp(lf).collect()
            ts = df["ts"][0]

            assert ts.year == 2025
            assert ts.month == 12
            assert ts.day == 31
            assert ts.hour == 23
            assert ts.minute == 59

    def test_october_1_is_correct(self) -> None:
        """2025-01-10T08:00 MUST be 1 October 2025."""
        with tempfile.TemporaryDirectory() as tmp:
            csv = Path(tmp) / "test.csv"
            _make_csv(csv, ["2025-01-10T08:00"])

            lf = scan_raw(csv)
            df = parse_timestamp(lf).collect()
            ts = df["ts"][0]

            assert ts.month == 10
            assert ts.day == 1

    # -- min / max date range (Oct–Dec 2025) ----------------------------------

    def test_date_range_is_october_to_december_2025(self) -> None:
        """A fixture spanning the full dataset timeline must land in Q4 2025."""
        with tempfile.TemporaryDirectory() as tmp:
            csv = Path(tmp) / "test.csv"
            _make_csv(csv, [
                "2025-01-10T00:00",   # 1 Oct
                "2025-15-11T12:30",   # 15 Nov
                "2025-31-12T23:59",   # 31 Dec
                "2025-15-10T06:00",   # 15 Oct
            ])

            lf = scan_raw(csv)
            df = parse_timestamp(lf).collect()

            assert df["ts"].min().month == 10  # earliest is October
            assert df["ts"].max().month == 12  # latest is December
            assert df["ts"].min().year == 2025
            assert df["ts"].max().year == 2025

    # -- malformed handling ---------------------------------------------------

    def test_malformed_string_marks_flag_true(self) -> None:
        """An unparseable timestamp must set ts_malformed=True, not crash."""
        with tempfile.TemporaryDirectory() as tmp:
            csv = Path(tmp) / "test.csv"
            _make_csv(csv, [
                "2025-01-12T00:16",   # valid
                "not-a-timestamp",    # malformed
                "2025-31-12T23:59",   # valid
            ])

            lf = scan_raw(csv)
            df = parse_timestamp(lf).collect()

            assert df["ts_malformed"][0] is False  # valid
            assert df["ts_malformed"][1] is True   # malformed string
            assert df["ts_malformed"][2] is False  # valid

            # Malformed row has null ts
            assert df["ts"][1] is None

    def test_malformed_does_not_crash_pipeline(self) -> None:
        """Even with 100% malformed data, the function must not raise."""
        with tempfile.TemporaryDirectory() as tmp:
            csv = Path(tmp) / "test.csv"
            _make_csv(csv, ["garbage", "also_bad", "nope"])

            lf = scan_raw(csv)
            df = parse_timestamp(lf).collect()  # must not raise

            assert df["ts_malformed"].all()
            assert df["ts"].null_count() == 3

    def test_empty_timestamp_field_is_null(self) -> None:
        """An empty CSV field becomes Polars null, so nothing to parse."""
        with tempfile.TemporaryDirectory() as tmp:
            csv = Path(tmp) / "test.csv"
            _make_csv(csv, [""])

            lf = scan_raw(csv)
            df = parse_timestamp(lf).collect()

            assert df["ts"][0] is None
            # Empty CSV field is null — not malformed, just absent
            assert df["ts_malformed"][0] is False

    # -- column name override -------------------------------------------------

    def test_custom_column_name(self) -> None:
        """parse_timestamp must work with a non-default column name."""
        with tempfile.TemporaryDirectory() as tmp:
            csv = Path(tmp) / "test.csv"
            _make_csv(csv, ["2025-01-12T00:16"])

            lf = scan_raw(csv)
            # rename the column, then parse with the custom name
            lf = lf.rename({"timestamp": "raw_ts"})
            df = parse_timestamp(lf, col="raw_ts").collect()

            assert df["ts"][0].month == 12
            assert df["ts"][0].day == 1

    # -- multiple rows ordering -----------------------------------------------

    def test_row_order_preserved(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            csv = Path(tmp) / "test.csv"
            _make_csv(csv, [
                "2025-01-10T00:00",   # Oct 1
                "2025-01-11T00:00",   # Nov 1
                "2025-01-12T00:00",   # Dec 1
            ])

            lf = scan_raw(csv)
            df = parse_timestamp(lf).collect()

            assert df["ts"][0].month == 10
            assert df["ts"][1].month == 11
            assert df["ts"][2].month == 12


# ---------------------------------------------------------------------------
# add_time_parts
# ---------------------------------------------------------------------------

class TestAddTimeParts:
    """Tests for add_time_parts()."""

    def test_adds_date_hour_weekday_columns(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            csv = Path(tmp) / "test.csv"
            _make_csv(csv, ["2025-01-12T00:16"])

            lf = scan_raw(csv)
            df = parse_timestamp(lf).pipe(add_time_parts).collect()

            assert "date" in df.columns
            assert "hour" in df.columns
            assert "weekday" in df.columns

    def test_date_is_date_type(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            csv = Path(tmp) / "test.csv"
            _make_csv(csv, ["2025-01-12T00:16"])

            lf = scan_raw(csv)
            df = parse_timestamp(lf).pipe(add_time_parts).collect()
            assert df["date"].dtype == pl.Date

    def test_hour_is_int8(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            csv = Path(tmp) / "test.csv"
            _make_csv(csv, ["2025-01-12T14:30"])

            lf = scan_raw(csv)
            df = parse_timestamp(lf).pipe(add_time_parts).collect()
            assert df["hour"].dtype == pl.Int8
            assert df["hour"][0] == 14

    def test_weekday_is_int8(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            csv = Path(tmp) / "test.csv"
            _make_csv(csv, ["2025-01-12T00:16"])

            lf = scan_raw(csv)
            df = parse_timestamp(lf).pipe(add_time_parts).collect()
            assert df["weekday"].dtype == pl.Int8

    def test_weekday_values(self) -> None:
        """2025-12-01 is a Monday (Polars weekday=1)."""
        with tempfile.TemporaryDirectory() as tmp:
            csv = Path(tmp) / "test.csv"
            _make_csv(csv, [
                "2025-01-12T00:00",   # Monday    Dec  1, 2025
                "2025-02-12T00:00",   # Tuesday   Dec  2
                "2025-03-12T00:00",   # Wednesday Dec  3
                "2025-04-12T00:00",   # Thursday  Dec  4
                "2025-05-12T00:00",   # Friday    Dec  5
                "2025-06-12T00:00",   # Saturday  Dec  6
                "2025-07-12T00:00",   # Sunday    Dec  7
            ])

            lf = scan_raw(csv)
            df = parse_timestamp(lf).pipe(add_time_parts).collect()

            weekdays = df["weekday"].to_list()
            assert weekdays == [1, 2, 3, 4, 5, 6, 7], f"got {weekdays}"

    def test_date_values_match_ts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            csv = Path(tmp) / "test.csv"
            _make_csv(csv, [
                "2025-01-10T08:00",   # Oct  1
                "2025-15-11T12:00",   # Nov 15
                "2025-31-12T20:00",   # Dec 31
            ])

            lf = scan_raw(csv)
            df = parse_timestamp(lf).pipe(add_time_parts).collect()

            import datetime as _dt

            assert df["date"][0] == _dt.date(2025, 10, 1)
            assert df["date"][1] == _dt.date(2025, 11, 15)
            assert df["date"][2] == _dt.date(2025, 12, 31)

    def test_hour_0_to_23_range(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            csv = Path(tmp) / "test.csv"
            _make_csv(csv, [
                "2025-01-12T00:00",
                "2025-01-12T23:59",
            ])

            lf = scan_raw(csv)
            df = parse_timestamp(lf).pipe(add_time_parts).collect()

            assert df["hour"][0] == 0
            assert df["hour"][1] == 23

    def test_malformed_ts_has_null_time_parts(self) -> None:
        """When ts is null, date/hour/weekday should also be null."""
        with tempfile.TemporaryDirectory() as tmp:
            csv = Path(tmp) / "test.csv"
            _make_csv(csv, ["bad-date"])

            lf = scan_raw(csv)
            df = parse_timestamp(lf).pipe(add_time_parts).collect()

            assert df["date"][0] is None
            assert df["hour"][0] is None
            assert df["weekday"][0] is None

    def test_lazy_evaluation_chain(self) -> None:
        """All functions must compose without triggering eager evaluation."""
        with tempfile.TemporaryDirectory() as tmp:
            csv = Path(tmp) / "test.csv"
            _make_csv(csv, ["2025-01-12T00:16"])

            lf = scan_raw(csv)
            lf = parse_timestamp(lf)
            lf = add_time_parts(lf)

            # Still lazy — no collect() called yet
            assert isinstance(lf, pl.LazyFrame)

            df = lf.collect()
            assert len(df) == 1
            assert df["date"][0] is not None


# ---------------------------------------------------------------------------
# TS_FORMAT constant
# ---------------------------------------------------------------------------

class TestTsFormat:
    """Verify the format string itself."""

    def test_format_is_ydd_m(self) -> None:
        assert TS_FORMAT == "%Y-%d-%mT%H:%M"

    def test_naive_ymd_would_be_wrong(self) -> None:
        """Prove that %Y-%m-%d parses the date incorrectly."""
        import datetime as dt_mod
        naive = dt_mod.datetime.strptime("2025-01-12T00:16", "%Y-%m-%dT%H:%M")
        # Naive says January 12 — wrong!
        assert naive.month == 1
        assert naive.day == 12

        correct = dt_mod.datetime.strptime("2025-01-12T00:16", TS_FORMAT)
        assert correct.month == 12
        assert correct.day == 1
