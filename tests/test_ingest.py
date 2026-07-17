"""Unit tests for faro.forensics.ingest — uses small in-memory/temp CSVs."""

from __future__ import annotations

import tempfile
from pathlib import Path

import polars as pl
import pytest

from faro.forensics.ingest import (
    EXPECTED_COLUMNS,
    _count_data_lines,
    integrity_report,
    scan_raw,
    validate_schema,
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _write_csv(path: Path, lines: list[str]) -> None:
    """Write a list of CSV lines (including header) to *path*."""
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


VALID_HEADER = ",".join(EXPECTED_COLUMNS)


def _make_row(**overrides: str) -> str:
    """Build a valid CSV data row with sensible defaults."""
    defaults = {
        "timestamp": "2025-01-12T00:16:00",
        "http_staus": "200",
        "http_host": "mercadolibre.com",
        "http_uri": "/invoices/search?invoice_id=123&site_id=MLB&authtoken=ATUSER-ID-1",
        "http_method": "GET",
        "http_referer": "https://mercadolibre.com/billing",
        "http_user_agent": "Mozilla/5.0",
        "source_ip": "10.0.0.1",
    }
    defaults.update(overrides)
    return ",".join(defaults[k] for k in EXPECTED_COLUMNS)


# ---------------------------------------------------------------------------
# scan_raw
# ---------------------------------------------------------------------------

class TestScanRaw:
    """Tests for scan_raw()."""

    def test_returns_lazy_frame(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            csv = Path(tmp) / "test.csv"
            _write_csv(csv, [VALID_HEADER, _make_row(), _make_row()])

            lf = scan_raw(csv)
            assert isinstance(lf, pl.LazyFrame)

    def test_all_columns_present(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            csv = Path(tmp) / "test.csv"
            _write_csv(csv, [VALID_HEADER, _make_row(), _make_row()])

            lf = scan_raw(csv)
            assert lf.collect_schema().names() == EXPECTED_COLUMNS

    def test_all_string_dtype(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            csv = Path(tmp) / "test.csv"
            _write_csv(csv, [VALID_HEADER, _make_row(), _make_row()])

            lf = scan_raw(csv)
            for dtype in lf.collect_schema().dtypes():
                assert dtype == pl.String, f"expected pl.String, got {dtype}"

    def test_rows_parsed_correctly(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            csv = Path(tmp) / "test.csv"
            _write_csv(csv, [VALID_HEADER, _make_row(), _make_row(), _make_row()])

            lf = scan_raw(csv)
            df = lf.collect()
            assert len(df) == 3

    def test_mojibake_tolerance(self) -> None:
        """Ê character from Latin-1/UTF-8 corruption should not crash."""
        with tempfile.TemporaryDirectory() as tmp:
            csv = Path(tmp) / "test.csv"
            _write_csv(
                csv,
                [
                    VALID_HEADER,
                    _make_row(http_user_agent="Mozilla/5.0 Ê special"),
                    _make_row(),
                ],
            )

            lf = scan_raw(csv)
            df = lf.collect()
            assert len(df) == 2
            assert "Ê" in df["http_user_agent"][0]


# ---------------------------------------------------------------------------
# validate_schema
# ---------------------------------------------------------------------------

class TestValidateSchema:
    """Tests for validate_schema()."""

    def test_passes_on_valid_schema(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            csv = Path(tmp) / "test.csv"
            _write_csv(csv, [VALID_HEADER, _make_row()])

            lf = scan_raw(csv)
            validate_schema(lf)  # should not raise

    def test_raises_on_wrong_columns(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            csv = Path(tmp) / "test.csv"
            wrong_header = "a,b,c,d,e,f,g,h"
            _write_csv(csv, [wrong_header, "1,2,3,4,5,6,7,8"])

            lf = scan_raw(csv)
            with pytest.raises(ValueError, match="does not match"):
                validate_schema(lf)

    def test_raises_on_extra_column(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            csv = Path(tmp) / "test.csv"
            extra_header = VALID_HEADER + ",extra_col"
            _write_csv(csv, [extra_header, _make_row() + ",extra_val"])

            lf = scan_raw(csv)
            with pytest.raises(ValueError, match="does not match"):
                validate_schema(lf)

    def test_raises_on_missing_column(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            csv = Path(tmp) / "test.csv"
            short_header = ",".join(EXPECTED_COLUMNS[:6])
            _write_csv(csv, [short_header, "a,b,c,d,e,f"])

            lf = scan_raw(csv)
            with pytest.raises(ValueError, match="does not match"):
                validate_schema(lf)

    def test_error_message_shows_both_schemas(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            csv = Path(tmp) / "test.csv"
            _write_csv(csv, ["foo,bar,baz,qux,quux,corge,grault,garply", "1,2,3,4,5,6,7,8"])

            lf = scan_raw(csv)
            with pytest.raises(ValueError) as exc_info:
                validate_schema(lf)
            msg = str(exc_info.value)
            assert "Expected" in msg
            assert "Got" in msg
            assert "foo" in msg


# ---------------------------------------------------------------------------
# integrity_report
# ---------------------------------------------------------------------------

class TestIntegrityReport:
    """Tests for integrity_report()."""

    def test_correct_row_count(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            csv = Path(tmp) / "test.csv"
            rows = [_make_row() for _ in range(7)]
            _write_csv(csv, [VALID_HEADER] + rows)

            report = integrity_report(csv)
            assert report["rows"] == 7
            assert report["malformed_rows"] == 0

    def test_columns_match_expected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            csv = Path(tmp) / "test.csv"
            _write_csv(csv, [VALID_HEADER, _make_row()])

            report = integrity_report(csv)
            assert report["columns"] == EXPECTED_COLUMNS

    def test_sha256_present_and_64_hex(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            csv = Path(tmp) / "test.csv"
            _write_csv(csv, [VALID_HEADER, _make_row()])

            report = integrity_report(csv)
            h = report["file_sha256"]
            assert len(h) == 64
            assert all(c in "0123456789abcdef" for c in h)

    def test_known_sha256(self) -> None:
        """Deterministic hash for known content."""
        with tempfile.TemporaryDirectory() as tmp:
            csv = Path(tmp) / "test.csv"
            content = f"{VALID_HEADER}\n{_make_row()}\n"
            csv.write_bytes(content.encode("utf-8"))

            report = integrity_report(csv)
            # SHA-256 of this exact content
            import hashlib
            expected = hashlib.sha256(content.encode("utf-8")).hexdigest()
            assert report["file_sha256"] == expected

    def test_malformed_rows_detected(self) -> None:
        """A line with only 6 fields should be flagged as malformed."""
        with tempfile.TemporaryDirectory() as tmp:
            csv = Path(tmp) / "test.csv"
            # 5 good rows + 1 malformed row (6 fields) + 1 malformed (9 fields)
            lines = [VALID_HEADER]
            for _ in range(3):
                lines.append(_make_row())
            lines.append("a,b,c,d,e,f")            # 6 fields → malformed
            lines.append("1,2,3,4,5,6,7,8,9")      # 9 fields → malformed
            lines.append(_make_row())               # valid
            lines.append(_make_row())               # valid

            _write_csv(csv, lines)

            report = integrity_report(csv)
            assert report["rows"] == 7               # 5 valid + 2 malformed
            assert report["malformed_rows"] == 2

    def test_empty_csv_apart_from_header(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            csv = Path(tmp) / "test.csv"
            _write_csv(csv, [VALID_HEADER])

            report = integrity_report(csv)
            assert report["rows"] == 0
            assert report["malformed_rows"] == 0

    def test_validates_schema_before_counting(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            csv = Path(tmp) / "test.csv"
            _write_csv(csv, ["wrong,col,names", "1,2,3"])

            with pytest.raises(ValueError, match="does not match"):
                integrity_report(csv)


# ---------------------------------------------------------------------------
# _count_data_lines (internal helper)
# ---------------------------------------------------------------------------

class TestCountDataLines:
    """Tests for the internal _count_data_lines helper."""

    def test_counts_correctly(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            csv = Path(tmp) / "test.csv"
            rows = [_make_row() for _ in range(10)]
            _write_csv(csv, [VALID_HEADER] + rows)

            data_lines, malformed = _count_data_lines(csv)
            assert data_lines == 10
            assert malformed == 0

    def test_detects_malformed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            csv = Path(tmp) / "test.csv"
            _write_csv(csv, [
                VALID_HEADER,
                _make_row(),
                "only,six,fields,here",  # 4 fields
                _make_row(),
            ])

            data_lines, malformed = _count_data_lines(csv)
            assert data_lines == 3
            assert malformed == 1

    def test_excludes_header(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            csv = Path(tmp) / "test.csv"
            _write_csv(csv, [VALID_HEADER])

            data_lines, malformed = _count_data_lines(csv)
            assert data_lines == 0
            assert malformed == 0
