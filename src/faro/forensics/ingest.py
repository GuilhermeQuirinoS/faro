"""CSV ingestion — lazy, streaming reads of the raw web-log dataset.

All functions use Polars in lazy/streaming mode to keep peak memory low
(on the order of MiB, not GiB) even when processing ~4.5M-row CSVs.
"""

from __future__ import annotations

from pathlib import Path

import polars as pl

from faro.forensics.integrity import sha256_file

#: Exact column names from the raw CSV header (includes original typo ``http_staus``).
EXPECTED_COLUMNS: list[str] = [
    "timestamp",
    "http_staus",
    "http_host",
    "http_uri",
    "http_method",
    "http_referer",
    "http_user_agent",
    "source_ip",
]


def scan_raw(path: str | Path) -> pl.LazyFrame:
    """Lazily scan the raw CSV file.

    All columns are forced to ``pl.String`` (no type inference) so that
    forensic analysis always works on the original text values.  Uses
    ``utf8-lossy`` encoding to tolerate mojibake characters (e.g. ``Ê``
    from Latin-1/UTF-8 corruption in ``http_user_agent``).

    Args:
        path: Filesystem path to the CSV file.

    Returns:
        A Polars ``LazyFrame`` ready for streaming transformations.
    """
    return pl.scan_csv(
        path,
        has_header=True,
        separator=",",
        infer_schema=False,              # force all columns to pl.String
        encoding="utf8-lossy",
        ignore_errors=True,              # keep reading past malformed rows
        truncate_ragged_lines=True,      # drop extra fields on over-long rows
    )


def validate_schema(lf: pl.LazyFrame) -> None:
    """Check that the LazyFrame columns match :data:`EXPECTED_COLUMNS`.

    Raises:
        ValueError: If the column names differ from the expected set,
            with a clear diff in the error message.
    """
    actual = lf.collect_schema().names()
    if actual != EXPECTED_COLUMNS:
        expected_repr = ", ".join(EXPECTED_COLUMNS)
        actual_repr = ", ".join(actual)
        raise ValueError(
            f"CSV schema does not match expected columns.\n"
            f"  Expected ({len(EXPECTED_COLUMNS)}): [{expected_repr}]\n"
            f"  Got      ({len(actual)}): [{actual_repr}]"
        )


def integrity_report(path: str | Path) -> dict:
    """Produce a streaming integrity report for a raw CSV file.

    The report includes row count, column names, a count of malformed
    lines (wrong number of fields), and the SHA-256 hash of the file.
    All counting is done without loading the full dataset into memory.

    Args:
        path: Filesystem path to the CSV file.

    Returns:
        A dict with keys ``rows``, ``columns``, ``malformed_rows``, ``file_sha256``.
    """
    path = Path(path)

    file_hash = sha256_file(path)

    lf = scan_raw(path)
    validate_schema(lf)

    columns = lf.collect_schema().names()

    # Count data lines and malformed lines via quote-aware csv.reader.
    data_lines, malformed = _count_data_lines(path)

    return {
        "rows": data_lines,
        "columns": list(columns),
        "malformed_rows": malformed,
        "file_sha256": file_hash,
    }


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------

def _count_data_lines(path: Path) -> tuple[int, int]:
    """Count total data lines (excl. header) and lines with != 8 fields.

    Uses Python's :mod:`csv` module for proper quote-aware parsing.
    Reads with ``errors="replace"`` so mojibake bytes never crash the count.

    Returns:
        ``(data_lines, malformed_lines)`` — both exclude the header row.
    """
    import csv

    total = 0
    malformed = 0
    with open(path, encoding="utf-8", errors="replace", newline="") as fh:
        reader = csv.reader(fh)
        next(reader, None)  # skip header
        for row in reader:
            if not any(field.strip() for field in row):
                continue  # skip fully blank lines
            total += 1
            if len(row) != len(EXPECTED_COLUMNS):
                malformed += 1
    return total, malformed
