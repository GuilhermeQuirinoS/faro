"""Field parsing — timestamps, URIs, referers, and user-agent quality.

All functions operate on Polars ``LazyFrame`` and use vectorized expressions;
the pipeline stays streaming-friendly with no Python-level loops.
"""

from __future__ import annotations

import polars as pl

#: The correct parse format for the raw timestamp column.
TS_FORMAT: str = "%Y-%d-%mT%H:%M"


def parse_timestamp(lf: pl.LazyFrame, col: str = "timestamp") -> pl.LazyFrame:
    """Parse the raw timestamp column into a proper ``Datetime`` column ``ts``.

    Adds two columns:

    * ``ts`` — ``pl.Datetime("us")`` parsed with :data:`TS_FORMAT`.
    * ``ts_malformed`` — ``pl.Boolean``, ``True`` when the original string
      was non-null but could not be parsed (``strict=False`` prevents crashes).

    Args:
        lf: LazyFrame containing the raw ``timestamp`` string column.
        col: Name of the raw timestamp column (default ``"timestamp"``).

    Returns:
        LazyFrame with ``ts`` and ``ts_malformed`` appended.
    """
    ts_expr = pl.col(col).str.to_datetime(format=TS_FORMAT, strict=False)

    return lf.with_columns(
        ts_expr.alias("ts"),
        (pl.col(col).is_not_null() & ts_expr.is_null()).alias("ts_malformed"),
    )


def add_time_parts(lf: pl.LazyFrame) -> pl.LazyFrame:
    """Derive ``date``, ``hour``, and ``weekday`` from the ``ts`` column.

    Adds three columns:

    * ``date`` — ``pl.Date`` (date-only, no time component).
    * ``hour`` — ``pl.Int8`` (0–23).
    * ``weekday`` — ``pl.Int8`` (1=Monday, 7=Sunday; Polars convention).

    Args:
        lf: LazyFrame that already has a ``ts`` column (produced by
            :func:`parse_timestamp`).

    Returns:
        LazyFrame with ``date``, ``hour``, ``weekday`` appended.
    """
    return lf.with_columns(
        pl.col("ts").dt.date().alias("date"),
        pl.col("ts").dt.hour().cast(pl.Int8).alias("hour"),
        pl.col("ts").dt.weekday().cast(pl.Int8).alias("weekday"),
    )


# ---------------------------------------------------------------------------
# URI / query-string extraction
# ---------------------------------------------------------------------------

def extract_uri_fields(
    lf: pl.LazyFrame, col: str = "http_uri"
) -> pl.LazyFrame:
    """Extract the endpoint and query-string parameters from ``http_uri``.

    Adds four columns (all ``pl.String``, null when absent):

    * ``endpoint`` — path before ``?`` (e.g. ``"/invoices/search"``).
    * ``invoice_id`` — value of the ``invoice_id`` query param.
    * ``site_id`` — value of the ``site_id`` query param.
    * ``authtoken`` — value of the ``authtoken`` query param.

    Args:
        lf: LazyFrame containing the ``http_uri`` column.
        col: Name of the URI column (default ``"http_uri"``).

    Returns:
        LazyFrame with ``endpoint``, ``invoice_id``, ``site_id``, ``authtoken``.
    """
    return lf.with_columns(
        pl.col(col).str.split("?").list.first().alias("endpoint"),
        pl.col(col)
        .str.extract(r"invoice_id=([^&]+)")
        .alias("invoice_id"),
        pl.col(col)
        .str.extract(r"site_id=([^&]+)")
        .alias("site_id"),
        pl.col(col)
        .str.extract(r"authtoken=([^&]+)")
        .alias("authtoken"),
    )


# ---------------------------------------------------------------------------
# Referer normalization
# ---------------------------------------------------------------------------

def normalize_referer(
    lf: pl.LazyFrame, col: str = "http_referer"
) -> pl.LazyFrame:
    """Normalise the referer column: empty strings become null.

    The original ``http_referer`` column is preserved; a new ``referer``
    column is added with the cleaned values.

    Args:
        lf: LazyFrame containing the ``http_referer`` column.
        col: Name of the referer column (default ``"http_referer"``).

    Returns:
        LazyFrame with ``referer`` appended.
    """
    return lf.with_columns(
        pl.when(pl.col(col) == "")
        .then(None)
        .otherwise(pl.col(col))
        .alias("referer")
    )


# ---------------------------------------------------------------------------
# User-Agent quality flag
# ---------------------------------------------------------------------------

def flag_mojibake_ua(
    lf: pl.LazyFrame, col: str = "http_user_agent"
) -> pl.LazyFrame:
    """Flag user-agent strings that contain mojibake artefacts.

    Sets ``ua_mojibake = True`` when the UA string contains ``Ê`` (U+00CA)
    or the Unicode replacement character ``�`` (U+FFFD) — both are signs of
    Latin-1 / UTF-8 corruption in the raw logs.

    Args:
        lf: LazyFrame containing the ``http_user_agent`` column.
        col: Name of the UA column (default ``"http_user_agent"``).

    Returns:
        LazyFrame with ``ua_mojibake`` (``pl.Boolean``) appended.
    """
    return lf.with_columns(
        (
            pl.col(col).str.contains("Ê")   # Ê
            | pl.col(col).str.contains("�")  # replacement char
        ).alias("ua_mojibake")
    )
