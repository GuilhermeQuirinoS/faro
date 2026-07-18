"""AccessLogAdapter — normalises the IDOR billing-endpoint CSV to canonical schema.

Adds canonical columns as aliases WITHOUT removing the original CSV columns,
so ``IdorDetector`` (which reads ``authtoken``, ``invoice_id``, etc.) continues
to work alongside the canonical names.
"""

from __future__ import annotations

import polars as pl


class AccessLogAdapter:
    """Recognises access-log CSVs with http_uri, http_staus, source_ip, http_user_agent."""

    format_name = "idor_access_log"

    # Columns that identify this log format
    _SIGNATURE = {"http_uri", "http_staus", "source_ip", "http_user_agent"}

    def detect(self, columns: set[str]) -> bool:
        """True when the CSV contains the expected access-log columns."""
        return self._SIGNATURE <= columns

    def to_canonical(self, lf: pl.LazyFrame) -> pl.LazyFrame:
        """Add canonical alias columns.

        =========== ================
        Canonical    Source column
        =========== ================
        principal    authtoken
        object       invoice_id
        outcome      http_staus
        action       endpoint
        user_agent   http_user_agent
        =========== ================

        ``source_ip`` and ``ts`` already match the canonical names so no alias
        is needed for those.
        """
        return lf.with_columns([
            pl.col("authtoken").alias("principal"),
            pl.col("invoice_id").alias("object"),
            pl.col("http_staus").alias("outcome"),
            pl.col("endpoint").alias("action"),
            pl.col("http_user_agent").alias("user_agent"),
        ])
