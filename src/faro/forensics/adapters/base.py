"""LogAdapter Protocol — every log-format adapter must implement this."""

from __future__ import annotations

from typing import Protocol, TYPE_CHECKING

if TYPE_CHECKING:
    import polars as pl


class LogAdapter(Protocol):
    """Contract for normalising a raw log format to the canonical event schema.

    Each adapter knows how to recognise its own format (``detect``) and add
    canonical alias columns (``to_canonical``) without removing originals.
    """

    format_name: str
    """Human-readable format identifier (e.g. ``"idor_access_log"``)."""

    def detect(self, columns: set[str]) -> bool:
        """Return ``True`` if this adapter recognises the log format."""
        ...

    def to_canonical(self, lf: "pl.LazyFrame") -> "pl.LazyFrame":
        """Add canonical columns as aliases, preserving all original columns."""
        ...
