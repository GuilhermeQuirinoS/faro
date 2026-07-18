"""Detector contract (ADR-014) — Protocol + canonical event schema.

Every pluggable vulnerability detector must implement this protocol.
This module defines the contract; it contains NO detection logic.
"""

from __future__ import annotations

from typing import Protocol, TYPE_CHECKING

if TYPE_CHECKING:
    import polars as pl

# ---------------------------------------------------------------------------
# Canonical event schema (ADR-014)
# ---------------------------------------------------------------------------

#: Canonical field names shared across all log formats and detectors.
#:
#: ============== ===================== =======================================
#: Canonical       IDOR access-log CSV   Description
#: ============== ===================== =======================================
#: ts              timestamp (parsed)    Event timestamp (datetime)
#: source_ip       source_ip             Originating IP address
#: principal       authtoken             Authenticated identity (token / user)
#: action          endpoint + http_method What operation was attempted
#: object          invoice_id            Target resource identifier
#: outcome         http_staus            Result (HTTP status)
#: user_agent      http_user_agent       Client software identifier
#: ============== ===================== =======================================
CANONICAL_FIELDS: set[str] = {
    "ts",
    "source_ip",
    "principal",
    "action",
    "object",
    "outcome",
    "user_agent",
}


# ---------------------------------------------------------------------------
# Detector Protocol
# ---------------------------------------------------------------------------

class Detector(Protocol):
    """Contract that every vulnerability detector must implement.

    A *detector* is a self-contained module that knows how to:

    * Determine whether it can operate on a given schema (``applicable``).
    * Compute per-entity behavioural features (``features``).
    * Score and cluster anomalous entities (``score``, ``cluster``).
    * Measure the blast radius of discovered clusters (``blast_radius``).
    * Produce evidence packs for the AI agent (``build_packs``).
    * Validate its own results against ground truth (``validate``).
    """

    name: str
    """Unique detector identifier (e.g. ``"idor"``)."""

    playbook_name: str
    """Name of the playbook that drives the agent investigation for this detector."""

    required_fields: set[str]
    """Column names the detector needs to operate."""

    def applicable(self, schema: set[str]) -> bool:
        """Return ``True`` when this detector can operate on the given *schema*."""
        ...

    def features(self, lf: "pl.LazyFrame") -> "pl.DataFrame":
        """Compute per-entity behavioural feature vectors."""
        ...

    def score(self, feats: "pl.DataFrame") -> "pl.DataFrame":
        """Add an anomaly/risk score column to the feature frame."""
        ...

    def cluster(self, scored: "pl.DataFrame") -> "pl.DataFrame":
        """Discover attacker clusters in the scored feature frame.

        The number of clusters must *emerge* from the data — never hard-coded.
        """
        ...

    def blast_radius(self, lf: "pl.LazyFrame", labeled: "pl.DataFrame") -> dict:
        """Measure exposure: how many distinct objects each cluster accessed.

        Returns a dict with ``cluster_X`` keys and a ``combined`` union total.
        """
        ...

    def build_packs(self, out_dir: str) -> list:
        """Write evidence packs for this detector to *out_dir*.

        Returns a list of written file paths.
        """
        ...

    def validate(self, labeled: "pl.DataFrame") -> dict:
        """Compare discoveries against known ground truth (validation only).

        Return an empty dict when no ground truth is available.
        """
        ...
