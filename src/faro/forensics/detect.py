"""Detection — UNSUPERVISED behavioural analysis (SHIM).

This module is a **backward-compatibility shim** that delegates all detection
logic to the ``IdorDetector`` plugin.  Consumers that import from here
(``pipeline.py``, ``api/service.py``, ``forensics/pack.py``, tests) continue
to work unchanged.

The real detection code now lives in ``detectors/idor.py``.  New detectors
should be added to ``detectors/`` and registered via the registry.
"""

from __future__ import annotations

from pathlib import Path

import polars as pl

# Re-export shared constants for backward-compatibility
from .detectors._shared.automation import (
    TOOL_USER_AGENTS, TOOL_UA_PATTERN, _is_tool_ua, SUCCESS_CODES, TEST_TOKEN_PATTERN,
)
from .detectors._shared.scoring import anomaly_score, _robust_z

# Re-export the IdorDetector and its symbols
from .detectors.idor import (
    IdorDetector,
    derive_suspicious_tokens,
    write_indicators,
    load_indicators,
    COMPROMISED_TOKENS,
    KNOWN_COMPROMISED_TOKENS,
)

# ---------------------------------------------------------------------------
# Singleton
# ---------------------------------------------------------------------------

_IDOR = IdorDetector()

# Keep original thresholds importable
TOKEN_TOOL_RATIO_MIN = 0.5
TOKEN_MIN_REQUESTS = 50
ANOMALY_SCORE_THRESHOLD = 3.0
AUTOMATION_FLOOR = 0.05
SUBNET_ACTIVE_MIN_REQ = 100

_INDICATORS_PATH = Path("evidence/aggregates/derived_indicators.json")


# ---------------------------------------------------------------------------
# Public API — delegates to IdorDetector, keeping original signatures
# ---------------------------------------------------------------------------

def ip_features(lf: pl.LazyFrame, suspicious_tokens: set[str] | None = None) -> pl.DataFrame:
    """Compute per-``source_ip`` behavioural features (delegates to ``IdorDetector``)."""
    return _IDOR.features(lf, suspicious_tokens=suspicious_tokens)


def discover_clusters(features: pl.DataFrame) -> pl.DataFrame:
    """Discover attacker clusters — unsupervised (delegates to ``IdorDetector``)."""
    scored = _IDOR.score(features)
    return _IDOR.cluster(scored)


def label_clusters(features: pl.DataFrame) -> pl.DataFrame:
    """Discover and label attacker clusters. Alias of ``discover_clusters``."""
    return discover_clusters(features)


def blast_radius(lf: pl.LazyFrame) -> dict:
    """Distinct invoice IDs per cluster (delegates to ``IdorDetector``).

    Maintains the original single-argument signature: internally runs
    features → cluster → blast_radius.
    """
    feats = _IDOR.features(lf)
    scored = _IDOR.score(feats)
    labeled = _IDOR.cluster(scored)
    return _IDOR.blast_radius(lf, labeled)


def validate_against_known(labeled: pl.DataFrame) -> dict:
    """Validation against known ground truth (delegates to ``IdorDetector``)."""
    return _IDOR.validate(labeled)


# Re-export local helpers for tests that reference them directly
_cluster_ips = _IDOR._cluster_ips  # noqa: F811
_success_invoice_count = _IDOR._success_invoice_count  # noqa: F811
