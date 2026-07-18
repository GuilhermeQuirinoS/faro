"""Robust outlier scoring — moved from ``detect.py`` verbatim.

Generic; reusable by any detector.  No answer-specific values.
"""

from __future__ import annotations

import polars as pl


def _robust_z(series: pl.Series) -> pl.Series:
    """Median/MAD-based z-score (robust to outliers). 0 when no spread."""
    med = series.median()
    mad = (series - med).abs().median()
    scale = mad if mad and mad > 0 else (series.std() or 1.0)
    if not scale:
        scale = 1.0
    return (series - med) / scale


def anomaly_score(features: pl.DataFrame) -> pl.DataFrame:
    """Add an ``anomaly_score`` column: robust outlier distance from baseline.

    Driven by the axes that actually discriminate attackers from *uniform*
    traffic: automation (``tool_ratio``) and use of derived-compromised tokens.
    Volume, persistence and subnet density are deliberately excluded from the
    score — the synthetic baseline is also high-volume, active 24/7 and packed
    into dense /24s, so those axes produce false positives. (Subnet density is
    still used later, for *grouping* flagged IPs, not for flagging them.)
    Only positive deviations count.
    """
    df = features.clone()

    def pos_z(col: str) -> pl.Series:
        z = _robust_z(df[col].cast(pl.Float64))
        return z.clip(lower_bound=0.0)

    score = (
        pos_z("tool_ratio")
        + 3.0 * df["uses_compromised_token"].cast(pl.Float64)
    )
    return df.with_columns(pl.Series("anomaly_score", score))
