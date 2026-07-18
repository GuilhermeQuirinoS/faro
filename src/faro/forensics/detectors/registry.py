"""Central detector registry.

All pluggable detectors register themselves here (each detector calls
``register()`` at import time inside its own module).  The registry starts
empty — detectors are activated by importing them through
``detectors/__init__.py``.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .base import Detector

#: Registered detectors keyed by ``.name``.
DETECTORS: dict[str, "Detector"] = {}


def register(detector: "Detector") -> None:
    """Register *detector* by its ``.name`` (overwrites silently on collision)."""
    DETECTORS[detector.name] = detector


def get_detector(name: str) -> "Detector":
    """Return the detector named *name*.

    Raises:
        KeyError: If no detector with that name is registered, with a message
                  listing the available names.
    """
    if name not in DETECTORS:
        available = ", ".join(sorted(DETECTORS)) if DETECTORS else "(none)"
        raise KeyError(
            f"Unknown detector '{name}'. Available detectors: {available}"
        )
    return DETECTORS[name]


def applicable_detectors(schema: set[str]) -> list[str]:
    """Return the ``.name`` of every registered detector that can handle *schema*."""
    result = []
    for d in DETECTORS.values():
        try:
            if d.applicable(schema):
                result.append(d.name)
        except Exception:
            pass
    return sorted(result)


def list_detectors() -> list[str]:
    """Return a sorted list of registered detector names."""
    return sorted(DETECTORS.keys())


def schema_of(lf_or_columns: object) -> set[str]:
    """Extract column names from a LazyFrame, DataFrame, or plain set.

    Convenience helper so callers don't need to branch on type.
    """
    if hasattr(lf_or_columns, "collect_schema"):
        return set(lf_or_columns.collect_schema().names())
    if hasattr(lf_or_columns, "columns"):
        return set(lf_or_columns.columns)
    if isinstance(lf_or_columns, set):
        return lf_or_columns
    raise TypeError(f"Expected LazyFrame/DataFrame or set, got {type(lf_or_columns)}")
