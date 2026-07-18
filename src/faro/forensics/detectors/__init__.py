"""FARO pluggable vulnerability detectors.

Importing this package registers all available detectors via side-effect.
"""
from . import idor  # noqa: F401 — registers IdorDetector
