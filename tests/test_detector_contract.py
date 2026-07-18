"""Tests for the Detector contract (detectors/base.py)."""

from faro.forensics.detectors.base import CANONICAL_FIELDS, Detector


class TestCanonicalFields:
    def test_has_seven_fields(self):
        assert len(CANONICAL_FIELDS) == 7

    def test_expected_field_names(self):
        assert "ts" in CANONICAL_FIELDS
        assert "source_ip" in CANONICAL_FIELDS
        assert "principal" in CANONICAL_FIELDS
        assert "action" in CANONICAL_FIELDS
        assert "object" in CANONICAL_FIELDS
        assert "outcome" in CANONICAL_FIELDS
        assert "user_agent" in CANONICAL_FIELDS


class TestDetectorProtocol:
    def test_detector_is_importable(self):
        """Detector protocol must be importable from base module."""
        assert Detector is not None
