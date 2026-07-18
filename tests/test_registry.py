"""Tests for the detector registry."""

import pytest
from faro.forensics.detectors.registry import (
    DETECTORS, register, get_detector, applicable_detectors, list_detectors, schema_of,
)


class FakeDetector:
    """Minimal detector for registry testing."""
    name = "fake"
    playbook_name = "fake"
    required_fields = {"source_ip", "authtoken"}

    def applicable(self, schema):
        return self.required_fields <= schema


class TestRegistryEmpty:
    def test_list_detectors_empty_initially(self, monkeypatch):
        # Save and clear to test empty state
        saved = dict(DETECTORS)
        DETECTORS.clear()
        try:
            assert list_detectors() == []
        finally:
            DETECTORS.update(saved)

    def test_get_detector_raises_keyerror_empty(self, monkeypatch):
        saved = dict(DETECTORS)
        DETECTORS.clear()
        try:
            with pytest.raises(KeyError, match="Unknown detector"):
                get_detector("idor")
        finally:
            DETECTORS.update(saved)


class TestRegistryOperations:
    def test_register_and_retrieve(self):
        fake = FakeDetector()
        saved = dict(DETECTORS)
        try:
            register(fake)
            assert get_detector("fake") is fake
        finally:
            DETECTORS.clear()
            DETECTORS.update(saved)

    def test_list_detectors_sorted(self):
        a = FakeDetector()
        a.name = "alpha"
        b = FakeDetector()
        b.name = "beta"
        saved = dict(DETECTORS)
        try:
            DETECTORS.clear()
            register(a)
            register(b)
            assert list_detectors() == ["alpha", "beta"]
        finally:
            DETECTORS.clear()
            DETECTORS.update(saved)

    def test_applicable_detectors(self):
        fake = FakeDetector()
        saved = dict(DETECTORS)
        try:
            DETECTORS.clear()
            register(fake)
            assert applicable_detectors({"source_ip", "authtoken", "extra"}) == ["fake"]
            assert applicable_detectors({"source_ip"}) == []
            assert applicable_detectors(set()) == []
        finally:
            DETECTORS.clear()
            DETECTORS.update(saved)

    def test_schema_of(self):
        import polars as pl
        df = pl.DataFrame({"a": [1], "b": [2]})
        assert schema_of(df) == {"a", "b"}
        assert schema_of(df.lazy()) == {"a", "b"}
        assert schema_of({"x", "y"}) == {"x", "y"}
        with pytest.raises(TypeError):
            schema_of(["list", "not", "allowed"])


class TestIdorApplicability:
    """Verify IdorDetector.applicable works with real clean.parquet schema."""

    def test_idor_applicable_with_clean_schema(self):
        from faro.forensics.detectors.registry import applicable_detectors
        # Schema of clean.parquet (after parse.py adds ts/date/hour/endpoint/...)
        clean_schema = {
            "timestamp", "http_staus", "http_host", "http_uri", "http_method",
            "http_referer", "http_user_agent", "source_ip",
            "ts", "date", "hour", "endpoint", "invoice_id", "site_id",
            "authtoken", "referer", "ua_mojibake",
        }
        assert applicable_detectors(clean_schema) == ["idor"]

    def test_idor_not_applicable_with_empty_schema(self):
        from faro.forensics.detectors.registry import applicable_detectors
        assert applicable_detectors(set()) == []
