"""Tests for log-format adapters."""

import polars as pl
from faro.forensics.adapters.access_log import AccessLogAdapter


class TestAccessLogAdapter:
    def test_detect_true_for_matching_columns(self):
        adapter = AccessLogAdapter()
        cols = {"http_uri", "http_staus", "source_ip", "http_user_agent", "extra"}
        assert adapter.detect(cols) is True

    def test_detect_false_for_missing_columns(self):
        adapter = AccessLogAdapter()
        assert adapter.detect({"source_ip", "http_user_agent"}) is False
        assert adapter.detect(set()) is False

    def test_to_canonical_adds_alias_columns(self):
        adapter = AccessLogAdapter()
        df = pl.DataFrame({
            "authtoken": ["tok-a"],
            "invoice_id": [1001],
            "http_staus": ["200"],
            "endpoint": ["/invoices/search"],
            "http_user_agent": ["crawler4j"],
            "source_ip": ["1.2.3.4"],
            "ts": [None],
        })
        result = adapter.to_canonical(df.lazy()).collect()
        assert "principal" in result.columns
        assert result["principal"][0] == "tok-a"
        assert result["object"][0] == 1001
        assert result["outcome"][0] == "200"
        assert result["action"][0] == "/invoices/search"
        assert result["user_agent"][0] == "crawler4j"

    def test_to_canonical_preserves_original_columns(self):
        adapter = AccessLogAdapter()
        df = pl.DataFrame({
            "authtoken": ["tok-a"],
            "invoice_id": [1001],
            "http_staus": ["200"],
            "endpoint": ["/invoices/search"],
            "http_user_agent": ["crawler4j"],
            "source_ip": ["1.2.3.4"],
            "ts": [None],
        })
        result = adapter.to_canonical(df.lazy()).collect()
        for col in df.columns:
            assert col in result.columns, f"Original column {col} missing"
