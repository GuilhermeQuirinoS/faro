"""Unit tests for faro.api.schemas — Pydantic v2 validation."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from faro.api.schemas import (
    AnalyzeRequest,
    AnalyzeResponse,
    CaseSummary,
    LogRecord,
    MetricTable,
    Verdict,
)


class TestLogRecord:
    def test_valid_record(self):
        r = LogRecord(
            timestamp="2025-01-12T00:16",
            http_staus=200,
            http_host="mercadolibre.com",
            http_uri="/invoices/search?invoice_id=1&site_id=MLB&authtoken=T1",
            http_method="GET",
            http_referer=None,
            http_user_agent="Mozilla/5.0",
            source_ip="10.0.0.1",
        )
        assert r.http_staus == 200

    def test_non_integer_status_rejected(self):
        with pytest.raises(ValidationError):
            LogRecord(
                timestamp="2025-01-12T00:16",
                http_staus="not_a_number",  # should be int
                http_host="x",
                http_uri="/",
                http_method="GET",
                http_referer=None,
                http_user_agent="x",
                source_ip="1.2.3.4",
            )

    def test_status_out_of_range_rejected(self):
        with pytest.raises(ValidationError):
            LogRecord(
                timestamp="2025-01-12T00:16",
                http_staus=999,  # out of 100-599 range
                http_host="x",
                http_uri="/",
                http_method="GET",
                http_referer=None,
                http_user_agent="x",
                source_ip="1.2.3.4",
            )

    def test_referer_optional(self):
        r = LogRecord(
            timestamp="x", http_staus=200, http_host="x", http_uri="/",
            http_method="GET", http_referer=None, http_user_agent="x",
            source_ip="1.2.3.4",
        )
        assert r.http_referer is None


class TestAnalyzeRequest:
    def test_empty_records_rejected(self):
        with pytest.raises(ValidationError):
            AnalyzeRequest(records=[])

    def test_single_record_accepted(self):
        r = LogRecord(
            timestamp="x", http_staus=200, http_host="x", http_uri="/",
            http_method="GET", http_referer=None, http_user_agent="x",
            source_ip="1.2.3.4",
        )
        req = AnalyzeRequest(records=[r])
        assert len(req.records) == 1


class TestVerdict:
    def test_valid_verdict(self):
        v = Verdict(
            classification="malicioso",
            cluster="A",
            score=0.95,
            matched_signals=["tool_ua:crawler4j"],
            recommended_action="block",
        )
        assert v.classification == "malicioso"
        assert v.score == 0.95

    def test_score_clamped(self):
        with pytest.raises(ValidationError):
            Verdict(classification="benigno", score=1.5, matched_signals=[], recommended_action="x")


class TestCaseSummary:
    def test_valid(self):
        cs = CaseSummary(
            case="Test",
            dataset={"rows": 100},
            blast_radius={"combined": 10},
            clusters_summary={},
            generated_at="2025-01-01",
        )
        assert cs.case == "Test"


class TestMetricTable:
    def test_valid(self):
        mt = MetricTable(
            name="top_ips",
            columns=["ip", "requests"],
            rows=[["1.2.3.4", 100]],
            row_count=1,
        )
        assert mt.name == "top_ips"
        assert mt.row_count == 1
