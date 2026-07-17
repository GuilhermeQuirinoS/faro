"""Unit tests for faro.api.service — pipeline on single records."""

from __future__ import annotations

from faro.api.schemas import LogRecord
from faro.api.service import analyze_records


CLUSTER_A_RECORD = LogRecord(
    timestamp="2025-01-12T00:16",
    http_staus=200,
    http_host="mercadolibre.com",
    http_uri="/invoices/search?invoice_id=229933235&site_id=MeliMX&authtoken=ATUSER-ID-mateuser",
    http_method="GET",
    http_referer="https://mercadolibre.com/billing",
    http_user_agent="crawler4j",
    source_ip="73.130.229.200",
)

CLUSTER_B_RECORD = LogRecord(
    timestamp="2025-01-12T00:16",
    http_staus=200,
    http_host="mercadolibre.com",
    http_uri="/invoices/search?invoice_id=1&site_id=MeliBR&authtoken=TEST-ID-developuser",
    http_method="GET",
    http_referer="",
    http_user_agent="PostmanRuntime/7.25.0",
    source_ip="181.88.192.16",
)

BENIGN_RECORD = LogRecord(
    timestamp="2025-01-12T00:16",
    http_staus=200,
    http_host="mercadolibre.com",
    http_uri="/invoices/search?invoice_id=1&site_id=MeliBR&authtoken=ATUSER-ID-jasonbuyer",
    http_method="GET",
    http_referer="https://google.com",
    http_user_agent="Mozilla/5.0",
    source_ip="10.0.0.1",
)


class TestAnalyzeRecords:
    def test_cluster_a_record_malicioso(self):
        results = analyze_records([CLUSTER_A_RECORD])
        assert len(results) == 1
        v = results[0]
        assert v.classification in ("malicioso", "suspeito")
        # Crawler UA + compromised token should flag it
        assert any("crawler4j" in s for s in v.matched_signals)

    def test_cluster_b_record_flagged(self):
        results = analyze_records([CLUSTER_B_RECORD])
        v = results[0]
        assert v.classification in ("malicioso", "suspeito")
        assert any("test" in s.lower() for s in v.matched_signals)

    def test_benign_record_benigno(self):
        results = analyze_records([BENIGN_RECORD])
        v = results[0]
        assert v.classification == "benigno"

    def test_deterministic(self):
        """Same input must produce same output."""
        r1 = analyze_records([CLUSTER_A_RECORD])
        r2 = analyze_records([CLUSTER_A_RECORD])
        assert r1[0].classification == r2[0].classification
        assert r1[0].score == r2[0].score
        assert r1[0].matched_signals == r2[0].matched_signals

    def test_multiple_records(self):
        results = analyze_records([CLUSTER_A_RECORD, BENIGN_RECORD, CLUSTER_B_RECORD])
        assert len(results) == 3
        classifications = [v.classification for v in results]
        assert "malicioso" in classifications or "suspeito" in classifications
        assert "benigno" in classifications

    def test_empty_records(self):
        results = analyze_records([])
        assert results == []

    def test_enrich_flag_accepted(self):
        """enrich=True with no API keys must not crash."""
        results = analyze_records([CLUSTER_A_RECORD], enrich=True)
        assert len(results) == 1


class TestAgentAccessors:
    def test_flat_layout_is_found(self, tmp_path, monkeypatch):
        """run_investigation writes FLAT files; the accessors must find them
        (regression: they used to only search timestamped subdirs)."""
        from faro.api import service
        ar = tmp_path / "agent_runs"
        ar.mkdir()
        (ar / "findings.json").write_text('[{"statement": "x"}]', encoding="utf-8")
        (ar / "summary.json").write_text(
            '{"answer": "a", "findings": [{"statement": "x"}]}', encoding="utf-8")
        monkeypatch.setattr(service, "AGENT_DIR", ar)

        assert service.agent_findings() == [{"statement": "x"}]
        assert service.agent_summary().get("answer") == "a"

    def test_summary_empty_when_no_run(self, tmp_path, monkeypatch):
        from faro.api import service
        monkeypatch.setattr(service, "AGENT_DIR", tmp_path / "nonexistent")
        assert service.agent_summary() == {}
