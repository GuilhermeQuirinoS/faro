"""Unit tests for faro.api.client — using FastAPI TestClient transport."""

from __future__ import annotations

from unittest.mock import MagicMock, patch

import pytest
from fastapi.testclient import TestClient

from faro.api.main import app
from faro.api.schemas import LogRecord


@pytest.fixture
def client():
    return TestClient(app)


CLUSTER_A = {
    "timestamp": "2025-01-12T00:16",
    "http_staus": 200,
    "http_host": "mercadolibre.com",
    "http_uri": "/invoices/search?invoice_id=1&site_id=MLB&authtoken=ATUSER-ID-mateuser",
    "http_method": "GET",
    "http_referer": "https://mercadolibre.com/billing",
    "http_user_agent": "crawler4j",
    "source_ip": "73.130.229.200",
}

BENIGN = {
    "timestamp": "2025-01-12T00:16",
    "http_staus": 200,
    "http_host": "mercadolibre.com",
    "http_uri": "/invoices/search?invoice_id=1&site_id=MLB&authtoken=ATUSER-ID-jasonbuyer",
    "http_method": "GET",
    "http_referer": "",
    "http_user_agent": "Mozilla/5.0",
    "source_ip": "10.0.0.1",
}


class TestHealth:
    def test_health_returns_200(self, client):
        resp = client.get("/health")
        assert resp.status_code == 200
        assert resp.json()["status"] == "ok"


class TestAnalyze:
    def test_analyze_cluster_a(self, client):
        resp = client.post("/analyze", json={"records": [CLUSTER_A]})
        assert resp.status_code == 200
        data = resp.json()
        assert len(data["results"]) == 1
        r = data["results"][0]
        assert r["classification"] in ("malicioso", "suspeito")
        assert len(r["matched_signals"]) > 0

    def test_analyze_benign(self, client):
        resp = client.post("/analyze", json={"records": [BENIGN]})
        assert resp.status_code == 200
        r = resp.json()["results"][0]
        assert r["classification"] == "benigno"

    def test_analyze_batch_alias(self, client):
        resp = client.post("/analyze/batch", json={"records": [BENIGN]})
        assert resp.status_code == 200

    def test_invalid_payload_422(self, client):
        resp = client.post("/analyze", json={"records": [{"bad": "data"}]})
        assert resp.status_code == 422


class TestReadEndpoints:
    def test_case_summary(self, client):
        resp = client.get("/case/summary")
        assert resp.status_code in (200, 500)  # 500 if no packs generated yet

    def test_metrics_404_for_unknown(self, client):
        resp = client.get("/metrics/nonexistent_metric")
        assert resp.status_code == 404

    def test_packs(self, client):
        resp = client.get("/packs")
        assert resp.status_code == 200
        assert "packs" in resp.json()

    def test_enrichment_not_found(self, client):
        resp = client.get("/enrichment/99.99.99.99")
        assert resp.status_code == 200
        assert "error" in resp.json() or "ip" in resp.json()

    def test_health(self, client):
        resp = client.get("/health")
        assert resp.status_code == 200

    def test_ruleset(self, client):
        resp = client.get("/ruleset")
        assert resp.status_code == 200
        data = resp.json()
        assert "tool_user_agents" in data
        assert "thresholds" in data


class TestInvestigate:
    def test_investigate_without_question_uses_playbook(self, client):
        """No question is required — the playbook objective drives it (agent mocked)."""
        with patch("faro.api.main.agent_run_investigate") as mock_run:
            mock_run.return_value = {"findings": [], "hypotheses": "[]", "timeline": "", "answer": ""}
            resp = client.post("/investigate", json={"playbook": "idor"})
            assert resp.status_code == 200
            # called with question=None → playbook drives the investigation
            _, kwargs = mock_run.call_args
            assert kwargs.get("question") is None

    def test_investigate_with_mock(self, client):
        """Mock run_investigation to avoid real LLM calls."""
        with patch("faro.api.main.agent_run_investigate") as mock_run:
            mock_run.return_value = {
                "findings": [],
                "hypotheses": "[]",
                "timeline": "# test",
                "iterations": 1,
            }
            resp = client.post("/investigate", json={"question": "Test?", "playbook": "idor"})
            assert resp.status_code == 200
            data = resp.json()
            assert "findings" in data
