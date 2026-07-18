"""Integration tests for the FARO API — FastAPI TestClient, no real network."""

from __future__ import annotations

from unittest.mock import MagicMock, patch

import pytest
from fastapi.testclient import TestClient

from faro.api.main import app


@pytest.fixture
def client():
    return TestClient(app)


# ── Fixture records ──

CLUSTER_A_REC = {
    "timestamp": "2025-01-12T00:16",
    "http_staus": 200,
    "http_host": "example.com",
    "http_uri": "/invoices/search?invoice_id=229933235&site_id=SiteMX&authtoken=ATUSER-ID-mateuser",
    "http_method": "GET",
    "http_referer": "https://example.com/billing",
    "http_user_agent": "crawler4j",
    "source_ip": "73.130.229.200",
}

CLUSTER_B_REC = {
    "timestamp": "2025-01-12T00:16",
    "http_staus": 200,
    "http_host": "example.com",
    "http_uri": "/invoices/search?invoice_id=1&site_id=SiteAR&authtoken=TEST-ID-websectest",
    "http_method": "GET",
    "http_referer": "",
    "http_user_agent": "PostmanRuntime/7.25.0",
    "source_ip": "181.88.192.16",
}

BENIGN_REC = {
    "timestamp": "2025-01-12T00:16",
    "http_staus": 200,
    "http_host": "example.com",
    "http_uri": "/invoices/search?invoice_id=1&site_id=SiteBR&authtoken=ATUSER-ID-jasonbuyer",
    "http_method": "GET",
    "http_referer": "https://google.com",
    "http_user_agent": "Mozilla/5.0",
    "source_ip": "10.0.0.1",
}


# ── POST /analyze ──

class TestAnalyzeEndpoint:
    def test_analyze_benign(self, client):
        resp = client.post("/analyze", json={"records": [BENIGN_REC]})
        assert resp.status_code == 200
        r = resp.json()["results"][0]
        assert r["classification"] == "benigno"

    def test_analyze_cluster_a(self, client):
        resp = client.post("/analyze", json={"records": [CLUSTER_A_REC]})
        assert resp.status_code == 200
        r = resp.json()["results"][0]
        assert r["classification"] in ("malicioso", "suspeito")
        assert any("tool" in s.lower() or "mateuser" in s.lower() for s in r["matched_signals"])

    def test_analyze_cluster_b(self, client):
        resp = client.post("/analyze", json={"records": [CLUSTER_B_REC]})
        assert resp.status_code == 200
        r = resp.json()["results"][0]
        assert r["classification"] in ("malicioso", "suspeito")
        assert any("test" in s.lower() for s in r["matched_signals"])

    def test_analyze_batch(self, client):
        resp = client.post("/analyze/batch", json={"records": [BENIGN_REC, CLUSTER_A_REC]})
        assert resp.status_code == 200
        assert len(resp.json()["results"]) == 2

    def test_invalid_payload_422(self, client):
        resp = client.post("/analyze", json={"records": [{"http_staus": "not_int"}]})
        assert resp.status_code == 422

    def test_empty_records_422(self, client):
        resp = client.post("/analyze", json={"records": []})
        assert resp.status_code == 422


# ── GET endpoints ──

class TestGetEndpoints:
    def test_health_200(self, client):
        resp = client.get("/health")
        assert resp.status_code == 200
        assert resp.json()["status"] == "ok"

    def test_ruleset(self, client):
        resp = client.get("/ruleset")
        assert resp.status_code == 200
        data = resp.json()
        assert "tool_user_agents" in data
        assert "crawler4j" in data["tool_user_agents"]

    def test_suspects(self, client):
        resp = client.get("/suspects")
        assert resp.status_code == 200
        data = resp.json()
        assert "suspects" in data
        assert isinstance(data["suspects"], list)

    def test_metrics_not_found(self, client):
        resp = client.get("/metrics/nonexistent_xyz")
        assert resp.status_code == 404

    def test_packs(self, client):
        resp = client.get("/packs")
        assert resp.status_code == 200
        assert "packs" in resp.json()

    def test_enrichment(self, client):
        resp = client.get("/enrichment/1.2.3.4")
        assert resp.status_code == 200
        data = resp.json()
        assert "ip" in data


# ── POST /investigate (mocked) ──

class TestInvestigateEndpoint:
    def test_investigate_mocked(self, client):
        with patch("faro.api.main.agent_run_investigate") as mock_run:
            mock_run.return_value = {
                "findings": [{"statement": "Mock finding", "source": "test", "value": 42}],
                "hypotheses": '[{"hypothesis": "H1", "confidence": 0.9}]',
                "timeline": "# Timeline\n\nMock timeline",
                "iterations": 1,
            }
            resp = client.post("/investigate", json={"question": "Test investigation", "playbook": "idor"})
            assert resp.status_code == 200
            data = resp.json()
            assert len(data["findings"]) == 1

    def test_investigate_without_question_uses_playbook(self, client, monkeypatch):
        # No question → the playbook objective drives it (agent mocked).
        import faro.api.main as m
        captured = {}

        def fake(question=None, playbook="idor", detector="idor"):
            captured["question"] = question
            captured["playbook"] = playbook
            captured["detector"] = detector
            return {"findings": [], "hypotheses": "[]", "timeline": "", "answer": ""}

        monkeypatch.setattr(m, "agent_run_investigate", fake)
        resp = client.post("/investigate", json={"playbook": "idor"})
        assert resp.status_code == 200
        assert captured["question"] is None
        assert captured["playbook"] == "idor"


# ── OpenAPI docs ──

class TestOpenAPI:
    def test_docs_accessible(self, client):
        resp = client.get("/docs")
        assert resp.status_code == 200

    def test_openapi_json(self, client):
        resp = client.get("/openapi.json")
        assert resp.status_code == 200
        schema = resp.json()
        assert "paths" in schema
        assert "/analyze" in schema["paths"]
        assert "/health" in schema["paths"]
