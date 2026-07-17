"""Tests for faro.pipeline (the app's deterministic analysis engine) and its
API endpoints. Heavy runs are mocked — no 1.18 GB reprocessing in the suite.
"""

from __future__ import annotations

from fastapi.testclient import TestClient

from faro import pipeline
from faro.api.main import app


class TestPipelineModule:
    def test_artifacts_exist_returns_bool(self):
        assert isinstance(pipeline.artifacts_exist(), bool)

    def test_status_structure(self):
        s = pipeline.status()
        assert {"state", "step", "summary", "error"} <= set(s)

    def test_csv_available_bool(self):
        assert isinstance(pipeline.csv_available(), bool)

    def test_reuse_when_already_processed(self, monkeypatch):
        # An already-processed dataset (by hash) is REUSED, not reprocessed.
        from faro import workspace
        monkeypatch.setattr(pipeline, "csv_available", lambda *a, **k: True)
        monkeypatch.setattr(
            pipeline.ingest, "integrity_report",
            lambda *a, **k: {"file_sha256": "d" * 64, "rows": 10},
        )
        monkeypatch.setattr(workspace, "is_processed", lambda cid: True)
        restored = {}
        monkeypatch.setattr(workspace, "restore", lambda cid: restored.setdefault("cid", cid))
        monkeypatch.setattr(workspace, "set_active", lambda cid: None)

        out = pipeline.run_pipeline(csv_path="x.csv", enrich=False, force=False)
        assert out.get("reused") is True
        assert "timings_s" not in out  # engine did not run
        assert restored.get("cid")


class TestPipelineEndpoints:
    def test_status_endpoint(self):
        with TestClient(app) as c:
            r = c.get("/pipeline/status")
            assert r.status_code == 200
            assert "artifacts_exist" in r.json()

    def test_run_endpoint_starts(self, monkeypatch):
        calls = {}
        monkeypatch.setattr(
            pipeline, "run_pipeline_background",
            lambda *a, **k: calls.setdefault("started", True),
        )
        # Ensure csv_available so we don't hit the 409 branch.
        monkeypatch.setattr(pipeline, "csv_available", lambda *a, **k: True)
        monkeypatch.setattr(pipeline, "status", lambda: {"state": "idle"})
        with TestClient(app) as c:
            r = c.post("/pipeline/run")
            assert r.status_code == 200
            assert r.json()["status"] == "started"
            assert calls.get("started") is True

    def test_run_endpoint_conflict_without_csv(self, monkeypatch):
        monkeypatch.setattr(pipeline, "csv_available", lambda *a, **k: False)
        with TestClient(app) as c:
            r = c.post("/pipeline/run")
            assert r.status_code == 409
