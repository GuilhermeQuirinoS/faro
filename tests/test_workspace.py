"""Tests for faro.workspace — multi-case archive/restore/registry (temp dirs)."""

from __future__ import annotations

import shutil

import pytest

from faro import workspace as w


@pytest.fixture
def ws(tmp_path, monkeypatch):
    ev = tmp_path / "evidence"
    monkeypatch.setattr(w, "EVIDENCE", ev)
    monkeypatch.setattr(w, "CASES", ev / "cases")
    monkeypatch.setattr(w, "REGISTRY", ev / "registry.json")
    # Seed active artifacts
    (ev / "aggregates").mkdir(parents=True)
    (ev / "aggregates" / "clean.parquet").write_text("v1", encoding="utf-8")
    (ev / "evidence_packs").mkdir(parents=True)
    (ev / "evidence_packs" / "case_summary.json").write_text("{}", encoding="utf-8")
    return w


class TestCaseIdentity:
    def test_case_id_is_content_unique(self):
        cid = w.case_id_for("data/raw/foo bar.csv", "abcdef1234567890")
        assert cid == "foo_bar_abcdef12"


class TestArchiveRestore:
    def test_roundtrip_and_registry(self, ws):
        cid = "ds_deadbeef"
        ws.archive_active(cid)
        ws.register(cid, name="ds", csv_path="x.csv", sha256="deadbeef" * 8, rows=42)
        ws.set_active(cid)

        assert ws.is_processed(cid)
        assert ws.active_case() == cid
        assert any(c["case_id"] == cid and c["active"] for c in ws.list_cases())
        assert ws.find_case_by_hash("deadbeef" * 8) == cid

        # Mutate active, then restore → archived content comes back.
        (ws.EVIDENCE / "aggregates" / "clean.parquet").write_text("v2", encoding="utf-8")
        ws.restore(cid)
        assert (ws.EVIDENCE / "aggregates" / "clean.parquet").read_text(encoding="utf-8") == "v1"

    def test_registry_empty_then_not(self, ws):
        assert ws.registry_is_empty()
        ws.register("a_1", name="a", csv_path="a.csv", sha256="a" * 64, rows=1)
        assert not ws.registry_is_empty()

    def test_is_processed_false_without_archive(self, ws):
        # Registered but no archived case_summary → not processed.
        ws.register("ghost_1", name="g", csv_path="g.csv", sha256="g" * 64, rows=0)
        assert ws.is_processed("ghost_1") is False

    def test_restore_clears_stale_agent_runs(self, ws):
        # Case A processed WITH an agent run; case B processed WITHOUT one.
        (ws.EVIDENCE / "agent_runs").mkdir(parents=True, exist_ok=True)
        (ws.EVIDENCE / "agent_runs" / "summary.json").write_text(
            '{"findings": [1]}', encoding="utf-8")
        ws.archive_active("case_a")
        # Now no agent run for case B.
        shutil.rmtree(ws.EVIDENCE / "agent_runs")
        ws.archive_active("case_b")

        ws.restore("case_a")
        assert (ws.EVIDENCE / "agent_runs" / "summary.json").exists()
        # Switching to B (no agent run) must NOT inherit A's findings.
        ws.restore("case_b")
        assert not (ws.EVIDENCE / "agent_runs" / "summary.json").exists()


class TestDatasetEndpoints:
    def test_datasets_endpoint(self):
        from fastapi.testclient import TestClient
        from faro.api.main import app
        with TestClient(app) as c:
            r = c.get("/datasets")
            assert r.status_code == 200
            assert "cases" in r.json()

    def test_activate_requires_case_id(self):
        from fastapi.testclient import TestClient
        from faro.api.main import app
        with TestClient(app) as c:
            assert c.post("/datasets/activate", json={}).status_code == 422

    def test_activate_unknown_case(self):
        from fastapi.testclient import TestClient
        from faro.api.main import app
        with TestClient(app) as c:
            assert c.post("/datasets/activate", json={"case_id": "nope_00000000"}).status_code == 404

    def test_available_datasets_endpoint(self):
        from fastapi.testclient import TestClient
        from faro.api.main import app
        with TestClient(app) as c:
            r = c.get("/datasets/available")
            assert r.status_code == 200
            body = r.json()
            assert "datasets" in body
            for d in body["datasets"]:
                assert {"path", "name", "size_mb", "processed", "active"} <= set(d)
