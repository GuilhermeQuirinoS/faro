"""Tests for faro.reporting — per-dataset, self-identifying, honest reports."""

from __future__ import annotations

import json
from pathlib import Path

from faro import reporting


def _write(p: Path, data: dict) -> None:
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(data), encoding="utf-8")


def _seed_packs(packs: Path) -> None:
    _write(packs / "case_summary.json", {
        "case": "IDOR test",
        "dataset": {
            "file": "data/raw/single_actor.csv", "sha256": "a" * 64,
            "total_rows": 100, "total_source_ips": 10, "total_unique_tokens": 5,
            "total_unique_invoices": 50,
            "date_range": {"min": "2025-10-01", "max": "2025-12-31", "span_days": 92},
        },
        "blast_radius": {"cluster_A": 10, "combined": 10, "pct_of_invoice_space": 20.0},
        "clusters_summary": {"A": {"label": "single-actor", "ip_count": 1, "total_requests": 40}},
        "n_clusters": 1,
    })
    _write(packs / "clusters.json", {
        "cluster_A": {
            "label": "single-actor sequential enumeration", "ip_count": 1,
            "ips": ["1.2.3.4"], "total_requests": 40, "tokens": ["ATUSER-ID-bot"],
            "temporal": {"pattern": "burst", "active_days": 1,
                         "first_seen": "2025-10-21 02:00:00", "last_seen": "2025-10-21 03:00:00"},
            "blast_radius": 10,
        }
    })


def _patch_paths(monkeypatch, tmp_path: Path) -> tuple[Path, Path, Path]:
    packs = tmp_path / "packs"
    agent = tmp_path / "agent"
    out = tmp_path / "reports"
    monkeypatch.setattr(reporting, "PACKS", packs)
    monkeypatch.setattr(reporting, "AGENT_DIR", agent)
    monkeypatch.setattr(reporting, "CLEAN", tmp_path / "nope.parquet")
    return packs, agent, out


def test_no_report_before_agent(tmp_path, monkeypatch):
    """A report must NOT be generated before the LLM/agent analysis exists."""
    packs, agent, out = _patch_paths(monkeypatch, tmp_path)
    _seed_packs(packs)  # deterministic packs present, but NO agent run

    written = reporting.render_reports(out)
    assert written == []
    assert not (out / "technical_report.md").exists()
    assert not (out / "executive_summary.md").exists()


def test_stale_report_cleared_when_agent_absent(tmp_path, monkeypatch):
    """Activating a dataset with no agent run clears a stale report from another."""
    packs, agent, out = _patch_paths(monkeypatch, tmp_path)
    _seed_packs(packs)
    out.mkdir(parents=True, exist_ok=True)
    (out / "technical_report.md").write_text("# stale report from another dataset", encoding="utf-8")

    reporting.render_reports(out)
    assert not (out / "technical_report.md").exists()  # stale one removed


def test_report_with_agent(tmp_path, monkeypatch):
    packs, agent, out = _patch_paths(monkeypatch, tmp_path)
    _seed_packs(packs)
    _write(agent / "summary.json", {
        "answer": "The endpoint was enumerated by a single actor.",
        "findings": [{"statement": "IP 1.2.3.4 walked invoices sequentially", "source": "get_top_ips"}],
        "hypotheses": [{"hypothesis": "Sequential IDOR enumeration", "confidence": 0.9,
                        "evidence_for": "monotonic invoice_id", "evidence_against": "none"}],
        "iterations": 2,
    })

    reporting.render_reports(out)
    tech = (out / "technical_report.md").read_text(encoding="utf-8")
    exec_md = (out / "executive_summary.md").read_text(encoding="utf-8")

    assert "✅ run" in tech  # header reflects the agent ran
    assert "walked invoices sequentially" in tech  # finding rendered
    assert "single actor" in exec_md  # AI assessment in exec summary
    assert "NOT run" not in tech
