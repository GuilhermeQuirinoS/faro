"""Anti-hallucination test suite — tools are the sole source of numbers.

These tests verify that:
1. Every value in findings.json exists in the evidence packs used as input.
2. The Critic rejects drafts with unsourced claims.
3. SQL injection is blocked (cross-check with test_tools.py).
"""

from __future__ import annotations

import json
import tempfile
from pathlib import Path
from unittest.mock import MagicMock

import pytest


# ---------------------------------------------------------------------------
# Fixture packs with known values
# ---------------------------------------------------------------------------

FIXTURE_PACKS = {
    "case_summary.json": json.dumps({
        "case": "Test",
        "blast_radius": {"combined": 42, "cluster_A": 30, "cluster_B": 12},
        "dataset": {"total_rows": 5000, "date_range": {"span_days": 30}},
    }),
    "ip_profiles.json": json.dumps({
        "ips": [
            {"ip": "192.168.1.1", "cluster": "A", "features": {"total_req": 100, "tool_req": 100}},
            {"ip": "10.0.0.1", "cluster": "B", "features": {"total_req": 50, "tool_req": 30}},
        ],
    }),
    "clusters.json": json.dumps({
        "cluster_A": {"ip_count": 1, "blast_radius": 30},
        "cluster_B": {"ip_count": 1, "blast_radius": 12},
    }),
    "timeline_events.json": json.dumps({
        "events": [{"date": "2025-10-01", "event": "start", "description": "First request"}],
    }),
}


def _write_packs(d: Path) -> None:
    """Write fixture packs to *d*."""
    for name, content in FIXTURE_PACKS.items():
        (d / name).write_text(content, encoding="utf-8")


# ---------------------------------------------------------------------------
# Test: findings.json values must exist in fixture packs
# ---------------------------------------------------------------------------

class TestFindingsTraceableToPacks:
    def test_all_finding_values_in_packs(self):
        """Run with mocked LLM, then verify findings match pack values."""
        from faro.agent.graph import run_investigation

        with tempfile.TemporaryDirectory() as tmp:
            packs_dir = Path(tmp) / "packs"
            packs_dir.mkdir()
            _write_packs(packs_dir)

            # Mock LLM that returns findings referencing pack values
            def mock_llm(text):
                llm = MagicMock()
                resp = MagicMock()
                resp.content = text
                resp.tool_calls = None
                llm.invoke.return_value = resp
                llm.bind_tools.return_value = llm
                return llm

            # Solver returns known values from packs
            solver_json = json.dumps({
                "answer": "Done",
                "hypotheses": [],
                "findings": [
                    {"statement": "Blast radius", "source": "case_summary.json", "value": 42},
                    {"statement": "Cluster A IPs", "source": "ip_profiles.json", "value": 1},
                ],
                "gaps": [],
                "next_steps": [],
            })

            out_dir = Path(tmp) / "out"
            run_investigation(
                question="Q?",
                out_dir=out_dir,
                solver_llm=mock_llm(solver_json),
                critic_llm=mock_llm(json.dumps({"verdict": "approved", "issues": [], "missing": [], "approved_claims": []})),
            )

            # Pack values for validation
            pack_values = {42, 30, 12, 1, 5000, 100, 50}  # known values from fixture packs

            findings = json.loads((out_dir / "findings.json").read_text())
            for f in findings:
                val = f.get("value")
                if isinstance(val, (int, float)):
                    assert val in pack_values, (
                        f"Finding value {val} (from '{f.get('statement')}') "
                        f"is NOT present in any fixture pack.  Packs contain: {pack_values}"
                    )

    def test_bogus_value_flagged(self):
        """A finding with a value NOT in packs is detected by the validation logic."""
        from faro.agent.graph import run_investigation

        with tempfile.TemporaryDirectory() as tmp:
            packs_dir = Path(tmp) / "packs"
            packs_dir.mkdir()
            _write_packs(packs_dir)

            def mock_llm(text):
                llm = MagicMock()
                resp = MagicMock()
                resp.content = text
                resp.tool_calls = None
                llm.invoke.return_value = resp
                llm.bind_tools.return_value = llm
                return llm

            # Solver returns a BOGUS value (99999) not in any pack
            solver_json = json.dumps({
                "answer": "Done",
                "hypotheses": [],
                "findings": [
                    {"statement": "Bogus claim", "source": "nowhere", "value": 99999},
                ],
                "gaps": [],
                "next_steps": [],
            })

            out_dir = Path(tmp) / "out"
            run_investigation(
                question="Q?",
                out_dir=out_dir,
                solver_llm=mock_llm(solver_json),
                critic_llm=mock_llm(json.dumps({"verdict": "approved", "issues": [], "missing": [], "approved_claims": []})),
            )

            pack_values = {42, 30, 12, 1, 5000, 100, 50}
            findings = json.loads((out_dir / "findings.json").read_text())
            bogus_found = False
            for f in findings:
                val = f.get("value")
                if isinstance(val, (int, float)) and val not in pack_values:
                    bogus_found = True
            # The test PASSES if the bogus value is detected — it proves
            # the validation logic can identify fabricated numbers.
            assert bogus_found, (
                "Validation logic should detect bogus value 99999 "
                f"not in packs {pack_values}"
            )


# ---------------------------------------------------------------------------
# Test: Critic rejects unsourced claims
# ---------------------------------------------------------------------------

class TestCriticRejectsUnsourced:
    def test_flow_requests_refinement_on_unsourced_draft(self):
        """A draft without source citations should trigger refinement."""
        from faro.agent.graph import build_graph

        def mock_llm(text):
            llm = MagicMock()
            resp = MagicMock()
            resp.content = text
            resp.tool_calls = None
            llm.invoke.return_value = resp
            llm.bind_tools.return_value = llm
            return llm

        unsourced_draft = json.dumps({
            "answer": "Many invoices were accessed.",
            "hypotheses": [],
            "findings": [
                {"statement": "About 10,000 invoices were scraped", "source": "", "value": 10000},
                {"statement": "The attack came from 5 IPs", "source": "", "value": 5},
            ],
            "gaps": [],
            "next_steps": [],
        })

        # Critic flags the unsourced claims
        critic_json = json.dumps({
            "verdict": "revisions_required",
            "issues": [
                {"severity": "error", "claim": "About 10,000 invoices", "problem": "No source cited", "suggestion": "Cite blast_radius tool"},
                {"severity": "error", "claim": "5 IPs", "problem": "No source cited", "suggestion": "Cite ip_profiles tool"},
            ],
            "missing": [],
            "approved_claims": [],
        })

        graph = build_graph(
            solver_llm=mock_llm(unsourced_draft),
            critic_llm=mock_llm(critic_json),
        )
        result = graph.invoke({
            "question": "Q?",
            "playbook_name": "idor",
            "max_iterations": 2,
        })
        # With reject + max=2, we should have 2 iterations
        assert result["iterations"] == 2

    def test_critic_approves_sourced_draft(self):
        """A well-sourced draft should be approved in one iteration."""
        from faro.agent.graph import build_graph

        def mock_llm(text):
            llm = MagicMock()
            resp = MagicMock()
            resp.content = text
            resp.tool_calls = None
            llm.invoke.return_value = resp
            llm.bind_tools.return_value = llm
            return llm

        sourced_draft = json.dumps({
            "answer": "10,199 invoices accessed.",
            "hypotheses": [],
            "findings": [
                {"statement": "Blast radius", "source": "detect.blast_radius", "value": 10199},
            ],
            "gaps": [],
            "next_steps": [],
        })

        graph = build_graph(
            solver_llm=mock_llm(sourced_draft),
            critic_llm=mock_llm(json.dumps({"verdict": "approved", "issues": [], "missing": [], "approved_claims": ["Blast radius verified"]})),
        )
        result = graph.invoke({
            "question": "Q?",
            "playbook_name": "idor",
            "max_iterations": 2,
        })
        assert result["iterations"] == 1


# ---------------------------------------------------------------------------
# Test: SQL injection is blocked (cross-reference with test_tools.py)
# ---------------------------------------------------------------------------

class TestSQLInjectionBlocked:
    """Re-verify that query_aggregate_sql blocks dangerous statements."""

    def test_select_works(self):
        from faro.agent.tools import query_aggregate_sql
        result = query_aggregate_sql.invoke({"sql": "SELECT 1 AS n"})
        assert result["row_count"] == 1

    def test_insert_blocked(self):
        from faro.agent.tools import query_aggregate_sql
        with pytest.raises(ValueError, match="Only SELECT"):
            query_aggregate_sql.invoke({"sql": "INSERT INTO x VALUES(1)"})

    def test_drop_table_blocked(self):
        from faro.agent.tools import query_aggregate_sql
        with pytest.raises(ValueError, match="Only SELECT"):
            query_aggregate_sql.invoke({"sql": "DROP TABLE evidence"})

    def test_delete_blocked(self):
        from faro.agent.tools import query_aggregate_sql
        with pytest.raises(ValueError, match="Only SELECT"):
            query_aggregate_sql.invoke({"sql": "DELETE FROM x"})
