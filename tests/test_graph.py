"""Unit tests for faro.agent.graph — fully mocked LLMs, no network."""

from __future__ import annotations

import json
import tempfile
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from faro.agent.graph import (
    InvestigationState,
    _extract_json,
    build_graph,
    run_investigation,
)


class TestExtractJson:
    def test_trailing_prose(self):
        d = _extract_json('```json\n{"findings":[{"statement":"s","source":"x","value":1}]}\n```\nthanks!')
        assert d["findings"][0]["value"] == 1

    def test_truncated_recovers_complete_finding(self):
        d = _extract_json('```json\n{"findings":[{"statement":"A","source":"d","value":10181},{"statement":"part')
        assert any(f.get("value") == 10181 for f in d["findings"])

    def test_no_fence_prose_around(self):
        d = _extract_json('result: {"findings":[], "hypotheses":[{"hypothesis":"H"}]} done')
        assert d["hypotheses"][0]["hypothesis"] == "H"

    def test_garbage_returns_empty(self):
        assert _extract_json("no json here") == {}


# ---------------------------------------------------------------------------
# Mock LLM helpers
# ---------------------------------------------------------------------------

def _mock_llm(response_text: str) -> MagicMock:
    """Return a mock LLM that always returns *response_text*."""
    llm = MagicMock()
    resp = MagicMock()
    resp.content = response_text
    resp.tool_calls = None  # no tool calls by default
    llm.invoke.return_value = resp
    llm.bind_tools.return_value = llm
    return llm


SOLVER_JSON = json.dumps({
    "answer": "10,199 distinct invoice IDs were accessed by 10 attacker IPs.",
    "hypotheses": [
        {
            "hypothesis": "H1 — Distributed scraping",
            "confidence": 0.95,
            "evidence_for": ["5 IPs with 100% crawler UAs"],
            "evidence_against": [],
        },
    ],
    "findings": [
        {"statement": "Blast radius is 10,199 invoices", "source": "detect.blast_radius", "value": 10199},
    ],
    "gaps": ["Response body size unknown"],
    "next_steps": ["Request app-server logs"],
})

CRITIC_APPROVED = json.dumps({
    "verdict": "approved",
    "issues": [],
    "missing": [],
    "approved_claims": ["All claims verified"],
})

CRITIC_REJECTED = json.dumps({
    "verdict": "revisions_required",
    "issues": [{"severity": "error", "claim": "Missing evidence", "problem": "No source cited", "suggestion": "Cite tool output"}],
    "missing": ["Token mapping"],
    "approved_claims": [],
})


# ---------------------------------------------------------------------------
# build_graph
# ---------------------------------------------------------------------------

class TestBuildGraph:
    def test_returns_compiled_graph(self):
        graph = build_graph(
            solver_llm=_mock_llm(SOLVER_JSON),
            critic_llm=_mock_llm(CRITIC_APPROVED),
        )
        assert hasattr(graph, "invoke")

    def test_graph_invokes_and_returns_state(self):
        graph = build_graph(
            solver_llm=_mock_llm(SOLVER_JSON),
            critic_llm=_mock_llm(CRITIC_APPROVED),
        )
        result = graph.invoke({
            "question": "What is the blast radius?",
            "playbook_name": "idor",
            "max_iterations": 2,
        })
        assert "draft" in result
        assert "findings" in result
        assert "timeline" in result
        assert "iterations" in result
        assert result["iterations"] == 1  # approved on first pass


# ---------------------------------------------------------------------------
# run_investigation — file outputs
# ---------------------------------------------------------------------------

class TestRunInvestigation:
    def test_generates_three_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = run_investigation(
                question="What is the blast radius?",
                playbook="idor",
                out_dir=tmp,
                solver_llm=_mock_llm(SOLVER_JSON),
                critic_llm=_mock_llm(CRITIC_APPROVED),
            )
            out = Path(tmp)
            assert (out / "findings.json").exists()
            assert (out / "hypotheses.md").exists()
            assert (out / "timeline.md").exists()

    def test_findings_json_is_valid(self):
        with tempfile.TemporaryDirectory() as tmp:
            run_investigation(
                question="Q?",
                out_dir=tmp,
                solver_llm=_mock_llm(SOLVER_JSON),
                critic_llm=_mock_llm(CRITIC_APPROVED),
            )
            data = json.loads((Path(tmp) / "findings.json").read_text())
            assert isinstance(data, list)
            assert len(data) == 1
            assert data[0]["value"] == 10199

    def test_hypotheses_md_contains_content(self):
        with tempfile.TemporaryDirectory() as tmp:
            run_investigation(
                question="Q?",
                out_dir=tmp,
                solver_llm=_mock_llm(SOLVER_JSON),
                critic_llm=_mock_llm(CRITIC_APPROVED),
            )
            text = (Path(tmp) / "hypotheses.md").read_text()
            assert "# Hypotheses" in text
            assert "H1" in text

    def test_timeline_md_has_mermaid(self):
        with tempfile.TemporaryDirectory() as tmp:
            run_investigation(
                question="Q?",
                out_dir=tmp,
                solver_llm=_mock_llm(SOLVER_JSON),
                critic_llm=_mock_llm(CRITIC_APPROVED),
            )
            text = (Path(tmp) / "timeline.md").read_text()
            assert "mermaid" in text
            assert "gantt" in text


# ---------------------------------------------------------------------------
# Refinement loop
# ---------------------------------------------------------------------------

class TestRefinementLoop:
    def test_respects_max_iterations(self):
        """With critic always rejecting, must stop at max_iterations."""
        with tempfile.TemporaryDirectory() as tmp:
            result = run_investigation(
                question="Q?",
                out_dir=tmp,
                solver_llm=_mock_llm(SOLVER_JSON),
                critic_llm=_mock_llm(CRITIC_REJECTED),
                max_iterations=2,
            )
            assert result["iterations"] <= 2

    def test_single_iteration_when_approved(self):
        """With critic approving, only 1 solver iteration."""
        with tempfile.TemporaryDirectory() as tmp:
            result = run_investigation(
                question="Q?",
                out_dir=tmp,
                solver_llm=_mock_llm(SOLVER_JSON),
                critic_llm=_mock_llm(CRITIC_APPROVED),
                max_iterations=5,
            )
            assert result["iterations"] == 1

    def test_iterations_increment_on_rejection(self):
        """Each rejection should increment the iteration counter."""
        with tempfile.TemporaryDirectory() as tmp:
            # Max = 2, critic rejects → solver runs twice
            result = run_investigation(
                question="Q?",
                out_dir=tmp,
                solver_llm=_mock_llm(SOLVER_JSON),
                critic_llm=_mock_llm(CRITIC_REJECTED),
                max_iterations=2,
            )
            # First pass: iter=1, critic rejects → second pass: iter=2
            assert result["iterations"] == 2


# ---------------------------------------------------------------------------
# Triage node
# ---------------------------------------------------------------------------

class TestTriage:
    def test_loads_playbook(self):
        graph = build_graph(
            solver_llm=_mock_llm(SOLVER_JSON),
            critic_llm=_mock_llm(CRITIC_APPROVED),
        )
        result = graph.invoke({
            "question": "Q?",
            "playbook_name": "idor",
        })
        assert "playbook_text" in result
        assert len(result["playbook_text"]) > 500
        assert "IDOR" in result["playbook_text"]

    def test_collects_evidence_summary(self):
        graph = build_graph(
            solver_llm=_mock_llm(SOLVER_JSON),
            critic_llm=_mock_llm(CRITIC_APPROVED),
        )
        result = graph.invoke({
            "question": "Q?",
            "playbook_name": "idor",
        })
        assert "evidence_summary" in result
        assert "Case Summary" in result["evidence_summary"]


# ---------------------------------------------------------------------------
# Solver node — graceful degradation
# ---------------------------------------------------------------------------

class TestSolverDegradation:
    def test_solver_error_produces_valid_draft(self):
        """If the LLM raises, the solver must still produce a JSON draft."""
        bad_llm = MagicMock()
        bad_llm.invoke.side_effect = RuntimeError("LLM unavailable")
        bad_llm.bind_tools.return_value = bad_llm

        graph = build_graph(
            solver_llm=bad_llm,
            critic_llm=_mock_llm(CRITIC_APPROVED),
        )
        result = graph.invoke({
            "question": "Q?",
            "playbook_name": "idor",
        })
        assert "draft" in result
        assert "Solver unavailable" in result["draft"]


# ---------------------------------------------------------------------------
# Compose node
# ---------------------------------------------------------------------------

class TestCompose:
    def test_extracts_timeline(self):
        graph = build_graph(
            solver_llm=_mock_llm(SOLVER_JSON),
            critic_llm=_mock_llm(CRITIC_APPROVED),
        )
        result = graph.invoke({
            "question": "What was the timeline?",
            "playbook_name": "idor",
        })
        assert "timeline" in result
        assert "gantt" in result["timeline"]


# ---------------------------------------------------------------------------
# State validation
# ---------------------------------------------------------------------------

class TestState:
    def test_state_keys_present(self):
        graph = build_graph(
            solver_llm=_mock_llm(SOLVER_JSON),
            critic_llm=_mock_llm(CRITIC_APPROVED),
        )
        result = graph.invoke({
            "question": "Q?",
            "playbook_name": "idor",
        })
        expected = {
            "question", "playbook_name", "playbook_text", "evidence_summary",
            "draft", "critique", "findings", "hypotheses", "timeline",
            "iterations", "max_iterations",
        }
        for key in expected:
            assert key in result, f"Missing state key: {key}"
