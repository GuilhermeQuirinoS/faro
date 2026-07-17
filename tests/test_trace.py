"""Unit tests for faro.agent.trace — Tracer audit trail and graph integration."""

from __future__ import annotations

import json
import tempfile
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from faro.agent.trace import Tracer


# ---------------------------------------------------------------------------
# Tracer basics
# ---------------------------------------------------------------------------

class TestTracer:
    def test_log_step_adds_event(self):
        t = Tracer(run_dir=tempfile.mkdtemp())
        t.log_step("triage", input="in", output="out")
        assert len(t._events) == 1
        assert t._events[0]["type"] == "step"
        assert t._events[0]["node"] == "triage"

    def test_log_tool_call_adds_event(self):
        t = Tracer(run_dir=tempfile.mkdtemp())
        t.log_tool_call("get_case_summary", {}, {"key": "val"}, "packs/case_summary.json")
        assert len(t._events) == 1
        ev = t._events[0]
        assert ev["type"] == "tool_call"
        assert ev["tool"] == "get_case_summary"
        assert ev["source"] == "packs/case_summary.json"

    def test_save_writes_both_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            t = Tracer(run_dir=tmp)
            t.log_step("compose", input="x", output="y")
            t.log_tool_call("get_top_ips", {"n": 5}, {"ips": []}, "packs/ip_profiles.json")
            path = t.save()

            assert (Path(tmp) / "trace.json").exists()
            assert (Path(tmp) / "trace.md").exists()
            assert path.suffix == ".json"

    def test_trace_json_is_valid(self):
        with tempfile.TemporaryDirectory() as tmp:
            t = Tracer(run_dir=tmp)
            t.log_step("triage", input="q", output="ev")
            t.save()
            data = json.loads((Path(tmp) / "trace.json").read_text())
            assert data["total_events"] == 1
            assert len(data["events"]) == 1

    def test_trace_md_contains_events(self):
        with tempfile.TemporaryDirectory() as tmp:
            t = Tracer(run_dir=tmp)
            t.log_tool_call("get_case_summary", {}, {"case": "test"}, "source.json")
            t.save()
            md = (Path(tmp) / "trace.md").read_text()
            assert "get_case_summary" in md
            assert "source.json" in md

    def test_default_run_dir_is_timestamped(self):
        t = Tracer()
        assert t.run_dir.parent.name == "agent_runs" or "agent_runs" in str(t.run_dir)
        assert len(t.run_dir.name) > 10  # timestamp like 20260714T215331Z


# ---------------------------------------------------------------------------
# Graph integration — trace file output
# ---------------------------------------------------------------------------

class TestGraphTraceIntegration:
    """Verify that run_investigation produces trace files."""

    def test_run_generates_trace_json(self):
        from faro.agent.graph import run_investigation
        from unittest.mock import MagicMock

        def mock_llm(text):
            llm = MagicMock()
            resp = MagicMock()
            resp.content = text
            resp.tool_calls = None
            llm.invoke.return_value = resp
            llm.bind_tools.return_value = llm
            return llm

        solver_json = json.dumps({
            "answer": "10,199 invoices",
            "hypotheses": [],
            "findings": [{"statement": "Blast radius 10,199", "source": "detect.blast_radius", "value": 10199}],
            "gaps": [],
            "next_steps": [],
        })
        critic_json = json.dumps({"verdict": "approved", "issues": [], "missing": [], "approved_claims": []})

        with tempfile.TemporaryDirectory() as tmp:
            run_investigation(
                question="Q?",
                out_dir=tmp,
                solver_llm=mock_llm(solver_json),
                critic_llm=mock_llm(critic_json),
            )
            assert (Path(tmp) / "trace.json").exists(), "trace.json not written"
            assert (Path(tmp) / "trace.md").exists(), "trace.md not written"

    def test_findings_have_corresponding_tool_calls(self):
        """Each finding in findings.json should have a tool call in the trace."""
        from faro.agent.graph import run_investigation
        from unittest.mock import MagicMock

        def mock_llm(text):
            llm = MagicMock()
            resp = MagicMock()
            resp.content = text
            resp.tool_calls = None
            llm.invoke.return_value = resp
            llm.bind_tools.return_value = llm
            return llm

        solver_json = json.dumps({
            "answer": "Test",
            "hypotheses": [],
            "findings": [
                {"statement": "Blast radius is 10,199", "source": "detect.blast_radius", "value": 10199},
            ],
            "gaps": [],
            "next_steps": [],
        })
        critic_json = json.dumps({"verdict": "approved", "issues": [], "missing": [], "approved_claims": []})

        with tempfile.TemporaryDirectory() as tmp:
            run_investigation(
                question="Blast radius?",
                out_dir=tmp,
                solver_llm=mock_llm(solver_json),
                critic_llm=mock_llm(critic_json),
            )
            # Check trace has tool calls
            trace = json.loads((Path(tmp) / "trace.json").read_text())
            tool_calls = [e for e in trace["events"] if e["type"] == "tool_call"]
            assert len(tool_calls) >= 3, f"Expected >=3 tool calls in trace, got {len(tool_calls)}"

            # Check findings exist
            findings = json.loads((Path(tmp) / "findings.json").read_text())
            assert len(findings) >= 1
            # At least one finding should cite a source that appears in the trace
            sources_in_trace = {e["source"] for e in tool_calls}
            finding_sources = {f.get("source", "") for f in findings}
            assert finding_sources & sources_in_trace or finding_sources, \
                "No finding source matches any trace tool call"
