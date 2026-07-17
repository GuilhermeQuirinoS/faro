"""Unit tests for faro.agent.llms — prompt rendering, no real LLM calls."""

from __future__ import annotations

import pytest

from faro.agent.llms import _DeepSeekChatModel, get_critic, get_solver, render_prompt


# ---------------------------------------------------------------------------
# render_prompt
# ---------------------------------------------------------------------------

class TestRenderPrompt:
    def test_solver_renders_all_placeholders(self):
        result = render_prompt(
            "solver",
            playbook="PLAYBOOK_CONTENT",
            evidence_summary="EVIDENCE_CONTENT",
            question="QUESTION_CONTENT",
        )
        assert "PLAYBOOK_CONTENT" in result
        assert "EVIDENCE_CONTENT" in result
        assert "QUESTION_CONTENT" in result
        # No UNRENDERED placeholders (single braces with keyword-like names)
        import re
        unrendered = re.findall(r"\{(\w+)\}", result)
        assert not unrendered, f"Unrendered placeholders: {unrendered}"

    def test_critic_renders_all_placeholders(self):
        result = render_prompt(
            "critic",
            evidence_summary="EVIDENCE_CONTENT",
            draft_findings="DRAFT_CONTENT",
        )
        assert "EVIDENCE_CONTENT" in result
        assert "DRAFT_CONTENT" in result
        import re
        unrendered = re.findall(r"\{(\w+)\}", result)
        assert not unrendered, f"Unrendered placeholders: {unrendered}"

    def test_missing_placeholder_raises_key_error(self):
        with pytest.raises(KeyError):
            render_prompt("solver", playbook="x")  # missing evidence_summary and question

    def test_nonexistent_template_raises(self):
        with pytest.raises(FileNotFoundError):
            render_prompt("nonexistent")

    def test_solver_contains_faro_solver_header(self):
        result = render_prompt(
            "solver",
            playbook="x",
            evidence_summary="y",
            question="z",
        )
        assert "FARO-Solver" in result

    def test_critic_contains_faro_critic_header(self):
        result = render_prompt(
            "critic",
            evidence_summary="x",
            draft_findings="y",
        )
        assert "FARO-Critic" in result

    def test_solver_output_format_section_present(self):
        result = render_prompt(
            "solver",
            playbook="x",
            evidence_summary="y",
            question="z",
        )
        assert "Output format" in result
        assert "hypotheses" in result
        assert "findings" in result

    def test_critic_output_format_section_present(self):
        result = render_prompt(
            "critic",
            evidence_summary="x",
            draft_findings="y",
        )
        assert "Output format" in result
        assert "verdict" in result
        assert "issues" in result

    def test_template_is_multiline(self):
        result = render_prompt(
            "solver",
            playbook="pb",
            evidence_summary="ev",
            question="q",
        )
        assert "\n" in result
        assert len(result) > 500


# ---------------------------------------------------------------------------
# get_solver
# ---------------------------------------------------------------------------

class TestGetSolver:
    def test_returns_claude_model(self):
        from faro.agent.llms import _ClaudeChatModel
        solver = get_solver()
        assert isinstance(solver, _ClaudeChatModel)

    def test_temperature_is_zero(self):
        solver = get_solver()
        assert solver.temperature == 0.0

    def test_no_api_call_at_construction(self):
        """get_solver() must not call the API — just build the client."""
        solver = get_solver()
        assert solver.model is not None


# ---------------------------------------------------------------------------
# get_critic
# ---------------------------------------------------------------------------

class TestGetCritic:
    def test_returns_deepseek_model(self):
        critic = get_critic()
        assert isinstance(critic, _DeepSeekChatModel)

    def test_llm_type_is_deepseek(self):
        critic = get_critic()
        assert critic._llm_type == "deepseek-chat"

    def test_temperature_is_zero(self):
        critic = get_critic()
        assert critic.temperature == 0.0

    def test_no_api_call_at_construction(self):
        """get_critic() must not call the API — just build the client."""
        critic = get_critic()
        assert critic.model is not None


# ---------------------------------------------------------------------------
# _DeepSeekChatModel — degrade gracefully
# ---------------------------------------------------------------------------

class TestDeepSeekDegradation:
    def test_api_error_returns_graceful_degradation(self):
        """When the DeepSeek API is unreachable, return a structured error."""
        import httpx
        from unittest.mock import patch

        from langchain_core.messages import HumanMessage

        model = _DeepSeekChatModel(api_key="fake")
        with patch("faro.agent.llms.httpx.post") as mock_post:
            mock_post.side_effect = httpx.ConnectError("Connection refused")

            result = model._generate([HumanMessage(content="test")])
            content = result.generations[0].message.content
            assert "revisions_required" in content
            assert "Critic unavailable" in content

    def test_successful_response(self):
        """Happy path: API returns valid JSON."""
        from unittest.mock import MagicMock, patch

        from langchain_core.messages import HumanMessage

        model = _DeepSeekChatModel(api_key="fake")
        with patch("faro.agent.llms.httpx.post") as mock_post:
            mock_resp = MagicMock()
            mock_resp.json.return_value = {
                "choices": [{"message": {"content": '{"verdict": "approved"}'}}],
            }
            mock_resp.raise_for_status = MagicMock()
            mock_post.return_value = mock_resp

            result = model._generate([HumanMessage(content="test")])
            assert "approved" in result.generations[0].message.content


# ---------------------------------------------------------------------------
# render_prompt — model override via env
# ---------------------------------------------------------------------------

class TestModelEnvOverride:
    def test_solver_model_env(self, monkeypatch):
        monkeypatch.setenv("FARO_SOLVER_MODEL", "claude-opus-4-8")
        solver = get_solver()
        assert solver.model == "claude-opus-4-8"

    def test_critic_model_env(self, monkeypatch):
        monkeypatch.setenv("FARO_CRITIC_MODEL", "deepseek-reasoner")
        critic = get_critic()
        assert critic.model == "deepseek-reasoner"
