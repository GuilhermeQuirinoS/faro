"""Unit tests for faro.agent.run — CLI with --mock flag."""

from __future__ import annotations

import tempfile
from pathlib import Path

import pytest

from faro.agent.run import main


class TestCLI:
    def test_help(self, capsys):
        with pytest.raises(SystemExit) as exc:
            main(["--help"])
        assert exc.value.code == 0

    def test_no_question_uses_playbook_objective(self):
        # The playbook drives the investigation — no --question required.
        with tempfile.TemporaryDirectory() as tmp:
            rc = main(["--playbook", "idor", "--mock", "--out", tmp])
            assert rc == 0

    def test_mock_run_generates_artefacts(self):
        with tempfile.TemporaryDirectory() as tmp:
            rc = main([
                "--question", "What is the blast radius?",
                "--playbook", "idor",
                "--mock",
                "--out", tmp,
            ])
            assert rc == 0
            out = Path(tmp)
            assert (out / "findings.json").exists()
            assert (out / "hypotheses.md").exists()
            assert (out / "timeline.md").exists()
            assert (out / "trace.json").exists()
            assert (out / "trace.md").exists()

    def test_custom_playbook(self):
        """--playbook account_takeover should run without error."""
        with tempfile.TemporaryDirectory() as tmp:
            rc = main([
                "--question", "Were any accounts compromised?",
                "--playbook", "account_takeover",
                "--mock",
                "--out", tmp,
            ])
            assert rc == 0

    def test_max_iterations_flag(self):
        with tempfile.TemporaryDirectory() as tmp:
            rc = main([
                "--question", "Q?",
                "--mock",
                "--max-iterations", "1",
                "--out", tmp,
            ])
            assert rc == 0

    def test_prints_summary(self, capsys):
        with tempfile.TemporaryDirectory() as tmp:
            main([
                "--question", "What is the blast radius?",
                "--mock",
                "--out", tmp,
            ])
            captured = capsys.readouterr()
            assert "Findings:" in captured.out
            assert "Artefacts written to" in captured.out
