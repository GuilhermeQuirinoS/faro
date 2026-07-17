"""Unit tests for faro.agent.playbooks — loader and checklist content rules."""

from __future__ import annotations

import pytest

from faro.agent.playbooks import list_playbooks, load_playbook


# ---------------------------------------------------------------------------
# list_playbooks
# ---------------------------------------------------------------------------

class TestListPlaybooks:
    def test_returns_at_least_three(self):
        names = list_playbooks()
        assert len(names) >= 3

    def test_includes_idor(self):
        assert "idor" in list_playbooks()

    def test_includes_account_takeover(self):
        assert "account_takeover" in list_playbooks()

    def test_includes_scraping(self):
        assert "scraping" in list_playbooks()

    def test_all_names_are_stems(self):
        for name in list_playbooks():
            assert "." not in name, f"'{name}' should be a stem without extension"


# ---------------------------------------------------------------------------
# load_playbook
# ---------------------------------------------------------------------------

class TestLoadPlaybook:
    def test_returns_string(self):
        text = load_playbook("idor")
        assert isinstance(text, str)
        assert len(text) > 500

    def test_raises_file_not_found(self):
        with pytest.raises(FileNotFoundError, match="nonexistent"):
            load_playbook("nonexistent")

    def test_starts_with_title(self):
        text = load_playbook("idor")
        assert text.lstrip().startswith("# IDOR")

    def test_account_takeover_loads(self):
        text = load_playbook("account_takeover")
        assert len(text) > 100
        assert "Account Takeover" in text

    def test_scraping_loads(self):
        text = load_playbook("scraping")
        assert len(text) > 100
        assert "Web Scraping" in text


# ---------------------------------------------------------------------------
# idor.md content rules (the critical acceptance criteria)
# ---------------------------------------------------------------------------

class TestIdorContentRules:
    """The idor.md playbook must be a checklist, NOT a prescriptive script."""

    @pytest.fixture(scope="class")
    def text(self):
        return load_playbook("idor")

    def test_has_checklist_disclaimer(self, text):
        """Must state that the agent decides HOW to investigate."""
        assert "checklist" in text.lower()
        assert "how" in text.lower()

    def test_no_tool_instructions(self, text):
        """Must NOT contain instructions like 'call tool X' or 'use get_*'."""
        import re
        banned = [
            r"\bcall\s+the\s+tool\b",
            r"\bcall\s+get_\w+\b",
            r"\buse\s+the\s+\w+\s+tool\b",
            r"\binvoke\s+get_\w+\b",
        ]
        for pattern in banned:
            assert not re.search(pattern, text, re.IGNORECASE), (
                f"idor.md contains tool instruction: matches '{pattern}'"
            )

    def test_no_numbered_prescriptive_steps(self, text):
        """Must NOT contain numbered prescriptive steps like 'Step 1: call X'."""
        # Numbered lists are fine for questions, but not for instructions like
        # "1. Call get_case_summary" or "1. Run the metrics tool"
        import re
        step_patterns = [
            r"\d+\.\s*(Call|Run|Execute|Invoke|Use|Query)\s+\w+",
        ]
        for pattern in step_patterns:
            assert not re.search(pattern, text, re.IGNORECASE), (
                f"idor.md contains prescriptive step: matches '{pattern}'"
            )

    def test_has_mandatory_questions_section(self, text):
        assert "Mandatory Questions" in text
        # Count numbered items within the questions section
        section_start = text.find("Mandatory Questions")
        section = text[section_start:]
        numbered = [l for l in section.splitlines() if l.strip() and l.strip()[0].isdigit()]
        assert len(numbered) >= 8, f"Expected >=8 numbered questions, got {len(numbered)}"

    def test_has_evidence_section(self, text):
        assert "Evidence to Collect" in text

    def test_has_hypotheses_section(self, text):
        assert "Default Hypotheses" in text
        assert "H1" in text
        assert "H2" in text

    def test_has_severity_criteria_section(self, text):
        assert "Severity Criteria" in text
        assert "Low" in text
        assert "Critical" in text

    def test_has_deliverables_section(self, text):
        assert "Deliverables" in text

    def test_references_adr_000(self, text):
        assert "ADR-000" in text


# ---------------------------------------------------------------------------
# Skeletons have required sections
# ---------------------------------------------------------------------------

class TestSkeletonSections:
    @pytest.mark.parametrize("name", ["account_takeover", "scraping"])
    def test_has_all_required_sections(self, name):
        text = load_playbook(name)
        for section in [
            "Mandatory Questions",
            "Evidence to Collect",
            "Default Hypotheses",
            "Severity Criteria",
            "Deliverables",
        ]:
            assert section in text, f"{name}.md missing section: {section}"

    @pytest.mark.parametrize("name", ["account_takeover", "scraping"])
    def test_has_checklist_disclaimer(self, name):
        text = load_playbook(name)
        assert "checklist" in text.lower()

    @pytest.mark.parametrize("name", ["account_takeover", "scraping"])
    def test_no_tool_instructions(self, name):
        import re
        text = load_playbook(name)
        assert not re.search(r"\bcall\s+get_\w+\b", text, re.IGNORECASE)
