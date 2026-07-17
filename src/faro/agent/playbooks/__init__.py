"""Agent playbooks — lightweight investigation checklists (the *what*, not the *how*).

Each playbook is a Markdown file defining the mandatory questions, evidence
categories, default hypotheses, and severity criteria for a specific attack
type.  The agent is free to decide **how** to investigate — which tools to
call, in what order, and how to synthesise findings — as long as every
question and hypothesis in the playbook is addressed.
"""

from __future__ import annotations

from pathlib import Path

_PLAYBOOKS_DIR = Path(__file__).resolve().parent


def load_playbook(name: str) -> str:
    """Return the full Markdown text of a playbook.

    Args:
        name: Playbook name without extension (e.g. ``"idor"``).

    Returns:
        The playbook content as a raw Markdown string.

    Raises:
        FileNotFoundError: If no ``{name}.md`` exists in the playbooks directory.
    """
    path = _PLAYBOOKS_DIR / f"{name}.md"
    if not path.exists():
        available = ", ".join(list_playbooks()) or "(none)"
        raise FileNotFoundError(
            f"Playbook '{name}' not found.  Available: {available}"
        )
    return path.read_text(encoding="utf-8")


def list_playbooks() -> list[str]:
    """List all available playbook names (without ``.md`` extension)."""
    return sorted(
        p.stem for p in _PLAYBOOKS_DIR.glob("*.md")
    )


def playbook_objective(name: str) -> str:
    """Return a playbook's stated objective — the investigation directive.

    The objective replaces a free-form question: selecting a playbook *is* the
    investigation. Extracted from the ``> **Objective:** …`` line at the top of
    the playbook; falls back to a generic directive if absent.
    """
    text = load_playbook(name)
    for line in text.splitlines():
        s = line.strip().lstrip(">").strip()
        if s.lower().startswith("**objective:**"):
            return s[len("**objective:**"):].strip()
    return (
        f"Execute the '{name}' forensic playbook: determine what happened, the "
        "scope/impact and forensic interpretation, addressing every mandatory question."
    )
