"""CLI entrypoint for FARO agent investigations.

Usage::

    python -m faro.agent.run --question "What is the blast radius?" --playbook idor

"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from unittest.mock import MagicMock


def main(argv: list[str] | None = None) -> int:
    """Run an investigation from the command line.

    Returns exit code (0 = success).
    """
    parser = argparse.ArgumentParser(
        prog="faro-agent",
        description="FARO — Forensic Agent (Solver–Critic investigation)",
    )
    parser.add_argument(
        "--packs",
        default="evidence/evidence_packs",
        help="Directory with evidence packs (default: evidence/evidence_packs)",
    )
    parser.add_argument(
        "--playbook",
        default="idor",
        help="Playbook name (default: idor)",
    )
    parser.add_argument(
        "--question",
        default=None,
        help="Optional focus question. If omitted, the playbook's objective drives "
             "the investigation (selecting a playbook IS the investigation).",
    )
    parser.add_argument(
        "--out",
        default=None,
        dest="out_dir",
        help="Output directory (default: evidence/agent_runs)",
    )
    parser.add_argument(
        "--mock",
        action="store_true",
        default=False,
        help="Use mock LLMs for testing (no API keys needed)",
    )
    parser.add_argument(
        "--max-iterations",
        type=int,
        default=2,
        help="Max solver–critic refinement loops (default: 2)",
    )
    args = parser.parse_args(argv)

    # Lazy import so --help is instant
    from faro.agent.graph import run_investigation

    solver_llm = None
    critic_llm = None
    if args.mock:
        solver_llm = _mock_solver()
        critic_llm = _mock_critic()

    from faro.agent.playbooks import playbook_objective
    effective = args.question or playbook_objective(args.playbook)
    print(f"FARO Agent — Playbook: {args.playbook}")
    print(f"Objective: {effective}")
    print(f"Mock mode: {'ON' if args.mock else 'OFF (real LLMs)'}")
    print()

    result = run_investigation(
        question=args.question,
        playbook=args.playbook,
        packs_dir=args.packs,
        out_dir=args.out_dir or "evidence/agent_runs",
        solver_llm=solver_llm,
        critic_llm=critic_llm,
        max_iterations=args.max_iterations,
    )

    findings = result.get("findings", [])
    print(f"\nFindings: {len(findings)} items")
    for f in findings[:5]:
        print(f"  - {f.get('statement', str(f)[:100])}")

    out = Path(args.out_dir or "evidence/agent_runs")
    print(f"\nArtefacts written to: {out}")
    for name in ["findings.json", "hypotheses.md", "timeline.md", "trace.json", "trace.md"]:
        p = out / name
        if p.exists():
            print(f"  {p}")

    return 0


def _mock_solver() -> MagicMock:
    """Return a mock Solver LLM for testing."""
    from unittest.mock import MagicMock
    llm = MagicMock()
    resp = MagicMock()
    resp.content = json.dumps({
        "answer": "Mock investigation result.",
        "hypotheses": [
            {"hypothesis": "H1 — Distributed scraping", "confidence": 0.9, "evidence_for": ["5 IPs with crawler UAs"], "evidence_against": []},
        ],
        "findings": [
            {"statement": "10,199 invoices accessed", "source": "detect.blast_radius", "value": 10199},
        ],
        "gaps": ["Response body sizes unknown"],
        "next_steps": ["Request app-server logs"],
    })
    resp.tool_calls = None
    llm.invoke.return_value = resp
    llm.bind_tools.return_value = llm
    return llm


def _mock_critic() -> MagicMock:
    """Return a mock Critic LLM for testing."""
    from unittest.mock import MagicMock
    llm = MagicMock()
    resp = MagicMock()
    resp.content = json.dumps({"verdict": "approved", "issues": [], "missing": [], "approved_claims": ["All ok"]})
    llm.invoke.return_value = resp
    return llm


if __name__ == "__main__":
    sys.exit(main())
