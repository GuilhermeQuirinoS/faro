from pathlib import Path

from faro.qa_agents import (
    BreachRuleAgent,
    BusinessRuleAgent,
    ContractAgent,
    FunctionalQAAgent,
    NonFunctionalQAAgent,
    SecurityQAAgent,
    generate_qa_report,
)


def test_all_six_agents_exist_and_run(tmp_path: Path) -> None:
    """Every QA agent must run without raising and return at least one check."""
    root = Path(__file__).resolve().parents[1]
    agents = [
        BreachRuleAgent(),
        ContractAgent(),
        BusinessRuleAgent(),
        SecurityQAAgent(),
        FunctionalQAAgent(),
        NonFunctionalQAAgent(),
    ]
    for agent in agents:
        checks = agent.run(root)
        assert isinstance(checks, list), f"{agent.name} did not return a list"
        assert len(checks) >= 1, f"{agent.name} returned no checks"


def test_generate_qa_report_creates_html_and_summary(tmp_path: Path) -> None:
    output = tmp_path / "qa_report.html"

    report = generate_qa_report(workspace_root=Path(__file__).resolve().parents[1], output_path=output)

    assert output.exists()
    assert report["summary"]["agents_total"] == 6
    assert report["summary"]["checks_total"] >= 30  # 6 agents each with multiple checks
    assert report["summary"]["passed_checks"] >= 0
    assert report["summary"]["failed_checks"] >= 0
    # All 6 agent names must appear in the HTML
    for name in (
        "Breach & Rule QA",
        "Contract QA",
        "Business Rule QA",
        "Security QA",
        "Functional QA",
        "Non-Functional QA",
    ):
        assert name in report["html"], f"Missing agent '{name}' in HTML report"


def test_security_agent_detects_missing_env_hygiene(tmp_path: Path) -> None:
    """Security agent checks secrets hygiene (env example, gitignore, env vars for keys)."""
    root = Path(__file__).resolve().parents[1]
    agent = SecurityQAAgent()
    checks = agent.run(root)
    check_names = {c["name"] for c in checks}
    assert "sec:env_example_exists" in check_names
    assert "sec:api_keys_from_env" in check_names
    assert "sec:sql_injection_guard" in check_names


def test_functional_agent_finds_all_endpoints(tmp_path: Path) -> None:
    """Functional agent must detect all expected API endpoints."""
    root = Path(__file__).resolve().parents[1]
    agent = FunctionalQAAgent()
    checks = agent.run(root)
    check_names = {c["name"] for c in checks}
    assert "func:endpoint:/health" in check_names
    assert "func:endpoint:/case/summary" in check_names
    assert "func:endpoint:/analyze" in check_names


def test_nonfunctional_agent_checks_streaming_and_resilience(tmp_path: Path) -> None:
    """Non-functional agent checks streaming ingestion and error resilience."""
    root = Path(__file__).resolve().parents[1]
    agent = NonFunctionalQAAgent()
    checks = agent.run(root)
    check_names = {c["name"] for c in checks}
    assert "nf:streaming_ingestion" in check_names
    assert "nf:agent_solver_fallback" in check_names
    assert "nf:python_min_version" in check_names
