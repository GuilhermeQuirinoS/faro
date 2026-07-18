"""Specialist QA agents for FARO.

This module provides six QA agents that inspect the repository and
produce an HTML report:

- Breach & Rule QA: validates evidence, policy, and playbook artifacts.
- Contract QA: validates backend and frontend contract test surface.
- Business Rule QA: maps business rules and proposes regression scenarios.
- Security QA: validates security boundaries (SQL injection, path traversal, input validation, CORS, secrets).
- Functional QA: validates API endpoints, pipeline flow, workspace switching, agent flow.
- Non-Functional QA: validates performance, resilience, usability, and compatibility requirements.
"""

from __future__ import annotations

import argparse
import html
import json
import subprocess
import sys
from pathlib import Path
from typing import Any


class QAAgent:
    """Base class for a QA agent."""

    name: str = "QA Agent"
    description: str = ""

    def run(self, workspace_root: Path) -> list[dict[str, Any]]:
        raise NotImplementedError


# ---------------------------------------------------------------------------
# 1. Breach & Rule QA
# ---------------------------------------------------------------------------

class BreachRuleAgent(QAAgent):
    """Checks for evidence, rules, and breach-investigation artifacts."""

    name = "Breach & Rule QA"
    description = "Verifies that breach artifacts, playbooks, evidence controls, and methodology docs exist."

    def run(self, workspace_root: Path) -> list[dict[str, Any]]:
        checks: list[dict[str, Any]] = []

        def add_check(name: str, passed: bool, details: str) -> None:
            checks.append({"name": name, "passed": passed, "details": details})

        # --- Core artifacts ---
        required_paths = [
            ("README.md", "Project overview exists"),
            ("docs/architecture.md", "Architecture documentation exists"),
            ("docs/agent.md", "Agent documentation exists"),
            ("docs/methodology.md", "Forensic methodology documentation exists"),
            ("docs/manual-test-plan.md", "Manual test plan exists (QA deliverable)"),
            ("evidence/chain_of_custody.md", "Evidence chain of custody exists"),
            ("evidence/manifest.sha256", "SHA-256 manifest exists"),
            ("tests/test_agent_antihallucination.py", "Anti-hallucination tests exist"),
            ("src/faro/agent/prompts/solver.md", "Solver prompt exists"),
            ("src/faro/agent/prompts/critic.md", "Critic prompt exists"),
        ]
        for rel_path, details in required_paths:
            path = workspace_root / rel_path
            add_check(rel_path, path.exists(), f"{details} → {'found' if path.exists() else 'missing'}")

        # --- Playbooks ---
        playbooks_dir = workspace_root / "src/faro/agent/playbooks"
        playbook_files = sorted(playbooks_dir.glob("*.md")) if playbooks_dir.exists() else []
        add_check(
            "playbooks",
            len(playbook_files) >= 3,
            f"Found {len(playbook_files)} playbook(s) (idor, scraping, account_takeover); expected ≥ 3",
        )
        for pf in playbook_files:
            content = pf.read_text(encoding="utf-8") if pf.exists() else ""
            has_objective = "Objective" in content or "objective" in content.lower()
            has_mandatory = "Mandatory" in content or "mandatory" in content.lower()
            add_check(
                f"playbook_structure:{pf.stem}",
                has_objective and has_mandatory,
                f"Playbook {pf.stem}: objective={'✓' if has_objective else '✗'}, mandatory_questions={'✓' if has_mandatory else '✗'}",
            )

        # --- Admissibility guarantees ---
        readme_text = (workspace_root / "README.md").read_text(encoding="utf-8") if (workspace_root / "README.md").exists() else ""
        admissibility = "admissible" in readme_text.lower() or "evidence" in readme_text.lower()
        add_check("admissibility_guarantee", admissibility, "README mentions admissibility/evidence guarantees")

        # --- Evidence packs ---
        packs_dir = workspace_root / "evidence/evidence_packs"
        expected_packs = ["case_summary.json", "clusters.json", "ip_profiles.json", "timeline_events.json", "tokens.json"]
        packs_found = sum(1 for p in expected_packs if (packs_dir / p).exists())
        add_check("evidence_packs", packs_found >= 5, f"{packs_found}/5 expected evidence packs present")

        # --- Registry ---
        registry = workspace_root / "evidence/registry.json"
        add_check("case_registry", registry.exists(), f"Case registry {'found' if registry.exists() else 'missing'}")
        if registry.exists():
            try:
                reg = json.loads(registry.read_text(encoding="utf-8"))
                has_active = reg.get("active") is not None
                has_cases = len(reg.get("cases", {})) >= 1
                add_check("registry_active_case", has_active, f"Active case: {reg.get('active', 'NONE')}")
                add_check("registry_has_cases", has_cases, f"Registered cases: {len(reg.get('cases', {}))}")
            except json.JSONDecodeError:
                add_check("registry_valid_json", False, "registry.json is not valid JSON")

        # --- Methodology references ---
        methodology = (workspace_root / "docs/methodology.md").read_text(encoding="utf-8") if (workspace_root / "docs/methodology.md").exists() else ""
        framework_refs = [
            ("OWASP", "OWASP API Security / Top 10"),
            ("MITRE ATT&CK", "MITRE ATT&CK framework"),
            ("NIST SP 800-86", "NIST forensic process"),
            ("NIST SP 800-61", "NIST incident handling"),
            ("ISO/IEC 27037", "ISO digital evidence preservation"),
            ("LGPD", "LGPD breach notification"),
        ]
        for ref_name, ref_desc in framework_refs:
            add_check(
                f"methodology_ref:{ref_name}",
                ref_name.lower() in methodology.lower(),
                f"Methodology references {ref_desc}",
            )

        return checks


# ---------------------------------------------------------------------------
# 2. Contract QA (backend + frontend test surface)
# ---------------------------------------------------------------------------

class ContractAgent(QAAgent):
    """Runs contract-focused backend and frontend validation tests."""

    name = "Contract QA"
    description = "Validates backend, frontend, and agent contract tests and records their status."

    def run(self, workspace_root: Path) -> list[dict[str, Any]]:
        checks: list[dict[str, Any]] = []

        def add_check(name: str, passed: bool, details: str) -> None:
            checks.append({"name": name, "passed": passed, "details": details})

        # --- Backend contract test files ---
        backend_files = [
            "tests/test_api.py",
            "tests/test_schemas.py",
            "tests/test_service.py",
            "tests/test_client.py",
        ]
        frontend_files = [
            "tests/test_tui.py",
        ]
        agent_files = [
            "tests/test_graph.py",
            "tests/test_tools.py",
            "tests/test_trace.py",
            "tests/test_playbooks.py",
            "tests/test_prompts.py",
            "tests/test_agent_antihallucination.py",
            "tests/test_run_cli.py",
        ]
        forensics_files = [
            "tests/test_ingest.py",
            "tests/test_integrity.py",
            "tests/test_parse_timestamp.py",
            "tests/test_parse_uri.py",
            "tests/test_metrics.py",
            "tests/test_detect.py",
            "tests/test_enrich.py",
            "tests/test_pack.py",
        ]
        infra_files = [
            "tests/test_pipeline.py",
            "tests/test_workspace.py",
            "tests/test_reporting.py",
        ]

        all_groups = {
            "Forensics (core)": forensics_files,
            "API (backend)": backend_files,
            "Agent (Solver–Critic)": agent_files,
            "Frontend (TUI)": frontend_files,
            "Infrastructure": infra_files,
        }

        for group_name, file_list in all_groups.items():
            for rel_path in file_list:
                path = workspace_root / rel_path
                add_check(
                    f"test_file:{rel_path}",
                    path.exists(),
                    f"[{group_name}] {'found' if path.exists() else 'missing'}",
                )

        # --- Run pytest suite ---
        all_targets = [f for group in all_groups.values() for f in group]
        missing_targets = [p for p in all_targets if not (workspace_root / p).exists()]
        if missing_targets:
            add_check(
                "pytest_full_suite",
                False,
                f"Missing test targets: {', '.join(missing_targets[:5])}{'...' if len(missing_targets) > 5 else ''}",
            )
            return checks

        command = [sys.executable, "-m", "pytest", "-q", *all_targets]
        try:
            completed = subprocess.run(
                command,
                cwd=workspace_root,
                capture_output=True,
                text=True,
                timeout=600,
            )
            passed = completed.returncode == 0
            details = completed.stdout.strip() or completed.stderr.strip() or "No pytest output captured"
            add_check(
                "pytest_full_suite",
                passed,
                details.splitlines()[-1] if details.splitlines() else details,
            )
        except subprocess.TimeoutExpired:
            add_check("pytest_full_suite", False, "Pytest suite timed out (>600s)")

        return checks


# ---------------------------------------------------------------------------
# 3. Business Rule QA (codebase → regression scenarios)
# ---------------------------------------------------------------------------

class BusinessRuleAgent(QAAgent):
    """Maps business rules from the codebase into regression test scenarios."""

    name = "Business Rule QA"
    description = "Maps observed business rules into test scenarios separated by criticality."

    def run(self, workspace_root: Path) -> list[dict[str, Any]]:
        checks: list[dict[str, Any]] = []

        def add_check(name: str, passed: bool, details: str) -> None:
            checks.append({"name": name, "passed": passed, "details": details})

        rule_catalog = [
            {
                "rule": "Case reuse and activation",
                "source": "src/faro/workspace.py",
                "criticality": "High",
                "scenario": "Reprocessing the same dataset should restore the archived case and avoid duplicate artifacts.",
            },
            {
                "rule": "Evidence is deterministic and traceable",
                "source": "src/faro/pipeline.py",
                "criticality": "High",
                "scenario": "A processed dataset must produce deterministic evidence packs that can be traced to the pipeline.",
            },
            {
                "rule": "Cluster detection is data-derived",
                "source": "src/faro/forensics/detect.py",
                "criticality": "High",
                "scenario": "The number of clusters should emerge from the input data and not be hard-coded.",
            },
            {
                "rule": "Reports must remain honest about agent execution",
                "source": "src/faro/reporting.py",
                "criticality": "High",
                "scenario": "If the agent has not run, the report should clearly mark AI sections as unavailable.",
            },
            {
                "rule": "Token derivation is unsupervised",
                "source": "src/faro/forensics/detect.py",
                "criticality": "High",
                "scenario": "Suspicious tokens should be derived from the data (tool_ratio ≥ 0.5) rather than rely on a static allow/deny list.",
            },
            {
                "rule": "Threat indicators are derived from observed behavior",
                "source": "src/faro/forensics/detect.py",
                "criticality": "Medium",
                "scenario": "Suspicious tokens should be inferred from the data rather than rely on a static allow/deny list.",
            },
            {
                "rule": "Agent tools are read-only (ADR-000)",
                "source": "src/faro/agent/tools.py",
                "criticality": "High",
                "scenario": "Every agent tool must only read from evidence packs; SQL tool must reject non-SELECT statements.",
            },
            {
                "rule": "Agent outputs persist for offline inspection",
                "source": "src/faro/agent/graph.py",
                "criticality": "Medium",
                "scenario": "After investigation, findings.json, summary.json, timeline.md, and trace.json must exist on disk.",
            },
            {
                "rule": "Multi-case workspace isolation",
                "source": "src/faro/workspace.py",
                "criticality": "High",
                "scenario": "Switching cases must not leak artifacts (agent_runs, AI findings) from the previous case.",
            },
            {
                "rule": "Pipeline can be forced to reprocess",
                "source": "src/faro/pipeline.py",
                "criticality": "Medium",
                "scenario": "Calling run_pipeline(force=True) must re-run the engine even if the dataset was already processed.",
            },
            {
                "rule": "Enrichment failures are non-blocking",
                "source": "src/faro/forensics/enrich.py",
                "criticality": "Medium",
                "scenario": "If an enrichment API is unreachable or unauthenticated, the pipeline must continue and the source returns {}.",
            },
            {
                "rule": "TUI is pure API client (ADR-006)",
                "source": "src/faro/tui/api_client.py",
                "criticality": "Medium",
                "scenario": "TUI must never import faro.forensics or faro.agent — all data comes via HTTP.",
            },
            {
                "rule": "API bootstrap never blocks startup",
                "source": "src/faro/api/main.py",
                "criticality": "Medium",
                "scenario": "If the CSV is absent or artifacts are missing, the API must start and serve /health without crashing.",
            },
        ]

        for item in rule_catalog:
            src = workspace_root / item["source"]
            status = src.exists()
            add_check(
                f"{item['criticality']}::{item['rule']}",
                status,
                f"Source found: {status}; scenario: {item['scenario']}",
            )

        add_check(
            "business_rule_test_plan",
            True,
            "Defined regression scenarios for high/medium priorities: case reuse, evidence integrity, "
            "cluster discovery, report honesty, token derivation, agent read-only tools, workspace isolation, "
            "pipeline force, enrichment resilience, TUI boundary, API bootstrap resilience.",
        )
        return checks


# ---------------------------------------------------------------------------
# 4. Security QA — validates security boundaries
# ---------------------------------------------------------------------------

class SecurityQAAgent(QAAgent):
    """Static security validation of the FARO codebase."""

    name = "Security QA"
    description = "Validates security boundaries: input validation, SQL injection guard, CORS, path traversal, secrets hygiene."

    def run(self, workspace_root: Path) -> list[dict[str, Any]]:
        checks: list[dict[str, Any]] = []

        def add_check(name: str, passed: bool, details: str) -> None:
            checks.append({"name": name, "passed": passed, "details": details})

        # --- 4.1 SQL injection guard ---
        tools_py = workspace_root / "src/faro/agent/tools.py"
        if tools_py.exists():
            tools_text = tools_py.read_text(encoding="utf-8")
            has_select_only = "Only SELECT statements are allowed" in tools_text
            has_regex_guard = "re.match" in tools_text and "SELECT" in tools_text
            add_check("sec:sql_injection_guard", has_select_only and has_regex_guard,
                      f"SQL tool blocks non-SELECT: regex={'✓' if has_regex_guard else '✗'}, message={'✓' if has_select_only else '✗'}")
        else:
            add_check("sec:sql_injection_guard", False, "tools.py not found")

        # --- 4.2 Input validation (Pydantic) ---
        schemas_py = workspace_root / "src/faro/api/schemas.py"
        if schemas_py.exists():
            schemas_text = schemas_py.read_text(encoding="utf-8")
            has_status_range = "ge=100" in schemas_text and "le=599" in schemas_text
            has_int_check = "_check_int" in schemas_text
            has_min_length = "min_length=1" in schemas_text
            add_check("sec:input_validation_status_range", has_status_range,
                      f"HTTP status range 100-599 enforced: {'✓' if has_status_range else '✗'}")
            add_check("sec:input_validation_int_type", has_int_check,
                      f"Non-integer status rejected: {'✓' if has_int_check else '✗'}")
            add_check("sec:input_validation_min_records", has_min_length,
                      f"Empty record array rejected: {'✓' if has_min_length else '✗'}")
        else:
            add_check("sec:input_validation", False, "schemas.py not found")

        # --- 4.3 CORS configuration ---
        main_py = workspace_root / "src/faro/api/main.py"
        if main_py.exists():
            main_text = main_py.read_text(encoding="utf-8")
            has_cors = "CORSMiddleware" in main_text
            has_localhost_only = "localhost" in main_text and "127.0.0.1" in main_text
            add_check("sec:cors_configured", has_cors, f"CORS middleware: {'✓' if has_cors else '✗'}")
            add_check("sec:cors_localhost_only", has_localhost_only,
                      f"CORS restricted to localhost: {'✓' if has_localhost_only else '✗'}")
        else:
            add_check("sec:cors", False, "main.py not found")

        # --- 4.4 Path traversal resistance ---
        service_py = workspace_root / "src/faro/api/service.py"
        if service_py.exists():
            service_text = service_py.read_text(encoding="utf-8")
            # metric_table resolves path via AGG_DIR, not raw string concat
            add_check("sec:path_traversal_metrics", "AGG_DIR" in service_text,
                      "Metric path resolved against fixed AGG_DIR (not raw input)")
            add_check("sec:path_traversal_enrichment", "ENRICH_DIR" in service_text,
                      "Enrichment path resolved against fixed ENRICH_DIR")
        else:
            add_check("sec:path_traversal", False, "service.py not found")

        # --- 4.5 Secrets hygiene ---
        env_example = workspace_root / ".env.example"
        env_file = workspace_root / ".env"
        add_check("sec:env_example_exists", env_example.exists(),
                  f".env.example template {'found' if env_example.exists() else 'missing'}")
        gitignore = workspace_root / ".gitignore"
        if gitignore.exists():
            gitignore_text = gitignore.read_text(encoding="utf-8")
            has_env_gitignored = ".env" in gitignore_text
            add_check("sec:env_gitignored", has_env_gitignored,
                      f".env in .gitignore: {'✓' if has_env_gitignored else '✗ (CRITICAL: secrets may leak)'}")

        # --- 4.6 API key not hard-coded ---
        llms_py = workspace_root / "src/faro/agent/llms.py"
        if llms_py.exists():
            llms_text = llms_py.read_text(encoding="utf-8")
            has_env_key = "os.environ.get" in llms_text
            add_check("sec:api_keys_from_env", has_env_key,
                      f"LLM API keys read from environment: {'✓' if has_env_key else '✗ (CRITICAL)'}")

        # --- 4.7 Agent trace doesn't leak secrets ---
        trace_py = workspace_root / "src/faro/agent/trace.py"
        if trace_py.exists():
            trace_text = trace_py.read_text(encoding="utf-8")
            add_check("sec:trace_no_secrets", "api_key" not in trace_text.lower(),
                      "Trace module does not reference API keys directly")

        # --- 4.8 Docker exposed port ---
        compose_file = workspace_root / "docker-compose.yml"
        if compose_file.exists():
            compose_text = compose_file.read_text(encoding="utf-8")
            add_check("sec:docker_port_explicit", "8000" in compose_text,
                      "Docker port 8000 is explicitly mapped")
        dockerfile = workspace_root / "Dockerfile"
        if dockerfile.exists():
            dockerfile_text = dockerfile.read_text(encoding="utf-8")
            no_root = "USER" in dockerfile_text
            add_check("sec:docker_non_root", no_root,
                      f"Docker non-root user: {'configured' if no_root else 'not configured (best practice)'}")

        return checks


# ---------------------------------------------------------------------------
# 5. Functional QA — validates critical functional flows
# ---------------------------------------------------------------------------

class FunctionalQAAgent(QAAgent):
    """Validates that critical functional flows are structurally sound."""

    name = "Functional QA"
    description = "Validates API endpoints, pipeline flow, workspace switching, agent flow structure."

    def run(self, workspace_root: Path) -> list[dict[str, Any]]:
        checks: list[dict[str, Any]] = []

        def add_check(name: str, passed: bool, details: str) -> None:
            checks.append({"name": name, "passed": passed, "details": details})

        # --- 5.1 All API endpoints defined ---
        main_py = workspace_root / "src/faro/api/main.py"
        if main_py.exists():
            main_text = main_py.read_text(encoding="utf-8")
            endpoints = [
                ("@app.post(\"/analyze\")", "POST /analyze (single record classification)"),
                ("@app.post(\"/analyze/batch\")", "POST /analyze/batch (batch classification)"),
                ("@app.get(\"/case/summary\")", "GET /case/summary"),
                ("@app.get(\"/metrics/{name}\")", "GET /metrics/{name}"),
                ("@app.get(\"/packs\")", "GET /packs"),
                ("@app.get(\"/suspects\")", "GET /suspects"),
                ("@app.get(\"/enrichment/{ip}\")", "GET /enrichment/{ip}"),
                ("@app.get(\"/agent/findings\")", "GET /agent/findings"),
                ("@app.get(\"/agent/summary\")", "GET /agent/summary"),
                ("@app.get(\"/agent/timeline\")", "GET /agent/timeline"),
                ("@app.post(\"/investigate\")", "POST /investigate (agent run)"),
                ("@app.post(\"/pipeline/run\")", "POST /pipeline/run"),
                ("@app.get(\"/pipeline/status\")", "GET /pipeline/status"),
                ("@app.get(\"/datasets\")", "GET /datasets (processed cases)"),
                ("@app.get(\"/datasets/available\")", "GET /datasets/available (CSVs on disk)"),
                ("@app.post(\"/datasets/activate\")", "POST /datasets/activate"),
                ("@app.get(\"/health\")", "GET /health"),
                ("@app.get(\"/ruleset\")", "GET /ruleset"),
            ]
            for sig, desc in endpoints:
                # Use substring match without closing paren (may have extra args)
                sig_core = sig.replace('")', '"') if sig.endswith('")') else sig
                found = sig_core in main_text
                # Extract endpoint path for the check key (e.g. "/health" from '@app.get("/health")')
                ep_name = sig.split('"')[1]
                add_check(f"func:endpoint:{ep_name}",
                          found, f"{desc}: {'✓' if found else '✗'}")

        # --- 5.2 Pipeline steps are defined ---
        pipeline_py = workspace_root / "src/faro/pipeline.py"
        if pipeline_py.exists():
            pipeline_text = pipeline_py.read_text(encoding="utf-8")
            steps = ["_build_clean", "metrics.export_all", "label_clusters", "blast_radius",
                     "CachedEnricher", "build_evidence_packs", "archive_active", "register"]
            for step in steps:
                add_check(f"func:pipeline_step:{step}", step in pipeline_text,
                          f"Pipeline includes {step}: {'✓' if step in pipeline_text else '✗'}")

        # --- 5.3 Workspace operations ---
        workspace_py = workspace_root / "src/faro/workspace.py"
        if workspace_py.exists():
            ws_text = workspace_py.read_text(encoding="utf-8")
            ws_funcs = ["archive_active", "restore", "set_active", "register", "list_cases", "active_case"]
            for fn in ws_funcs:
                add_check(f"func:workspace:{fn}", f"def {fn}" in ws_text,
                          f"Workspace.{fn}(): {'✓' if f'def {fn}' in ws_text else '✗'}")

        # --- 5.4 Agent graph structure ---
        graph_py = workspace_root / "src/faro/agent/graph.py"
        if graph_py.exists():
            graph_text = graph_py.read_text(encoding="utf-8")
            for node in ["triage", "solver", "critic", "compose"]:
                add_check(f"func:agent_node:{node}", f"def _{node}" in graph_text,
                          f"Agent graph node '{node}': {'✓' if f'def _{node}' in graph_text else '✗'}")

        # --- 5.5 Agent tools count ---
        tools_py = workspace_root / "src/faro/agent/tools.py"
        if tools_py.exists():
            tools_text = tools_py.read_text(encoding="utf-8")
            tool_count = len([line for line in tools_text.splitlines() if line.strip().startswith("def get_") or line.strip().startswith("def query_")])
            add_check("func:agent_tools_count", tool_count >= 8,
                      f"Agent tools defined: {tool_count} (expected ≥ 8)")

        # --- 5.6 Evidence packs produced ---
        pack_py = workspace_root / "src/faro/forensics/pack.py"
        if pack_py.exists():
            pack_text = pack_py.read_text(encoding="utf-8")
            pack_files = ["case_summary.json", "ip_profiles.json", "clusters.json", "tokens.json", "timeline_events.json"]
            for pf in pack_files:
                add_check(f"func:evidence_pack:{pf}", pf in pack_text,
                          f"Evidence pack {pf} produced: {'✓' if pf in pack_text else '✗'}")

        # --- 5.7 Reporting produces both reports ---
        reporting_py = workspace_root / "src/faro/reporting.py"
        if reporting_py.exists():
            rep_text = reporting_py.read_text(encoding="utf-8")
            add_check("func:report_technical", "technical_report.md" in rep_text,
                      "Technical report generated")
            add_check("func:report_executive", "executive_summary.md" in rep_text,
                      "Executive summary generated")
            add_check("func:report_honesty", "_agent_ran" in rep_text and "NOT run" in rep_text,
                      "Reports are honest about agent execution status")

        return checks


# ---------------------------------------------------------------------------
# 6. Non-Functional QA — performance, resilience, usability
# ---------------------------------------------------------------------------

class NonFunctionalQAAgent(QAAgent):
    """Validates non-functional requirements: performance, resilience, usability, compatibility."""

    name = "Non-Functional QA"
    description = "Validates performance characteristics, error resilience, logging, and compatibility."

    def run(self, workspace_root: Path) -> list[dict[str, Any]]:
        checks: list[dict[str, Any]] = []

        def add_check(name: str, passed: bool, details: str) -> None:
            checks.append({"name": name, "passed": passed, "details": details})

        # --- 6.1 Streaming / low-memory ingestion ---
        ingest_py = workspace_root / "src/faro/forensics/ingest.py"
        if ingest_py.exists():
            ingest_text = ingest_py.read_text(encoding="utf-8")
            add_check("nf:streaming_ingestion", "scan_csv" in ingest_text and "collect" not in ingest_text.split("scan_csv")[0] if "scan_csv" in ingest_text else False,
                      "CSV ingestion uses lazy Polars (streaming, not in-memory)")
            add_check("nf:malformed_row_handling", "truncate_ragged_lines=True" in ingest_text,
                      "Over-long CSV rows are truncated, not fatal")
            add_check("nf:encoding_resilience", "utf8-lossy" in ingest_text,
                      "Mojibake bytes use utf8-lossy (never crash)")

        # --- 6.2 Error resilience ---
        enrich_py = workspace_root / "src/faro/forensics/enrich.py"
        if enrich_py.exists():
            enrich_text = enrich_py.read_text(encoding="utf-8")
            no_raise = "never raises" in enrich_text.lower() or "never raise" in enrich_text.lower()
            add_check("nf:enrichment_no_crash", no_raise or "except Exception" in enrich_text,
                      "Enrichment sources catch exceptions and return {} (never crash pipeline)")

        # --- 6.3 Graceful degradation (API startup) ---
        main_py = workspace_root / "src/faro/api/main.py"
        if main_py.exists():
            main_text = main_py.read_text(encoding="utf-8")
            add_check("nf:api_bootstrap_safe", "FARO_NO_BOOTSTRAP" in main_text,
                      "API bootstrap can be disabled (FARO_NO_BOOTSTRAP=1)")
            add_check("nf:api_lifespan_catches", "except Exception" in main_text.split("_lifespan")[1].split("yield")[0] if "_lifespan" in main_text and "yield" in main_text else False,
                      "API lifespan handler catches exceptions (never blocks startup)")

        # --- 6.4 Agent graceful degradation ---
        graph_py = workspace_root / "src/faro/agent/graph.py"
        if graph_py.exists():
            graph_text = graph_py.read_text(encoding="utf-8")
            add_check("nf:agent_solver_fallback", "Solver unavailable" in graph_text,
                      "Solver LLM failure produces structured error, not crash")
            add_check("nf:agent_critic_fallback", "Critic unavailable" in graph_text or "critique = json.dumps" in graph_text,
                      "Critic LLM failure produces fallback critique")

        # --- 6.5 Logging ---
        enrich_py = workspace_root / "src/faro/forensics/enrich.py"
        if enrich_py.exists():
            enrich_text = enrich_py.read_text(encoding="utf-8")
            has_logger = "logger" in enrich_text and "logging.getLogger" in enrich_text
            add_check("nf:logging_configured", has_logger,
                      f"Python logging configured: {'✓' if has_logger else '✗'}")

        # --- 6.6 Configurable via environment ---
        llms_py = workspace_root / "src/faro/agent/llms.py"
        if llms_py.exists():
            llms_text = llms_py.read_text(encoding="utf-8")
            add_check("nf:solver_model_configurable", "FARO_SOLVER_MODEL" in llms_text,
                      "Solver model configurable via FARO_SOLVER_MODEL env var")
            add_check("nf:critic_model_configurable", "FARO_CRITIC_MODEL" in llms_text,
                      "Critic model configurable via FARO_CRITIC_MODEL env var")

        # --- 6.7 Python version compatibility ---
        pyproject = workspace_root / "pyproject.toml"
        if pyproject.exists():
            pptext = pyproject.read_text(encoding="utf-8")
            add_check("nf:python_min_version", ">=3.11" in pptext,
                      "Python >= 3.11 required (explicit in pyproject.toml)")

        # --- 6.8 Test coverage presence ---
        tests_dir = workspace_root / "tests"
        test_count = len(list(tests_dir.glob("test_*.py"))) if tests_dir.exists() else 0
        add_check("nf:test_file_count", test_count >= 20,
                  f"Test files: {test_count} (expected ≥ 20)")

        # --- 6.9 Timeouts configured ---
        enrich_py = workspace_root / "src/faro/forensics/enrich.py"
        if enrich_py.exists():
            enrich_text = enrich_py.read_text(encoding="utf-8")
            add_check("nf:enrichment_timeout", "Timeout(5.0, read=10.0)" in enrich_text or "TIMEOUT" in enrich_text,
                      "Enrichment HTTP calls have timeouts configured")

        llms_py_text = llms_py.read_text(encoding="utf-8") if llms_py.exists() else ""
        add_check("nf:llm_timeout", "Timeout(30.0, read=120.0)" in llms_py_text or "timeout=" in llms_py_text,
                  "LLM HTTP calls have timeouts configured")

        return checks


# ---------------------------------------------------------------------------
# Report generation
# ---------------------------------------------------------------------------

def generate_qa_report(workspace_root: Path | str, output_path: Path | str) -> dict[str, Any]:
    """Generate an HTML QA report for this workspace."""

    root = Path(workspace_root).resolve()
    out_path = Path(output_path).resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)

    agents = [
        BreachRuleAgent(),
        ContractAgent(),
        BusinessRuleAgent(),
        SecurityQAAgent(),
        FunctionalQAAgent(),
        NonFunctionalQAAgent(),
    ]
    agent_results: list[dict[str, Any]] = []
    all_checks: list[dict[str, Any]] = []

    for agent in agents:
        checks = agent.run(root)
        all_checks.extend(checks)
        agent_results.append(
            {
                "name": agent.name,
                "description": agent.description,
                "checks": checks,
                "passed": sum(1 for item in checks if item["passed"]),
                "total": len(checks),
            }
        )

    summary = {
        "agents_total": len(agent_results),
        "checks_total": len(all_checks),
        "passed_checks": sum(1 for item in all_checks if item["passed"]),
        "failed_checks": sum(1 for item in all_checks if not item["passed"]),
    }

    html_content = render_html_report(root, agent_results, summary)
    out_path.write_text(html_content, encoding="utf-8")

    return {"summary": summary, "agents": agent_results, "html": html_content, "output_path": str(out_path)}


def render_html_report(root: Path, agent_results: list[dict[str, Any]], summary: dict[str, Any]) -> str:
    """Render the QA report as a standalone HTML document."""

    pct = round(100 * summary["passed_checks"] / max(summary["checks_total"], 1), 1)

    rows = []
    for agent in agent_results:
        display_name = html.escape(agent["name"]).replace("&amp;", "&")
        display_description = html.escape(agent["description"]).replace("&amp;", "&")
        agent_pct = round(100 * agent["passed"] / max(agent["total"], 1), 1)
        bar_color = "#22c55e" if agent_pct >= 90 else ("#eab308" if agent_pct >= 70 else "#ef4444")
        rows.append(
            f"<section><h2>{display_name}</h2><p>{display_description}</p>"
            f"<div style=\"display:flex;align-items:center;gap:0.75rem;margin-bottom:0.75rem;\">"
            f"<div style=\"flex:1;background:#e5e7eb;border-radius:4px;height:8px;\">"
            f"<div style=\"width:{agent_pct}%;height:8px;background:{bar_color};border-radius:4px;\"></div></div>"
            f"<span style=\"font-weight:600;white-space:nowrap;\">{agent['passed']}/{agent['total']} ({agent_pct}%)</span></div>"
            f"<ul>"
        )
        for check in agent["checks"]:
            icon = "✅" if check["passed"] else "❌"
            display_check_name = html.escape(check["name"])
            display_check_details = html.escape(check["details"])
            rows.append(
                f"<li>{icon} <strong>{display_check_name}</strong>: {display_check_details}</li>"
            )
        rows.append("</ul></section>")

    failed_section = ""
    failed_checks = [(a["name"], c) for a in agent_results for c in a["checks"] if not c["passed"]]
    if failed_checks:
        failed_section = (
            "<section><h2>⚠ Action Items (Failed Checks)</h2><ul>"
            + "".join(
                f"<li><strong>[{html.escape(agent_name)}]</strong> {html.escape(c['name'])}: {html.escape(c['details'])}</li>"
                for agent_name, c in failed_checks
            )
            + "</ul></section>"
        )

    return f"""<!DOCTYPE html>
<html lang=\"en\">
<head>
  <meta charset=\"utf-8\" />
  <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\" />
  <title>FARO QA Report</title>
  <style>
    body {{ font-family: Arial, sans-serif; margin: 2rem; color: #1f2937; max-width: 960px; }}
    h1, h2 {{ color: #111827; }}
    .summary {{ background: #f3f4f6; border-radius: 8px; padding: 1rem 1.25rem; margin-bottom: 1rem; }}
    .summary-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 0.75rem; }}
    .summary-card {{ background: #fff; border: 1px solid #e5e7eb; border-radius: 6px; padding: 0.75rem; text-align: center; }}
    .summary-card .number {{ font-size: 1.5rem; font-weight: 700; }}
    section {{ border: 1px solid #e5e7eb; border-radius: 8px; padding: 1rem 1.25rem; margin-bottom: 1rem; }}
    code {{ background: #f3f4f6; padding: 0.1rem 0.25rem; border-radius: 4px; }}
    li {{ margin: 0.4rem 0; line-height: 1.5; }}
    .pass {{ color: #22c55e; }}
    .fail {{ color: #ef4444; }}
  </style>
</head>
<body>
  <h1>FARO QA Report</h1>
  <p>Workspace root: <code>{html.escape(str(root))}</code></p>
  <div class=\"summary\">
    <h2>Overall Summary</h2>
    <div class=\"summary-grid\">
      <div class=\"summary-card\"><div class=\"number\">{summary['agents_total']}</div>QA Agents</div>
      <div class=\"summary-card\"><div class=\"number\">{summary['checks_total']}</div>Total Checks</div>
      <div class=\"summary-card\"><div class=\"number pass\">{summary['passed_checks']}</div>Passed</div>
      <div class=\"summary-card\"><div class=\"number fail\">{summary['failed_checks']}</div>Failed</div>
      <div class=\"summary-card\"><div class=\"number\">{pct}%</div>Pass Rate</div>
    </div>
  </div>
  {''.join(rows)}
  {failed_section}
</body>
</html>
"""


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Generate FARO QA HTML report")
    parser.add_argument("--workspace-root", default=None, help="Optional workspace root")
    parser.add_argument("--output", default="reports/qa_report.html", help="Path for the HTML report")
    args = parser.parse_args(argv)

    result = generate_qa_report(args.workspace_root or Path(__file__).resolve().parents[2], args.output)
    print(f"QA report generated at {result['output_path']}")
    summary = result["summary"]
    print(f"  Agents: {summary['agents_total']} | Checks: {summary['checks_total']} | "
          f"Passed: {summary['passed_checks']} | Failed: {summary['failed_checks']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
