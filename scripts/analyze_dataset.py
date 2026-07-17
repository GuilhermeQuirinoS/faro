"""End-to-end analysis of a dataset — the real "from zero" flow.

This is what closes the gap you'd hit with a brand-new dataset: the reports are
only fully populated after THREE stages run in order. This script chains them:

    1. deterministic engine   faro.pipeline.run_pipeline  (clean → metrics →
                               detect → enrich → evidence packs)
    2. AI investigation        faro.agent.graph.run_investigation  (Solver–Critic
                               over the evidence packs → agent_runs/summary.json)
    3. report injection        scripts/build_reports.py  (deterministic sections
                               from packs + AI sections from the agent run)

For the SHIPPED case the reports already look complete because stage 2 was run
once and its output is on disk. For a fresh dataset you must run stage 2 before
the AI half of the report exists — that is exactly what this script does.

Usage::

    python scripts/analyze_dataset.py --csv data/raw/idor_seq_enum.csv
    python scripts/analyze_dataset.py --csv data/raw/clean_baseline.csv --no-agent
    python scripts/analyze_dataset.py --csv data/raw/idor_mixed_two_clusters.csv --enrich
"""

from __future__ import annotations

import argparse
import runpy
import sys
from pathlib import Path

# Make ``import faro`` work when run from the repo root.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))


def main() -> None:
    ap = argparse.ArgumentParser(description="Process + investigate + report a dataset end-to-end.")
    ap.add_argument("--csv", required=True, help="Path to the raw CSV dataset")
    ap.add_argument("--playbook", default="idor", help="Agent playbook (default: idor)")
    ap.add_argument("--no-agent", action="store_true", help="Skip the AI investigation stage")
    ap.add_argument("--enrich", action="store_true", help="Query the (cached) enrichment APIs")
    ap.add_argument("--force", action="store_true", help="Reprocess even if seen before")
    args = ap.parse_args()

    from faro import pipeline

    # ── Stage 1: deterministic engine ──────────────────────────────────────
    print(f"[1/3] Deterministic engine on {args.csv} …")
    summary = pipeline.run_pipeline(args.csv, enrich=args.enrich, force=args.force)
    if summary.get("reused"):
        print(f"      reused already-processed case {summary['case_id']} (no re-run)")
    else:
        print(f"      case {summary.get('case_id')} — {summary.get('rows', 0):,} rows, "
              f"clusters={summary.get('clusters', '?')}, blast_radius={summary.get('blast_radius', {})}")

    # ── Stage 2: AI investigation ──────────────────────────────────────────
    if args.no_agent:
        print("[2/3] Skipping AI investigation (--no-agent). "
              "Report AI sections will show the 'run the agent first' placeholder.")
    else:
        print(f"[2/3] AI investigation (Solver–Critic, playbook={args.playbook}) …")
        try:
            from faro.agent.graph import run_investigation
            result = run_investigation(playbook=args.playbook)
            print(f"      {len(result.get('findings', []))} findings, "
                  f"{result.get('iterations', 0)} refinement iteration(s)")
        except Exception as exc:  # noqa: BLE001 — surface but don't abort the report
            print(f"      [!] agent stage failed ({type(exc).__name__}: {exc}).")
            print("          Reports will still build with deterministic sections; "
                  "AI sections fall back to a placeholder. Check ANTHROPIC_API_KEY / "
                  "DEEPSEEK_API_KEY in .env if this was unexpected.")

    # ── Stage 3: report injection ──────────────────────────────────────────
    print("[3/3] Injecting into reports/ …")
    runpy.run_path(str(Path(__file__).with_name("build_reports.py")), run_name="__main__")
    print("Done. See reports/technical_report.md and reports/executive_summary.md")


if __name__ == "__main__":
    main()
