"""Thin CLI wrapper over faro.pipeline (the application's analysis engine).

Usage::

    python scripts/run_pipeline.py            # full run (with enrichment)
    python scripts/run_pipeline.py --no-enrich  # fast, offline deterministic run
"""

from __future__ import annotations

import argparse
import json

from faro.pipeline import run_pipeline


def main() -> None:
    ap = argparse.ArgumentParser(description="Run (or reuse) the FARO deterministic pipeline.")
    ap.add_argument("--csv", default=None, help="Path to the raw CSV (default: sample dataset).")
    ap.add_argument("--no-enrich", action="store_true", help="Skip the network enrichment step.")
    ap.add_argument("--force", action="store_true", help="Reprocess even if this dataset was seen before.")
    args = ap.parse_args()

    summary = run_pipeline(args.csv, enrich=not args.no_enrich, force=args.force)

    print("\n== PIPELINE SUMMARY ==")
    print(json.dumps(summary, indent=2, ensure_ascii=False))
    print(f"\nValidation — tokens match ground truth: {summary.get('tokens_match_ground_truth')}; "
          f"clusters: {summary.get('clusters')}; blast combined: "
          f"{summary.get('blast_radius', {}).get('combined')} (expected 10199)")


if __name__ == "__main__":
    main()
