"""Regenerate the FARO reports for the ACTIVE dataset.

Thin wrapper over ``faro.reporting.render_reports`` — the report logic lives in
the importable package so the API can regenerate on dataset activation / agent
runs. Both reports are fully generated (self-identifying header + honest AI
section), so they always reflect whichever dataset is active.

Usage::

    python scripts/build_reports.py
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))


def main() -> None:
    from faro.reporting import render_reports

    for p in render_reports():
        print(f"wrote {p}")


if __name__ == "__main__":
    main()
