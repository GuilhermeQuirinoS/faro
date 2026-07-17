"""Auditability tracer — records every step and tool call for admissibility.

Each investigation run produces a trace file (JSON + Markdown) that links
every finding back to the tool call that produced it.  This is the chain
of custody for LLM-assisted forensic reasoning (ADR-000 extension).
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


class Tracer:
    """Records a structured audit trail of an investigation run.

    Args:
        run_dir: Directory where ``trace.json`` and ``trace.md`` will be
            written.  Defaults to a timestamped directory under
            ``evidence/agent_runs/``.
    """

    def __init__(
        self,
        run_dir: str | Path | None = None,
    ) -> None:
        if run_dir is None:
            ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
            run_dir = Path("evidence/agent_runs") / ts

        self.run_dir = Path(run_dir)
        self.run_dir.mkdir(parents=True, exist_ok=True)
        self._events: list[dict[str, Any]] = []

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def log_step(
        self,
        node: str,
        input: Any = None,
        output: Any = None,
    ) -> None:
        """Record a graph-node execution.

        Args:
            node: Node name (``triage``, ``solver``, ``critic``, ``compose``).
            input: Input state or summary (sanitised for size).
            output: Output state or summary (sanitised for size).
        """
        self._events.append({
            "ts": datetime.now(timezone.utc).isoformat(),
            "type": "step",
            "node": node,
            "input_summary": _summarize(input),
            "output_summary": _summarize(output),
        })

    def log_tool_call(
        self,
        tool: str,
        args: dict[str, Any] | None = None,
        result: Any = None,
        source: str = "",
    ) -> None:
        """Record a tool invocation and the evidence it returned.

        Args:
            tool: Tool name (e.g. ``get_case_summary``).
            args: Arguments passed to the tool.
            result: Tool response (full — this IS the evidence).
            source: Artefact path cited by the tool.
        """
        self._events.append({
            "ts": datetime.now(timezone.utc).isoformat(),
            "type": "tool_call",
            "tool": tool,
            "args": args or {},
            "result": result,
            "source": source or f"tool:{tool}",
        })

    def save(self) -> Path:
        """Persist ``trace.json`` and ``trace.md`` to *run_dir*.

        Returns:
            Path to the JSON trace file.
        """
        trace = {
            "run_dir": str(self.run_dir),
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "total_events": len(self._events),
            "events": self._events,
        }

        # JSON (machine-readable, full fidelity)
        json_path = self.run_dir / "trace.json"
        json_path.write_text(
            json.dumps(trace, indent=2, default=str, ensure_ascii=False),
            encoding="utf-8",
        )

        # Markdown (human-readable summary)
        md_path = self.run_dir / "trace.md"
        md_lines = [
            "# Investigation Trace",
            "",
            f"**Run directory:** `{self.run_dir}`",
            f"**Generated:** {trace['generated_at']}",
            f"**Total events:** {trace['total_events']}",
            "",
            "---",
            "",
        ]
        for i, ev in enumerate(self._events, 1):
            md_lines.append(f"## {i}. {ev['type']} — {ev.get('node') or ev.get('tool', '')}")
            md_lines.append(f"**Timestamp:** `{ev['ts']}`")
            if ev["type"] == "tool_call":
                md_lines.append(f"- **Tool:** `{ev['tool']}`")
                md_lines.append(f"- **Args:** `{json.dumps(ev['args'])}`")
                md_lines.append(f"- **Source:** `{ev['source']}`")
                res_str = json.dumps(ev.get("result", {}), indent=2)
                md_lines.append(f"- **Result:**\n```json\n{res_str}\n```")
            else:
                md_lines.append(f"- **Input:** {_summarize(ev.get('input_summary'))}")
                md_lines.append(f"- **Output:** {_summarize(ev.get('output_summary'))}")
            md_lines.append("")

        md_path.write_text("\n".join(md_lines), encoding="utf-8")
        return json_path


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------

def _summarize(value: Any, max_len: int = 300) -> str:
    """Truncate large values for readability in traces."""
    s = json.dumps(value, default=str, ensure_ascii=False) if not isinstance(value, str) else value
    if len(s) > max_len:
        return s[:max_len] + f"... ({len(s)} chars total)"
    return s
