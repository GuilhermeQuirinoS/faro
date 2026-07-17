"""Reports screen — scrollable Markdown viewer with a working export trigger."""

from __future__ import annotations

import asyncio
import sys
from pathlib import Path

from textual.containers import Horizontal, Vertical
from textual.widgets import Button, Label, ListItem, ListView, MarkdownViewer, Static

REPORTS_DIR = Path("reports")


class ReportsScreen(Horizontal):
    """Browse and view Markdown reports (full content, scrollable).

    The reports are regenerated per active dataset (by the API on activation /
    agent run), so refreshing this tab re-reads them for the current dataset.
    """

    def __init__(self):
        super().__init__()
        self._current: str | None = None

    def compose(self):
        with Vertical(classes="sidebar"):
            yield Label("Reports", classes="header")
            yield ListView(id="report-list")
            yield Button("Export HTML", id="report-export", variant="warning")
            yield Label("", id="export-status")
        with Vertical(classes="content", id="report-content"):
            yield Static("Select a report to view")

    async def on_mount(self) -> None:
        await self.refresh_data()

    async def refresh_data(self) -> None:
        """Rebuild the report list and reload the open report for the active dataset.

        If the active dataset has no report (agent not run → reports cleared), the
        viewer is cleared too — otherwise the PREVIOUS dataset's report lingers.
        """
        lv = self.query_one("#report-list", ListView)
        await lv.clear()
        names = [f.name for f in sorted(REPORTS_DIR.glob("*.md"))] if REPORTS_DIR.exists() else []
        for n in names:
            await lv.append(ListItem(Label(n), name=n))
        if not names:
            await lv.append(ListItem(Label("(no reports found)")))

        if self._current and (REPORTS_DIR / self._current).exists():
            await self._view(self._current)
        else:
            # No report for the active dataset — clear the stale viewer content.
            self._current = None
            container = self.query_one("#report-content", Vertical)
            await container.remove_children()
            msg = ("No report for the active dataset yet — run the agent on it (Agent tab) "
                   "to generate the technical + executive reports."
                   if not names else "Select a report to view")
            await container.mount(Static(msg))

    async def on_list_view_selected(self, event: ListView.Selected) -> None:
        name = event.item.name if event.item else None
        if name and (REPORTS_DIR / name).exists():
            await self._view(name)

    async def _view(self, name: str) -> None:
        self._current = name
        text = (REPORTS_DIR / name).read_text(encoding="utf-8")
        container = self.query_one("#report-content", Vertical)
        await container.remove_children()
        # MarkdownViewer scrolls its content natively and shows the FULL doc
        # (no character truncation) with a navigable table of contents.
        viewer = MarkdownViewer(text, show_table_of_contents=True)
        viewer.styles.height = "1fr"
        await container.mount(viewer)

    async def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id != "report-export":
            return
        self.query_one("#export-status", Label).update("Exporting to HTML…")
        self.run_worker(self._export(), exclusive=True)

    async def _export(self) -> None:
        """Run scripts/export_reports.py and report the outcome."""
        status = self.query_one("#export-status", Label)
        try:
            proc = await asyncio.create_subprocess_exec(
                sys.executable, "scripts/export_reports.py",
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.STDOUT,
            )
            out, _ = await proc.communicate()
            lines = (out or b"").decode(errors="replace").strip().splitlines()
            msg = lines[-1] if lines else ""
            if proc.returncode == 0:
                status.update(f"[green]Export OK[/green] — {msg[:90]}")
            else:
                status.update(f"[error]Export failed[/error] — {msg[:90]}")
        except Exception as exc:
            status.update(f"[error]{type(exc).__name__}: {exc}[/error]")
