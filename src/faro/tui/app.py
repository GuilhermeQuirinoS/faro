"""FARO TUI — Textual cockpit, pure API client (ADR-006).

Start with::

    python -m faro.tui.app

Keyboard / Mouse reference (press F1 anytime):
    - **Tab / Shift+Tab** : move between widgets
    - **↑ ↓**            : navigate lists
    - **Enter**          : select / activate
    - **Ctrl+Q**         : quit
    - **F1**             : this help
    - **Ctrl+R**         : refresh current tab
"""

from __future__ import annotations

import os

from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.screen import Screen
from textual.widgets import Footer, Header, MarkdownViewer, TabbedContent, TabPane

from faro.tui.api_client import TUIClient
from faro.tui.screens.agent import AgentScreen
from faro.tui.screens.case import CaseScreen
from faro.tui.screens.datasets import DatasetsScreen
from faro.tui.screens.enrichment import EnrichmentScreen
from faro.tui.screens.metrics import MetricsScreen
from faro.tui.screens.reports import ReportsScreen

HELP_MD = """\
# FARO — Keyboard & Mouse Reference

## Navigation

| Key | Action |
|-----|--------|
| **Tab** / **Shift+Tab** | Move focus between widgets / buttons |
| **↑ ↓** | Navigate list items (datasets, metrics, IPs, reports) |
| **Enter** | Select highlighted item / press focused button |
| **Ctrl+Q** | Quit FARO |
| **F1** | Show / hide this help |
| **Ctrl+R** | Refresh the current tab's data |

## Mouse

| Action | Where |
|--------|-------|
| **Click** any tab | Switch to that screen |
| **Click** a list item | Select it |
| **Click** a button | Trigger the action |
| **Scroll** | Scroll through logs, tables, Markdown |
| **Click** **▸ Process** | Run the pipeline on the selected dataset |
| **Click** **Run Investigation** | Start the AI agent on the active dataset |

## Workflow (start here)

1. **Datasets tab** → Pick a CSV → Click **▸ Process**
2. **Case tab** → Verify integrity & blast radius
3. **Metrics tab** → Browse aggregates
4. **Agent tab** → Run the AI investigation
5. **Reports tab** → Read / export the report

---

*FARO — Forensic Analysis & Reproducible Observatory*
"""


class FaroApp(App):
    """FARO forensic TUI cockpit."""

    TITLE = "FARO — Forensic Analysis & Reproducible Observatory"
    SUB_TITLE = "Lighthouse beacon + forensic magnifier"

    BINDINGS = [
        Binding("ctrl+q", "quit", "Quit", show=True, priority=True),
        Binding("f1", "show_help", "Help", show=True),
        Binding("ctrl+r", "refresh_current", "Refresh Tab", show=True),
    ]

    CSS = """
    /* Logo cyan — #22d3ee from assets/logo_faro.svg */
    $accent: #22d3ee;
    $accent-darken-1: #0891b2;
    $accent-lighten-1: #67e8f9;

    TabbedContent { height: 1fr; }
    TabPane { padding: 1; }
    .loading { color: $warning; }
    .error { color: $error; }
    .header { text-style: bold; color: $accent; padding-bottom: 1; }
    .faro-logo { color: $accent; text-style: bold; padding: 1 0 0 0; }
    .faro-brand { color: $accent; text-style: bold; padding: 0 0 1 0; }
    .faro-sub { color: $accent-lighten-1; padding-bottom: 1; }
    .faro-tagline { color: $text-muted; padding-bottom: 1; }

    /* Every screen fills the pane so overflow triggers a scrollbar */
    MetricsScreen, EnrichmentScreen, ReportsScreen { height: 1fr; }
    CaseScreen, AgentScreen, DatasetsScreen { height: 1fr; overflow-y: auto; }
    #ds-opts { height: auto; }
    #ds-list { height: 10; }
    #ds-log { height: 6; }

    .sidebar { width: 36; height: 1fr; overflow-y: auto; }
    .content { width: 1fr; height: 1fr; overflow-y: auto; overflow-x: auto; padding: 0 1; }

    #case-content { height: auto; }
    #agent-output { height: 1fr; }
    RichLog { height: 1fr; }
    DataTable { height: 1fr; }
    MarkdownViewer { height: 1fr; }

    /* Progress bars */
    ProgressBar { width: 100%; height: 1; }
    .progress-container { height: auto; margin: 1 0; }
    .elapsed { color: $text-muted; }

    /* Help modal */
    #help-viewer { height: 1fr; }
    """

    def __init__(self):
        super().__init__()
        api_url = os.environ.get("FARO_API_URL", "http://localhost:8000")
        self.client = TUIClient(base_url=api_url)
        self._screens: dict[str, object] = {}

    def compose(self) -> ComposeResult:
        yield Header(show_clock=True)
        self._screens = {
            "datasets": DatasetsScreen(self.client),
            "case": CaseScreen(self.client),
            "metrics": MetricsScreen(self.client),
            "enrichment": EnrichmentScreen(self.client),
            "agent": AgentScreen(self.client),
            "reports": ReportsScreen(),
        }
        with TabbedContent(initial="datasets"):
            with TabPane("📦 Datasets", id="datasets"):
                yield self._screens["datasets"]
            with TabPane("🔍 Case", id="case"):
                yield self._screens["case"]
            with TabPane("📊 Metrics", id="metrics"):
                yield self._screens["metrics"]
            with TabPane("🌐 Enrichment", id="enrichment"):
                yield self._screens["enrichment"]
            with TabPane("🤖 Agent", id="agent"):
                yield self._screens["agent"]
            with TabPane("📄 Reports", id="reports"):
                yield self._screens["reports"]
        yield Footer()

    # ------------------------------------------------------------------
    # Actions (keybindings + programmatic)
    # ------------------------------------------------------------------

    def action_show_help(self) -> None:
        """Display the keyboard/mouse reference as a full-screen overlay."""
        self.push_screen(
            HelpOverlay(HELP_MD),
        )

    def action_refresh_current(self) -> None:
        """Refresh the currently-visible tab's data."""
        pane_id = self.query_one(TabbedContent).active
        screen = self._screens.get(pane_id)
        if screen is not None and hasattr(screen, "refresh_data"):
            self.run_worker(screen.refresh_data(), exclusive=False)

    def on_tabbed_content_tab_activated(self, event) -> None:
        """Switching tabs re-fetches that tab's data so every screen reflects the
        currently-active dataset.

        Each screen's data is re-fetched from the API on every tab activation so
        the user always sees the active dataset's data — no stale screens, no
        need to restart the app.
        """
        pane_id = event.tabbed_content.active
        screen = self._screens.get(pane_id)
        if screen is not None and hasattr(screen, "refresh_data"):
            # Force fresh data by clearing relevant cache keys for this screen
            self.run_worker(screen.refresh_data(), exclusive=True)


# ---------------------------------------------------------------------------
# Help overlay
# ---------------------------------------------------------------------------

class HelpOverlay(Screen):
    """Full-screen Markdown help overlay dismissed with Escape or F1."""

    BINDINGS = [
        Binding("escape", "dismiss", "Close Help", show=True),
        Binding("f1", "dismiss", "Close Help", show=True),
    ]

    def __init__(self, markdown: str):
        super().__init__()
        self._md = markdown

    def compose(self) -> ComposeResult:
        yield MarkdownViewer(self._md, show_table_of_contents=False, id="help-viewer")

    def action_dismiss(self) -> None:
        self.dismiss()


def main() -> None:
    FaroApp().run()


if __name__ == "__main__":
    main()
