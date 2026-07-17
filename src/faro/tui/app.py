"""FARO TUI — Textual cockpit, pure API client (ADR-006).

Start with::

    python -m faro.tui.app
"""

from __future__ import annotations

import os

from textual.app import App, ComposeResult
from textual.widgets import Footer, Header, TabbedContent, TabPane

from faro.tui.api_client import TUIClient
from faro.tui.screens.agent import AgentScreen
from faro.tui.screens.case import CaseScreen
from faro.tui.screens.datasets import DatasetsScreen
from faro.tui.screens.enrichment import EnrichmentScreen
from faro.tui.screens.metrics import MetricsScreen
from faro.tui.screens.reports import ReportsScreen


class FaroApp(App):
    """FARO forensic TUI cockpit."""

    TITLE = "FARO — Forensic Analysis & Reproducible Observatory"
    SUB_TITLE = "Mercado Livre IDOR Investigation"
    CSS = """
    TabbedContent { height: 1fr; }
    TabPane { padding: 1; }
    .loading { color: $warning; }
    .error { color: $error; }
    .header { text-style: bold; color: $accent; padding-bottom: 1; }
    .faro-logo { color: $accent; text-style: bold; padding: 1 0 0 0; }
    .faro-brand { color: $accent; text-style: bold; padding: 0 0 1 0; }
    .faro-tagline { color: $text-muted; padding-bottom: 1; }

    /* Every screen fills the pane so overflow triggers a scrollbar */
    MetricsScreen, EnrichmentScreen, ReportsScreen { height: 1fr; }
    CaseScreen, AgentScreen, DatasetsScreen { height: 1fr; overflow-y: auto; }
    #ds-opts { height: auto; }
    #ds-list { height: 10; }
    #ds-log { height: 8; }

    .sidebar { width: 36; height: 1fr; overflow-y: auto; }
    .content { width: 1fr; height: 1fr; overflow-y: auto; overflow-x: auto; padding: 0 1; }

    #case-content { height: auto; }
    #agent-output { height: 1fr; }
    RichLog { height: 1fr; }
    DataTable { height: 1fr; }
    MarkdownViewer { height: 1fr; }
    """

    def __init__(self):
        super().__init__()
        api_url = os.environ.get("FARO_API_URL", "http://localhost:8000")
        self.client = TUIClient(base_url=api_url)
        self._screens: dict[str, object] = {}

    def compose(self) -> ComposeResult:
        yield Header()
        self._screens = {
            "datasets": DatasetsScreen(self.client),
            "case": CaseScreen(self.client),
            "metrics": MetricsScreen(self.client),
            "enrichment": EnrichmentScreen(self.client),
            "agent": AgentScreen(self.client),
            "reports": ReportsScreen(),
        }
        with TabbedContent(initial="datasets"):
            with TabPane("Datasets", id="datasets"):
                yield self._screens["datasets"]
            with TabPane("Case & Integrity", id="case"):
                yield self._screens["case"]
            with TabPane("Metrics", id="metrics"):
                yield self._screens["metrics"]
            with TabPane("Enrichment", id="enrichment"):
                yield self._screens["enrichment"]
            with TabPane("Agent", id="agent"):
                yield self._screens["agent"]
            with TabPane("Reports", id="reports"):
                yield self._screens["reports"]
        yield Footer()

    def on_tabbed_content_tab_activated(self, event) -> None:
        """Switching tabs re-fetches that tab's data so every screen reflects the
        currently-active dataset (no need to restart the app after switching cases).

        The read cache is invalidated by ``TUIClient`` whenever the dataset changes
        (``pipeline_run`` / ``activate_dataset``), so we do NOT clear it here — that
        would defeat the cache on every navigation while never being needed.
        """
        pane_id = event.tabbed_content.active
        screen = self._screens.get(pane_id)
        if screen is not None and hasattr(screen, "refresh_data"):
            self.run_worker(screen.refresh_data(), exclusive=False)


def main() -> None:
    FaroApp().run()


if __name__ == "__main__":
    main()
