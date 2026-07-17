"""Metrics screen — navigable DataTables for forensic aggregates."""

from __future__ import annotations

from textual.containers import Horizontal, Vertical
from textual.widgets import DataTable, Label, ListItem, ListView, Static

from faro.tui.api_client import TUIClient

METRIC_NAMES = [
    "top_ips",
    "status_by_ip",
    "top_authtokens",
    "most_affected_site",
    "temporal_date",
    "temporal_hour",
]


class MetricsScreen(Horizontal):
    """DataTable-based metrics browser."""

    def __init__(self, client: TUIClient):
        super().__init__()
        self.client = client
        self._current: str = METRIC_NAMES[0] if METRIC_NAMES else ""

    def compose(self):
        with Vertical(classes="sidebar"):
            yield Label("Metrics", classes="header")
            yield ListView(
                *[ListItem(Label(name), name=name) for name in METRIC_NAMES],
                id="metric-list",
            )
        with Vertical(classes="content"):
            yield Static("Select a metric from the list", id="metric-content")

    async def on_mount(self) -> None:
        # Load first metric by default
        if METRIC_NAMES:
            await self._load_metric(METRIC_NAMES[0])

    async def refresh_data(self) -> None:
        """Reload the currently-selected metric for the active dataset."""
        if self._current:
            await self._load_metric(self._current)

    async def on_list_view_selected(self, event: ListView.Selected) -> None:
        name = event.item.name if event.item else None
        if not name:
            return
        await self._load_metric(name)

    async def _load_metric(self, name: str) -> None:
        self._current = name
        try:
            table = await self.client.metrics(name)
            dt = DataTable(cursor_type="row")
            dt.add_columns(*table.columns)
            for row in table.rows:
                dt.add_row(*[str(v) for v in row])
            container = self.query_one("#metric-content")
            await container.remove_children()
            await container.mount(Label(f"[b]{name}[/b]  ({table.row_count} rows)"))
            await container.mount(dt)
        except Exception as exc:
            self.query_one("#metric-content", Static).update(f"[error]Failed: {exc}[/error]")
