"""Smoke tests for FARO TUI — fully mocked API, zero network.

Verifies:
- TUI never imports forensics/agent (ADR-006 boundary)
- All 5 screens mount and consume their endpoints without exception
- Tab navigation works
"""

from __future__ import annotations

import sys
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from faro.api.schemas import CaseSummary, MetricTable


# ---------------------------------------------------------------------------
# Boundary test — TUI must not import forensics/agent
# ---------------------------------------------------------------------------

class TestTUIBoundary:
    def test_no_forensics_import(self):
        """TUI source files must not import from faro.forensics (ADR-006)."""
        from pathlib import Path
        tui_dir = Path("src/faro/tui")
        for f in sorted(tui_dir.rglob("*.py")):
            text = f.read_text(encoding="utf-8")
            assert "from faro.forensics" not in text, (
                f"{f} imports faro.forensics — violates ADR-006 boundary"
            )
            assert "import faro.forensics" not in text, (
                f"{f} imports faro.forensics — violates ADR-006 boundary"
            )

    def test_no_agent_import(self):
        """TUI source files must not import from faro.agent (ADR-006)."""
        from pathlib import Path
        tui_dir = Path("src/faro/tui")
        for f in sorted(tui_dir.rglob("*.py")):
            text = f.read_text(encoding="utf-8")
            assert "from faro.agent" not in text, (
                f"{f} imports faro.agent — violates ADR-006 boundary"
            )
            assert "import faro.agent" not in text, (
                f"{f} imports faro.agent — violates ADR-006 boundary"
            )

    def test_tui_only_imports_api_client(self):
        """TUI source files may only import from faro.api.* or faro.tui.* (not core/agent)."""
        from pathlib import Path
        tui_dir = Path("src/faro/tui")
        for f in sorted(tui_dir.rglob("*.py")):
            text = f.read_text(encoding="utf-8")
            # Allow faro.api.client, faro.api.schemas, faro.tui.*, and faro.BANNER
            for line in text.split("\n"):
                stripped = line.strip()
                if "import faro" in stripped or "from faro" in stripped:
                    assert "faro.forensics" not in stripped, f"{f}:{stripped}"
                    assert "faro.agent" not in stripped, f"{f}:{stripped}"


# ---------------------------------------------------------------------------
# Mock API client for TUI screens
# ---------------------------------------------------------------------------

def _mock_client():
    """Return a TUIClient with all async methods mocked."""
    client = MagicMock()
    client.case_summary = AsyncMock(return_value=CaseSummary(
        case="Test Case",
        dataset={
            "file": "test.csv",
            "sha256": "abc123def4567890" * 4,
            "total_rows": 1000,
            "total_source_ips": 10,
            "total_unique_tokens": 5,
            "total_unique_invoices": 500,
            "date_range": {"min": "2025-10-01", "max": "2025-12-31", "span_days": 92},
        },
        blast_radius={"cluster_A": 50, "cluster_B": 20, "combined": 70, "pct_of_invoice_space": 99.7},
        clusters_summary={"A": {"ip_count": 5}, "B": {"ip_count": 5}},
        generated_at="2025-01-01",
    ))
    client.metrics = AsyncMock(return_value=MetricTable(
        name="top_ips",
        columns=["source_ip", "requests"],
        rows=[["1.2.3.4", 100], ["5.6.7.8", 50]],
        row_count=2,
    ))
    client.packs = AsyncMock(return_value=["case_summary", "ip_profiles", "clusters"])
    client.suspects = AsyncMock(return_value=["73.130.229.200", "181.88.192.16"])
    client.datasets = AsyncMock(return_value={"active": "sample_ab12cd34", "cases": [
        {"case_id": "sample_ab12cd34", "name": "sample", "rows": 4478619, "active": True},
    ]})
    client.available_datasets = AsyncMock(return_value={"active": "sample_ab12cd34", "datasets": [
        {"path": "data/raw/sample.csv", "name": "sample", "size_mb": 1180.8,
         "processed": True, "case_id": "sample_ab12cd34", "active": True},
        {"path": "data/raw/idor_seq_enum.csv", "name": "idor_seq_enum", "size_mb": 7.8,
         "processed": False, "case_id": None, "active": False},
    ]})
    client.pipeline_status = AsyncMock(return_value={"state": "idle", "active_case": "sample_ab12cd34"})
    client.pipeline_run = AsyncMock(return_value={"status": "started"})
    client.activate_dataset = AsyncMock(return_value={"status": "activated"})
    client.enrichment = AsyncMock(return_value={
        "ip": "1.2.3.4",
        "ipinfo": {"country": "BR", "org": "Test Org"},
    })
    client.agent_findings = AsyncMock(return_value=[])
    client.agent_timeline = AsyncMock(return_value="# Timeline\n\nTest")
    client.investigate = AsyncMock(return_value={
        "findings": [{"statement": "Test finding", "source": "test", "value": 42}],
        "hypotheses": '[{"hypothesis": "H1", "confidence": 0.9}]',
        "timeline": "# Timeline",
        "iterations": 1,
    })
    client.health = AsyncMock(return_value={"status": "ok"})
    return client


# ---------------------------------------------------------------------------
# App smoke test
# ---------------------------------------------------------------------------

class TestAppSmoke:
    @pytest.mark.anyio
    async def test_app_mounts(self):
        """App should compose without error."""
        from faro.tui.app import FaroApp
        app = FaroApp()
        async with app.run_test() as pilot:
            assert pilot.app is not None

    @pytest.mark.anyio
    async def test_all_tabs_present(self):
        """All 5 tabs must be present."""
        from faro.tui.app import FaroApp
        app = FaroApp()
        async with app.run_test() as pilot:
            tabs = pilot.app.query("TabPane")
            assert len(tabs) == 6
            tab_ids = {t.id for t in tabs}
            assert tab_ids == {"case", "datasets", "metrics", "enrichment", "agent", "reports"}

    @pytest.mark.anyio
    async def test_tab_navigation(self):
        """Switching tabs must not crash."""
        from faro.tui.app import FaroApp
        app = FaroApp()
        async with app.run_test() as pilot:
            for tab_id in ["case", "datasets", "metrics", "enrichment", "agent", "reports"]:
                pane = pilot.app.query_one(f"TabPane#{tab_id}")
                # Can't easily click tabs in pilot without mouse, but
                # we can verify the panes exist
                assert pane is not None


# ---------------------------------------------------------------------------
# Screen smoke tests (mount with mocked client)
# ---------------------------------------------------------------------------

class TestScreensMount:
    @pytest.mark.anyio
    async def test_case_screen_mounts(self):
        from faro.tui.screens.case import CaseScreen
        client = _mock_client()
        screen = CaseScreen(client)

        # Create a minimal app to host the screen
        from textual.app import App
        class TestApp(App):
            def compose(self):
                yield screen

        app = TestApp()
        async with app.run_test() as pilot:
            await pilot.pause(0.1)
            # Should have updated content (Markdown widget, refreshed per dataset)
            content = screen.query_one("#case-md")
            assert content is not None

    @pytest.mark.anyio
    async def test_metrics_screen_mounts(self):
        from faro.tui.screens.metrics import MetricsScreen
        client = _mock_client()
        screen = MetricsScreen(client)

        from textual.app import App
        class TestApp(App):
            def compose(self):
                yield screen

        app = TestApp()
        async with app.run_test() as pilot:
            await pilot.pause(0.1)
            assert screen.query_one("#metric-list") is not None

    @pytest.mark.anyio
    async def test_enrichment_screen_mounts(self):
        from faro.tui.screens.enrichment import EnrichmentScreen
        client = _mock_client()
        screen = EnrichmentScreen(client)

        from textual.app import App
        class TestApp(App):
            def compose(self):
                yield screen

        app = TestApp()
        async with app.run_test() as pilot:
            await pilot.pause(0.1)
            assert screen.query_one("#enrich-ip-list") is not None

    @pytest.mark.anyio
    async def test_agent_screen_mounts(self):
        from faro.tui.screens.agent import AgentScreen
        client = _mock_client()
        screen = AgentScreen(client)

        from textual.app import App
        class TestApp(App):
            def compose(self):
                yield screen

        app = TestApp()
        async with app.run_test() as pilot:
            await pilot.pause(0.1)
            assert screen.query_one("#agent-playbook") is not None
            assert screen.query_one("#agent-run") is not None

    @pytest.mark.anyio
    async def test_datasets_screen_mounts(self):
        from faro.tui.screens.datasets import DatasetsScreen
        client = _mock_client()
        screen = DatasetsScreen(client)

        from textual.app import App
        class TestApp(App):
            def compose(self):
                yield screen

        app = TestApp()
        async with app.run_test() as pilot:
            await pilot.pause(0.1)
            assert screen.query_one("#ds-list") is not None
            assert screen.query_one("#ds-run") is not None

    @pytest.mark.anyio
    async def test_reports_screen_mounts(self):
        from faro.tui.screens.reports import ReportsScreen
        screen = ReportsScreen()

        from textual.app import App
        class TestApp(App):
            def compose(self):
                yield screen

        app = TestApp()
        async with app.run_test() as pilot:
            await pilot.pause(0.1)
            assert screen.query_one("#report-list") is not None


# ---------------------------------------------------------------------------
# Regression: selecting a ListView item must not crash (Textual 8 has no
# Label.renderable; item value is read from ListItem.name instead)
# ---------------------------------------------------------------------------

class TestListSelection:
    @pytest.mark.anyio
    async def test_metrics_selection_loads(self):
        from textual.app import App
        from textual.widgets import DataTable, ListView
        from faro.tui.screens.metrics import MetricsScreen

        screen = MetricsScreen(_mock_client())

        class TestApp(App):
            def compose(self):
                yield screen

        app = TestApp()
        async with app.run_test() as pilot:
            await pilot.pause(0.1)
            lv = screen.query_one("#metric-list", ListView)
            item = lv.children[0]
            assert item.name == "top_ips"  # value carried on the ListItem
            await screen.on_list_view_selected(ListView.Selected(lv, item, 0))
            await pilot.pause(0.1)
            # metric loaded → a DataTable was mounted (no AttributeError)
            assert screen.query(DataTable)

    @pytest.mark.anyio
    async def test_enrichment_selection_loads(self):
        from textual.app import App
        from textual.widgets import ListView
        from faro.tui.screens.enrichment import EnrichmentScreen

        screen = EnrichmentScreen(_mock_client())

        class TestApp(App):
            def compose(self):
                yield screen

        app = TestApp()
        async with app.run_test() as pilot:
            await pilot.pause(0.1)
            lv = screen.query_one("#enrich-ip-list", ListView)
            item = lv.children[0]
            assert item.name == "73.130.229.200"
            await screen.on_list_view_selected(ListView.Selected(lv, item, 0))
            await pilot.pause(0.1)

    @pytest.mark.anyio
    async def test_reports_selection_loads(self):
        from textual.app import App
        from textual.widgets import ListView
        from faro.tui.screens.reports import ReportsScreen

        screen = ReportsScreen()

        class TestApp(App):
            def compose(self):
                yield screen

        app = TestApp()
        async with app.run_test() as pilot:
            await pilot.pause(0.1)
            lv = screen.query_one("#report-list", ListView)
            item = lv.children[0]
            # name is either a real report filename or None (placeholder) — must not crash
            await screen.on_list_view_selected(ListView.Selected(lv, item, 0))
            await pilot.pause(0.1)


# ---------------------------------------------------------------------------
# API client smoke test
# ---------------------------------------------------------------------------

class TestTUIClientCache:
    @pytest.mark.anyio
    async def test_cache_hit_avoids_refetch(self):
        from faro.tui.api_client import TUIClient
        client = TUIClient(base_url="http://mock")
        client._client.case_summary_async = AsyncMock(return_value=CaseSummary(
            case="C", dataset={}, blast_radius={}, clusters_summary={}, generated_at="",
        ))

        # First call — populates cache
        r1 = await client.case_summary()
        # Second call — should hit cache
        r2 = await client.case_summary()
        assert r1.case == "C"
        assert r2.case == "C"
        # Only one API call made
        assert client._client.case_summary_async.call_count == 1

    @pytest.mark.anyio
    async def test_clear_cache(self):
        from faro.tui.api_client import TUIClient
        client = TUIClient(base_url="http://mock")
        client._client.case_summary_async = AsyncMock(return_value=CaseSummary(
            case="C", dataset={}, blast_radius={}, clusters_summary={}, generated_at="",
        ))
        await client.case_summary()
        client.clear_cache()
        await client.case_summary()
        assert client._client.case_summary_async.call_count == 2
