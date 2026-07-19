"""Datasets screen — FARO landing + dataset picker.

The entry point of the cockpit. Shows the FARO identity and every dataset
available on the server (``data/raw``), marking which are processed and which
is active. Highlight a dataset and run it — the action is chosen from the
selection (process if new, activate if already processed), so it never silently
falls back to the default dataset.

Pure API client (ADR-006): everything goes through the FARO API.
"""

from __future__ import annotations

import asyncio
import time

from textual.containers import Horizontal, Vertical
from textual.widgets import (
    Button, Checkbox, Input, Label, ListItem, ListView, ProgressBar, RichLog, Static,
)

from faro.tui.api_client import TUIClient

PRETTY_LOGO = r"""
███████╗ █████╗ ██████╗  ██████╗
██╔════╝██╔══██╗██╔══██╗██╔═══██╗
█████╗  ███████║██████╔╝██║   ██║
██╔══╝  ██╔══██║██╔══██╗██║   ██║
██║     ██║  ██║██║  ██║╚██████╔╝
╚═╝     ╚═╝  ╚═╝╚═╝  ╚═╝ ╚═════╝
"""


class DatasetsScreen(Vertical):
    """FARO landing + dataset picker (available files, not just processed cases)."""

    def __init__(self, client: TUIClient):
        super().__init__()
        self.client = client
        self._meta: dict[str, dict] = {}  # path -> dataset metadata

    def compose(self):
        yield Static(PRETTY_LOGO, classes="faro-logo")
        yield Static(
            "Forensic Analysis & Reproducible Observatory", classes="faro-brand"
        )
        yield Static(
            "(o) Lighthouse beacon + (O) forensic magnifier — illuminating digital evidence",
            classes="faro-sub",
        )
        yield Static(
            "Choose the dataset to investigate — the rest of the cockpit follows "
            "whichever dataset is active here.",
            classes="faro-tagline",
        )
        yield Label("Datasets available on the server (data/raw):", classes="header")
        yield ListView(id="ds-list")
        with Horizontal(id="ds-opts"):
            yield Checkbox("Force reprocess", id="ds-force")
            yield Checkbox("Enrich (network)", id="ds-enrich")
            yield Button(
                "▶ Process / Activate selected", id="ds-run", variant="primary",
                tooltip="Run the pipeline on the highlighted dataset, or activate it "
                        "if already processed."
            )
        yield ProgressBar(id="ds-progress", show_eta=False)
        yield Label("", id="ds-elapsed", classes="elapsed")
        yield Label("", id="ds-status")
        yield Label("Advanced — custom CSV path on the server (overrides the selection above):")
        yield Input(placeholder="data/raw/other.csv", id="ds-path")
        yield RichLog(id="ds-log", highlight=True, markup=True)

    async def on_mount(self) -> None:
        self.query_one("#ds-progress", ProgressBar).display = False
        self.query_one("#ds-elapsed", Label).display = False
        await self._refresh()

    async def refresh_data(self) -> None:
        await self._refresh()

    async def _refresh(self) -> None:
        lv = self.query_one("#ds-list", ListView)
        await lv.clear()
        self._meta.clear()
        try:
            data = await self.client.available_datasets()
            datasets = data.get("datasets", [])
            for m in datasets:
                if m["active"]:
                    tag = "[b green](ACTIVE)[/]"
                elif m["processed"]:
                    tag = "[green]processed[/]"
                else:
                    tag = "[yellow]not processed[/]"
                label = f"{m['name']}  ·  {m['size_mb']} MB  ·  {tag}"
                self._meta[m["path"]] = m
                await lv.append(ListItem(Label(label), name=m["path"]))
            if not datasets:
                await lv.append(ListItem(Label("(no CSV files found in data/raw)")))
        except Exception as exc:
            self.query_one("#ds-status", Label).update(f"[error]Failed to list: {exc}[/error]")

    async def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "ds-run":
            self.run_worker(self._run(), exclusive=True)

    async def _run(self) -> None:
        """Process or activate the highlighted dataset (or a manual path)."""
        status = self.query_one("#ds-status", Label)
        lv = self.query_one("#ds-list", ListView)
        item = lv.highlighted_child
        path = item.name if item else None
        meta = self._meta.get(path) if path else None
        manual = self.query_one("#ds-path", Input).value.strip()
        force = self.query_one("#ds-force", Checkbox).value
        enrich = self.query_one("#ds-enrich", Checkbox).value

        if meta and not manual:
            if meta["processed"] and not force:
                if meta["active"]:
                    status.update("[green]That dataset is already active.[/green]")
                    return
                await self._activate(meta["case_id"], meta["name"])
                return
            await self._process(meta["path"], force, enrich)
            return
        if manual:
            await self._process(manual, force, enrich)
            return
        status.update("[error]Highlight a dataset above (or type a server path).[/error]")

    async def _process(self, path: str | None, force: bool, enrich: bool) -> None:
        status = self.query_one("#ds-status", Label)
        log = self.query_one("#ds-log", RichLog)
        progress = self.query_one("#ds-progress", ProgressBar)
        elapsed_lbl = self.query_one("#ds-elapsed", Label)

        status.update(f"[bold]⏳ Submitting {path or '(default)'}…[/bold]")
        progress.display = True
        elapsed_lbl.display = True
        t0 = time.monotonic()

        try:
            r = await self.client.pipeline_run(path, force=force, enrich=enrich)
            log.write(f"[dim]Submitted:[/dim] {r}")

            # Poll pipeline status with progress bar animation
            for _ in range(180):  # ~6 min max
                st = await self.client.pipeline_status()
                state = st.get("state", "?")
                step = st.get("step", "")
                elapsed = int(time.monotonic() - t0)

                # Update progress bar (indeterminate — animate by advancing)
                progress.advance(1)
                elapsed_lbl.update(f"⏱ {elapsed}s — {step or state}")

                if state in ("done", "reused", "adopted", "skipped"):
                    progress.update(total=1)
                    progress.advance(1)
                    status.update(f"[green]✅ Done — {st.get('active_case', '')}[/green]")
                    elapsed_lbl.update(f"⏱ {elapsed}s — complete")
                    break
                if state == "error":
                    status.update(f"[error]❌ Pipeline error[/error]")
                    log.write(f"[error]{st.get('error', 'unknown')}[/error]")
                    elapsed_lbl.update(f"⏱ {elapsed}s — failed")
                    break
                if state == "idle" and _ > 3:
                    status.update("[yellow]⚠ Pipeline appears idle — may have finished[/yellow]")
                    break
                await asyncio.sleep(2)

            await self._refresh()
        except Exception as exc:
            status.update(f"[error]❌ {type(exc).__name__}: {exc}[/error]")
        finally:
            progress.display = False
            # Keep elapsed visible for a moment so user can read it
            await asyncio.sleep(2)
            elapsed_lbl.display = False

    async def _activate(self, case_id: str, name: str) -> None:
        status = self.query_one("#ds-status", Label)
        try:
            await self.client.activate_dataset(case_id)
            await self._refresh()
            status.update(f"[green]✅ Activated: {name} ({case_id})[/green]")
        except Exception as exc:
            status.update(f"[error]❌ {type(exc).__name__}: {exc}[/error]")
