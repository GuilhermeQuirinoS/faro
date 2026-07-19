"""Agent screen — Solver–Critic investigation launcher + persisted results.

The **playbook** drives the investigation (selecting a playbook IS the
investigation — its Objective replaces a free-form question). Results are
persisted per dataset, so switching tabs and coming back restores the FULL
investigation from disk — no re-run, no extra LLM cost.

A progress bar + elapsed timer give visual feedback while the agent is working.
"""

from __future__ import annotations

import asyncio
import time

from textual.containers import Vertical
from textual.widgets import Button, Label, ProgressBar, RichLog, Select

from faro.tui.api_client import TUIClient

PLAYBOOKS = ["idor", "account_takeover", "scraping"]


class AgentScreen(Vertical):
    """Investigation launcher with async execution + persisted result view."""

    def __init__(self, client: TUIClient):
        super().__init__()
        self.client = client

    def compose(self):
        yield Label("Agent Investigation", classes="header")
        yield Label("Select a playbook — its objective drives the investigation:")
        yield Select([(p, p) for p in PLAYBOOKS], id="agent-playbook", value="idor")
        yield Button(
            "Run Investigation", id="agent-run", variant="primary",
            tooltip="Launch the Solver–Critic agent. This calls real LLMs "
                    "and may take several minutes."
        )
        yield ProgressBar(id="agent-progress", show_eta=False)
        yield Label("", id="agent-elapsed", classes="elapsed")
        yield Label("", id="agent-status")
        yield RichLog(id="agent-output", highlight=True, markup=True)

    async def on_mount(self) -> None:
        self.query_one("#agent-progress", ProgressBar).display = False
        self.query_one("#agent-elapsed", Label).display = False
        await self.refresh_data()

    async def refresh_data(self) -> None:
        """Restore the FULL persisted investigation for the active dataset (no re-run)."""
        try:
            data = await self.client.agent_summary()
        except Exception as exc:
            self.query_one("#agent-status", Label).update(f"[error]{type(exc).__name__}: {exc}[/error]")
            return
        self._show(data if isinstance(data, dict) else {})

    def _show(self, data: dict) -> None:
        status = self.query_one("#agent-status", Label)
        log = self.query_one("#agent-output", RichLog)
        log.clear()

        findings = data.get("findings", []) or []
        has_run = bool(findings or data.get("answer") or data.get("hypotheses"))
        if not has_run:
            status.update("[yellow]The agent has NOT been run on the active dataset yet — click Run.[/yellow]")
            log.write("[dim]No Solver–Critic run for the active dataset. The deterministic analysis "
                      "(Metrics, Case, Enrichment) is available now; the report is generated once you "
                      "run the investigation here.[/dim]")
            return

        status.update(f"[green]Saved investigation for the active dataset — {len(findings)} finding(s). "
                      "Switching tabs keeps this; no need to re-run.[/green]")
        if data.get("answer"):
            log.write(f"[bold]Answer:[/bold] {data['answer']}")
        if data.get("methodology"):
            log.write(f"\n[bold]Methodology (AI):[/bold]\n{str(data['methodology'])[:1000]}")
        if data.get("analysis"):
            log.write(f"\n[bold]Analysis (AI):[/bold]\n{str(data['analysis'])[:1000]}")
        log.write(f"\n[bold]Findings ({len(findings)}):[/bold]")
        for f in findings[:20]:
            stmt = f.get("statement", str(f)) if isinstance(f, dict) else str(f)
            src = f.get("source", "") if isinstance(f, dict) else ""
            log.write(f"  - {stmt}" + (f" [dim]({src})[/dim]" if src else ""))
        hyps = data.get("hypotheses", []) or []
        if hyps:
            log.write("\n[bold]Hypotheses (ranked):[/bold]")
            for h in hyps[:10]:
                if isinstance(h, dict):
                    log.write(f"  - {h.get('hypothesis', '?')} [dim](confidence {h.get('confidence', '')})[/dim]")
        if data.get("gaps"):
            log.write("\n[bold]Visibility gaps:[/bold]")
            for g in data["gaps"][:8]:
                log.write(f"  - {g}")
        if data.get("next_steps"):
            log.write("\n[bold]Recommended next steps:[/bold]")
            for s in data["next_steps"][:8]:
                log.write(f"  - {s}")

    async def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id != "agent-run":
            return
        self.run_worker(self._run(), exclusive=True)

    async def _run(self) -> None:
        playbook = self.query_one("#agent-playbook", Select).value or "idor"
        log = self.query_one("#agent-output", RichLog)
        status = self.query_one("#agent-status", Label)
        progress = self.query_one("#agent-progress", ProgressBar)
        elapsed_lbl = self.query_one("#agent-elapsed", Label)

        # Show progress bar + timer
        progress.display = True
        elapsed_lbl.display = True
        t0 = time.monotonic()

        status.update(f"[bold]🧠 Running Solver–Critic with playbook '{playbook}'…[/bold]")
        log.clear()
        log.write(f"[bold]Playbook:[/bold] {playbook}")
        log.write("[dim]Calling LLMs (Claude + DeepSeek) — this may take a few minutes…[/dim]")
        log.write("---")

        # Animate progress bar while waiting
        async def _tick() -> None:
            while True:
                progress.advance(1)
                elapsed = int(time.monotonic() - t0)
                mins, secs = divmod(elapsed, 60)
                elapsed_lbl.update(f"⏱ {mins}m {secs}s — agent thinking…")
                await asyncio.sleep(1)

        ticker = asyncio.create_task(_tick())

        try:
            await self.client.investigate(playbook=playbook)
            ticker.cancel()
            elapsed = int(time.monotonic() - t0)
            mins, secs = divmod(elapsed, 60)

            await self.refresh_data()
            log.write(f"\n[green]✅ Investigation complete in {mins}m {secs}s — results saved for this dataset.[/green]")
            log.write("[green]Reports were regenerated → see the Reports tab.[/green]")
            status.update(f"[green]✅ Done in {mins}m {secs}s[/green]")
        except Exception as exc:
            ticker.cancel()
            detail = f"{type(exc).__name__}: {exc}" if str(exc) else type(exc).__name__
            elapsed = int(time.monotonic() - t0)
            mins, secs = divmod(elapsed, 60)
            log.write(f"\n[error]❌ Investigation failed after {mins}m {secs}s: {detail}[/error]")
            log.write("[dim]If this is a timeout, the agent may still be running server-side; "
                      "check evidence/agent_runs/. Ensure ANTHROPIC_API_KEY and DEEPSEEK_API_KEY are set.[/dim]")
            status.update(f"[error]❌ Failed after {mins}m {secs}s[/error]")
        finally:
            progress.display = False
            await asyncio.sleep(2)
            elapsed_lbl.display = False
