"""Enrichment screen — IP threat-intel, rendered as Markdown (not raw text).

Rendered with a Markdown widget so tables/headers show properly (the old Static
displayed literal ``##`` / ``**``). Refreshes per active dataset; the suspect-IP
list comes from ``GET /suspects`` (IPs *discovered* by detection).
"""

from __future__ import annotations

from textual.containers import Horizontal, Vertical
from textual.widgets import Label, ListItem, ListView, Markdown

from faro.tui.api_client import TUIClient

# (source key in the cache, human title). AlienVault OTX is included.
SOURCES = [
    ("ipinfo", "IPInfo — Geo / ASN"),
    ("abuseipdb", "AbuseIPDB — abuse confidence"),
    ("greynoise", "GreyNoise — internet noise"),
    ("virustotal", "VirusTotal — reputation"),
    ("alienvault", "AlienVault OTX — threat pulses"),
    ("shodan", "Shodan — open ports / services"),
]


class EnrichmentScreen(Horizontal):
    """IP enrichment lookup with a Markdown detail pane (per active dataset)."""

    def __init__(self, client: TUIClient):
        super().__init__()
        self.client = client

    def compose(self):
        with Vertical(classes="sidebar"):
            yield Label("Suspect IPs", classes="header")
            yield ListView(id="enrich-ip-list")
        with Vertical(classes="content"):
            yield Markdown("_Loading discovered suspect IPs…_", id="enrich-detail")

    async def on_mount(self) -> None:
        await self.refresh_data()

    async def refresh_data(self) -> None:
        """(Re)load the discovered suspect IPs for the active dataset."""
        lv = self.query_one("#enrich-ip-list", ListView)
        detail = self.query_one("#enrich-detail", Markdown)
        await lv.clear()
        try:
            ips = await self.client.suspects()
            if not ips:
                await detail.update(
                    "### No suspect IPs\n\nNo suspect IPs were discovered in the active dataset "
                    "(no attacker cluster, or the pipeline hasn't run)."
                )
                return
            for ip in ips:
                await lv.append(ListItem(Label(ip), name=ip))
            await detail.update(
                f"### {len(ips)} suspect IP(s) discovered\n\nSelect one on the left to view its "
                "threat-intelligence enrichment."
            )
        except Exception as exc:
            await detail.update(f"### Error\n\nFailed to load suspects: `{type(exc).__name__}: {exc}`")

    async def on_list_view_selected(self, event: ListView.Selected) -> None:
        ip = event.item.name if event.item else None
        if ip:
            await self._load_enrichment(ip)

    async def _load_enrichment(self, ip: str) -> None:
        detail = self.query_one("#enrich-detail", Markdown)
        try:
            data = await self.client.enrichment(ip)
            lines = [f"# 🌐 Enrichment — `{ip}`", ""]
            any_data = False
            for key, title in SOURCES:
                src = data.get(key, {}) or {}
                fields = {k: v for k, v in src.items() if k not in ("ip",)}
                if fields:
                    any_data = True
                    lines += [f"## {title}", "", "| Field | Value |", "|---|---|"]
                    for k, v in fields.items():
                        lines.append(f"| {k} | {v} |")
                    lines.append("")
            if not any_data:
                lines += [
                    "> ⚠ No enrichment data returned for this IP.",
                    ">",
                    "> Add the API keys to `.env` and re-run enrichment:",
                    "> `IPINFO_TOKEN`, `ABUSEIPDB_KEY`, `GREYNOISE_KEY`, "
                    "`VT_API_KEY`, **`ALIENVAULT_KEY`** (free — otx.alienvault.com), `SHODAN_KEY`.",
                ]
            await detail.update("\n".join(lines))
        except Exception as exc:
            await detail.update(f"### Error\n\n`{type(exc).__name__}: {exc}`")
