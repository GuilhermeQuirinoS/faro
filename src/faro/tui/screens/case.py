"""Case & Integrity screen — dataset metadata and chain of custody.

Rendered with a Markdown widget (tables, callouts) and refreshed whenever the
tab is activated, so it always reflects the currently-active dataset.
"""

from __future__ import annotations

from pathlib import Path

from textual.containers import VerticalScroll
from textual.widgets import Markdown

from faro.tui.api_client import TUIClient


class CaseScreen(VerticalScroll):
    """Case summary: identity, integrity, blast radius (scrollable, per dataset)."""

    def __init__(self, client: TUIClient):
        super().__init__()
        self.client = client

    def compose(self):
        yield Markdown("# 🔍 Case & Integrity\n\n_Loading…_", id="case-md")

    async def on_mount(self) -> None:
        await self.refresh_data()

    async def refresh_data(self) -> None:
        md = self.query_one("#case-md", Markdown)
        try:
            s = await self.client.case_summary()
            ds = s.dataset or {}
            br = s.blast_radius or {}
            clusters_summary = s.clusters_summary or {}
            dr = ds.get("date_range", {}) or {}

            name = Path(str(ds.get("file", ""))).stem or s.case
            sha = str(ds.get("sha256", "N/A"))
            sha_short = f"{sha[:24]}…" if len(sha) > 24 else sha
            n_clusters = len(clusters_summary)

            # Blast radius per DISCOVERED cluster (0, 1, N) — never assume A/B.
            cluster_rows = []
            for key in sorted(k for k in br if k.startswith("cluster_")):
                letter = key.split("_")[-1]
                label = (clusters_summary.get(letter, {}) or {}).get("label", "")
                cluster_rows.append(f"| Cluster {letter} | {br[key]:,} | {label} |")
            if not cluster_rows:
                cluster_rows.append("| — | 0 | _no attacker cluster discovered_ |")

            text = f"""# 🔍 Case & Integrity — {name}

> **Active case:** `{s.case}`  ·  Generated {s.generated_at}

## 📦 Dataset

| Field | Value |
|---|---|
| File | `{ds.get('file', 'N/A')}` |
| SHA-256 | `{sha_short}` |
| Rows | {ds.get('total_rows', 0):,} |
| Source IPs | {ds.get('total_source_ips', 0):,} |
| Unique tokens | {ds.get('total_unique_tokens', 0)} |
| Unique invoices | {ds.get('total_unique_invoices', 0):,} |

## 🗓 Date Range

**{dr.get('min', 'N/A')} → {dr.get('max', 'N/A')}**  ·  {dr.get('span_days', 0)} days

_Parsed with the `YYYY-DD-MM` trap format (`%Y-%d-%mT%H:%M`) — a naive parse would
misread half the dates and error on the rest._

## 💥 Blast Radius

**Clusters discovered (unsupervised): {n_clusters}**

| Cluster | Invoices accessed | Profile |
|---|---|---|
{chr(10).join(cluster_rows)}
| **Combined (union)** | **{br.get('combined', 0):,}** | **{br.get('pct_of_invoice_space', 0)}% of invoice space** |

## 🔒 Chain of Custody

- **SHA-256 verified** at ingestion (streaming, low-memory)
- **Manifest:** `evidence/manifest.sha256`
- **Timestamp format** corrected at parse (`YYYY-DD-MM` → real dates)
- Every metric above is produced by deterministic code (ADR-000)
"""
            await md.update(text)
        except Exception as exc:
            await md.update(f"# 🔍 Case & Integrity\n\n**Failed to load:** {exc}")
