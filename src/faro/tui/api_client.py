"""TUI API client — thin async wrapper with in-memory cache.

**Boundary rule (ADR-006):** this module imports ONLY ``faro.api.client``.
It never touches ``faro.forensics`` or ``faro.agent`` — all data comes
over HTTP from the FARO API gateway.
"""

from __future__ import annotations

from faro.api.client import FaroClient
from faro.api.schemas import CaseSummary, MetricTable


class TUIClient:
    """Async-first API client for the Textual TUI.

    Wraps :class:`FaroClient`.  Every read method fetches fresh data from the
    API on every call — localhost latency is negligible and stale data on tab
    switches is confusing.  The only state tracked is the dataset switch
    flag used by the TUI to know when to refresh.
    """

    def __init__(self, base_url: str | None = None) -> None:
        self._client = FaroClient(base_url=base_url)

    # ------------------------------------------------------------------
    # Read methods (always fresh from API)
    # ------------------------------------------------------------------

    async def case_summary(self) -> CaseSummary:
        return await self._client.case_summary_async()

    async def metrics(self, name: str) -> MetricTable:
        return await self._client.metrics_async(name)

    async def packs(self) -> list[str]:
        return await self._client.packs_async()

    async def suspects(self) -> list[str]:
        return await self._client.suspects_async()

    async def enrichment(self, ip: str) -> dict:
        return await self._client.enrichment_async(ip)

    async def agent_findings(self) -> dict:
        return await self._client.agent_findings_async()

    async def agent_summary(self) -> dict:
        return await self._client.agent_summary_async()

    async def agent_timeline(self) -> str:
        return await self._client.agent_timeline_async()

    # ------------------------------------------------------------------
    # Mutating
    # ------------------------------------------------------------------

    async def health(self) -> dict:
        return await self._client.health_async()

    async def analyze(self, records: list[dict]) -> Any:
        from faro.api.schemas import LogRecord
        recs = [LogRecord(**r) for r in records]
        return await self._client.analyze_async(recs)

    async def investigate(self, question: str | None = None, playbook: str = "idor") -> dict:
        return await self._client.investigate_async(question, playbook)

    # --- datasets / multi-case ---
    async def datasets(self) -> dict:
        return await self._client.datasets_async()

    async def available_datasets(self) -> dict:
        return await self._client.available_datasets_async()

    async def pipeline_status(self) -> dict:
        return await self._client.pipeline_status_async()

    async def pipeline_run(self, csv_path: str | None = None, *, force: bool = False,
                           enrich: bool = False) -> dict:
        return await self._client.pipeline_run_async(csv_path, force=force, enrich=enrich)

    async def activate_dataset(self, case_id: str) -> dict:
        return await self._client.activate_dataset_async(case_id)
