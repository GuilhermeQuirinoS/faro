"""Python client for the FARO API.

Used by the Textual TUI and any external tooling.  Supports both
synchronous and async patterns via ``httpx``.

Usage::

    from faro.api.client import FaroClient

    async with FaroClient() as c:
        health = await c.health_async()
        result = await c.analyze_async([record])
"""

from __future__ import annotations

import os

import httpx

from faro.api.schemas import (
    AnalyzeRequest,
    AnalyzeResponse,
    CaseSummary,
    LogRecord,
    MetricTable,
)


class FaroClient:
    """HTTP client for the FARO API gateway.

    Args:
        base_url: API root URL.  Defaults to ``FARO_API_URL`` env var
            or ``http://localhost:8000``.
        timeout: Request timeout in seconds.
    """

    def __init__(
        self,
        base_url: str | None = None,
        timeout: float = 30.0,
    ) -> None:
        self.base_url = (base_url or os.environ.get("FARO_API_URL", "http://localhost:8000")).rstrip("/")
        self.timeout = timeout

    # ------------------------------------------------------------------
    # Synchronous API
    # ------------------------------------------------------------------

    def health(self) -> dict:
        """GET /health."""
        with self._client() as c:
            return c.get(f"{self.base_url}/health").json()

    def analyze(self, records: list[LogRecord] | LogRecord) -> AnalyzeResponse:
        """POST /analyze — classify one or more records."""
        if isinstance(records, LogRecord):
            records = [records]
        with self._client() as c:
            resp = c.post(
                f"{self.base_url}/analyze",
                json=AnalyzeRequest(records=records).model_dump(),
            )
            resp.raise_for_status()
            return AnalyzeResponse(**resp.json())

    def case_summary(self) -> CaseSummary:
        """GET /case/summary."""
        with self._client() as c:
            resp = c.get(f"{self.base_url}/case/summary")
            resp.raise_for_status()
            return CaseSummary(**resp.json())

    def metrics(self, name: str) -> MetricTable:
        """GET /metrics/{name}."""
        with self._client() as c:
            resp = c.get(f"{self.base_url}/metrics/{name}")
            resp.raise_for_status()
            return MetricTable(**resp.json())

    def packs(self) -> list[str]:
        """GET /packs."""
        with self._client() as c:
            return c.get(f"{self.base_url}/packs").json()["packs"]

    def enrichment(self, ip: str) -> dict:
        """GET /enrichment/{ip}."""
        with self._client() as c:
            return c.get(f"{self.base_url}/enrichment/{ip}").json()

    def agent_findings(self) -> dict:
        """GET /agent/findings."""
        with self._client() as c:
            return c.get(f"{self.base_url}/agent/findings").json()

    def agent_timeline(self) -> str:
        """GET /agent/timeline."""
        with self._client() as c:
            return c.get(f"{self.base_url}/agent/timeline").json()["timeline"]

    def suspects(self) -> list[str]:
        """GET /suspects — discovered suspect IPs."""
        with self._client() as c:
            return c.get(f"{self.base_url}/suspects").json()["suspects"]

    def investigate(self, question: str | None = None, playbook: str = "idor") -> dict:
        """POST /investigate (agent run is slow — Solver–Critic + tools).

        The playbook drives the investigation; ``question`` is an optional focus.
        """
        with self._client(timeout=600.0) as c:
            resp = c.post(
                f"{self.base_url}/investigate",
                json={"question": question, "playbook": playbook},
            )
            resp.raise_for_status()
            return resp.json()

    # ------------------------------------------------------------------
    # Async API
    # ------------------------------------------------------------------

    async def health_async(self) -> dict:
        async with self._async_client() as c:
            resp = await c.get(f"{self.base_url}/health")
            return resp.json()

    async def analyze_async(self, records: list[LogRecord] | LogRecord) -> AnalyzeResponse:
        if isinstance(records, LogRecord):
            records = [records]
        async with self._async_client() as c:
            resp = await c.post(
                f"{self.base_url}/analyze",
                json=AnalyzeRequest(records=records).model_dump(),
            )
            resp.raise_for_status()
            return AnalyzeResponse(**resp.json())

    async def case_summary_async(self) -> CaseSummary:
        async with self._async_client() as c:
            resp = await c.get(f"{self.base_url}/case/summary")
            resp.raise_for_status()
            return CaseSummary(**resp.json())

    async def metrics_async(self, name: str) -> MetricTable:
        async with self._async_client() as c:
            resp = await c.get(f"{self.base_url}/metrics/{name}")
            resp.raise_for_status()
            return MetricTable(**resp.json())

    async def packs_async(self) -> list[str]:
        async with self._async_client() as c:
            return (await c.get(f"{self.base_url}/packs")).json()["packs"]

    async def suspects_async(self) -> list[str]:
        async with self._async_client() as c:
            return (await c.get(f"{self.base_url}/suspects")).json()["suspects"]

    async def datasets_async(self) -> dict:
        async with self._async_client() as c:
            return (await c.get(f"{self.base_url}/datasets")).json()

    async def available_datasets_async(self) -> dict:
        async with self._async_client() as c:
            return (await c.get(f"{self.base_url}/datasets/available")).json()

    async def pipeline_status_async(self) -> dict:
        async with self._async_client() as c:
            return (await c.get(f"{self.base_url}/pipeline/status")).json()

    async def pipeline_run_async(
        self, csv_path: str | None = None, *, force: bool = False, enrich: bool = False
    ) -> dict:
        async with self._async_client() as c:
            resp = await c.post(
                f"{self.base_url}/pipeline/run",
                json={"csv_path": csv_path, "force": force, "enrich": enrich},
            )
            resp.raise_for_status()
            return resp.json()

    async def activate_dataset_async(self, case_id: str) -> dict:
        async with self._async_client() as c:
            resp = await c.post(
                f"{self.base_url}/datasets/activate", json={"case_id": case_id}
            )
            resp.raise_for_status()
            return resp.json()

    async def enrichment_async(self, ip: str) -> dict:
        async with self._async_client() as c:
            return (await c.get(f"{self.base_url}/enrichment/{ip}")).json()

    async def agent_findings_async(self) -> dict:
        async with self._async_client() as c:
            return (await c.get(f"{self.base_url}/agent/findings")).json()

    async def agent_summary_async(self) -> dict:
        async with self._async_client() as c:
            return (await c.get(f"{self.base_url}/agent/summary")).json()

    async def agent_timeline_async(self) -> str:
        async with self._async_client() as c:
            return (await c.get(f"{self.base_url}/agent/timeline")).json()["timeline"]

    async def investigate_async(self, question: str | None = None, playbook: str = "idor") -> dict:
        async with self._async_client(timeout=600.0) as c:
            resp = await c.post(
                f"{self.base_url}/investigate",
                json={"question": question, "playbook": playbook},
            )
            resp.raise_for_status()
            return resp.json()

    # ------------------------------------------------------------------
    # Internal
    # ------------------------------------------------------------------

    def _client(self, timeout: float | None = None) -> httpx.Client:
        return httpx.Client(timeout=timeout or self.timeout)

    def _async_client(self, timeout: float | None = None) -> httpx.AsyncClient:
        return httpx.AsyncClient(timeout=timeout or self.timeout)
