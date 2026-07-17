"""Pydantic v2 schemas for the FARO API gateway.

All request/response models are defined here so OpenAPI/Swagger
documentation is generated automatically by FastAPI.
"""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field, field_validator


# ---------------------------------------------------------------------------
# Core models
# ---------------------------------------------------------------------------

class LogRecord(BaseModel):
    """A single web-log line (8 fields matching the raw CSV schema)."""

    timestamp: str = Field(..., description="Raw timestamp string (YYYY-DD-MM format)")
    http_staus: int = Field(..., description="HTTP status code", ge=100, le=599)
    http_host: str = Field(..., description="Host header (e.g. mercadolibre.com)")
    http_uri: str = Field(..., description="Full request URI including query string")
    http_method: str = Field(..., description="HTTP method (GET, POST, ...)")
    http_referer: str | None = Field(None, description="Referer header (may be empty/null)")
    http_user_agent: str = Field(..., description="User-Agent header")
    source_ip: str = Field(..., description="Client source IP address")

    @field_validator("http_staus")
    @classmethod
    def _check_int(cls, v: object) -> int:
        """Reject non-integer status codes at the schema level."""
        if not isinstance(v, int):
            raise ValueError(f"http_staus must be an integer, got {type(v).__name__}")
        return v


class AnalyzeRequest(BaseModel):
    """Request body for POST /analyze."""

    records: list[LogRecord] = Field(..., min_length=1, description="One or more log records to classify")


class Verdict(BaseModel):
    """Classification result for a single log record."""

    classification: Literal["benigno", "suspeito", "malicioso"] = Field(
        ..., description="Overall classification"
    )
    cluster: str | None = Field(
        None,
        description="Discovered attacker cluster label (A, B, C, … assigned by "
        "unsupervised discovery), or null if not part of a discovered cluster",
    )
    score: float = Field(..., ge=0.0, le=1.0, description="Confidence score (0-1)")
    matched_signals: list[str] = Field(
        default_factory=list, description="Which detection signals matched"
    )
    enrichment: dict | None = Field(None, description="IP enrichment data (if available)")
    recommended_action: str = Field("monitor", description="Recommended response action")


class AnalyzeResponse(BaseModel):
    """Response body for POST /analyze."""

    results: list[Verdict]


class CaseSummary(BaseModel):
    """Read-only case overview."""

    case: str
    dataset: dict
    blast_radius: dict
    clusters_summary: dict
    generated_at: str


class MetricTable(BaseModel):
    """Generic metric table for GET /metrics/{name}."""

    name: str
    columns: list[str]
    rows: list[list]
    row_count: int
