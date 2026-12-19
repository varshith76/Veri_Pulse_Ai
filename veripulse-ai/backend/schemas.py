"""Pydantic request and response schemas for VeriPulse AI."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field

RiskLevel = Literal["Low", "Medium", "High"]
AnalysisMode = Literal["llm", "heuristic_fallback"]


class MetadataReport(BaseModel):
    """Structured forensic and metadata inspection report for uploaded evidence."""

    file_provided: bool = False
    file_type: Literal["none", "image", "pdf"] = "none"
    filename: str | None = None
    content_type: str | None = None
    file_size_bytes: int | None = None
    sha256: str | None = None

    # Image / EXIF fields
    image_format: str | None = None
    image_dimensions: str | None = None
    image_mode: str | None = None
    exif_present: bool | None = None
    camera_make: str | None = None
    camera_model: str | None = None
    software: str | None = None
    datetime_original: str | None = None
    datetime_modified: str | None = None
    gps_present: bool | None = None
    gps_coordinates: str | None = None

    # PDF fields
    pdf_page_count: int | None = None
    pdf_encrypted: bool | None = None
    pdf_metadata: dict[str, str] = Field(default_factory=dict)
    pdf_security_flags: list[str] = Field(default_factory=list)
    extracted_text_length: int | None = None
    extracted_text_preview: str | None = None

    # Findings and full parsed metadata
    anomalies: list[str] = Field(default_factory=list)
    raw_metadata: dict[str, Any] = Field(default_factory=dict)


class VerifyResponse(BaseModel):
    """Verification verdict returned by POST /api/v1/verify."""

    trust_score: int = Field(
        ..., ge=0, le=100, description="Overall trust score from 0 (lowest) to 100 (highest)."
    )
    risk_level: RiskLevel = Field(
        ..., description="Categorical risk assessment: Low, Medium, or High."
    )
    summary: str = Field(..., description="Concise plain-language verification verdict.")
    red_flags: list[str] = Field(
        default_factory=list,
        description="Specific inconsistencies, anomalies, or risk indicators identified.",
    )
    metadata_report: MetadataReport = Field(
        default_factory=MetadataReport,
        description="Forensic inspection details for the attached evidence file.",
    )
    analysis_mode: AnalysisMode = Field(
        ...,
        description="Whether an LLM provider generated the verdict or heuristic fallback ran.",
    )
    llm_used: bool = Field(
        ..., description="True when the verdict was produced by the configured LLM."
    )
    model_name: str | None = Field(
        default=None, description="LLM model identifier used for verification, if any."
    )
    verified_at: str = Field(..., description="UTC ISO-8601 timestamp of verification.")


class HealthResponse(BaseModel):
    """Health check payload returned by GET /api/v1/health."""

    status: Literal["ok"] = "ok"
    service: str = "VeriPulse AI API"
    version: str = "1.0.0"
    llm_configured: bool
    llm_base_url: str
    llm_model: str
