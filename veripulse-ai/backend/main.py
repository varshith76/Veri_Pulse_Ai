"""FastAPI server exposing VeriPulse AI verification and health endpoints."""

from __future__ import annotations

import logging
from typing import Optional

from fastapi import FastAPI, File, Form, HTTPException, UploadFile, status
from fastapi.middleware.cors import CORSMiddleware

from backend.schemas import HealthResponse, VerifyResponse
from backend.verifier import (
    EvidenceValidationError,
    LLMVerificationError,
    get_llm_config,
    verify_submission,
)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)s | %(name)s | %(message)s",
)
logger = logging.getLogger(__name__)

app = FastAPI(
    title="VeriPulse AI API",
    description="AI-powered multi-modal verification, forensic metadata analysis, and trust scoring.",
    version="1.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/", tags=["Meta"])
async def root() -> dict[str, str]:
    """Basic API landing endpoint."""
    return {
        "service": "VeriPulse AI API",
        "version": "1.0.0",
        "docs": "/docs",
        "health": "/api/v1/health",
    }


@app.get("/health", response_model=HealthResponse, tags=["Health"])
@app.get("/api/v1/health", response_model=HealthResponse, tags=["Health"])
async def health_check() -> HealthResponse:
    """Return service status and whether an LLM API key is configured."""
    config = get_llm_config()
    return HealthResponse(
        status="ok",
        service="VeriPulse AI API",
        version="1.0.0",
        llm_configured=config.is_configured,
        llm_base_url=config.base_url,
        llm_model=config.model,
    )


@app.post(
    "/api/v1/verify",
    response_model=VerifyResponse,
    status_code=status.HTTP_200_OK,
    tags=["Verification"],
)
async def verify_endpoint(
    claim_text: str = Form(..., description="Text claim, statement, or description to verify."),
    context: Optional[str] = Form(
        default=None,
        description="Optional location, date, source, or background context.",
    ),
    file: Optional[UploadFile] = File(
        default=None,
        description="Optional supporting evidence file (.jpg, .jpeg, .png, or .pdf).",
    ),
) -> VerifyResponse:
    """Analyze a claim with optional context and evidence file to compute a trust score."""
    cleaned_claim = claim_text.strip()
    if not cleaned_claim:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="claim_text must not be empty.",
        )

    file_bytes: bytes | None = None
    filename: str | None = None
    content_type: str | None = None

    if file is not None and file.filename:
        filename = file.filename
        content_type = file.content_type
        file_bytes = await file.read()
        if not file_bytes:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Uploaded file '{filename}' is empty.",
            )

    try:
        return verify_submission(
            claim_text=cleaned_claim,
            context=context,
            file_bytes=file_bytes,
            filename=filename,
            content_type=content_type,
        )
    except EvidenceValidationError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc
    except LLMVerificationError as exc:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=str(exc),
        ) from exc
    except Exception as exc:
        logger.exception("Unexpected error during verification.")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="An unexpected error occurred while processing the verification request.",
        ) from exc
