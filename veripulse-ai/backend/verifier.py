"""Core verification engine: image EXIF forensics, PDF inspection, and LLM trust scoring."""

from __future__ import annotations

import hashlib
import io
import json
import logging
import os
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from dotenv import load_dotenv
from openai import OpenAI, OpenAIError
from PIL import ExifTags, Image, UnidentifiedImageError
from pypdf import PdfReader
from pypdf.errors import PdfReadError

from backend.schemas import AnalysisMode, MetadataReport, RiskLevel, VerifyResponse

logger = logging.getLogger(__name__)

# Load environment variables from veripulse-ai/.env if present
PROJECT_ROOT = Path(__file__).resolve().parent.parent
load_dotenv(PROJECT_ROOT / ".env")

MAX_FILE_SIZE_BYTES = 10 * 1024 * 1024  # 10 MB
MAX_PDF_TEXT_FOR_LLM = 6000
MAX_PDF_PREVIEW_CHARS = 1200

SUPPORTED_IMAGE_EXTENSIONS = {".jpg", ".jpeg", ".png"}
SUPPORTED_PDF_EXTENSIONS = {".pdf"}
SUPPORTED_EXTENSIONS = SUPPORTED_IMAGE_EXTENSIONS | SUPPORTED_PDF_EXTENSIONS

PLACEHOLDER_API_KEYS = {
    "",
    "your_api_key_here",
    "your-api-key-here",
    "sk-your-key-here",
    "changeme",
    "replace_me",
}

IMAGE_EDITOR_KEYWORDS = (
    "photoshop",
    "gimp",
    "canva",
    "snapseed",
    "lightroom",
    "affinity",
    "pixelmator",
    "figma",
    "paint.net",
    "ms paint",
    "coreldraw",
    "facetune",
    "picsart",
    "midjourney",
    "stable diffusion",
    "dall-e",
    "firefly",
    "comfyui",
    "automatic1111",
)

PDF_EDITOR_KEYWORDS = (
    "canva",
    "ilovepdf",
    "smallpdf",
    "sejda",
    "pdfescape",
    "photoshop",
    "gimp",
    "foxit phantom",
    "pdfelement",
    "soda pdf",
)

SUSPICIOUS_TEXT_MARKERS = (
    "lorem ipsum",
    "sample document",
    "template only",
    "for demonstration",
    "insert name",
    "xxx-xx-",
    "todo:",
)

EXIF_TAG_MAP = {tag_id: name for tag_id, name in ExifTags.TAGS.items()}
GPS_TAG_MAP = {tag_id: name for tag_id, name in ExifTags.GPSTAGS.items()}

SYSTEM_PROMPT = """You are VeriPulse AI, a senior digital forensics and trust-verification analyst.
Your job is to evaluate a submitted claim, optional context, and extracted forensic metadata/text
from an attached image or PDF document, then assess overall credibility and manipulation risk.

Respond with ONLY a valid JSON object matching this exact schema (no markdown, no extra text):
{
  "trust_score": <integer from 0 to 100>,
  "risk_level": <"Low" | "Medium" | "High">,
  "summary": <concise 2-4 sentence verdict explaining the score>,
  "red_flags": [<list of specific, evidence-backed issues or empty list>]
}

Scoring guidelines:
- 75-100 ("Low" risk): Consistent claim, context, and forensic evidence; no material tampering signs.
- 40-74 ("Medium" risk): Missing provenance metadata, minor inconsistencies, or insufficient evidence.
- 0-39 ("High" risk): Strong manipulation indicators, contradictions, editing software tags, or suspicious content.
Be objective, concise, and avoid inventing facts not present in the input."""


class EvidenceValidationError(ValueError):
    """Raised when an uploaded evidence file is invalid or unsupported."""


class LLMVerificationError(RuntimeError):
    """Raised when the configured LLM provider fails to produce a valid verdict."""


@dataclass(frozen=True)
class LLMConfig:
    """Runtime LLM configuration loaded from environment variables."""

    api_key: str
    base_url: str
    model: str
    timeout_seconds: float

    @property
    def is_configured(self) -> bool:
        return bool(self.api_key and self.api_key.strip().lower() not in PLACEHOLDER_API_KEYS)


def get_llm_config() -> LLMConfig:
    """Load current LLM settings from environment variables."""
    api_key = os.getenv("LLM_API_KEY", "").strip()
    base_url = os.getenv("LLM_BASE_URL", "https://openrouter.ai/api/v1").strip()
    model = os.getenv("LLM_MODEL", "openai/gpt-4o-mini").strip()
    raw_timeout = os.getenv("LLM_TIMEOUT_SECONDS", "45").strip()
    try:
        timeout = max(5.0, float(raw_timeout))
    except ValueError:
        timeout = 45.0
    return LLMConfig(
        api_key=api_key,
        base_url=base_url,
        model=model,
        timeout_seconds=timeout,
    )


def _safe_str(value: Any, max_len: int = 300) -> str:
    """Convert metadata values to JSON-safe bounded strings."""
    if isinstance(value, bytes):
        try:
            text = value.decode("utf-8", errors="replace")
        except Exception:
            text = repr(value)
    else:
        text = str(value)
    text = text.replace("\x00", "").strip()
    if len(text) > max_len:
        return text[: max_len - 3] + "..."
    return text


def _parse_exif_datetime(value: str | None) -> datetime | None:
    """Parse standard EXIF timestamps (YYYY:MM:DD HH:MM:SS)."""
    if not value:
        return None
    for fmt in ("%Y:%m:%d %H:%M:%S", "%Y-%m-%d %H:%M:%S", "%Y:%m:%d %H:%M"):
        try:
            return datetime.strptime(value.strip()[:19], fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


def _parse_pdf_datetime(value: str | None) -> datetime | None:
    """Parse PDF date strings like D:20240501123000+00'00'."""
    if not value:
        return None
    match = re.match(r"^(?:D:)?(\d{4})(\d{2})?(\d{2})?(\d{2})?(\d{2})?(\d{2})?", value.strip())
    if not match:
        return None
    try:
        year = int(match.group(1))
        month = int(match.group(2) or 1)
        day = int(match.group(3) or 1)
        hour = int(match.group(4) or 0)
        minute = int(match.group(5) or 0)
        second = int(match.group(6) or 0)
        return datetime(year, month, day, hour, minute, second, tzinfo=timezone.utc)
    except ValueError:
        return None


def _dms_to_decimal(dms: Any, ref: str | None) -> float | None:
    """Convert EXIF GPS degrees/minutes/seconds tuple to decimal degrees."""
    try:
        deg, minutes, seconds = (float(x) for x in dms)
        decimal = deg + (minutes / 60.0) + (seconds / 3600.0)
        if ref and ref.upper() in ("S", "W"):
            decimal = -decimal
        return round(decimal, 6)
    except Exception:
        return None


def _score_to_risk(score: int) -> RiskLevel:
    """Map a 0-100 trust score to its categorical risk level."""
    if score >= 75:
        return "Low"
    if score >= 40:
        return "Medium"
    return "High"


def _analyze_image(
    data: bytes,
    filename: str,
    content_type: str | None,
    sha256: str,
) -> tuple[MetadataReport, str]:
    """Extract EXIF metadata and run forensic checks on an uploaded image."""
    try:
        with Image.open(io.BytesIO(data)) as img:
            img_format = img.format or "UNKNOWN"
            width, height = img.size
            img_mode = img.mode
            exif_obj = img.getexif()
            # Capture PNG text chunks (often contain Software/AI generation prompts)
            png_info = {
                _safe_str(k, 80): _safe_str(v, 300)
                for k, v in (img.info or {}).items()
                if isinstance(k, str) and k.lower() not in {"icc_profile", "exif"}
            }
    except UnidentifiedImageError as exc:
        raise EvidenceValidationError(
            f"Uploaded file '{filename}' could not be decoded as a valid image."
        ) from exc
    except Exception as exc:
        raise EvidenceValidationError(
            f"Failed to inspect image '{filename}': {exc}"
        ) from exc

    raw_exif: dict[str, Any] = {}
    gps_raw: dict[str, Any] = {}
    exif_ifd_raw: dict[str, Any] = {}

    if exif_obj:
        for tag_id, value in exif_obj.items():
            tag_name = EXIF_TAG_MAP.get(tag_id, f"Tag_{tag_id}")
            if tag_name not in {"ExifOffset", "GPSInfo"}:
                raw_exif[tag_name] = _safe_str(value)

        try:
            exif_ifd = exif_obj.get_ifd(0x8769)
            for tag_id, value in exif_ifd.items():
                tag_name = EXIF_TAG_MAP.get(tag_id, f"ExifTag_{tag_id}")
                exif_ifd_raw[tag_name] = _safe_str(value)
        except Exception:
            pass

        try:
            gps_ifd = exif_obj.get_ifd(0x8825)
            for tag_id, value in gps_ifd.items():
                tag_name = GPS_TAG_MAP.get(tag_id, f"GPSTag_{tag_id}")
                gps_raw[tag_name] = value
        except Exception:
            pass

    camera_make = raw_exif.get("Make")
    camera_model = raw_exif.get("Model")
    software = raw_exif.get("Software") or png_info.get("Software")
    dt_original = exif_ifd_raw.get("DateTimeOriginal") or exif_ifd_raw.get("DateTimeDigitized")
    dt_modified = raw_exif.get("DateTime")

    gps_coords_str: str | None = None
    gps_present = bool(gps_raw)
    if gps_raw:
        lat = _dms_to_decimal(gps_raw.get("GPSLatitude"), gps_raw.get("GPSLatitudeRef"))
        lon = _dms_to_decimal(gps_raw.get("GPSLongitude"), gps_raw.get("GPSLongitudeRef"))
        if lat is not None and lon is not None:
            gps_coords_str = f"{lat}, {lon}"

    anomalies: list[str] = []
    exif_present = bool(raw_exif or exif_ifd_raw or gps_raw)

    if not exif_present:
        if img_format.upper() == "PNG":
            anomalies.append(
                "No EXIF metadata found. PNG files, screenshots, and web-exported graphics "
                "typically lack camera provenance data."
            )
        else:
            anomalies.append(
                "JPEG image contains no EXIF metadata. Original camera metadata may have been "
                "stripped, re-encoded, or exported from editing software."
            )
    else:
        if img_format.upper() == "JPEG" and not (camera_make or camera_model):
            anomalies.append("EXIF metadata is present, but camera Make/Model fields are missing.")
        if not dt_original:
            anomalies.append("Missing original capture timestamp (DateTimeOriginal).")

    # Detect editing or AI-generation software tags
    software_candidates = [software or ""]
    software_candidates.extend(
        v for k, v in png_info.items() if k.lower() in {"software", "parameters", "prompt", "comment", "creator"}
    )
    combined_software = " | ".join(software_candidates).lower()
    matched_editors = [kw for kw in IMAGE_EDITOR_KEYWORDS if kw in combined_software]
    if matched_editors:
        anomalies.append(
            f"Image metadata references editing or AI-generation software: {', '.join(sorted(set(matched_editors)))}."
        )

    # Check timestamp consistency
    now_utc = datetime.now(timezone.utc)
    parsed_orig = _parse_exif_datetime(dt_original)
    parsed_mod = _parse_exif_datetime(dt_modified)
    if parsed_orig and parsed_orig > now_utc:
        anomalies.append(f"Capture timestamp ({dt_original}) is set in the future.")
    if parsed_mod and parsed_mod > now_utc:
        anomalies.append(f"Modification timestamp ({dt_modified}) is set in the future.")
    if parsed_orig and parsed_mod and abs((parsed_mod - parsed_orig).total_seconds()) > 60:
        anomalies.append(
            f"Modification timestamp ({dt_modified}) differs from original capture time ({dt_original}), "
            "indicating the file may have been re-saved or edited after capture."
        )

    # Resolution sanity check
    if width < 300 or height < 300:
        anomalies.append(
            f"Very low image resolution ({width}x{height}), which reduces visual verification reliability."
        )

    raw_metadata: dict[str, Any] = {
        "exif": raw_exif,
        "exif_ifd": exif_ifd_raw,
        "gps": {k: _safe_str(v) for k, v in gps_raw.items()},
    }
    if png_info:
        raw_metadata["image_info"] = png_info

    report = MetadataReport(
        file_provided=True,
        file_type="image",
        filename=filename,
        content_type=content_type,
        file_size_bytes=len(data),
        sha256=sha256,
        image_format=img_format,
        image_dimensions=f"{width}x{height}",
        image_mode=img_mode,
        exif_present=exif_present,
        camera_make=camera_make,
        camera_model=camera_model,
        software=software,
        datetime_original=dt_original,
        datetime_modified=dt_modified,
        gps_present=gps_present,
        gps_coordinates=gps_coords_str,
        anomalies=anomalies,
        raw_metadata=raw_metadata,
    )
    return report, ""


def _inspect_pdf_security_flags(reader: PdfReader) -> list[str]:
    """Check PDF catalog for potentially risky active content or structural flags."""
    flags: list[str] = []
    try:
        root = reader.trailer.get("/Root")
        if root is not None:
            root_obj = root.get_object()
            if "/OpenAction" in root_obj:
                flags.append("OpenAction")
            if "/AA" in root_obj:
                flags.append("AdditionalActions")
            if "/AcroForm" in root_obj:
                flags.append("InteractiveForm")
            names = root_obj.get("/Names")
            if names is not None:
                names_obj = names.get_object()
                if "/JavaScript" in names_obj:
                    flags.append("JavaScript")
                if "/EmbeddedFiles" in names_obj:
                    flags.append("EmbeddedFiles")
    except Exception:
        pass
    return flags


def _analyze_pdf(
    data: bytes,
    filename: str,
    content_type: str | None,
    sha256: str,
) -> tuple[MetadataReport, str]:
    """Extract text, metadata, and structural anomalies from an uploaded PDF."""
    try:
        reader = PdfReader(io.BytesIO(data))
    except PdfReadError as exc:
        raise EvidenceValidationError(
            f"Uploaded PDF '{filename}' appears corrupted or unreadable."
        ) from exc
    except Exception as exc:
        raise EvidenceValidationError(
            f"Failed to parse PDF '{filename}': {exc}"
        ) from exc

    anomalies: list[str] = []
    pdf_encrypted = bool(reader.is_encrypted)
    security_flags = _inspect_pdf_security_flags(reader)

    if pdf_encrypted:
        try:
            decrypt_result = reader.decrypt("")
            if decrypt_result == 0:
                anomalies.append(
                    "PDF is password-protected/encrypted; text and structural checks could not be completed."
                )
        except Exception:
            anomalies.append(
                "PDF is encrypted and could not be decrypted automatically for inspection."
            )

    pdf_metadata: dict[str, str] = {}
    if reader.metadata:
        for key, value in reader.metadata.items():
            clean_key = str(key).lstrip("/")
            if value is not None:
                pdf_metadata[clean_key] = _safe_str(value, 300)

    page_count = 0
    extracted_pages: list[str] = []
    if not pdf_encrypted or (reader.pages is not None):
        try:
            page_count = len(reader.pages)
            for page in reader.pages[:20]:  # Cap pages to prevent huge CPU usage
                try:
                    page_text = page.extract_text() or ""
                    if page_text.strip():
                        extracted_pages.append(page_text.strip())
                except Exception:
                    continue
        except Exception:
            anomalies.append("Unable to enumerate PDF pages due to encryption or structural error.")

    full_text = "\n\n".join(extracted_pages).strip()
    text_length = len(full_text)
    preview = full_text[:MAX_PDF_PREVIEW_CHARS] + ("..." if text_length > MAX_PDF_PREVIEW_CHARS else "")

    # Metadata completeness checks
    expected_fields = ("Author", "Creator", "CreationDate")
    missing_fields = [f for f in expected_fields if not pdf_metadata.get(f)]
    if missing_fields:
        anomalies.append(
            f"PDF is missing standard metadata fields: {', '.join(missing_fields)}."
        )

    # Check creator/producer for web editors
    producer_blob = f"{pdf_metadata.get('Creator', '')} {pdf_metadata.get('Producer', '')}".lower()
    matched_pdf_editors = [kw for kw in PDF_EDITOR_KEYWORDS if kw in producer_blob]
    if matched_pdf_editors:
        anomalies.append(
            f"PDF Creator/Producer references third-party editing or template tools: "
            f"{', '.join(sorted(set(matched_pdf_editors)))}."
        )

    # Creation vs modification timestamp checks
    now_utc = datetime.now(timezone.utc)
    creation_dt = _parse_pdf_datetime(pdf_metadata.get("CreationDate"))
    mod_dt = _parse_pdf_datetime(pdf_metadata.get("ModDate"))
    if creation_dt and creation_dt > now_utc:
        anomalies.append(f"PDF CreationDate ({pdf_metadata.get('CreationDate')}) is in the future.")
    if mod_dt and mod_dt > now_utc:
        anomalies.append(f"PDF ModDate ({pdf_metadata.get('ModDate')}) is in the future.")
    if creation_dt and mod_dt and (mod_dt - creation_dt).total_seconds() > 300:
        anomalies.append(
            "PDF ModDate is significantly later than CreationDate, suggesting post-creation edits."
        )

    # Security/active content checks
    if security_flags:
        risky = [f for f in security_flags if f in {"JavaScript", "OpenAction", "AdditionalActions", "EmbeddedFiles"}]
        if risky:
            anomalies.append(
                f"PDF contains active or embedded structural elements: {', '.join(risky)}."
            )

    # Text extraction & placeholder checks
    if page_count == 0 and not pdf_encrypted:
        anomalies.append("PDF reports zero readable pages.")
    elif page_count > 0 and text_length < 25 and not pdf_encrypted:
        anomalies.append(
            "PDF contains very little or no extractable text (it may be scanned, image-only, or flattened)."
        )

    lower_text = full_text.lower()
    matched_placeholders = [m for m in SUSPICIOUS_TEXT_MARKERS if m in lower_text]
    if matched_placeholders:
        anomalies.append(
            f"Extracted PDF text includes placeholder/template markers: {', '.join(matched_placeholders)}."
        )

    report = MetadataReport(
        file_provided=True,
        file_type="pdf",
        filename=filename,
        content_type=content_type,
        file_size_bytes=len(data),
        sha256=sha256,
        pdf_page_count=page_count,
        pdf_encrypted=pdf_encrypted,
        pdf_metadata=pdf_metadata,
        pdf_security_flags=security_flags,
        extracted_text_length=text_length,
        extracted_text_preview=preview or None,
        anomalies=anomalies,
        raw_metadata={
            "pdf_metadata": pdf_metadata,
            "security_flags": security_flags,
            "page_count": page_count,
            "encrypted": pdf_encrypted,
        },
    )
    return report, full_text[:MAX_PDF_TEXT_FOR_LLM]


def analyze_evidence_file(
    data: bytes | None,
    filename: str | None,
    content_type: str | None = None,
) -> tuple[MetadataReport, str]:
    """Validate and perform forensic analysis on an optional uploaded image or PDF."""
    if not data or not filename:
        return MetadataReport(file_provided=False, file_type="none"), ""

    if len(data) > MAX_FILE_SIZE_BYTES:
        mb_limit = MAX_FILE_SIZE_BYTES // (1024 * 1024)
        raise EvidenceValidationError(f"File '{filename}' exceeds the {mb_limit} MB size limit.")

    ext = Path(filename).suffix.lower()
    if ext not in SUPPORTED_EXTENSIONS:
        allowed = ", ".join(sorted(SUPPORTED_EXTENSIONS))
        raise EvidenceValidationError(
            f"Unsupported file type '{ext or 'unknown'}'. Allowed extensions: {allowed}."
        )

    sha256 = hashlib.sha256(data).hexdigest()

    if ext in SUPPORTED_IMAGE_EXTENSIONS:
        return _analyze_image(data, filename, content_type, sha256)
    return _analyze_pdf(data, filename, content_type, sha256)


def _extract_json_object(raw_text: str) -> dict[str, Any]:
    """Parse a JSON object from an LLM response, tolerating accidental markdown fences."""
    cleaned = raw_text.strip()
    if cleaned.startswith("```"):
        cleaned = re.sub(r"^```(?:json)?\s*", "", cleaned, flags=re.IGNORECASE)
        cleaned = re.sub(r"\s*```$", "", cleaned)

    try:
        parsed = json.loads(cleaned)
        if isinstance(parsed, dict):
            return parsed
    except json.JSONDecodeError:
        pass

    match = re.search(r"\{.*\}", cleaned, flags=re.DOTALL)
    if not match:
        raise ValueError("No JSON object found in LLM output.")
    parsed = json.loads(match.group(0))
    if not isinstance(parsed, dict):
        raise ValueError("LLM output JSON root must be an object.")
    return parsed


def _normalize_llm_payload(payload: dict[str, Any]) -> tuple[int, RiskLevel, str, list[str]]:
    """Validate and normalize fields returned by the LLM."""
    raw_score = payload.get("trust_score", 50)
    try:
        score = int(round(float(raw_score)))
    except (TypeError, ValueError):
        score = 50
    score = max(0, min(100, score))

    raw_risk = str(payload.get("risk_level", "")).strip().capitalize()
    if raw_risk in ("Low", "Medium", "High"):
        risk_level: RiskLevel = raw_risk  # type: ignore[assignment]
    else:
        risk_level = _score_to_risk(score)

    summary = str(payload.get("summary", "")).strip()
    if not summary:
        summary = "Verification completed with limited explanation returned by the model."

    raw_flags = payload.get("red_flags", [])
    red_flags: list[str] = []
    if isinstance(raw_flags, list):
        red_flags = [str(item).strip() for item in raw_flags if str(item).strip()]
    elif isinstance(raw_flags, str) and raw_flags.strip():
        red_flags = [raw_flags.strip()]

    return score, risk_level, summary, red_flags


def _build_user_prompt(
    claim_text: str,
    context: str | None,
    metadata_report: MetadataReport,
    extracted_text: str,
) -> str:
    """Assemble the structured verification prompt for the LLM."""
    metadata_summary = metadata_report.model_dump(
        exclude={"raw_metadata", "extracted_text_preview"},
        exclude_none=True,
    )
    sections = [
        "### Submitted Claim",
        claim_text.strip(),
        "",
        "### Optional Context / Location",
        context.strip() if context and context.strip() else "None provided.",
        "",
        "### Forensic Metadata Report (JSON)",
        json.dumps(metadata_summary, indent=2),
    ]
    if extracted_text:
        sections.extend(
            [
                "",
                "### Extracted Document Text (truncated)",
                extracted_text,
            ]
        )
    sections.extend(
        [
            "",
            "Return ONLY the required JSON verdict object.",
        ]
    )
    return "\n".join(sections)


def _call_llm(
    config: LLMConfig,
    user_prompt: str,
) -> tuple[int, RiskLevel, str, list[str]]:
    """Invoke the configured OpenAI-compatible LLM and parse strict JSON output."""
    client = OpenAI(
        api_key=config.api_key,
        base_url=config.base_url,
        timeout=config.timeout_seconds,
    )
    messages = [
        {"role": "system", "content": SYSTEM_PROMPT},
        {"role": "user", "content": user_prompt},
    ]

    try:
        try:
            completion = client.chat.completions.create(
                model=config.model,
                messages=messages,
                temperature=0.1,
                response_format={"type": "json_object"},
            )
        except OpenAIError as first_exc:
            # Some OpenAI-compatible backends reject response_format="json_object"
            err_msg = str(first_exc).lower()
            if "response_format" not in err_msg and "json_object" not in err_msg:
                raise
            logger.info("Provider rejected response_format=json_object; retrying without it.")
            completion = client.chat.completions.create(
                model=config.model,
                messages=messages,
                temperature=0.1,
            )

        content = completion.choices[0].message.content or ""
        parsed = _extract_json_object(content)
        return _normalize_llm_payload(parsed)
    except OpenAIError as exc:
        logger.exception("LLM provider request failed.")
        raise LLMVerificationError(f"LLM API request failed: {exc}") from exc
    except Exception as exc:
        logger.exception("Failed to parse LLM verdict.")
        raise LLMVerificationError(f"Invalid JSON verdict from LLM: {exc}") from exc


def _heuristic_verdict(
    claim_text: str,
    context: str | None,
    metadata_report: MetadataReport,
) -> tuple[int, RiskLevel, str, list[str]]:
    """Deterministic fallback scoring when no LLM_API_KEY is configured."""
    score = 72
    red_flags: list[str] = []

    if len(claim_text.strip()) < 25:
        score -= 10
        red_flags.append("Claim text is very brief and lacks verifiable details.")

    if not context or not context.strip():
        score -= 6
        red_flags.append("No supporting location, date, or source context was provided.")

    if not metadata_report.file_provided:
        score -= 12
        red_flags.append("No corroborating image or PDF evidence was attached.")
    else:
        for anomaly in metadata_report.anomalies:
            red_flags.append(anomaly)
            lower = anomaly.lower()
            if any(term in lower for term in ("editing", "ai-generation", "future", "encrypted", "active", "placeholder")):
                score -= 20
            elif any(term in lower for term in ("differs", "later than", "zero readable")):
                score -= 14
            else:
                score -= 8

        if metadata_report.file_type == "image" and metadata_report.exif_present:
            if metadata_report.camera_make or metadata_report.camera_model:
                score += 10
            if metadata_report.gps_present:
                score += 8
            if metadata_report.datetime_original:
                score += 5
        elif metadata_report.file_type == "pdf" and (metadata_report.extracted_text_length or 0) > 100:
            if not metadata_report.pdf_encrypted:
                score += 6

    score = max(0, min(100, score))
    risk_level = _score_to_risk(score)

    summary = (
        f"Forensic heuristic assessment scored this submission {score}/100 ({risk_level} risk). "
        "No live LLM API key is configured, so this verdict is based on metadata and structural "
        "checks only. Set LLM_API_KEY in .env to enable full AI consistency reasoning."
    )
    return score, risk_level, summary, red_flags


def verify_submission(
    claim_text: str,
    context: str | None = None,
    file_bytes: bytes | None = None,
    filename: str | None = None,
    content_type: str | None = None,
) -> VerifyResponse:
    """Run full forensic extraction and LLM (or fallback) verification."""
    metadata_report, extracted_text = analyze_evidence_file(
        data=file_bytes,
        filename=filename,
        content_type=content_type,
    )

    config = get_llm_config()
    analysis_mode: AnalysisMode
    llm_used = False
    model_name: str | None = None

    if config.is_configured:
        prompt = _build_user_prompt(claim_text, context, metadata_report, extracted_text)
        score, risk_level, summary, red_flags = _call_llm(config, prompt)
        analysis_mode = "llm"
        llm_used = True
        model_name = config.model
    else:
        score, risk_level, summary, red_flags = _heuristic_verdict(
            claim_text, context, metadata_report
        )
        analysis_mode = "heuristic_fallback"

    return VerifyResponse(
        trust_score=score,
        risk_level=risk_level,
        summary=summary,
        red_flags=red_flags,
        metadata_report=metadata_report,
        analysis_mode=analysis_mode,
        llm_used=llm_used,
        model_name=model_name,
        verified_at=datetime.now(timezone.utc).isoformat(),
    )
