"""Streamlit dashboard UI for VeriPulse AI."""

from __future__ import annotations

import json
import os
from typing import Any

import requests
import streamlit as st

DEFAULT_API_URL = os.getenv("VERIPULSE_API_URL", "http://127.0.0.1:8000").rstrip("/")

st.set_page_config(
    page_title="VeriPulse AI — Verification & Trust Scoring",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

# Theme-safe modern styling (works in both light & dark Streamlit themes)
st.markdown(
    """
    <style>
      .vp-header {
        padding: 1.15rem 1.4rem;
        border-radius: 14px;
        border: 1px solid rgba(128, 128, 128, 0.25);
        background: linear-gradient(135deg, rgba(37, 99, 235, 0.14), rgba(16, 185, 129, 0.10));
        margin-bottom: 1.25rem;
      }
      .vp-header h1 {
        margin: 0;
        font-size: 1.85rem;
        letter-spacing: -0.02em;
      }
      .vp-header p {
        margin: 0.35rem 0 0 0;
        opacity: 0.85;
        font-size: 0.98rem;
      }
      .vp-card {
        border: 1px solid rgba(128, 128, 128, 0.25);
        border-radius: 12px;
        padding: 1rem 1.15rem;
        background: rgba(128, 128, 128, 0.05);
        margin-bottom: 0.9rem;
      }
      .vp-badge {
        display: inline-block;
        padding: 0.32rem 0.8rem;
        border-radius: 999px;
        font-weight: 700;
        font-size: 0.86rem;
        letter-spacing: 0.02em;
      }
      .vp-risk-low {
        background: rgba(16, 185, 129, 0.16);
        color: #10b981;
        border: 1px solid rgba(16, 185, 129, 0.45);
      }
      .vp-risk-medium {
        background: rgba(245, 158, 11, 0.16);
        color: #f59e0b;
        border: 1px solid rgba(245, 158, 11, 0.45);
      }
      .vp-risk-high {
        background: rgba(239, 68, 68, 0.16);
        color: #ef4444;
        border: 1px solid rgba(239, 68, 68, 0.45);
      }
      .vp-mode-pill {
        display: inline-block;
        padding: 0.24rem 0.65rem;
        border-radius: 999px;
        font-size: 0.78rem;
        border: 1px solid rgba(128, 128, 128, 0.35);
        opacity: 0.9;
        margin-left: 0.45rem;
      }
      .vp-flag-item {
        border-left: 4px solid #ef4444;
        background: rgba(239, 68, 68, 0.08);
        padding: 0.6rem 0.85rem;
        border-radius: 0 8px 8px 0;
        margin-bottom: 0.5rem;
        font-size: 0.93rem;
      }
      .vp-ok-item {
        border-left: 4px solid #10b981;
        background: rgba(16, 185, 129, 0.09);
        padding: 0.65rem 0.9rem;
        border-radius: 0 8px 8px 0;
        font-size: 0.93rem;
      }
      .vp-gauge-wrap {
        display: flex;
        flex-direction: column;
        align-items: center;
        justify-content: center;
        padding: 0.5rem 0;
      }
    </style>
    """,
    unsafe_allow_html=True,
)


def fetch_health(api_url: str) -> dict[str, Any] | None:
    """Ping the FastAPI backend health endpoint."""
    try:
        resp = requests.get(f"{api_url}/api/v1/health", timeout=4)
        if resp.ok:
            return resp.json()
    except requests.RequestException:
        return None
    return None


def risk_color(risk_level: str) -> str:
    """Map risk level to accent hex color."""
    return {
        "Low": "#10b981",
        "Medium": "#f59e0b",
        "High": "#ef4444",
    }.get(risk_level, "#64748b")


def render_trust_gauge(score: int, risk_level: str) -> str:
    """Render a crisp semicircular SVG gauge for the 0-100 trust score."""
    clamped = max(0, min(100, int(score)))
    color = risk_color(risk_level)
    arc_length = 251.33  # pi * r for r = 80
    offset = arc_length * (1.0 - (clamped / 100.0))

    return f"""
    <div class="vp-gauge-wrap">
      <svg viewBox="0 0 220 130" width="240" height="142" role="img" aria-label="Trust score gauge">
        <path d="M 30 110 A 80 80 0 0 1 190 110"
              fill="none"
              stroke="rgba(128,128,128,0.22)"
              stroke-width="18"
              stroke-linecap="round" />
        <path d="M 30 110 A 80 80 0 0 1 190 110"
              fill="none"
              stroke="{color}"
              stroke-width="18"
              stroke-linecap="round"
              stroke-dasharray="{arc_length:.2f}"
              stroke-dashoffset="{offset:.2f}" />
        <text x="110" y="92" text-anchor="middle" font-size="38" font-weight="800" fill="currentColor">
          {clamped}
        </text>
        <text x="110" y="114" text-anchor="middle" font-size="12" opacity="0.72" fill="currentColor">
          TRUST SCORE / 100
        </text>
      </svg>
    </div>
    """


def render_metadata_breakdown(meta: dict[str, Any]) -> None:
    """Render structured forensic metadata inside an expander."""
    if not meta.get("file_provided"):
        st.info("No evidence file was attached to this verification request.")
        return

    file_type = meta.get("file_type", "unknown")
    c1, c2, c3 = st.columns(3)
    c1.metric("File Name", meta.get("filename") or "N/A")
    c2.metric("Evidence Type", file_type.upper())
    size_bytes = meta.get("file_size_bytes") or 0
    c3.metric("File Size", f"{size_bytes / 1024:.1f} KB")

    if meta.get("sha256"):
        st.caption(f"**SHA-256 Digest:** `{meta['sha256']}`")

    if file_type == "image":
        st.markdown("#### Image & EXIF Forensics")
        img_rows = {
            "Format": meta.get("image_format") or "Unknown",
            "Dimensions": meta.get("image_dimensions") or "Unknown",
            "Color Mode": meta.get("image_mode") or "Unknown",
            "EXIF Present": "Yes" if meta.get("exif_present") else "No",
            "Camera Make": meta.get("camera_make") or "Missing",
            "Camera Model": meta.get("camera_model") or "Missing",
            "Software Tag": meta.get("software") or "Not recorded",
            "Capture Timestamp": meta.get("datetime_original") or "Missing",
            "Modified Timestamp": meta.get("datetime_modified") or "Missing",
            "GPS Coordinates": meta.get("gps_coordinates")
            or ("Present (unparsed)" if meta.get("gps_present") else "Not present"),
        }
        st.table([{"Field": k, "Value": v} for k, v in img_rows.items()])

    elif file_type == "pdf":
        st.markdown("#### PDF Structural Inspection")
        pdf_rows = {
            "Page Count": str(meta.get("pdf_page_count", 0)),
            "Encrypted": "Yes" if meta.get("pdf_encrypted") else "No",
            "Extracted Text Length": f"{meta.get('extracted_text_length', 0)} characters",
            "Security / Active Flags": ", ".join(meta.get("pdf_security_flags") or []) or "None detected",
        }
        st.table([{"Field": k, "Value": v} for k, v in pdf_rows.items()])

        pdf_meta = meta.get("pdf_metadata") or {}
        if pdf_meta:
            st.markdown("#### PDF Document Properties")
            st.table([{"Property": k, "Value": v} for k, v in pdf_meta.items()])

        if meta.get("extracted_text_preview"):
            st.markdown("#### Extracted Text Preview")
            st.text_area(
                "PDF text preview",
                value=meta["extracted_text_preview"],
                height=180,
                disabled=True,
                label_visibility="collapsed",
            )

    anomalies = meta.get("anomalies") or []
    if anomalies:
        st.markdown("#### Forensic Anomalies Detected")
        for anomaly in anomalies:
            st.warning(anomaly)

    raw_metadata = meta.get("raw_metadata") or {}
    if raw_metadata:
        st.markdown("#### Raw Extracted Metadata")
        st.json(raw_metadata)


def render_results(result: dict[str, Any]) -> None:
    """Display the full verification verdict dashboard."""
    score = int(result.get("trust_score", 0))
    risk = str(result.get("risk_level", "Medium"))
    risk_css = f"vp-risk-{risk.lower()}"
    mode = result.get("analysis_mode", "heuristic_fallback")
    mode_label = (
        f"AI + Forensics ({result.get('model_name')})"
        if mode == "llm" and result.get("model_name")
        else "Heuristic Preview (no LLM API key)"
    )

    st.markdown("---")
    st.subheader("Verification Verdict")

    gauge_col, summary_col = st.columns([1, 2], gap="large")
    with gauge_col:
        st.markdown(render_trust_gauge(score, risk), unsafe_allow_html=True)
        st.markdown(
            f"<div style='text-align:center;'>"
            f"<span class='vp-badge {risk_css}'>{risk.upper()} RISK</span>"
            f"</div>",
            unsafe_allow_html=True,
        )
        m1, m2 = st.columns(2)
        m1.metric("Trust Score", f"{score}/100")
        m2.metric("Red Flags", len(result.get("red_flags") or []))

    with summary_col:
        st.markdown(
            f"<div class='vp-card'>"
            f"<strong>Executive Summary</strong>"
            f"<span class='vp-mode-pill'>{mode_label}</span>"
            f"<p style='margin-top:0.65rem; margin-bottom:0.2rem; line-height:1.55;'>"
            f"{result.get('summary', '')}</p>"
            f"</div>",
            unsafe_allow_html=True,
        )

        st.markdown("**Detected Red Flags**")
        red_flags = result.get("red_flags") or []
        if red_flags:
            for flag in red_flags:
                st.markdown(f"<div class='vp-flag-item'>⚠️ {flag}</div>", unsafe_allow_html=True)
        else:
            st.markdown(
                "<div class='vp-ok-item'>✅ No significant red flags detected in the claim or evidence metadata.</div>",
                unsafe_allow_html=True,
            )

        st.download_button(
            label="Download JSON Verification Report",
            data=json.dumps(result, indent=2),
            file_name="veripulse_report.json",
            mime="application/json",
        )

    with st.expander("🔍 Forensic Metadata Breakdown", expanded=True):
        render_metadata_breakdown(result.get("metadata_report") or {})


def main() -> None:
    if "history" not in st.session_state:
        st.session_state.history = []
    if "latest_result" not in st.session_state:
        st.session_state.latest_result = None

    # Sidebar controls & live health status
    with st.sidebar:
        st.markdown("## ⚙️ VeriPulse Settings")
        api_url = st.text_input("Backend API URL", value=DEFAULT_API_URL).strip().rstrip("/")
        health = fetch_health(api_url)

        st.markdown("### Service Status")
        if health:
            st.success("Backend API: Online")
            if health.get("llm_configured"):
                st.info(f"**LLM Connected**\n\nModel: `{health.get('llm_model')}`")
            else:
                st.warning(
                    "**LLM Key Not Configured**\n\nRunning in forensic heuristic preview mode. "
                    "Add `LLM_API_KEY` to `.env` for full AI reasoning."
                )
        else:
            st.error("Backend API: Offline\n\nStart FastAPI with uvicorn and refresh.")

        st.markdown("---")
        st.markdown(
            "### How It Works\n"
            "1. Submit a text claim & optional context.\n"
            "2. Attach an image (`.jpg`, `.png`) or `.pdf`.\n"
            "3. VeriPulse extracts EXIF / PDF forensic signals.\n"
            "4. The LLM evaluates consistency and scores trust (0–100)."
        )

        if st.session_state.history:
            st.markdown("---")
            st.markdown("### Session History")
            for idx, entry in enumerate(reversed(st.session_state.history[-5:]), start=1):
                st.caption(
                    f"**#{idx}** · {entry['trust_score']}/100 ({entry['risk_level']}) — "
                    f"{entry['snippet']}"
                )

    # Header banner
    st.markdown(
        """
        <div class="vp-header">
          <h1>🛡️ VeriPulse AI</h1>
          <p>Multi-modal verification, forensic metadata inspection, and AI trust scoring.</p>
        </div>
        """,
        unsafe_allow_html=True,
    )

    # Submission form
    with st.form("verify_form", clear_on_submit=False):
        left, right = st.columns([3, 2], gap="large")

        with left:
            claim_text = st.text_area(
                "Claim / Description to Verify *",
                height=160,
                placeholder=(
                    "Example: This photo shows a storm-damaged roof inspected in Austin, TX "
                    "on October 12, 2026, submitted with an insurance repair invoice."
                ),
            )
            context = st.text_input(
                "Optional Location / Date / Source Context",
                placeholder="Example: Austin, TX · Email from contractor · 2026-10-12",
            )

        with right:
            uploaded_file = st.file_uploader(
                "Upload Supporting Evidence (Optional)",
                type=["jpg", "jpeg", "png", "pdf"],
                help="Accepted formats: JPG, JPEG, PNG, or PDF (max 10 MB).",
            )
            if uploaded_file is not None:
                if uploaded_file.name.lower().endswith((".jpg", ".jpeg", ".png")):
                    st.image(uploaded_file, caption=uploaded_file.name, use_container_width=True)
                else:
                    size_kb = len(uploaded_file.getvalue()) / 1024.0
                    st.info(f"📄 PDF attached: **{uploaded_file.name}** ({size_kb:.1f} KB)")

        submitted = st.form_submit_button("Run Verification", type="primary", use_container_width=True)

    if submitted:
        if not claim_text.strip():
            st.error("Please enter a claim or description before running verification.")
        else:
            form_data = {"claim_text": claim_text.strip()}
            if context.strip():
                form_data["context"] = context.strip()

            files = None
            if uploaded_file is not None:
                files = {
                    "file": (
                        uploaded_file.name,
                        uploaded_file.getvalue(),
                        uploaded_file.type or "application/octet-stream",
                    )
                }

            with st.spinner("Running forensic checks and AI trust scoring..."):
                try:
                    response = requests.post(
                        f"{api_url}/api/v1/verify",
                        data=form_data,
                        files=files,
                        timeout=60,
                    )
                    if response.ok:
                        result = response.json()
                        st.session_state.latest_result = result
                        st.session_state.history.append(
                            {
                                "trust_score": result.get("trust_score"),
                                "risk_level": result.get("risk_level"),
                                "snippet": (claim_text.strip()[:48] + "...")
                                if len(claim_text.strip()) > 48
                                else claim_text.strip(),
                            }
                        )
                    else:
                        try:
                            detail = response.json().get("detail", response.text)
                        except ValueError:
                            detail = response.text
                        st.error(f"Verification failed ({response.status_code}): {detail}")
                except requests.ConnectionError:
                    st.error(
                        f"Could not connect to the FastAPI backend at `{api_url}`. "
                        "Make sure uvicorn is running."
                    )
                except requests.Timeout:
                    st.error("Verification request timed out. Please try again.")
                except requests.RequestException as exc:
                    st.error(f"Request error: {exc}")

    if st.session_state.latest_result is not None:
        render_results(st.session_state.latest_result)


if __name__ == "__main__":
    main()
