# VeriPulse AI

AI-powered multi-modal verification, forensic metadata inspection, and trust-scoring web application built with **FastAPI**, **Streamlit**, **Pillow**, **pypdf**, and an **OpenAI-compatible LLM client**.

## Features

- **Multi-Modal Verification (`POST /api/v1/verify`)**: Accepts text claims, optional location/context metadata, and optional `.jpg`, `.jpeg`, `.png`, or `.pdf` evidence files (up to 10 MB).
- **Image Forensics (`Pillow`)**: Extracts EXIF camera make/model, software tags, timestamps, GPS coordinates, and PNG metadata chunks; flags missing EXIF, editing/AI-generation software signatures, and timestamp mismatches.
- **PDF Forensics (`pypdf`)**: Extracts text and document properties; checks for encryption, missing standard fields, editing tools, post-creation modification gaps, active content flags (`JavaScript`, `OpenAction`, `EmbeddedFiles`), image-only/low-text PDFs, and placeholder markers.
- **LLM Trust & Consistency Engine**: Sends claims, context, and forensic findings to any OpenAI-compatible provider (OpenRouter, OpenAI, Ollama, etc.) using strict JSON output. Falls back transparently to a forensic heuristic preview when `LLM_API_KEY` is still a placeholder.
- **Interactive Dashboard (`Streamlit`)**: Trust score SVG gauge, color-coded risk badge, red-flag cards, expandable metadata breakdown, downloadable JSON report, and session history.

## Project Structure

```text
veripulse-ai/
├── backend/
│   ├── __init__.py
│   ├── main.py              # FastAPI server & endpoints
│   ├── verifier.py          # Core LLM reasoning, EXIF & document checks
│   └── schemas.py           # Pydantic request/response models
├── frontend/
│   └── app.py               # Streamlit interactive UI
├── .env.example             # Template for API keys & base URLs
├── requirements.txt         # Pinned Python dependencies
└── README.md                # Setup and run instructions
```

## Setup

1. Enter the project folder and activate the virtual environment:

   ```powershell
   cd veripulse-ai
   .\venv\Scripts\Activate.ps1
   ```

   *(If recreating from scratch: `python -m venv venv` then `pip install -r requirements.txt`.)*

2. Configure `.env` with your LLM provider details:

   - `LLM_API_KEY`: Your API key (OpenRouter, OpenAI, or any placeholder for local Ollama if not enforced)
   - `LLM_BASE_URL`: e.g., `https://openrouter.ai/api/v1` or `https://api.openai.com/v1`
   - `LLM_MODEL`: e.g., `openai/gpt-4o-mini`

## Running the App

Open **two terminals** inside `veripulse-ai/`:

**Terminal 1 — FastAPI Backend:**
```powershell
.\venv\Scripts\uvicorn.exe backend.main:app --reload --host 127.0.0.1 --port 8000
```

**Terminal 2 — Streamlit Frontend:**
```powershell
.\venv\Scripts\streamlit.exe run frontend/app.py
```

- API Docs (Swagger UI): `http://127.0.0.1:8000/docs`
- Health Check: `http://127.0.0.1:8000/api/v1/health`
- Frontend UI: `http://localhost:8501`
