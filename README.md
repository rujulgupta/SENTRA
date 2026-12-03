# SENTRA — AI-Powered Security Assessment & Vulnerability Intelligence Platform

SENTRA is a full-stack security assessment platform built with **FastAPI**, **SQLite**, and **React + TypeScript + Vite**. It orchestrates authorized **Nmap** and **Nuclei** scans, calculates a deterministic **SENTRA Risk Priority & Security Score (0–100)**, generates plain-English explanations and remediation guidance via the **Google Gemini API**, and exports **PDF assessment reports** using **ReportLab**.

---

## Key Features

* **Real Scanner Execution**:
  * **Nmap**: Non-destructive service and port discovery (`-sV -sT -Pn -T3`) parsed from XML output.
  * **Nuclei**: Non-intrusive web security checks (`-tags misconfig,exposure,tech,ssl,token` with `dos,fuzz,intrusive,destructive,bruteforce` excluded) parsed from JSONL output.
* **Target Validation & SSRF Safeguards**:
  * Validates URLs, domains, and IPv4 addresses, blocks shell metacharacters, and rejects cloud metadata endpoints (`169.254.0.0/16`, `metadata.google.internal`) and reserved ranges.
* **Deterministic Risk-Prioritization Engine**:
  * Computes `sentra_priority`, `priority_score` (5–100), documented `priority_reason`, and overall system `security_score` (0–100).
* **Intelligent Hybrid AI Cascade & Token Optimization**:
  * **Route A (Deterministic)**: Rule-based, evidence-grounded explanations for straightforward informational observations and incomplete evidence (`0` LLM tokens).
  * **Route B (Local Ollama First-Level)**: Uses local `qwen3:1.7b` (`http://127.0.0.1:11434`, `think: false`, single-concurrency lock) for routine explanations and guidance, retaining validated sections.
  * **Route C (Selective Gemini Correction)**: Sends only rejected local sections and validation reasons to Gemini instead of regenerating entire findings.
  * **Route D/E (Cloud Escalation & Graceful Degradation)**: Routes complex/CVE findings directly to Gemini when configured, caches validated outputs by evidence + policy version, and preserves scanner findings and local results when Gemini quotas are exhausted.
  * **Operating Modes**: Configurable via `AI_PROVIDER` (`hybrid` default, `local_only`, `cloud_only`).
* **Assessment History & Comparison**:
  * Compares two assessments to classify findings as **Still Observed**, **Newly Observed**, or **No Longer Observed**.
* **PDF Assessment Reports**:
  * Generates downloadable Letter-size PDF reports on the backend using ReportLab.

---

## Architecture

```text
sentra/
├── .gitignore                     # Excludes venvs, node_modules, .env, *.db, tools/, caches
├── README.md                      # Project documentation
├── backend/                       # FastAPI + Uvicorn + SQLite Backend
│   ├── .env.example               # Environment template (copy to backend/.env)
│   ├── requirements.txt           # Python dependencies
│   ├── app.py                     # FastAPI REST endpoints & CORS middleware
│   ├── config.py                  # Env loading (backend/.env) & scanner path discovery
│   ├── database.py                # SQLite schema & CRUD helpers (assessments, findings, ai_analyses)
│   ├── models.py                  # Pydantic request/response schemas
│   ├── scanners/
│   │   ├── validator.py           # Target normalization, SSRF & injection checks
│   │   ├── nmap_scanner.py        # Safe Nmap execution & XML parser
│   │   └── nuclei_scanner.py      # Safe Nuclei execution & JSONL parser
│   ├── engine/
│   │   ├── prioritizer.py         # Deterministic priority, classification & 0–100 score engine
│   │   ├── deterministic_analyzer.py # Route A rule-based explanations (0 AI tokens)
│   │   ├── ollama_client.py       # Local Ollama HTTP client (single-concurrency, 16 GB RAM safe)
│   │   ├── response_validator.py  # Section-level validation & contradiction guardrails
│   │   ├── ai_analyzer.py         # Hybrid AI cascade, caching, batching & controlled reassessment
│   │   ├── job_runner.py          # Async background scan job runner with cancellation
│   │   ├── benchmark.py           # Routing & token-usage evaluation tool
│   │   └── report_pdf.py          # ReportLab PDF generator
│   └── tests/                     # Pytest suite (unit, API & hybrid cascade tests)
└── frontend/                      # React 19 + TypeScript + Vite Frontend
    ├── package.json               # Frontend scripts & dependencies
    ├── pnpm-lock.yaml             # Locked frontend dependency graph
    ├── tsconfig.json              # TypeScript configuration
    ├── vite.config.ts             # Vite config with /api proxy to 127.0.0.1:8000
    └── src/
        ├── App.tsx                # Dashboard, Assessments, Findings, Comparison, Reports, Settings
        ├── index.css              # SENTRA styling
        ├── main.tsx               # React entrypoint
        └── services/api.ts        # Typed API client for FastAPI backend
```

> **Note:** Local scanner binaries (`tools/nuclei/`), Python virtual environments, `node_modules/`, `backend/.env`, and SQLite databases (`backend/data/sentra.db`) are intentionally excluded from Git.

---

## Prerequisites & External Tools

### 1. Python & Node.js
* **Python 3.10+** (tested on Python 3.14)
* **Node.js 18+** with `npm` or `pnpm`

### 2. Nmap Installation
* **Windows**: Install from [nmap.org](https://nmap.org/download.html) (default path: `C:\Program Files (x86)\Nmap\nmap.exe`).
* **Linux**: `sudo apt install nmap`
* **macOS**: `brew install nmap`

SENTRA detects `nmap` from `NMAP_PATH` (in `backend/.env`), system `PATH`, or standard install directories.

### 3. Nuclei Installation
Nuclei binaries are **not** included in the repository due to GitHub's 100 MB file size limit.
* Install Nuclei v3+ from [ProjectDiscovery Nuclei Releases](https://github.com/projectdiscovery/nuclei/releases) (either add `nuclei` to `PATH`, place `nuclei.exe` at `tools/nuclei/nuclei.exe`, or set `NUCLEI_PATH` in `backend/.env`).
* Download templates locally before running web scans:
  ```powershell
  nuclei -update-templates
  ```

---

## Setup & Installation

### 1. Backend Setup (FastAPI + SQLite)
```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
copy .env.example .env
```

Edit `backend/.env` to configure your AI mode, optional local Ollama settings, and Gemini API key:
```ini
PORT=8000
HOST=127.0.0.1

# AI Operating Mode: hybrid (default) | local_only | cloud_only
AI_PROVIDER=hybrid
AI_ROUTING_STRATEGY=local_first_cascade

# Gemini Cloud AI (get a key at https://aistudio.google.com/app/apikey)
GEMINI_API_KEY=your_gemini_api_key_here
GEMINI_MODEL=gemini-3.5-flash

# Local Ollama AI (optional; used automatically in hybrid and local_only modes)
OLLAMA_BASE_URL=http://127.0.0.1:11434
OLLAMA_MODEL=qwen3:1.7b
OLLAMA_THINK=false
OLLAMA_CONTEXT_LENGTH=4096
OLLAMA_MAX_CONCURRENT_REQUESTS=1
OLLAMA_KEEP_ALIVE=60s

NMAP_TIMEOUT=180
NUCLEI_TIMEOUT=240
```

* **`hybrid` (Default):** Uses deterministic rules first, local Ollama (`qwen3:1.7b`) for routine findings, and Gemini selectively for rejected sections or complex findings.
* **`local_only`:** Uses deterministic rules and local Ollama only; no Gemini API key or cloud calls are made.
* **`cloud_only`:** Uses deterministic rules and Gemini directly (recommended for cloud-hosted deployments where local Ollama is unavailable).

#### SQLite Database Initialization
No manual migration step is required. Importing or starting `backend/app.py` automatically calls `init_db()`, which creates `backend/data/sentra.db` with the `assessments`, `findings`, and `ai_analyses` tables and indexes.

### 2. Frontend Setup (React + TypeScript + Vite)
```powershell
cd frontend
npm install
npx tsc --noEmit
npm run build
```

---

## Running the Application

1. **Start the FastAPI backend** (from `backend/`):
   ```powershell
   cd backend
   python -m uvicorn app:app --host 127.0.0.1 --port 8000
   ```
   * API base URL: `http://127.0.0.1:8000`
   * Interactive API docs (Swagger): `http://127.0.0.1:8000/docs`

2. **Start the Vite frontend** (in a second terminal, from `frontend/`):
   ```powershell
   cd frontend
   npm run dev
   ```
   * App URL: `http://localhost:5173` (Vite proxies `/api/*` requests to `http://127.0.0.1:8000`).

---

## Running Automated Tests & Checks

From the repository root:
```powershell
# Backend unit & API tests (23 tests)
python -m pytest backend/tests -v

# Frontend TypeScript check & production build
cd frontend
npx tsc --noEmit
npm run build
```

---

## Authorization, Scope & Security Limitations

SENTRA is intended strictly for **authorized educational, lab, and owner-approved security testing**.

### Implemented Safeguards
* **Mandatory Authorization Flag**: `POST /api/assessments` rejects requests unless `authorized: true` is explicitly supplied.
* **Input & SSRF Filtering**: `backend/scanners/validator.py` rejects shell metacharacters, non-HTTP(S) schemes, cloud metadata endpoints (`169.254.0.0/16`, `metadata.google.internal`), multicast/reserved IP ranges, and link-local IPv6 addresses.
* **Non-Destructive Scanner Profiles**: Subprocesses invoke `Nmap` and `Nuclei` via argument arrays (never `shell=True`) with bounded timeouts and destructive Nuclei tags (`dos,fuzz,intrusive,destructive,bruteforce`) excluded.
* **Backend-Only Secrets**: `GEMINI_API_KEY` is read exclusively on the backend from `backend/.env`.

### Current Security Limitations (Important)
* **Self-Attested Authorization Only**: The `authorized` field confirms user intent in the UI/API; SENTRA does not perform cryptographic domain-ownership verification (e.g., DNS TXT record checks).
* **Local/Private Targets Permitted by Default**: `AssessmentCreateRequest.allow_local` defaults to `True` (`backend/models.py`) to support local lab testing (`localhost`, `127.0.0.1`, RFC 1918 subnets). Set `allow_local=False` in requests or enforce it on the backend before deploying to a shared network.
* **No User Authentication / RBAC & Permissive CORS**: FastAPI endpoints do not currently require login tokens, and `CORSMiddleware` uses `allow_origins=["*"]` for local development. Bind the backend to `127.0.0.1` for local use and add authentication plus restricted CORS origins before any public hosting.
