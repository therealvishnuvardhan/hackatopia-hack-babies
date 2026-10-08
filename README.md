# Agentic SBOM Risk Auditor

Hackatopia 2026 · CB-02. LangGraph multi-agent SBOM auditor. See [PRD](PRD_Agentic_SBOM_Risk_Auditor.md).

```
backend/    Python 3.11+, FastAPI, LangGraph   -> Person 1 (Backend)
frontend/   React + TypeScript + Vite          -> Person 2 (Frontend)
docs/       TASK_SPLIT.md, API_CONTRACT.md     -> shared contract
demo/       demo repo notes + cached fixtures
```

Read [docs/TASK_SPLIT.md](docs/TASK_SPLIT.md) first.

## Quick start

```bash
# Backend (http://localhost:8000)
cd backend
python -m venv .venv && .venv\Scripts\activate     # source .venv/bin/activate on mac/linux
pip install -r requirements.txt
cp .env.example .env
uvicorn app.main:app --reload

# Frontend (http://localhost:5173)
cd frontend
npm install
npm run dev
```

The frontend can run fully offline with `VITE_USE_MOCKS=true`.

## Backend notes

- Needs `git` on PATH and Python 3.11+. Syft is optional (`pipdeptree` is the fallback).
- `.env` switches: `USE_STUBS=true` (canned data, no network), `OFFLINE=true` (cache only),
  `FORCE_BAD_VERSION=pyyaml==5.3.1` (makes the verifier loop fire for the demo).
- Without an LLM key everything still runs: explanations, PR text and function lookup fall back to
  deterministic templates and the curated map in `app/data/curated_vuln_functions.json`.
- Opening a real PR needs `GITHUB_TOKEN` with write access to the audited repo.
- Tests: `pytest` in `backend/` (no network needed).
