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

The backend stubs return realistic fake data, so the whole graph and UI run end to end from minute one.
The frontend can also run fully offline with `VITE_USE_MOCKS=true`.
