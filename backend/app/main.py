"""FastAPI app (FR-27). Run: uvicorn app.main:app --reload"""
import asyncio
import json

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from sse_starlette.sse import EventSourceResponse

from app import config, runs
from app.schemas import AuditRequest, AuditSnapshot, DecisionRequest

app = FastAPI(title="Agentic SBOM Risk Auditor")
app.add_middleware(CORSMiddleware, allow_origins=[config.CORS_ORIGIN], allow_methods=["*"], allow_headers=["*"])


def _get(run_id: str) -> runs.Run:
    run = runs.RUNS.get(run_id)
    if not run:
        raise HTTPException(404, "run not found")
    return run


@app.get("/health")
def health():
    return {"ok": True}


@app.post("/audit")
async def start_audit(req: AuditRequest):
    run = runs.create_run(req.repo_url)
    return {"run_id": run.id}


@app.get("/audit/{run_id}", response_model=AuditSnapshot)
def get_audit(run_id: str):
    return runs.snapshot(_get(run_id))


@app.get("/audit/{run_id}/stream")
async def stream_audit(run_id: str):
    run = _get(run_id)
    q: asyncio.Queue = asyncio.Queue()
    for ev in run.events:  # replay for late subscribers
        q.put_nowait(ev)
    run.subscribers.append(q)

    async def gen():
        try:
            while True:
                ev = await q.get()
                if ev is None:
                    yield {"event": "done", "data": json.dumps({"status": run.status})}
                    return
                yield {"event": "agent", "data": ev.model_dump_json()}
        finally:
            run.subscribers.remove(q)

    return EventSourceResponse(gen())


@app.post("/audit/{run_id}/decision")
async def decide(run_id: str, req: DecisionRequest):
    run = _get(run_id)
    if run.status != "awaiting_approval":
        raise HTTPException(409, "run is not awaiting approval")
    await runs.resume_run(run, req.approved)
    return {"status": "resumed"}
