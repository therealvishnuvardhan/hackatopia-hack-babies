"""FastAPI app (FR-27). Run: uvicorn app.main:app --reload"""
import asyncio
import json

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from sse_starlette.sse import EventSourceResponse

from app import auth, config, runs
from app.tools import llm
from app.schemas import AuditRequest, AuditSnapshot, DecisionRequest
from app.tools.syft import SbomError, parse_repo_url, syft_binary

app = FastAPI(title="Agentic SBOM Risk Auditor")
# allow_credentials: the session cookie set by /auth must travel with cross-origin fetches.
app.add_middleware(CORSMiddleware, allow_origins=[config.CORS_ORIGIN], allow_credentials=True,
                   allow_methods=["*"], allow_headers=["*"])
app.include_router(auth.router)


def _get(run_id: str) -> runs.Run:
    run = runs.RUNS.get(run_id)
    if not run:
        raise HTTPException(404, "run not found")
    return run


@app.get("/health")
def health():
    return {"ok": True, "offline": config.OFFLINE, "stubs": [k for k, v in config.STUBS.items() if v],
            "sbom_tool": "syft" if syft_binary() else "pipdeptree", "llm": llm.status()}


@app.post("/audit")
async def start_audit(req: AuditRequest, request: Request):
    try:
        parse_repo_url(req.repo_url)
    except SbomError as e:
        raise HTTPException(422, str(e)) from e
    run = runs.create_run(req.repo_url.strip())
    auth.remember_run_token(run.id, request)
    return {"run_id": run.id}


@app.get("/audits")
def list_audits():
    return [{"run_id": r.id, "repo_url": r.repo_url, "status": r.status} for r in runs.RUNS.values()]


@app.get("/audit/{run_id}", response_model=AuditSnapshot)
def get_audit(run_id: str):
    return runs.snapshot(_get(run_id))


@app.get("/audit/{run_id}/stream")
async def stream_audit(run_id: str):
    """SSE: replays past events, then follows the run until it pauses at the human gate or ends.

    Each `done` event closes the stream; after POST /decision the client opens it again.
    """
    run = _get(run_id)
    q: asyncio.Queue = asyncio.Queue()
    for ev in run.events:  # replay for late subscribers
        q.put_nowait(ev)
    if run.task is None or run.task.done():
        q.put_nowait(None)  # nothing is executing: replay, then finish immediately
    else:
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
            if q in run.subscribers:
                run.subscribers.remove(q)

    return EventSourceResponse(gen())


@app.post("/audit/{run_id}/decision")
async def decide(run_id: str, req: DecisionRequest, request: Request):
    run = _get(run_id)
    if run.status != "awaiting_approval":
        raise HTTPException(409, "run is not awaiting approval")
    auth.remember_run_token(run.id, request)   # the PR is opened as whoever approves it
    if req.approved and not config.STUBS["open_pr"] and not auth.token_for_run(run.id):
        raise HTTPException(401, "Sign in with GitHub to open the pull request")
    runs.resume_run(run, req.approved)
    return {"status": "resumed"}
