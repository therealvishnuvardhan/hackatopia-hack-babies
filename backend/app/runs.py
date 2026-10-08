"""Run manager: executes the graph in the background and fans agent events out to SSE subscribers."""
import asyncio
import logging
import time
import uuid

from langgraph.types import Command

from app.graph import graph
from app.schemas import AgentEvent, AuditSnapshot

log = logging.getLogger(__name__)


class Run:
    def __init__(self, run_id: str, repo_url: str):
        self.id = run_id
        self.repo_url = repo_url
        self.events: list[AgentEvent] = []
        self.subscribers: list[asyncio.Queue] = []
        self.status = "running"
        self.error: str | None = None
        self.task: asyncio.Task | None = None
        self.config = {"configurable": {"thread_id": run_id}}

    def emit(self, ev: AgentEvent | None):
        if ev:
            ev.ts = ev.ts or time.time()
            self.events.append(ev)
        for q in self.subscribers:
            q.put_nowait(ev)  # None = this stream segment is finished


RUNS: dict[str, Run] = {}


def create_run(repo_url: str) -> Run:
    run = Run(uuid.uuid4().hex[:8], repo_url)
    RUNS[run.id] = run
    run.task = asyncio.create_task(_execute(run, {
        "repo_url": repo_url, "reach_results": [], "verifier_attempts": 0, "bad_versions": [],
    }))
    return run


def resume_run(run: Run, approved: bool) -> None:
    run.status = "running"
    run.task = asyncio.create_task(_execute(run, Command(resume={"approved": approved})))


async def _execute(run: Run, graph_input) -> None:
    try:
        async for mode, chunk in graph.astream(graph_input, run.config, stream_mode=["updates", "custom"]):
            if mode == "custom":
                run.emit(AgentEvent(**chunk))
            elif "__interrupt__" in chunk:
                run.status = "awaiting_approval"
                run.emit(AgentEvent(agent="human_gate", status="waiting", detail="Awaiting approval"))
        if run.status != "awaiting_approval":
            values = graph.get_state(run.config).values
            run.status = values.get("status", "completed")
            run.error = values.get("error")
    except Exception as e:  # noqa: BLE001 - a node raised; its `failed` event is already emitted
        log.exception("run %s failed", run.id)
        run.status = "failed"
        run.error = str(e)[:500]
    finally:
        run.emit(None)


def snapshot(run: Run) -> AuditSnapshot:
    v = graph.get_state(run.config).values or {}
    return AuditSnapshot(
        run_id=run.id, repo_url=run.repo_url, status=run.status, error=run.error,
        components=v.get("components", []), findings=v.get("findings", []),
        scored=v.get("scored", []), remediation=v.get("remediation"),
        verification=v.get("verification"), pr_url=v.get("pr_url"), events=run.events,
    )
