"""Run manager: executes the graph in the background and fans node updates out as AgentEvents (SSE)."""
import asyncio
import time
import uuid

from langgraph.types import Command

from app.graph import graph
from app.schemas import AgentEvent, AuditSnapshot


class Run:
    def __init__(self, run_id: str, repo_url: str):
        self.id = run_id
        self.repo_url = repo_url
        self.events: list[AgentEvent] = []
        self.subscribers: list[asyncio.Queue] = []
        self.status = "running"
        self.config = {"configurable": {"thread_id": run_id}}

    def emit(self, ev: AgentEvent | None):
        if ev:
            ev.ts = ev.ts or time.time()
            self.events.append(ev)
        for q in self.subscribers:
            q.put_nowait(ev)  # None = stream finished


RUNS: dict[str, Run] = {}


def create_run(repo_url: str) -> Run:
    run = Run(uuid.uuid4().hex[:8], repo_url)
    RUNS[run.id] = run
    asyncio.create_task(_execute(run, {"repo_url": repo_url, "reach_results": [], "verifier_attempts": 0}))
    return run


async def resume_run(run: Run, approved: bool):
    run.status = "running"
    asyncio.create_task(_execute(run, Command(resume={"approved": approved})))


async def _execute(run: Run, graph_input):
    try:
        async for update in graph.astream(graph_input, run.config, stream_mode="updates"):
            for node, out in update.items():
                if node == "__interrupt__":
                    run.status = "awaiting_approval"
                    run.emit(AgentEvent(agent="human_gate", status="waiting", detail="Awaiting approval"))
                    continue
                worker_id = None
                if node == "reachability" and out and out.get("reach_results"):
                    worker_id = out["reach_results"][0]["finding_id"]
                if node in AgentEvent.model_fields["agent"].annotation.__args__:
                    status = "retry" if node == "verifier" and not out["verification"]["ok"] else "done"
                    run.emit(AgentEvent(agent=node, status=status, worker_id=worker_id, detail=""))
                # TODO: emit "running" events at node start (needs astream_events or node wrappers)
        if run.status != "awaiting_approval":
            run.status = graph.get_state(run.config).values.get("status", "completed")
    except Exception as e:  # noqa: BLE001
        run.status = "failed"
        run.emit(AgentEvent(agent="sbom", status="failed", detail=str(e)))
    finally:
        run.emit(None)


def snapshot(run: Run) -> AuditSnapshot:
    v = graph.get_state(run.config).values or {}
    return AuditSnapshot(
        run_id=run.id, repo_url=run.repo_url, status=run.status,
        components=v.get("components", []), findings=v.get("findings", []),
        scored=v.get("scored", []), remediation=v.get("remediation"),
        verification=v.get("verification"), pr_url=v.get("pr_url"), events=run.events,
    )
