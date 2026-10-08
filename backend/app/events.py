"""Agent progress events (FR-28). Nodes write to LangGraph's custom stream; app/runs.py turns
those into schemas.AgentEvent for SSE. Outside a streaming run, emit() is a no-op."""
import functools
from typing import Callable

from langgraph.config import get_stream_writer


def emit(agent: str, status: str, detail: str = "", worker_id: str | None = None) -> None:
    try:
        writer = get_stream_writer()
    except Exception:  # noqa: BLE001 - not inside a graph run
        return
    writer({"agent": agent, "status": status, "detail": detail, "worker_id": worker_id})


def traced(agent: str, describe: Callable[[dict, dict], tuple[str, str]] | None = None,
           worker_id: Callable[[dict], str] | None = None):
    """Wrap a node: emit `running` on entry, then `done` (or what describe() returns), or `failed`.

    describe(input, update) -> (status, detail).
    """
    def deco(fn):
        @functools.wraps(fn)
        def node(state):
            wid = worker_id(state) if worker_id else None
            emit(agent, "running", "", wid)
            try:
                update = fn(state)
            except Exception as e:
                emit(agent, "failed", str(e)[:300], wid)
                raise
            status, detail = describe(state, update) if describe else ("done", "")
            emit(agent, status, detail, wid)
            return update
        return node
    return deco
