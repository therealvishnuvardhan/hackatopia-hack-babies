from langgraph.types import Command

from app.graph import graph


def test_stub_graph_runs_to_pr():
    cfg = {"configurable": {"thread_id": "t1"}}
    graph.invoke({"repo_url": "x", "reach_results": [], "verifier_attempts": 0}, cfg)
    assert graph.get_state(cfg).next == ("human_gate",)
    out = graph.invoke(Command(resume={"approved": True}), cfg)
    assert out["pr_url"]
