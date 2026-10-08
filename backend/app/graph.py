"""LangGraph wiring (PRD section 5). Owner: backend."""
from langgraph.checkpoint.memory import MemorySaver
from langgraph.graph import END, START, StateGraph
from langgraph.types import Send

from app.agents.human_gate import human_gate_node, route_after_gate
from app.agents.open_pr import open_pr_node
from app.agents.reachability import reachability_node
from app.agents.remediation import remediation_node
from app.agents.sbom import sbom_node
from app.agents.triage import triage_node
from app.agents.verifier import route_after_verifier, verifier_node
from app.agents.vuln_intel import vuln_intel_node
from app.state import AuditState


def fan_out_reachability(state: AuditState):
    """Parallel fan-out: one worker per finding."""
    findings = state.get("findings", [])
    if not findings:
        return "triage"
    return [Send("reachability", {"finding": f, "repo_dir": state.get("repo_dir"),
                                  "venv_dir": state.get("venv_dir")}) for f in findings]


def give_up_node(state: AuditState) -> dict:
    return {"status": "failed", "error": "Verifier failed after max retries; report only."}


def rejected_node(state: AuditState) -> dict:
    return {"status": "rejected"}


def build_graph():
    g = StateGraph(AuditState)
    g.add_node("sbom", sbom_node)
    g.add_node("vuln_intel", vuln_intel_node)
    g.add_node("reachability", reachability_node)
    g.add_node("triage", triage_node)
    g.add_node("remediation", remediation_node)
    g.add_node("verifier", verifier_node)
    g.add_node("human_gate", human_gate_node)
    g.add_node("open_pr", open_pr_node)
    g.add_node("give_up", give_up_node)
    g.add_node("rejected", rejected_node)

    g.add_edge(START, "sbom")
    g.add_edge("sbom", "vuln_intel")
    g.add_conditional_edges("vuln_intel", fan_out_reachability, ["reachability", "triage"])
    g.add_edge("reachability", "triage")
    g.add_edge("triage", "remediation")
    g.add_edge("remediation", "verifier")
    g.add_conditional_edges("verifier", route_after_verifier,
                            {"human_gate": "human_gate", "remediation": "remediation", "give_up": "give_up"})
    g.add_conditional_edges("human_gate", route_after_gate, {"open_pr": "open_pr", "rejected": "rejected"})
    g.add_edge("open_pr", END)
    g.add_edge("rejected", END)
    g.add_edge("give_up", END)

    return g.compile(checkpointer=MemorySaver())


graph = build_graph()
