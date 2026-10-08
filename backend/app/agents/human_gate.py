"""Agent 7: Human Gate (no LLM). FR-24, FR-26. Pauses the graph until POST /decision."""
from langgraph.types import interrupt

from app.state import AuditState


def human_gate_node(state: AuditState) -> dict:
    decision = interrupt({
        "remediation": state.get("remediation"),
        "top_findings": state.get("scored", [])[:5],
    })
    return {"approved": bool(decision.get("approved"))}


def route_after_gate(state: AuditState) -> str:
    return "open_pr" if state.get("approved") else "rejected"
