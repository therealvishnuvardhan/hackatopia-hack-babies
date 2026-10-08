"""Agent 6: Verifier / Critic (no LLM). FR-22, FR-23."""
from app import config
from app.state import AuditState


def verifier_node(state: AuditState) -> dict:
    attempt = state.get("verifier_attempts", 0) + 1
    if config.STUBS["verifier"]:
        return {"verifier_attempts": attempt, "verification": {"ok": True, "notes": [], "attempt": attempt}}
    # TODO:
    #  - re-query OSV at each new version: no known vulns remain
    #  - `pip install --dry-run -r patched_requirements.txt` resolves
    #  - ok=False + notes on failure (fed back to remediation)
    raise NotImplementedError


def route_after_verifier(state: AuditState) -> str:
    v = state["verification"]
    if v["ok"]:
        return "human_gate"
    if state["verifier_attempts"] > config.MAX_VERIFIER_RETRIES:
        return "give_up"
    return "remediation"
