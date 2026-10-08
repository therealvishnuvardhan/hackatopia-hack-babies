"""Shared LangGraph state. Values are plain dicts (model_dump of schemas.*) so the
checkpointer can serialise them. Agents never call each other; they only read/write this."""
import operator
from typing import Annotated, Optional, TypedDict


class AuditState(TypedDict, total=False):
    repo_url: str
    repo_dir: str                      # temp clone path, set by sbom agent
    venv_dir: str                      # temp venv path, set by sbom agent
    components: list[dict]             # schemas.Component
    findings: list[dict]               # schemas.Finding
    # parallel reachability workers append here; reducer merges (PRD section 5)
    reach_results: Annotated[list[dict], operator.add]   # schemas.Reachability
    scored: list[dict]                 # schemas.ScoredFinding
    remediation: Optional[dict]        # schemas.Remediation
    verification: Optional[dict]       # schemas.Verification
    verifier_attempts: int
    approved: Optional[bool]
    pr_url: Optional[str]
    status: str                        # schemas.RunStatus
    error: Optional[str]
