"""API / state data shapes. Mirrors frontend/src/types.ts and docs/API_CONTRACT.md.
Change all three together."""
from typing import Literal, Optional

from pydantic import BaseModel, Field

ReachLevel = Literal["L0", "L1", "L2"]
AgentName = Literal[
    "sbom", "vuln_intel", "reachability", "triage",
    "remediation", "verifier", "human_gate", "open_pr",
]
AgentStatus = Literal["running", "done", "failed", "waiting", "retry"]
RunStatus = Literal["running", "awaiting_approval", "completed", "rejected", "failed"]


class Component(BaseModel):
    name: str
    version: str
    direct: bool
    parents: list[str] = Field(default_factory=list)


class Finding(BaseModel):
    id: str
    cve: Optional[str] = None
    aliases: list[str] = Field(default_factory=list)
    package: str
    version: str
    summary: str = ""
    cvss: float = 0.0
    epss: float = 0.0
    kev: bool = False
    fixed_in: list[str] = Field(default_factory=list)
    direct: bool = False


class Evidence(BaseModel):
    file: str
    line: int
    snippet: str


class Reachability(BaseModel):
    finding_id: str
    level: ReachLevel
    functions: list[str] = Field(default_factory=list)
    evidence: list[Evidence] = Field(default_factory=list)
    note: Optional[str] = None


class ScoreBreakdown(BaseModel):
    cvss: float
    reach_weight: float
    epss_factor: float
    kev_boost: float
    direct_boost: float


class ScoredFinding(BaseModel):
    finding: Finding
    reach: Reachability
    score: float
    breakdown: ScoreBreakdown
    rank: int
    explanation: Optional[str] = None


class PackageChange(BaseModel):
    package: str
    old: str
    new: str
    cves_closed: list[str] = Field(default_factory=list)


class Remediation(BaseModel):
    changes: list[PackageChange] = Field(default_factory=list)
    manual_review: list[PackageChange] = Field(default_factory=list)
    not_patched: list[str] = Field(default_factory=list)
    diff: str = ""
    pr_title: str = ""
    pr_body: str = ""


class Verification(BaseModel):
    ok: bool
    notes: list[str] = Field(default_factory=list)
    attempt: int = 0


class AgentEvent(BaseModel):
    agent: AgentName
    status: AgentStatus
    worker_id: Optional[str] = None
    detail: str = ""
    ts: float = 0.0


class AuditSnapshot(BaseModel):
    run_id: str
    repo_url: str
    status: RunStatus
    components: list[Component] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
    scored: list[ScoredFinding] = Field(default_factory=list)
    remediation: Optional[Remediation] = None
    verification: Optional[Verification] = None
    pr_url: Optional[str] = None
    error: Optional[str] = None
    events: list[AgentEvent] = Field(default_factory=list)


class AuditRequest(BaseModel):
    repo_url: str


class DecisionRequest(BaseModel):
    approved: bool
