// Mirrors backend/app/schemas.py and docs/API_CONTRACT.md. Change all three together.
export type ReachLevel = "L0" | "L1" | "L2";
export type AgentName =
  | "sbom" | "vuln_intel" | "reachability" | "triage"
  | "remediation" | "verifier" | "human_gate" | "open_pr";
export type AgentStatus = "running" | "done" | "failed" | "waiting" | "retry";
export type RunStatus = "running" | "awaiting_approval" | "completed" | "rejected" | "failed";

export interface Component { name: string; version: string; direct: boolean; parents: string[]; }

export interface Finding {
  id: string; cve: string | null; aliases: string[]; package: string; version: string;
  summary: string; cvss: number; epss: number; kev: boolean; fixed_in: string[]; direct: boolean;
}

export interface Evidence { file: string; line: number; snippet: string; }

export interface Reachability {
  finding_id: string; level: ReachLevel; functions: string[]; evidence: Evidence[]; note: string | null;
}

export interface ScoreBreakdown {
  cvss: number; reach_weight: number; epss_factor: number; kev_boost: number; direct_boost: number;
}

export interface ScoredFinding {
  finding: Finding; reach: Reachability; score: number; breakdown: ScoreBreakdown;
  rank: number; explanation: string | null;
}

export interface PackageChange { package: string; old: string; new: string; cves_closed: string[]; }

export interface Remediation {
  changes: PackageChange[]; manual_review: PackageChange[]; not_patched: string[];
  diff: string; pr_title: string; pr_body: string;
}

export interface Verification { ok: boolean; notes: string[]; attempt: number; }

export interface AgentEvent {
  agent: AgentName; status: AgentStatus; worker_id: string | null; detail: string; ts: number;
}

export interface AuditSnapshot {
  run_id: string; repo_url: string; status: RunStatus; components: Component[]; findings: Finding[];
  scored: ScoredFinding[]; remediation: Remediation | null; verification: Verification | null;
  pr_url: string | null; error: string | null; events: AgentEvent[];
}

// --- GitHub OAuth (backend/app/auth.py) ---
export interface GitHubUser { login: string; name: string | null; avatar_url: string | null; html_url: string | null; }

export interface AuthState {
  oauth_configured: boolean;
  authenticated: boolean;
  user: GitHubUser | null;
  server_token: boolean;   // a PR can be opened without signing in
}

export interface RepoOption { full_name: string; html_url: string; language: string | null; can_push: boolean; }

export interface Health { ok: boolean; offline: boolean; stubs: string[]; }
