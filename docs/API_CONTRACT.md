# API contract (frozen at hour 2)

Base URL: `http://localhost:8000`. CORS allows `http://localhost:5173`.

## Endpoints

| Method | Path | Body | Response |
|---|---|---|---|
| POST | `/audit` | `{ "repo_url": "https://github.com/org/repo" }` | `{ "run_id": "abc123" }` |
| GET | `/audit/{id}/stream` | none | SSE of `AgentEvent` (event name `agent`) plus final `done` event |
| GET | `/audit/{id}` | none | `AuditSnapshot` |
| POST | `/audit/{id}/decision` | `{ "approved": true }` | `{ "status": "resumed" }` |

## Types (TypeScript form; Python mirror in `backend/app/schemas.py`)

```ts
type ReachLevel = "L0" | "L1" | "L2";
type AgentName = "sbom" | "vuln_intel" | "reachability" | "triage"
               | "remediation" | "verifier" | "human_gate" | "open_pr";
type AgentStatus = "running" | "done" | "failed" | "waiting" | "retry";
type RunStatus = "running" | "awaiting_approval" | "completed" | "rejected" | "failed";

interface Component { name: string; version: string; direct: boolean; parents: string[]; }

interface Finding {
  id: string;            // primary id, e.g. "GHSA-..." or CVE
  cve: string | null;
  aliases: string[];
  package: string;
  version: string;
  summary: string;
  cvss: number;          // 0-10
  epss: number;          // 0-1
  kev: boolean;
  fixed_in: string[];
  direct: boolean;
}

interface Evidence { file: string; line: number; snippet: string; }

interface Reachability {
  finding_id: string;
  level: ReachLevel;
  functions: string[];
  evidence: Evidence[];
  note: string | null;   // e.g. "downgraded: SafeLoader"
}

interface ScoredFinding {
  finding: Finding;
  reach: Reachability;
  score: number;
  breakdown: { cvss: number; reach_weight: number; epss_factor: number; kev_boost: number; direct_boost: number; };
  rank: number;
  explanation: string | null;   // top 5 only
}

interface PackageChange { package: string; old: string; new: string; cves_closed: string[]; }

interface Remediation {
  changes: PackageChange[];
  manual_review: PackageChange[];   // major bumps
  not_patched: string[];            // finding ids, L0
  diff: string;                     // unified diff of requirements.txt
  pr_title: string;
  pr_body: string;
}

interface Verification { ok: boolean; notes: string[]; attempt: number; }

interface AgentEvent {
  agent: AgentName;
  status: AgentStatus;
  worker_id: string | null;   // reachability workers: finding id
  detail: string;
  ts: number;                 // unix seconds
}

interface AuditSnapshot {
  run_id: string;
  repo_url: string;
  status: RunStatus;
  components: Component[];
  findings: Finding[];
  scored: ScoredFinding[];
  remediation: Remediation | null;
  verification: Verification | null;
  pr_url: string | null;
  events: AgentEvent[];
}
```

## Notes
- SSE: `event: agent` with `data: <AgentEvent JSON>`; stream ends with `event: done` and `data: {"status": "..."}`.
- When the graph pauses at the human gate, a `human_gate` event with status `waiting` is sent and `AuditSnapshot.status` is `awaiting_approval`.
- A verifier failure emits `verifier` status `retry`, then `remediation` status `running` again.
