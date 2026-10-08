import type { AgentEvent, AuditSnapshot } from "../types";

export const mockSnapshot: AuditSnapshot = {
  run_id: "mock0001",
  repo_url: "https://github.com/example/demo-repo",
  status: "awaiting_approval",
  components: [
    { name: "pyyaml", version: "5.3", direct: true, parents: [] },
    { name: "pillow", version: "8.0.0", direct: false, parents: ["requests-toolbelt"] },
  ],
  findings: [],
  scored: [
    {
      rank: 1, score: 14.58,
      finding: { id: "GHSA-8q59-q68h-6hv4", cve: "CVE-2020-14343", aliases: [], package: "pyyaml", version: "5.3",
        summary: "Arbitrary code execution via yaml.load.", cvss: 7.5, epss: 0.62, kev: false, fixed_in: ["5.4"], direct: true },
      reach: { finding_id: "GHSA-8q59-q68h-6hv4", level: "L2", functions: ["yaml.load"],
        evidence: [{ file: "app/config_loader.py", line: 12, snippet: "data = yaml.load(f)" }], note: null },
      breakdown: { cvss: 7.5, reach_weight: 1.0, epss_factor: 1.62, kev_boost: 1.0, direct_boost: 1.2 },
      explanation: "pyyaml 5.3 is vulnerable and app/config_loader.py:12 calls yaml.load on input. Upgrade to 5.4.",
    },
    {
      rank: 2, score: 2.058,
      finding: { id: "GHSA-pillow-fake", cve: "CVE-2020-35653", aliases: [], package: "pillow", version: "8.0.0",
        summary: "Buffer overflow in image parsing.", cvss: 9.8, epss: 0.05, kev: false, fixed_in: ["8.1.0"], direct: false },
      reach: { finding_id: "GHSA-pillow-fake", level: "L0", functions: [], evidence: [], note: "not imported" },
      breakdown: { cvss: 9.8, reach_weight: 0.2, epss_factor: 1.05, kev_boost: 1.0, direct_boost: 1.0 },
      explanation: null,
    },
  ],
  remediation: {
    changes: [{ package: "pyyaml", old: "5.3", new: "5.4", cves_closed: ["CVE-2020-14343"] }],
    manual_review: [], not_patched: ["GHSA-pillow-fake"],
    diff: "--- a/requirements.txt\n+++ b/requirements.txt\n@@ -1,2 +1,2 @@\n-pyyaml==5.3\n+pyyaml==5.4\n requests==2.25.0\n",
    pr_title: "fix(deps): bump pyyaml to 5.4 (CVE-2020-14343)",
    pr_body: "| package | old | new | CVEs | reachability |\n|---|---|---|---|---|\n| pyyaml | 5.3 | 5.4 | CVE-2020-14343 | L2 app/config_loader.py:12 |",
  },
  verification: { ok: true, notes: [], attempt: 2 },
  pr_url: null,
  events: [],
};

const t = (n: number) => Date.now() / 1000 + n;
export const mockEvents: AgentEvent[] = [
  { agent: "sbom", status: "running", worker_id: null, detail: "Cloning repo", ts: t(0) },
  { agent: "sbom", status: "done", worker_id: null, detail: "3 components", ts: t(1) },
  { agent: "vuln_intel", status: "done", worker_id: null, detail: "2 findings", ts: t(2) },
  { agent: "reachability", status: "done", worker_id: "GHSA-8q59-q68h-6hv4", detail: "L2", ts: t(3) },
  { agent: "reachability", status: "done", worker_id: "GHSA-pillow-fake", detail: "L0", ts: t(3) },
  { agent: "triage", status: "done", worker_id: null, detail: "ranked", ts: t(4) },
  { agent: "remediation", status: "done", worker_id: null, detail: "1 change", ts: t(5) },
  { agent: "verifier", status: "retry", worker_id: null, detail: "bad version, retrying", ts: t(6) },
  { agent: "remediation", status: "done", worker_id: null, detail: "1 change", ts: t(7) },
  { agent: "verifier", status: "done", worker_id: null, detail: "ok", ts: t(8) },
  { agent: "human_gate", status: "waiting", worker_id: null, detail: "Awaiting approval", ts: t(9) },
];
