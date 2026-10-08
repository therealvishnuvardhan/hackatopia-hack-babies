import type { AgentEvent, AuditSnapshot, GitHubUser, RepoOption } from "../types";

export const mockUser: GitHubUser = {
  login: "octo-dev", name: "Octo Dev", avatar_url: null, html_url: "https://github.com/octo-dev",
};

export const mockRepos: RepoOption[] = [
  { full_name: "example/demo-repo", html_url: "https://github.com/example/demo-repo", language: "Python", can_push: true },
  { full_name: "example/billing-service", html_url: "https://github.com/example/billing-service", language: "Python", can_push: true },
];

export const mockSnapshot: AuditSnapshot = {
  run_id: "mock0001",
  repo_url: "https://github.com/example/demo-repo",
  status: "awaiting_approval",
  components: [
    { name: "certifi", version: "2020.12.5", direct: false, parents: ["requests"] },
    { name: "jinja2", version: "2.11.2", direct: true, parents: [] },
    { name: "markupsafe", version: "1.1.1", direct: false, parents: ["jinja2"] },
    { name: "pillow", version: "8.0.0", direct: false, parents: ["reportlab"] },
    { name: "pyyaml", version: "5.3", direct: true, parents: [] },
    { name: "reportlab", version: "3.5.55", direct: true, parents: [] },
    { name: "requests", version: "2.25.0", direct: true, parents: [] },
    { name: "urllib3", version: "1.26.2", direct: false, parents: ["requests"] },
  ],
  findings: [],
  scored: [
    {
      rank: 1, score: 14.58,
      finding: { id: "GHSA-8q59-q68h-6hv4", cve: "CVE-2020-14343", aliases: ["CVE-2020-14343", "PYSEC-2021-142"], package: "pyyaml", version: "5.3",
        summary: "Improper input validation in PyYAML allows arbitrary code execution via yaml.load.", cvss: 7.5, epss: 0.62, kev: false, fixed_in: ["5.4"], direct: true },
      reach: { finding_id: "GHSA-8q59-q68h-6hv4", level: "L2", functions: ["yaml.load", "yaml.full_load"],
        evidence: [{ file: "app/config_loader.py", line: 12, snippet: "data = yaml.load(f)" }], note: null },
      breakdown: { cvss: 7.5, reach_weight: 1.0, epss_factor: 1.62, kev_boost: 1.0, direct_boost: 1.2 },
      explanation: "pyyaml 5.3 is affected by CVE-2020-14343 and app/config_loader.py:12 calls yaml.load on file input, so the vulnerable code is reachable. Upgrade to 5.4 or later.",
    },
    {
      rank: 2, score: 4.52,
      finding: { id: "GHSA-j8r2-6x86-q33q", cve: "CVE-2023-32681", aliases: ["CVE-2023-32681"], package: "requests", version: "2.25.0",
        summary: "Unintended leak of Proxy-Authorization header in requests.", cvss: 6.1, epss: 0.03, kev: false, fixed_in: ["2.31.0"], direct: true },
      reach: { finding_id: "GHSA-j8r2-6x86-q33q", level: "L1", functions: [],
        evidence: [{ file: "app/client.py", line: 2, snippet: "import requests" }], note: "no vulnerable function identified" },
      breakdown: { cvss: 6.1, reach_weight: 0.6, epss_factor: 1.03, kev_boost: 1.0, direct_boost: 1.2 },
      explanation: "requests 2.25.0 is affected by CVE-2023-32681 and the package is imported, though no call to a vulnerable function was found. Upgrade to 2.31.0 or later.",
    },
    {
      rank: 3, score: 4.12,
      finding: { id: "GHSA-3f63-hfp8-52jq", cve: "CVE-2021-25289", aliases: ["CVE-2021-25289"], package: "pillow", version: "8.0.0",
        summary: "Heap-based buffer overflow in TiffDecode.c in Pillow.", cvss: 9.8, epss: 0.05, kev: true, fixed_in: ["8.1.1"], direct: false },
      reach: { finding_id: "GHSA-3f63-hfp8-52jq", level: "L0", functions: [], evidence: [], note: "not imported" },
      breakdown: { cvss: 9.8, reach_weight: 0.2, epss_factor: 1.05, kev_boost: 2.0, direct_boost: 1.0 },
      explanation: null,
    },
    {
      rank: 4, score: 1.07,
      finding: { id: "GHSA-g4mx-q9vg-27p4", cve: "CVE-2023-45803", aliases: ["CVE-2023-45803"], package: "urllib3", version: "1.26.2",
        summary: "urllib3's request body not stripped after redirect from 303 status.", cvss: 5.3, epss: 0.01, kev: false, fixed_in: ["1.26.18", "2.0.7"], direct: false },
      reach: { finding_id: "GHSA-g4mx-q9vg-27p4", level: "L0", functions: [], evidence: [], note: "not imported" },
      breakdown: { cvss: 5.3, reach_weight: 0.2, epss_factor: 1.01, kev_boost: 1.0, direct_boost: 1.0 },
      explanation: null,
    },
  ],
  remediation: {
    changes: [
      { package: "pyyaml", old: "5.3", new: "5.4", cves_closed: ["CVE-2020-14343"] },
      { package: "requests", old: "2.25.0", new: "2.31.0", cves_closed: ["CVE-2023-32681"] },
      { package: "pillow", old: "8.0.0", new: "8.1.1", cves_closed: ["CVE-2021-25289"] },
    ],
    manual_review: [],
    not_patched: ["GHSA-g4mx-q9vg-27p4"],
    diff: "--- a/requirements.txt\n+++ b/requirements.txt\n@@ -1,4 +1,5 @@\n-PyYAML==5.3\n-requests==2.25.0\n+PyYAML==5.4\n+requests==2.31.0\n Jinja2==2.11.2\n reportlab==3.5.55\n+pillow==8.1.1  # transitive dependency pinned by security audit\n",
    pr_title: "fix(deps): security updates for 3 packages",
    pr_body: "## Security dependency updates\n\nUpdates 3 package(s) in `requirements.txt` to close 3 known vulnerabilities that are reachable from this application or actively exploited.\n\n| Package | Old | New | CVEs closed | Reachability evidence |\n|---|---|---|---|---|\n| pyyaml | 5.3 | 5.4 | CVE-2020-14343 | L2 `app/config_loader.py:12` |\n| requests | 2.25.0 | 2.31.0 | CVE-2023-32681 | L1 `app/client.py:2` |\n| pillow | 8.0.0 | 8.1.1 | CVE-2021-25289 | L0 |\n\n### Not patched\n- urllib3 1.26.2: CVE-2023-45803, not reachable (L0)\n\n_Generated by Agentic SBOM Risk Auditor._",
  },
  verification: {
    ok: true, attempt: 2,
    notes: ["pip install --dry-run resolved the patched manifest"],
  },
  pr_url: null,
  error: null,
  events: [],
};

const ev = (agent: AgentEvent["agent"], status: AgentEvent["status"], detail = "", worker_id: string | null = null): AgentEvent =>
  ({ agent, status, detail, worker_id, ts: 0 });

export const mockEvents: AgentEvent[] = [
  ev("sbom", "running"),
  ev("sbom", "running", "Cloning repository"),
  ev("sbom", "running", "Installing dependencies into an isolated venv"),
  ev("sbom", "done", "8 components (4 direct) via syft"),
  ev("vuln_intel", "running"),
  ev("vuln_intel", "done", "4 vulnerabilities in 4 packages (1 in CISA KEV)"),
  ev("reachability", "running", "", "GHSA-8q59-q68h-6hv4"),
  ev("reachability", "running", "", "GHSA-j8r2-6x86-q33q"),
  ev("reachability", "running", "", "GHSA-3f63-hfp8-52jq"),
  ev("reachability", "running", "", "GHSA-g4mx-q9vg-27p4"),
  ev("reachability", "done", "pillow: L0", "GHSA-3f63-hfp8-52jq"),
  ev("reachability", "done", "pyyaml: L2 at app/config_loader.py:12", "GHSA-8q59-q68h-6hv4"),
  ev("reachability", "done", "urllib3: L0", "GHSA-g4mx-q9vg-27p4"),
  ev("reachability", "done", "requests: L1 at app/client.py:2", "GHSA-j8r2-6x86-q33q"),
  ev("triage", "running"),
  ev("triage", "done", "L2: 1, L1: 1, L0: 2; top risk pyyaml CVE-2020-14343"),
  ev("remediation", "running"),
  ev("remediation", "done", "pyyaml 5.3 -> 5.3.1, requests 2.25.0 -> 2.31.0, pillow 8.0.0 -> 8.1.1"),
  ev("verifier", "running"),
  ev("verifier", "retry", "attempt 1: pyyaml 5.3.1 is still affected by GHSA-8q59-q68h-6hv4; fixed in 5.4"),
  ev("remediation", "running"),
  ev("remediation", "done", "retry 1: pyyaml 5.3 -> 5.4, requests 2.25.0 -> 2.31.0, pillow 8.0.0 -> 8.1.1"),
  ev("verifier", "running"),
  ev("verifier", "done", "attempt 2: proposed versions verified"),
  ev("human_gate", "waiting", "Awaiting approval"),
];

export const mockPrEvents = (approved: boolean): AgentEvent[] => approved
  ? [ev("human_gate", "done", "approved"), ev("open_pr", "running"),
     ev("open_pr", "done", "https://github.com/example/demo-repo/pull/1")]
  : [ev("human_gate", "done", "rejected")];
