"""Agent 5: Remediation (LLM for PR text only). FR-19..FR-21, FR-23."""
from app import config, stubs
from app.state import AuditState


def remediation_node(state: AuditState) -> dict:
    notes = (state.get("verification") or {}).get("notes", [])  # failure notes from verifier on retry
    if config.STUBS["remediation"]:
        return {"remediation": {
            "changes": [{"package": "pyyaml", "old": "5.3", "new": "5.4", "cves_closed": ["CVE-2020-14343"]}],
            "manual_review": [],
            "not_patched": ["GHSA-pillow-fake"],
            "diff": stubs.DIFF,
            "pr_title": "fix(deps): bump pyyaml to 5.4 (CVE-2020-14343)",
            "pr_body": "| package | old | new | CVEs | reachability |\n|---|---|---|---|---|\n"
                       "| pyyaml | 5.3 | 5.4 | CVE-2020-14343 | L2 app/config_loader.py:12 |",
        }}
    # TODO:
    #  - patch only L1/L2/KEV findings (FR-20); L0 -> not_patched
    #  - highest fixed_in per package via tools.versions (packaging.version) (FR-19)
    #  - major-version bumps -> manual_review (FR-21)
    #  - rewrite requirements.txt, build unified diff
    #  - LLM drafts pr_title/pr_body, template fallback; use `notes` to pick a different version on retry
    raise NotImplementedError
