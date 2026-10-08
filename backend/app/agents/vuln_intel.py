"""Agent 2: Vuln Intel (no LLM). FR-5..FR-9."""
from app import config, stubs
from app.state import AuditState


def vuln_intel_node(state: AuditState) -> dict:
    if config.STUBS["vuln_intel"]:
        findings = sorted(stubs.FINDINGS, key=lambda f: -f["cvss"])[: config.MAX_FANOUT]
        return {"findings": findings}
    # TODO:
    #  - tools.osv.query_batch(components) then fetch full records            (FR-5)
    #  - dedupe by alias overlap                                              (FR-6)
    #  - tools.cvss.base_score(vector) with severity-label fallback           (FR-7)
    #  - tools.epss / tools.kev enrichment per CVE                            (FR-8)
    #  - every call through tools.cache                                       (FR-9)
    #  - cap to top MAX_FANOUT by CVSS                                        (NFR-6)
    raise NotImplementedError
