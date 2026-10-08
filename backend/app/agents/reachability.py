"""Agent 3: Reachability worker (LLM at 1 call site). One instance per finding via Send(). FR-10..FR-15.

Receives the Send payload {"finding": dict, "repo_dir": str, "venv_dir": str}
and returns {"reach_results": [one Reachability dict]} which the operator.add reducer merges.
"""
from app import config, stubs


def reachability_node(payload: dict) -> dict:
    finding = payload["finding"]
    if config.STUBS["reachability"]:
        return {"reach_results": [stubs.REACH.get(finding["id"], {
            "finding_id": finding["id"], "level": "L0", "functions": [], "evidence": [], "note": None})]}
    # TODO:
    #  1. functions = curated map (data/curated_vuln_functions.json) else tools.llm.extract_functions(advisory)  (FR-11)
    #  2. drop names not defined in the installed package source                (FR-12)  <- code validates LLM
    #  3. tools.ast_scanner.scan(repo_dir, package, functions) -> imports/calls incl. aliases  (FR-13)
    #  4. level L0/L1/L2 + evidence file:line                                   (FR-14)
    #  5. apply safe-pattern downgrade rules, e.g. yaml.load + SafeLoader       (FR-15)
    raise NotImplementedError
