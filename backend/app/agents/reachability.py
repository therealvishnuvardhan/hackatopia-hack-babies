"""Agent 3: Reachability worker (LLM at 1 call site). One instance per finding via Send(). FR-10..FR-15.

Receives the Send payload {"finding": dict, "repo_dir": str, "venv_dir": str}
and returns {"reach_results": [one Reachability dict]} which the operator.add reducer merges.
"""
import json
from functools import lru_cache

from app import config, stubs
from app.tools import ast_scanner, callgraph, llm, osv, packages
from app.tools.versions import normalize


@lru_cache(maxsize=1)
def _curated() -> dict:
    return json.loads((config.DATA_DIR / "curated_vuln_functions.json").read_text(encoding="utf-8"))


def curated_functions(finding: dict) -> list[str]:
    by_id = _curated().get(normalize(finding["package"]), {})
    for vid in [finding["id"], *finding["aliases"]]:
        if vid in by_id:
            return by_id[vid]
    return []


def vulnerable_functions(finding: dict, venv_dir: str | None, allow_llm: bool = True) -> tuple[list[str], str]:
    """(function names, source). Curated map first, else LLM extraction validated in code (FR-11, FR-12)."""
    curated = curated_functions(finding)
    if curated:
        return curated, "curated"
    if not allow_llm:
        return [], "none"
    try:
        record = osv.get_vuln(finding["id"])
        advisory = f"{record.get('summary', '')}\n\n{record.get('details', '')}"
    except Exception:  # noqa: BLE001 - offline miss or network error: use what is in state
        advisory = finding["summary"]
    candidates = llm.extract_functions(finding["id"], finding["package"], advisory)
    return packages.validate_functions(venv_dir, finding["package"], candidates), "llm"


def analyse(finding: dict, repo_dir: str | None, venv_dir: str | None, allow_llm: bool = True) -> dict:
    result = {"finding_id": finding["id"], "level": "L1", "functions": [], "evidence": [], "note": None,
              "path": []}
    if not repo_dir:
        result["note"] = "source unavailable; assumed imported"
        return result

    roots = list(packages.import_names(venv_dir, finding["package"]))
    if not ast_scanner.scan(repo_dir, roots, [])["imports"]:
        # Never imported: L0 whatever the vulnerable function is, so no LLM call is spent on it.
        result.update(level="L0", note="not imported")
        return result
    functions, _source = vulnerable_functions(finding, venv_dir, allow_llm)
    scan = ast_scanner.scan(repo_dir, roots, functions)
    result["functions"] = functions

    if scan["calls"]:                                    # vulnerable function called directly
        result.update(level="L2", evidence=scan["calls"])
        return result

    # Indirect: the application calls a public function of the package whose own code reaches
    # the vulnerable function (static call graph of the installed package).
    entries = callgraph.entry_points(venv_dir, finding["package"], functions) if functions else {}
    indirect = ast_scanner.scan(repo_dir, roots, callgraph.entry_names(entries))["calls"] if entries else []
    if indirect:
        called = indirect[0]["call"]
        path = callgraph.path_for(entries, called) or []
        if not path or path[0].split(".")[-1] != called.split(".")[-1] or len(called.split(".")) > 2:
            path = [called, *path]                       # show what the application wrote first
        result.update(level="L2", evidence=indirect, path=path,
                      note=f"reached indirectly through {called}")
    elif scan["safe_calls"]:                             # FR-15: called, but only in a known-safe way
        result.update(level="L1", evidence=scan["safe_calls"],
                      note="downgraded: " + "; ".join(scan["safe_notes"]))
    else:                                                # imported, vulnerable function not called
        result.update(level="L1", evidence=scan["imports"],
                      note=None if functions else "no vulnerable function identified")
    return result


def reachability_node(payload: dict) -> dict:
    finding = payload["finding"]
    if config.STUBS["reachability"]:
        return {"reach_results": [stubs.REACH.get(finding["id"], {
            "finding_id": finding["id"], "level": "L0", "functions": [], "evidence": [], "note": None})]}
    try:
        result = analyse(finding, payload.get("repo_dir"), payload.get("venv_dir"),
                         payload.get("allow_llm", True))
    except Exception as e:  # noqa: BLE001 - one bad worker must not sink the audit
        result = {"finding_id": finding["id"], "level": "L1", "functions": [], "evidence": [],
                  "note": f"analysis failed, assumed imported: {str(e)[:120]}"}
    return {"reach_results": [result]}


def worker_id(payload: dict) -> str:
    return payload["finding"]["id"]


def describe(payload: dict, update: dict) -> tuple[str, str]:
    r = update["reach_results"][0]
    detail = f"{payload['finding']['package']}: {r['level']}"
    if r["evidence"]:
        detail += f" at {r['evidence'][0]['file']}:{r['evidence'][0]['line']}"
    return "done", detail
