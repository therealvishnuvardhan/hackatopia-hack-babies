"""Agent 4: Risk Triage (LLM only for explanations). FR-16..FR-18."""
import re

from app import config, db
from app.state import AuditState
from app.tools import llm

ID_PATTERN = re.compile(r"\b(?:CVE-\d{4}-\d+|GHSA(?:-[0-9a-z]{4}){3}|PYSEC-\d{4}-\d+)\b", re.I)


def compute_score(finding: dict, reach: dict) -> tuple[float, dict]:
    rw = config.REACH_WEIGHT[reach["level"]]
    kev = config.KEV_BOOST if finding["kev"] else 1.0
    direct = config.DIRECT_BOOST if finding["direct"] else 1.0
    epss_factor = 1 + finding["epss"]
    score = finding["cvss"] * rw * epss_factor * kev * direct
    breakdown = {"cvss": finding["cvss"], "reach_weight": rw, "epss_factor": epss_factor,
                 "kev_boost": kev, "direct_boost": direct}
    return round(score, 3), breakdown


def template_explanation(s: dict) -> str:
    f, r = s["finding"], s["reach"]
    vuln = f["cve"] or f["id"]
    if r["level"] == "L2":
        e = r["evidence"][0]
        where = f"and the vulnerable code is called at {e['file']}:{e['line']}"
    elif r["level"] == "L1":
        where = "and the package is imported, though no call to the vulnerable function was found"
    else:
        where = "but the package is never imported by the application"
    fix = f"Upgrade to {f['fixed_in'][0]} or later." if f["fixed_in"] else "No fixed version is published yet."
    return f"{f['package']} {f['version']} is affected by {vuln} (CVSS {f['cvss']:.1f}), {where}. {fix}"


def _facts(s: dict) -> dict:
    f, r = s["finding"], s["reach"]
    return {
        "finding_id": f["id"], "package": f["package"], "version": f["version"], "cve": f["cve"],
        "summary": f["summary"], "cvss": f["cvss"], "epss": round(f["epss"], 3), "in_cisa_kev": f["kev"],
        "direct_dependency": f["direct"], "fixed_in": f["fixed_in"][:1],
        "reachability": {"L0": "package never imported", "L1": "package imported, vulnerable function not called",
                         "L2": "vulnerable function called"}[r["level"]],
        "vulnerable_functions": r["functions"],
        "evidence": [f"{e['file']}:{e['line']}" for e in r["evidence"][:2]],
    }


def _grounded(text: str, s: dict) -> bool:
    """Reject LLM text that cites a vulnerability id the finding does not carry (FR-18)."""
    known = {i.upper() for i in [s["finding"]["id"], *s["finding"]["aliases"]]}
    return bool(text) and len(text) <= 600 and all(m.upper() in known for m in ID_PATTERN.findall(text))


def triage_node(state: AuditState) -> dict:
    reach_by_id = {r["finding_id"]: r for r in state.get("reach_results", [])}
    scored = []
    for f in state.get("findings", []):
        reach = reach_by_id.get(f["id"]) or {"finding_id": f["id"], "level": "L1", "functions": [],
                                              "evidence": [], "note": "not analysed; assumed imported"}
        score, breakdown = compute_score(f, reach)
        scored.append({"finding": f, "reach": reach, "score": score,
                       "breakdown": breakdown, "rank": 0, "explanation": None})
    scored.sort(key=lambda s: (-s["score"], -s["finding"]["cvss"], s["finding"]["id"]))
    for i, s in enumerate(scored, start=1):
        s["rank"] = i

    top = scored[: config.TOP_EXPLAIN]
    written = llm.explain_findings([_facts(s) for s in top]) if top else {}
    for s in top:
        text = written.get(s["finding"]["id"], "")
        s["explanation"] = text if _grounded(text, s) else template_explanation(s)   # NFR-3 fallback
    return {"scored": scored, "since_last": since_last(state.get("repo_url", ""), scored)}


def since_last(repo_url: str, scored: list[dict]) -> dict | None:
    """Per-repository memory: which findings are new or gone since the last audit of this repo."""
    try:
        previous = db.kv_get("memory", "last_audit", repo_url)
    except Exception:  # noqa: BLE001 - memory is a convenience, never a reason to fail an audit
        return None
    if not previous:
        return None
    now, before = {s["finding"]["id"] for s in scored}, set(previous["finding_ids"])
    return {"previous_run_id": previous["run_id"], "previous_at": previous.get("at", 0.0),
            "new": sorted(now - before), "resolved": sorted(before - now), "unchanged": len(now & before)}


def describe(_state: dict, update: dict) -> tuple[str, str]:
    scored = update["scored"]
    if not scored:
        return "done", "no vulnerabilities to rank"
    levels = [s["reach"]["level"] for s in scored]
    top = scored[0]["finding"]
    since = update.get("since_last")
    delta = f"; {len(since['new'])} new, {len(since['resolved'])} resolved since last audit" if since else ""
    return "done", (f"L2: {levels.count('L2')}, L1: {levels.count('L1')}, L0: {levels.count('L0')}; "
                    f"top risk {top['package']} {top['cve'] or top['id']}{delta}")
