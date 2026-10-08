"""Agent 4: Risk Triage (LLM only for explanations). FR-16..FR-18.

The score is deterministic and implemented even in stub mode, since it is cheap and testable.
"""
from app import config
from app.state import AuditState


def compute_score(finding: dict, reach: dict) -> tuple[float, dict]:
    rw = config.REACH_WEIGHT[reach["level"]]
    kev = config.KEV_BOOST if finding["kev"] else 1.0
    direct = config.DIRECT_BOOST if finding["direct"] else 1.0
    epss_factor = 1 + finding["epss"]
    score = finding["cvss"] * rw * epss_factor * kev * direct
    breakdown = {"cvss": finding["cvss"], "reach_weight": rw, "epss_factor": epss_factor,
                 "kev_boost": kev, "direct_boost": direct}
    return round(score, 3), breakdown


def triage_node(state: AuditState) -> dict:
    reach_by_id = {r["finding_id"]: r for r in state.get("reach_results", [])}
    scored = []
    for f in state.get("findings", []):
        reach = reach_by_id[f["id"]]
        score, breakdown = compute_score(f, reach)
        scored.append({"finding": f, "reach": reach, "score": score,
                       "breakdown": breakdown, "rank": 0, "explanation": None})
    scored.sort(key=lambda s: -s["score"])
    for i, s in enumerate(scored, start=1):
        s["rank"] = i
        if i <= 5:
            # TODO: LLM two-sentence explanation using only facts in state (FR-18); fall back to template (NFR-3)
            s["explanation"] = (f"{s['finding']['package']} {s['finding']['version']} has "
                                f"{s['finding']['cve'] or s['finding']['id']} (reachability {s['reach']['level']}).")
    return {"scored": scored}
