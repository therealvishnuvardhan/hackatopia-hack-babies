"""Agent 5: Remediation (LLM for PR text only). FR-19..FR-21, FR-23.

Versions, CVE lists and the manifest patch are computed in code; the LLM only words the PR.
"""
import difflib
from pathlib import Path

from packaging.requirements import InvalidRequirement, Requirement

from app import config, stubs
from app.agents.triage import ID_PATTERN
from app.state import AuditState
from app.tools import llm
from app.tools.syft import MANIFEST, flatten, manifest_files, parse_manifest
from app.tools.textio import read_source, to_source
from app.tools.versions import highest, is_major_bump, newer_than, normalize, parse

LEVEL_ORDER = {"L0": 0, "L1": 1, "L2": 2}


def _eligible(s: dict) -> bool:
    """FR-20: patch only reachable (L1/L2) or actively exploited (KEV) findings."""
    return s["reach"]["level"] in ("L1", "L2") or s["finding"]["kev"]


def _forced_bad(package: str) -> str | None:
    """Demo hook (AC-3): FORCE_BAD_VERSION=pkg==ver is proposed on the first attempt only."""
    name, _, version = config.FORCE_BAD_VERSION.partition("==")
    version = version.strip()
    return version if parse(version) and normalize(name) == normalize(package) else None


def choose_version(package: str, current: str, items: list[dict], bad: list[dict],
                   same_major: bool = False) -> str | None:
    """Highest of the per-vulnerability minimal fixes (FR-19), skipping versions the verifier rejected.

    With same_major=True only fixes that stay on the current major version are considered.
    """
    def allowed(v: str) -> bool:
        return not (same_major and is_major_bump(current, v))

    minimal = [s["finding"]["fixed_in"][0] for s in items if _eligible(s) and s["finding"]["fixed_in"]]
    target = highest([v for v in minimal if allowed(v)])
    if not target:
        return None
    rejected = {b["version"]: b for b in bad if normalize(b["package"]) == normalize(package)}
    pool = newer_than([v for s in items for v in s["finding"]["fixed_in"]]
                      + [b["suggest"] for b in rejected.values() if b.get("suggest")], current)
    pool = [v for v in pool if allowed(v)]
    floor = parse(target)
    for b in rejected.values():  # never go back below something already proven insufficient
        for v in (b["version"], b.get("suggest")):
            if v and parse(v) and parse(v) > floor:
                floor = parse(v)
    for candidate in pool:
        if parse(candidate) >= floor and candidate not in rejected:
            return candidate
    return None


def plan(scored: list[dict], bad: list[dict], first_attempt: bool) -> dict:
    by_pkg: dict[str, list[dict]] = {}
    for s in scored:
        by_pkg.setdefault(s["finding"]["package"], []).append(s)

    changes, manual, closed_ids = [], [], set()
    for package, items in sorted(by_pkg.items()):
        if not any(_eligible(s) for s in items):
            continue
        current = items[0]["finding"]["version"]

        def change_for(version: str) -> tuple[dict, list[dict]]:
            # A finding is closed when its minimal fix is at or below the chosen version.
            closed = [s for s in items if s["finding"]["fixed_in"]
                      and parse(s["finding"]["fixed_in"][0]) <= parse(version)]
            return {"package": package, "old": current, "new": version,
                    "cves_closed": sorted({s["finding"]["cve"] or s["finding"]["id"] for s in closed})}, closed

        new = choose_version(package, current, items, bad)
        if first_attempt and _forced_bad(package):
            new = _forced_bad(package)
        if new and is_major_bump(current, new):                           # FR-21
            full, _ = change_for(new)
            # Still take the best fix available without leaving the current major version.
            new = choose_version(package, current, items, bad, same_major=True)
            partial = set(change_for(new)[0]["cves_closed"]) if new else set()
            full["cves_closed"] = [c for c in full["cves_closed"] if c not in partial]
            manual.append(full)
        if not new:
            # Every candidate was rejected by the verifier: surface it instead of dropping it.
            rejected = [b["version"] for b in bad if normalize(b["package"]) == normalize(package)]
            if rejected and package not in {c["package"] for c in manual}:
                manual.append({"package": package, "old": current, "new": rejected[-1], "cves_closed": []})
            continue
        change, closed = change_for(new)
        changes.append(change)
        closed_ids |= {s["finding"]["id"] for s in closed}
    manual_pkgs = {c["package"] for c in manual}
    not_patched = [s["finding"]["id"] for s in scored
                   if s["finding"]["id"] not in closed_ids and s["finding"]["package"] not in manual_pkgs]
    return {"changes": changes, "manual_review": manual, "not_patched": not_patched}


def patch_manifests(files: dict[str, str], changes: list[dict]) -> dict[str, str]:
    """Apply the changes across requirements.txt and the files it includes. Each pin is rewritten
    in the file it lives in; packages pinned nowhere (transitive) are appended to the root file.
    Returns only the files that changed."""
    def names(text: str) -> set[str]:
        return {normalize(r.name) for r in parse_manifest(text)}

    pinned_somewhere = set().union(*(names(t) for t in files.values())) if files else set()
    out = {}
    for rel, text in files.items():
        here = names(text)
        mine = [c for c in changes if normalize(c["package"]) in here]
        if rel == MANIFEST:
            mine += [c for c in changes if normalize(c["package"]) not in pinned_somewhere]
        if mine:
            new = patch_manifest(text, mine)
            if new != text:
                out[rel] = new
    return out


def patch_manifest(text: str, changes: list[dict]) -> str:
    """Rewrite pins in one requirements file; packages not pinned in it get an explicit pin appended."""
    targets = {normalize(c["package"]): c for c in changes}
    done, out = set(), []
    for raw in text.splitlines():
        body, sep, comment = raw.partition(" #")
        try:
            req = Requirement(body.strip()) if body.strip() and not body.lstrip().startswith(("#", "-")) else None
        except InvalidRequirement:
            req = None
        change = targets.get(normalize(req.name)) if req else None
        if not change:
            out.append(raw)
            continue
        extras = f"[{','.join(sorted(req.extras))}]" if req.extras else ""
        marker = f"; {req.marker}" if req.marker else ""
        padding = body[len(body.rstrip()):] if sep else ""
        out.append(f"{req.name}{extras}=={change['new']}{marker}{padding}{sep}{comment}")
        done.add(normalize(req.name))
    for name, change in targets.items():
        if name not in done:
            out.append(f"{change['package']}=={change['new']}  # transitive dependency pinned by security audit")
    return "\n".join(out) + "\n"


def unified_diff(old: str, new: str, path: str = MANIFEST) -> str:
    return "".join(difflib.unified_diff(old.splitlines(keepends=True), new.splitlines(keepends=True),
                                        fromfile=f"a/{path}", tofile=f"b/{path}"))


def _evidence_cell(package: str, scored: list[dict]) -> str:
    items = [s for s in scored if s["finding"]["package"] == package]
    best = max(items, key=lambda s: LEVEL_ORDER[s["reach"]["level"]])
    level, evidence = best["reach"]["level"], best["reach"]["evidence"]
    return f"{level} `{evidence[0]['file']}:{evidence[0]['line']}`" if evidence else level


def pr_text(result: dict, scored: list[dict]) -> tuple[str, str]:
    changes = result["changes"]
    if len(changes) == 1:
        c = changes[0]
        title = f"fix(deps): bump {c['package']} from {c['old']} to {c['new']}"
    else:
        title = f"fix(deps): security updates for {len(changes)} packages"
    closed = sorted({cve for c in changes for cve in c["cves_closed"]})
    summary = (f"Updates {len(changes)} package(s) in `{MANIFEST}` to close {len(closed)} known "
               f"vulnerabilit{'y' if len(closed) == 1 else 'ies'} that are reachable from this application "
               "or actively exploited.")

    # LLM call site 3: wording only. Rejected unless every id it cites is one this PR closes.
    draft = llm.draft_pr_text({"changes": changes, "manifest": MANIFEST}) if changes else None
    if draft and 0 < len(draft.title) <= 72 and "\n" not in draft.title and draft.summary.strip():
        cited = {m.upper() for m in ID_PATTERN.findall(f"{draft.title} {draft.summary}")}
        if cited <= {c.upper() for c in closed}:
            title, summary = draft.title.strip(), draft.summary.strip()

    by_id = {s["finding"]["id"]: s for s in scored}
    lines = ["## Security dependency updates", "", summary, "",
             "| Package | Old | New | CVEs closed | Reachability evidence |", "|---|---|---|---|---|"]
    lines += [f"| {c['package']} | {c['old']} | {c['new']} | {', '.join(c['cves_closed']) or 'n/a'} | "
              f"{_evidence_cell(c['package'], scored)} |" for c in changes]
    if result["manual_review"]:
        lines += ["", "### Manual review (major version bumps, not included)"]
        lines += [f"- {c['package']} {c['old']} -> {c['new']} ({', '.join(c['cves_closed']) or 'n/a'})"
                  for c in result["manual_review"]]
    if result["not_patched"]:
        lines += ["", "### Not patched"]
        for fid in result["not_patched"]:
            s = by_id[fid]
            f = s["finding"]
            why = ("not reachable (L0)" if s["reach"]["level"] == "L0" and not f["kev"]
                   else "no fixed version available" if not f["fixed_in"] else "not closed by the chosen version")
            lines.append(f"- {f['package']} {f['version']}: {f['cve'] or f['id']}, {why}")
    lines += ["", "_Generated by Agentic SBOM Risk Auditor._"]
    return title, "\n".join(lines)


def remediation_node(state: AuditState) -> dict:
    if config.STUBS["remediation"]:
        stub_manifest = "pyyaml==5.4\nrequests==2.25.0\n"
        return {"patched_manifest": stub_manifest, "patched_manifests": {MANIFEST: stub_manifest},
                "flat_manifest": stub_manifest, "remediation": {
            "changes": [{"package": "pyyaml", "old": "5.3", "new": "5.4", "cves_closed": ["CVE-2020-14343"]}],
            "manual_review": [],
            "not_patched": ["GHSA-pillow-fake"],
            "diff": stubs.DIFF,
            "pr_title": "fix(deps): bump pyyaml to 5.4 (CVE-2020-14343)",
            "pr_body": "| package | old | new | CVEs | reachability |\n|---|---|---|---|---|\n"
                       "| pyyaml | 5.3 | 5.4 | CVE-2020-14343 | L2 app/config_loader.py:12 |",
        }}

    scored = state.get("scored", [])
    result = plan(scored, state.get("bad_versions", []), first_attempt=state.get("verifier_attempts", 0) == 0)

    # requirements.txt and whatever it includes with -r: a pin is patched in the file it lives in.
    repo_dir = state.get("repo_dir")
    originals = manifest_files(repo_dir) if repo_dir else {}
    changed = patch_manifests(originals, result["changes"]) if result["changes"] else {}
    patched = {**originals, **changed}
    title, body = pr_text(result, scored)

    def on_disk(rel: str, text: str) -> str:
        """Keep each file's own line endings, so the commit only touches the lines it means to."""
        return to_source(text, read_source(Path(repo_dir) / rel)[1])

    return {
        "patched_manifest": on_disk(MANIFEST, patched[MANIFEST]) if MANIFEST in patched else "",
        "patched_manifests": {rel: on_disk(rel, text) for rel, text in changed.items()},
        "flat_manifest": flatten(patched),            # what the verifier asks pip to resolve
        "remediation": {**result, "pr_title": title, "pr_body": body,
                        "diff": "".join(unified_diff(originals[rel], changed[rel], rel) for rel in changed)},
    }


def route_after_remediation(state: AuditState) -> str:
    return "verifier" if state["remediation"]["changes"] else "code_fix"


def describe(state: dict, update: dict) -> tuple[str, str]:
    r = update["remediation"]
    detail = ", ".join(f"{c['package']} {c['old']} -> {c['new']}" for c in r["changes"]) or "nothing to patch"
    if r["manual_review"]:
        detail += f"; {len(r['manual_review'])} for manual review"
    if state.get("verifier_attempts", 0):
        detail = f"retry {state['verifier_attempts']}: {detail}"
    return "done", detail
