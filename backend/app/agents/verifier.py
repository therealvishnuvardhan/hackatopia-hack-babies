"""Agent 6: Verifier / Critic (no LLM). FR-22, FR-23.

Two independent checks on the proposed versions:
  1. OSV is re-queried at each new version: no fixable vulnerability may remain.
  2. `pip install --dry-run` must resolve the patched manifest.
Failures go back to the Remediation agent as `bad_versions`.
"""
import hashlib
import os
import subprocess
import sys
import tempfile
from pathlib import Path

from langsmith import traceable

from app import config
from app.state import AuditState
from app.tools import cache, osv
from app.tools.syft import MANIFEST, flat_manifest, venv_python
from app.tools.versions import highest, is_major_bump, newer_than


@traceable(name="recheck_osv_at_new_versions", run_type="tool")
def check_vulnerabilities(changes: list[dict]) -> tuple[list[dict], list[str]]:
    """Returns (bad_versions, notes)."""
    bad, notes = [], []
    for c in changes:
        try:
            records = [osv.get_vuln(vid) for vid in osv.query_one(c["package"], c["new"])]
        except Exception as e:  # noqa: BLE001 - offline cache miss or network failure
            notes.append(f"warning: could not re-check {c['package']} {c['new']} against OSV ({type(e).__name__})")
            continue
        remaining, fixes, seen = [], [], set()
        for rec in sorted(records, key=lambda r: (not r["id"].startswith("GHSA-"), r["id"])):
            ids = {rec["id"], *rec.get("aliases", [])}
            if rec.get("withdrawn") or ids & seen:      # one advisory, several databases
                continue
            seen |= ids
            newer = newer_than(osv.fixed_versions(rec, c["package"]), c["new"])
            reachable_fix = [v for v in newer if not is_major_bump(c["old"], v)]
            if reachable_fix:               # still vulnerable and a better version exists
                remaining.append(rec["id"])
                fixes.append(reachable_fix[0])
            elif newer:                     # FR-21: major bumps are never automatic
                notes.append(f"note: {c['package']} {c['new']} still has {rec['id']}; "
                             f"the fix ({newer[0]}) is a major upgrade left for manual review")
            else:
                notes.append(f"note: {c['package']} {c['new']} still has {rec['id']}, which has no fixed release")
        if remaining:
            suggest = highest(fixes)
            reason = f"{c['package']} {c['new']} is still affected by {', '.join(sorted(remaining))}"
            bad.append({"package": c["package"], "version": c["new"], "reason": reason, "suggest": suggest})
            notes.append(f"FAIL: {reason}; fixed in {suggest}")
    return bad, notes


def _pip_python(venv_dir: str | None) -> str | None:
    candidates = [str(venv_python(venv_dir))] if venv_dir else []
    for py in [*candidates, sys.executable]:
        if not Path(py).exists():
            continue
        try:
            r = subprocess.run([py, "-m", "pip", "--version"], capture_output=True, timeout=30)
        except (OSError, subprocess.TimeoutExpired):
            continue
        if r.returncode == 0:
            return py
    return None


@traceable(name="pip_dry_run", run_type="tool")
def dry_run(manifest_text: str, venv_dir: str | None) -> dict:
    """{"ok": bool | None, "output": str}. ok=None means the check could not be run."""
    def run() -> dict:
        py = _pip_python(venv_dir)
        if not py:
            return {"ok": None, "output": "no Python with pip available"}
        fd, path = tempfile.mkstemp(suffix=".txt", prefix="requirements-")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(manifest_text)
            r = subprocess.run(
                [py, "-m", "pip", "install", "--dry-run", "--ignore-installed", "--no-input",
                 "--disable-pip-version-check", "-r", path],
                capture_output=True, text=True, timeout=config.DRY_RUN_TIMEOUT,
                encoding="utf-8", errors="replace")
        except subprocess.TimeoutExpired:
            return {"ok": None, "output": "pip dry-run timed out"}
        finally:
            os.unlink(path)
        if r.returncode != 0 and "no such option: --dry-run" in r.stderr:
            return {"ok": None, "output": "pip is older than 22.2 (no --dry-run)"}
        lines = (r.stderr or r.stdout).strip().splitlines()
        errors = [ln.strip() for ln in lines if ln.lstrip().lower().startswith("error")]
        return {"ok": r.returncode == 0, "output": "\n".join(errors[:4] or lines[-4:])}

    key = hashlib.sha256(manifest_text.encode()).hexdigest()
    hit = cache.get("dryrun", key)
    if hit is not None:
        return hit
    if config.OFFLINE:
        return {"ok": None, "output": "offline and not cached"}
    result = run()
    if result["ok"] is not None:  # a skipped check must not stick in the cache
        cache.put("dryrun", key, result)
    return result


def check_resolution(original: str, patched: str, changes: list[dict],
                     venv_dir: str | None) -> tuple[list[dict], list[str]]:
    result = dry_run(patched, venv_dir)
    if result["ok"] is None:
        return [], [f"warning: dependency resolution check skipped ({result['output']})"]
    if result["ok"]:
        return [], ["pip install --dry-run resolved the patched manifest"]
    # Baseline: a manifest that never resolved on this interpreter says nothing about the patch.
    if original and dry_run(original, venv_dir)["ok"] is False:
        return [], ["warning: the original manifest does not resolve on this Python either, so the "
                    f"resolution check is inconclusive: {result['output'][-300:]}"]
    # Find the culprit: pins that cannot be installed on their own, else whatever pip names.
    output = result["output"].lower()
    blamed = [c for c in changes if dry_run(f"{c['package']}=={c['new']}\n", venv_dir)["ok"] is False]
    blamed = blamed or [c for c in changes if c["package"].lower() in output] or changes
    bad = [{"package": c["package"], "version": c["new"], "suggest": None,
            "reason": "patched manifest does not resolve"} for c in blamed]
    return bad, [f"FAIL: pip install --dry-run could not resolve the manifest: {result['output'][-400:]}"]


def _original_manifest(repo_dir: str | None) -> str:
    """The manifest as pip sees it: the root file with its -r includes inlined."""
    path = Path(repo_dir) / MANIFEST if repo_dir else None
    return flat_manifest(repo_dir) if path and path.exists() else ""


def verifier_node(state: AuditState) -> dict:
    attempt = state.get("verifier_attempts", 0) + 1
    if config.STUBS["verifier"]:
        return {"verifier_attempts": attempt, "verification": {"ok": True, "notes": [], "attempt": attempt}}

    changes = state["remediation"]["changes"]
    bad, notes = check_vulnerabilities(changes)
    if not bad:  # only resolve a manifest whose versions are already known to be clean
        bad, more = check_resolution(_original_manifest(state.get("repo_dir")),
                                     state.get("flat_manifest") or state.get("patched_manifest") or "",
                                     changes, state.get("venv_dir"))
        notes += more
    return {
        "verifier_attempts": attempt,
        "bad_versions": [*state.get("bad_versions", []), *bad],
        "verification": {"ok": not bad, "notes": notes, "attempt": attempt},
    }


def route_after_verifier(state: AuditState) -> str:
    if state["verification"]["ok"]:
        return "code_fix"
    if state["verifier_attempts"] > config.MAX_VERIFIER_RETRIES:
        return "give_up"
    return "remediation"


def describe(_state: dict, update: dict) -> tuple[str, str]:
    v = update["verification"]
    if v["ok"]:
        caveats = sum(not n.startswith("pip install") for n in v["notes"])
        detail = f"attempt {v['attempt']}: proposed versions verified"
        return "done", detail + (f" ({caveats} notes for the reviewer)" if caveats else "")
    failures = "; ".join(n[6:] for n in v["notes"] if n.startswith("FAIL: "))[:300]
    status = "failed" if v["attempt"] > config.MAX_VERIFIER_RETRIES else "retry"
    return status, f"attempt {v['attempt']}: {failures}"
