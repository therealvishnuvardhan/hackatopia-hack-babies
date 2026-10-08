"""Agent 8: Open PR (no LLM). FR-25. The only node that writes to GitHub; reached only after approval."""
import httpx
from langgraph.config import get_config

from app import auth, config
from app.state import AuditState
from app.tools import github


def _run_id() -> str | None:
    try:
        return get_config()["configurable"].get("thread_id")
    except Exception:  # noqa: BLE001 - not inside a graph run
        return None


def open_pr_node(state: AuditState) -> dict:
    if config.STUBS["open_pr"]:
        return {"pr_url": "https://github.com/example/demo-repo/pull/1", "status": "completed"}
    r = state["remediation"]
    try:
        # The token is looked up by run id, so it never enters graph state or the checkpointer.
        url = github.create_branch_commit_pr(state["repo_url"], state["patched_manifest"],
                                             r["pr_title"], r["pr_body"], auth.token_for_run(_run_id()))
    except (github.GitHubError, httpx.HTTPError) as e:
        return {"status": "failed", "error": f"Could not open the pull request: {e}"}
    return {"pr_url": url, "status": "completed"}


def describe(_state: dict, update: dict) -> tuple[str, str]:
    if update.get("pr_url"):
        return "done", update["pr_url"]
    return "failed", update.get("error", "")
