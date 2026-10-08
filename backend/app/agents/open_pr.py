"""Agent 8: Open PR (no LLM). FR-25."""
from app import config
from app.state import AuditState


def open_pr_node(state: AuditState) -> dict:
    if config.STUBS["open_pr"]:
        return {"pr_url": "https://github.com/example/demo-repo/pull/1", "status": "completed"}
    # TODO: tools.github.create_branch_commit_pr(repo_url, remediation) using GITHUB_TOKEN (NFR-4)
    raise NotImplementedError
