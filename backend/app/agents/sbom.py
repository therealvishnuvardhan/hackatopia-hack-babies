"""Agent 1: SBOM (no LLM). FR-1..FR-4."""
from app import config, stubs
from app.events import emit
from app.state import AuditState
from app.tools import syft


def sbom_node(state: AuditState) -> dict:
    if config.STUBS["sbom"]:
        return {"components": stubs.COMPONENTS, "sbom_source": "stub", "repo_dir": None, "venv_dir": None}
    result = syft.components_for(state["repo_url"], progress=lambda msg: emit("sbom", "running", msg))
    return {
        "components": result["components"],
        "sbom_source": result["source"],
        "repo_dir": result["repo_dir"],
        "venv_dir": result["venv_dir"] if result["installed"] else None,
    }


def describe(_state: dict, update: dict) -> tuple[str, str]:
    comps = update["components"]
    direct = sum(c["direct"] for c in comps)
    return "done", f"{len(comps)} components ({direct} direct) via {update['sbom_source']}"
