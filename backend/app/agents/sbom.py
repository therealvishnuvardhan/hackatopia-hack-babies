"""Agent 1: SBOM (no LLM). FR-1..FR-4."""
from app import config, stubs
from app.state import AuditState


def sbom_node(state: AuditState) -> dict:
    if config.STUBS["sbom"]:
        return {"components": stubs.COMPONENTS}
    # TODO:
    #  1. git clone state["repo_url"] into tempfile.mkdtemp() (NFR-5)
    #  2. create venv, pip install -r requirements.txt
    #  3. run `syft <venv> -o cyclonedx-json`; on failure fall back to `pipdeptree --json` (FR-4)
    #  4. map to schemas.Component with direct/transitive flag + parents (FR-3)
    raise NotImplementedError
